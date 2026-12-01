"""Filesystem supervisor lease. Ordinary API clients never create mount slots."""

from __future__ import annotations

import json
import os
import threading
import time
import types
import uuid

from .errors import CLIError

SAFETY_SECONDS = 15.0
MAX_TTL_MS = 180_000
WATCHDOG_SECONDS = 0.1
REFRESH_ATTEMPTS = 3
REFRESH_LOCK_SECONDS = 40.0


# Why a mount lease ended. Only UNREACHABLE is a transport failure: the
# lease ran out because renewals did not reach the drive. Every other reason
# is a definite answer, and the customer is told what happened and what to do.
UNREACHABLE = "unreachable"
SIGNED_OUT = "signed_out"
ACCESS_REMOVED = "access_removed"
MOUNT_LIMIT = "mount_limit"
CLIENT_OLD = "client_old"
POLICY_CHANGED = "policy_changed"
INVALID_RESPONSE = "invalid_response"
HELPER_PERMISSION = "helper_permission"
RECOVERING = "recovering"
ENDED_BY_DRIVE = "ended_by_drive"
UNVERIFIED = "unverified"

# reason: (what happened, completing "The mount stopped because ...";
#          what to do first, or None when mounting again is all it takes).
STOP_REASONS = {
    UNREACHABLE: ("FlashDrive could not reach the drive", None),
    SIGNED_OUT: ("you are no longer signed in to FlashDrive", "Sign in again with flashdrive login"),
    ACCESS_REMOVED: ("your access to this drive was removed", "Ask the drive's owner to give you access again"),
    MOUNT_LIMIT: ("the plan's mount limit is reached",
                  "Unmount the drive on another machine or upgrade the plan"),
    CLIENT_OLD: ("this version of FlashDrive is too old", "Update FlashDrive"),
    POLICY_CHANGED: ("the drive's mount policy changed", None),
    INVALID_RESPONSE: ("the drive sent FlashDrive an answer it could not use", None),
    HELPER_PERMISSION: ("the mount helper did not receive its permission to keep running", None),
    RECOVERING: ("the drive's mount slots are recovering", None),
    ENDED_BY_DRIVE: ("the drive ended this mount's session", None),
    UNVERIFIED: ("FlashDrive could not confirm the mount's permission", None),
}


def stop_reason(reason) -> str:
    """A known reason code. A record without one predates the codes and was
    only ever written for an unreachable drive."""
    if reason is None:
        return UNREACHABLE
    return reason if reason in STOP_REASONS else UNVERIFIED


def stopped_because(reason) -> str:
    return f"The mount stopped because {STOP_REASONS[stop_reason(reason)][0]}."


def next_step(reason) -> str | None:
    """What to do before mounting again, as a clause without a full stop."""
    return STOP_REASONS[stop_reason(reason)][1]


def resume_advice(reason) -> str:
    """One sentence: what to do, then mount again with the resume command."""
    step = next_step(reason)
    if step is None:
        return "Mount it again with flashdrive mounts --resume."
    return f"{step}, then mount it again with flashdrive mounts --resume."


def stop_message(reason) -> str:
    """The supervisor's last_error for a fenced mount."""
    head = f"{stopped_because(reason)} Your changes are kept on this machine."
    if stop_reason(reason) == UNREACHABLE:
        return head
    return f"{head} {resume_advice(reason)}"


# Hosted error codes that end a renewal, by the reason they mean.
CODE_REASONS = {
    "invalid_credentials": SIGNED_OUT,
    "unauthorized": SIGNED_OUT,
    "forbidden": ACCESS_REMOVED,
    "not_found": ACCESS_REMOVED,
    "client_upgrade_required": CLIENT_OLD,
    "mount_limit_reached": MOUNT_LIMIT,
    "mount_lease_expired": ENDED_BY_DRIVE,
}


class MountLeaseLost(CLIError):
    def __init__(
        self,
        message="The mount lease expired. Local changes are kept. Mount the folder again to reconnect.",
        *,
        reason=UNREACHABLE,
    ):
        super().__init__("mount_lease_lost", message, exit_code=1)
        self.reason = stop_reason(reason)


TOKEN_HEADER = "Flashdrive-Mount-Token"
MAX_TOKEN_CHARS = 4096


def _token(value):
    """An opaque server token, or None. Only its type and length are checked."""
    if type(value) is str and 0 < len(value) <= MAX_TOKEN_CHARS:
        return value
    return None


# Raw-client helpers the mount uses that issue their own hosted requests.
HELPERS = frozenset(
    {"server_finalization", "status_wait", "pages", "mutate", "document_mutation"}
)


class _HelperView:
    """The raw client as a helper sees it, with requests sent by the mount."""

    def __init__(self, bound):
        object.__setattr__(self, "_bound", bound)

    def __getattr__(self, name):
        return getattr(self._bound._api, name)

    def __setattr__(self, name, value):
        setattr(self._bound._api, name, value)

    def request(self, method, path, *args, **kwargs):
        bound = self._bound
        return bound._request(method, path, args, kwargs, fence=False)


class LeaseBoundAPI:
    """Fence every hosted request without waiting for a renewal transport."""

    def __init__(self, api, lease):
        self._api = api
        self._lease = lease

    def __getattr__(self, name):
        helper = getattr(type(self._api), name, None) if name in HELPERS else None
        if callable(helper):
            # The helper's own requests go out through this mount, with its
            # token. They keep main's unfenced deadlines.
            return types.MethodType(helper, _HelperView(self))
        return getattr(self._api, name)

    def _send(self, lease, method, path, args, kwargs, *, fence=True):
        kwargs = dict(kwargs)
        if fence and lease is not None and path != lease.path:
            deadline = lease.request_deadline()
            supplied = kwargs.get("deadline")
            kwargs["deadline"] = min(
                supplied if supplied is not None else float("inf"), deadline
            )
        token = lease.mount_token if lease is not None else None
        if token is not None and not kwargs.get("external"):
            kwargs["headers"] = {**(kwargs.get("headers") or {}), TOKEN_HEADER: token}
        return self._api.request(method, path, *args, **kwargs)

    def request(self, method, path, *args, **kwargs):
        return self._request(method, path, args, kwargs)

    def read_current(self, path, *, deadline):
        """A bounded observation with the current permission and no inline renewal."""
        return self._send(self._lease(), "GET", path, (), {"deadline": deadline, "attempts": 1})

    def _request(self, method, path, args, kwargs, *, fence=True):
        lease = self._lease()
        started = lease.clock() if lease is not None else None
        try:
            return self._send(lease, method, path, args, kwargs, fence=fence)
        except CLIError as error:
            if (
                lease is None
                or path == lease.path
                or kwargs.get("external")
                or error.error.get("code") != "mount_lease_expired"
            ):
                raise
        # The drive no longer accepts this mount's permission: renew once now
        # and repeat the request once. A second refusal ends the mount.
        lease.refresh(since=started)
        try:
            return self._send(lease, method, path, args, kwargs, fence=fence)
        except CLIError as error:
            if error.error.get("code") != "mount_lease_expired":
                raise
            lost = MountLeaseLost(stop_message(ENDED_BY_DRIVE), reason=ENDED_BY_DRIVE)
            lease._lose(lost)
            raise lost from None


class MountLease:
    def __init__(
        self,
        drive,
        call,
        on_lost,
        *,
        clock=time.monotonic,
        wall=time.time,
        on_permission=None,
    ):
        self.path = f"/v1/drives/{drive}/mount-lease"
        self.call = call
        self.on_lost = on_lost
        self.on_permission = on_permission
        self.permission_sequence = 0
        self.clock, self.wall = clock, wall
        self.lease_id = str(uuid.uuid4())
        self.issued_at_ms = int(wall() * 1000)
        self.deadline = None
        self.wall_deadline = None
        self.wall_started = None
        self.next_due = 0.0
        self.required = False
        self.lost = None
        self.stop = threading.Event()
        self.thread = None
        self.watchdog_thread = None
        # State locking never includes transport, helper control or callbacks.
        self.lock = threading.RLock()
        self.request_lock = threading.Lock()
        self.closed = False
        self.notified = False
        self.pending_acquire = None
        self.mount_token = None
        # Monotonic start of the last request that renewed the permission.
        self.renewed_at = None

    def _error_locked(self):
        if self.lost is not None:
            return self.lost
        if self.closed or self.deadline is None:
            return MountLeaseLost()
        if self.wall() < self.wall_started:
            return MountLeaseLost(reason=UNVERIFIED)
        if self.wall() >= self.wall_deadline or self.clock() >= self.deadline:
            return MountLeaseLost()
        return None

    def _lose(self, error):
        with self.lock:
            if self.lost is None:
                self.lost = error
            self.mount_token = None
            notify = not self.notified and not self.closed
            self.notified = True
            self.stop.set()
        if notify:
            # This callback directly stops the helper. It does not wait for the
            # synchronization thread or the outstanding renewal request.
            self.on_lost()

    def require_live(self):
        with self.lock:
            error = self._error_locked()
        if error is not None:
            self._lose(error)
            raise error

    def request_deadline(self):
        with self.lock:
            error = self._error_locked()
            if error is None:
                return min(
                    self.deadline, self.clock() + self.wall_deadline - self.wall()
                )
        self._lose(error)
        raise error

    def check_expiry(self):
        """Independent watchdog tick. An in-flight request holds no state lock."""
        with self.lock:
            # Before initial acquisition there is no serving helper to fence.
            if self.deadline is None or self.closed:
                return
            error = self._error_locked()
        if error is not None:
            self._lose(error)

    def _request(self, operation, *, initial=False):
        with self.lock:
            if operation != "release":
                if self.closed or self.lost is not None:
                    raise self.lost or MountLeaseLost()
                if not initial or self.deadline is not None:
                    error = self._error_locked()
                    if error is not None:
                        raise error
                if operation == "acquire" and self.pending_acquire is None:
                    if not initial:
                        self.lease_id = str(uuid.uuid4())
                        self.issued_at_ms = int(self.wall() * 1000)
                    self.pending_acquire = (self.lease_id, self.issued_at_ms)
            began, began_wall = self.clock(), self.wall()
            deadline = began + 10.0
            if operation != "release" and self.deadline is not None:
                deadline = min(deadline, self.deadline)
            body = {
                "operation": operation,
                "lease_id": self.lease_id,
                "issued_at_ms": self.issued_at_ms,
            }
        # A transport may ignore its timeout. The watchdog and request guards
        # remain able to latch expiry while this call is blocked.
        result = self.call(
            "POST",
            self.path,
            body,
            idempotent=True,
            attempts=1,
            deadline=deadline,
            timeout=10,
        )[0]
        if operation == "release":
            with self.lock:
                self.mount_token = None
            return
        with self.lock:
            # Recheck the old permission before installing the new one. A late
            # success cannot revive a fenced or closed supervisor.
            if self.closed or self.lost is not None:
                raise self.lost or MountLeaseLost(reason=UNVERIFIED)
            if not initial or self.deadline is not None:
                error = self._error_locked()
                if error is not None:
                    raise error
            if self.clock() >= deadline or self.wall() >= began_wall + deadline - began:
                raise CLIError(
                    "timeout",
                    "The mount policy response arrived after its request deadline.",
                )
            if not isinstance(result, dict):
                raise MountLeaseLost(
                    "The service returned an invalid mount lease. Local changes are kept.",
                    reason=INVALID_RESPONSE,
                )
            status = result.get("status")
            ttl = result.get("expires_in_ms")
            if status == "not_required":
                if self.required:
                    raise MountLeaseLost(
                        "The mount policy changed. Local changes are kept. Mount the folder again.",
                        reason=POLICY_CHANGED,
                    )
                renew = result.get("recheck_after_ms")
                if type(renew) is not int or not 5_000 <= renew <= 60_000:
                    raise MountLeaseLost(
                        "The service returned an invalid mount policy. Local changes are kept.",
                        reason=INVALID_RESPONSE,
                    )
            elif status == "granted":
                renew = result.get("renew_after_ms")
                if (
                    result.get("lease_id") != body["lease_id"]
                    or type(renew) is not int
                    or not 1_000 <= renew <= (ttl if type(ttl) is int else 0) // 3
                ):
                    raise MountLeaseLost(
                        "The service returned an invalid mount lease. Local changes are kept.",
                        reason=INVALID_RESPONSE,
                    )
            else:
                if status == "limit_reached":
                    raise MountLeaseLost(
                        "The plan's simultaneous mount limit is reached. Unmount another folder and try again. Local changes are kept.",
                        reason=MOUNT_LIMIT,
                    )
                if status == "recovering":
                    raise MountLeaseLost(
                        "Mount slots are recovering. Try again shortly. Local changes are kept.",
                        reason=RECOVERING,
                    )
                raise MountLeaseLost(reason=INVALID_RESPONSE)
            if type(ttl) is not int or not 30_000 <= ttl <= MAX_TTL_MS:
                raise MountLeaseLost(
                    "The service returned an invalid mount permission. Local changes are kept.",
                    reason=INVALID_RESPONSE,
                )
            new_deadline = began + ttl / 1000 - SAFETY_SECONDS
            new_wall_deadline = began_wall + ttl / 1000 - SAFETY_SECONDS
            if (
                renew / 1000 >= new_deadline - began
                or self.clock() >= new_deadline
                or self.wall() >= new_wall_deadline
                or self.wall() < began_wall
            ):
                raise MountLeaseLost(reason=INVALID_RESPONSE)
            self.pending_acquire = None
            self.permission_sequence += 1
            if self.permission_sequence > 2**63 - 1:
                raise MountLeaseLost(reason=UNVERIFIED)
            self.required = status == "granted"
            self.deadline, self.wall_deadline = new_deadline, new_wall_deadline
            self.wall_started = began_wall
            self.next_due = began + renew / 1000
            self.mount_token = _token(result.get("mount_token"))
            self.renewed_at = began
        if self.on_permission is not None:
            self.on_permission(self.permission_snapshot())

    def invalidate(self):
        self._lose(MountLeaseLost())

    def permission_snapshot(self):
        with self.lock:
            error = self._error_locked()
            if error is None:
                remaining = int(
                    min(self.deadline - self.clock(), self.wall_deadline - self.wall())
                    * 1000
                )
                if remaining > 0:
                    return {
                        "sequence": self.permission_sequence,
                        "not_after_unix_ms": int(self.wall_deadline * 1000),
                        "remaining_ms": remaining,
                    }
                error = MountLeaseLost()
        self._lose(error)
        raise error

    def acquire(self):
        with self.request_lock:
            try:
                self._request("acquire", initial=True)
            except MountLeaseLost as error:
                self._lose(error)
                raise

    def start(self):
        self.acquire()
        self.watchdog_thread = threading.Thread(
            target=self._watchdog, name="mount-lease-watchdog", daemon=True
        )
        self.thread = threading.Thread(
            target=self._run, name="mount-lease", daemon=True
        )
        self.watchdog_thread.start()
        self.thread.start()

    def step(self):
        """One renewal attempt. Transport serialization never blocks expiry."""
        if not self.request_lock.acquire(blocking=False):
            self.check_expiry()
            return
        try:
            self.require_live()
            with self.lock:
                if self.clock() < self.next_due:
                    return
                operation = "renew" if self.required else "acquire"
            self._request(operation)
        except MountLeaseLost as error:
            self._lose(error)
        except (CLIError, OSError) as error:
            if isinstance(error, CLIError) and error.error.get("code") in CODE_REASONS:
                reason = CODE_REASONS[error.error.get("code")]
                self._lose(MountLeaseLost(stop_message(reason), reason=reason))
            else:
                with self.lock:
                    self.next_due = self.clock() + 2
                self.check_expiry()
        except Exception:
            self._lose(
                MountLeaseLost(
                    "The mount lease could not be verified. Local changes are kept.",
                    reason=UNVERIFIED,
                )
            )
        finally:
            self.request_lock.release()

    def refresh(self, since=None):
        """One immediate renewal (or acquire) after the drive refused this
        mount's permission. A transient failure is retried like the renewal
        loop (every 2 s, at most REFRESH_ATTEMPTS attempts); a known refusal or
        the last failure ends the mount."""
        # Longer than the worst case of a concurrent refresh holding the lock
        # (REFRESH_ATTEMPTS request deadlines plus the waits between them).
        if not self.request_lock.acquire(timeout=REFRESH_LOCK_SECONDS):
            error = MountLeaseLost(stop_message(ENDED_BY_DRIVE), reason=ENDED_BY_DRIVE)
            self._lose(error)
            raise error
        try:
            with self.lock:
                renewed = (since is not None and self.renewed_at is not None
                           and self.renewed_at > since and self.lost is None)
            if renewed:
                # Another request already renewed after this one was refused.
                return
            for attempt in range(REFRESH_ATTEMPTS):
                try:
                    self.require_live()
                    with self.lock:
                        operation = "renew" if self.required else "acquire"
                    self._request(operation)
                    return
                except MountLeaseLost as error:
                    self._lose(error)
                    raise
                except (CLIError, OSError) as error:
                    code = error.error.get("code") if isinstance(error, CLIError) else None
                    known = code in CODE_REASONS
                    if not known and attempt + 1 < REFRESH_ATTEMPTS and not self.stop.wait(2):
                        continue
                    api = isinstance(error, CLIError) and error.error.get("kind") == "api"
                    reason = CODE_REASONS.get(code, ENDED_BY_DRIVE if api else UNREACHABLE)
                    lost = MountLeaseLost(stop_message(reason), reason=reason)
                    self._lose(lost)
                    raise lost from None
        finally:
            self.request_lock.release()

    def _run(self):
        while not self.stop.wait(0.5):
            self.step()

    def _watchdog(self):
        while not self.stop.wait(WATCHDOG_SECONDS):
            self.check_expiry()

    def close(self, *, unmounted):
        with self.lock:
            self.closed = True
            self.stop.set()
        # A blocked renewal is abandoned. It cannot reacquire a permission or
        # hold shutdown waiting for its transport lock.
        for thread in (self.watchdog_thread, self.thread):
            if thread is not None and thread is not threading.current_thread():
                thread.join(timeout=0.2)
        if (
            not unmounted
            or not self.required
            or not self.request_lock.acquire(blocking=False)
        ):
            return
        try:
            self._request("release")
        except (CLIError, OSError):
            pass
        finally:
            self.request_lock.release()


class NativePermissionPipe:
    """An owned, nonblocking stdin writer for one native helper incarnation."""

    def __init__(self, stream, identity):
        self.stream, self.identity = stream, identity
        self.lock = threading.Lock()
        self.closed = False
        os.set_blocking(stream.fileno(), False)
        self.atomic_bytes = os.fpathconf(stream.fileno(), "PC_PIPE_BUF")

    def send(self, snapshot):
        line = (
            json.dumps({"id": self.identity, **snapshot}, separators=(",", ":")) + "\n"
        ).encode()
        if len(line) > min(512, self.atomic_bytes):
            raise MountLeaseLost(
                "The native mount permission is invalid. Local changes are kept.",
                reason=HELPER_PERMISSION,
            )
        with self.lock:
            if self.closed:
                raise MountLeaseLost(reason=HELPER_PERMISSION)
            try:
                written = os.write(self.stream.fileno(), line)
            except OSError as error:
                raise MountLeaseLost(
                    "The mount helper could not renew its permission. Local changes are kept.",
                    reason=HELPER_PERMISSION,
                ) from error
            if written != len(line):
                raise MountLeaseLost(
                    "The mount helper did not receive its permission. Local changes are kept.",
                    reason=HELPER_PERMISSION,
                )

    def close(self):
        with self.lock:
            if not self.closed:
                self.closed = True
                self.stream.close()
