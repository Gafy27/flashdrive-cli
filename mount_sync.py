"""Writes in a mount reach the drive.

The helper (wd-fs) keeps what this machine wrote in its write layer and
its changes log; it says when something changed, and on request gives a
``view``: every file with its source (``v:<document>:<revision>`` or
``new``) and, for changed files, its layer. A pass diffs that view against
the supervisor's model of the drive (the tree it lists and follows), netted
by path. An editor's save that replaces an inode without retaining its edit
base preserves a conflict copy rather than inferring that base from the model:

- a changed file of a ``file``-format document: one ``PATCH .../source``
  of the current bytes of the changed range (at most 64 MiB, gaps filled
  with the current bytes), against the revision the drive has; text
  formats and larger ranges: one replacement upload of the whole file;
- a new file at a path where a document no file shows any more: a
  conflict copy of the draft; elsewhere: a new upload;
- a file shown at another path (no move route exists yet): an upload at the
  new place and a delete of the old document;
- a document no file shows: held until the helper can supply the original
  deletion revision; a count confirmation cannot establish that revision;
- folders: made; rename and removal wait for original namespace fences.

Each change is told back to the helper (``committed``), which drops the
layer if nothing was written since. A file written again while its commit
was on the way keeps its layer over the old version: ``aliases.json``
records that the new revision equals the old one wherever the layer does
not cover, so blocks of the old one are read from the new one, and
``commits.json`` the data-log length already sent, so the next PATCH sends
only what was written after. A 412 means someone else changed the file:
the local bytes become a conflict copy beside it, named
``name (conflict <time> <agent>).ext``.
"""

from __future__ import annotations

import concurrent.futures
import contextlib
import hashlib
import json
import os
import random
import re
import secrets
from .server_finalization import (
    Finalization, FinalizationInvalid, FinalizationPaused, FinalizationPending,
    Submitted, document_snapshot, parse_finalization, poll_finalization,
)
import stat
import sys
import threading
import time
import uuid
from pathlib import Path
from types import SimpleNamespace

from .config import fsync_dir
from .errors import CLIError
from .mount_exclusions import always_local
from .text_versions import MERGE_MAX_BYTES, as_text, merge3, mergeable
from .multipart import MULTIPART_THRESHOLD, transfer as transfer_multipart
from . import recovery_names as rn
from . import mount_status
from ._time_scale import scaled
from .uploads import MAX_BATCH_BYTES, PACK_CONTENT_TYPE, PACK_MANIFEST_BYTES, PACK_MAX_FILES, encoded

MIB = 1024 * 1024
PATCH_MAX = 64 * MIB
# Quiet time before a file is committed: each commit stores a whole new
# version, and a text format is extracted and indexed again.
QUIET = 2.0
MAX_BATCH_DELAY = 5.0
QUIET_LARGE = 30.0
QUIET_TEXT = 30.0
LIVE_QUIET = 1.0
LIVE_SECONDS = 30 * 60
LIVE_BYTES = 64 * 1024
LARGE = 64 * MIB
TEXT_FORMATS = {"pdf", "docx", "txt", "md"}
UPLOAD_AUTH_PAUSES = {"invalid_credentials", "invalid_identity", "upload_authorization_revoked", "session_expired"}
PAUSED_UPLOAD_RETRY_MAX = 45.0
DELETE_HOLD = 20
# Refusals for a limit: tried again after a wait, not on every pass. Storage
# and drive size wait LIMIT_WAIT; the upload queue says when (upload_limit's
# retry_after_seconds, else QUEUE_WAIT).
LIMIT_CODES = {"storage_capacity_exceeded", "drive_limit_exceeded", "upload_limit"}
LIMIT_WAIT = scaled(300.0)
QUEUE_WAIT = scaled(15.0)
# Storage that is paused for billing waits like a full drive; a refusal of
# write access waits PERMISSION_WAIT. Each holds only its own file.
PAYMENT_CODES = {"storage_entitlement_required", "workspace_storage_restricted", "workspace_storage_grace",
                 "workspace_storage_insufficient_credits"}
PERMISSION_CODES = {"forbidden", "fair_use_limit_reached"}
PERMISSION_WAIT = scaled(600.0)
# Refusals of the file itself that only the user can end: like a full drive, the file stays on this machine, is tried
# again after LIMIT_WAIT, and its notice says what to do. A file already
# larger than the drive's limit for one file is not sent at all.
REFUSED_CODES = {"file_too_large", "invalid_filename"}
WAIT_CODES = LIMIT_CODES | PAYMENT_CODES | PERMISSION_CODES | REFUSED_CODES
# Any other failure: the file waits BACKOFF_BASE, doubling up to BACKOFF_MAX.
BACKOFF_BASE = scaled(2.0)
BACKOFF_MAX = scaled(300.0)


def backoff_wait(count: int) -> float:
    """The wait after the count-th failure in a row: BACKOFF_BASE doubling
    up to BACKOFF_MAX, spread by a fifth either way. Content commits and held
    namespace records (NamespaceRecovery.protect) share it."""
    return min(BACKOFF_MAX, BACKOFF_BASE * 2 ** (count - 1)) * random.uniform(0.8, 1.2)


def monotonic() -> float:
    return time.monotonic()


# Failures that are the mount's, not a file's: it pauses as a whole.
PAUSE_CODES = {
    "transport_error": "offline", "timeout": "offline",
    "client_upgrade_required": "upgrade_required", "api_version_retired": "upgrade_required",
    "invalid_credentials": "signed_out", "unauthorized": "signed_out", "login_required": "signed_out",
}


# The service's refusals of a .git path and of a .env file.
LOCAL_ONLY_CODES = {"git_data_stays_local", "env_file_stays_local"}
# A file whose content keeps failing for one of these reasons, on the same
# generation, RESCUE_AFTER times in a row, with no original operation of its
# own still unreconciled, is saved as a conflict copy instead.
RESCUE_CODES = {"stale_version", "mutation_base_unavailable", "source_unavailable"}
RESCUE_AFTER = 3
# A file held by its namespace records for one of these reasons, with an
# edit in it, has that content saved as a copy once it has been held
# RESCUE_AFTER passes and at least HELD_AFTER seconds on the same draft.
HELD_CODES = {"stale_version", "namespace_original_observation_unavailable"}
HELD_AFTER = scaled(60.0)
# The service's definitive refusals of a name: the copy takes the next one.
NAME_TAKEN_CODES = {"duplicate_name", "name_taken"}
# Terminal rules for queued changes. A saved
# attempt whose outcome the drive neither confirms nor definitively refuses
# is replayed under its own key; only once it has been tried RESCUE_AFTER
# times AND HELD_AFTER seconds have passed since the first unknown answer is
# it ended: content goes under ``orphaned_files`` as a potential duplicate
# (or, when its folder is gone and cannot be made again, as orphaned), and a
# delete or rename is discarded (settled as not applied). A timeout or a
# 5xx alone never ends anything before that.
TERMINAL_KINDS = ("potential_duplicate", "orphaned")
UNKNOWN_CODES = {"not_found", "upload_sealed", "idempotency_conflict", "timeout", "commit_receipt_pending",
                 "namespace_receipt_pending", "internal_error", "service_unavailable", "temporarily_unavailable"}
# A pinned folder refused (404 folder_not_found) this many times, the
# folder planned again after each: the content is orphaned.
FOLDER_REPLANS = RESCUE_AFTER
# The stated bound, with the drive reachable and outside waits only the
# user or the account can end (a removal awaiting confirmation, no storage
# left, billing, no write access, an older helper). An unknown outcome is
# ended at the first retry once RESCUE_AFTER tries and HELD_AFTER seconds
# are behind it; a retry waits at most BACKOFF_MAX spread by a fifth. The
# fallback upload is itself a saved attempt on the same backoff, so it lands
# within one more wait (plus the upload queue's), and its release within
# one more:
#   decide  <= HELD_AFTER + 1.2 * BACKOFF_MAX       (420 s)
#   land    <= 1.2 * BACKOFF_MAX + QUEUE_WAIT        (375 s)
#   settle  <= 1.2 * BACKOFF_MAX                     (360 s)
# A pinned folder planned again first adds FOLDER_REPLANS waits (1080 s).
# A refusal answering a retry (unknown_after) is one more unknown answer, so
# it ends within the same decide step and is never planned again first.
TERMINAL_BOUND = (HELD_AFTER + 1.2 * BACKOFF_MAX + (1.2 * BACKOFF_MAX + QUEUE_WAIT) + 1.2 * BACKOFF_MAX
                  + FOLDER_REPLANS * 1.2 * BACKOFF_MAX)


def outcome_unknown(error) -> bool:
    """Whether a failure leaves the request's outcome unknown: no receipt
    yet, the key or upload no longer known, a sealed upload after a lost
    reply, a timeout or a server error. Offline (the mount pauses), limits,
    billing, permission and definitive refusals are not unknowns."""
    if isinstance(error, Pending):
        return True
    if not isinstance(error, CLIError) or pause_reason(error):
        return False
    code, status = error.error.get("code"), error.error.get("status")
    if code in WAIT_CODES | NAME_TAKEN_CODES | LOCAL_ONLY_CODES:
        return False
    if code in {"stale_version", "folder_not_found"} and status in {404, 412}:
        return False
    return code in UNKNOWN_CODES or (type(status) is int and status >= 500)


# A stale_version or folder_not_found answer to a retry does not establish
# the earlier request's outcome. Each saved attempt carries a durable sent
# mark, written before its first request goes out.
RETRY_UNKNOWN_CODES = {"stale_version", "folder_not_found"}


def unknown_after(error, retry) -> bool:
    """outcome_unknown, also for a refusal that answers a retry (``retry``:
    the attempt was sent before), which proves nothing about that send."""
    return outcome_unknown(error) or bool(
        retry and isinstance(error, CLIError) and error.error.get("code") in RETRY_UNKNOWN_CODES)


# Answers a caller routes to an end of its own: a refusal for the revision
# or a missing base (escalate: a conflict copy), a name taken (the next
# name), Git data, a pinned folder gone (planned again), a route not there
# (the whole file instead), and the client's own holds that carry a notice.
ROUTED_CODES = RESCUE_CODES | NAME_TAKEN_CODES | LOCAL_ONLY_CODES | {
    "folder_not_found", "method_not_allowed", "not_implemented", "conflict_copy_pending",
    "conflict_copy_unexpected_document", "namespace_recovery_unavailable"}


def unlisted(error) -> bool:
    """General rule (4): an answer to a content upload that no rule here
    names (a code nobody listed, any other 4xx) has no silent default. It is
    counted as an unknown outcome, so the bound ends it under
    ``orphaned_files``; a refusal of that copy itself holds the file with a
    notice. Never a pause, a wait the user ends, or an unknown already."""
    return (isinstance(error, CLIError) and not isinstance(error, (UploadFailed, UploadExpired))
            and pause_reason(error, file=True) is None and not outcome_unknown(error)
            and error.error.get("code") not in WAIT_CODES | ROUTED_CODES)


def pause_reason(e, file=False) -> str | None:
    """Why a failure pauses the whole mount (offline, upgrade_required,
    signed_out), or None when it is the file's own. A file's request that
    ran out of time (``file``) is its own: a large upload can, online."""
    if not isinstance(e, CLIError) or (file and e.error.get("code") == "timeout"):
        return None
    return PAUSE_CODES.get(str(e.error.get("code")))


def receipt_throttle_delay(error):
    details = error.error.get("details")
    delay = details.get("retry_after_seconds") if isinstance(details, dict) else None
    return min(delay, LIMIT_WAIT) if type(delay) in (int, float) and delay > 0 else QUEUE_WAIT


class MountViewChanged(Exception):
    """A packed transfer completed while a directory observation advanced the model."""


class MountPaused(Exception):
    """A pass stopped because the mount cannot reach the drive as it is."""

    def __init__(self, reason: str, error: Exception):
        super().__init__(reason)
        self.reason, self.error = reason, error
# New files uploaded at once in a pass: each upload waits mostly on
# round trips and the service's acceptance, not on bandwidth.
UPLOAD_WORKERS = 8
# A pass returns to the supervisor between batches, including during flush.
CREATE_BATCH = 32
CREATE_BATCH_SECONDS = 60.0
# Let file uploads, feed updates and status run between folder groups.
FOLDER_BATCH = 4
SOURCE = re.compile(r"v:([0-9a-f-]{36}):([1-9][0-9]{0,18})")
OBSERVED_SCHEMA = "flashdrive-mount-observed-revisions.v1"


def revision_token(value) -> str | None:
    return value if isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,18}", value) and int(value) <= 2**63 - 1 else None


def parse_source(s):
    m = SOURCE.fullmatch(s or "")
    return (m[1], m[2]) if m else None


def fmt_of(name: str) -> str:
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    return ext if ext in TEXT_FORMATS else "file"


# Exit code of push and mounts while a conflict waits to be merged: the one
# the registry gives the `conflict` error type, so 6 always means a conflict.
CONFLICT_EXIT = 6


def looks_binary(sample: bytes) -> bool:
    """Whether a file's first bytes are not text (a NUL, or not UTF-8)."""
    if b"\0" in sample:
        return True
    try:
        sample.decode("utf-8")
    except UnicodeDecodeError as e:
        # A character cut at the end of the sample is still text.
        return e.start < len(sample) - 3
    return False


def conflict_entry(path: str, copy: str | None, base, remote, finish: str, document=None,
                   binary=False) -> dict:
    """What a conflict needs from whoever resolves it (an agent, usually):
    both versions and the steps that keep both changes. A binary or media
    file is not merged: the user chooses."""
    if copy is None:
        steps = [
            f"Your copy of {path} is kept on this machine only: the version it was based on "
            f"(revision {base}) is gone from the drive.",
            f"Save your changes under another name next to it, then merge them into {path} (revision {remote}).",
        ]
    elif binary:
        steps = [
            f"Both versions are kept: {path} is the drive's latest (revision {remote}), {copy} is yours "
            f"(made from revision {base}).",
            "This is not a text file, so do not merge it. Tell the user both versions are kept and offer to "
            "keep yours as a copy under a clear name, or to drop one. Change neither without the user's yes.",
            f"Then rename or delete {copy} as the user chose.",
        ]
    else:
        steps = [
            f"Read {path}: the drive's latest version (revision {remote}).",
            f"Read {copy}: your changes, made from revision {base}.",
            f"Merge your changes into {path} and save it there.",
            f"Delete {copy}.",
        ]
    return {
        "path": path, "document": document, "base_revision": base, "remote_revision": remote,
        "conflict_copy": copy, "binary": binary,
        "next_steps": [*steps, finish,
                       "Ask a person only if the two changes contradict and cannot both be kept."],
    }


TEXT_NAMES = re.compile(r"\.(txt|md|markdown|csv|tsv|json|jsonl|ya?ml|toml|ini|cfg|xml|html?|css|js|ts|tsx|jsx|py|rs|go|"
                        r"java|kt|c|h|cc|cpp|hpp|cs|rb|php|sh|sql|r|swift|lua|tex|rst|log|env\.example)$", re.I)


def is_text_name(path: str) -> bool:
    """A guess from the name, when the bytes cannot be read."""
    return bool(TEXT_NAMES.search(path))


def free_copy_name(path: str, shown: set, time_part: str, agent: str) -> str:
    """The conflict copy's name beside ``path``: the first recovery name
    (clash counter 1, 2, ...) for ``time_part`` and ``agent`` that no shown
    file or folder has, as the helper numbers it. Every name has one: an
    extension too long for the marker is treated as no extension."""
    parent, _, name = path.rpartition("/")
    try:
        return rn.free_name(name, "conflict", time_part, agent, lambda c: f"{parent}/{c}" in shown)
    except FileExistsError:
        return rn.recovery_name(name, "conflict", time_part, agent)


def parent_of(path: str) -> str:
    return path.rsplit("/", 1)[0] or "/"


def key_for(*parts) -> str:
    """An idempotency key from the request's content, the same after a
    restart, so a retried edit replays instead of meeting a false 412."""
    return "mnt-" + hashlib.sha256(json.dumps(parts).encode()).hexdigest()[:40]


def document_row(request, drive, counter, doc: str) -> dict | None:
    counter.add("document")
    try:
        return request("GET", f"/v1/drives/{drive}/documents/{doc}")[0]
    except CLIError as e:
        if e.error.get("code") == "not_found":
            return None
        raise


def write_synced(path: Path, data: bytes) -> None:
    """Whole or not at all, and on disk: a temporary file synced and renamed,
    then the folder synced so the new name itself survives a crash."""
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex[:8]}")
    with open(tmp, "wb") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
    os.replace(tmp, path)
    fsync_dir(path.parent)


class Pending(Exception):
    """An upload the service has not accepted yet (text formats are
    accepted after extraction): its id, to look at again later."""

    def __init__(self, upload_id: str, retry_after: float | None = None):
        super().__init__(upload_id)
        self.upload_id = upload_id
        self.retry_after = retry_after


UPLOAD_NAMESPACE = uuid.UUID("6c0f9a52-3f5e-4b7a-9d1e-2b8c4a7e5f10")
UPLOAD_ID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")


class UploadFailed(CLIError):
    """The service refused an upload's bytes for good."""


class UploadExpired(CLIError):
    """The service proves the upload expired without accepting its bytes."""


class UploadPaused(CLIError):
    """The server retained the upload and is waiting for fresh authority."""


def committed_revisions(receipt) -> tuple[str, str] | None:
    """Proven document and byte identities, never inferred from a later head."""
    revisions = (receipt.get("committed_revision"), receipt.get("committed_content_revision"))
    if all(isinstance(revision, str) and re.fullmatch(r"[1-9][0-9]*", revision) for revision in revisions):
        return revisions
    return None


def receipt_matches_row(revisions, row) -> bool:
    return bool(row and str(row.get("latest_revision")) == revisions[0]
                and str(row.get("content_revision") or row.get("latest_revision")) == revisions[1])


def upload_status(request, drive, counter, upload_id: str, wait: float, *, created=None,
                  expected: Submitted | None = None, first_status=None, resume_key=None,
                  remember_paused=None, deadline=None) -> dict | Finalization:
    """The row at an upload's proven commit. Unknown or superseded commits
    remain Pending so local bytes and the original operation are retained.
    ``created``: a new document's own fields as this machine sent them; a
    document someone changed since is then described by the receipt's
    revisions and these fields, never by its later head."""
    base = f"/v1/drives/{drive}/uploads/{upload_id}"
    poll_until = time.monotonic() + wait
    if deadline is not None:
        poll_until = min(poll_until, deadline)
    if expected is not None:
        resumed = False

        def read():
            nonlocal first_status, resumed
            if first_status is not None:
                status, first_status = first_status, None
            else:
                counter.add("upload_status")
                status = request("GET", base)[0]
            if (isinstance(status, dict) and status.get("id") == upload_id
                    and status.get("upload_closed") is True and status.get("state") in ("expired", "cancelled")):
                code = "upload_expired" if status["state"] == "expired" else "upload_cancelled"
                raise UploadFailed(code, "The upload was closed; local changes are kept")
            if (resume_key is not None and not resumed and isinstance(status, dict)
                    and status.get("state") == "paused" and isinstance(status.get("error_code"), str)
                    and status["error_code"] in UPLOAD_AUTH_PAUSES):
                # Prove this is the original staged operation before refreshing its authority.
                parse_finalization(status, expected, upload_id=upload_id)
                if remember_paused is not None and not remember_paused(upload_id):
                    return status
                resumed = True
                request("POST", base + "/complete", {}, key=resume_key + "-k")
                return read()
            return status

        try:
            result = poll_finalization(read, expected, upload_id, deadline=poll_until)
        except FinalizationPaused as error:
            raise UploadPaused(error.result.error_code or "forbidden", error.result.error_message or
                               "The upload is retained and waiting for write access", kind="api") from None
        except FinalizationPending as error:
            raise Pending(upload_id, error.retry_after) from None
        except FinalizationInvalid:
            raise CLIError("invalid_response", "The upload result could not be verified; local changes are kept") from None
        if result.state == "failed":
            raise UploadFailed(result.error_code or "upload_failed", result.error_message or "The upload failed")
        return result
    delay = 0.5
    while True:
        counter.add("upload_status")
        status = request("GET", base)[0]
        state = status.get("state")
        if isinstance(status.get("finalization"), dict):
            # A historical intent without its submitted fingerprint cannot
            # reinterpret a server merge as an exact-byte legacy commit.
            raise Pending(upload_id)
        if state in {"failed", "expired"}:
            # Failed: the service refused these bytes for good (a file it
            # cannot read). Expired: they never arrived; sending again helps.
            raise (UploadFailed if state == "failed" else UploadExpired)(
                str(status.get("error_code") or "upload_failed"),
                str(status.get("error_message") or "the upload failed"))
        # Completion answers queued; acceptance follows (after extraction for
        # text formats). An upload whose document already exists has landed:
        # its text may still be on the way, which does not hold up its bytes.
        if status.get("document_id") and state in {"accepted", "queued", "running"}:
            revisions = committed_revisions(status)
            if revisions is None:
                raise Pending(upload_id)
            row = document_row(request, drive, counter, status["document_id"])
            if (created is not None and row and revision_token(str(row.get("latest_revision")))
                    and int(row["latest_revision"]) > int(revisions[0])):
                # Our create landed and another writer changed it since: the
                # receipt proves what we made (the later head is theirs).
                return {**row, **created, "latest_revision": revisions[0], "content_revision": revisions[1],
                        "mount_operation": f"upload:{upload_id}"}
            if not receipt_matches_row(revisions, row):
                # A current document lookup cannot prove an older commit's
                # content or metadata. Reconcile it without claiming its head.
                raise Pending(upload_id)
            return {**row, "mount_operation": f"upload:{upload_id}"}
        if time.monotonic() + delay > poll_until:
            raise Pending(upload_id)
        time.sleep(delay)
        delay = min(delay * 2, 5.0)


def create_upload_body(key, sha, size, name, folder, metadata=None):
    return {
        "external_id": str(uuid.uuid5(UPLOAD_NAMESPACE, key)),
        "filename": name,
        "format": fmt_of(name),
        "size_bytes": size,
        "sha256": sha,
        "folder_id": folder,
        "metadata": metadata or {},
    }


def read_packed_snapshot(path, size, sha):
    if type(size) is not int or not 0 <= size <= MAX_BATCH_BYTES:
        raise OSError("The frozen upload exceeds the packed upload limit.")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError("The frozen upload is not a regular file.")
        data = stream.read(size + 1)
    if len(data) != size or hashlib.sha256(data).hexdigest() != sha:
        raise OSError("The frozen upload no longer matches its saved snapshot.")
    return data


def upload_file(request, drive, counter, local: Path, sha: str, size: int, name: str, folder, replace=None,
                *, node=None, metadata=None, wait: float = 120.0, server_protocol=False,
                base_content_revision: str | None = None, merge_base_upload_id: str | None = None,
                replay_key: str | None = None, known_upload: str | None = None,
                remember_upload=None, merge_base_replay_key: str | None = None,
                packed_replay=False, remember_paused=None, deadline=None) -> dict | Finalization:
    """One file through the upload routes (a replacement of ``replace`` =
    (document, revision, external id) when given); the document row once
    accepted, or Pending. The body is the same on every retry of the same
    content at the same place (its external id derives from the key), so a
    retry replays instead of meeting idempotency_conflict. ``request`` is
    ``API.request`` (or a wrapper of it)."""
    def stage_deadline(seconds):
        stage = time.monotonic() + seconds
        return stage if deadline is None else min(stage, deadline)

    key = mount_upload_key(drive, replace, sha, size, name, folder, node, replay_key)
    body = create_upload_body(key, sha, size, name, folder, metadata)
    if replay_key is not None:
        body["mount_replay_key"] = replay_key
        if known_upload is not None:
            body["mount_replay_upload_id"] = known_upload
    if replace:
        body.update(document_id=replace[0], expected_revision=replace[1])
        if server_protocol:
            body["base_content_revision"] = base_content_revision or replace[1]
            if merge_base_upload_id:
                body["merge_base_upload_id"] = merge_base_upload_id
                if merge_base_replay_key:
                    body["mount_replay_base_key"] = merge_base_replay_key
        if replace[2]:
            body["external_id"] = replace[2]
    counter.add("upload", 4)
    up = request("POST", f"/v1/drives/{drive}/uploads", body, key=key)[0]
    if remember_upload is not None:
        upload_id = up.get("id")
        if (not isinstance(upload_id, str)
                or not UPLOAD_ID.fullmatch(upload_id)
                or (known_upload is not None and upload_id != known_upload)):
            raise CLIError("invalid_response", "The upload identity could not be verified; local changes are kept")
        remember_upload(upload_id)
    base = f"/v1/drives/{drive}/uploads/{up['id']}"
    if up.get("state") == "awaiting_content":
        payload = {"content": read_packed_snapshot(local, size, sha)} if packed_replay else {"file": local}
        target = (
            {"transport": "multipart"} if size > MULTIPART_THRESHOLD else
            request("POST", base + "/transfer", {}, key=key + "-t")[0]
        )
        if target.get("transport") == "direct":
            request("PUT", target["url"], headers={**target["headers"], "Content-Length": str(size)},
                    **payload, external=True, deadline=stage_deadline(3600))
            done = {"transport": "direct"}
        elif target.get("transport") == "multipart":
            if packed_replay:
                raise CLIError("invalid_response", "A packed upload cannot switch to multipart. Local changes are kept.")
            done = transfer_multipart(SimpleNamespace(request=request), local, base, key, size,
                                      stage_deadline(3600))
        else:
            request("PUT", base + "/content", **payload, key=key + "-c", deadline=stage_deadline(3600),
                    headers={"Content-Type": "application/octet-stream", "Content-Length": str(size)})
            done = {}
        request("POST", base + "/complete", done, key=key + "-k", deadline=stage_deadline(600))
    # A replacement's receipt proves its own commit even after a teammate's
    # edit (review M1): its size is ours, the rest the drive's current.
    expected = (Submitted(sha, size, replace[1] if replace else None,
                          (base_content_revision or replace[1]) if replace else None,
                          replace[0] if replace else None) if server_protocol else None)
    row = upload_status(request, drive, counter, up["id"], wait, expected=expected, deadline=deadline,
                        resume_key=key if remember_paused is not None else None, remember_paused=remember_paused,
                        **({"created": {"source_bytes": str(size)}} if replace else {}))
    if replace and isinstance(row, dict) and row.get("id") != replace[0]:
        raise Pending(up["id"])
    return row


def mount_upload_key(drive, replace, sha, size, name, folder, node, replay_key):
    if replay_key is not None:
        return "mnt-" + hashlib.sha256(replay_key.encode("ascii")).hexdigest()[:40]
    return key_for("upload", drive, replace, sha, size, name, folder, node)


def patch_source(request, drive, counter, doc: str, revision: str, lo: int, body: bytes,
                 truncate: int | None, *, deadline=None, stop=None) -> tuple[str | None, dict | None]:
    """One idempotent range write, acknowledged only by its immutable receipt.
    Unknown or superseded results keep the saved patch body and original key."""
    params = {"offset": lo, **({"truncate": truncate} if truncate is not None else {})}
    key = key_for("patch", doc, revision, params, hashlib.sha256(body).hexdigest())
    cutoff = min(time.monotonic() + 600, deadline if deadline is not None else float("inf"))
    send = request

    def request(method, path, *args, **kwargs):
        if time.monotonic() >= cutoff or (stop is not None and stop.is_set()):
            raise CLIError("timeout", "The saved file edit is waiting for confirmation; local changes are kept")
        kwargs["deadline"] = min(cutoff, kwargs.get("deadline") or cutoff)
        if method == "PATCH":
            counter.add("patch")
        return send(method, path, *args, **kwargs)

    from .file_edits import patch
    result = patch(request, f"/v1/drives/{drive}/documents/{doc}/source", document_id=doc,
                   revision=revision, params=params, body=body, key=key, deadline=cutoff, stop=stop)
    accepted = committed_revisions(result)
    if accepted is None:
        # An old/asynchronous stored PATCH answer can remain unchanged while
        # its upload receipt later gains the authoritative commit result.
        if not result.get("upload_id"):
            raise Pending("patch")
        row = upload_status(request, drive, counter, result["upload_id"], 0)
        if row.get("id") != doc:
            raise Pending(result["upload_id"])
        return str(row.get("content_revision") or row["latest_revision"]), row
    row = document_row(request, drive, counter, doc)
    if receipt_matches_row(accepted, row) and result.get("document_id", doc) == doc:
        return accepted[1], {**row, "mount_operation": f"patch:{key}"}
    raise Pending(result.get("upload_id") or "patch")


SENT_MAX = 4096


def merge(ranges) -> list[list[int]]:
    """Ranges as sorted, disjoint ``[start, end)`` pairs."""
    out: list[list[int]] = []
    for s, e in sorted(ranges):
        if out and s <= out[-1][1]:
            out[-1][1] = max(out[-1][1], e)
        elif e > s:
            out.append([s, e])
    return out


def subtract(ranges, minus) -> list[list[int]]:
    """``ranges`` without what ``minus`` covers (both merged)."""
    out = []
    for s, e in ranges:
        at = s
        for ms, me in minus:
            if me <= at or ms >= e:
                continue
            if ms > at:
                out.append([at, ms])
            at = max(at, me)
        if at < e:
            out.append([at, e])
    return out


SYSTEM_NAMES = frozenset({
    ".Spotlight-V100", ".Trashes", ".fseventsd", ".TemporaryItems", ".DocumentRevisions-V100", ".VolumeIcon.icns",
    ".AppleDouble", ".AppleDB", ".AppleDesktop", ".apdisk", "Icon\r", "Thumbs.db", "ehthumbs.db", "desktop.ini",
    "$RECYCLE.BIN", "System Volume Information", ".directory",
})


def is_system_name(name: str) -> bool:
    """The helper's system leftovers (fs.rs is_system_name), as upload skips."""
    trash = name.startswith(".Trash-") and name[7:].isascii() and name[7:].isdigit()
    return name in SYSTEM_NAMES or name.startswith(".fuse_hidden") or trash


def is_backup_name(path: str) -> bool:
    """A litter name that also applies to what the drive already holds: a
    drive entry under a system leftover name is shown, removable and renamed
    like any other (only one made here and never published stays local)."""
    return is_litter(path) and not is_system_name(path.rsplit("/", 1)[-1])


def is_litter(path: str) -> bool:
    """The helper's litter names (fs.rs is_litter): kept local when made here."""
    name = path.rsplit("/", 1)[-1]
    vim = name.startswith(".") and len(name) > 4 and name[-4] == "." and name[-3:].startswith("sw")
    return (
        name in {".DS_Store", "4913"} or name.startswith(("._", ".nfs", "~$", ".#", ".goutputstream-"))
        or (name.startswith(".~lock.") and name.endswith("#")) or (name.endswith("~") and len(name) > 1) or vim
        or is_system_name(name)
    )


class Ledger:
    """A small JSON file written whole (aliases, commits, held deletes)."""

    def __init__(self, path: Path, write_json, read_json):
        self.path, self._write, self.lock = path, write_json, threading.Lock()
        self.data = read_json(path, {})
        if not isinstance(self.data, dict):
            raise CLIError("state_invalid", "the saved mount ledger is unsupported; the original file is kept")

    def save(self):
        self._write(self.path, self.data)


def taken(f: dict) -> dict:
    """What a commit sends, as of the view it was made from: the layer's
    generation, data-log length, cut point and covered ranges, the file's
    source and size. Recorded with the commit, so one that lands later (an
    upload accepted after the pass, a restart after a PATCH) is known as
    this mount's own."""
    d = f.get("dirty") or {}
    return {
        "gen": d.get("generation", 0), "w": d.get("data_len", 0), "bl": d.get("base_limit", f["size"]),
        "sent": merge([(s, e) for s, e, _ in d.get("extents", [])]), "source": f["source"],
        "size": d.get("size", f["size"]),
        "document_revision": f.get("document_revision"),
    }


class Sync:
    def __init__(self, sup):
        from . import mount as m

        self.sup, self.m = sup, m
        record = getattr(sup, "record", {})
        self.live_file = record.get("live_file")
        self.live_until = record.get("live_until")
        remaining = self.live_until - time.time() if type(self.live_until) in (int, float) else 0
        self.live_deadline = (
            time.monotonic() + remaining
            if isinstance(self.live_file, str) and 0 < remaining <= LIVE_SECONDS
            else 0
        )
        self.live_changed = None
        self.aliases = Ledger(sup.state / "aliases.json", m.write_state, m.read_state)
        self.commits = Ledger(sup.state / "commits.json", m.write_state, m.read_state)
        # Uploads the service has not accepted yet, folder creations under
        # way (their key's nonce), and the drive folder of each helper folder.
        self.intents = Ledger(sup.state / "intents.json", m.write_state, m.read_state)
        self.dirmap = Ledger(sup.state / "dirmap.json", m.write_state, m.read_state)
        # The agent part of recovery names and the recovery counters
        # (recovery_names.MountRecovery). A listing aid only: never used for
        # ownership, access or any permission decision.
        self.recovery = getattr(sup, "recovery", None) or rn.MountRecovery(sup.state)
        self.kept_folders: list[dict] = []
        self.changed: dict[int, float] = {}
        self.batch_started: float | None = None
        self.lock = threading.Lock()
        self.held_deletes: list[str] = []
        self.held_set: frozenset = frozenset()
        # Conflicts waiting to be merged (conflict_entry, with the file's
        # mount path and helper id), kept until the copy is gone.
        self.conflict_log = Ledger(sup.state / "conflicts.json", m.write_state, m.read_state)
        self.unsaved: list[dict] = []
        self.kept_local: list[str] = []
        # Of those, files the service or the rule keeps off the drive (.git
        # data, .env files): told to the user at unmount.
        self.local_only_kept: list[str] = []
        # Paths the current pass's view shows (conflict copies take a free one).
        self.shown: set = set()
        self.confirmed = 0
        # The exact held set a confirmation was checked against.
        self.confirmed_set = None
        # Set while unmount asks to save everything: quiet times are skipped.
        self.flushing = False
        # A caller that may not write ranges (a sandbox token): files are
        # replaced whole instead, once a PATCH was refused.
        self.no_patch = False
        # No document move route (not deployed, or refused for a sandbox
        # token): a renamed file is uploaded again and the old one deleted.
        self.no_move = False
        # Files whose local copy cannot be rebuilt after a conflict, by
        # generation: not tried again until written again.
        self.stuck: dict[int, int] = {}
        # Why a held file's last upload was refused, by file id.
        self.refusals: dict[int, str] = {}
        # Files whose last commit failed: (code, when to try again,
        # generation), by file id; written again, a file is tried at once.
        # Attempts so far, by file id: (generation, count).
        self.waiting: dict[int, tuple[str, float, int]] = {}
        self.packed_status_retry_at = 0.0
        self.attempts: dict[int, tuple[int, int]] = {}
        # Set when a failure pauses the whole mount: the pass stops.
        self.paused: MountPaused | None = None
        # In-pass wait for an upload's acceptance; later passes look again.
        self.upload_wait = 15.0
        # Documents the current pass's view shows (move() never frees a name
        # by deleting one of them).
        self.referenced: set = set()
        # Protected originals are not source references: a retry still needs
        # to recognize an occupied path and preserve its draft as a conflict.
        self.protected_targets: set = set()
        from .mount_namespace import NamespaceRecovery

        self.namespace = NamespaceRecovery(self)
        self.scope = None
        # Retry each missing identity once per observed location/version,
        # resetting after visibility so a later collision can recover too.
        self.retold: dict[str, tuple] = {}
        self.retold_folders: dict[str, tuple] = {}
        self.retold_dirs: set = set()
        self.create_ready = False
        self.folder_ready = False
        # New files ended as potential duplicates (``discard-new:``): held
        # out of the pass, or (written since) sent as new files again.
        self.discarding: set = set()
        self.as_new: set = set()
        for document, row in self.sup.tree.documents.items():
            self.register_server_source(document, row)

    # Notes from the helper ---------------------------------------------------

    def note(self, v: dict):
        with self.lock:
            file_id = int(v.get("id") or 0)
            self.mark_changed(file_id)
            if v.get("kind") == "write" and v.get("path") == self.live_file and self.live_active():
                self.live_changed = file_id
            elif self.live_changed == file_id:
                self.live_changed = None
        self.sup.flushed_clean = False

    def resync(self):
        with self.lock:
            self.mark_changed(0)

    def mark_changed(self, file_id: int):
        now = time.monotonic()
        if not self.changed:
            self.batch_started = now
        self.changed[file_id] = now

    def live_active(self) -> bool:
        return time.monotonic() < self.live_deadline and time.time() < self.live_until

    def due(self) -> bool:
        """Start after a quiet period or a bounded wait during a continuous copy.

        The per-file settling rules still decide which bytes are safe to send.
        """
        now = time.monotonic()
        if self.create_ready or self.folder_ready:
            return True
        if any(until <= now for _, until, _ in list(self.waiting.values())):
            return True
        if any(wait[1] <= now for wait in list(getattr(self, "orphan_wait", {}).values())):
            # A copy whose file is gone retries on its own wait.
            return True
        if self.namespace.retry_due(now):
            return True
        if self.namespace.held_actions and (self.sup.state / "confirm_deletes").exists():
            # Held removals schedule no pass of their own: their
            # confirmation (Supervisor.sync_pass reads it) starts one.
            return True
        with self.lock:
            if not self.changed:
                return False
            if now - max(self.changed.values()) >= QUIET:
                return True
            if self.batch_started is not None and now - self.batch_started >= MAX_BATCH_DELAY:
                return True
            return self.live_active() and self.live_changed in self.changed and all(
                now - changed >= (LIVE_QUIET if file_id == self.live_changed else QUIET)
                for file_id, changed in self.changed.items()
            )

    def settled(self, f: dict) -> bool:
        """Whether a changed file has been quiet long enough to commit: a
        large file or a text format (each commit stores a whole version, or
        is extracted again) waits longer."""
        d = f.get("dirty")
        if self.flushing:
            return True
        if not d:
            # NFS can report a new inode before the first write. Give it the
            # same quiet window as a draft so a copy does not start at zero.
            if f.get("source") != "new" or f.get("size") != 0 or type(f.get("mtime")) is not int:
                return True
            d = f
        if f["path"] == self.live_file and d["size"] <= LIVE_BYTES and self.live_active():
            wait = LIVE_QUIET
        else:
            wait = QUIET_LARGE if d["size"] > LARGE else QUIET_TEXT if fmt_of(f["path"]) != "file" else QUIET
        return time.time() * 1000 - d["mtime"] >= wait * 1000

    # Reading current bytes --------------------------------------------------

    def resolve(self, document: str, revision: str) -> str:
        """The newest revision this mount made from ``revision`` (equal to
        it wherever a layer over it does not cover)."""
        return self.resolve_sized(document, revision)[0]

    def resolve_sized(self, document: str, revision: str) -> tuple[str, int | None]:
        """That revision and its size (None when it is ``revision`` itself)."""
        seen = set()
        size = None
        while f"{document}:{revision}" in self.aliases.data and revision not in seen:
            seen.add(revision)
            a = self.aliases.data[f"{document}:{revision}"]
            if not self.proven_alias(a):
                break
            revision, size = a["rev"], a.get("size")
        return revision, size

    @staticmethod
    def proven_alias(alias) -> bool:
        return bool(isinstance(alias, dict) and alias.get("schema") == OBSERVED_SCHEMA
                    and revision_token(alias.get("document_from")) and revision_token(alias.get("document_to"))
                    and revision_token(alias.get("rev")) and isinstance(alias.get("operation"), str)
                    and alias["operation"])

    def resolve_document(self, document: str, revision: str) -> str:
        seen = set()
        while revision not in seen:
            seen.add(revision)
            alias = self.aliases.data.get(f"state:{document}:{revision}")
            if not self.proven_alias(alias):
                break
            revision = alias["document_to"]
        return revision

    def record_transition(self, doc, before_document, after_document, before_content, after_content, size, operation):
        if not all(revision_token(value) for value in (before_document, after_document, before_content, after_content)) or not operation:
            raise CLIError("mutation_base_unavailable", "the original revision pair is unavailable; local changes are kept")
        alias = {"schema": OBSERVED_SCHEMA, "document_from": before_document, "document_to": after_document,
                 "rev": after_content, "size": size, "operation": operation}
        with self.aliases.lock:
            if before_content != after_content:
                self.aliases.data[f"{doc}:{before_content}"] = alias
            if before_document != after_document:
                self.aliases.data[f"state:{doc}:{before_document}"] = alias
            self.aliases.save()

    def base_bytes(self, document, revision, size, lo, hi) -> bytes:
        """Bytes of a version, through the block cache under that version's
        name (the fetch itself reads a newer revision of this mount's when
        the version was replaced by one)."""
        if hi <= lo:
            return b""
        b = self.sup.blocks
        first, last = lo // b.block, (hi - 1) // b.block
        self.sup.call(lambda: b.fetch(document, revision, size, first, last - first + 1))
        out = bytearray()
        for i in range(first, last + 1):
            data = b.path(document, revision, i).read_bytes()
            s = i * b.block
            out += data[max(lo, s) - s : min(hi, s + len(data)) - s]
        return bytes(out)

    def draft_base_bytes(self, f: dict, lo: int, hi: int) -> bytes:
        """Read the immutable original kept with a pending draft, if present."""
        dirty = f["dirty"]
        custody = dirty.get("base_data")
        if custody is None:
            submitted = self.intents.data.get(f"merged:{f['id']}")
            submitted = submitted.get("submitted_snapshot") if isinstance(submitted, dict) else None
            if isinstance(submitted, dict) and submitted.get("source") == f["source"]:
                if (not isinstance(submitted.get("file"), str)
                        or not re.fullmatch(r"[0-9]+\.[0-9a-f]{8}", submitted["file"])
                        or not 0 <= lo <= hi <= submitted.get("size", -1)):
                    raise OSError("the submitted draft base is invalid; local changes are kept")
                descriptor = os.open(self.sup.state / "tmp" / submitted["file"], os.O_RDONLY | os.O_NOFOLLOW)
                with os.fdopen(descriptor, "rb") as stream:
                    info = os.fstat(stream.fileno())
                    identity = [info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size]
                    if not stat.S_ISREG(info.st_mode) or identity != submitted.get("identity"):
                        raise OSError("the submitted draft base changed; local changes are kept")
                    stream.seek(lo)
                    content = stream.read(hi - lo)
                if len(content) != hi - lo:
                    raise OSError("the submitted draft base is short; local changes are kept")
                return content
            base = parse_source(f["source"])
            return self.base_bytes(base[0], base[1], f["size"], lo, hi) if base else b"\0" * (hi - lo)
        if (not isinstance(custody, dict) or type(custody.get("schema")) is not int or custody["schema"] != 1
                or not isinstance(custody.get("source"), str) or custody["source"] != dirty.get("base")
                or type(custody.get("size")) is not int or not 0 <= lo <= hi <= custody["size"]
                or dirty["base_limit"] > custody["size"] or not isinstance(custody.get("path"), str)):
            raise OSError("the draft's original-byte recovery record is invalid")
        path = Path(custody["path"])
        upper = self.sup.state / "upper"
        source = custody["source"]
        if not (re.fullmatch(r"v:[0-9a-f-]{36}:[1-9][0-9]*", source)
                or re.fullmatch(r"b3:[0-9a-f]{64}", source)):
            raise OSError("the draft's original-byte source is invalid")
        if (path.parent != upper or path.is_symlink() or upper.is_symlink()
                or type(f["id"]) is not int or f["id"] < 1
                or path.name != f"{f['id']}.{source.replace(':', '_')}.base"
                or not data_path_ok(str(path), self.sup.state)):
            raise OSError("the draft's original bytes are not in this mount's recovery folder")
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as original:
            info = os.fstat(original.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size != custody["size"]:
                raise OSError("the draft's original-byte recovery copy is incomplete")
            original.seek(lo)
            content = original.read(hi - lo)
        if len(content) != hi - lo:
            raise OSError("the draft's original-byte recovery copy is short")
        return content

    def current(self, f: dict, lo: int, hi: int) -> bytes:
        """Bytes ``[lo, hi)`` of a file as this machine sees it now."""
        d = f.get("dirty")
        base = parse_source(f["source"])
        if not d:
            return self.base_bytes(base[0], base[1], f["size"], lo, hi) if base else b"\0" * (hi - lo)
        if not data_path_ok(d["data"], self.sup.state):
            raise OSError(f"the write layer of {f['path']} is not this mount's")
        out = bytearray()
        at = lo
        extents = sorted(e for e in d["extents"] if e[1] > lo and e[0] < hi)
        # A layer that was only cut (truncated) has no data log: the helper
        # creates it on the first write.
        with open(d["data"], "rb") if extents else contextlib.nullcontext() as data:
            for s, e, pos in extents + [[hi, hi, 0]]:
                gap_to = min(max(s, at), hi)
                if gap_to > at:
                    base_to = min(gap_to, d["base_limit"])
                    has_base = bool(base) or d.get("base_data") is not None
                    if has_base and base_to > at:
                        out += self.draft_base_bytes(f, at, base_to)
                    out += b"\0" * (gap_to - max(at, base_to if has_base else at))
                    at = gap_to
                if s >= hi:
                    break
                a, z = max(s, lo), min(e, hi)
                data.seek(pos + (a - s))
                chunk = data.read(z - a)
                if len(chunk) != z - a:
                    raise OSError(f"the write layer of {f['path']} is short")
                out += chunk
                at = z
        if len(out) != hi - lo:
            raise OSError(f"read {len(out)} of {hi - lo} bytes of {f['path']}")
        return bytes(out)

    def materialize(self, f: dict, *, deadline=None) -> tuple[Path, str, int]:
        """The whole file into a private temporary file: path, SHA-256, size."""
        size = f["dirty"]["size"] if f.get("dirty") else f["size"]
        tmp_dir = self.m.private_dir(self.sup.state / "tmp")
        tmp = tmp_dir / f"{f['id']}.{uuid.uuid4().hex[:8]}"
        h = hashlib.sha256()
        with open(tmp, "wb") as out:
            at = 0
            while at < size:
                if deadline is not None:
                    self.check_create_deadline(deadline)
                hi = min(size, at + 8 * MIB)
                chunk = self.current(f, at, hi)
                h.update(chunk)
                out.write(chunk)
                at = hi
        return tmp, h.hexdigest(), size

    def draft_matches_upload(self, f, snapshot) -> bool:
        """Compare a recovered new write layer with the previously submitted bytes."""
        dirty = f.get("dirty")
        if (f["source"] != "new" or not dirty or snapshot.get("source") != "new"
                or dirty["size"] != snapshot.get("size")):
            return False
        digest = hashlib.sha256()
        deadline = time.monotonic() + CREATE_BATCH_SECONDS
        for at in range(0, dirty["size"], 8 * MIB):
            self.check_create_deadline(deadline)
            digest.update(self.current(f, at, min(dirty["size"], at + 8 * MIB)))
        return digest.hexdigest() == snapshot.get("sha")

    # Drive operations ---------------------------------------------------------

    def rec_of(self, row):
        """A document row as the tree keeps it (its root folder as None)."""
        rec = self.m.doc_record(row)
        if rec is not None:
            rec["folder"] = self.sup.tree.norm(rec["folder"])
            if row.get("mount_operation"):
                rec["operation"] = row["mount_operation"]
            if row.get("server_source"):
                rec["server_source"] = row["server_source"]
                rec["server_upload_id"] = row.get("server_upload_id")
                self.register_server_source(row["id"], rec)
        return rec

    def register_server_source(self, document, row):
        register = getattr(getattr(self.sup, "api", None), "register_server_source", None)
        if register and isinstance(row.get("server_source"), dict):
            register(self.sup.drive, document, row["revision"], row["server_source"])

    def server_finalization(self) -> bool:
        discover = getattr(getattr(self.sup, "api", None), "server_finalization", None)
        return bool(discover and self.read_upload_capability(discover))

    def read_upload_capability(self, discover):
        options = {}
        self.bound_sync_request(options)
        return discover(self.sup.drive, **options)

    def api(self, *a, **k):
        self.bound_sync_request(k)
        progress = getattr(self.sup, "report_sync_progress", None)
        if progress is not None:
            k["progress"] = progress
        return self.sup.call(lambda: self.sup.api.request(*a, **k))

    def request(self, *a, **k):
        return self.api(*a, **k)

    def bound_sync_request(self, options):
        deadline = getattr(self.sup, "flush_deadline", None)
        if deadline is not None:
            self.check_create_deadline(deadline)
            requested = options.get("deadline")
            if requested is None:
                requested = time.monotonic() + options.get("timeout", 60.0)
            options["deadline"] = min(deadline, requested)

    def document(self, doc: str) -> dict | None:
        return document_row(self.request, self.sup.drive, self.sup.counter, doc)

    def save_model(self):
        self.sup.commit(self.sup.tree, self.sup.cursor)

    # The pass -----------------------------------------------------------------

    def run_pass(self) -> dict:
        """One pass: view, diff, commit. Returns counts for the status."""
        self.create_ready = False
        self.folder_ready = False
        self.flush_receipt_retry_at = None
        if "namespace" in self.__dict__:
            self.namespace.passed = time.monotonic()
        with self.lock:
            local_change = any(key != 0 for key in self.changed)
            self.changed.clear()
            self.batch_started = None
            self.live_changed = None
        # the "removals not applied" notice lasts until the next local
        # change after it was shown.
        released = getattr(self, "released_moves", {})
        if local_change and getattr(self, "released_shown", False):
            released.clear()
        self.released_shown = bool(released)
        self.released_moves = released
        view = self.sup.request_view()
        if view is None:
            self.resync()
            return {"error": "no view"}
        self.visible_documents = {source[0] for f in view["files"] if (source := parse_source(f["source"]))}
        if report := getattr(self.sup, "report_sync_progress", None):
            report(start=True)
        done = {"patched": 0, "uploaded": 0, "deleted": 0, "folders": 0}
        self.unsaved, self.kept_local, self.local_only_kept = [], [], []
        self.held_renames = []
        self.needs_update = []
        from .mount_sync_scope import get_scope, unavailable

        try:
            self.scope = get_scope(self.sup)
            if self.scope is not None:
                self.scope.attest(view)
            elif view.get("git_sync_held") is True:
                raise unavailable()
        except (CLIError, OSError, ValueError):
            self.unsaved.append({"path": "/", "error": "git_admission_unavailable"})
            return {**done, "error": "git_admission_unavailable"}
        self.namespace.held_path_reasons.clear()
        try:
            namespace = self.namespace.records()
        except (CLIError, OSError):
            self.namespace.held_path_reasons["/"] = {"namespace_recovery_unavailable"}
            self.unsaved.append({"path": "/", "error": "namespace_recovery_unavailable"})
            raise
        if self.scope is not None:
            try:
                self.scope.prepare_sync(self, view, namespace)
                # Stable protected identities must survive before any outside
                # mutation or receipt acknowledgement can reach the service.
                self.sup.save_outbox()
            except (CLIError, OSError, ValueError, KeyError, TypeError):
                self.unsaved.append({"path": "/", "error": "git_admission_unavailable"})
                return {**done, "error": "git_admission_unavailable"}
            self.kept_local.extend(self.scope.roots)
        self.forget_detached(view)
        local_only_uploads = self.settle_local_only_uploads(view)
        # Namespace actions cannot reinterpret an uncertain create as an
        # unpublished local file. First settle its exact saved upload, then
        # use that receipt to reconcile the original namespace observation.
        named = {entry["id"]: entry for item in namespace if item.get("acknowledged") is None
                 for entry in (item.get("source"), item.get("target")) if entry and entry["kind"] == "file"}
        shown = {f["id"]: f for f in view["files"]}
        # Unlink and replacement remove the original inode from the view,
        # but not its immutable upload snapshot or namespace observation.
        recover = [shown.get(inode, entry) for inode, entry in named.items()
                   if f"create:{inode}" in self.intents.data]
        # A waiting create waits while flushing too (review M3): a flush
        # pass spent on it would never reach any other file.
        recover = [f for f in recover
                   if f["id"] not in local_only_uploads and not always_local(f["path"], temporaries=False)
                   and (self.scope is None or not self.scope.file_blocked(f))
                   and (f["id"] not in self.waiting
                        or self.waiting[f["id"]][1] <= time.monotonic()
                        or self.waiting[f["id"]][2] != (f.get("dirty") or {}).get("generation", 0))]
        if recover:
            self.paused = None
            landed = done["uploaded"]
            self.create_all(recover, done, unshown=set(named) - set(shown))
            self.resync()
            if self.paused:
                raise self.paused
            if done["uploaded"] > landed:
                # Its receipt reconciles the namespace record next pass.
                return done
        # Otherwise (still unconfirmed, waiting, backing off or refused) the
        # pass goes on for every other file without it.
        recovered = {f["id"] for f in recover}
        self.gitignore_unreadable = [p for p in view.get("gitignore_unreadable") or [] if isinstance(p, str)][:20]
        from .mount_history import retire_completed
        retire_completed(self, namespace)
        # Requests issued for files deleted since are reconciled first, so a
        # removal applies to this machine's own latest revision.
        self.reconcile_orphans(view, done, local_only_uploads=local_only_uploads)
        self.retire_merged_nonces(view)
        self.namespace.run(namespace, view, done)
        self.retire_created(view, namespace)
        self.retire_copies(view, set(named))
        self.rescue_held(view, done)
        # Keep backoff for hidden uploads whose frozen operation still needs
        # reconciliation. Other removed files must not keep a pass due.
        shown_ids = {f["id"] for f in view["files"]}
        for inode in self.waiting.keys() | self.attempts.keys():
            upload = self.intents.data.get(f"upload:{inode}")
            if isinstance(upload, dict) and upload.get("server_v1") is True:
                shown_ids.add(inode)
        for gone_id in [i for i in self.waiting if i not in shown_ids]:
            del self.waiting[gone_id]
        for gone_id in [i for i in self.attempts if i not in shown_ids]:
            del self.attempts[gone_id]
        self.paused = None
        # What this pass's view shows: a conflict copy takes a free name.
        self.shown = {f["path"] for f in view["files"]} | {d["path"] for d in view["dirs"]}
        self.prune_conflicts(view)
        deferred_folders = self.folder_pass(view, done)
        if deferred_folders:
            done["remaining_folders"] = len(deferred_folders)
            self.folder_ready = True
        tree = self.sup.tree
        _, paths, _ = tree.layout()
        by_path = {p: d for d, p in paths.items()}
        files = [f for f in view["files"] if not self.namespace.blocked(f["path"])
                 and (parse_source(f["source"]) or (None,))[0] not in self.namespace.protected
                 and (self.scope is None or not self.scope.file_blocked(f))]
        sources = {f["id"]: parse_source(f["source"]) for f in files}
        # A drive file renamed to an editor's backup name (foo~) stays on
        # this machine; its document is left for the file saved at its old
        # path to replace, so it does not count as shown.
        backups = {f["id"] for f in files
                   if (src := sources[f["id"]]) and is_backup_name(f["path"]) and paths.get(src[0]) != f["path"]}
        files = [f for f in files if f["id"] not in backups]
        backup_docs = {sources[i][0] for i in backups}
        referenced = {src[0] for i, src in sources.items() if src and i not in backups}
        # What move() may never delete to free a name: shown documents, and
        # those a backup-named file still holds.
        referenced.update(self.namespace.protected)
        if self.scope is not None:
            referenced.update(self.scope.documents)
        self.referenced = referenced | backup_docs
        # Documents some file still shows at their own path: any other file
        # naming them is a copy (a conflict copy, or a rename made elsewhere
        # while this one was being written), never their move.
        at_home = {src[0] for f in files if (src := sources[f["id"]]) and paths.get(src[0]) == f["path"]}
        self.protected_targets = self.atomic_save_targets(at_home)
        self.referenced.update(self.protected_targets)
        self.moves_landed()
        # New files whose potential duplicate ended them: not this pass's.
        self.retire_discarded_new(view, referenced)
        self.referenced.update(referenced)
        replaced: set[str] = set()
        # New files go up together after the loop (create_all).
        creates: list[dict] = []

        def folder_deferred(f):
            parent = parent_of(f["path"])
            while deferred_folders and parent != "/" and parent not in deferred_folders:
                parent = parent_of(parent)
            return parent in deferred_folders

        packed_receipts = self.packed_receipts(
            f for f in files if f["id"] not in self.discarding and f["id"] not in recovered
            and f["id"] not in local_only_uploads and not always_local(f["path"], temporaries=False)
            and not folder_deferred(f)
        )
        for f in files:
            src = sources[f["id"]]
            if f["id"] in self.discarding or f["id"] in recovered:
                continue
            if folder_deferred(f):
                # This pass has not established the destination. A skipped
                # draft or move also cannot authorize deletion of either file.
                if src:
                    referenced.add(src[0])
                if target := by_path.get(f["path"]):
                    referenced.add(target)
                continue
            if f["id"] in self.as_new:
                # Bound to its potential duplicate, then written or moved:
                # the user's new content, sent as a new file.
                src = None
            if always_local(f["path"], temporaries=False):
                # A .git or .env file the drive already held (an older
                # client's): shown, but an edit to it stays on this machine.
                if src:
                    referenced.add(src[0])
                if f.get("dirty") or src is None:
                    self.kept_local.append(f["path"])
                    self.local_only_kept.append(f["path"])
                continue
            made = self.intents.data.get(f"created:{f['id']}")
            binding = self.commits.data.get(str(f["id"])) or {}
            created_source = binding.get("created_from")
            if (made in tree.documents and (src is None or (
                    created_source == f["source"] and binding.get("schema") == OBSERVED_SCHEMA
                    and binding.get("operation") and binding.get("base") == "new"))):
                # A file made here whose upload landed while it was written
                # again: it is that document now.
                src = (made, None)
                referenced.add(made)
                self.referenced.add(made)
                if paths.get(made) != f["path"] and any(
                    key.startswith(f"atomic-save:{f['id']}:") for key in self.intents.data
                ):
                    # The accepted conflict copy is at another path, but
                    # this view still lacks its identity. A missed helper
                    # acknowledgement or a concurrent rename cannot safely
                    # be interpreted as moving that copy over the original.
                    self.unsaved.append({"path": f["path"], "error": "conflict_acknowledgement_pending"})
                    self.note({"id": f["id"]})
                    continue
            gen = (f.get("dirty") or {}).get("generation", 0)
            if self.stuck.get(f["id"]) == gen:
                if src:
                    referenced.add(src[0])
                if self.refusals.get(f["id"]) in LOCAL_ONLY_CODES:
                    self.kept_local.append(f["path"])
                    self.local_only_kept.append(f["path"])
                elif f["id"] in self.refusals:
                    self.unsaved.append({"path": f["path"], "error": self.refusals[f["id"]], "refused": True})
                continue
            limit = self.waiting.pop(f["id"], None)
            receipt_wait = limit is not None and limit[0] == "commit_receipt_pending"
            if (limit and time.monotonic() < limit[1]
                    and (receipt_wait or (limit[2] == gen and not self.flushing))):
                self.waiting[f["id"]] = limit
                if receipt_wait:
                    self.schedule_flush_receipt(limit[1])
                self.unsaved.append({"path": f["path"], "error": limit[0],
                                     **self.__dict__.get("notice_detail", {}).get(f["id"], {})})
                if src:
                    referenced.add(src[0])
                elif by_path.get(f["path"]):
                    referenced.add(by_path[f["path"]])
                continue
            settled = self.settled(f)
            notices_before = len(self.unsaved)
            pending = settled and f"create:{f['id']}" not in self.intents.data and self.intent_pending(
                f, referenced, done, packed_receipts=packed_receipts)
            if not settled or pending:
                if pending and len(self.unsaved) == notices_before:
                    self.unsaved.append({"path": f["path"], "error": "commit_receipt_pending"})
                self.note({"id": f["id"]})
                # Not committed yet: its document, or the one its path will
                # replace (an editor's save), must not look deleted.
                if src:
                    referenced.add(src[0])
                elif by_path.get(f["path"]):
                    referenced.add(by_path[f["path"]])
                continue
            queued = len(creates)
            try:
                saved_copy = self.intents.data.get(f"conflict-copy:{f['id']}")
                if isinstance(saved_copy, dict) and saved_copy.get("namespace"):
                    # An editor's save the namespace pass finishes.
                    if src:
                        referenced.add(src[0])
                    referenced.add(saved_copy.get("doc"))
                    self.unsaved.append({"path": f["path"], "error": "conflict_copy_pending"})
                elif saved_copy is not None and f"create:{f['id']}" not in self.intents.data:
                    # A conflict copy already frozen finishes first: nothing
                    # else may commit these bytes while it is on its way.
                    if src:
                        referenced.add(src[0])
                    if isinstance(saved_copy, dict) and isinstance(saved_copy.get("doc"), str):
                        referenced.add(saved_copy["doc"])
                    self.conflict(f, saved_copy.get("doc") if isinstance(saved_copy, dict) else None, done)
                elif f"create:{f['id']}" in self.intents.data:
                    # Recover the exact earlier attempt before considering a
                    # later generation, rename, or a feed-populated model.
                    creates.append(f)
                elif src and src[0] in tree.documents:
                    self.commit_existing(f, src, paths, at_home, done)
                elif src:
                    # Its document left the drive (deleted elsewhere while
                    # shown or edited here): this machine's copy goes up as
                    # a new file, never dropped in silence.
                    if self.server_finalization():
                        observed = revision_token(f.get("document_revision"))
                        if observed is None:
                            raise CLIError("mutation_base_unavailable", "The original revision is unavailable; local changes are kept")
                        self.server_upload(f, done, replace=(src[0], observed, None), base_content_revision=src[1])
                    else:
                        self.create(f, done)
                elif src is None:
                    old = by_path.get(f["path"])
                    if old and old not in referenced and old not in replaced:
                        replaced.add(old)
                        self.replace(f, old, done)
                    else:
                        creates.append(f)
            except Pending:
                self.unsaved.append({"path": f["path"], "error": "commit_receipt_pending"})
                self.note({"id": f["id"]})
            except (CLIError, OSError, self.m.Stale) as e:
                if not self.escalate(f, src, e, done):
                    self.failed(f, e)
            else:
                if len(creates) == queued:
                    # Committed (a new file's backoff ends in create_all).
                    self.attempts.pop(f["id"], None)
                    if self.unknown_key(f"change:{f['id']}") in self.intents.data:
                        # Its change landed: a later unknown starts afresh.
                        self.forget_unknown(f"change:{f['id']}")
            if self.paused:
                # Stop before the deletes: files not reached would look gone.
                raise self.paused
        self.create_all(creates, done)
        if self.paused:
            raise self.paused
        # A backup-renamed document stays on the drive unless the file saved
        # at its old path replaced it: a rename to a backup name alone never
        # deletes anything.
        # A document under a path this pass blocked (its folder could not be
        # matched) was never judged: it is not a removal.
        gone = [d for d in tree.documents
                if d not in referenced and d not in self.protected_targets
                and d not in replaced and d not in backup_docs and d in paths
                and not self.namespace.blocked(paths[d])]
        # a teammate's file where this machine keeps a local-only
        # entry of the same name (a file .gitignore keeps here) is not shown,
        # and is not a removal: the local one wins here, and is reported.
        self.shadowed = []
        # Asked whatever keeps the entry here (a local-only folder such as
        # node_modules, or a .gitignore when that rule is on).
        features = self.sup.helper_info.get("features", [])
        if gone and ("local_only_at_v1" in features or "gitignore_local_v1" in features):
            reply = self.sup.helper_request("local_only_at", {"paths": [paths[d] for d in gone][:10_000]})
            held = set(reply.get("paths") or []) if isinstance(reply, dict) and reply.get("ok") is True else set()
            self.shadowed = sorted(p for p in held if isinstance(p, str))
            gone = [d for d in gone if paths[d] not in held]
        gone = self.retell_unshown(gone, namespace, view, tree, paths)
        # Absence does not carry the revision observed when unlink happened.
        # The feed may already show another writer's revision. Keep it until
        # a versioned helper intent can prove the original deletion base.
        self.held_deletes = [paths[d] for d in gone] + self.namespace.held_paths
        self.held_set = frozenset(gone)
        self.confirmed = 0
        self.unsaved.extend({"path": paths[d], "error": "deletion_base_unavailable"} for d in gone)
        self.remove_folders(view, done)
        if any(done[key] for key in ("patched", "uploaded", "deleted", "folders")):
            self.save_model()
        return done

    def retell_unshown(self, gone, namespace, view, tree, paths):
        """Reconcile missing shared entries without crossing deletion proofs."""
        self.retold_dirs = set()
        # Only a helper that records every removal of a shown file as a
        # namespace intent (and answers local_only_at) makes absence without
        # a record mean "never shown".
        if (self.scope is not None
                or "local_only_at_v1" not in self.sup.helper_info.get("features", [])):
            return gone
        visible = {src[0] for file in view["files"] if (src := parse_source(file.get("source", "")))}
        visible_folders = {(entry.get("folder") or {}).get("id") for entry in view["dirs"]}
        self.retold = {doc: token for doc, token in self.retold.items() if doc in tree.documents and doc not in visible}
        self.retold_folders = {fid: token for fid, token in self.retold_folders.items()
                              if fid in tree.folders and fid not in visible_folders}
        named = {src[0] for item in namespace for entry in (item.get("source"), item.get("target"))
                 if isinstance(entry, dict) and (src := parse_source(entry.get("source", "")))}
        named_folders = {(entry.get("folder") or {}).get("id") or self.dirmap.data.get(str(entry["id"]))
                         for item in namespace for entry in (item.get("source"), item.get("target"))
                         if isinstance(entry, dict) and entry.get("kind") == "dir"}
        dirs, _, _ = tree.layout()
        fenced_roots = {dirs[fid].rstrip("/") for fid in named_folders if fid in dirs}

        def fenced(path):
            # A peer may have moved a folder after our removal observation.
            # Sending any descendant implicitly creates its current parent.
            return self.namespace.blocked(path) or any(path == root or path.startswith(root + "/") for root in fenced_roots)

        tokens = {doc: (tree.documents[doc].get("revision"), tree.documents[doc].get("document_revision"), paths[doc])
                  for doc in gone}
        retell = [d for d in gone if d not in named and not fenced(paths[d])
                  and self.retold.get(d) != tokens[d]]
        shown_dirs = {d["path"] for d in view["dirs"]}
        folder_tokens = {fid: (tree.folders[fid].get("version"), p) for fid, p in dirs.items()}
        candidates = [(fid, p) for fid, p in sorted(dirs.items(), key=lambda kv: kv[1])
                      if p not in shown_dirs and fid not in named_folders
                      and not fenced(p) and not always_local(p, True, temporaries=False)
                      and self.retold_folders.get(fid) != folder_tokens[fid]][:10_000]
        if candidates:
            reply = self.sup.helper_request("local_only_at", {"paths": [p for _, p in candidates]})
            if not isinstance(reply, dict) or reply.get("ok") is not True or not isinstance(reply.get("paths"), list):
                return gone
            held = set(p for p in reply["paths"] if isinstance(p, str))
            self.shadowed = sorted(set(self.shadowed) | held)
            candidates = [(fid, p) for fid, p in candidates if p not in held]
        changes = [{"op": "dir", "path": p, "folder": self.m.folder_observation(fid, tree.folders[fid])}
                   for fid, p in candidates]
        for d in retell:
            row = tree.documents[d]
            changes.append({"op": "file", "path": paths[d], "source": f"v:{d}:{row['revision']}",
                            "document_revision": row.get("document_revision"), "size": row["size"],
                            "mtime": row.get("mtime", 0)})
        if not changes:
            return gone
        self.sup.tell(changes)
        self.retold.update({doc: tokens[doc] for doc in retell})
        self.retold_folders.update({fid: folder_tokens[fid] for fid, _ in candidates})
        self.retold_dirs = {c["path"] for c in changes if c["op"] == "dir"}
        return [d for d in gone if d not in set(retell)]

    def retire_created(self, view, namespace):
        """Forget a made-here binding once nothing can need it: the helper
        shows the inode as its document (the commit message arrived), or the
        inode is gone and no unacknowledged namespace record names it."""
        shown = {f["id"]: parse_source(f["source"]) for f in view["files"]}
        named = {entry["id"] for item in namespace if item.get("acknowledged") is None
                 for entry in (item["source"], item.get("target")) if entry}
        with self.intents.lock, self.commits.lock:
            done = []
            for key, doc in self.intents.data.items():
                if not key.startswith("created:") or not key[8:].isdigit():
                    continue
                inode = int(key[8:])
                source = shown.get(inode)
                if inode not in named and ((source and source[0] == doc) or inode not in shown):
                    done.append((key, inode))
            if not done:
                return
            for key, inode in done:
                self.intents.data.pop(key)
                if (self.commits.data.get(str(inode)) or {}).get("base") == "new":
                    self.commits.data.pop(str(inode))
            self.commits.save()
            self.intents.save()

    def moves_landed(self):
        """Moves whose revision was not current when made: once the model has
        it, it is this mount's own (same bytes), aliased from the old one."""
        tree = self.sup.tree
        for key, it in list(self.intents.data.items()):
            if not key.startswith("moved:"):
                continue
            doc = key.split(":", 1)[1]
            if self.scope is not None and doc in self.scope.documents:
                continue
            model = tree.documents.get(doc)
            if model is None and isinstance(it, dict) and it.get("schema") == OBSERVED_SCHEMA and it.get("document_to"):
                # The move landed (its receipt named the new revision) and
                # the document has since left the drive: nothing to alias.
                self.drop_intent(key)
                continue
            if (not isinstance(it, dict) or it.get("schema") != OBSERVED_SCHEMA or model is None
                    or model.get("document_revision") != it.get("document_to")):
                continue
            self.sup.blocks.carry(doc, it["content_from"], model["revision"], it["size"], it["size"], it["size"])
            self.record_transition(doc, it["document_from"], it["document_to"], it["content_from"], model["revision"],
                                   it["size"], it["operation"])
            self.drop_intent(key)

    # Pending uploads ---------------------------------------------------------

    def intent_pending(self, f, referenced, done=None, *, packed_receipts=None) -> bool:
        """A file whose last upload the service had not accepted. Still
        pending: True (the file waits, even if written again, so the next
        upload never races it). Accepted since: finished as of the bytes it
        sent (``taken``), then True. Failed: forgotten."""
        key = f"upload:{f['id']}"
        it = self.intents.data.get(key)
        if not it:
            return False
        if isinstance(it, dict) and it.get("server_v1") is True:
            if it.get("doc"):
                referenced.add(it["doc"])
            if it.get("delete_after"):
                referenced.add(it["delete_after"]["document"])
            binding, upload = it.get("packed_actor_binding"), it.get("upload")
            if isinstance(binding, str) and isinstance(upload, str) and time.monotonic() < self.packed_status_retry_at:
                self.waiting[f["id"]] = ("upload_limit", self.packed_status_retry_at,
                                         (f.get("dirty") or {}).get("generation", 0))
                self.schedule_flush_receipt(self.packed_status_retry_at)
                return True
            cached = (packed_receipts.get((binding, upload)) if packed_receipts
                      and isinstance(binding, str) and isinstance(upload, str) else None)
            self.sync_server_file(f, done if done is not None else {"uploaded": 0, "deleted": 0},
                                  attempt=it, first_status=cached)
            return True
        if not isinstance(it, dict) or it.get("schema") != OBSERVED_SCHEMA:
            # Do not rewrite a legacy/future operation or infer its base from
            # the current helper/model. Past the bound the draft is saved as
            # a potential duplicate and the record retired with it.
            src = parse_source(f["source"])
            doc = src[0] if src and src[0] in self.sup.tree.documents else None
            if doc:
                referenced.add(doc)
            self.end_unknown_change(f, None, doc=doc, retire=(key, f"nonce:{f['id']}"))
            return True
        conflict_target = (it.get("conflict") or {}).get("doc")
        if conflict_target:
            # A new conflict inode has no source document. Its original
            # target stays protected even when the draft was renamed.
            self.protected_targets.add(conflict_target)
            self.referenced.add(conflict_target)
        try:
            row = upload_status(self.request, self.sup.drive, self.sup.counter, it["upload"], 0,
                                **({"created": {"source_bytes": str(it["taken"]["size"])}} if it.get("doc") else {}))
        except (Pending, CLIError) as e:
            attempt = self.intents.data.get(f"conflict-copy:{f['id']}")
            if (it.get("conflict") and not isinstance(e, (UploadFailed, UploadExpired))
                    and isinstance(attempt, dict)
                    and self.end_unknown(f"conflict-copy:{f['id']}", attempt, e, retire=key)):
                # The copy's upload stayed unconfirmed past the bound: its
                # saved bytes go under orphaned_files (the copy record now
                # holds the new attempt), so this record owes nothing.
                self.drop_intent(key)
                return True
            if (not it.get("conflict") and not isinstance(e, (UploadFailed, UploadExpired))
                    and self.end_unknown_change(f, e, doc=it.get("doc"), retire=(key, f"nonce:{f['id']}"))):
                # The edit's upload stayed unconfirmed past the bound: the
                # draft is a potential duplicate now (the copy record).
                if it.get("doc"):
                    referenced.add(it["doc"])
                return True
            if not isinstance(e, CLIError):
                if it.get("doc"):
                    referenced.add(it["doc"])
                return True
            self.sup.last_error = f"{f['path']}: {e}"
            if not isinstance(e, UploadFailed) and (reason := pause_reason(e)):
                # Unknown while offline: the intent stays, so the upload is
                # never sent twice.
                self.paused = self.paused or MountPaused(reason, e)
                if it.get("doc"):
                    referenced.add(it["doc"])
                return True
            self.drop_intent(key)
            if it.get("conflict") and isinstance(e, UploadFailed):
                # The copy's bytes were refused for good: nothing landed.
                self.drop_copy_attempt(f["id"])
            if isinstance(e, UploadFailed) and it["taken"]["gen"] == (f.get("dirty") or {}).get("generation", 0):
                # The same bytes would be refused again: held until written.
                self.refuse(f, e)
                return True
            return False
        landed = None
        with self.intents.lock:
            self.intents.data.pop(key, None)
            attempt = self.intents.data.get(f"conflict-copy:{f['id']}")
            if it.get("conflict") and isinstance(attempt, dict) and "row" not in attempt:
                # The receipt is saved in the same write that retires its
                # upload record, so a crash between them never resends it.
                attempt["row"] = row
                landed = attempt
            if it["taken"].get("source") == "new" and not (
                    it.get("conflict") and isinstance(attempt, dict) and attempt.get("kind") in TERMINAL_KINDS):
                # (A copy under orphaned_files is never the file's own.)
                self.intents.data[f"created:{f['id']}"] = row["id"]
            self.intents.save()
        if landed is not None:
            self.copy_landed(landed)
        rec = self.rec_of(row)
        if rec is None:
            return False
        self.sup.tree.documents[row["id"]] = rec
        referenced.add(row["id"])
        if it.get("conflict"):
            referenced.add(it["conflict"]["doc"])
            attempt = self.intents.data.get(f"conflict-copy:{f['id']}")
            if not isinstance(attempt, dict):
                self.finish_conflict(f, it["conflict"], row, it["taken"])
            else:
                # Its receipt is saved with the copy; released only for the
                # file's current bytes (a newer write updates the copy first;
                # anything unfinished is taken up by the next pass).
                try:
                    attempt = self.refresh_copy(f, f"conflict-copy:{f['id']}", attempt, {"uploaded": 0})
                    if attempt.get("kind") in TERMINAL_KINDS:
                        self.finish_terminal(f, attempt)
                    else:
                        self.finish_conflict(f, {**it["conflict"], "name": attempt["name"]}, attempt["row"],
                                             attempt["taken"])
                except (Pending, CLIError, OSError, self.m.Stale):
                    self.note({"id": f["id"]})
        else:
            self.landed(f, row["id"], it.get("base_rev"), rec, it["taken"])
        return True

    def landed(self, f, doc, base_rev, rec, took):
        """An upload of the file as ``took`` saw it is on the drive as
        ``rec``: the helper takes it as the base when nothing was written
        since; otherwise the layer stays, reads of its base come from the new
        revision (an alias) and the next commit sends only what came after."""
        if took["source"] != "new" and base_rev:
            source = parse_source(took["source"])
            if not source or source[0] != doc:
                raise CLIError("mutation_base_unavailable", "the original byte revision is unavailable; local changes are kept")
            self.record_commit(f, doc, self.resolve(doc, source[1]), rec["revision"], took["size"], took,
                               document_from=base_rev, document_revision=rec.get("document_revision"), operation=rec.get("operation"))
            return
        # A file made here: if it was written again meanwhile, later passes
        # treat it as this document (the helper still calls it new).
        self.remember_created(f, doc, rec, took, force=True)
        self.save_model()
        self.tell_committed(f, doc, rec["revision"], rec["size"], took["gen"])

    def remember_created(self, f, doc, rec, took, *, force=False, created_path=None):
        """Bind later local generations to the exact file their upload made.

        ``created_path``: the path a create's frozen snapshot was taken at.
        With it the binding is the same durable create receipt create_all
        records, so a rename over this inode before the helper shows the
        commit (an editor's atomic save) can prove its original base."""
        if force or (f.get("dirty") or {}).get("generation", 0) != took["gen"]:
            with self.intents.lock:
                self.intents.data[f"created:{f['id']}"] = doc
                self.intents.save()
            with self.commits.lock:
                record = {"base": "new", "rev": rec["revision"], "w": took["w"],
                          "bl": 0, "sent": took["sent"], "schema": OBSERVED_SCHEMA,
                          "document_revision": rec.get("document_revision"), "operation": rec.get("operation")}
                if isinstance(created_path, str):
                    record.update(created_path=created_path, generation=took["gen"], size=rec["size"])
                self.commits.data[str(f["id"])] = record
                self.commits.save()

    def marking(self, request, attempt):
        """``request``, with ``attempt`` (a saved attempt) durably marked as
        sent under its identity before the first request goes out. A crash
        or failure before that leaves it unsent; after it, any answer to a
        later send of the same identity answers a retry."""
        def send(*args, **kwargs):
            if attempt.get("sent") != attempt["node"]:
                with self.intents.lock:
                    attempt["sent"] = attempt["node"]
                    self.intents.save()
            return request(*args, **kwargs)
        return send

    def drop_intent(self, key):
        with self.intents.lock:
            self.intents.data.pop(key, None)
            self.intents.save()

    def upload_whole(self, f, path, replace, conflict=None, *, deadline=None):
        """The file's current bytes up as one upload: a replacement of
        ``replace`` = (document, revision, external id), or a new document.
        Each attempt has its own nonce (kept until it lands), so a retry
        replays it and a later upload of the same bytes is a new one.
        Pending is raised (and remembered) while the service has not
        accepted it."""
        attempt = self.intents.data.get(f"create:{f['id']}")
        if attempt is not None and replace is None and conflict is None:
            return self.upload_create_attempt(attempt, deadline=deadline)
        self.check_size(f)
        took = taken(f)
        tmp, sha, size = self.materialize(f)
        nkey = f"nonce:{f['id']}"
        with self.intents.lock:
            # A nonce saved before this call may have been sent (it is saved
            # before its first request): an answer under it is to a retry.
            retry = isinstance(self.intents.data.get(nkey), str)
            nonce = self.intents.data.setdefault(nkey, uuid.uuid4().hex)
            self.intents.save()
        try:
            folder = self.folder_for(parent_of(path))
            metadata = None
            if replace:
                row = self.document(replace[0])
                if row is not None:
                    from .uploads import replacement_metadata

                    metadata = replacement_metadata(row.get("metadata"), fmt_of(path))
            try:
                row = upload_file(self.request, self.sup.drive, self.sup.counter, tmp, sha, size,
                                  path.rsplit("/", 1)[-1], folder, replace, node=f"{f['id']}:{nonce}",
                                  metadata=metadata, wait=self.upload_wait,
                                  deadline=getattr(self.sup, "flush_deadline", None))
            except Pending as p:
                with self.intents.lock:
                    self.intents.data[f"upload:{f['id']}"] = {
                        "upload": p.upload_id, "doc": replace[0] if replace else None,
                        "base_rev": replace[1] if replace else None, "taken": took, "conflict": conflict,
                        "schema": OBSERVED_SCHEMA,
                    }
                    self.intents.data.pop(nkey, None)
                    self.intents.save()
                raise
            except CLIError as e:
                if e.error.get("code") == "stale_version" and not retry:
                    # Refused for its revision on its first send: nothing
                    # landed and the same key only replays the refusal. A
                    # kept nonce would count as unsent work after the edit
                    # settles another way.
                    self.drop_intent(nkey)
                elif e.error.get("code") == "stale_version" and self.end_unknown_change(
                        f, e, doc=replace[0] if replace else None, retire=(nkey,), retry=True):
                    # Answering a retry, the refusal proves nothing about the
                    # earlier send (unknown_after): the nonce stays until the
                    # bound saves the draft as a potential duplicate.
                    raise Pending("upload") from None
                raise
            with self.intents.lock:
                # A file made here is bound to its document in the same save
                # that forgets the nonce: the helper may never hear of the
                # commit, and nothing else would show these bytes were sent.
                self.intents.data.pop(nkey, None)
                if took["source"] == "new":
                    self.intents.data[f"created:{f['id']}"] = row["id"]
                self.intents.save()
            return row
        finally:
            tmp.unlink(missing_ok=True)

    def after_upload(self, f, doc, base_rev, rec):
        self.landed(f, doc, base_rev, rec, taken(f))

    # Commits -------------------------------------------------------------------

    def commit_existing(self, f, src, paths, at_home, done):
        doc, base_rev = src
        tree = self.sup.tree
        model = tree.documents[doc]
        d = f.get("dirty")
        self.patch_landed(f, doc)
        if f"moved:{doc}" in self.intents.data:
            raise Pending("move")
        model = tree.documents[doc]
        record = self.commits.data.get(str(f["id"])) or {}
        observed_document = revision_token(f.get("document_revision"))
        if base_rev is None:
            # Only the accepted commit record can bind a still-new helper
            # inode to a revision. The current model is not its edit base.
            proven = record.get("schema") == OBSERVED_SCHEMA and record.get("base") == "new" and record.get("operation")
            base_rev = record.get("rev") if proven else None
            observed_document = revision_token(record.get("document_revision")) if proven else None
            if not isinstance(base_rev, str) or not re.fullmatch(r"[1-9][0-9]*", base_rev):
                raise CLIError("mutation_base_unavailable", "the original file revision is unavailable; local changes are kept")
        moved = paths.get(doc) != f["path"]
        if not d and not moved:
            return
        if observed_document is None:
            raise CLIError("mutation_base_unavailable", "the original document revision is unavailable; local changes are kept")
        observed_document = self.resolve_document(doc, observed_document)
        drive_document = revision_token(model.get("document_revision"))
        if drive_document is None:
            raise CLIError("mutation_base_unavailable", "the drive document revision is unavailable; local changes are kept")
        observed_rev = self.resolve(doc, base_rev)
        if moved:
            if doc not in at_home and (observed_document != drive_document or observed_rev != model["revision"]):
                raise CLIError("stale_version", "the file changed on the drive before the move; local changes are kept")
            if any(other != doc and path == f["path"] for other, path in paths.items()):
                raise CLIError("duplicate_name", "the destination already exists; both files are kept")
        if moved and doc not in at_home and self.move(f, doc, observed_document, done):
            # Moved or renamed in place on the drive (same document, a new
            # revision with the same bytes): its content commit, if any,
            # follows against that revision.
            model = tree.documents[doc]
            drive_document = model["document_revision"]
            observed_document = self.resolve_document(doc, observed_document)
            if not d:
                self.tell_committed(f, doc, model["revision"], model["size"])
                return
            moved = False
        if moved:
            # A copy (another file still shows the document at its path), or
            # no move route: the bytes go up at the new place, and the old
            # document goes unless something still shows it.
            if self.server_finalization():
                self.server_upload(f, done, delete_after=(doc, observed_document) if doc not in at_home else None)
                return
            row = self.upload_whole(f, f["path"], None)
            rec = self.rec_of(row)
            if rec is None:
                raise CLIError("upload_failed", "the uploaded file has no original")
            tree.documents[row["id"]] = rec
            done["uploaded"] += 1
            self.after_upload(f, row["id"], None, rec)
            if doc not in at_home:
                self.delete(doc, observed_document, done)
            return
        drive_rev = model["revision"]
        if d and self.server_finalization():
            saved = self.intents.data.get(f"merged:{f['id']}") or {}
            snapshot = saved.get("submitted_snapshot") or {}
            # A restarted helper gives the same dirty file a new generation.
            # A lost helper acknowledgement must not turn that file into a replacement.
            if (f["source"] == "new" and not moved and record.get("operation") == saved.get("operation")
                    and saved.get("server_upload_id") and saved.get("doc") == doc
                    and saved.get("rev") == record.get("rev")
                    and saved.get("document_revision") == record.get("document_revision")
                    and int(drive_document) >= int(observed_document)
                    and f["path"] == (snapshot.get("path") or record.get("created_path"))
                    and self.draft_matches_upload(f, snapshot)):
                self.tell_committed(f, doc, drive_rev, model["size"])
                self.note({"id": f["id"]})
                return
            legacy_merge = self.intents.data.get(f"merge:{f['id']}")
            if isinstance(legacy_merge, dict):
                try:
                    prior = upload_status(self.request, self.sup.drive, self.sup.counter,
                                          legacy_merge["upload"], 0)
                except (UploadFailed, UploadExpired):
                    with self.intents.lock:
                        self.intents.data[f"unknown:legacy-closed:merge:{f['id']}"] = legacy_merge
                        self.intents.data.pop(f"merge:{f['id']}", None)
                        self.intents.data.pop(f"mergenonce:{f['id']}", None)
                        self.intents.save()
                except (Pending, CLIError):
                    self.note({"id": f["id"]})
                    return
                else:
                    self.merged(f, doc, prior, legacy_merge["gen"], done,
                                Path(legacy_merge["kept"]) if legacy_merge.get("kept") else None)
                    self.drop_intent(f"merge:{f['id']}")
                    return
            self.server_upload(f, done, replace=(doc, observed_document, model.get("external_id")),
                               base_content_revision=self.resolve(doc, base_rev))
            return
        if f["source"] == "new":
            if record.get("rev") != drive_rev or observed_document != drive_document:
                self.conflict(f, doc, done)
                return
        elif self.resolve(doc, base_rev) != drive_rev or observed_document != drive_document:
            if not self.merge(f, doc, base_rev, drive_rev, done):
                self.conflict(f, doc, done)
            return
        replace = (doc, drive_document, model.get("external_id"))
        if fmt_of(f["path"]) != "file" or model.get("format") in TEXT_FORMATS:
            self.replace_with(f, doc, replace, done)
            return
        valid = record.get("base") == f["source"] and record.get("rev") == drive_rev and record.get("sent") is not None
        sent = record["w"] if valid else 0
        new_size, drive_size = d["size"], model["size"]
        regions = [(s, e) for s, e, pos in d["extents"] if pos >= sent]
        if valid:
            # Bytes sent before and since cut off by a truncation read as
            # zeros now: send them again (they are past base_limit).
            covered = merge([(s, e) for s, e, _ in d["extents"]])
            for s, e in subtract(record["sent"], covered):
                s, e = max(s, d["base_limit"]), min(e, new_size, drive_size)
                if s < e:
                    regions.append((s, e))
            cut_to = min(record.get("bl", drive_size), drive_size, new_size)
        else:
            cut_to = min(drive_size, new_size)
        # Bytes the layer cut off its base read as zeros now.
        if d["base_limit"] < cut_to:
            regions.append((d["base_limit"], cut_to))
        if new_size > drive_size:
            regions.append((drive_size, new_size))
        truncate = new_size if new_size < drive_size else None
        if not regions and truncate is None:
            self.tell_committed(f, doc, drive_rev, new_size)
            return
        lo = min([s for s, _ in regions] + ([truncate] if truncate is not None else []))
        hi = max([e for _, e in regions] + [lo])
        # A cut with nothing written after it is an empty PATCH (truncate).
        if hi - lo > PATCH_MAX or (hi == lo and truncate is None) or self.no_patch:
            self.replace_with(f, doc, replace, done)
            return
        body = self.current(f, lo, hi)
        # Kept until recorded: a restart after the PATCH lands knows it.
        pkey = f"patch:{f['id']}"
        folder = self.m.private_dir(self.sup.state / "patches")
        body_file = folder / f"{f['id']}.bin"
        tmp = body_file.with_suffix(".tmp")
        with open(tmp, "wb") as out:
            out.write(body)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, body_file)
        fd = os.open(folder, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        with self.intents.lock:
            self.intents.data[pkey] = {"doc": doc, "from": drive_document, "base_content_revision": drive_rev,
                                       "schema": OBSERVED_SCHEMA, "taken": taken(f), "lo": lo,
                                       "truncate": truncate, "size": new_size, "body_len": len(body),
                                       "body_sha": hashlib.sha256(body).hexdigest()}
            self.intents.save()
        try:
            new_rev, row = patch_source(self.request, self.sup.drive, self.sup.counter, doc, drive_document, lo, body, truncate,
                                       deadline=getattr(self.sup, "flush_deadline", None), stop=getattr(self.sup, "stop", None))
        except CLIError as e:
            code = e.error.get("code")
            if code == "stale_version":
                self.drop_patch(f)
                self.conflict(f, doc, done)
                return
            if code in {"method_not_allowed", "forbidden"}:
                self.drop_patch(f)
                self.no_patch = self.no_patch or code == "forbidden"
                self.replace_with(f, doc, replace, done)
                return
            raise
        self.drop_patch(f)
        if new_rev is None:
            # Another writer's version came straight after ours: the next
            # pass meets it as a conflict.
            if row is not None and (rec := self.rec_of(row)):
                tree.documents[doc] = rec
                self.save_model()
            raise CLIError("stale_version", "the file changed on the drive as it was saved")
        if new_rev == drive_rev:
            # The drive had these bytes already: no new version was made.
            self.record_commit(f, doc, drive_rev, new_rev, new_size,
                               document_from=drive_document, document_revision=row["latest_revision"], operation=row.get("mount_operation"))
            return
        done["patched"] += 1
        self.sup.blocks.carry(doc, drive_rev, new_rev, drive_size, new_size, lo)
        # The drive now holds the whole file as viewed.
        self.record_commit(f, doc, drive_rev, new_rev, new_size,
                           document_from=drive_document, document_revision=row["latest_revision"], operation=row.get("mount_operation"))

    def move(self, f, doc, expected_revision, done) -> bool:
        """Moves or renames a document to the file's path through the move
        route; False when the route is not there (or refused), so the caller
        uploads instead. An occupied destination is never removed."""
        if self.no_move:
            return False
        tree = self.sup.tree
        model = tree.documents[doc]
        folder = self.folder_for(parent_of(f["path"]))
        name = f["path"].rsplit("/", 1)[-1]
        body = {"folder_id": folder, "filename": name}
        self.sup.counter.add("move")
        try:
            r = self.api("PATCH", f"/v1/drives/{self.sup.drive}/documents/{doc}", body,
                         headers={"If-Match": f'"{expected_revision}"'},
                         key=key_for("move", doc, expected_revision, body))[0]
        except CLIError as e:
            code = e.error.get("code")
            # A service without the route answers not_found for a
            # document that exists (the router falls through).
            if code in {"method_not_allowed", "forbidden", "not_implemented"} or (
                code == "not_found" and self.document(doc) is not None
            ):
                self.no_move = True
                return False
            raise
        rows = [row for row in r.get("documents", []) if row.get("id") == doc]
        new_document = revision_token(rows[0].get("revision")) if len(rows) == 1 else None
        intent = {"schema": OBSERVED_SCHEMA, "document_from": expected_revision, "document_to": new_document,
                  "content_from": model["revision"], "size": model["size"],
                  "operation": key_for("move", doc, expected_revision, body)}
        with self.intents.lock:
            self.intents.data[f"moved:{doc}"] = intent
            self.intents.save()
        if new_document is None:
            raise Pending("move")
        deadline, delay = time.monotonic() + 5, 0.5
        while True:
            row = self.document(doc)
            rec = self.rec_of(row) if row else None
            if (rec and rec.get("document_revision") == new_document) or time.monotonic() + delay > deadline:
                break
            time.sleep(delay)
            delay *= 2
        if rec is None or rec.get("document_revision") != new_document:
            raise Pending("move")
        self.sup.blocks.carry(doc, intent["content_from"], rec["revision"], model["size"], rec["size"], model["size"])
        self.record_transition(doc, expected_revision, new_document, intent["content_from"], rec["revision"],
                               rec["size"], intent["operation"])
        tree.documents[doc] = rec
        self.drop_intent(f"moved:{doc}")
        self.save_model()
        done["moved"] = done.get("moved", 0) + 1
        return True

    def drop_patch(self, f):
        self.drop_intent(f"patch:{f['id']}")
        (self.sup.state / "patches" / f"{f['id']}.bin").unlink(missing_ok=True)

    def patch_landed(self, f, doc):
        """A PATCH sent before a restart: sent again, the same bytes under
        the same key. The service replays its answer if it was ours, and
        refuses it (stale) if another writer came first, which the pass
        then meets as a conflict."""
        pkey = f"patch:{f['id']}"
        it = self.intents.data.get(pkey)
        if not it:
            return
        body_file = self.sup.state / "patches" / f"{f['id']}.bin"
        if (not isinstance(it, dict) or it.get("schema") != OBSERVED_SCHEMA or it.get("doc") != doc or not revision_token(it.get("from"))
                or not revision_token(it.get("base_content_revision"))):
            # A record this client cannot rebuild: past the bound the draft
            # is saved as a potential duplicate and the record retired.
            self.end_unknown_change(f, None, doc=doc, retire=(pkey,), cleanup=(body_file,))
            raise Pending("patch")
        try:
            body = body_file.read_bytes()
        except OSError:
            body = None
        if body is None or len(body) != it.get("body_len") or hashlib.sha256(body).hexdigest() != it.get("body_sha"):
            # Retain the original journal and any surviving bytes. A later
            # local generation is not the payload of this pending operation.
            if self.end_unknown_change(f, None, doc=doc, retire=(pkey,), cleanup=(body_file,)):
                raise Pending("patch")
            raise CLIError("patch_payload_unavailable", "the saved patch payload cannot be verified; the journal and local changes are kept")
        try:
            new_rev, row = patch_source(self.request, self.sup.drive, self.sup.counter, doc, it["from"], it["lo"],
                                        body, it["truncate"], deadline=getattr(self.sup, "flush_deadline", None),
                                        stop=getattr(self.sup, "stop", None))
        except (Pending, CLIError) as e:
            replayed = isinstance(e, CLIError) and e.error.get("code") in {"stale_version", "idempotency_conflict",
                                                                          "not_found"}
            if self.end_unknown_change(f, e, doc=doc, retire=(pkey,), cleanup=(body_file,), retry=replayed):
                # Replayed past the bound without a receipt.
                raise Pending("patch") from None
            if replayed:
                # a refusal answering this replay proves nothing
                # about the first send; the record and its key stay.
                raise Pending("patch") from None
            raise
        self.drop_patch(f)
        if row is not None and (rec := self.rec_of(row)):
            self.sup.tree.documents[doc] = rec
        if new_rev and it["taken"]["source"] == f["source"]:
            self.record_commit(f, doc, it["base_content_revision"], new_rev, it["size"], it["taken"],
                               document_from=it["from"], document_revision=row["latest_revision"],
                               operation=row.get("mount_operation"))

    def pending_operations(self):
        return [key for key in self.intents.data if key.startswith(("create:", "upload:", "patch:", "moved:", "merge:", "nonce:",
                                                                   "mergenonce:", "conflict-copy:", "discard-new:"))]

    def replace_with(self, f, doc, replace, done):
        self.forget_merge(f)
        row = self.upload_whole(f, f["path"], replace)
        rec = self.rec_of(row)
        if rec is None:
            raise CLIError("upload_failed", "the replaced file has no original")
        self.sup.tree.documents[doc] = rec
        done["uploaded"] += 1
        self.after_upload(f, doc, replace[1], rec)

    def record_commit(self, f, doc, drive_rev, new_rev, size, took=None, *, document_from, document_revision, operation):
        """The drive has ``new_rev`` = the file as ``took`` saw it (the view
        this pass made): alias it, note what was sent, update the model,
        tell the helper (which drops the layer if nothing was written since)."""
        took = took or taken(f)
        self.forget_merge(f)
        model = self.sup.tree.documents[doc]
        self.record_transition(doc, document_from, document_revision, drive_rev, new_rev, size, operation)
        model.update(revision=new_rev, document_revision=document_revision, size=size)
        sent = took["sent"]
        with self.commits.lock:
            self.commits.data[str(f["id"])] = {
                "base": took["source"], "rev": new_rev, "w": took["w"], "bl": took["bl"],
                "sent": sent if len(sent) <= SENT_MAX else None,
                "schema": OBSERVED_SCHEMA, "document_revision": document_revision, "operation": operation,
            }
            self.commits.save()
        self.save_model()
        self.tell_committed(f, doc, new_rev, size, took["gen"])

    def tell_committed(self, f, doc, rev, size, gen=None, mtime=None):
        if gen is None:
            gen = (f.get("dirty") or {}).get("generation", 0)
        model = self.sup.tree.documents[doc]
        document_revision = revision_token(model.get("document_revision"))
        if document_revision is None or model["revision"] != rev:
            raise CLIError("mutation_base_unavailable", "the committed revision pair is unavailable; local changes are kept")
        self.sup.tell_helper({"event": "committed", "file": f["id"], "generation": gen,
                              "source": f"v:{doc}:{rev}", "document_revision": document_revision,
                              "size": size, **({"mtime": mtime} if mtime else {})})

    def refuse(self, f, e):
        """The service refused the file's bytes for good (it cannot read
        them): not sent again until the file is written again; listed as
        unsaved with the reason meanwhile, ``refused`` so its notice says
        what to do. A wait the user ends: the same bytes would only be
        refused again, so no copy of them is made either."""
        gen = (f.get("dirty") or {}).get("generation", 0)
        self.stuck[f["id"]] = gen
        self.refusals[f["id"]] = e.error.get("code")
        self.unsaved.append({"path": f["path"], "error": e.error.get("code"), "refused": True})

    def failed(self, f, e):
        """A commit that did not go through: tried again by a later pass
        (unless the service refused its bytes for good)."""
        if isinstance(e, UploadFailed):
            self.sup.last_error = f"{f['path']}: {e}"
            self.refuse(f, e)
            return
        reason = pause_reason(e, file=True)
        if reason:
            # The mount's, not the file's: tried again once the mount resumes.
            self.paused = self.paused or MountPaused(reason, e)
            self.note({"id": f["id"]})
            return
        code = str(e.error.get("code")) if isinstance(e, CLIError) else type(e).__name__
        gen = (f.get("dirty") or {}).get("generation", 0)
        if code in LOCAL_ONLY_CODES:
            # The service keeps Git data and .env files off the drive: the
            # bytes stay here, not retried until the file is written again,
            # and the refused attempt's nonce is not owed (it never landed).
            self.drop_intent(f"nonce:{f['id']}")
            self.stuck[f["id"]] = gen
            self.refusals[f["id"]] = code
            self.kept_local.append(f["path"])
            self.local_only_kept.append(f["path"])
            return
        detail = {}
        copy = self.intents.data.get(f"conflict-copy:{f['id']}")
        if unlisted(e) and isinstance(copy, dict) and copy.get("kind") in TERMINAL_KINDS:
            # The fallback under orphaned_files was itself refused for good:
            # held with a notice that says what the drive answered.
            code, detail = "recovery_copy_refused", {"code": code}
        elif (unknown_after(e, False) or unlisted(e)) and self.end_failed(f):
            return
        if code == "file_too_large":
            limit = (e.error.get("details") or {}).get("max_bytes") or self.file_limit()
            detail = {"limit": limit} if type(limit) is int else {}
        self.__dict__.setdefault("notice_detail", {})[f["id"]] = detail
        prior = self.attempts.get(f["id"])
        count = prior[1] + 1 if prior and prior[0] == gen else 1
        if count == 1:
            self.__dict__.setdefault("first_failed", {})[f["id"]] = (gen, time.monotonic())
        self.attempts[f["id"]] = (gen, count)
        wait = backoff_wait(count)
        if code in PAYMENT_CODES | REFUSED_CODES or code == "recovery_copy_refused":
            wait = max(wait, LIMIT_WAIT)
        elif code in PERMISSION_CODES:
            wait = max(wait, PERMISSION_WAIT)
        elif code in LIMIT_CODES:
            limit = LIMIT_WAIT
            if code == "upload_limit":
                after = (e.error.get("details") or {}).get("retry_after_seconds")
                limit = float(after) if isinstance(after, (int, float)) and 0 < after <= LIMIT_WAIT else QUEUE_WAIT
            wait = max(wait, limit) if code != "upload_limit" else limit
        if code in (WAIT_CODES | {"recovery_copy_refused"}) - {"upload_limit"}:
            # Spread after the floor: files refused together (a full drive,
            # a folder without write access) do not all retry in one second.
            wait *= random.uniform(1.0, 1.5)
        self.waiting[f["id"]] = (code, time.monotonic() + wait, gen)
        self.note({"id": f["id"]})
        self.sup.last_error = f"{f['path']}: {e}"
        self.unsaved.append({"path": f["path"], "error": code, **detail})

    def file_limit(self) -> int | None:
        """The drive's limit for one file, as the mount started with it."""
        limit = (getattr(self.sup, "helper_info", None) or {}).get("max_file_bytes")
        return limit if type(limit) is int and limit > 0 else None

    def check_size(self, f):
        """A file larger than the drive's limit for one file is never sent:
        the same refusal the drive would give, at once."""
        size = (f.get("dirty") or {}).get("size", f.get("size"))
        limit = self.file_limit()
        if limit is not None and type(size) is int and size > limit:
            raise CLIError("file_too_large", "the file is larger than the drive's limit for one file; it stays "
                           "on this machine", status=413, details={"max_bytes": limit})

    def end_failed(self, f) -> bool:
        """General rule (4) for a file's own content request that keeps
        failing with an unknown or unlisted answer: once something may have
        been sent (a record of its own exists), the bound (RESCUE_AFTER
        answers and HELD_AFTER seconds) saves the content under
        ``orphaned_files`` as a potential duplicate and retires those
        records (True). With no record nothing was sent: retried."""
        fid = f["id"]
        upload = self.intents.data.get(f"upload:{fid}")
        if isinstance(upload, dict) and upload.get("server_v1") is True:
            # The server owns recovery for admitted work. An uncertain reply
            # never authorizes this process to submit a second draft copy.
            return False
        own = tuple(key for key in (f"create:{fid}", f"upload:{fid}", f"nonce:{fid}", f"patch:{fid}",
                                    f"merge:{fid}", f"mergenonce:{fid}") if key in self.intents.data)
        if not own:
            return False
        snapshot = self.intents.data.get(f"create:{fid}")
        snapshot = snapshot if isinstance(snapshot, dict) and isinstance(snapshot.get("file"), str) else None
        src = parse_source(f.get("source", ""))
        doc = src[0] if src and src[0] in self.sup.tree.documents else None
        merging = self.intents.data.get(f"merge:{fid}")
        cleanup = [self.sup.state / "patches" / f"{fid}.bin"]
        if isinstance(merging, dict) and isinstance(merging.get("kept"), str):
            cleanup.append(Path(merging["kept"]))
        if not self.end_unknown_change(f, None, doc=doc, retire=own, snapshot=snapshot, cleanup=cleanup):
            return False
        self.waiting.pop(fid, None)
        self.note({"id": fid})
        return True

    def create(self, f, done):
        if self.server_finalization():
            self.server_upload(f, done)
            return
        self.created(f, self.upload_whole(f, f["path"], None), done)

    def freeze_server_upload(self, f, replace, base_content_revision, delete_after, *, deadline=None):
        sandbox = getattr(getattr(self.sup, "api", None), "sandbox_key", False) is True
        self.check_size(f)
        took = taken(f)
        local, sha, size = self.materialize(f, deadline=deadline)
        with local.open("rb") as stream:
            os.fsync(stream.fileno())
        directory = os.open(local.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        model = self.sup.tree.documents.get(replace[0]) if replace else None
        folder = (self.sup.tree.api_folder(model.get("folder")) if model is not None else None) if replace else self.folder_for(parent_of(f["path"]), deadline=deadline)
        attempt = {"server_v1": True, "schema": OBSERVED_SCHEMA, "taken": took,
                   "file": local.name, "sha": sha, "size": size, "path": f["path"],
                   "folder": folder, "replace": list(replace) if replace else None,
                   "doc": replace[0] if replace else None,
                   "base_rev": replace[1] if replace else None,
                   "base_content_revision": (base_content_revision or replace[1]) if replace else None,
                   "node": f"{f['id']}:server:{uuid.uuid4().hex}"}
        if sandbox:
            attempt["mount_replay_key"] = secrets.token_hex(32)
            attempt["mount_replay_started"] = time.time()
        if delete_after is not None:
            attempt["delete_after"] = {"document": delete_after[0], "revision": delete_after[1]}
        previous = self.intents.data.get(f"merged:{f['id']}")
        source = parse_source(took["source"])
        if (replace and isinstance(previous, dict) and previous.get("doc") == replace[0]
                and previous.get("server_upload_id") and source and source[1] != previous.get("rev")):
            attempt["merge_base_upload_id"] = previous["server_upload_id"]
            if sandbox and previous.get("mount_replay_key"):
                attempt["merge_base_replay_key"] = previous["mount_replay_key"]
        with self.intents.lock:
            self.intents.data[f"upload:{f['id']}"] = attempt
            self.intents.save()
        return attempt

    def sync_server_file(self, f, done, *, attempt=None, visible=True, first_status=None):
        """Keep one failed attempt in recovery and let the other files proceed."""
        try:
            self.server_upload(f, done, attempt=attempt, visible=visible, first_status=first_status)
        except (CLIError, OSError, self.m.Stale) as error:
            self.failed(f, error)
            if self.paused:
                raise self.paused
            if (getattr(self.sup, "flush_deadline", None) is not None
                    and isinstance(error, CLIError) and error.error.get("status") == 429):
                saved = self.intents.data.get(f"upload:{f['id']}")
                if isinstance(saved, dict) and saved.get("server_v1") is True:
                    self.defer_flush_receipt(f, saved, receipt_throttle_delay(error))

    def schedule_flush_receipt(self, retry_at):
        if getattr(self.sup, "flush_deadline", None) is not None:
            scheduled = getattr(self, "flush_receipt_retry_at", None)
            self.flush_receipt_retry_at = retry_at if scheduled is None else min(scheduled, retry_at)

    def defer_flush_receipt(self, f, attempt, delay):
        retry_at = time.monotonic() + delay
        self.waiting[f["id"]] = ("commit_receipt_pending", retry_at, attempt["taken"]["gen"])
        self.schedule_flush_receipt(retry_at)

    def server_upload(self, f, done, *, replace=None, base_content_revision=None, attempt=None, delete_after=None,
                      visible=True, first_status=None):
        """Submit one frozen snapshot and adopt only the server's final result."""
        key = f"upload:{f['id']}"
        deadline = getattr(self.sup, "flush_deadline", None)
        sandbox = getattr(getattr(self.sup, "api", None), "sandbox_key", False) is True
        if attempt is None:
            attempt = self.freeze_server_upload(f, replace, base_content_revision, delete_after, deadline=deadline)
        if (not isinstance(attempt.get("file"), str)
                or not re.fullmatch(r"[0-9]+\.[0-9a-f]{8}", attempt["file"])):
            raise CLIError("state_invalid", "The saved upload snapshot is invalid; all files are kept")
        expected = Submitted(attempt["sha"], attempt["size"], attempt.get("base_rev"),
                             attempt.get("base_content_revision"), attempt.get("doc"))
        local = self.sup.state / "tmp" / attempt["file"]
        name = attempt["path"].rsplit("/", 1)[-1]
        replay_key = attempt.get("mount_replay_key")
        known_upload = attempt.get("upload")
        packed_binding = attempt.get("packed_actor_binding")
        if packed_binding is not None and known_upload and first_status is not None:
            try:
                parse_finalization(first_status, expected, upload_id=known_upload)
            except FinalizationInvalid:
                # A malformed batch member must not mask a readable receipt.
                first_status = None
        mismatched_packed_completion = False
        request = self.request
        if packed_binding is not None:
            def request(method, *args, **kwargs):
                nonlocal mismatched_packed_completion
                if method == "GET" and known_upload:
                    return self.request(method, *args, **kwargs)
                if method == "POST" and known_upload and args[0].endswith("/complete"):
                    identity = packed_identity()
                    if identity != known_upload:
                        mismatched_packed_completion = identity is not None
                        raise CLIError("invalid_response", "The saved upload identity could not be verified.")
                return self.packed_actor_request(packed_binding, method, *args, **kwargs)
        if replay_key is not None:
            started = attempt.get("mount_replay_started")
            if (not isinstance(replay_key, str) or not re.fullmatch(r"[a-f0-9]{64}", replay_key)
                    or (known_upload is not None and
                        (not isinstance(known_upload, str) or not UPLOAD_ID.fullmatch(known_upload)))
                    or (not known_upload and (type(started) not in (int, float)
                                             or not 0 <= time.time() - started < 86400))):
                raise CLIError("state_invalid", "The pending upload cannot be safely replayed; local changes are kept")
        elif sandbox and not known_upload:
            raise CLIError("state_invalid", "The saved upload has no verified recovery identity; local changes are kept")
        resume_key = mount_upload_key(self.sup.drive, attempt.get("replace"), attempt["sha"], attempt["size"],
                                      name, attempt["folder"], attempt["node"], replay_key)

        def packed_identity():
            body = create_upload_body(resume_key, attempt["sha"], attempt["size"], name, attempt["folder"])
            row, _ = self.packed_actor_request(packed_binding, "POST", f"/v1/drives/{self.sup.drive}/uploads",
                                               body, key=resume_key)
            identity = row.get("id") if isinstance(row, dict) else None
            return identity if isinstance(identity, str) and UPLOAD_ID.fullmatch(identity) else None

        def remember_upload(upload_id):
            with self.intents.lock:
                if attempt.get("upload") != upload_id:
                    attempt["upload"] = upload_id
                    self.intents.save()

        def paused_retry_delay():
            retry_at = attempt.get("paused_retry_at")
            if type(retry_at) in (int, float):
                remaining = retry_at - time.time()
                if 0 < remaining <= PAUSED_UPLOAD_RETRY_MAX:
                    return remaining
            return 0.0

        def remember_paused(upload_id):
            with self.intents.lock:
                if attempt.get("upload") == upload_id and paused_retry_delay():
                    return False
                attempt["upload"] = upload_id
                # Save before sending completion so a lost response or a
                # supervisor restart cannot start a tight reauthorization loop.
                attempt["paused_retry_at"] = time.time() + random.uniform(30, PAUSED_UPLOAD_RETRY_MAX)
                self.intents.save()
            return True

        try:
            status = first_status
            if known_upload and replay_key is not None:
                try:
                    self.sup.counter.add("upload_status")
                    status = request("GET", f"/v1/drives/{self.sup.drive}/uploads/{known_upload}")[0]
                except CLIError as error:
                    if error.error.get("code") != "not_found":
                        raise
            if known_upload and (replay_key is None or (
                    isinstance(status, dict) and status.get("state") not in ("awaiting_content", "received", "paused"))):
                result = upload_status(request, self.sup.drive, self.sup.counter, known_upload,
                                       0, expected=expected, first_status=status, resume_key=resume_key,
                                       remember_paused=remember_paused, deadline=deadline)
            else:
                result = upload_file(request, self.sup.drive, self.sup.counter, local,
                                     attempt["sha"], attempt["size"], name,
                                     attempt["folder"], attempt.get("replace"), node=attempt["node"],
                                     wait=self.upload_wait if deadline is None else 0, server_protocol=True,
                                     base_content_revision=attempt.get("base_content_revision"),
                                     merge_base_upload_id=attempt.get("merge_base_upload_id"), replay_key=replay_key,
                                     known_upload=known_upload, remember_upload=remember_upload if replay_key else None,
                                     merge_base_replay_key=attempt.get("merge_base_replay_key"),
                                     packed_replay=packed_binding is not None, remember_paused=remember_paused,
                                     deadline=deadline)
        except UploadPaused as error:
            code = error.error.get("code")
            generation = (f.get("dirty") or {}).get("generation", 0)
            self.waiting[f["id"]] = (code, time.monotonic() + (paused_retry_delay() or 30.0), generation)
            self.sup.last_error = str(error)
            self.unsaved.append({"path": f["path"], "error": code})
            return
        except Pending as error:
            with self.intents.lock:
                attempt["upload"] = error.upload_id
                self.intents.save()
            if deadline is not None and error.retry_after is not None:
                self.defer_flush_receipt(f, attempt, error.retry_after)
            self.note({"id": f["id"]})
            return
        except UploadFailed as error:
            if packed_binding is not None and known_upload:
                try:
                    identity = packed_identity()
                except CLIError:
                    identity = None
                if identity != known_upload:
                    self.defer_packed_receipt(f, attempt, retry_create=bool(identity))
                    return
            # A definitive server refusal closes this exact snapshot. Keep
            # its journal and bytes recoverable; a newer generation may start
            # a new operation, while the same generation remains visibly held.
            with self.intents.lock:
                self.intents.data[f"unknown:server-failed:{key}"] = {**attempt, "error": error.error}
                self.intents.data.pop(key, None)
                self.intents.save()
            if attempt["taken"]["gen"] == (f.get("dirty") or {}).get("generation", 0):
                self.refuse(f, error)
            else:
                self.note({"id": f["id"]})
            return
        except CLIError as error:
            if mismatched_packed_completion:
                self.defer_packed_receipt(f, attempt, retry_create=True)
                return
            # An admitted server operation remains the only authority over its
            # result. Neither a timeout nor an access pause creates a local copy.
            if attempt.get("upload"):
                if pause_reason(error, file=True):
                    raise
                if deadline is not None and error.error.get("status") == 429:
                    self.defer_flush_receipt(f, attempt, receipt_throttle_delay(error))
                self.sup.last_error = str(error)
                self.unsaved.append({"path": f["path"], "error": error.error.get("code")})
                self.note({"id": f["id"]})
                return
            raise
        if not isinstance(result, Finalization):
            raise CLIError("invalid_response", "The upload has no verified server finalization; local changes are kept")
        if packed_binding is not None:
            matches = (result.original.external_id == str(uuid.uuid5(UPLOAD_NAMESPACE, resume_key))
                       if result.outcome == "committed" else packed_identity() == result.upload_id)
            if not matches:
                # Retry the original member key. A misassociated receipt
                # cannot bind the local layer or authorize releasing its bytes.
                self.defer_packed_receipt(f, attempt, retry_create=True)
                return
        recovery_already_observed = False
        if attempt.get("verify_after_packed_transfer"):
            for file in (result.original, result.recovery):
                if file is None:
                    continue
                head = self.document(file.id)
                current = self.rec_of(head) if head else None
                if not current or revision_token(current.get("document_revision")) != revision_token(file.revision):
                    error = CLIError("mutation_base_unavailable",
                                     "The file changed after upload. The local draft and receipt are kept.")
                    self.sup.last_error = str(error)
                    self.refuse(f, error)
                    return
            recovery_already_observed = bool(result.recovery and result.recovery.id in self.visible_documents)
        if visible and recovery_already_observed:
            # The directory feed has already shown the copy. Reuse that
            # document rather than asking the helper to make a second name.
            bound = (parse_source(f["source"]) or (None,))[0] == result.recovery.id
            if not bound and (f["path"] != attempt["path"] or
                              (f.get("dirty") or {}).get("generation", 0) != attempt["taken"]["gen"]):
                error = CLIError("mutation_base_unavailable", "The local draft changed while its recovery copy was published.")
                self.sup.last_error = str(error)
                self.refuse(f, error)
                return
            self.adopt_absent_server_finalization(f, attempt, result, done)
            if not bound:
                self.settle_new_path(f, {**attempt, "row": document_snapshot(result.recovery, result.upload_id)})
        elif visible:
            self.adopt_server_finalization(f, attempt, result, done)
        else:
            self.adopt_absent_server_finalization(f, attempt, result, done)
        if attempt.get("delete_after") and result.outcome in {"committed", "merged"}:
            target = attempt["delete_after"]
            if result.original is None or result.original.id == target["document"]:
                raise CLIError("invalid_response", "The moved copy did not return a distinct file; originals are kept")
            # The destination receipt and local binding exist before the
            # original's exact observed revision is conditionally removed.
            self.delete(target["document"], target["revision"], done)
        with self.intents.lock:
            self.intents.data.pop(key, None)
            self.intents.save()
        # The committed draft snapshot remains a local base while a newer
        # helper generation still sits on its earlier source revision.
        if not visible or result.outcome not in {"committed", "merged"}:
            local.unlink(missing_ok=True)

    def defer_packed_receipt(self, f, attempt, *, retry_create):
        if retry_create:
            with self.intents.lock:
                attempt.pop("upload", None)
                self.intents.save()
        self.unsaved.append({"path": f["path"], "error": "commit_receipt_pending"})
        self.note({"id": f["id"]})

    def adopt_absent_server_finalization(self, f, attempt, result, done):
        """Record an issued operation's receipt after its local inode disappears."""
        original = document_snapshot(result.original, result.upload_id) if result.original else None
        recovery = document_snapshot(result.recovery, result.upload_id) if result.recovery else None
        for row in (original, recovery):
            if row is None:
                continue
            self.m.ensure_folder(SimpleNamespace(request=self.request), self.sup.drive, self.sup.tree,
                                 row.get("folder_id"), self.sup.counter)
            rec = self.rec_of(row)
            model = self.sup.tree.documents.get(row["id"])
            if model is None or int(model.get("document_revision") or 0) <= int(rec["document_revision"]):
                self.sup.tree.documents[row["id"]] = rec
        took = attempt["taken"]
        if result.outcome in {"committed", "merged"}:
            rec = self.rec_of(original)
            source = parse_source(took["source"])
            if source and source[0] == original["id"] == attempt.get("doc"):
                self.record_transition(original["id"], attempt["base_rev"], rec["document_revision"],
                                       source[1], rec["revision"], rec["size"], rec["operation"])
            if result.submitted.document_id is None or took["source"] == "new":
                self.remember_created(f, original["id"], rec, took, force=True,
                                      created_path=attempt["path"] if result.submitted.document_id is None else None)
                with self.commits.lock:
                    self.commits.data[str(f["id"])]["created_from"] = took["source"]
                    self.commits.save()
            if result.outcome == "merged":
                done["merged"] = done.get("merged", 0) + 1
        elif recovery is not None:
            # The server-created recovery file remains visible independently
            # of the removed draft. No namespace intent may delete it merely
            # because it once shared that draft's inode.
            from .mount_namespace import save_note

            _, paths, _ = self.sup.tree.layout()
            save_note(self, "recovered", {"kind": result.outcome, "path": attempt["path"],
                                          "copy": paths.get(recovery["id"], recovery["filename"])})
        self.save_model()
        done["uploaded"] += 1

    def adopt_server_finalization(self, f, attempt, result, done):
        original = document_snapshot(result.original, result.upload_id) if result.original else None
        recovery = document_snapshot(result.recovery, result.upload_id) if result.recovery else None
        for row in (original, recovery):
            if row is not None:
                self.m.ensure_folder(SimpleNamespace(request=self.request), self.sup.drive, self.sup.tree,
                                     row.get("folder_id"), self.sup.counter)
        took = attempt["taken"]
        if result.outcome in {"committed", "merged"}:
            doc = original["id"]
            info = (self.sup.state / "tmp" / attempt["file"]).stat()
            submitted_snapshot = {"file": attempt["file"], "source": took["source"], "size": attempt["size"],
                                  "sha": attempt["sha"], "path": attempt["path"],
                                  "identity": [info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size]}
            generation = took["gen"]
            current_generation = (f.get("dirty") or {}).get("generation", 0)
            head = self.sup.tree.documents.get(doc)
            newer_head = head and int(head.get("document_revision") or head["revision"]) > int(result.original.revision)
            if (not newer_head and generation != current_generation and f["path"] == attempt["path"]
                    and self.draft_matches_upload(f, submitted_snapshot)):
                generation = current_generation
            receipt_record = self.rec_of(original)
            if not newer_head:
                self.sup.tree.documents[doc] = receipt_record
            with self.intents.lock:
                self.intents.data[f"merged:{f['id']}"] = {"doc": doc,
                    "rev": result.original.content_revision, "schema": OBSERVED_SCHEMA,
                    "document_revision": result.original.revision, "operation": f"upload:{result.upload_id}",
                    "server_upload_id": result.upload_id, "submitted_snapshot": submitted_snapshot}
                if (not newer_head and result.submitted.document_id == doc
                        and result.original.filename == attempt["path"].rsplit("/", 1)[-1]
                        and result.original.folder_id == attempt.get("folder")):
                    self.intents.data[f"merged:{f['id']}"]["namespace_adoption"] = {
                        "generation": generation, "document_from": took["document_revision"],
                        "size": result.original.size_bytes, "remote_path": attempt["path"],
                    }
                if attempt.get("mount_replay_key"):
                    self.intents.data[f"merged:{f['id']}"]["mount_replay_key"] = attempt["mount_replay_key"]
                self.intents.save()
            if result.submitted.document_id is None or took["source"] == "new":
                self.remember_created(f, doc, receipt_record, took, force=True,
                                      created_path=attempt["path"] if result.submitted.document_id is None else None)
                with self.commits.lock:
                    self.commits.data[str(f["id"])]["created_from"] = took["source"]
                    self.commits.save()
            self.save_model()
            done["uploaded"] += 1
            if result.outcome == "merged":
                done["merged"] = done.get("merged", 0) + 1
            if not newer_head:
                self.tell_committed(f, doc, result.original.content_revision, result.original.size_bytes,
                                    generation, mtime=int(time.time() * 1000))
            self.note({"id": f["id"]})
            return
        self.sup.tree.documents[recovery["id"]] = self.rec_of(recovery)
        if original:
            self.sup.tree.documents[original["id"]] = self.rec_of(original)
        self.save_model()
        if result.outcome == "conflict":
            self.finish_conflict(f, {"doc": original["id"], "path": attempt["path"],
                                    "name": recovery["filename"], "binary": self.binary(f)}, recovery, took,
                                 drive_row=original)
        else:
            recovered = {**attempt, "row": recovery, "kind": "orphaned", "name": recovery["filename"],
                         "dest": "/" + rn.ORPHANED_FOLDER}
            self.show_recovered(recovered)
            self.finish_terminal(f, recovered)
        done["uploaded"] += 1

    def created(self, f, row, done):
        rec = self.rec_of(row)
        if rec is None:
            raise CLIError("upload_failed", "the uploaded file has no original")
        self.sup.tree.documents[row["id"]] = rec
        done["uploaded"] += 1
        self.after_upload(f, row["id"], None, rec)

    def check_create_deadline(self, deadline):
        stop = getattr(self.sup, "stop", None)
        if time.monotonic() >= deadline or (stop is not None and stop.is_set()):
            raise CLIError("timeout", "the create batch yielded; upload recovery records are kept")

    def create_request(self, cutoff, *args, **kwargs):
        self.check_create_deadline(cutoff)
        kwargs["deadline"] = min(cutoff, kwargs.get("deadline") or cutoff)
        return self.request(*args, **kwargs)

    def upload_create_attempt(self, attempt, *, deadline=None):
        """Replay an immutable create attempt, never today's changed draft."""
        flush_deadline = getattr(self.sup, "flush_deadline", None)
        if flush_deadline is not None:
            deadline = flush_deadline if deadline is None else min(deadline, flush_deadline)
        if attempt.get("schema") != OBSERVED_SCHEMA:
            raise CLIError("state_invalid", "the saved create attempt is unsupported; local changes are kept")
        name = attempt.get("file")
        if not isinstance(name, str) or not re.fullmatch(r"[0-9]+\.[a-f0-9]{8}", name):
            raise CLIError("state_invalid", "the saved upload snapshot is invalid")
        if "row" in attempt:
            return attempt["row"]
        request = self.request if deadline is None else lambda *a, **k: self.create_request(deadline, *a, **k)
        created = {"source_bytes": str(attempt["size"]), "filename": attempt["path"].rsplit("/", 1)[-1],
                   "folder_id": attempt["folder"]}
        if "upload" in attempt:
            return upload_status(request, self.sup.drive, self.sup.counter, attempt["upload"], 0, created=created)
        local = self.sup.state / "tmp" / name
        fd = os.open(local, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size != attempt["size"]:
                raise OSError("the saved upload snapshot has changed; the attempt is kept")
            digest = hashlib.sha256()
            for chunk in iter(lambda: stream.read(8 * MIB), b""):
                if deadline is not None:
                    self.check_create_deadline(deadline)
                digest.update(chunk)
        if digest.hexdigest() != attempt["sha"]:
            raise OSError("the saved upload snapshot has changed; the attempt is kept")
        went = self.__dict__.setdefault("create_went", set())

        def send(*args, **kwargs):
            # Its sent mark was saved with the batch (create_all); this
            # notes that a request did go out under it.
            went.add(attempt["node"])
            return request(*args, **kwargs)

        return upload_file(send, self.sup.drive, self.sup.counter, local, attempt["sha"], attempt["size"],
                           attempt["path"].rsplit("/", 1)[-1], attempt["folder"],
                           node=attempt["node"], wait=self.upload_wait, deadline=deadline)

    def packed_actor_request(self, binding, *args, **kwargs):
        """Check the actor again if the supervisor replaces the credentials."""
        self.bound_sync_request(kwargs)
        def send():
            api = self.sup.api
            discover = getattr(api, "packed_upload", None)
            capability = self.read_upload_capability(discover) if discover is not None else None
            if not isinstance(capability, dict) or capability.get("actor_binding") != binding:
                raise CLIError("state_invalid", "Sign in with the original upload account. Local changes are kept.")
            return api.request(*args, **kwargs)

        progress = getattr(self.sup, "report_sync_progress", None)
        if progress is not None:
            kwargs["progress"] = progress
        return self.sup.call(send)

    def packed_receipts(self, files):
        """Read pending pack members together, leaving receipt adoption per file."""
        if time.monotonic() < self.packed_status_retry_at:
            return {}
        batches: dict[str, set[str]] = {}
        remaining_ids = PACK_MAX_FILES
        for f in files:
            attempt = self.intents.data.get(f"upload:{f['id']}")
            if not isinstance(attempt, dict) or attempt.get("server_v1") is not True:
                continue
            binding, upload = attempt.get("packed_actor_binding"), attempt.get("upload")
            if (not isinstance(binding, str) or not re.fullmatch(r"[a-f0-9]{64}", binding)
                    or not isinstance(upload, str) or not UPLOAD_ID.fullmatch(upload)):
                continue
            inode = f["id"]
            generation = (f.get("dirty") or {}).get("generation", 0)
            wait = self.waiting.get(inode)
            if (f"create:{inode}" in self.intents.data or self.stuck.get(inode) == generation
                    or (wait and wait[1] > time.monotonic()
                        and (wait[0] == "commit_receipt_pending" or (wait[2] == generation and not self.flushing)))
                    or not self.settled(f)):
                continue
            batches.setdefault(binding, set()).add(upload)
            remaining_ids -= 1
            if not remaining_ids:
                break
        receipts = {}
        deadline = min(time.monotonic() + 5, getattr(self.sup, "flush_deadline", None) or float("inf"))
        for binding, ids in batches.items():
            if len(ids) < 2 or time.monotonic() >= deadline:
                continue
            self.sup.counter.add("upload_pack_status")
            try:
                response, _ = self.packed_actor_request(
                    binding, "POST", f"/v1/drives/{self.sup.drive}/uploads/pack/status",
                    {"ids": sorted(ids)}, deadline=deadline, attempts=1,
                )
            except CLIError as error:
                if error.error.get("status") == 429:
                    # Do not turn one throttled call into a burst of reads.
                    self.packed_status_retry_at = time.monotonic() + receipt_throttle_delay(error)
                    break
                # Older or unavailable servers still support the individual read.
                continue
            rows = response.get("files") if isinstance(response, dict) else None
            if not isinstance(rows, list) or len(rows) > len(ids):
                continue
            seen = set()
            for row in rows:
                upload = row.get("id") if isinstance(row, dict) else None
                if not isinstance(upload, str) or upload not in ids:
                    continue
                cache_key = (binding, upload)
                if upload in seen:
                    receipts.pop(cache_key, None)
                elif isinstance(row.get("state"), str):
                    receipts[cache_key] = row
                seen.add(upload)
        return receipts

    def packed_new_uploads(self, files, done) -> set[int]:
        """Send one bounded pack of new files with durable per-file attempts."""
        api = self.sup.api
        discover = getattr(api, "packed_upload", None)
        if len(files) < 2 or discover is None or getattr(api, "sandbox_key", False) is True:
            return set()
        capability = self.read_upload_capability(discover)
        if not isinstance(capability, dict) or type(capability.get("version")) is not int or capability["version"] != 1:
            return set()
        binding = capability.get("actor_binding")
        limits = [capability.get(key) for key in ("max_files", "max_bytes", "max_file_bytes")]
        if not isinstance(binding, str) or not re.fullmatch(r"[a-f0-9]{64}", binding) or any(
                type(limit) is not int or limit <= 0 for limit in limits):
            return set()
        max_files, max_bytes, max_file_bytes = limits
        if max_files < 2:
            return set()
        max_bytes = min(max_bytes, MAX_BATCH_BYTES)
        deadline = min(time.monotonic() + CREATE_BATCH_SECONDS,
                       getattr(self.sup, "flush_deadline", None) or float("inf"))
        entries, parts, staged = [], [], {}
        skipped = set()
        fingerprints = set()
        byte_count = 0
        for f in files:
            if len(entries) >= min(max_files, PACK_MAX_FILES):
                break
            inode = f["id"]
            size = (f.get("dirty") or {}).get("size", f.get("size"))
            if (f.get("source") != "new" or f"create:{inode}" in self.intents.data
                    or f"upload:{inode}" in self.intents.data
                    or type(size) is not int or not 0 <= size <= max_file_bytes or size + byte_count >= max_bytes):
                continue
            try:
                attempt = self.freeze_server_upload(f, None, None, None, deadline=deadline)
                fingerprint = (attempt["sha"], size)
                if fingerprint in fingerprints:
                    # Nonterminal server receipts only identify the submitted
                    # bytes and echoed member key. Keep identical submissions
                    # in separate requests so they cannot be interchanged.
                    continue
                name = attempt["path"].rsplit("/", 1)[-1]
                key = key_for("upload", self.sup.drive, None, attempt["sha"], size, name,
                              attempt["folder"], attempt["node"])
                entry = {"key": key, "upload": create_upload_body(key, attempt["sha"], size, name, attempt["folder"])}
                candidate = encoded({"files": [*entries, entry]})
                if len(candidate) > PACK_MANIFEST_BYTES or 4 + len(candidate) + byte_count + size > max_bytes:
                    break
                data = read_packed_snapshot(self.sup.state / "tmp" / attempt["file"], size, attempt["sha"])
            except (CLIError, OSError, self.m.Stale) as error:
                # No file in this pack has been submitted yet. Keep the
                # original helper layer and never fall back to this snapshot.
                self.drop_intent(f"upload:{inode}")
                skipped.add(inode)
                self.failed(f, error)
                if self.paused:
                    raise self.paused
                continue
            entries.append(entry)
            parts.append(data)
            staged[key] = (f, attempt)
            fingerprints.add(fingerprint)
            byte_count += size
        if len(staged) < 2:
            return skipped
        self.check_create_deadline(deadline)
        transfer = getattr(self.sup, "transfer_packed_upload", None)
        with self.intents.lock:
            for _, attempt in staged.values():
                attempt["packed_actor_binding"] = binding
                if transfer is not None:
                    attempt["verify_after_packed_transfer"] = True
            self.intents.save()
        manifest = encoded({"files": entries})
        progress = getattr(self.sup, "sync_progress", None)
        if progress is not None:
            progress({"phase": "uploading", "remaining_creates": len(files)})
        self.sup.counter.add("upload_pack")
        body = b"".join([len(manifest).to_bytes(4, "big"), manifest, *parts])

        def send():
            return self.packed_actor_request(
                binding, "POST", f"/v1/drives/{self.sup.drive}/uploads/pack", content=body,
                headers={"Content-Type": PACK_CONTENT_TYPE}, key=hashlib.sha256(manifest).hexdigest(), deadline=deadline,
            )

        (response, _), view_changed = transfer(send) if transfer is not None else (send(), False)
        rows = response.get("files") if isinstance(response, dict) else None
        if not isinstance(rows, list) or len(rows) != len(staged) or any(
                not isinstance(row, dict) or not isinstance(row.get("key"), str) for row in rows):
            raise CLIError("invalid_response", "The packed upload receipts are unavailable. Local changes are kept.")
        by_key = {row["key"]: row for row in rows}
        if by_key.keys() != staged.keys():
            raise CLIError("invalid_response", "The packed upload receipts do not match. Local changes are kept.")
        confirmed = []
        for key, (f, attempt) in staged.items():
            row = by_key[key]
            try:
                result = parse_finalization(row, Submitted(attempt["sha"], attempt["size"], None, None))
            except FinalizationInvalid:
                # Retry the same create body and key. An error row or an
                # unreadable receipt cannot authorize a different attempt.
                self.note({"id": f["id"]})
                continue
            confirmed.append((f, attempt, row, result.upload_id))
        if len({upload_id for _, _, _, upload_id in confirmed}) != len(confirmed):
            raise CLIError("invalid_response", "The packed upload reused an upload identity. Local changes are kept.")
        with self.intents.lock:
            if not view_changed:
                for _, attempt in staged.values():
                    attempt.pop("verify_after_packed_transfer", None)
            for _, attempt, _, upload_id in confirmed:
                attempt["upload"] = upload_id
            self.intents.save()
        if view_changed:
            # The frozen attempts and verified upload IDs are durable. The
            # helper may now have different paths or generations. Replan
            # before adopting receipts or running any remaining mutations.
            raise MountViewChanged
        for f, attempt, row, _ in confirmed:
            self.sync_server_file(f, done, attempt=attempt, first_status=row)
        return skipped | {f["id"] for f, _ in staged.values()}

    def create_all(self, files, done, *, unshown=frozenset()):
        """Bound work and whole-ledger writes to one recoverable create batch.

        Snapshots and attempt identities precede remote writes. Accepted rows
        precede commit/model persistence, which precedes helper ACKs. A crash
        at any boundary replays the saved attempt or receipt, not a new upload.
        """
        done["remaining_creates"] = len(files)
        if self.server_finalization():
            self.create_ready = len(files) > CREATE_BATCH
            batch = files[:CREATE_BATCH]
            # Reconcile hidden snapshots through the ordinary recovery path.
            packed = self.packed_new_uploads(batch, done) if not unshown else set()
            for f in batch:
                if f["id"] in packed:
                    done["remaining_creates"] -= 1
                    continue
                existing = self.intents.data.get(f"create:{f['id']}")
                if existing is not None:
                    # Exact older attempts reconcile under their original ID.
                    # A fresh server operation must never race that receipt.
                    try:
                        row = self.upload_create_attempt(existing)
                    except (UploadFailed, UploadExpired):
                        with self.intents.lock:
                            self.intents.data[f"unknown:legacy-closed:create:{f['id']}"] = existing
                            self.intents.data.pop(f"create:{f['id']}", None)
                            self.intents.save()
                    except (Pending, CLIError):
                        self.note({"id": f["id"]})
                        self.unsaved.append({"path": f["path"], "error": "commit_receipt_pending"})
                        continue
                    else:
                        self.created(f, row, done)
                        self.drop_intent(f"create:{f['id']}")
                        done["remaining_creates"] -= 1
                        continue
                self.sync_server_file(f, done, attempt=self.intents.data.get(f"upload:{f['id']}"))
                done["remaining_creates"] -= 1
            for f in files[CREATE_BATCH:]:
                self.note({"id": f["id"]})
            return
        deadline = min(time.monotonic() + CREATE_BATCH_SECONDS,
                       getattr(self.sup, "flush_deadline", None) or float("inf"))
        # A transport that ignores its deadline may still have a worker. Do
        # not multiply workers or race another attempt against that request.
        late = getattr(self, "_create_late", {})
        if any(not future.done() for future in late):
            for f in files:
                self.note({"id": f["id"]})
            return
        if late:
            for future, f in late.items():
                if future.cancelled():
                    continue
                _, row, error = future.result()
                attempt = self.intents.data.get(f"create:{f['id']}")
                if attempt is not None:
                    if row is not None:
                        attempt["row"] = row
                    elif isinstance(error, Pending):
                        attempt["upload"] = error.upload_id
            with self.intents.lock:
                self.intents.save()
            self._create_late = {}
        self._create_running = []
        self.create_ready = len(files) > CREATE_BATCH
        for f in files[CREATE_BATCH:]:
            self.note({"id": f["id"]})
        if not files:
            return
        todo = []
        for f in files[:CREATE_BATCH]:
            try:
                self.check_create_deadline(deadline)
                key = f"create:{f['id']}"
                if key not in self.intents.data:
                    if f"nonce:{f['id']}" in self.intents.data:
                        if self.end_unknown_change(f, None, doc=None, retire=(f"nonce:{f['id']}",)):
                            # An upload begun with no snapshot saved, past
                            # the bound: the draft is a potential duplicate.
                            self.note({"id": f["id"]})
                            continue
                        raise CLIError("mutation_base_unavailable",
                                       "an earlier upload has no saved snapshot; its recovery records are kept")
                    self.check_size(f)
                    folder = self.folder_for(parent_of(f["path"]), deadline=deadline)
                    took = taken(f)
                    local, sha, size = self.materialize(f, deadline=deadline)
                    # The snapshot must survive the same crash as its intent.
                    with local.open("rb") as stream:
                        os.fsync(stream.fileno())
                    fd = os.open(local.parent, os.O_RDONLY)
                    try:
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                    nonce = uuid.uuid4().hex
                    self.intents.data[key] = {
                        "schema": OBSERVED_SCHEMA, "taken": took, "path": f["path"], "folder": folder,
                        "node": f"{f['id']}:{nonce}", "file": local.name, "sha": sha, "size": size,
                    }
            except (CLIError, OSError) as e:
                self.failed(f, e)
                continue
            todo.append(f)
        # Which of them were sent before (their answers answer a retry); all
        # are marked sent in the write below, before any request goes out.
        retried = {}
        for f in todo:
            attempt = self.intents.data[f"create:{f['id']}"]
            retried[f["id"]] = attempt.get("sent") == attempt["node"]
            attempt["sent"] = attempt["node"]
        went = self.__dict__.setdefault("create_went", set())
        went.difference_update(self.intents.data[f"create:{f['id']}"]["node"] for f in todo)

        def unsent(f):
            # Nothing went out under a first send's mark (it failed or was
            # cancelled before its first request): still a first send. A
            # crash before the next write keeps the mark, which only ever
            # turns a refusal into an unknown outcome.
            attempt = self.intents.data.get(f"create:{f['id']}")
            if attempt is not None and not retried.get(f["id"], True) and attempt["node"] not in went:
                attempt.pop("sent", None)

        # One durable write for all attempts, before any worker can send bytes.
        with self.intents.lock:
            self.intents.save()

        def progress(phase, completed=0):
            hook = getattr(self.sup, "sync_progress", None)
            if hook is not None:
                hook({"phase": phase, "completed_creates": completed,
                      "remaining_creates": len(files) - completed})

        def up(f):
            try:
                return f, self.upload_whole(f, f["path"], None, deadline=deadline), None
            except Exception as e:  # noqa: BLE001
                return f, None, e

        results = []
        if todo:
            pool = concurrent.futures.ThreadPoolExecutor(min(UPLOAD_WORKERS, len(todo)))
            jobs = {pool.submit(up, f): f for f in todo}
            pending = set(jobs)
            try:
                while pending:
                    stop = getattr(self.sup, "stop", None)
                    if time.monotonic() >= deadline or (stop is not None and stop.is_set()):
                        break
                    ready, pending = concurrent.futures.wait(pending, timeout=0.2,
                                                             return_when=concurrent.futures.FIRST_COMPLETED)
                    results.extend(future.result() for future in ready)
                    progress("create_upload")
            finally:
                for future in pending:
                    f = jobs[future]
                    if future.cancel():
                        unsent(f)
                    self.note({"id": f["id"]})
                    self.unsaved.append({"path": f["path"], "error": "commit_receipt_pending"})
                self._create_running = [future for future in pending if not future.done()]
                self._create_late = {future: jobs[future] for future in pending if not future.cancelled()}
                pool.shutdown(wait=False, cancel_futures=True)
        unexpected = None
        accepted = []
        discarded = []
        for f, row, e in results:
            attempt = self.intents.data[f"create:{f['id']}"]
            try:
                if e is not None:
                    unsent(f)
                    raise e
                rec = self.rec_of(row)
                if rec is None:
                    raise CLIError("upload_failed", "the uploaded file has no original")
                attempt["row"] = row
                self.intents.data[f"created:{f['id']}"] = row["id"]
                self.intents.data.pop(f"nonce:{f['id']}", None)
                self.intents.data.pop(f"upload:{f['id']}", None)
                accepted.append((f, attempt, row["id"], rec))
            except Pending as err:
                attempt["upload"] = err.upload_id
                self.intents.data[f"upload:{f['id']}"] = {
                    "upload": err.upload_id, "doc": None, "base_rev": None,
                    "taken": attempt["taken"], "conflict": None, "schema": OBSERVED_SCHEMA,
                }
                self.unsaved.append({"path": f["path"], "error": "commit_receipt_pending"})
                self.note({"id": f["id"]})
                # Unconfirmed past the bound: the create's snapshot becomes a
                # potential duplicate (its records retired in the same save).
                self.end_unknown_change(f, err, doc=None, snapshot=attempt,
                                        retire=(f"create:{f['id']}", f"upload:{f['id']}", f"nonce:{f['id']}"))
            except (CLIError, OSError, self.m.Stale) as err:
                # an attempt aimed at a folder that no longer exists
                # is refused for good on its first send (nothing was sent
                # under its key before): it is planned again, under a new
                # identity, in the folder its path has now (made again when
                # it was deleted). Answering a retry, the refusal proves
                # nothing about the earlier send (unknown_after): the same
                # attempt is replayed and ended by the bound, never planned
                # again beside a copy that may have landed.
                retry = retried.get(f["id"], True)
                terminal = isinstance(err, (UploadFailed, UploadExpired)) or (
                    isinstance(err, CLIError) and err.error.get("code") in LOCAL_ONLY_CODES) or (
                    not retry and isinstance(err, CLIError) and err.error.get("code") in {"folder_not_found", *REFUSED_CODES})
                if terminal:
                    # A terminal receipt permits a later, new attempt.
                    self.intents.data.pop(f"create:{f['id']}")
                    self.intents.data.pop(f"upload:{f['id']}", None)
                    discarded.append(attempt)
                if terminal and attempt["taken"]["gen"] != (f.get("dirty") or {}).get("generation", 0):
                    self.note({"id": f["id"]})
                elif not terminal and self.end_unknown_change(
                        f, err, doc=None, snapshot=attempt, retry=retry,
                        retire=(f"create:{f['id']}", f"upload:{f['id']}", f"nonce:{f['id']}")):
                    # A timeout or server error, replayed past the bound.
                    self.note({"id": f["id"]})
                else:
                    self.failed(f, err)
            except Exception as err:  # noqa: BLE001
                self.failed(f, err)
                unexpected = unexpected or err
        # Receipts remain until every model/commit write and ACK succeeded.
        with self.intents.lock:
            self.intents.save()
        for attempt in discarded:
            (self.sup.state / "tmp" / attempt["file"]).unlink(missing_ok=True)
        if accepted:
            with self.commits.lock:
                for f, attempt, doc, rec in accepted:
                    took = attempt["taken"]
                    self.commits.data[str(f["id"])] = {
                        "base": "new", "rev": rec["revision"], "w": took["w"], "bl": 0,
                        "sent": took["sent"], "schema": OBSERVED_SCHEMA,
                        "document_revision": rec.get("document_revision"), "operation": rec.get("operation"),
                        "created_path": attempt["path"], "generation": took["gen"], "size": rec["size"],
                    }
                    model = self.sup.tree.documents.get(doc)
                    if model is None or (model.get("document_revision"), model.get("revision")) == (
                            rec.get("document_revision"), rec.get("revision")):
                        self.sup.tree.documents[doc] = rec
                self.commits.save()
            self.save_model()
            for f, attempt, doc, rec in accepted:
                if f["id"] not in unshown:
                    # ACK the immutable receipt pair, never a newer feed head.
                    # Later local generations keep their draft and reconcile
                    # against this original commit on the next pass.
                    self.sup.tell_helper({"event": "committed", "file": f["id"],
                        "generation": attempt["taken"]["gen"], "source": f"v:{doc}:{rec['revision']}",
                        "document_revision": rec["document_revision"], "size": rec["size"]})
                self.attempts.pop(f["id"], None)
            with self.intents.lock:
                for f, _, _, _ in accepted:
                    self.intents.data.pop(self.unknown_key(f"change:{f['id']}"), None)
                    self.intents.data.pop(f"create:{f['id']}")
                self.intents.save()
            # Cleanup follows durable retirement, never the other way round.
            for _, attempt, _, _ in accepted:
                (self.sup.state / "tmp" / attempt["file"]).unlink(missing_ok=True)
            done["uploaded"] += len(accepted)
            done["remaining_creates"] -= len(accepted)
            progress("create_committed", len(accepted))
        if unexpected is not None:
            raise unexpected

    def replace(self, f, old, done):
        # An atomic-save inode says "new", so neither its source nor the
        # absent old inode proves which revision the editor read. The model
        # may already include another writer's changes. Preserve both until
        # an explicit original-base edit or conflict resolution is possible.
        key = f"atomic-save:{f['id']}:{old}"
        with self.intents.lock:
            if key not in self.intents.data:
                self.intents.data[key] = {"doc": old}
                self.intents.save()
        self.protected_targets.add(old)
        self.referenced.add(old)
        if self.server_finalization():
            self.server_upload(f, done)
            return
        self.conflict(f, old, done)

    def atomic_save_targets(self, at_home):
        """Hold targets until the helper positively shows them again.

        Absence after a failed, renamed or removed draft is not a deletion
        request for the occupied document. This survives supervisor restart.
        """
        protected = set()
        changed = False
        with self.intents.lock:
            for key, value in list(self.intents.data.items()):
                if not key.startswith("atomic-save:"):
                    continue
                doc = value["doc"]
                if self.scope is not None and doc in self.scope.documents:
                    protected.add(doc)
                    continue
                if doc in at_home:
                    self.intents.data.pop(key)
                    changed = True
                else:
                    protected.add(doc)
            if changed:
                self.intents.save()
        return protected

    def delete(self, doc, expected_revision, done):
        model = self.sup.tree.documents.get(doc)
        if model is None:
            return
        name = (model.get("filename") or "").rsplit("/", 1)[-1]
        self.sup.counter.add("delete")
        try:
            self.api("DELETE", f"/v1/drives/{self.sup.drive}/documents/{doc}",
                     headers={"If-Match": f'"{expected_revision}"'}, key=key_for("delete", doc, expected_revision, name))
        except CLIError as e:
            if e.error.get("code") not in {"not_found"}:
                raise
        self.sup.tree.documents.pop(doc, None)
        self.save_model()
        done["deleted"] += 1

    def merge(self, f, doc, base_rev, drive_rev, done) -> bool:
        """A text file changed here and on the drive since ``base_rev``: when
        the two sides' changes do not overlap, the drive gets both as a new
        version over ``drive_rev`` (conditional, so a third writer still
        loses cleanly) and the file shows it, with a new time. False keeps
        both as before: not text, too large, a version no longer readable,
        overlapping changes, or a helper that cannot show the new time."""
        model = self.sup.tree.documents[doc]
        d = f["dirty"]
        key = f"merge:{f['id']}"
        it = self.intents.data.get(key)
        retire = (key, f"mergenonce:{f['id']}")
        if it and (not isinstance(it, dict) or it.get("schema") != OBSERVED_SCHEMA):
            # Past the bound the draft is saved as a potential duplicate.
            self.end_unknown_change(f, None, doc=doc, retire=retire)
            raise Pending("merge")
        if it and it.get("doc") != doc:
            self.abandon_merge(key, it)
            it = None
        if it:
            # A merge sent before and not accepted yet holds the file (a
            # second one would race it), whatever was written since.
            kept = (Path(it["kept"]),) if it.get("kept") else ()
            try:
                row = upload_status(self.request, self.sup.drive, self.sup.counter, it["upload"], 0)
            except Pending as p:
                # Unconfirmed past the bound: the draft is a potential
                # duplicate now and the merge record goes with it.
                self.end_unknown_change(f, p, doc=doc, retire=retire, cleanup=kept)
                raise
            except UploadFailed:
                self.abandon_merge(key, it)
                return False
            except CLIError as e:
                # Network and service failures are tried again later; an
                # upload_status of its own (expired: the bytes never arrived,
                # or its document gone) is merged again below.
                if e.error.get("kind") != "local":
                    if self.end_unknown_change(f, e, doc=doc, retire=retire, cleanup=kept):
                        raise Pending("merge") from None
                    raise
                self.abandon_merge(key, it)
            else:
                self.drop_intent(key)
                return self.merged(f, doc, row, it["gen"], done, Path(it["kept"]) if it.get("kept") else None)
        if "committed_mtime" not in self.sup.helper_info.get("features", []):
            return False
        if not mergeable(model.get("format")) or max(d["size"], model["size"], f["size"]) > MERGE_MAX_BYTES:
            return False
        texts = self.merge_texts(f, doc, base_rev, drive_rev, model)
        if texts is None:
            return False
        base, ours, theirs = texts
        text = merge3(base, ours, theirs, filename=f["path"])
        if text is None:
            return False
        data = text.encode()
        gen = d.get("generation", 0)
        nkey = f"mergenonce:{f['id']}"
        with self.intents.lock:
            # A nonce saved before may have been sent: an answer under it
            # answers a retry (as upload_whole).
            retry = isinstance(self.intents.data.get(nkey), str)
            nonce = self.intents.data.setdefault(nkey, uuid.uuid4().hex)
            self.intents.save()
        # What this side is now: the base of the next merge if the file is
        # written again before it shows the merged version. Kept aside
        # until the merge lands (an abandoned merge never becomes a base).
        kept = self.merge_dir() / f"{f['id']}.{nonce}"
        write_synced(kept, ours.encode())
        tmp = self.sup.state / f".merge-{f['id']}-{nonce}"
        # Synced before the upload reads it: a crash must not leave a short
        # or empty merge body under this nonce.
        write_synced(tmp, data)
        landed = False
        try:
            row0 = self.document(doc)
            metadata = None
            if row0 is not None:
                from .uploads import replacement_metadata

                metadata = replacement_metadata(row0.get("metadata"), fmt_of(f["path"]))
            row = upload_file(self.request, self.sup.drive, self.sup.counter, tmp, hashlib.sha256(data).hexdigest(),
                              len(data), f["path"].rsplit("/", 1)[-1], self.folder_for(parent_of(f["path"])),
                              (doc, model["document_revision"], model.get("external_id")), node=f"{f['id']}:merge:{nonce}",
                              metadata=metadata, wait=self.upload_wait,
                              deadline=getattr(self.sup, "flush_deadline", None))
            landed = True
        except Pending as p:
            with self.intents.lock:
                self.intents.data[key] = {"upload": p.upload_id, "gen": gen, "doc": doc, "kept": str(kept),
                                          "schema": OBSERVED_SCHEMA, "document_revision": model["document_revision"],
                                          "content_revision": drive_rev}
                self.intents.data.pop(nkey, None)
                self.intents.save()
            landed = True  # kept stays with the intent
            raise
        except CLIError as e:
            if e.error.get("code") == "stale_version" and retry:
                # answering a retry, the refusal proves nothing
                # about the earlier send: the nonce stays (no new key) until
                # the bound saves the draft as a potential duplicate.
                self.end_unknown_change(f, e, doc=doc, retire=(f"merge:{f['id']}", nkey), retry=True)
                raise Pending("merge") from None
            if e.error.get("code") == "stale_version":
                # A third writer meanwhile: the model learns their version,
                # and the next pass merges with it.
                self.drop_intent(nkey)
                fresh = self.document(doc)
                rec = self.rec_of(fresh) if fresh else None
                if rec is not None:
                    self.sup.tree.documents[doc] = rec
                raise Pending("") from None
            raise
        finally:
            tmp.unlink(missing_ok=True)
            if not landed:
                kept.unlink(missing_ok=True)
        self.drop_intent(nkey)
        return self.merged(f, doc, row, gen, done, kept)

    def abandon_merge(self, key, it):
        self.drop_intent(key)
        if it.get("kept"):
            Path(it["kept"]).unlink(missing_ok=True)

    def merge_texts(self, f, doc, base_rev, drive_rev, model):
        """(base, ours, theirs) as text, or None. When the drive's version is
        this mount's own last merge of the file, its base is what this side
        was then: what was written since merges cleanly over it. Otherwise
        the version the drive had before theirs: ``base_rev``, or this
        mount's own newer commit of it."""
        try:
            last = self.intents.data.get(f"merged:{f['id']}")
            kept = self.merge_dir() / str(f["id"])
            if last and last.get("schema") == OBSERVED_SCHEMA and last.get("doc") == doc and last.get("rev") == drive_rev and kept.is_file():
                base_bytes = kept.read_bytes()
            else:
                rev, size = self.resolve_sized(doc, base_rev)
                size = f["size"] if size is None else size
                base_bytes = self.base_bytes(doc, rev, size, 0, size)
            ours = self.current(f, 0, f["dirty"]["size"])
            theirs = self.base_bytes(doc, drive_rev, model["size"], 0, model["size"])
        except self.m.Stale:
            return None
        except CLIError as e:
            # A version no longer readable keeps both; anything passing
            # (the network, a limit, the service) is tried again later.
            if e.error.get("code") in {"stale_version", "not_found", "source_unavailable"}:
                return None
            raise
        texts = (as_text(base_bytes), as_text(ours), as_text(theirs))
        return None if None in texts else texts

    def merge_dir(self) -> Path:
        path = self.sup.state / "merges"
        path.mkdir(exist_ok=True, mode=0o700)
        return path

    def forget_merge(self, f):
        """A file committed by itself: its last merge is no base any more."""
        if self.intents.data.get(f"merged:{f['id']}") is not None:
            self.drop_intent(f"merged:{f['id']}")
            (self.sup.state / "merges" / str(f["id"])).unlink(missing_ok=True)

    def merged(self, f, doc, row, gen, done, kept: Path | None = None) -> bool:
        """The merged version is on the drive: the file shows it with a new
        time (the helper drops this machine's layer unless it was written
        again since; then the next pass merges again over this one, from
        ``kept``, what this side was when merged)."""
        rec = self.rec_of(row)
        if rec is None:
            raise CLIError("upload_failed", "the merged file has no original")
        if kept is not None and kept.is_file():
            os.replace(kept, self.merge_dir() / str(f["id"]))
        self.sup.tree.documents[doc] = rec
        with self.commits.lock:
            self.commits.data.pop(str(f["id"]), None)
            self.commits.save()
        with self.intents.lock:
            self.intents.data[f"merged:{f['id']}"] = {"doc": doc, "rev": rec["revision"], "schema": OBSERVED_SCHEMA,
                                                    "document_revision": rec.get("document_revision"), "operation": rec.get("operation")}
            # The merge settles the edit. A replacement refused before it
            # (412: the drive had moved on) left its nonce; nothing is owed
            # under it now, and unmount counts it as unsent.
            self.intents.data.pop(f"nonce:{f['id']}", None)
            self.intents.save()
        self.save_model()
        done["uploaded"] += 1
        done["merged"] = done.get("merged", 0) + 1
        self.tell_committed(f, doc, rec["revision"], rec["size"], gen, mtime=int(time.time() * 1000))
        return True

    def conflict(self, f, doc, done):
        """Someone else changed the file: this machine's bytes become a new
        document beside it, and the drive's version shows at its name.

        The copy is an immutable attempt (``conflict-copy:<inode>``): its
        bytes, name, folder and request identity are saved before anything
        is sent, so a lost reply or a restart replays the same upload and
        never makes a second copy. Only its accepted receipt, saved, lets
        the helper show the drive's version at the file's name; until then
        the local bytes stay where they are."""
        key = f"conflict-copy:{f['id']}"
        attempt = self.intents.data.get(key)
        if attempt is None:
            try:
                attempt = self.plan_copy(f, doc)
            except CLIError as e:
                if e.error.get("code") not in {"source_unavailable", "not_found", "stale_version"}:
                    raise
                self.stuck_conflict(f, e)
                return
            except (self.m.Stale, OSError) as e:
                self.stuck_conflict(f, e)
                return
        elif not self.copy_attempt_ok(attempt) or attempt["doc"] != doc:
            # Another target, or a record this client cannot read: kept as
            # it is, never replaced by a new plan.
            raise CLIError("conflict_copy_pending", "a saved conflict copy is waiting; local changes are kept")
        c = {"doc": doc, "name": attempt["name"], "path": attempt["path"], "binary": attempt["binary"]}
        if "row" not in attempt:
            attempt = self.send_copy(f, key, attempt, c)
            done["uploaded"] += 1
        attempt = self.refresh_copy(f, key, attempt, done)
        if attempt.get("kind") in TERMINAL_KINDS:
            self.finish_terminal(f, attempt)
            return
        self.finish_conflict(f, c, attempt["row"], attempt["taken"])

    def refresh_copy(self, f, key, attempt, done) -> dict:
        """Written again since the copy was frozen, and not yet released:
        the newest bytes replace the same copy document (one copy, however
        often the user saves), as an immutable attempt of their own, and the
        release is told only for their generation. So the newest bytes are
        always either a durable copy or a draft the helper still holds."""
        if attempt.get("server_v1") is True:
            return self.server_refresh_copy(f, key, attempt, done)
        gen = (f.get("dirty") or {}).get("generation", 0)
        update = attempt.get("update")
        if update is None and (not f.get("dirty") or gen == attempt["taken"]["gen"]):
            return attempt
        if update is None:
            local, sha, size = self.materialize(f)
            with local.open("rb") as stream:
                os.fsync(stream.fileno())
            update = {"taken": taken(f), "file": local.name, "sha": sha, "size": size,
                      "node": f"{f['id']}:{uuid.uuid4().hex}"}
            with self.intents.lock:
                attempt["update"] = update
                self.intents.save()
        copy = attempt["row"]
        crec = self.rec_of(copy)
        try:
            if "upload" in update:
                row = upload_status(self.request, self.sup.drive, self.sup.counter, update["upload"], 0)
            else:
                local = self.sup.state / "tmp" / update["file"]
                if local.stat().st_size != update["size"] or hashlib.sha256(local.read_bytes()).hexdigest() != update["sha"]:
                    raise OSError("the saved copy update has changed; it is kept")
                row = upload_file(self.request, self.sup.drive, self.sup.counter, local, update["sha"], update["size"],
                                  attempt["name"], attempt["folder"],
                                  (copy["id"], crec["document_revision"], copy.get("external_id")),
                                  node=update["node"], wait=self.upload_wait,
                                  deadline=getattr(self.sup, "flush_deadline", None))
                if row.get("id") != copy["id"]:
                    # Not this copy: an answer the drive should never give.
                    # Kept and retried on the ordinary backoff, and said.
                    raise CLIError("conflict_copy_unexpected_document",
                                   "the drive answered with another document; local changes are kept")
        except Pending as p:
            if "upload" not in update and p.upload_id != copy["id"]:
                with self.intents.lock:
                    update["upload"] = p.upload_id
                    self.intents.save()
            raise
        except (UploadFailed, UploadExpired):
            # Proven not to have landed: planned again from the newest bytes.
            with self.intents.lock:
                attempt.pop("update", None)
                self.intents.save()
            (self.sup.state / "tmp" / update["file"]).unlink(missing_ok=True)
            raise CLIError("conflict_copy_pending", "the conflict copy will be updated again; local changes are kept")
        except CLIError as e:
            if e.error.get("code") not in {"stale_version", "not_found"}:
                raise
            # Someone changed or removed the copy itself: the newest bytes
            # become a new copy (one record for this file, the older copy
            # stays on the drive as it was).
            with self.intents.lock:
                self.intents.data.pop(key, None)
                self.intents.save()
            for name in (attempt["file"], update["file"]):
                (self.sup.state / "tmp" / name).unlink(missing_ok=True)
            if attempt.get("kind") in TERMINAL_KINDS:
                # a copy under orphaned_files is made again there,
                # of the same kind (one marker, from the file's own name).
                self.plan_unknown_copy(f, attempt.get("doc"), None, (), kind=attempt["kind"])
            else:
                self.plan_copy(f, attempt["doc"], tried=attempt.get("tried", ()))
            raise CLIError("conflict_copy_pending", "the conflict copy will be saved again; local changes are kept") from None
        old = attempt["file"]
        with self.intents.lock:
            attempt.update(row=row, taken=update["taken"], file=update["file"], sha=update["sha"], size=update["size"])
            attempt.pop("update", None)
            self.intents.save()
        if old != attempt["file"]:
            (self.sup.state / "tmp" / old).unlink(missing_ok=True)
        done["uploaded"] += 1
        # Written yet again meanwhile: the next pass updates the copy again.
        return attempt

    def server_refresh_copy(self, f, key, attempt, done):
        """Save later typing through the same authoritative server lifecycle."""
        gen = (f.get("dirty") or {}).get("generation", 0)
        update = attempt.get("update")
        if update is None and (not f.get("dirty") or gen == attempt["taken"]["gen"]):
            return attempt
        if update is None:
            local, sha, size = self.materialize(f)
            with local.open("rb") as stream:
                os.fsync(stream.fileno())
            row = attempt["row"]
            rec = self.rec_of(row)
            update = {"taken": taken(f), "file": local.name, "sha": sha, "size": size,
                "node": f"{f['id']}:server-copy:{uuid.uuid4().hex}",
                "replace": [row["id"], rec["document_revision"], row["external_id"]],
                "base_content_revision": rec["revision"]}
            with self.intents.lock:
                attempt["update"] = update
                self.intents.save()
        expected = Submitted(update["sha"], update["size"], update["replace"][1],
                             update["base_content_revision"], update["replace"][0])
        try:
            if update.get("upload"):
                final = upload_status(self.request, self.sup.drive, self.sup.counter, update["upload"],
                                      0, expected=expected)
            else:
                final = upload_file(self.request, self.sup.drive, self.sup.counter,
                    self.sup.state / "tmp" / update["file"], update["sha"], update["size"],
                    attempt["name"], attempt["folder"], update["replace"], node=update["node"],
                    wait=self.upload_wait, server_protocol=True,
                    base_content_revision=update["base_content_revision"])
        except Pending as error:
            with self.intents.lock:
                update["upload"] = error.upload_id
                self.intents.save()
            raise
        if not isinstance(final, Finalization):
            raise CLIError("invalid_response", "The saved recovery update has no verified result")
        saved = final.original if final.outcome in {"committed", "merged"} else final.recovery
        row = document_snapshot(saved, final.upload_id)
        self.m.ensure_folder(self.sup.api, self.sup.drive, self.sup.tree, row["folder_id"], self.sup.counter)
        with self.intents.lock:
            attempt.update(row=row, taken=update["taken"], file=update["file"], sha=update["sha"],
                           size=update["size"], name=row["filename"], folder=row["folder_id"])
            attempt.pop("update", None)
            if final.outcome == "orphaned":
                attempt.update(kind="orphaned", dest="/" + rn.ORPHANED_FOLDER)
            self.intents.save()
        done["uploaded"] += 1
        return attempt

    @staticmethod
    def copy_attempt_ok(attempt) -> bool:
        return bool(isinstance(attempt, dict) and attempt.get("schema") == OBSERVED_SCHEMA
                    and (isinstance(attempt.get("doc"), str)
                         or (attempt.get("doc") is None and attempt.get("kind") in TERMINAL_KINDS))
                    and isinstance(attempt.get("path"), str)
                    and isinstance(attempt.get("name"), str) and isinstance(attempt.get("node"), str)
                    and isinstance(attempt.get("file"), str) and re.fullmatch(r"[0-9]+\.[a-f0-9]{8}", attempt["file"])
                    and isinstance(attempt.get("sha"), str) and type(attempt.get("size")) is int
                    and isinstance(attempt.get("taken"), dict) and isinstance(attempt.get("tried"), list))

    def plan_copy(self, f, doc, tried=(), *, name=None, held=False) -> dict:
        """Freeze the conflict copy: snapshot bytes on disk, then the record.
        ``name``: the copy's name when no drive document has it there."""
        _, drive_paths, _ = self.sup.tree.layout()
        time_part, agent = self.copy_marker()
        if name is None or parent_of(f["path"]).rstrip("/") + "/" + name in set(drive_paths.values()) | set(tried):
            name = free_copy_name(f["path"], self.shown | set(tried), time_part, agent)
        copy_path = parent_of(f["path"]).rstrip("/") + "/" + name
        binary = self.binary(f)
        folder = self.folder_for(parent_of(f["path"]))
        took = taken(f)
        local, sha, size = self.materialize(f)
        try:
            with local.open("rb") as stream:
                os.fsync(stream.fileno())
            fd = os.open(local.parent, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            # A nonce an earlier client saved for this file's copy is reused;
            # its request replays only if the bytes and name are unchanged.
            nonce = self.intents.data.get(f"nonce:{f['id']}")
            attempt = {"schema": OBSERVED_SCHEMA, "doc": doc, "path": f["path"], "name": name, "folder": folder,
                       "node": f"{f['id']}:{nonce if isinstance(nonce, str) else uuid.uuid4().hex}",
                       "file": local.name, "sha": sha, "size": size, "taken": took, "binary": binary,
                       "tried": [*tried, copy_path], "since": time.time(), "time": time_part, "agent": agent,
                       **({"held": True} if held else {})}
            self.record_copy_attempt(f"conflict-copy:{f['id']}", attempt)
        except BaseException as error:
            if f"conflict-copy:{f['id']}" not in self.intents.data:
                local.unlink(missing_ok=True)
            if isinstance(error, OSError):
                # Saving the plan failed, not reading the draft: retried.
                raise CLIError("conflict_copy_pending", f"the conflict copy could not be saved yet ({error})") from error
            raise
        self.shown = self.shown | {copy_path}
        return attempt

    def plan_frozen_copy(self, key, saved, shown) -> dict:
        """A conflict copy of an editor's save the drive refused for good:
        its frozen bytes (never today's draft) under a copy name."""
        inode = saved["inode"]
        frozen = Path(saved["file"])
        if frozen.parent != self.sup.state / "tmp" or not re.fullmatch(r"[0-9]+\.[0-9a-f]{8}", frozen.name):
            raise CLIError("namespace_recovery_unavailable", "the saved editor save is not in this mount's recovery folder")
        local = self.m.private_dir(self.sup.state / "tmp") / f"{inode}.{uuid.uuid4().hex[:8]}"
        try:
            digest = hashlib.sha256()
            first = b""
            with open(frozen, "rb") as source, open(local, "wb") as out:
                for chunk in iter(lambda: source.read(8 * MIB), b""):
                    first = first or chunk[:8192]
                    digest.update(chunk)
                    out.write(chunk)
                out.flush()
                os.fsync(out.fileno())
            if digest.hexdigest() != saved["sha"] or local.stat().st_size != saved["size"]:
                raise CLIError("namespace_recovery_unavailable", "the saved editor save failed verification")
            fd = os.open(local.parent, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            time_part, agent = self.copy_marker()
            name = free_copy_name(saved["path"], shown, time_part, agent)
            copy_path = parent_of(saved["path"]).rstrip("/") + "/" + name
            attempt = {"schema": OBSERVED_SCHEMA, "doc": saved["doc"], "path": saved["path"], "name": name,
                       "folder": saved["folder"], "node": f"{inode}:{uuid.uuid4().hex}", "file": local.name,
                       "sha": saved["sha"], "size": saved["size"], "taken": saved["taken"],
                       "binary": looks_binary(first), "tried": [copy_path], "since": time.time(), "namespace": key,
                       "time": time_part, "agent": agent}
            self.record_copy_attempt(f"conflict-copy:{inode}", attempt)
        except BaseException:
            if f"conflict-copy:{inode}" not in self.intents.data:
                local.unlink(missing_ok=True)
            raise
        return attempt

    def copy_marker(self, attempt=None) -> tuple[str, str]:
        """The time and agent part a copy's name is made from: the ones a
        planned copy saved (or its name carries), else now and this mount's
        agent. Retries and the helper reuse them, so names never move."""
        if isinstance(attempt, dict):
            if rn.TIME.fullmatch(str(attempt.get("time"))) and rn.AGENT.fullmatch(str(attempt.get("agent"))):
                return attempt["time"], attempt["agent"]
            found = rn.parse(attempt.get("name") or "")
            if found:
                return found.time, found.agent
        return rn.stamp(), self.recovery.agent

    def copy_landed(self, attempt):
        """Counts a recovery file whose receipt was just saved for the first
        time (a copy under the file's own name is not one); a potential
        duplicate or orphaned file is also told once in ``mounts``."""
        if not isinstance(attempt, dict):
            return
        self.forget_unknown(f"conflict-copy:{str(attempt.get('node', '')).split(':')[0]}")
        # The kind is the record's, never read from a name alone (a user's
        # file may carry any marker); a conflict copy's name says conflict.
        found = rn.parse(attempt.get("name") or "")
        kind = attempt.get("kind") if attempt.get("kind") in TERMINAL_KINDS else (
            "conflict" if found and found.kind == "conflict" and not attempt.get("held") else None)
        if kind is None:
            return
        counter = {"conflict": "conflict_copies", "potential_duplicate": "potential_duplicates",
                   "orphaned": "orphaned"}[kind]
        try:
            self.recovery.increment(counter)
        except OSError:
            pass
        mount_status.record_outcome(self.sup, kind, attempt)
        if kind in TERMINAL_KINDS:
            self.show_recovered(attempt)
            from .mount_namespace import save_note

            save_note(self, "recovered", {"kind": kind, "path": attempt["path"],
                                          "copy": attempt.get("dest", "/" + rn.ORPHANED_FOLDER) + "/" + attempt["name"]})

    # Terminal rules -----------------------------------------------------------

    def show_recovered(self, attempt):
        """The file under ``orphaned_files`` is the drive's: the model has it
        and the helper is told to show it (and its folders), durably, so it
        is never taken for a removal made here."""
        crec = self.rec_of(attempt["row"])
        if crec is None:
            return
        tree = self.sup.tree
        tree.documents[attempt["row"]["id"]] = crec
        self.save_model()
        dirs, paths, _ = tree.layout()
        dest = attempt.get("dest", "/" + rn.ORPHANED_FOLDER)
        chain = {"/" + "/".join(dest.strip("/").split("/")[:n]) for n in range(1, dest.count("/") + 1)}
        changes = [{"op": "dir", "path": p.rstrip("/"), "folder": self.m.folder_observation(fid, tree.folders[fid])}
                   for fid, p in sorted(dirs.items(), key=lambda kv: kv[1])
                   if p.rstrip("/") in chain and fid in tree.folders
                   and revision_token(tree.folders[fid].get("version"))]
        path = paths.get(attempt["row"]["id"])
        if path:
            changes.append({"op": "file", "path": path, "source": f"v:{attempt['row']['id']}:{crec['revision']}",
                            "document_revision": crec.get("document_revision"), "size": crec["size"],
                            "mtime": crec.get("mtime", 0)})
        if changes and hasattr(self.sup, "tell"):
            self.sup.tell(changes)

    @staticmethod
    def unknown_key(key) -> str:
        return "unknown:" + (key if isinstance(key, str) else json.dumps(key, separators=(",", ":")))

    def replayed_enough(self, key) -> bool:
        """One more unknown answer for ``key``: True once it has had
        RESCUE_AFTER of them and HELD_AFTER seconds have passed since the
        first. The first answer's wall time and the count are saved in the
        intents ledger (``unknown:<key>``, one durable save per answer), so
        a restart or a flush (``status --wait``, unmount) never starts the
        bound again; within one process the monotonic clock also counts, so
        a wall clock set back never lengthens it."""
        ukey = self.unknown_key(key)
        mono = self.__dict__.setdefault("unknown_seen", {})
        now, wall = time.monotonic(), time.time()
        with self.intents.lock:
            saved = self.intents.data.get(ukey)
            if not (isinstance(saved, dict) and isinstance(saved.get("first"), (int, float))
                    and type(saved.get("count")) is int):
                saved = {"first": wall, "count": 0}
            saved = {"first": saved["first"], "count": saved["count"] + 1}
            self.intents.data[ukey] = saved
            self.intents.save()
        first_mono = mono.setdefault(ukey, now)
        elapsed = max(wall - saved["first"], now - first_mono)
        return saved["count"] >= RESCUE_AFTER and elapsed >= HELD_AFTER

    def forget_unknown(self, key):
        ukey = self.unknown_key(key)
        self.__dict__.setdefault("unknown_seen", {}).pop(ukey, None)
        if ukey in self.intents.data:
            self.drop_intent(ukey)

    def orphaned_folder(self, path: str, *, deadline=None):
        """The drive folder under the top ``orphaned_files`` folder that
        mirrors ``path``'s folders (made when missing, through the ordinary
        folder creation, so a lost reply replays it): its id and mount path."""
        dest = "/" + rn.ORPHANED_FOLDER + parent_of(path).rstrip("/")
        return self.folder_for(dest, deadline=deadline), dest

    def to_orphaned_files(self, key, attempt, kind, *, retire=None):
        """Ends a saved copy attempt under ``orphaned_files``: the same saved
        bytes, a new name (``kind``: potential_duplicate or orphaned) and a
        new identity. The folder is made first; the record is changed in one
        durable save after it, so a crash at any step replays or plans again.
        Raises (the record unchanged) when the folder cannot be made."""
        folder, dest = self.orphaned_folder(attempt["path"])
        time_part, agent = rn.stamp(), self.recovery.agent
        _, drive_paths, _ = self.sup.tree.layout()
        taken_paths = set(drive_paths.values()) | self.shown | set(attempt.get("tried", []))
        try:
            name = rn.free_name(attempt["path"].rsplit("/", 1)[-1], kind, time_part, agent,
                                lambda c: f"{dest}/{c}" in taken_paths)
        except FileExistsError:
            name = rn.recovery_name(attempt["path"].rsplit("/", 1)[-1], kind, time_part, agent)
        inode = key.rsplit(":", 1)[-1]
        with self.intents.lock:
            attempt.pop("upload", None)
            if retire is not None:
                # The superseded upload record goes in the same save, so its
                # receipt can never be taken for the new attempt's.
                self.intents.data.pop(retire, None)
            attempt.update(kind=kind, name=name, folder=folder, dest=dest, time=time_part, agent=agent,
                           node=f"{inode}:{uuid.uuid4().hex}", tried=[*attempt.get("tried", []), f"{dest}/{name}"])
            self.intents.save()
        self.forget_unknown(key)
        return attempt

    def end_unknown(self, key, attempt, error, *, retire=None, retry=False):
        """An unknown answer for a saved copy (``retry``: see unknown_after):
        past the bound its bytes go under ``orphaned_files`` as a potential
        duplicate (True); before it, False and the caller retries on its
        backoff."""
        if (not unknown_after(error, retry) or attempt.get("kind") in TERMINAL_KINDS
                or not self.replayed_enough(key)):
            return False
        try:
            self.to_orphaned_files(key, attempt, "potential_duplicate", retire=retire)
        except (CLIError, OSError) as e:
            # orphaned_files cannot be made now (offline, no write access):
            # the entry stays queued as it is and is retried on its backoff.
            if isinstance(e, CLIError) and (reason := pause_reason(e)):
                self.paused = self.paused or MountPaused(reason, e)
            self.unsaved.append({"path": attempt["path"], "error": e.error.get("code", "conflict_copy_pending")
                                 if isinstance(e, CLIError) else "conflict_copy_pending"})
            return False
        return True

    def end_unknown_change(self, f, error, *, doc, retire=(), snapshot=None, cleanup=(), retry=False) -> bool:
        """A file's own change (an edit upload, a create, a range write, a
        merge) whose outcome the drive neither confirms nor definitively
        refuses, or whose saved record cannot be rebuilt (``error`` None):
        past the bound (RESCUE_AFTER unknown answers and HELD_AFTER seconds,
        counted per file across its retries) the content is saved under
        ``orphaned_files`` as a potential duplicate (True). The new copy
        record and the retired records (``retire``) change in one durable
        save, so a crash leaves either the old records or the new one; the
        local bytes stay until the copy's receipt is saved. ``snapshot``: a
        create's saved attempt, whose frozen bytes the copy takes; otherwise
        the copy is frozen from the draft. Before the bound, or when the copy
        cannot be planned now (offline, no write access), False and the
        entry stays queued. ``retry``: the answer is to a retry of a sent
        attempt (unknown_after)."""
        if error is not None and not unknown_after(error, retry):
            return False
        key = f"conflict-copy:{f['id']}"
        if key in self.intents.data or not self.replayed_enough(f"change:{f['id']}"):
            return False
        try:
            self.plan_unknown_copy(f, doc, snapshot, retire)
        except (CLIError, OSError, self.m.Stale) as e:
            if isinstance(e, CLIError) and (reason := pause_reason(e)):
                self.paused = self.paused or MountPaused(reason, e)
            self.unsaved.append({"path": f["path"], "error": e.error.get("code", "conflict_copy_pending")
                                 if isinstance(e, CLIError) else "conflict_copy_pending"})
            return False
        self.forget_unknown(f"change:{f['id']}")
        for path in cleanup:
            Path(path).unlink(missing_ok=True)
        return True

    def plan_unknown_copy(self, f, doc, snapshot, retire, *, kind="potential_duplicate") -> dict:
        """Freeze a potential duplicate of ``f`` under ``orphaned_files``:
        bytes on disk first (a create's own snapshot, or the draft), then the
        record with ``retire`` dropped in the same save."""
        folder, dest = self.orphaned_folder(f["path"])
        time_part, agent = rn.stamp(), self.recovery.agent
        _, drive_paths, _ = self.sup.tree.layout()
        taken_paths = set(drive_paths.values()) | self.shown
        try:
            name = rn.free_name(f["path"].rsplit("/", 1)[-1], kind, time_part, agent,
                                lambda c: f"{dest}/{c}" in taken_paths)
        except FileExistsError:
            name = rn.recovery_name(f["path"].rsplit("/", 1)[-1], kind, time_part, agent)
        own = snapshot is None
        if own:
            local, sha, size = self.materialize(f)
            took = taken(f)
        else:
            local = self.sup.state / "tmp" / snapshot["file"]
            sha, size, took = snapshot["sha"], snapshot["size"], snapshot["taken"]
        try:
            with local.open("rb") as stream:
                os.fsync(stream.fileno())
                first = stream.read(8192)
            fd = os.open(local.parent, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            attempt = {"schema": OBSERVED_SCHEMA, "doc": doc if isinstance(doc, str) else None, "path": f["path"],
                       "name": name, "folder": folder, "dest": dest, "kind": kind,
                       "node": f"{f['id']}:{uuid.uuid4().hex}", "file": local.name, "sha": sha, "size": size,
                       "taken": took, "binary": looks_binary(first), "tried": [f"{dest}/{name}"],
                       "since": time.time(), "time": time_part, "agent": agent}
            with self.intents.lock:
                for old in retire:
                    self.intents.data.pop(old, None)
                self.intents.data[f"conflict-copy:{f['id']}"] = attempt
                self.intents.save()
        except BaseException:
            if own and f"conflict-copy:{f['id']}" not in self.intents.data:
                local.unlink(missing_ok=True)
            raise
        return attempt

    def settle_new_path(self, f, attempt):
        """A new file's potential duplicate is on the drive: its path shows
        the drive's state. A drive file there (the create landed, or a
        teammate's) is what the path shows; nothing there, the local file
        goes from this mount (its bytes are the copy now). That is done by
        binding the file to the copy's document and telling the drive's
        removal of the path, under a durable ``discard-new:`` record that
        keeps the pass from reading the binding as a move until it is done."""
        gen = attempt["taken"]["gen"]
        _, paths, _ = self.sup.tree.layout()
        there = next((d for d, p in paths.items() if p == f["path"] and d != attempt["row"]["id"]), None)
        if there is not None and revision_token(self.sup.tree.documents[there].get("document_revision")):
            rec = self.sup.tree.documents[there]
            self.sup.tell_helper({"event": "committed", "file": f["id"], "generation": gen,
                                  "source": f"v:{there}:{rec['revision']}",
                                  "document_revision": rec["document_revision"], "size": rec["size"]})
            self.note({"id": f["id"]})
            return
        crec = self.rec_of(attempt["row"])
        if crec is None:
            raise CLIError("upload_failed", "the copy has no original")
        record = {"schema": OBSERVED_SCHEMA, "doc": attempt["row"]["id"], "path": f["path"], "gen": gen,
                  "source": f"v:{attempt['row']['id']}:{crec['revision']}",
                  "document_revision": crec.get("document_revision"), "size": crec["size"]}
        with self.intents.lock:
            self.intents.data[f"discard-new:{f['id']}"] = record
            self.intents.save()
        self.drive_discard_new(f["id"], record, bind=True)

    def drive_discard_new(self, inode, record, *, bind):
        told = self.__dict__.setdefault("discard_told", {})
        if bind:
            self.sup.tell_helper({"event": "committed", "file": inode, "generation": record["gen"],
                                  "source": record["source"], "document_revision": record["document_revision"],
                                  "size": record["size"]})
        if told.get(inode) != bind:
            # The outbox keeps the removal until the helper applies it.
            self.sup.tell([{"op": "gone", "path": record["path"]}])
            told[inode] = bind
        self.note({"id": inode})

    def retire_discarded_new(self, view, referenced):
        """``discard-new:`` records: driven to the end each pass; the files
        they hold are not the pass's to commit (``self.discarding``), except
        one written or moved since, which is a new file again (``as_new``)."""
        shown = {f["id"]: f for f in view["files"]}
        self.discarding, self.as_new = set(), set()
        for key, record in list(self.intents.data.items()):
            if not key.startswith("discard-new:") or not key[12:].isdigit():
                continue
            inode = int(key[12:])
            current = shown.get(inode)
            if not isinstance(record, dict) or current is None:
                self.drop_intent(key)
                continue
            referenced.add(record.get("doc"))
            src = parse_source(current["source"])
            gen = (current.get("dirty") or {}).get("generation", 0)
            bound = bool(src) and src[0] == record.get("doc")
            if bound and not current.get("dirty") and current["path"] == record["path"]:
                # Bound; the removal of the path is on its way.
                self.discarding.add(inode)
                self.drive_discard_new(inode, record, bind=False)
            elif not src and current.get("dirty") and gen == record["gen"] and current["path"] == record["path"]:
                # The binding never arrived: told again.
                self.discarding.add(inode)
                if self.__dict__.setdefault("discard_told", {}).get(inode) is None:
                    self.drive_discard_new(inode, record, bind=True)
            elif bound:
                # Written or moved after the binding: the user's new content,
                # sent as a new file; the record goes once it is made.
                if self.intents.data.get(f"created:{inode}"):
                    self.drop_intent(key)
                else:
                    self.as_new.add(inode)
            else:
                # Written again before the binding: a new file as any other.
                self.drop_intent(key)

    def finish_terminal(self, f, attempt):
        """A potential duplicate or orphaned file is on the drive (its receipt
        saved): the file's path shows the drive's state. The helper is told
        the file is the drive's current revision of its document, so the
        local layer goes (unless written since: then the next pass handles
        the newer bytes) and nothing is said about the copy's name."""
        row = attempt["row"]
        crec = self.rec_of(row)
        if crec is not None:
            self.sup.tree.documents[row["id"]] = crec
        doc = attempt.get("doc")
        if doc is None:
            # A new file (its create's outcome unknown): no document of its
            # own to show.
            self.save_model()
            self.settle_new_path(f, attempt)
            return
        current = self.document(doc) if isinstance(doc, str) else None
        drec = self.rec_of(current) if current else None
        if drec is not None:
            self.sup.tree.documents[doc] = drec
        self.save_model()
        if drec is None:
            # Its document is gone as well (a teammate deleted it): the copy
            # is safe on the drive, so the path shows the drive's state as
            # for a new file (a drive file there, or nothing). Keeping the
            # draft here held its layer for ever and refused a plain unmount.
            # The model forgets the document first (the feed may not have
            # said yet), so the path is never bound to it.
            self.sup.tree.documents.pop(doc, None)
            self.save_model()
            self.settle_new_path(f, attempt)
            return
        self.sup.tell_helper({"event": "committed", "file": f["id"], "generation": attempt["taken"]["gen"],
                              "source": f"v:{doc}:{drec['revision']}",
                              "document_revision": drec.get("document_revision"), "size": drec["size"]})
        self.note({"id": f["id"]})

    def folder_refused(self, key, attempt):
        """The copy's pinned folder is gone (404 folder_not_found, so nothing
        landed): planned again under a new identity in the folder made again,
        or, after FOLDER_REPLANS refusals or when the folder cannot be made,
        orphaned under ``orphaned_files``."""
        count = int(attempt.get("folder_refused", 0)) + 1
        inode = key.rsplit(":", 1)[-1]
        if attempt.get("kind") in TERMINAL_KINDS:
            # Someone removed orphaned_files meanwhile: made again, same name.
            folder, dest = self.orphaned_folder(attempt["path"])
            with self.intents.lock:
                attempt.update(folder=folder, dest=dest, node=f"{inode}:{uuid.uuid4().hex}")
                self.intents.save()
            return
        replan = None
        if count < FOLDER_REPLANS:
            try:
                replan = self.folder_for(parent_of(attempt["path"]))
            except (CLIError, OSError):
                replan = None
        if replan is None:
            # An editor save's copy too: its records then settle with the
            # orphaned file (NamespaceRecovery.end_orphaned_save).
            self.to_orphaned_files(key, attempt, "orphaned")
            with self.intents.lock:
                attempt.pop("folder_refused", None)
                self.intents.save()
            return
        with self.intents.lock:
            attempt.update(folder=replan, folder_refused=count, node=f"{inode}:{uuid.uuid4().hex}")
            self.intents.save()

    def record_copy_attempt(self, key, attempt):
        """The record, durable; if saving fails it may still be on disk, so
        it stays in memory with its snapshot (a later save makes it true)."""
        with self.intents.lock:
            self.intents.data[key] = attempt
            self.intents.save()

    def send_copy(self, f, key, attempt, c) -> dict:
        """Send (or replay) the saved copy; the attempt with its receipt.
        A copy for a namespace save keeps an unaccepted upload in its own
        record (that file is not reconciled by the ordinary pass)."""
        local = self.sup.state / "tmp" / attempt["file"]
        own = attempt.get("namespace") or attempt.get("orphan")
        if own and "upload" in attempt:
            try:
                row = upload_status(self.request, self.sup.drive, self.sup.counter, attempt["upload"], 0)
            except (UploadFailed, UploadExpired):
                # Proven not to have landed: the same saved bytes go up
                # again under a new identity.
                with self.intents.lock:
                    attempt.pop("upload")
                    attempt["node"] = f"{f['id']}:{uuid.uuid4().hex}"
                    self.intents.save()
                raise CLIError("conflict_copy_pending", "the conflict copy will be sent again; local changes are kept")
            except (Pending, CLIError) as e:
                # Not confirmed (no receipt yet, or the upload no longer
                # known): replayed until the bound, then ended (b).
                if self.end_unknown(key, attempt, e):
                    raise CLIError("conflict_copy_pending", "the copy could not be confirmed; it will be kept in "
                                   "orphaned_files") from None
                raise
            with self.intents.lock:
                attempt["row"] = row
                self.intents.save()
            self.forget_unknown(key)
            self.copy_landed(attempt)
            return attempt
        try:
            fd = os.open(local, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            if (not own and "upload" not in attempt and f"upload:{f['id']}" not in self.intents.data
                    and "row" not in attempt):
                # Its snapshot never survived planning, so it was never
                # sent: planned again from the draft on the next pass.
                self.drop_intent(f"conflict-copy:{f['id']}")
            raise
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            digest = hashlib.sha256()
            for chunk in iter(lambda: stream.read(8 * MIB), b""):
                digest.update(chunk)
        if not stat.S_ISREG(info.st_mode) or info.st_size != attempt["size"] or digest.hexdigest() != attempt["sha"]:
            raise OSError("the saved conflict copy has changed; the attempt and local changes are kept")
        retry = attempt.get("sent") == attempt["node"]
        try:
            row = upload_file(self.marking(self.request, attempt), self.sup.drive, self.sup.counter, local,
                              attempt["sha"], attempt["size"], attempt["name"], attempt["folder"],
                              node=attempt["node"], wait=self.upload_wait,
                              deadline=getattr(self.sup, "flush_deadline", None))
        except Pending as p:
            with self.intents.lock:
                if own:
                    attempt["upload"] = p.upload_id
                else:
                    self.intents.data[f"upload:{f['id']}"] = {
                        "upload": p.upload_id, "doc": None, "base_rev": None, "taken": attempt["taken"],
                        "conflict": c, "schema": OBSERVED_SCHEMA,
                    }
                self.intents.data.pop(f"nonce:{f['id']}", None)
                self.intents.save()
            raise
        except UploadFailed:
            # The service refused these bytes for good: nothing landed. The
            # draft stays as it is; refuse() holds it until written again.
            # A copy whose file is gone keeps its only bytes.
            if not attempt.get("orphan"):
                self.drop_copy_attempt(f["id"])
            raise
        except UploadExpired:
            # The bytes never arrived: a new identity may send them again.
            with self.intents.lock:
                attempt["node"] = f"{f['id']}:{uuid.uuid4().hex}"
                self.intents.save()
            raise CLIError("conflict_copy_pending", "the conflict copy will be sent again; local changes are kept")
        except CLIError as e:
            if e.error.get("code") in NAME_TAKEN_CODES:
                # Refused for its name, so nothing landed: the same bytes go
                # up under the next free name, as a new request.
                with self.intents.lock:
                    if attempt.get("kind") in TERMINAL_KINDS:
                        dest = attempt.get("dest", "/" + rn.ORPHANED_FOLDER)
                        tried = set(attempt["tried"]) | self.shown
                        name = rn.free_name(attempt["path"].rsplit("/", 1)[-1], attempt["kind"],
                                            *self.copy_marker(attempt), lambda c: f"{dest}/{c}" in tried)
                        copy_path = f"{dest}/{name}"
                    else:
                        name = free_copy_name(attempt["path"], self.shown | set(attempt["tried"]),
                                              *self.copy_marker(attempt))
                        copy_path = parent_of(attempt["path"]).rstrip("/") + "/" + name
                    attempt.update(name=name, node=f"{f['id']}:{uuid.uuid4().hex}",
                                   tried=[*attempt["tried"], copy_path])
                    self.intents.save()
            elif e.error.get("code") == "folder_not_found" and e.error.get("status") == 404 and (
                    not retry or attempt.get("held") or attempt.get("namespace")
                    or attempt.get("kind") in TERMINAL_KINDS):
                # Its pinned folder is gone, so nothing landed (a)'. Answering
                # a retry that proves nothing (unknown_after), so the copy is
                # ended by the bound below instead, except where no potential
                # duplicate can follow: a copy already under orphaned_files, a
                # held copy, or an editor save's copy (settled beside its
                # file). Any earlier landing of those sat in the gone folder.
                if not retry:
                    # Proven not to have landed under this identity, whose
                    # folder never comes back: a crash before the plan below
                    # replays it as a first send again.
                    with self.intents.lock:
                        attempt.pop("sent", None)
                        self.intents.save()
                self.folder_refused(f"conflict-copy:{f['id']}", attempt)
                raise CLIError("conflict_copy_pending", "the copy's folder is gone; it will be saved again") from None
            elif self.end_unknown(f"conflict-copy:{f['id']}", attempt, Pending("unlisted") if unlisted(e) else e,
                                  retry=retry):
                # (An answer nobody listed counts as unknown: general rule 4.)
                raise CLIError("conflict_copy_pending", "the copy could not be confirmed; it will be kept in "
                               "orphaned_files") from None
            raise
        with self.intents.lock:
            attempt["row"] = row
            self.intents.data.pop(f"nonce:{f['id']}", None)
            self.intents.save()
        self.forget_unknown(f"conflict-copy:{f['id']}")
        self.copy_landed(attempt)
        return attempt

    def drop_copy_attempt(self, inode):
        self.forget_unknown(f"conflict-copy:{inode}")
        attempt = self.intents.data.get(f"conflict-copy:{inode}")
        if attempt is None:
            return
        self.drop_intent(f"conflict-copy:{inode}")
        if isinstance(attempt, dict) and isinstance(attempt.get("file"), str) and "/" not in attempt["file"]:
            (self.sup.state / "tmp" / attempt["file"]).unlink(missing_ok=True)

    def rescue_held(self, view, done):
        """Keep edits recoverable after bounded waiting. A file its
        namespace records keep held (a rename the drive refused, an
        ambiguous chain) with an edit in it gets that content saved as a new
        document under the file's own name after bounded waiting, and the
        file is bound to it. The held records are never settled by this:
        the drive's document keeps its name and the rename stays reported."""
        if self.server_finalization():
            # Unknown namespace authority keeps its local journal. Content
            # recovery is decided only by an admitted server operation.
            return
        seen = self.__dict__.setdefault("held_seen", {})
        codes = getattr(self.namespace, "protected_codes", {})
        now = time.monotonic()
        tree = self.sup.tree
        for f in view["files"]:
            fid = f["id"]
            attempt = self.intents.data.get(f"conflict-copy:{fid}")
            if not (isinstance(attempt, dict) and attempt.get("held")):
                src = parse_source(f["source"])
                if (not f.get("dirty") or codes.get(fid) not in HELD_CODES or not src
                        or src[0] not in tree.documents or attempt is not None
                        or (self.scope is not None and self.scope.file_blocked(f))):
                    seen.pop(fid, None)
                    continue
                gen = f["dirty"].get("generation", 0)
                first = seen.get(fid)
                if not first or first[0] != gen:
                    seen[fid] = (gen, now, 1)
                    continue
                seen[fid] = (gen, first[1], first[2] + 1)
                if first[2] + 1 < RESCUE_AFTER or (now - first[1] < HELD_AFTER and not self.flushing):
                    continue
                if any(key in self.intents.data for key in (f"patch:{fid}", f"upload:{fid}", f"merge:{fid}",
                                                             f"create:{fid}", f"nonce:{fid}", f"mergenonce:{fid}",
                                                             f"moved:{src[0]}")):
                    continue
            limit = self.waiting.get(fid)
            if limit and now < limit[1] and not self.flushing:
                self.unsaved.append({"path": f["path"], "error": limit[0]})
                continue
            try:
                self.held_copy(f, done)
            except Pending:
                self.unsaved.append({"path": f["path"], "error": "conflict_copy_pending"})
            except (CLIError, OSError, self.m.Stale) as e:
                self.failed(f, e)

    def held_copy(self, f, done):
        key = f"conflict-copy:{f['id']}"
        attempt = self.intents.data.get(key)
        if attempt is None:
            doc = parse_source(f["source"])[0]
            attempt = self.plan_copy(f, doc, name=f["path"].rsplit("/", 1)[-1], held=True)
        doc = attempt["doc"]
        c = {"doc": doc, "name": attempt["name"], "path": attempt["path"], "binary": attempt["binary"]}
        if "row" not in attempt:
            attempt = self.send_copy(f, key, attempt, c)
            done["uploaded"] += 1
        attempt = self.refresh_copy(f, key, attempt, done)
        row = attempt["row"]
        crec = self.rec_of(row)
        if crec is None:
            raise CLIError("upload_failed", "the copy has no original")
        self.sup.tree.documents[row["id"]] = crec
        self.save_model()
        if attempt.get("kind") in TERMINAL_KINDS:
            # Its upload stayed unconfirmed past the bound, or its folder
            # could not be made: the bytes are under orphaned_files (told
            # once and counted), so the held file shows the drive's version.
            self.finish_terminal(f, attempt)
            return
        if (parse_source(f["source"]) or (None,))[0] != row["id"]:
            # The held file becomes the saved copy where it is.
            self.sup.tell_helper({"event": "committed", "file": f["id"], "generation": attempt["taken"]["gen"],
                                  "source": f"v:{row['id']}:{crec['revision']}",
                                  "document_revision": crec.get("document_revision"), "size": crec["size"]})
            _, paths, _ = self.sup.tree.layout()
            model = self.sup.tree.documents.get(doc)
            self.record_conflict({"id": f["id"], "path": paths.get(doc, f["path"])},
                                 parent_of(attempt["path"]).rstrip("/") + "/" + attempt["name"], doc, None,
                                 model["revision"] if model else None, attempt["binary"], held=True)
            self.unsaved.append({"path": f["path"], "error": "conflict_copy_pending"})

    def reconcile_orphans(self, view, done=None, *, local_only_uploads=frozenset()):
        """Requests issued for a file that has since been deleted (or is no
        longer shown) are reconciled from their own saved identity, never
        left pending forever: an upload or merge by its upload record, a
        range write by replaying its saved body under the same key. A
        conflict copy's upload moves into the copy's own record, which sends
        or reconciles it (send_orphan_copy). Unknown outcomes stay."""
        shown = {f["id"] for f in view["files"]} | local_only_uploads
        for key, it in list(self.intents.data.items()):
            kind, _, rest = key.partition(":")
            if kind not in {"upload", "patch", "merge"} or not rest.isdigit() or int(rest) in shown:
                continue
            inode = int(rest)
            if not isinstance(it, dict) or it.get("schema") != OBSERVED_SCHEMA:
                continue
            if kind == "upload" and it.get("server_v1") is True:
                # A queue receipt is authoritative even when the source inode
                # has gone. Reuse its captured bytes and operation identity;
                # an unknown result never reaches the legacy retry bound.
                wait = self.waiting.get(inode)
                if wait and (wait[2] == 0 or wait[0] == "commit_receipt_pending") and time.monotonic() < wait[1]:
                    if wait[0] == "commit_receipt_pending":
                        self.schedule_flush_receipt(wait[1])
                    self.unsaved.append({"path": it["path"], "error": wait[0]})
                    continue
                self.waiting.pop(inode, None)
                self.sync_server_file({"id": inode, "path": it["path"], "source": it["taken"]["source"],
                                       "size": it["taken"]["size"], "dirty": None},
                                      done if done is not None else {"uploaded": 0, "deleted": 0},
                                      attempt=it, visible=False)
                continue
            attempt = self.intents.data.get(f"conflict-copy:{inode}")
            if kind == "upload" and it.get("conflict") and isinstance(attempt, dict):
                with self.intents.lock:
                    attempt.setdefault("upload", it["upload"])
                    attempt["orphan"] = True
                    self.intents.data.pop(key, None)
                    self.intents.save()
                continue
            try:
                if kind == "patch":
                    self.reconcile_orphan_patch(inode, it)
                    self.forget_unknown(key)
                    continue
                row = upload_status(self.request, self.sup.drive, self.sup.counter, it["upload"], 0)
            except Pending:
                self.orphan_unknown(key, kind, it)
                continue
            except (UploadFailed, UploadExpired):
                # Proven not to have landed: nothing of a deleted file to send.
                row = None
            except (CLIError, OSError) as e:
                if (reason := pause_reason(e)):
                    self.paused = self.paused or MountPaused(reason, e)
                    self.unsaved.append({"path": "/", "error": "commit_receipt_pending"})
                else:
                    self.orphan_unknown(key, kind, it)
                continue
            self.forget_unknown(key)
            rec = self.rec_of(row) if row else None
            source = (parse_source((it.get("taken") or {}).get("source", "")) if kind == "upload"
                      else (it.get("doc"), it.get("content_revision")))
            document_from = it.get("base_rev") if kind == "upload" else it.get("document_revision")
            if (rec is not None and source and source[0] == row["id"] == it.get("doc")
                    and revision_token(document_from) and revision_token(source[1])):
                # A replacement of this machine's: later removals apply to it.
                self.record_transition(row["id"], document_from, rec["document_revision"], source[1],
                                       rec["revision"], rec["size"], rec.get("operation") or key)
            with self.intents.lock:
                self.intents.data.pop(key, None)
                if rec is not None:
                    model = self.sup.tree.documents.get(row["id"])
                    if model is None or int(model.get("document_revision") or 0) <= int(rec.get("document_revision") or 0):
                        self.sup.tree.documents[row["id"]] = rec
                    if kind == "upload" and (it.get("taken") or {}).get("source") == "new" and not it.get("conflict"):
                        self.intents.data[f"created:{inode}"] = row["id"]
                self.intents.save()
            if kind == "merge" and it.get("kept"):
                Path(it["kept"]).unlink(missing_ok=True)
            if rec is not None:
                self.save_model()

    def orphan_unknown(self, key, kind, it):
        """a request of a file deleted here whose outcome stays
        unknown (no receipt, or one that proves nothing) is replayed only to
        the bound; past it the record is dropped. The bytes belonged to a
        file the user deleted, so nothing is owed; the log line has no
        names. Before it, nothing else schedules a pass for it."""
        if isinstance(it, dict) and it.get("server_v1") is True:
            self.unsaved.append({"path": it.get("path", "/"), "error": "commit_receipt_pending"})
            self.resync()
            return
        if not self.replayed_enough(key):
            self.unsaved.append({"path": "/", "error": "commit_receipt_pending"})
            self.resync()
            return
        self.drop_intent(key)
        self.forget_unknown(key)
        if kind == "merge" and isinstance(it.get("kept"), str):
            Path(it["kept"]).unlink(missing_ok=True)
        if kind == "patch":
            (self.sup.state / "patches" / f"{key.partition(':')[2]}.bin").unlink(missing_ok=True)
        print(f"wd-mount retired kind={kind} reason=file_gone_unconfirmed", file=sys.stderr, flush=True)

    def retire_merged_nonces(self, view):
        """As an earlier client left it: a replacement's nonce
        kept beside a finished merge. A nonce lives only while its file's
        edit is unsent; once the merge settled that edit (``merged:``) and
        the file holds nothing unsent (or is gone), whatever the nonce's
        request did, the edit is in the merged version, so nothing is owed
        under it and it no longer holds unmount."""
        shown = {f["id"]: f for f in view["files"]}
        stale = []
        for key in list(self.intents.data):
            if key.startswith("unknown:change:") and key[15:].isdigit() and int(key[15:]) not in shown:
                # The bound's count for a file gone since, with nothing left.
                if not any(f"{other}:{key[15:]}" in self.intents.data
                           for other in ("upload", "patch", "merge", "create", "conflict-copy", "nonce")):
                    stale.append(key)
                continue
            kind, _, rest = key.partition(":")
            if (kind in {"nonce", "mergenonce"} and rest.isdigit() and int(rest) not in shown
                    and not any(f"{other}:{rest}" in self.intents.data
                                for other in ("upload", "patch", "merge", "create", "conflict-copy"))):
                # A request begun for a file gone since, with no record of
                # its own and no bytes left here: nothing can replay or save
                # it. Ended once the bound has passed (counted per pass).
                if self.replayed_enough(key):
                    stale.append(key)
                    self.forget_unknown(key)
                    print(f"wd-mount retired kind={kind} reason=file_gone", file=sys.stderr, flush=True)
                else:
                    # Nothing else schedules a pass for it.
                    self.resync()
                continue
            if kind != "nonce" or not rest.isdigit() or f"merged:{rest}" not in self.intents.data:
                continue
            current = shown.get(int(rest))
            if current is not None and current.get("dirty"):
                continue
            if any(f"{other}:{rest}" in self.intents.data for other in ("upload", "merge", "create", "conflict-copy")):
                continue
            stale.append(key)
        if stale:
            with self.intents.lock:
                for key in stale:
                    self.intents.data.pop(key, None)
                self.intents.save()

    def reconcile_orphan_patch(self, inode, it):
        body_file = self.sup.state / "patches" / f"{inode}.bin"
        try:
            body = body_file.read_bytes()
        except OSError:
            body = None
        if (body is None or len(body) != it.get("body_len") or hashlib.sha256(body).hexdigest() != it.get("body_sha")
                or not revision_token(it.get("from"))):
            # Nothing to replay: ended by the bound (orphan_unknown).
            raise Pending("patch")
        try:
            new_rev, row = patch_source(self.request, self.sup.drive, self.sup.counter, it["doc"], it["from"], it["lo"],
                                        body, it["truncate"], deadline=getattr(self.sup, "flush_deadline", None),
                                        stop=getattr(self.sup, "stop", None))
        except CLIError as e:
            if e.error.get("code") in {"stale_version", "idempotency_conflict", "not_found"}:
                # a refusal answering a replay proves nothing
                # about the first send: unknown, ended by the bound.
                raise Pending("patch") from None
            raise
        if new_rev and row is not None and revision_token(row.get("latest_revision")):
            # This machine's own revision: a later removal of the file applies
            # to it (the alias is saved before the record is dropped).
            self.record_transition(it["doc"], it["from"], row["latest_revision"], it["base_content_revision"],
                                   new_rev, it["size"], row.get("mount_operation") or f"patch:{inode}")
        self.drop_intent(f"patch:{inode}")
        body_file.unlink(missing_ok=True)
        if row is not None and (rec := self.rec_of(row)):
            model = self.sup.tree.documents.get(it["doc"])
            if model is None or int(model.get("document_revision") or 0) <= int(rec.get("document_revision") or 0):
                self.sup.tree.documents[it["doc"]] = rec
            self.save_model()

    def retire_copies(self, view, named):
        """A conflict copy is finished once the helper shows the file bound
        to the copy's document (the release landed), or the file is gone and
        no unsettled namespace record names it. Until then the record stays
        and the file is reported, so unmount waits for it."""
        shown = {f["id"]: f for f in view["files"]}
        for key, attempt in list(self.intents.data.items()):
            if not key.startswith("conflict-copy:") or not key[14:].isdigit():
                continue
            inode = int(key[14:])
            if isinstance(attempt, dict) and attempt.get("namespace"):
                # An editor's save: its namespace records retire it.
                saved = self.intents.data.get(attempt["namespace"])
                if not (isinstance(saved, dict) and saved.get("finished") is True):
                    continue
            row = attempt.get("row") if isinstance(attempt, dict) else None
            current = shown.get(inode)
            bound = current is not None and (parse_source(current["source"]) or (None,))[0]
            if row is not None and current is not None and (
                    bound == row.get("id")
                    # Bound to the drive's version with nothing of this
                    # machine's left in it: the release landed.
                    or (bound and bound == attempt.get("doc") and not current.get("dirty")
                        and current["path"] == attempt.get("path"))):
                self.drop_copy_attempt(inode)
            elif (row is not None and current is not None and current["path"] != attempt.get("path")
                  and self.intents.data.get(f"created:{inode}") == row.get("id")):
                # A file made here that became the copy: its later writes
                # are edits of the copy, sent by the ordinary pass.
                self.drop_copy_attempt(inode)
            elif (row is not None and current is not None and attempt.get("kind") in TERMINAL_KINDS
                  and (bound == attempt.get("doc") or attempt.get("doc") is None) and not current.get("dirty")):
                # Released as the drive's version, wherever the file is now
                # (a new file: as the drive's file at its path).
                self.drop_copy_attempt(inode)
            elif row is not None and current is None:
                # The copy is on the drive and the file is gone.
                self.drop_copy_attempt(inode)
            elif current is None and isinstance(attempt, dict) and not attempt.get("namespace"):
                self.send_orphan_copy(key, inode, attempt)

    def send_orphan_copy(self, key, inode, attempt):
        """A frozen copy whose file was removed before it was sent: its
        saved bytes are the only ones, so they go up from the record."""
        wait = getattr(self, "orphan_wait", {})
        self.orphan_wait = wait
        count, until, last = (*wait.get(inode, (0, 0.0)), "conflict_copy_pending")[:3]
        path = attempt.get("path", "/")
        if time.monotonic() < until and not self.flushing:
            # The last refusal's code, so mounts says what to do about it.
            self.unsaved.append({"path": path, "error": last, **self.__dict__.get("notice_detail", {}).get(inode, {})})
            return
        if not attempt.get("orphan"):
            with self.intents.lock:
                attempt["orphan"] = True
                self.intents.save()
        c = {"doc": attempt.get("doc"), "name": attempt["name"], "path": path, "binary": attempt.get("binary")}
        try:
            self.send_copy({"id": inode}, key, attempt, c)
        except Pending:
            self.unsaved.append({"path": path, "error": "conflict_copy_pending"})
        except (CLIError, OSError) as e:
            if (reason := pause_reason(e)):
                self.paused = self.paused or MountPaused(reason, e)
            code = str(e.error.get("code")) if isinstance(e, CLIError) else "conflict_copy_pending"
            delay = min(BACKOFF_MAX, BACKOFF_BASE * 2 ** count)
            if code in PERMISSION_CODES:
                delay = max(delay, PERMISSION_WAIT)
            elif code in LIMIT_CODES or code in PAYMENT_CODES:
                delay = max(delay, LIMIT_WAIT)
            detail = {}
            if (attempt.get("kind") in TERMINAL_KINDS and unlisted(e)) or isinstance(e, UploadFailed):
                # The copy refused for good (its bytes, or under
                # orphaned_files): held with its only bytes, and said.
                code, detail, delay = "recovery_copy_refused", {"code": code}, max(delay, LIMIT_WAIT)
            self.__dict__.setdefault("notice_detail", {})[inode] = detail
            wait[inode] = (count + 1, time.monotonic() + delay, code)
            self.unsaved.append({"path": path, "error": code, **detail})
        else:
            wait.pop(inode, None)
            self.drop_copy_attempt(inode)

    def escalate(self, f, src, e, done) -> bool:
        """A content commit that keeps failing for a reason a retry cannot
        cure is saved as a conflict copy beside the drive's version (True).
        Only after its own original operations are reconciled."""
        if self.server_finalization():
            return False
        code = e.error.get("code") if isinstance(e, CLIError) else None
        if code not in RESCUE_CODES or not f.get("dirty") or not src or src[0] not in self.sup.tree.documents:
            return False
        gen = f["dirty"].get("generation", 0)
        prior = self.attempts.get(f["id"])
        first = self.__dict__.setdefault("first_failed", {}).get(f["id"])
        if not prior or prior[0] != gen or prior[1] + 1 < RESCUE_AFTER:
            return False
        if not first or first[0] != gen or (time.monotonic() - first[1] < HELD_AFTER and not self.flushing):
            # A failure that clears within a minute never becomes a copy.
            return False
        fid = f["id"]
        if any(key in self.intents.data for key in (f"patch:{fid}", f"upload:{fid}", f"merge:{fid}", f"create:{fid}",
                                                     f"nonce:{fid}", f"mergenonce:{fid}", f"moved:{src[0]}")):
            return False
        self.attempts.pop(fid, None)
        self.waiting.pop(fid, None)
        try:
            self.conflict(f, src[0], done)
        except Pending:
            self.unsaved.append({"path": f["path"], "error": "commit_receipt_pending"})
            self.note({"id": fid})
        except (CLIError, OSError, self.m.Stale) as e2:
            self.failed(f, e2)
        return True

    @property
    def conflicts(self) -> list[dict]:
        return list(self.conflict_log.data.get("items", []))

    def binary(self, f) -> bool:
        """Whether a file is binary, from its first bytes (or its name when
        they cannot be read)."""
        try:
            size = f["dirty"]["size"] if f.get("dirty") else f["size"]
            return looks_binary(self.current(f, 0, min(size, 8192)))
        except (CLIError, OSError, self.m.Stale):
            fmt = fmt_of(f["path"])
            return fmt in {"pdf", "docx"} or (fmt == "file" and not is_text_name(f["path"]))

    def record_conflict(self, f, copy_path, doc, base, remote, binary, held=False):
        """Listed until resolved: its copy deleted or renamed, or (no copy)
        the file written again. ``held``: the copy saves an edit whose
        rename the drive could not apply (rescue_held), so its notice says
        why both files exist."""
        here = lambda p: str(Path(self.sup.folder) / p.lstrip("/")) if p else None  # noqa: E731
        entry = conflict_entry(here(f["path"]), here(copy_path), base, remote,
                               "The mount saves your changes by itself; flashdrive mounts lists this conflict "
                               "until its copy is deleted or renamed.", doc, binary)
        entry.update(mount_path=f["path"], mount_copy=copy_path, file=f["id"])
        if held:
            entry["held"] = True
        # One entry per copy (a file can have several); one per stuck file.
        key = ("copy", copy_path) if copy_path else ("stuck", f["path"])
        with self.conflict_log.lock:
            items = [c for c in self.conflict_log.data.get("items", [])
                     if (("copy", c["mount_copy"]) if c.get("mount_copy") else ("stuck", c.get("mount_path"))) != key]
            self.conflict_log.data["items"] = (items + [entry])[-100:]
            self.conflict_log.save()

    def prune_conflicts(self, view):
        """Drops conflicts that were resolved: the copy is gone, or a file
        that had none is no longer stuck."""
        shown = {f["path"] for f in view["files"]}
        gens = {f["id"]: (f.get("dirty") or {}).get("generation", 0) for f in view["files"]}
        with self.conflict_log.lock:
            items = self.conflict_log.data.get("items", [])
            keep = [c for c in items
                    if (self.scope is not None and (c.get("document") in self.scope.documents
                        or any(self.scope.blocked(p) for p in (c.get("mount_path"), c.get("mount_copy")) if p)))
                    or (c["mount_copy"] in shown if c.get("mount_copy")
                        else c.get("file") in gens and self.stuck.get(c["file"]) == gens[c["file"]])]
            if len(keep) != len(items):
                self.conflict_log.data["items"] = keep
                self.conflict_log.save()

    def stuck_conflict(self, f, e):
        """The bytes this layer sits on are gone from the drive: the file
        stays here as it is, listed, until written again."""
        src = parse_source(f["source"])
        model = self.sup.tree.documents.get(src[0]) if src else None
        self.record_conflict(f, None, src[0] if src else None, self.resolve(*src) if src and src[1] else None,
                             model["revision"] if model else None, self.binary(f))
        self.kept_local.append(f["path"])
        self.stuck[f["id"]] = (f.get("dirty") or {}).get("generation", 0)
        self.sup.last_error = f"{f['path']} changed on the drive and its local copy cannot be rebuilt ({e})"

    def finish_conflict(self, f, c, copy, took, *, drive_row=None):
        """The copy is on the drive: the helper shows it under its copy name
        and the drive's version at the file's name."""
        doc = c["doc"]
        attempt = self.intents.data.get(f"conflict-copy:{f['id']}")
        if isinstance(attempt, dict) and "row" not in attempt:
            # A receipt reconciled through its upload record: saved with the
            # attempt before the helper is told, so it is never sent again.
            with self.intents.lock:
                attempt["row"] = copy
                self.intents.save()
            self.copy_landed(attempt)
        row = drive_row if drive_row is not None else self.document(doc)
        crec, drec = self.rec_of(copy), self.rec_of(row) if row else None
        if crec:
            self.sup.tree.documents[copy["id"]] = crec
            if took["source"] == "new":
                # The captured view cannot see edits that arrived in the
                # helper during this upload. Keep the binding even when
                # this snapshot still has the acknowledged generation.
                self.remember_created(f, copy["id"], crec, took, force=True)
        if drec:
            self.sup.tree.documents[doc] = drec
        self.save_model()
        if f["path"] != c["path"] and crec:
            # Renamed after the copy was planned: the helper would ignore a
            # `conflicted` at the old path. The file becomes the copy where
            # it is now; the drive's version stays at the old name.
            self.sup.tell_helper({"event": "committed", "file": f["id"], "generation": took["gen"],
                                  "source": f"v:{copy['id']}:{crec['revision']}",
                                  "document_revision": crec.get("document_revision"), "size": crec["size"]})
            src = parse_source(took["source"])
            self.record_conflict({**f, "path": c["path"]}, f["path"], doc,
                                 self.resolve(doc, src[1]) if src and src[0] == doc else None,
                                 drec["revision"] if drec else None, c.get("binary", False))
            self.note({"id": f["id"]})
            return
        # The helper numbers a name it has from the same time and agent.
        time_part, agent = self.copy_marker(attempt if isinstance(attempt, dict) else {"name": c["name"]})
        self.sup.tell_helper({
            "event": "conflicted", "file": f["id"], "generation": took["gen"],
            "path": c["path"], "copy": c["name"], "time": time_part, "agent": agent, "source": f"v:{copy['id']}:{crec['revision']}" if crec else f["source"],
            "size": crec["size"] if crec else 0,
            "document_revision": crec.get("document_revision") if crec else None,
            "drive_source": f"v:{doc}:{drec['revision']}" if drec else f["source"],
            "drive_document_revision": drec.get("document_revision") if drec else None,
            "drive_size": drec["size"] if drec else 0,
        })
        src = parse_source(took["source"])
        base = self.resolve(doc, src[1]) if src and src[0] == doc else None
        self.record_conflict(f, parent_of(c["path"]).rstrip("/") + "/" + c["name"], doc, base,
                             drec["revision"] if drec else None, c.get("binary", False))
        # Run 13 (mount f): the helper applies the release without noting a
        # change, so nothing else scheduled the pass that retires the copy's
        # record; it stayed pending until an unrelated change or unmount.
        self.note({"id": f["id"]})

    # Folders ------------------------------------------------------------------

    def folder_for(self, path: str, *, deadline=None):
        """The API's folder id for a mount folder (made when missing); the
        root is the drive's root, or a sandbox token's folder. A creation's
        key carries a nonce kept until it succeeds, so its retry replays and
        a later folder of the same name is a new one."""
        tree = self.sup.tree
        if path == "/":
            return tree.api_folder(None)
        if self.scope is not None and self.scope.blocked(path):
            # Existing ancestors may be used to reach a sibling, but never
            # created or renamed by ordinary synchronization.
            for fid, known in tree.layout()[0].items():
                if known == path and not self.scope.contents(path):
                    return fid
            raise CLIError("git_admission_unavailable", "the folder belongs to managed Git; local changes are kept")
        if self.namespace.blocked(path):
            raise CLIError("folder_namespace_observation_unavailable", "the folder change needs its original namespace observation")
        if path == "/":
            return tree.api_folder(None)
        parent = self.folder_for(parent_of(path), deadline=deadline)
        name = path.rsplit("/", 1)[-1]
        ikey = f"folder:{parent}:{name}"
        dirs, _, _ = tree.layout()
        for fid, p in dirs.items():
            if p == path and ikey not in self.intents.data:
                return fid
        with self.intents.lock:
            nonce = self.intents.data.setdefault(ikey, uuid.uuid4().hex)
            self.intents.save()
        self.sup.counter.add("folder_create")
        request = self.api if deadline is None else lambda *a, **k: self.create_request(deadline, *a, **k)
        row, headers = request("POST", f"/v1/drives/{self.sup.drive}/folders", {"name": name, "parent_folder_id": parent},
                                key=key_for("folder", self.sup.drive, parent, name, nonce))
        headers = {key.lower(): value for key, value in headers.items()}
        version = revision_token(headers.get("x-committed-folder-version"))
        receipt = headers.get("x-operation-id")
        if version is None or not isinstance(receipt, str) or not receipt or len(receipt) > 256:
            raise CLIError("namespace_receipt_pending", "The folder creation receipt is unavailable; local changes are kept")
        if headers.get("x-folder-present") == "false":
            raise CLIError("remote_folder_deleted", "The created folder was removed remotely; local changes are kept")
        # A replay can return a later live name/version. Only our creation
        # receipt establishes the version this local directory observed.
        record = {"name": name, "parent": tree.norm(parent), "version": version}
        with self.intents.lock:
            self.namespace.persist("dir-created:" + row["id"], {"path": path,
                "folder": self.m.folder_observation(row["id"], record), "receipt": receipt})
        previous = tree.folders.get(row["id"])
        previous_version = revision_token(previous.get("version")) if previous else None
        if previous_version is None or int(previous_version) <= int(version):
            tree.folders[row["id"]] = record
        try:
            self.save_model()
        except Exception:
            if previous is None:
                tree.folders.pop(row["id"], None)
            else:
                tree.folders[row["id"]] = previous
            raise
        self.drop_intent(ikey)
        return row["id"]

    def settle_local_only_uploads(self, view) -> set[int]:
        """an upload an older client (or this one before a restart)
        began for a file that is now local-only (.git data, .env) is never
        retried, so its intent would wait forever. Ask the service what
        became of it: landed as a new document, that document is deleted
        conditional on the revision the upload made; failed, the intent
        goes; unknown, it stays and is listed in ``unsaved``."""
        shown = {f["id"] for f in view.get("files", [])}
        ids = sorted({int(key.split(":", 1)[1]) for key in self.intents.data
                      if key.startswith(("create:", "upload:", "nonce:")) and key.split(":", 1)[1].isdigit()} - shown)
        ambiguous_packs = {
            fid for fid in ids
            if isinstance(attempt := self.intents.data.get(f"upload:{fid}"), dict)
            and attempt.get("packed_actor_binding") and not attempt.get("upload")
        }

        def hold_unclassified(inodes):
            for fid in sorted(inodes):
                attempt = self.intents.data[f"upload:{fid}"]
                self.unsaved.append({"path": attempt["path"], "error": "local_only_upload_unknown"})
            return inodes

        self.local_only_removed = getattr(self, "local_only_removed", [])
        if not ids or "local_only_ids_v1" not in self.sup.helper_info.get("features", []):
            return hold_unclassified(ambiguous_packs)
        asked = set(ids[:10_000])
        reply = self.sup.helper_request("local_only_ids", {"ids": ids[:10_000]})
        if not isinstance(reply, dict) or reply.get("ok") is not True or not isinstance(reply.get("local_only"), list):
            return hold_unclassified(ambiguous_packs)
        if any(not isinstance(entry, dict) or type(entry.get("id")) is not int
               or not isinstance(entry.get("path"), str) for entry in reply["local_only"]):
            return hold_unclassified(ambiguous_packs)
        local_only = set()
        for entry in reply["local_only"]:
            fid, path = entry["id"], entry["path"]
            if fid not in asked:
                continue
            local_only.add(fid)
            it = self.intents.data.get(f"upload:{fid}")
            if not isinstance(it, dict) or it.get("schema") != OBSERVED_SCHEMA or not it.get("upload"):
                # An ambiguous create may not yet have an upload ID. Its
                # bytes must stay local and its journal must remain intact.
                self.unsaved.append({"path": path, "error": "local_only_upload_unknown"})
                continue
            try:
                args = (self.request, self.sup.drive, self.sup.counter, it["upload"], 0)
                if it.get("server_v1") is True:
                    expected = Submitted(it["sha"], it["size"], it.get("base_rev"),
                                         it.get("base_content_revision"), it.get("doc"))
                    result = upload_status(*args, expected=expected)
                else:
                    result = upload_status(*args)
            except Pending:
                self.unsaved.append({"path": path, "error": "local_only_upload_pending"})
                continue
            except UploadFailed:
                if it.get("packed_actor_binding"):
                    # This may be an unverified member ID. A failure on a
                    # different upload cannot retire an excluded draft's intent.
                    self.unsaved.append({"path": path, "error": "local_only_upload_unknown"})
                    continue
                self.drop_intent(f"upload:{fid}")
                self.drop_intent(f"nonce:{fid}")
                self.drop_intent(f"create:{fid}")
                continue
            except CLIError:
                self.unsaved.append({"path": path, "error": "local_only_upload_unknown"})
                continue
            if isinstance(result, Finalization):
                row = (document_snapshot(result.original, result.upload_id)
                       if result.outcome == "committed" and result.original is not None else None)
                if it.get("packed_actor_binding"):
                    key = mount_upload_key(self.sup.drive, it.get("replace"), it["sha"], it["size"],
                                           it["path"].rsplit("/", 1)[-1], it["folder"], it["node"],
                                           it.get("mount_replay_key"))
                    if row is None or row["external_id"] != str(uuid.uuid5(UPLOAD_NAMESPACE, key)):
                        self.unsaved.append({"path": path, "error": "local_only_upload_unknown"})
                        continue
            else:
                row = result
            rec = self.rec_of(row) if row is not None else None
            if it.get("doc") is None and rec is not None and rec.get("document_revision"):
                # The upload made a new document holding local-only bytes:
                # remove it, only as that upload left it.
                self.sup.counter.add("delete")
                try:
                    self.api("DELETE", f"/v1/drives/{self.sup.drive}/documents/{row['id']}",
                             headers={"If-Match": f'"{rec["document_revision"]}"'},
                             key=key_for("local-only-delete", row["id"], rec["document_revision"]))
                except CLIError as e:
                    if e.error.get("code") not in {"not_found", "stale_version"}:
                        self.unsaved.append({"path": path, "error": "local_only_upload_unknown"})
                        continue
                    if e.error.get("code") != "not_found":
                        # Changed on the drive since: someone else's now.
                        self.local_only_removed.append({"path": path, "removed": False})
                else:
                    self.local_only_removed.append({"path": path, "removed": True})
                self.sup.tree.documents.pop(row["id"], None)
                self.save_model()
            else:
                # A new version of a document the drive already held (an
                # older client's .env): left as it is, and said.
                self.local_only_removed.append({"path": path, "removed": False})
            with self.intents.lock:
                self.intents.data.pop(f"upload:{fid}", None)
                self.intents.data.pop(f"nonce:{fid}", None)
                self.intents.data.pop(f"create:{fid}", None)
                self.intents.save()
        self.local_only_removed = self.local_only_removed[-20:]
        return local_only | hold_unclassified(ambiguous_packs - asked)

    def forget_detached(self, view):
        """a folder the helper detached from a drive folder that a
        teammate moved or deleted (it kept only this machine's .git or .env
        data) is no longer that drive folder: its mapping goes, so it is
        never blocked, renamed or deleted as that folder. Folders it lists
        as kept are reported by ``mounts``."""
        detached = [d for d in view.get("dirs", []) if isinstance(d.get("detached_from"), str)]
        kept = [k for k in view.get("kept_folders") or []
                if isinstance(k, dict) and isinstance(k.get("path"), str) and isinstance(k.get("detached_from"), str)]
        self.kept_folders = []
        if not detached and not kept:
            return
        dirs, _, _ = self.sup.tree.layout()
        stale = [str(d["id"]) for d in detached + kept
                 if self.dirmap.data.get(str(d["id"])) == d["detached_from"]]
        if stale:
            with self.dirmap.lock:
                for key in stale:
                    self.dirmap.data.pop(key, None)
                self.dirmap.save()
        self.kept_folders = [{"path": k["path"], "moved_to": dirs.get(k["detached_from"])} for k in kept]
        # a folder someone else deleted while this machine had unsent
        # work in it is kept here and made again on the drive: said while
        # that work is still on its way, with how many files it carries.
        self.recreated = []
        for d in detached:
            if d.get("local") is True and d["detached_from"] not in dirs:
                prefix = d["path"].rstrip("/") + "/"
                n = sum(1 for f in view.get("files", [])
                        if f["path"].startswith(prefix) and (f.get("dirty") or f.get("source") == "new"))
                if n:
                    self.recreated.append({"path": d["path"], "files": n})

    def unbound_folders(self, view) -> int:
        """Count fresh local directories which still lack a drive observation."""
        return sum(
            d.get("local") is True and not d.get("folder")
            and not always_local(d["path"], directory=True)
            and (self.scope is None or not (self.scope.blocked(d["path"]) or d["id"] in self.scope.blocked_ids))
            for d in view.get("dirs", ())
        )

    def folder_pass(self, view, done) -> set[str]:
        """Folders renamed in place (each helper folder is mapped to its
        drive folder: by the path it was first given, then by this map),
        then one group of new folders. Return destinations for a later pass."""
        tree = self.sup.tree
        ids = self.sup.id_paths()
        dirs, _, _ = tree.layout()
        by_path = {p: fid for fid, p in dirs.items()}
        ordered = sorted(view["dirs"], key=lambda d: d["path"].count("/"))
        bound = set()
        for d in ordered:
            if self.scope is not None and (self.scope.blocked(d["path"]) or d["id"] in self.scope.blocked_ids):
                continue
            if self.namespace.blocked(d["path"]):
                continue
            key = str(d["id"])
            fid = self.dirmap.data.get(key)
            observed = d.get("folder")
            if ((fid is not None and fid not in tree.folders)
                    or (isinstance(observed, dict) and observed.get("id") not in tree.folders)):
                self.namespace.hold_path(d["path"], "remote_folder_deleted")
                self.unsaved.append({"path": d["path"], "error": "remote_folder_deleted"})
                continue
            if fid is None and d.get("local") is False and not observed:
                self.namespace.hold_path(d["path"], "folder_namespace_observation_unavailable")
                self.unsaved.append({"path": d["path"], "error": "folder_namespace_observation_unavailable"})
                continue
            if fid not in tree.folders:
                # A folder detached from a drive folder is a new
                # folder made here, whatever path it first had.
                was = None if isinstance(d.get("detached_from"), str) else ids.get(d["id"])
                fid = by_path.get(was) if was else None
            if not fid:
                continue
            now = dirs.get(fid)
            if now and now != d["path"]:
                self.namespace.hold_path(now, "folder_namespace_observation_unavailable")
                self.namespace.hold_path(d["path"], "folder_namespace_observation_unavailable")
                self.unsaved.append({"path": d["path"], "error": "folder_namespace_observation_unavailable"})
                continue
            if (d.get("local") is True and d.get("folder") is None
                    and self.intents.data.get("dir-created:" + fid, {}).get("path") != d["path"]):
                known = tree.folders[fid]
                creation = f"folder:{tree.api_folder(known['parent'])}:{known['name']}"
                if creation in self.intents.data:
                    # A feed may have seen our accepted creation before its
                    # receipt reached disk. Retry the original request below.
                    continue
                self.namespace.hold_path(d["path"], "folder_namespace_observation_unavailable")
                self.unsaved.append({"path": d["path"], "error": "folder_namespace_observation_unavailable"})
                continue
            self.observe_mount_folder(d, fid)
            bound.add(d["path"])
        pending = []
        for d in ordered:
            if self.scope is not None and (self.scope.blocked(d["path"]) or d["id"] in self.scope.blocked_ids):
                continue
            if self.namespace.blocked(d["path"]):
                continue
            if d["path"] not in bound and (
                    d["path"] not in by_path or (d.get("local") is True and d.get("folder") is None)):
                pending.append(d)
        pending_paths = {d["path"] for d in pending}
        first_chain = set()
        with_files = set()
        for f in view["files"]:
            if f.get("source") != "new" or always_local(f["path"], temporaries=False):
                continue
            ancestors = set()
            parent = parent_of(f["path"])
            while parent != "/" and parent not in with_files:
                ancestors.add(parent)
                parent = parent_of(parent)
            if not first_chain:
                first_chain = ancestors & pending_paths
            with_files.update(ancestors)
        priority = [d for d in pending if d["path"] in first_chain]
        priority.extend(d for d in pending if d["path"] in with_files and d["path"] not in first_chain)
        other = [d for d in pending if d["path"] not in with_files]
        # Finish one file's ancestor chain before breadth-first work.
        # Reserve a slot for empty folders when they are waiting too.
        preferred = FOLDER_BATCH - 1
        pending = priority[:preferred] + other[:1] + priority[preferred:] + other[1:]
        progress = getattr(self.sup, "sync_progress", None)
        for index, d in enumerate(pending[:FOLDER_BATCH]):
            stop = getattr(self.sup, "stop", None)
            deadline = getattr(self.sup, "flush_deadline", None)
            if (stop is not None and stop.is_set()) or (deadline is not None and time.monotonic() >= deadline):
                return {waiting["path"] for waiting in pending[index:]}
            if progress is not None:
                progress({"phase": "creating_folders", "remaining_folders": len(pending) - index})
            try:
                fid = self.folder_for(d["path"], deadline=deadline)
            except (CLIError, OSError, ValueError, KeyError):
                self.unsaved.append({"path": d["path"], "error": "namespace_receipt_pending"})
                raise
            self.observe_mount_folder(d, fid)
            done["folders"] += 1
        return {d["path"] for d in pending[FOLDER_BATCH:]}

    def observe_mount_folder(self, directory, fid):
        try:
            self.map_dir(str(directory["id"]), fid)
            self.bind_folder(directory, fid)
        except (CLIError, OSError, ValueError, KeyError):
            self.unsaved.append({"path": directory["path"], "error": "namespace_receipt_pending"})
            raise

    def bind_folder(self, directory, fid):
        observation = self.m.folder_observation(fid, self.sup.tree.folders[fid])
        if observation is None or directory.get("folder") == observation:
            return
        # Legacy observations have no mutation authority. A freshly created
        # local directory can acquire its first identity after durable create.
        if directory.get("folder") is None:
            if directory.get("local") is not True:
                return
            created = self.intents.data.get("dir-created:" + fid)
            if (not isinstance(created, dict) or created.get("path") != directory["path"]
                    or not isinstance(created.get("folder"), dict) or created["folder"].get("id") != fid
                    or not revision_token(created["folder"].get("version")) or not created.get("receipt")
                    or self.sup.tree.layout()[0].get(fid) != directory["path"]):
                raise CLIError("folder_namespace_observation_unavailable", "The new folder creation receipt is unavailable; local changes are kept")
            observation = created["folder"]
        page = self.sup.request_namespace_intents(0, 1)
        reply = self.sup.helper_request("folder_observe", {"snapshot": page["snapshot"],
            "id": directory["id"], "path": directory["path"], "prior": directory.get("folder"),
            "folder": observation})
        if not isinstance(reply, dict) or reply.get("ok") is not True:
            raise CLIError("namespace_receipt_pending", "Folder identity is waiting for the helper; local changes are kept")

    def map_dir(self, key, fid):
        if self.dirmap.data.get(key) != fid:
            with self.dirmap.lock:
                self.dirmap.data[key] = fid
                self.dirmap.save()

    def remove_folders(self, view, done):
        here = {d["path"] for d in view["dirs"]} | getattr(self, "retold_dirs", set())
        dirs, _, _ = self.sup.tree.layout()
        missing = []
        for fid, p in sorted(dirs.items(), key=lambda kv: -kv[1].count("/")):
            if self.scope is not None and (fid in self.scope.folders or self.scope.blocked(p)):
                continue
            if p in here or self.held_deletes or is_backup_name(p):
                continue
            if always_local(p, True, temporaries=False):
                # A drive folder inside a .git (an older client's): the
                # helper keeps it local now and may not list it.
                continue
            missing.append(p)
        if missing:
            # A drive folder where this machine keeps a local-only folder of
            # the same name (its own node_modules) is not shown here: not a
            # stuck folder (review 14 #4).
            features = self.sup.helper_info.get("features", [])
            if "local_only_at_v1" in features or "gitignore_local_v1" in features:
                reply = self.sup.helper_request("local_only_at", {"paths": missing[:10_000]})
                if isinstance(reply, dict) and reply.get("ok") is True:
                    held = set(reply.get("paths") or [])
                    missing = [p for p in missing if p not in held]
        self.unsaved.extend({"path": p, "error": "folder_namespace_observation_unavailable"} for p in missing)


def public_conflicts(items) -> list[dict]:
    """Conflict entries as reported (without the mount's own bookkeeping)."""
    return [{k: v for k, v in c.items() if k not in {"file", "mount_path", "mount_copy"}} for c in items]


def status_of(sync: Sync | None) -> dict:
    if sync is None:
        return {}
    from .mount_namespace import saved_notes

    return {
        "held_deletes": len(sync.held_deletes),
        "held_delete_paths": sorted(sync.held_deletes)[:100],
        "conflicts": public_conflicts(sync.conflicts[-20:]),
        "unsaved": sync.unsaved[-20:],
        "kept_local": sync.kept_local[-20:],
        "local_only_kept": sorted(set(sync.local_only_kept))[:100],
        "recovery_copies": sync.namespace.recovery_copies,
        "recovery_copy_bytes": sync.namespace.recovery_bytes,
        "kept_folders": sync.kept_folders[:20],
        "shadowed": getattr(sync, "shadowed", [])[:100],
        "recreated_folders": getattr(sync, "recreated", [])[:20],
        "removals_released": [{"count": n, "from": a, "to": b}
                              for (a, b), n in sorted(getattr(sync, "released_moves", {}).items())][:20],
        "gitignore_unreadable": getattr(sync, "gitignore_unreadable", []),
        "local_only_removed": getattr(sync, "local_only_removed", [])[-20:],
        "held_renames": getattr(sync, "held_renames", [])[:20],
        "not_applied": saved_notes(sync, "not_applied")[-20:],
        # From the mount's state, all of them (the notice counts the rest).
        "recovered": saved_notes(sync, "recovered"),
        "discarded": saved_notes(sync, "discarded"),
        "needs_update": getattr(sync, "needs_update", [])[:20],
    }


def data_path_ok(p: str, state: Path) -> bool:
    """A layer's data log must be inside the mount's own state folder."""
    try:
        return Path(p).resolve().is_relative_to((state / "upper").resolve())
    except (OSError, ValueError):
        return False


