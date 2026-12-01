"""Observe remote directories without walking the drive before mounting."""

from __future__ import annotations

import contextlib
import json
import os
import time
import threading
from dataclasses import dataclass

from .errors import CLIError

FEATURE = "lazy_directory_metadata_v1"
OBSERVATION_SECONDS = 45.0
# A complete feed read this recent is reused by the next page (seconds).
FEED_REUSE_SECONDS = 2.0
# Page fetches tried outside the model lock before fetching under it.
OPTIMISTIC_ATTEMPTS = 3
APPLY_FAILED = "The mount helper could not save a directory update. Local changes are kept. Check disk space and try again."
RETRY_DELAYS = (1, 2, 4, 8, 15, 30)


@dataclass
class DirectoryRetry:
    seq: int
    next_at: float
    attempt: int = 0
    failed: bool = False
    receipt: bool | None = None


def model_lock(sup):
    return getattr(sup, "metadata_lock", None) or contextlib.nullcontext()


@contextlib.contextmanager
def model_before(sup, deadline):
    lock = sup.metadata_lock
    if not lock.acquire(timeout=max(0, deadline - time.monotonic())):
        raise OSError("Directory observation timed out")
    try:
        if time.monotonic() >= deadline:
            raise OSError("Directory observation timed out")
        yield
    finally:
        lock.release()


class DirectoryReadAPI:
    """Carry a directory request's deadline through all of its feed pages."""

    def __init__(self, api, deadline):
        self.api = api
        self.deadline = deadline

    def request(self, method, path, **options):
        return self.api.request(method, path, deadline=self.deadline, **options)


def starting(sup, phase):
    from . import __version__, mount as m, mount_status

    m.write_json(sup.state / "status.json", {
        "status_schema": mount_status.SCHEMA, "state": "starting", "phase": phase,
        "pid": os.getpid(), "cli_version": __version__, "updated": time.time(),
        "folder": str(sup.folder), "drive": sup.drive, "queue": {},
    })


def load(sup):
    from . import mount as m
    from .mount_sync_scope import get_scope

    if get_scope(sup) is not None:
        raise OSError("Managed Git recovery needs a compatible directory observer; local changes are kept")
    saved = m.read_state(sup.state / "drive.json")
    if isinstance(saved, dict) and saved.get("drive") == sup.drive and saved.get("cursor"):
        # The original helper snapshot and journal are not replaced here.
        tree = m.Tree.from_json(saved["tree"])
        if not tree.lazy:
            tree.loaded = {None, *tree.folders}
        tree.lazy = True
        sup.commit(tree, saved["cursor"])
        return
    meta = {}
    cursor = sup.call(lambda: m.feed_cursor(sup.api, sup.drive, sup.counter, meta))
    sup.ticket = meta.get("ticket")
    sup.commit(m.Tree(root=sup.record.get("root_folder"), lazy=True), cursor)


def feed_is_fresh(sup):
    """A complete feed read this recently stands in for the per-page check.

    The final page's reconcile still follows the feed itself, so moves,
    deletes and the folder's revision are validated against the drive.
    """
    at = getattr(sup, "feed_read_at", None)
    return (at is not None and getattr(sup, "feed_complete", True) is True
            and time.monotonic() - at < FEED_REUSE_SECONDS)


def observe(sup, path, observed, *, deadline=None):
    """Observe one page. Only the final page can establish absence.

    The page GET runs without the model lock against a snapshot of the
    model; the page is applied only if the model, cursor and helper sequence
    are unchanged, otherwise the step restarts from the current state. After
    OPTIMISTIC_ATTEMPTS the page is fetched under the lock as before.
    Delivery and settlement always run under the lock.
    """
    if deadline is None:
        deadline = time.monotonic() + OBSERVATION_SECONDS
    for attempt in range(OPTIMISTIC_ATTEMPTS + 1):
        optimistic = attempt < OPTIMISTIC_ATTEMPTS
        with available_model(sup, deadline):
            step = prepare(sup, path, observed, deadline)
            if step["params"] is None:
                return finish(sup, step, None, deadline)
            if not optimistic:
                return finish(sup, step, fetch(sup, step, deadline), deadline)
        page = fetch(sup, step, deadline)
        with model_before(sup, deadline):
            if unchanged(sup, step):
                return finish(sup, step, page, deadline)
    raise AssertionError("unreachable")


def observation_pending_locked(sup):
    return any("directory_path" in row for row in sup.outbox.values())


def observation_pending(sup):
    with sup.outbox_lock:
        return observation_pending_locked(sup)


def failed_receipt_pending(sup):
    retry = getattr(sup, "directory_retry", None)
    return retry is not None and retry.failed


@contextlib.contextmanager
def available_model(sup, deadline):
    """Let a retained observation settle before preparing another page."""
    while True:
        with model_before(sup, deadline):
            if not observation_pending(sup):
                yield
                return
        # Recovery takes the model lock to commit the retained page.
        with sup.directory_changed:
            if not sup.directory_changed.wait_for(
                lambda: failed_receipt_pending(sup) or not observation_pending_locked(sup),
                timeout=deadline - time.monotonic(),
            ):
                raise OSError("The mount helper has not confirmed the previous directory observation")
            if failed_receipt_pending(sup):
                raise OSError(APPLY_FAILED)


def prepare(sup, path, observed, deadline):
    from . import mount as m

    if not sup.tree.lazy:
        raise OSError("The mount has not negotiated directory observation")
    if not feed_is_fresh(sup):
        sup.read_feed(deadline=deadline)
    if not getattr(sup, "feed_complete", True):
        raise OSError("The mount is catching up with drive changes; retry navigation")
    old = sup.tree
    dirs = old.layout()[0]
    if path == "/":
        folder, expected = None, None
    else:
        folder = next((fid for fid, value in dirs.items() if value == path), None)
        if folder is None:
            raise OSError("The requested folder is no longer observed")
        expected = m.folder_observation(folder, old.folders[folder])
        if expected is None:
            raise OSError("The requested folder has no authoritative revision")
    if observed != expected:
        raise OSError("The requested folder changed; retry navigation")
    key = folder or "root"
    frozen = json.dumps(old.to_json())
    new = m.Tree.from_json(json.loads(frozen))
    progress = new.observations.get(key)
    if not isinstance(progress, dict) or progress.get("folder") != expected or progress.get("path") != path:
        progress = {"path": path, "folder": expected, "stage": "folders", "cursor": None,
                    "start": sup.cursor, "folders": [], "documents": [], "seen_cursors": []}
    stage = progress["stage"]
    if stage not in {"folders", "documents", "reconcile"}:
        raise OSError("The saved directory observation is invalid")
    params = None
    if stage != "reconcile":
        api_folder = old.api_folder(folder)
        params = {"limit": 100}
        if stage == "folders":
            if api_folder:
                params["parent_folder_id"] = api_folder
        else:
            params["folder_id"] = api_folder or "root"
        if progress["cursor"] is not None:
            params["cursor"] = progress["cursor"]
    return {"path": path, "old": old, "frozen": frozen, "cursor": sup.cursor, "seq": sup.seq,
            "new": new, "folder": folder, "expected": expected, "key": key,
            "progress": progress, "stage": stage, "params": params}


def fetch(sup, step, deadline):
    stage, params = step["stage"], step["params"]
    sup.require_mount_lease()
    sup.counter.add(stage)
    return sup.call(lambda: sup.api.request(
        "GET", f"/v1/drives/{sup.drive}/{stage}", params=params, deadline=deadline)[0])


def unchanged(sup, step):
    """True when nothing the step was prepared from moved while unlocked.

    The tree is compared by content as well as identity: some sync paths
    update records in place under the lock without replacing the tree.
    """
    return (sup.tree is step["old"] and sup.cursor == step["cursor"] and sup.seq == step["seq"]
            and getattr(sup, "feed_complete", True) is True
            and not observation_pending(sup)
            and json.dumps(sup.tree.to_json()) == step["frozen"])


def finish(sup, step, page, deadline):
    from . import mount as m

    if time.monotonic() >= deadline:
        raise OSError("Directory observation timed out")
    path, old, new, folder, expected, key = (
        step["path"], step["old"], step["new"], step["folder"], step["expected"], step["key"])
    progress, stage = step["progress"], step["stage"]
    if page is not None:
        rows = page.get("data")
        if not isinstance(rows, list) or len(rows) > 100:
            raise OSError("Directory observation returned an invalid page")
        for row in rows:
            if not isinstance(row, dict) or not m.UUID.fullmatch(str(row.get("id"))):
                raise OSError("Directory observation returned an invalid identity")
            if stage == "folders":
                if old.norm(row.get("parent_folder_id")) != folder or not m.folder_observation(row["id"], row):
                    raise OSError("Directory observation returned an invalid folder")
                new.folders[row["id"]] = {"name": row.get("name"), "parent": folder, "version": row.get("version")}
                progress["folders"].append(row["id"])
            else:
                if old.norm(row.get("folder_id")) != folder:
                    raise OSError("Directory observation returned an invalid document")
                rec = m.doc_record(row)
                if rec is not None:
                    rec["folder"] = folder
                    new.documents[row["id"]] = rec
                    progress["documents"].append(row["id"])
        cursor = page.get("next_cursor")
        if cursor is not None:
            if not isinstance(cursor, str) or not cursor or cursor in progress["seen_cursors"]:
                raise OSError("Directory observation returned a repeated cursor")
            progress["seen_cursors"].append(cursor)
            progress["cursor"] = cursor
        elif stage == "folders":
            progress.update(stage="documents", cursor=None, seen_cursors=[])
        if stage == "documents" and cursor is None:
            progress["stage"] = "reconcile"
    new.loaded.add(folder)
    new.observations[key] = progress
    next_feed = sup.cursor
    complete = False
    if progress["stage"] == "reconcile":
        meta = {}
        try:
            new, next_feed, _ = sup.call(lambda: m.follow_feed(
                DirectoryReadAPI(sup.api, deadline), sup.drive, new, sup.cursor, sup.counter, meta))
        except m.FeedReset:
            retained = m.Tree.from_json(json.loads(json.dumps(old.to_json())))
            retained.observations.pop(key, None)
            sup.commit(retained, sup.cursor)
            raise OSError("Directory observation expired; retry navigation") from None
        if folder is not None and (new.layout()[0].get(folder) != path
                                  or m.folder_observation(folder, new.folders[folder]) != expected):
            raise OSError("The requested folder moved while loading; retry navigation")
        complete = meta.get("complete", True)
        if complete:
            progress = new.observations[key]
            seen_folders, seen_documents = set(progress["folders"]), set(progress["documents"])
            for fid, rec in list(new.folders.items()):
                if rec.get("parent") == folder and fid not in seen_folders:
                    m.drop_folder(new, fid)
            for doc, rec in list(new.documents.items()):
                if rec.get("folder") == folder and doc not in seen_documents:
                    new.documents.pop(doc)
            new.observations.pop(key, None)
    changes = m.remote_changes(old, new)
    through = deliver(sup, changes, new, next_feed, path, expected, deadline=deadline)
    return through, complete


def note_change(tree, change):
    """Carry feed membership through an in-progress paginated observation.

    A record created behind a page cursor must survive the final absence
    check; one moved out or deleted must not be resurrected by that check.
    """
    kind = change.get("kind", "upsert")
    folders = kind in {"folder_created", "folder_renamed", "folder_moved", "folder_deleted"}
    if not folders and kind not in {"upsert", "delete"}:
        return
    identity = change.get("folder_id" if folders else "document_id")
    if not isinstance(identity, str):
        return
    row = (tree.folders if folders else tree.documents).get(identity)
    parent = row.get("parent" if folders else "folder") if row is not None else None
    field = "folders" if folders else "documents"
    for key, observation in tree.observations.items():
        seen = set(observation[field])
        seen.discard(identity)
        if row is not None and key == (parent or "root"):
            seen.add(identity)
        observation[field] = sorted(seen)


def settle(sup, seq, applied):
    """Finish a retained observation only after the helper's durable receipt."""
    from . import mount as m

    with sup.outbox_lock:
        if "directory_path" not in sup.outbox.get(seq, {}):
            return
    pending = m.read_state(sup.state / "directory-observation.json")
    if not isinstance(pending, dict) or pending.get("seq") != seq:
        raise OSError("The retained directory observation does not match its receipt")
    if applied:
        # This receipt survives interruptions before either checkpoint is saved.
        if pending.get("helper_applied") is not True:
            pending["helper_applied"] = True
            m.write_state(sup.state / "directory-observation.json", pending)
        sup.commit(m.Tree.from_json(pending["tree"]), pending["cursor"])
    with sup.outbox_lock:
        remaining = {key: value for key, value in sup.outbox.items() if key != seq}
        # Checkpoint the guarded page before its outbox row disappears. A
        # restart must not replay it as an ordinary, unguarded startup diff.
        if not sup.read_only and (applied or not remaining):
            m.write_state(sup.state / "shown.json", sup.tree.to_json())
        m.write_state(sup.state / "outbox.json", {
            "seq": sup.seq, "outbox": {str(key): value for key, value in remaining.items()},
        })
        sup.outbox = remaining
        if sup.directory_retry is not None and sup.directory_retry.seq == seq:
            sup.directory_retry = None
            if sup.last_error == APPLY_FAILED:
                sup.last_error = None
        sup.directory_changed.notify_all()


def settle_or_retry(sup, seq, applied):
    try:
        settle(sup, seq, applied)
    except (CLIError, OSError) as error:
        if isinstance(error, CLIError) and not isinstance(error.__cause__, OSError):
            raise
        with sup.directory_changed:
            schedule_retry_locked(sup, seq, failed=True, applied=applied)
        if isinstance(error, OSError):
            raise
        raise OSError(str(error)) from error


def restore_confirmed(sup):
    """Finish a receipt already recorded before a supervisor restart."""
    from . import mount as m

    pending = m.read_state(sup.state / "directory-observation.json")
    if isinstance(pending, dict) and pending.get("helper_applied") is True:
        seq = pending.get("seq")
        if type(seq) is not int:
            raise OSError("The retained directory observation has an invalid sequence")
        settle(sup, seq, True)


def deliver(sup, changes, tree, cursor, path, folder, *, deadline=None):
    from . import mount as m

    if deadline is None:
        deadline = time.monotonic() + OBSERVATION_SECONDS
    if time.monotonic() >= deadline:
        raise OSError("Directory observation timed out")
    if not hasattr(sup, "directory_receipts"):
        sup.directory_receipts = {}
        sup.directory_receipts_lock = threading.Lock()
    seq = sup.seq + 1
    waiter = {"event": threading.Event(), "applied": False, "received": False, "failed": False}
    with sup.directory_receipts_lock:
        sup.directory_receipts[seq] = waiter
    # Sidecar before outbox: a crash at any boundary can replay the same
    # candidate without placing the whole model in the helper's wire message.
    try:
        m.write_state(sup.state / "directory-observation.json", {
            "seq": seq, "tree": tree.to_json(), "cursor": cursor,
        })
        try:
            sup.tell(changes, directory={"directory_path": path, "directory_folder": folder})
        except OSError:
            report_failed_receipt(sup, seq)
            raise
        if sup.seq != seq:
            raise OSError("Directory observation sequence changed")
        waiter["event"].wait(max(0, deadline - time.monotonic()))
        # Detaching transfers receipt ownership atomically. A receipt that
        # arrives after this point schedules recovery; one already delivered
        # is settled here even when Event.wait just crossed its deadline.
        with sup.directory_receipts_lock:
            sup.directory_receipts.pop(seq, None)
            received = waiter["received"]
        if waiter["failed"]:
            raise OSError(APPLY_FAILED)
        if not received:
            with sup.directory_changed:
                schedule_retry_locked(sup, seq, failed=False)
            raise OSError("The mount helper has not confirmed the directory page")
        settle_or_retry(sup, seq, waiter["applied"])
        if not waiter["applied"]:
            raise OSError("The folder changed locally while loading; retry navigation")
        return seq
    finally:
        with sup.directory_receipts_lock:
            sup.directory_receipts.pop(seq, None)


def schedule_retry_locked(sup, seq, *, failed, applied=None):
    if "directory_path" not in sup.outbox.get(seq, {}):
        return
    retry = sup.directory_retry
    if retry is None or retry.seq != seq:
        retry = sup.directory_retry = DirectoryRetry(seq, float("inf"))
    soon = time.monotonic() + RETRY_DELAYS[retry.attempt]
    if soon < retry.next_at:
        retry.next_at = soon
        retry.attempt = min(retry.attempt + 1, len(RETRY_DELAYS) - 1)
    if applied is not None:
        retry.receipt = applied
    if failed:
        retry.failed = True
        sup.last_error = APPLY_FAILED
    sup.directory_changed.notify_all()


def watch_replayed_receipt(sup, seq):
    with sup.outbox_lock:
        if sup.directory_retry is None and "directory_path" in sup.outbox.get(seq, {}):
            sup.directory_retry = DirectoryRetry(seq, time.monotonic() + OBSERVATION_SECONDS)


def report_failed_receipt(sup, seq):
    with sup.directory_changed:
        if "directory_path" not in sup.outbox.get(seq, {}):
            return False
        with sup.directory_receipts_lock:
            waiter = sup.directory_receipts.get(seq)
            if (waiter is not None and waiter["received"]) or sup.directory_recovery_seq == seq:
                return True
            if waiter is not None:
                waiter["failed"] = True
                waiter["event"].set()
        schedule_retry_locked(sup, seq, failed=True)
    return True


def retry_retained_receipt(sup):
    retry = getattr(sup, "directory_retry", None)
    if retry is None or time.monotonic() < retry.next_at:
        return
    with model_lock(sup):
        with sup.outbox_lock:
            retry = sup.directory_retry
            conn = sup.conn
            if retry is None or time.monotonic() < retry.next_at or (retry.receipt is None and conn is None):
                return
            row = sup.outbox.get(retry.seq)
            if row is None:
                sup.directory_retry = None
                return
            # A successful send can still lose its reply. Keep a watchdog
            # even while a replay is in flight on a healthy connection.
            retry.next_at = time.monotonic() + OBSERVATION_SECONDS
        if retry.receipt is not None:
            try:
                settle_or_retry(sup, retry.seq, retry.receipt)
            except OSError:
                return
        else:
            try:
                sup.save_outbox()
            except OSError:
                with sup.directory_changed:
                    schedule_retry_locked(sup, retry.seq, failed=True)
                return
            sup.send(conn, row)


def receipt(sup, message):
    """Route guarded receipts without deadlocking the model observation lock."""
    seq = message["seq"]
    with sup.outbox_lock:
        pending = sup.outbox.get(seq)
    if not isinstance(pending, dict) or "directory_path" not in pending:
        return False
    applied = message.get("directory_applied") is True
    with sup.directory_receipts_lock:
        waiter = sup.directory_receipts.get(seq)
        if waiter is not None:
            waiter["applied"] = waiter["applied"] or applied
            waiter["received"] = True
            waiter["failed"] = False
            waiter["event"].set()
            return True
        if sup.directory_recovery_seq == seq:
            return True
        sup.directory_recovery_seq = seq

    def recover():
        try:
            with model_lock(sup):
                settle_or_retry(sup, seq, applied)
            if (watch := getattr(sup, "watch", None)) is not None:
                watch.wake.set()
        except (CLIError, OSError, ValueError, KeyError, TypeError) as error:
            sup.last_error = str(error)
        finally:
            with sup.directory_receipts_lock:
                if sup.directory_recovery_seq == seq:
                    sup.directory_recovery_seq = None

    # Recovery keeps a worker available even when every browsing request is
    # waiting on this page.
    try:
        sup.directory_receipt_pool.submit(recover)
    except RuntimeError:
        with sup.directory_receipts_lock:
            if sup.directory_recovery_seq == seq:
                sup.directory_recovery_seq = None
    return True


def dispatch_directory(sup, conn, request):
    if not sup.directory_slots.acquire(blocking=False):
        sup.send(conn, {"id": request.get("id"), "ok": False, "error": "directory_busy"})
        return
    deadline = time.monotonic() + OBSERVATION_SECONDS

    def work():
        try:
            answer_directory(sup, conn, request, deadline=deadline)
        finally:
            sup.directory_slots.release()
    try:
        sup.directory_pool.submit(work)
    except RuntimeError:
        sup.directory_slots.release()
        sup.send(conn, {"id": request.get("id"), "ok": False, "error": "directory_unavailable"})


def answer_directory(sup, conn, request, *, deadline=None):
    answer = {"id": request.get("id"), "ok": False, "error": "directory_unavailable"}
    try:
        path = request.get("path")
        from .mount_sync_scope import canonical
        if not canonical(path):
            raise OSError("Invalid directory path")
        # observe takes the model lock itself and releases it for page GETs.
        through, complete = observe(sup, path, request.get("folder"), deadline=deadline)
        answer = {"id": request.get("id"), "ok": True, "path": path,
                  "through_seq": through, "complete": complete}
    except (CLIError, OSError, ValueError, KeyError, TypeError) as error:
        sup.last_error = str(error)
    sup.send(conn, answer)
