"""`flashdrive status`: whether a mount's changes are on the drive.

Two halves share this module. The supervisor half runs inside the mount's
supervisor: it summarises the queue from the helper's views (``observe_view``
and ``queue_status``, written into ``status.json``) and answers one-file
questions the CLI leaves in its state folder (``answer_queries``). The CLI
half reads those records and the supervisor lock, and never guesses from a
file's name what the helper decided.
"""

from __future__ import annotations

import math
import os
import re
import select
import signal
import sys
import threading
import time
import uuid
from pathlib import Path

from . import recovery_names
from ._time_scale import scaled
from .errors import CLIError, TIMEOUT_EXIT, usage

# The states, exactly one per mount.
SYNCED, SAVING, OFFLINE, STOPPED, NEEDS_ATTENTION = "synced", "saving", "offline", "stopped", "needs_attention"
STARTING = "starting"
STATES = (SYNCED, SAVING, OFFLINE, STOPPED, NEEDS_ATTENTION, STARTING)
# One file's answer.
FILE_STATES = ("synced", "waiting", "not_shared", "saved_as", "missing")

# Exit statuses of `status --wait` (documented in its help). 2 is a usage
# error and 12 a timeout, as for every command; 10 is the "unavailable"
# status the drive's own errors use.
EXIT_SYNCED = 0
EXIT_MISSING = 5
EXIT_OFFLINE = 10
EXIT_TIMEOUT = TIMEOUT_EXIT
EXIT_STOPPED = 13
EXIT_NEEDS_ATTENTION = 14
EXIT_NOT_SHARED = 15
# 6 and 11 are taken by the CLI's error types (conflict, upgrade).
EXIT_NO_MOUNT = 16
EXIT_WAITING = 17
STATE_EXITS = {SYNCED: EXIT_SYNCED, OFFLINE: EXIT_OFFLINE, STOPPED: EXIT_STOPPED,
               NEEDS_ATTENTION: EXIT_NEEDS_ATTENTION, STARTING: EXIT_WAITING}
FILE_EXITS = {"synced": EXIT_SYNCED, "saved_as": EXIT_SYNCED, "missing": EXIT_MISSING,
              "not_shared": EXIT_NOT_SHARED}
# A change the helper journalled (changes.log, a new write layer) reaches
# the supervisor as a "changed" note within this long; until then a status
# written before it does not say synced.
JOURNAL_GRACE = scaled(5.0)
NOTED_FILE = "noted.json"

WAIT_DEFAULT = 300.0
WAIT_MAX = 86400.0
# The status.json schema this module writes and reads.
SCHEMA = 1
# Allow several missed reports for a busy supervisor before questioning its
# last queue snapshot. Progress updates also refresh the report.
REPORT_EVERY = 10.0
REPORT_MAX_AGE = 45.0
# A pass can legitimately wait for one API response between checkpoints.
PASS_REPORT_MAX_AGE = 75.0
QUERY_PREFIX, ANSWER_PREFIX = "status_query.", "status_answer."
QUERY_ID = re.compile(r"[0-9a-f]{32}")
QUERY_STALE = 120.0
# One answer per loop turn: each costs a helper view, and the loop also
# polls the drive and runs passes. Stale or malformed questions are dropped.
QUERIES_PER_TURN = 1
# How long the CLI waits for one answer: the supervisor answers between
# passes, so a long upload pass delays it.
ANSWER_WAIT = 120.0
# The longest a waiting CLI sleeps before reading the lock again (a
# supervisor that dies holds nothing, and may change no file as it goes).
WAKE_CAP = 2.0

QUOTA_CODES = {"storage_capacity_exceeded", "drive_limit_exceeded", "storage_entitlement_required",
               "workspace_storage_restricted", "workspace_storage_grace", "workspace_storage_insufficient_credits"}
PERMISSION_CODES = {"forbidden", "fair_use_limit_reached"}
NAMESPACE_RECOVERY_CODES = {"namespace_recovery_unavailable"}
HELPER_UPGRADE_REQUIRED = "namespace_helper_upgrade_required"
# A file the drive refuses (mount_sync REFUSED_CODES, or its fallback copy
# under orphaned_files refused): it waits for the user, said by mounts.
REFUSED_FILE_CODES = {"file_too_large", "invalid_filename", "recovery_copy_refused"}
ACTION_CODES = QUOTA_CODES | PERMISSION_CODES | NAMESPACE_RECOVERY_CODES | REFUSED_FILE_CODES | {HELPER_UPGRADE_REQUIRED}
# status.json's summary of why files are not saved: at most this many
# reason codes, each a short code.
BLOCKING_MAX = 32
BLOCKING_CODE = re.compile(r"[a-z0-9_.]{1,64}")

# The keys of one mount's `sync` object, in order (pinned by a test).
SYNC_KEYS = ("folder", "drive", "state", "files_waiting", "bytes_waiting", "oldest_waiting_seconds",
             "conflict_copies", "potential_duplicates", "orphaned", "discarded_actions", "reason")
FILE_KEYS = ("folder", "path", "state", "reason", "rule", "saved_as")


# The supervisor half ------------------------------------------------------------


def observe_view(sup, view) -> None:
    """Remembers what a helper view shows waiting: files with unsaved bytes
    (written here and not yet confirmed by the drive), their bytes, and when
    each was first seen waiting. Every view the supervisor asks for passes
    here, so the summary is never older than the last pass's view."""
    if not isinstance(view, dict) or not isinstance(view.get("files"), list):
        return
    now = time.time()
    before = getattr(sup, "waiting_since", None) or {}
    pending: dict = {}
    for f in view["files"]:
        if not isinstance(f, dict):
            continue
        dirty = f.get("dirty") if isinstance(f.get("dirty"), dict) else None
        if dirty is None and f.get("source") != "new":
            continue
        # The top-level size describes the committed file. New files may
        # still have size zero there after their draft has been written.
        size = (dirty or {}).get("size")
        if type(size) is not int or size < 0:
            size = f.get("size")
        size = max(0, size) if type(size) is int else 0
        if f.get("source") != "new":
            # An edit of a drive file: the ranges written here.
            size = min(size, sum(max(0, x[1] - x[0]) for x in (dirty or {}).get("extents") or []
                                 if isinstance(x, list) and len(x) >= 2 and all(type(v) is int for v in x[:2])))
        mtime = (dirty or {}).get("mtime", f.get("mtime"))
        seen = float(mtime) / 1000 if isinstance(mtime, (int, float)) and mtime > 0 else now
        key = f.get("id")
        pending[key] = (f.get("path"), size, (before.get(key) or (None, 0, min(now, seen)))[2])
    sup.waiting_since = pending
    count = lambda name: view[name] if type(view.get(name)) is int and view[name] >= 0 else 0  # noqa: E731
    # When the view was asked for (Supervisor.request_view): a change after
    # that may be missing from it.
    asked = getattr(sup, "view_asked_at", None)
    sup.queue_view = {"namespace_pending": count("namespace_pending"),
                      "retained_layers": count("retained_layers"),
                      "at": asked if isinstance(asked, (int, float)) and asked <= now else now}
    if getattr(sup, "state", None) is not None:
        settle_outcomes(sup, view)


def queue_status(sup) -> dict:
    """The queue as ``status.json`` carries it: what waits, and whether a
    pass still holds work it has not sent. ``observed`` is False until a view
    has been seen; nothing here is a guess from file names."""
    sync = getattr(sup, "sync", None)
    out: dict = {"status_schema": SCHEMA, "file_status": SCHEMA}
    if sync is None:
        # A read-only mount sends nothing (a writable one without its sync
        # yet has not looked).
        out["queue"] = {"observed": bool(getattr(sup, "read_only", True)), "files": 0, "bytes": 0, "oldest_at": None, "namespace_pending": 0,
                        "retained_layers": 0, "noted_changes": False, "settling": 0, "operations": 0,
                        "in_pass": False}
        out["blocking"] = {}
        sup.status_clean = not busy(out["queue"])
        return out
    seen = getattr(sup, "queue_view", None)
    # Files the rules keep on this machine (Git data, .env files, a Git
    # repository's scope) are never uploads. Every other kept file is a
    # stuck edit that is not on the drive, so it waits.
    kept = local_only_kept(sync)
    waiting = [v for v in (getattr(sup, "waiting_since", None) or {}).values() if v[0] not in kept]
    lock = getattr(sync, "lock", None)
    if lock is not None:
        with lock:
            noted = bool(getattr(sync, "changed", None))
    else:
        noted = bool(getattr(sync, "changed", None))
    try:
        operations = len(sync.pending_operations())
    except (AttributeError, TypeError, RuntimeError):
        # Unknown now: counted as work, never as none.
        operations = 1
    queue = {
        "observed": seen is not None,
        "files": len(waiting),
        "bytes": sum(v[1] for v in waiting),
        "oldest_at": min((v[2] for v in waiting), default=None),
        "namespace_pending": (seen or {}).get("namespace_pending", 0),
        "retained_layers": (seen or {}).get("retained_layers", 0),
        "noted_changes": noted,
        "settling": len(getattr(sync, "waiting", {}) or {}),
        "operations": operations,
        "in_pass": bool(getattr(sup, "in_pass", False)),
        "view_at": (seen or {}).get("at"),
    }
    out["queue"] = queue
    out["blocking"] = blocking_summary(sync)
    sup.status_clean = not busy(queue)
    if sup.status_clean and getattr(sync, "changed", None):
        # Noted while this was read: from here on noted_change rewrites the
        # status itself, so only this one write needs correcting.
        queue["noted_changes"] = True
        sup.status_clean = False
    return out


def blocking_summary(sync) -> dict[str, int]:
    """Every file the pass could not save, counted by reason code (status.json
    keeps only the last 20 unsaved entries, so an older quota or permission
    refusal would drop out of them). Bounded: BLOCKING_MAX codes, the ones
    that need action first, each a short code."""
    counts: dict[str, int] = {}
    for u in list(getattr(sync, "unsaved", None) or []):
        code = _unsaved_code(u) if isinstance(u, dict) else None
        if isinstance(code, str) and BLOCKING_CODE.fullmatch(code):
            counts[code] = counts.get(code, 0) + 1
    ranked = sorted(counts.items(), key=lambda kv: (kv[0] not in ACTION_CODES, -kv[1], kv[0]))
    return dict(ranked[:BLOCKING_MAX])


def local_only_kept(sync) -> set[str]:
    """Of the pass's kept files (``kept_local``), those a rule keeps on this
    machine: the ones it also lists in ``local_only_kept`` (Git data and
    .env files) and a Git repository's scope roots. Any other kept file is
    an edit whose base is gone from the drive (stuck until written again or
    ended by the terminal rules) and is not in this set, so a kept file
    nobody classified counts as waiting, never as saved."""
    kept = {p for p in getattr(sync, "kept_local", None) or [] if isinstance(p, str)}
    scope = getattr(sync, "scope", None)
    rule = {p for p in getattr(sync, "local_only_kept", None) or [] if isinstance(p, str)}
    rule |= {p for p in getattr(scope, "roots", None) or () if isinstance(p, str)}
    return kept & rule


def stuck_kept(sync, f: dict) -> bool:
    """Whether the view's file ``f`` is a stuck edit: kept here and not a
    rule's, or held at its current generation since a pass found it stuck."""
    path = f.get("path")
    if path in (getattr(sync, "kept_local", None) or []) and path not in local_only_kept(sync):
        return True
    stuck = getattr(sync, "stuck", None)
    gen = (f.get("dirty") or {}).get("generation", 0) if isinstance(f.get("dirty"), dict) else 0
    refusals = getattr(sync, "refusals", None) or {}
    return isinstance(stuck, dict) and f.get("id") in stuck and stuck[f.get("id")] == gen and f.get("id") not in refusals


def busy(queue: dict) -> bool:
    """Whether anything is queued, or a pass has unsent work."""
    return (not queue.get("observed") or bool(queue.get("noted_changes")) or bool(queue.get("in_pass"))
            or any(queue.get(k) for k in ("files", "namespace_pending", "retained_layers", "settling", "operations")))


def noted_change(sup, note=None) -> None:
    """A local change while the last status said nothing waits: rewrite the
    status now, so `status` stops saying synced at once. The loop may first
    wait on the drive's feed or a pass, so ``noted.json`` says so at once
    (one small write per change after a clean status, from the helper's
    reader). Its paths are kept for `status --file` (file_answer)."""
    noted = sup.__dict__.setdefault("noted_paths", {})
    now = time.time()
    paths = [note.get(k) for k in ("path", "from")] if isinstance(note, dict) else []
    for path in [p for p in paths if isinstance(p, str)] or ["/"]:
        noted[path] = now
    if len(noted) > 4096:
        # Only notes after the last view are read; older ones go.
        since = getattr(sup, "view_asked_at", None) or now
        for path in [p for p, t in list(noted.items()) if t < since]:
            noted.pop(path, None)
    if getattr(sup, "status_clean", False):
        sup.status_clean = False
        if getattr(sup, "state", None) is not None:
            from .mount import write_json

            try:
                write_json(sup.state / NOTED_FILE, {"at": now})
            except OSError:
                pass  # the status written next says it
        sup.status_soon()


def after_pass(sup, done: dict) -> None:
    """A pass that sent something saw the queue before it sent: one more
    pass (a view, nothing more when nothing is left) confirms what is left.
    A pass that sent nothing schedules none, so this never loops."""
    resync = getattr(getattr(sup, "sync", None), "resync", None)
    # Any count: uploads, edits, moves, merges, rescues, removals, folders
    # and creates still to send.
    if resync is not None and isinstance(done, dict) and any(
            type(v) is int and v > 0 for k, v in done.items() if k != "error"):
        resync()


def answer_queries(sup) -> None:
    """Answers the one-file questions `status --file` left in the state
    folder (between passes, on the supervisor's own loop)."""
    try:
        entries = list(sup.state.iterdir())
    except OSError:
        return
    from .mount import read_json, write_json

    found = sorted(p for p in entries if p.name.startswith(QUERY_PREFIX))
    for left in (p for p in entries if p.name.startswith(ANSWER_PREFIX)):
        # An answer nobody collected (its asker gave up).
        try:
            if time.time() - left.stat().st_mtime > QUERY_STALE:
                left.unlink(missing_ok=True)
        except OSError:
            pass

    answered = 0
    for query in found:
        ident = query.name[len(QUERY_PREFIX):].removesuffix(".json")
        asked = read_json(query, None)
        if (not QUERY_ID.fullmatch(ident) or not isinstance(asked, dict) or not isinstance(asked.get("path"), str)
                or type(asked.get("at")) not in (int, float) or time.time() - asked["at"] > QUERY_STALE):
            query.unlink(missing_ok=True)
            continue
        if answered >= QUERIES_PER_TURN:
            continue  # the next turn's
        query.unlink(missing_ok=True)
        try:
            proof = asked.get("publication")
            answer = file_answer(sup, asked["path"], asked.get("exists") is True,
                                 proof if isinstance(proof, dict) else None)
        except (CLIError, OSError, ValueError, KeyError, TypeError) as error:
            answer = {"error": f"the mount could not answer: {error}"}
        write_json(sup.state / f"{ANSWER_PREFIX}{ident}.json", {**answer, "at": time.time()})
        answered += 1


def _namespace_items(sup) -> list[dict]:
    """The helper's namespace records not yet settled (read only)."""
    items, after = [], 0
    for _ in range(129):
        page = sup.request_namespace_intents(after=after, limit=128)
        if not isinstance(page, dict) or page.get("ok") is False or not isinstance(page.get("items"), list):
            raise ValueError("the helper did not list its pending renames and removals")
        for item in page["items"]:
            if isinstance(item, dict) and item.get("acknowledged") is None:
                items.append(item)
            if isinstance(item, dict) and type(item.get("action_id")) is int:
                after = item["action_id"]
        if page.get("next_after") is None or not page["items"]:
            return items
    return items


def _paths_of(item: dict) -> set[str]:
    return {entry["path"] for entry in (item.get("source"), item.get("destination"), item.get("target"))
            if isinstance(entry, dict) and isinstance(entry.get("path"), str)}


def _saved(path: str, kind: str) -> dict:
    return {"name": path.rpartition("/")[2], "path": path, "kind": kind}


# Recovery outcomes ----------------------------------------------------------------
#
# How a queued change ended when its content went to a recovery file
# (conflict, potential_duplicate, orphaned), recorded by the supervisor when
# the recovery file's receipt is first saved, one entry per original path:
# {"kind", "path", "copy", "file", "gen", "at"} and, once a view shows the
# path settled, "seen" (the path's source then, None when absent) and
# "copy_seen". A later save or delete of the path (another source, a newer
# edit) or the recovery file gone from the view ends the entry.

OUTCOMES_FILE = "status_outcomes.json"
OUTCOMES_MAX = 200
_outcomes_lock = threading.RLock()


def _outcomes(sup) -> list[dict]:
    """The outcome entries (loaded once per supervisor, then kept in memory:
    the supervisor is their only writer)."""
    with _outcomes_lock:
        items = getattr(sup, "status_outcomes", None)
        if items is None:
            from .mount import read_json

            raw = read_json(sup.state / OUTCOMES_FILE, None) if getattr(sup, "state", None) else None
            raw = raw.get("items") if isinstance(raw, dict) and raw.get("schema") == SCHEMA else None
            items = [e for e in raw or [] if isinstance(e, dict) and e.get("kind") in recovery_names.KINDS
                     and isinstance(e.get("path"), str) and isinstance(e.get("copy"), str)][-OUTCOMES_MAX:]
            sup.status_outcomes = items
        return list(items)


def _save_outcomes(sup, items: list[dict]) -> None:
    from .mount import write_json

    sup.status_outcomes = items[-OUTCOMES_MAX:]
    try:
        write_json(sup.state / OUTCOMES_FILE, {"schema": SCHEMA, "items": sup.status_outcomes})
    except OSError:
        pass  # kept in memory; written again with the next change


def record_outcome(sup, kind: str | None, attempt: dict) -> None:
    """The recovery file of a queued change has its receipt saved: that
    path's answer is now saved_as it, until a later save or delete."""
    path, name = attempt.get("path"), attempt.get("name")
    if getattr(sup, "state", None) is None or kind not in recovery_names.KINDS or not isinstance(path, str) or not isinstance(name, str):
        return
    if kind == "conflict":
        tried = attempt.get("tried")
        last = tried[-1] if isinstance(tried, list) and tried else None
        copy = last if isinstance(last, str) and last.rpartition("/")[2] == name else (
            (path.rsplit("/", 1)[0] or "") + "/" + name)
    else:
        dest = attempt.get("dest")
        copy = (dest if isinstance(dest, str) else "/" + recovery_names.ORPHANED_FOLDER) + "/" + name
    taken = attempt.get("taken") if isinstance(attempt.get("taken"), dict) else {}
    entry = {"kind": kind, "path": path, "copy": copy, "file": str(attempt.get("node", "")).split(":")[0],
             "gen": taken.get("gen") if type(taken.get("gen")) is int else None, "at": time.time()}
    with _outcomes_lock:
        _save_outcomes(sup, [e for e in _outcomes(sup) if e["path"] != path] + [entry])


def settle_outcomes(sup, view: dict) -> None:
    """Ends the outcome entries a view shows superseded: the path edited
    again (any edit but the one the recovery file holds), saved or removed
    since the view that first showed it settled, or the recovery file
    removed or renamed after it was shown."""
    with _outcomes_lock:
        _settle_outcomes(sup, view)


def _settle_outcomes(sup, view: dict) -> None:
    items = _outcomes(sup)
    if not items:
        return
    shown = {f["path"]: f for f in view["files"] if isinstance(f, dict) and isinstance(f.get("path"), str)}
    keep, changed = [], False
    for e in items:
        f = shown.get(e["path"])
        if f is not None and (f.get("dirty") or f.get("source") == "new"):
            gen = (f.get("dirty") or {}).get("generation") if isinstance(f.get("dirty"), dict) else None
            mine = str(f.get("id")) == e.get("file") and (
                gen is None or (type(gen) is int and type(e.get("gen")) is int and gen <= e["gen"]))
            if mine:
                keep.append(e)  # the recovered edit itself, not yet replaced by the drive's state
            else:
                changed = True
            continue
        source = f.get("source") if f is not None else None
        if "seen" not in e:
            e, changed = {**e, "seen": source}, True
        elif e["seen"] != source:
            changed = True
            continue
        if e["copy"] in shown:
            if not e.get("copy_seen"):
                e, changed = {**e, "copy_seen": True}, True
        elif e.get("copy_seen"):
            changed = True
            continue
        keep.append(e)
    if changed:
        _save_outcomes(sup, keep)


def _under(path: str, root: str) -> bool:
    return root == "/" or path == root or path.startswith(root.rstrip("/") + "/")


def _waiting_code(sync, codes) -> dict:
    """A waiting answer for these unsaved reason codes; one that needs the
    user's action says what to do (``attention``: `--wait` returns 14)."""
    action = attention({"unsaved": [c if isinstance(c, dict) else {"error": c} for c in codes]})
    if action:
        return {"state": "waiting", "reason": action, "attention": True}
    return {"state": "waiting", "reason": "Its changes are kept on this machine and FlashDrive tries again."}


def _namespace_wait(sync, path: str, folder: bool, *, inherited=True, pending=False) -> dict | None:
    """Use the sync pass's held paths, including any unproven ancestor."""
    held = getattr(getattr(sync, "namespace", None), "held_path_reasons", {})
    codes = set()
    current = path
    while current:
        # A journal-wide write hold does not invalidate an unchanged file.
        if current != "/" or folder or pending:
            codes.update(held.get(current, ()))
        if current == "/" or not inherited:
            break
        current = current.rpartition("/")[0] or "/"
    if folder:
        for blocked, reasons in held.items():
            if _under(blocked, path):
                codes.update(reasons)
    if not codes:
        return None
    action = attention({"unsaved": [{"error": code} for code in codes]})
    if action:
        return {"state": "waiting", "reason": action, "attention": True}
    if "remote_folder_deleted" in codes:
        return {"state": "waiting", "reason": "Its changes are kept on this machine because the drive folder was removed."}
    if "folder_namespace_observation_unavailable" in codes:
        return {"state": "waiting", "reason": "Its changes are kept on this machine while Flashdrive verifies the drive folder."}
    return {"state": "waiting", "reason": "Its changes are kept on this machine while waiting for a rename or removal."}


def file_answer(sup, path: str, exists: bool, publication: dict | None = None) -> dict:
    """One file's (or folder's: everything under it) answer from the
    helper's view and the supervisor's own records: ``state`` and, by
    state, ``reason``, ``rule`` or ``saved_as``. ``exists``: the CLI saw
    something at the path before asking. The last view the supervisor took
    is used when one is kept (Supervisor.request_view); a change noted
    after it was asked for answers waiting for its paths, so a question
    never takes a helper view of its own once the mount has made one."""
    sync = sup.sync
    view = getattr(sup, "last_view", None)
    asked = getattr(sup, "view_asked_at", None)
    if publication is not None:
        until = publication.get("until")
        if type(until) not in (int, float) or not math.isfinite(until) or until <= time.time():
            return {"state": "waiting", "reason": "The publication check ran out of time."}
        asked = time.time()
        view = sup.request_view(timeout=max(0.001, min(2.0, until - asked)))
        if not isinstance(view, dict) or not isinstance(view.get("files"), list):
            raise ValueError("the mount helper did not answer")
    elif not isinstance(view, dict) or not isinstance(asked, (int, float)):
        view = sup.request_view(timeout=30)
        if not isinstance(view, dict) or not isinstance(view.get("files"), list):
            raise ValueError("the mount helper did not answer")
        observe_view(sup, view)
        asked = None
    shown = {f["path"]: f for f in view["files"] if isinstance(f, dict) and isinstance(f.get("path"), str)}
    folders = {d["path"]: d for d in view.get("dirs") or [] if isinstance(d, dict) and isinstance(d.get("path"), str)}
    f = shown.get(path)
    if sync is None:
        # Read-only: what is shown is the drive's.
        return _synced_file(sup, path, f, publication) if f or path in folders else {"state": "missing"}
    folder = f is None and path in folders
    noted = getattr(sup, "noted_paths", None) or {}
    if asked is not None and any(t >= asked and (_under(path, p) or _under(p, path)) for p, t in list(noted.items())):
        held = _namespace_wait(sync, path, folder, pending=True)
        if held and held.get("attention"):
            # A newer local change might have cleared the hold. Let --wait
            # reach the next observation before asking for user action.
            return {"state": "waiting", "reason": "Its changes are kept on this machine while Flashdrive checks the latest changes."}
        return held or {"state": "waiting", "reason": "Its changes are being saved to the drive."}
    # The supervisor's own record of how this path's queued change ended
    # (observe_view already dropped one a later save or delete superseded),
    # never a recovery file found by its name. A draft the record holds
    # that stays here (its base is gone from the drive, so nothing replaces
    # it) has ended there too; one about to show the drive's version waits.
    outcome = next((e for e in _outcomes(sup) if e["path"] == path), None)
    if f is not None and (f.get("dirty") or f.get("source") == "new"):
        gen = (f.get("dirty") or {}).get("generation") if isinstance(f.get("dirty"), dict) else None
        if outcome is not None and stuck_kept(sync, f) and str(f.get("id")) == outcome.get("file") and (
                gen is None or (type(gen) is int and type(outcome.get("gen")) is int and gen <= outcome["gen"])):
            return {"state": "saved_as", "saved_as": _saved(outcome["copy"], outcome["kind"])}
        own = [u for u in getattr(sync, "unsaved", None) or [] if isinstance(u, dict) and u.get("path") == path]
        if own and (answer := _waiting_code(sync, own)).get("attention"):
            # A wait the user ends (a refused file, no storage): says what to do.
            return answer
        if held := _namespace_wait(sync, path, False, pending=True):
            return held
        return {"state": "waiting", "reason": "Its changes cannot be saved until the file is written again."
                if path in local_only_kept(sync) or stuck_kept(sync, f) else "Its changes are being saved to the drive."}
    inside = (lambda p: _under(p, path)) if folder else (lambda p: p == path)  # noqa: E731
    # Whole entries: a refused file's ``refused`` mark says it waits for the user.
    unsaved = [u for u in getattr(sync, "unsaved", None) or [] if isinstance(u, dict)
               and isinstance(u.get("path"), str) and inside(u["path"])]
    if unsaved:
        answer = _waiting_code(sync, unsaved)
        if answer.get("attention"):
            return answer
    if any(inside(p) for p in getattr(sync, "held_deletes", None) or [] if isinstance(p, str)):
        return {"state": "waiting", "reason": "Its removal is held until you confirm it with flashdrive mounts."}
    # A clean file can still be published at its exact path even if its
    # parent is fenced for writes. Let strict status check that remotely.
    inherit_hold = folder or (f is not None and publication is None)
    if outcome is None and (held := _namespace_wait(sync, path, folder, inherited=inherit_hold)):
        return held
    if unsaved:
        return answer
    if any(any(inside(p) for p in _paths_of(item)) for item in _namespace_items(sup)):
        return {"state": "waiting", "reason": "A rename or removal of it is being saved to the drive."}
    if outcome is not None:
        return {"state": "saved_as", "saved_as": _saved(outcome["copy"], outcome["kind"])}
    if f is not None:
        return _synced_file(sup, path, f, publication)
    if folder:
        kept = local_only_kept(sync)
        if not folders[path].get("folder") or any(
                (x.get("dirty") or x.get("source") == "new") and x["path"] not in kept
                for p, x in shown.items() if _under(p, path)):
            return {"state": "waiting", "reason": "Changes in it are being saved to the drive."}
        return _synced_file(sup, path, None, publication)
    # Kept here by the helper: it names the path, or the folder holding it.
    parts = [p for p in path.split("/") if p]
    prefixes = ["/" + "/".join(parts[:i]) for i in range(1, len(parts) + 1)]
    features = (getattr(sup, "helper_info", None) or {}).get("features") or []
    asks = prefixes and ("local_only_at_v1" in features or "gitignore_local_v1" in features)
    reply = sup.helper_request("local_only_at", {"paths": prefixes}, 10.0) if asks else None
    held = [p for p in reply.get("paths") or [] if isinstance(p, str)] if isinstance(reply, dict) and reply.get("ok") is True else []
    if held:
        root = min(held, key=len)
        rule, reason = not_shared_reason(path, root)
        return {"state": "not_shared", "rule": rule, "reason": reason}
    if exists:
        # On this machine and not in the helper's view: kept here.
        from .mount_sync import is_litter

        if is_litter(path):
            return {"state": "not_shared", "rule": "system_leftover",
                    "reason": "FlashDrive keeps system leftovers and editor backups on this machine."}
        return {"state": "not_shared", "rule": "kept_local",
                "reason": "FlashDrive keeps this file on this machine and does not send it."}
    return {"state": "missing"}


def _synced_file(sup, path: str, file: dict | None, publication: dict | None) -> dict:
    answer: dict = {"state": "synced"}
    if publication is None:
        return answer
    from .mount_publication import verify

    source = file.get("source") if file else None
    until = publication.get("until")
    if not isinstance(source, str) or type(until) not in (float, int):
        answer["publication"] = {"verified": False, "reason": "There is no file revision to verify at this path."}
    else:
        answer["publication"] = verify(sup, path, source, publication.get("expected_revision"), until)
    return answer


def not_shared_reason(path: str, root: str) -> tuple[str, str]:
    """Why the helper keeps ``path`` here, given the entry it holds local
    (``root``, the path or a folder above it). Only explains the helper's
    answer; never decides it."""
    from .mount_exclusions import always_local
    from .mount_sync import is_system_name

    name = root.rpartition("/")[2]
    if any(p.lower() == ".git" for p in path.split("/")):
        return "git_data", "FlashDrive does not store Git data; it stays on this machine."
    if always_local(path) and root == path:
        return "env_file", "FlashDrive does not store files named .env; it stays on this machine."
    if is_system_name(name):
        return "system_leftover", "FlashDrive keeps system leftovers on this machine."
    if root == path:
        return "local_only", "FlashDrive keeps this file on this machine (a local-only name)."
    return "local_only_folder", f"It is in {root}, a folder FlashDrive keeps on this machine."


# The CLI half -------------------------------------------------------------------


def _counts(state: Path) -> dict:
    record = recovery_names.read_mount_record(state)
    discarded = record.get("discarded_actions")
    total = sum(v for v in discarded.values() if type(v) is int) if isinstance(discarded, dict) else (
        discarded if type(discarded) is int else 0)
    return {k: record.get(k) if type(record.get(k)) is int else 0
            for k in ("conflict_copies", "potential_duplicates", "orphaned")} | {"discarded_actions": total}


def _unsaved_code(entry: dict) -> str | None:
    return HELPER_UPGRADE_REQUIRED if entry.get("helper_upgrade_required") is True else entry.get("error")


def attention(st: dict) -> str | None:
    """Why a running mount's changes will not reach the drive without action."""
    paused: dict = st["paused"] if isinstance(st.get("paused"), dict) else {}
    reason = paused.get("reason")
    if reason == "signed_out":
        return "FlashDrive is signed out. Run flashdrive login; your changes are kept on this machine."
    if reason == "no_access":
        return ("This account no longer has access to the drive. Your changes are kept on this machine; "
                "ask the drive's owner for access.")
    if reason == "upgrade_required":
        return "This FlashDrive is too old for the drive. Update FlashDrive; your changes are kept on this machine."
    held = st.get("held_deletes")
    if type(held) is int and held > 0:
        return (f"{held} removal{'s are' if held != 1 else ' is'} held until you confirm "
                f"{'them' if held != 1 else 'it'}. Run flashdrive mounts to review "
                f"{'them' if held != 1 else 'it'}.")
    # The supervisor's count of every unsaved file by reason (the unsaved
    # list itself keeps only the last 20); an older supervisor wrote none.
    blocking = st.get("blocking")
    codes = {_unsaved_code(u) for u in st.get("unsaved") or [] if isinstance(u, dict)}
    if isinstance(blocking, dict):
        codes |= {k for k, v in blocking.items() if type(v) is int and v > 0}
    if codes & QUOTA_CODES:
        return "There is no storage left. Free up space or upgrade storage; FlashDrive keeps your changes."
    if codes & PERMISSION_CODES:
        return "You do not have write access to this drive. Ask the drive's owner for write access."
    if HELPER_UPGRADE_REQUIRED in codes or any(isinstance(p, str) for p in st.get("needs_update") or []):
        return "A change is held for a newer mount helper. Update Flashdrive and mount again to finish it."
    if codes & NAMESPACE_RECOVERY_CODES:
        return "A rename, removal, or editor save needs recovery. Local changes are kept on this machine."
    if "file_too_large" in codes:
        return ("A file is larger than this drive's limit for one file. It stays on this machine; make it smaller "
                "or upgrade the plan. Run flashdrive mounts to see which.")
    if "invalid_filename" in codes:
        return ("The drive cannot store a file under its name. Rename it; until then it stays on this machine. "
                "Run flashdrive mounts to see which.")
    if "recovery_copy_refused" in codes or any(isinstance(u, dict) and u.get("refused") is True
                                               for u in st.get("unsaved") or []):
        return ("The drive refused a file, which stays on this machine. Run flashdrive mounts to see which and "
                "what to do.")
    return None


def lease_stopped(reason, kept: bool) -> str:
    """Why a mount whose lease ended stopped, and what to do. Only an
    unreachable drive is called a network problem."""
    from . import mount_lease

    why = mount_lease.stopped_because(reason)
    step = mount_lease.next_step(reason)
    if step is not None:
        return f"{why} {step}." if kept else f"{why} {mount_lease.resume_advice(reason)}"
    if kept or mount_lease.stop_reason(reason) == mount_lease.UNREACHABLE:
        return why
    return f"{why} {mount_lease.resume_advice(reason)}"


def classify(st: dict, running: bool, state_dir: Path | None = None) -> tuple[str, str | None]:
    """``(state, reason)`` of one mount from its status record and whether
    its supervisor holds the lock."""
    from .mount import unsaved_on_disk

    if not running or st.get("state") == "helper_failed" or st.get("lease_ended") is True:
        kept = False
        if state_dir is not None:
            try:
                kept = unsaved_on_disk(state_dir)
            except (CLIError, OSError):
                kept = True
        why = ("The FlashDrive mount helper stopped." if running and st.get("state") == "helper_failed"
               else lease_stopped(st.get("lease_reason"), kept) if st.get("lease_ended") is True
               else "The mount is not running.")
        return STOPPED, why + (" Changes not yet saved are kept on this machine; mount it again with "
                               "flashdrive mounts --resume to save them." if kept else "")
    if st.get("state") == STARTING or not st:
        return STARTING, "Flashdrive is starting the mount. Saved-state information is not available yet."
    paused: dict = st["paused"] if isinstance(st.get("paused"), dict) else {}
    if paused.get("reason") == "offline":
        return OFFLINE, ("FlashDrive cannot reach the drive. Changes are kept on this machine and saved when "
                         "it reconnects.")
    problem = attention(st)
    if problem:
        return NEEDS_ATTENTION, problem
    queue = st.get("queue")
    if st.get("status_schema") != SCHEMA or not isinstance(queue, dict):
        return NEEDS_ATTENTION, ("This mount cannot report what is saved yet. "
                                 "Keep its local state while checking the running client and helper.")
    updated = st.get("updated")
    now = time.time()
    max_age = PASS_REPORT_MAX_AGE if queue.get("in_pass") is True else REPORT_MAX_AGE
    if type(updated) not in (int, float) or not now - max_age <= updated <= now:
        return NEEDS_ATTENTION, ("Flashdrive hasn't received a recent sync update for this mount. "
                                 "Pending changes are kept locally.")
    saving = st.get("saving")
    if isinstance(saving, dict) and saving.get("phase") == "creating_folders":
        remaining = saving.get("remaining_folders")
        if type(remaining) is int and remaining > 0:
            return SAVING, f"Creating folders. {remaining} remaining."
    if busy(queue) or st.get("saving") or st.get("unsaved") or st.get("held_renames"):
        return SAVING, None
    if state_dir is not None and unseen_change(state_dir, st):
        return SAVING, None
    return SYNCED, None


def unseen_change(state_dir: Path, st: dict) -> bool:
    """Whether the helper has a change the status does not reflect: one the
    supervisor noted after the status was written (``noted.json``), or one
    the helper journalled after the view the status was made from, before
    its note can have arrived (changes.log or the write layers' folder
    changed within JOURNAL_GRACE). Two stats and one small read; never a
    request to the mount."""
    from .mount import read_json

    updated = st.get("updated")
    if not isinstance(updated, (int, float)):
        return True
    noted = read_json(state_dir / NOTED_FILE, None)
    if isinstance(noted, dict) and isinstance(noted.get("at"), (int, float)) and noted["at"] >= updated:
        return True
    queue = st.get("queue") if isinstance(st.get("queue"), dict) else {}
    seen = queue.get("view_at") if isinstance(queue.get("view_at"), (int, float)) else updated
    now = time.time()
    for name in ("changes.log", "upper"):
        try:
            changed = (state_dir / name).stat().st_mtime
        except OSError:
            continue
        if changed > seen and now - changed < JOURNAL_GRACE:
            return True
    return False


def mount_sync(state_dir: Path, rec: dict, st: dict | None = None, running: bool | None = None) -> dict:
    """One mount's ``sync`` object (SYNC_KEYS)."""
    from . import mount as m

    if st is None:
        st = m.read_json(state_dir / "status.json", {}) or {}
    if running is None:
        running = bool(m.live_supervisor_pid(state_dir))
    state, reason = classify(st, running, state_dir)
    queue: dict = st["queue"] if isinstance(st.get("queue"), dict) else {}
    files = sum(queue[k] for k in ("files", "namespace_pending") if type(queue.get(k)) is int)
    oldest = queue.get("oldest_at")
    return {
        "folder": rec["folder"], "drive": rec.get("drive"), "state": state,
        "files_waiting": files,
        "bytes_waiting": queue.get("bytes") if type(queue.get("bytes")) is int else 0,
        "oldest_waiting_seconds": max(0, int(time.time() - oldest)) if isinstance(oldest, (int, float)) else None,
        **_counts(state_dir),
        "reason": reason,
    }


def _profile(rec: dict) -> str:
    return rec.get("profile") or "default"


def _pick(config_root: Path, profile: str, at: str | None):
    from . import mount as m

    entries = [(s, r) for s, r in m.records(config_root) if _profile(r) == (profile or "default")]
    if at is None:
        return entries
    folder = str(Path(at).expanduser().resolve())
    entries = [(s, r) for s, r in entries if r["folder"] == folder]
    if not entries:
        raise CLIError("mount_not_found", "No FlashDrive mount of this profile is at that folder.",
                       exit_code=EXIT_NO_MOUNT)
    return entries[:1]


def drive_path(folder: str, given: str) -> str:
    """``given`` (absolute, or relative to the mount) as a drive path."""
    raw = Path(given).expanduser()
    if raw.is_absolute():
        # The folder above it resolved as the mount's own folder is (the
        # file itself is not followed: it may be a link, or gone).
        raw = Path(os.path.normpath(str(raw)))
        try:
            rel = os.path.relpath(str(raw.parent.resolve() / raw.name), folder)
        except (OSError, ValueError):
            rel = ".."
    else:
        rel = os.path.normpath(given)
    if rel == "." or rel == ".." or rel.startswith("../") or os.path.isabs(rel):
        raise usage("--file must name a file inside the mount at --at.")
    return "/" + rel.replace(os.sep, "/")


def _inotify_watch(folder: Path) -> int:
    """A nonblocking inotify descriptor watching ``folder`` (Linux, through
    libc). Raises when there is none, closing what it opened."""
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
    if type(fd) is not int or fd < 0:
        raise OSError(ctypes.get_errno(), "inotify_init1")
    try:
        # IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_DELETE
        if libc.inotify_add_watch(fd, os.fsencode(str(folder)), 0x8 | 0x80 | 0x100 | 0x200) < 0:
            raise OSError(ctypes.get_errno(), "inotify_add_watch")
    except BaseException:
        os.close(fd)
        raise
    return fd


class Waker:
    """Blocks until something in a mount's state folder changes (kqueue on
    macOS, inotify on Linux), or the timeout. Where neither is available it
    sleeps on a bounded backoff (0.05 s doubling to WAKE_CAP)."""

    def __init__(self, folder: Path):
        self.kq = self.fd = None
        self.inotify = None
        self.backoff = 0.05
        try:
            if hasattr(select, "kqueue"):
                self.fd = os.open(folder, os.O_RDONLY | getattr(os, "O_EVTONLY", 0))
                self.kq = select.kqueue()
                self.kq.control([select.kevent(
                    self.fd, filter=select.KQ_FILTER_VNODE, flags=select.KQ_EV_ADD | select.KQ_EV_CLEAR,
                    fflags=select.KQ_NOTE_WRITE | select.KQ_NOTE_DELETE | select.KQ_NOTE_RENAME)], 0, 0)
            elif sys.platform.startswith("linux"):
                self.inotify = _inotify_watch(folder)
        except (ImportError, OSError, AttributeError, ValueError, TypeError):
            # No watch here (no ctypes, no libc symbol, a watch limit): the
            # bounded backoff below.
            self.close()

    def wait(self, timeout: float) -> None:
        timeout = max(0.0, min(timeout, WAKE_CAP))
        if self.kq is not None:
            self.kq.control(None, 1, timeout)
        elif self.inotify is not None:
            ready, _, _ = select.select([self.inotify], [], [], timeout)
            if ready:
                try:
                    os.read(self.inotify, 65536)
                except BlockingIOError:
                    pass
        else:
            time.sleep(min(timeout, self.backoff))
            self.backoff = min(WAKE_CAP, self.backoff * 2)

    def close(self) -> None:
        if self.kq is not None:
            self.kq.close()
        for fd in (self.fd, self.inotify):
            if fd is not None:
                os.close(fd)
        self.kq = self.fd = self.inotify = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def request_flush(state_dir: Path) -> bool:
    """Asks the mount's supervisor to save everything now (the signal
    `unmount` uses); False when none runs."""
    from . import mount as m

    pid = m.live_supervisor_pid(state_dir)
    if not pid:
        return False
    try:
        os.kill(pid, signal.SIGUSR1)
    except ProcessLookupError:
        return False
    return True


def ask_file(state_dir: Path, path: str, exists: bool, timeout: float = ANSWER_WAIT, *,
             publication: dict | None = None) -> dict:
    """Leaves a one-file question for the running supervisor and waits for
    its answer (or its exit, or ``timeout``)."""
    from . import mount as m

    ident = uuid.uuid4().hex
    query, answer = state_dir / f"{QUERY_PREFIX}{ident}.json", state_dir / f"{ANSWER_PREFIX}{ident}.json"
    deadline = time.monotonic() + timeout
    with Waker(state_dir) as waker:
        question = {"path": path, "exists": exists, "at": time.time()}
        if publication is not None:
            question["publication"] = {**publication, "until": time.time() + timeout}
        m.write_json(query, question)
        try:
            while True:
                got = m.read_json(answer, None)
                if isinstance(got, dict):
                    answer.unlink(missing_ok=True)
                    if isinstance(got.get("error"), str):
                        raise CLIError("mount_status_unavailable", got["error"], exit_code=1)
                    return got
                if not m.live_supervisor_pid(state_dir):
                    raise CLIError("mount_stopped", "The mount stopped before it answered.", exit_code=EXIT_STOPPED)
                left = deadline - time.monotonic()
                if left <= 0:
                    raise CLIError("timeout", "The mount did not answer in time; it may be saving a large "
                                              "change. Try again.", exit_code=EXIT_TIMEOUT)
                waker.wait(left)
        finally:
            query.unlink(missing_ok=True)


def exists_exactly(folder: str, path: str) -> bool:
    """Whether the mount holds an entry at ``path`` with exactly these
    names (a folder that ignores case would also find ``Notes.txt`` for
    ``notes.txt``, which the helper's view would not)."""
    at = folder
    for part in [p for p in path.split("/") if p]:
        try:
            if part not in os.listdir(at):
                return False
        except OSError:
            return False
        at = os.path.join(at, part)
    return True


def file_status(state_dir: Path, rec: dict, given: str, timeout: float = ANSWER_WAIT) -> dict:
    """One file's answer (FILE_KEYS), from the running supervisor."""
    return _file_status(state_dir, rec, given, timeout)[0]


def _file_status(state_dir: Path, rec: dict, given: str, timeout: float = ANSWER_WAIT, *,
                 publication: dict | None = None) -> tuple[dict, bool]:
    """file_status, and whether the file waits for the user's action."""
    from . import mount as m

    path = drive_path(rec["folder"], given)
    st = m.read_json(state_dir / "status.json", {}) or {}
    running = bool(m.live_supervisor_pid(state_dir))
    mount_state, why = classify(st, running, state_dir)
    if mount_state == STOPPED:
        raise CLIError("mount_stopped", why or "The mount is not running.", exit_code=EXIT_STOPPED)
    if st.get("file_status") != SCHEMA:
        raise CLIError("mount_too_old", "This mount was started by an older FlashDrive and cannot answer for "
                                        "one file. Unmount it and mount it again.", exit_code=EXIT_NEEDS_ATTENTION)
    got = ask_file(state_dir, path, exists_exactly(rec["folder"], path), timeout, publication=publication)
    state = got.get("state") if got.get("state") in FILE_STATES else "missing"
    result = {"folder": rec["folder"], "path": path, "state": state,
             "reason": got.get("reason") if isinstance(got.get("reason"), str) else None,
             "rule": got.get("rule") if state == "not_shared" and isinstance(got.get("rule"), str) else None,
             "saved_as": got.get("saved_as") if state == "saved_as" and isinstance(got.get("saved_as"), dict)
             else None}
    if publication is not None:
        proof = got.get("publication")
        result["publication"] = proof if state == "synced" and isinstance(proof, dict) else {"verified": False}
        if state == "synced" and not isinstance(proof, dict):
            result["publication"]["reason"] = "Restart the mount with a client that can verify publication."
    return result, state == "waiting" and got.get("attention") is True


def file_exit(answer: dict, require_published: bool) -> int:
    if require_published:
        if answer["state"] == "saved_as":
            from .mount_sync import CONFLICT_EXIT

            return CONFLICT_EXIT
        if answer["state"] == "synced" and answer["publication"].get("verified") is not True:
            return EXIT_NEEDS_ATTENTION
    return FILE_EXITS.get(answer["state"], EXIT_WAITING)


def status(config_root: Path, profile: str, at: str | None = None, file: str | None = None,
           wait: float | None = None, *, require_published: bool = False,
           expected_revision: str | None = None, notices: bool = False) -> tuple[dict, int]:
    """`flashdrive status`: ``(value, exit status)``. ``notices`` adds each
    mount's recovery notices, for terminal text only."""
    if (file is not None or wait is not None) and not at:
        raise usage("Choose the mount with --at FOLDER.")
    if wait is not None and not (0 < wait <= WAIT_MAX):
        raise usage(f"--wait takes 1 to {int(WAIT_MAX)} seconds.")
    if require_published and file is None:
        raise usage("--require-published requires --file.")
    if expected_revision is not None:
        from .mount_sync import revision_token

        if not require_published or revision_token(expected_revision) is None:
            raise usage("--expect-revision requires --require-published and a valid content revision.")
    publication = {"expected_revision": expected_revision} if require_published else None
    entries = _pick(config_root, profile, at)
    if wait is None:
        if file is not None:
            state_dir, rec = entries[0]
            answer, _ = _file_status(state_dir, rec, file, publication=publication)
            return {"file": answer}, file_exit(answer, require_published)
        mounts = [mount_sync(s, r) for s, r in entries]
        if notices:
            _add_notices(config_root, entries, mounts)
        # With --at the exit status is the mount's state, so an agent can
        # branch on it (0 synced or saving); every mount at once is 0.
        return {"mounts": mounts}, (STATE_EXITS.get(mounts[0]["state"], EXIT_SYNCED) if at else 0)
    state_dir, rec = entries[0]
    value, code = wait_for(state_dir, rec, wait, file, publication=publication)
    if notices:
        _add_notices(config_root, entries, value["mounts"])
    return value, code


def _add_notices(config_root: Path, entries: list, mounts: list[dict]) -> None:
    """Puts each mount's recovery notices in its ``sync`` object, the text
    `flashdrive mounts` gives (mount.recovery_details). Not part of the JSON value."""
    from . import mount as m

    by_folder = {rec["folder"]: (state, rec) for state, rec in entries}
    for sync in mounts:
        state, rec = by_folder[sync["folder"]]
        st = m.read_json(state / "status.json", {}) or {}
        running = bool(m.live_supervisor_pid(state))
        sync["notices"] = m.recovery_details(config_root, state, rec, st, running=running)["notices"]


def wait_for(state_dir: Path, rec: dict, limit: float, file: str | None = None, *,
             publication: dict | None = None) -> tuple[dict, int]:
    """`status --wait`: one flush, then block until synced (or the file is
    synced or saved), a state that will not get there by waiting, or the
    limit."""
    from . import mount as m

    deadline = time.monotonic() + limit
    asked = time.time()
    flushed = False
    last_answered = None
    answer = None
    needs_action = False
    with Waker(state_dir) as waker:
        while True:
            st = m.read_json(state_dir / "status.json", {}) or {}
            running = bool(m.live_supervisor_pid(state_dir))
            sync = mount_sync(state_dir, rec, st, running)
            value: dict = {"mounts": [sync]}
            if file is None and sync["state"] in (OFFLINE, STOPPED, NEEDS_ATTENTION):
                return value, STATE_EXITS[sync["state"]]
            if file is not None:
                if sync["state"] == STOPPED:
                    if answer is not None:
                        value["file"] = answer
                    return value, EXIT_STOPPED
                # The file's own answer first: another file's refusal never
                # decides this one's.
                updated = st.get("updated")
                if answer is None or updated != last_answered:
                    last_answered = updated
                    try:
                        answer, needs_action = _file_status(
                            state_dir, rec, file, max(0.1, min(ANSWER_WAIT, deadline - time.monotonic())),
                            publication=publication)
                    except CLIError as error:
                        # Busy (a flush answers nothing until it ends): keep
                        # waiting, within the limit.
                        if error.error.get("code") != "timeout":
                            raise
                if answer is not None:
                    value["file"] = answer
                if answer is not None and answer["state"] in FILE_EXITS:
                    return value, file_exit(answer, publication is not None)
                if answer is not None and sync["state"] == OFFLINE:
                    return value, EXIT_OFFLINE
                if answer is not None and needs_action:
                    return value, EXIT_NEEDS_ATTENTION
            elif sync["state"] == SYNCED and flushed and saved_since(state_dir, st, asked):
                return value, EXIT_SYNCED
            if not flushed:
                flushed = True
                asked = time.time()
                if not request_flush(state_dir):
                    continue
            left = deadline - time.monotonic()
            if left <= 0:
                return value, EXIT_TIMEOUT
            waker.wait(left)


def saved_since(state_dir: Path, st: dict, asked: float) -> bool:
    """Whether the flush asked for at ``asked`` has finished (its
    ``flushed.json``) and ``st`` was written after it: a status written
    between the request and the flush describes the queue before it."""
    from . import mount as m

    try:
        done = m.read_state(state_dir / "flushed.json")
    except CLIError:
        return False
    at = done.get("at") if isinstance(done, dict) else None
    updated = st.get("updated")
    return (isinstance(at, (int, float)) and at >= asked
            and isinstance(updated, (int, float)) and updated >= at)


def lines(value: dict) -> list[str]:
    """The terminal form of a status value."""
    out = []
    for s in value.get("mounts", []):
        head = f"{s['folder']}: {s['state']}"
        if s["state"] in (SAVING, OFFLINE) or s["files_waiting"]:
            oldest = s["oldest_waiting_seconds"]
            head += (f" ({s['files_waiting']} file{'s' if s['files_waiting'] != 1 else ''} waiting, "
                     f"{s['bytes_waiting']} bytes" + (f", oldest {oldest} s" if oldest is not None else "") + ")")
        out.append(head)
        if s["reason"]:
            out.append(f"  {s['reason']}")
        made = [f"{s[k]} {label}" for k, label in (("conflict_copies", "conflict copies"),
                                                   ("potential_duplicates", "potential duplicates"),
                                                   ("orphaned", "orphaned files"),
                                                   ("discarded_actions", "discarded renames or removals")) if s[k]]
        if made:
            out.append("  Recovery files and notices so far: " + ", ".join(made) + ".")
        out.extend("  " + notice for notice in s.get("notices") or [])
    f = value.get("file")
    if f:
        out.append(f"{f['folder'].rstrip('/')}{f['path']}: {f['state']}")
        if f.get("saved_as"):
            out.append(f"  Saved as {f['saved_as']['path']} ({f['saved_as']['kind']}).")
        if f.get("reason"):
            out.append(f"  {f['reason']}")
        if f.get("publication", {}).get("verified") is True:
            out.append(f"  Verified on the drive at content revision {f['publication']['content_revision']}.")
        elif reason := f.get("publication", {}).get("reason"):
            out.append(f"  {reason}")
    return out
