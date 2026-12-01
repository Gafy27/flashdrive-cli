"""Replay proven helper namespace actions without deriving intent from absence."""

from __future__ import annotations

import copy
import hashlib
import os
import re
import sys
import time
from pathlib import Path

from .errors import CLIError
from .mount_status import HELPER_UPGRADE_REQUIRED
from .server_finalization import Finalization, Submitted, document_snapshot
from .mount_sync import (DELETE_HOLD, LIMIT_CODES, LOCAL_ONLY_CODES, NAME_TAKEN_CODES, OBSERVED_SCHEMA, PAYMENT_CODES,
                         PERMISSION_CODES, TERMINAL_KINDS, Pending, backoff_wait, committed_revisions, fmt_of, key_for,
                         monotonic, parent_of, parse_source, pause_reason, revision_token, taken,
                         upload_file, upload_status)

SCHEMA = "flashdrive-mount-namespace.v1"
MAX_ACTIONS = 16384
PAGE_SIZE = 128
# Removals closer together than this belong to one burst (helper times).
BURST_GAP_MS = 3000
# Held for a reason this machine decides without asking the drive: such a
# record is looked at again on every pass (a confirmation or Git admission
# releases it at once), and only schedules passes of its own.
LOCAL_WAIT_CODES = {"deletion_confirmation_required", "deletion_settling", "git_admission_unavailable"}
KNOWN_INTENTS = ("create:", "upload:", "patch:", "moved:", "merge:", "merged:", "nonce:", "mergenonce:",
                 "folder:", "dir-created:", "created:", "atomic-save:", "namespace:", "conflict-copy:",
                 "discard-new:", "unknown:")


def helper_refusal(op, reply):
    """Supervisor log line for a helper refusal (its reason only: no names)."""
    reason = reply.get("error") if isinstance(reply, dict) else None
    reason = "no reply" if reply is None else str(reason)[:120].replace("\n", " ")
    print(f"wd-mount helper refused op={op} reason={reason}", file=sys.stderr, flush=True)


def invalid():
    return CLIError("namespace_recovery_unavailable", "namespace recovery state is unsupported; original files are kept")


def observation(value):
    if not isinstance(value, dict) or value.get("kind") not in {"file", "dir"}:
        raise invalid()
    if type(value.get("id")) is not int or value["id"] <= 0:
        raise invalid()
    path = value.get("path")
    if not isinstance(path, str) or not path.startswith("/") or any(p in {".", ".."} for p in path.split("/")):
        raise invalid()
    if value["kind"] == "file":
        if set(value) != {"kind", "id", "parent", "path", "name", "source", "document_revision", "size", "dirty"}:
            raise invalid()
        if not isinstance(value.get("source"), str) or "document_revision" not in value:
            raise invalid()
        if value["document_revision"] is not None and not revision_token(value["document_revision"]):
            raise invalid()
        if type(value.get("size")) is not int or value["size"] < 0:
            raise invalid()
        dirty = value["dirty"]
        if dirty is not None and (not isinstance(dirty, dict)
                or set(dirty) != {"generation", "size", "base_limit", "base", "data_len"}
                or any(type(dirty[field]) is not int or dirty[field] < 0 for field in ("generation", "size", "base_limit", "data_len"))
                or not isinstance(dirty["base"], str)):
            raise invalid()
    else:
        if not {"kind", "id", "parent", "path", "name"} <= set(value) <= {"kind", "id", "parent", "path", "name", "folder", "local"}:
            raise invalid()
        if "local" in value and type(value["local"]) is not bool:
            raise invalid()
        folder = value.get("folder")
        if folder is not None and (not isinstance(folder, dict) or set(folder) != {"id", "version"}
                or not isinstance(folder.get("id"), str)
                or not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", folder["id"])
                or not revision_token(folder.get("version"))):
            raise invalid()
    return value


def definitive(error, retry=False) -> bool:
    """The drive's own definitive refusal of a first send: the document or
    folder changed there (412) or is gone (404), the name is taken (409
    duplicate_name), the folder still holds a file (409 folder_not_empty),
    or the path stays local. Answering a retry (``retry``: the first reply
    was lost) it proves nothing, and any other answer is unknown."""
    if retry or not isinstance(error, CLIError):
        return False
    code, status = error.error.get("code"), error.error.get("status")
    return ((code in {"stale_version", "not_found", "folder_not_found"} and status in {404, 412})
            or (code in NAME_TAKEN_CODES | {"folder_not_empty"} and status == 409) or code in LOCAL_ONLY_CODES)


# Answers to a rename or delete that may wait: the drive
# unreachable (the mount pauses), no storage, billing or no write access, a
# removal awaiting the user's confirmation or a burst still settling, Git
# admission, and an older helper. Each has its notice. Every other answer
# is unknown and ends after the bounded replay (NamespaceRecovery.answer).
WAIT_CODES = (LIMIT_CODES | PAYMENT_CODES | PERMISSION_CODES | LOCAL_WAIT_CODES
              | {"namespace_recovery_unavailable", "namespace_draft_recovery_required", HELPER_UPGRADE_REQUIRED})


def waiting(error) -> bool:
    if not isinstance(error, CLIError):
        return False
    code = error.error.get("code")
    # A folder removal sent only after its files' removals (this machine's
    # own wait, never the drive's 409): those end first.
    # A request of its own that ran out of time is unknown, never a pause.
    return (pause_reason(error, file=True) is not None or code in WAIT_CODES
            or (code == "folder_not_empty" and error.error.get("status") is None))


# Discarded deletes and renames, and content kept under orphaned_files,
# are told in mounts from the mount's state, so a restart keeps them: the
# newest NOTICES_MAX of each kind, for NOTICE_DAYS.
NOTICES_FILE = "notices.json"
NOTICES_MAX = 200
NOTICE_DAYS = 7


def saved_notes(sync, kind) -> list:
    data = sync.__dict__.get("notes_saved")
    if data is None:
        try:
            data = sync.m.read_state(sync.sup.state / NOTICES_FILE, {})
        except (CLIError, OSError, ValueError):
            data = {}
        data = sync.notes_saved = data if isinstance(data, dict) else {}
    cutoff = time.time() - NOTICE_DAYS * 86400
    return [note for note in data.get(kind) or [] if isinstance(note, dict)
            and isinstance(note.get("at"), (int, float)) and note["at"] >= cutoff]


def save_note(sync, kind, entry) -> None:
    notes = [*saved_notes(sync, kind), {**entry, "at": time.time()}]
    sync.notes_saved[kind] = notes[-NOTICES_MAX:]
    try:
        sync.m.write_state(sync.sup.state / NOTICES_FILE, sync.notes_saved)
    except OSError:
        pass  # kept in memory; written again with the next notice


def sent_mark(error, retry):
    """Tags a failed request with whether it answered a retry."""
    if isinstance(error, CLIError):
        error.retry = retry
    return error


class NamespaceRecovery:
    def __init__(self, sync):
        self.sync = sync
        self.blocked_paths: set[str] = set()
        self.held_path_reasons: dict[str, set[str]] = {}
        self.protected: set[str] = set()
        self.pending = 0
        self.retained = 0
        self.recovery_copies = 0
        self.recovery_bytes = 0
        self.held_actions: frozenset = frozenset()
        self.protected_codes: dict = {}
        self.held_paths: list[str] = []
        # Removals held in this process (snapshot, action id), kept until
        # acknowledged, and when each pending removal was first seen.
        self.burst_ids: set = set()
        from .mount_sync import Ledger

        self.held_ledger = Ledger(sync.sup.state / "held-removals.json", sync.m.write_state, sync.m.read_state)
        self.first_seen: dict = {}
        # Held records retry on the content backoff, each on its own clock:
        # (snapshot, action) -> (signature, failures in a row, retry at,
        # reason). In memory only: a restart retries each held record once.
        self.backoff: dict = {}
        self.passed = 0.0
        self._bumped: set = set()
        self._view = None
        self._near: dict = {}
        self._busy: set = set()

    def records(self):
        """Read bounded helper-owned records before sending any mutation."""
        for key, value in self.sync.intents.data.items():
            if not isinstance(key, str) or not key.startswith(KNOWN_INTENTS):
                raise invalid()
            if key.startswith("namespace:") and (not isinstance(value, dict) or value.get("schema") != SCHEMA):
                raise invalid()
        records, after, snapshot = [], 0, None
        self.retained = 0
        self.recovery_copies = 0
        self.recovery_bytes = 0
        for _ in range(MAX_ACTIONS // PAGE_SIZE + 1):
            page = self.sync.sup.request_namespace_intents(after=after, limit=PAGE_SIZE)
            if not isinstance(page, dict) or page.get("ok") is False:
                raise invalid()
            current = page.get("snapshot")
            if not isinstance(current, str) or not current or (snapshot is not None and snapshot != current):
                raise invalid()
            snapshot = current
            retained = page.get("retained_total", 0)
            if type(retained) is not int or retained < 0:
                raise invalid()
            self.retained = max(self.retained, retained)
            recovered = page.get("resolved_recovery_layers", 0)
            if type(recovered) is not int or recovered < 0:
                raise invalid()
            self.recovery_copies = max(self.recovery_copies, recovered)
            recovered_bytes = page.get("resolved_recovery_bytes", 0)
            if type(recovered_bytes) is not int or recovered_bytes < 0:
                raise invalid()
            self.recovery_bytes = max(self.recovery_bytes, recovered_bytes)
            items = page.get("items")
            if not isinstance(items, list) or len(items) > PAGE_SIZE:
                raise invalid()
            for item in items:
                if (not isinstance(item, dict) or type(item.get("schema")) is not int or item["schema"] != 1 or item.get("snapshot") != snapshot
                        or set(item) != {"schema", "snapshot", "action_id", "kind", "source", "destination", "target", "mtime", "intent_hash", "acknowledged"}
                        or type(item.get("action_id")) is not int or item["action_id"] <= after
                        or item.get("kind") not in {"unlink", "rename"}
                        or not isinstance(item.get("intent_hash"), str)
                        or not re.fullmatch(r"[0-9a-f]{64}", item["intent_hash"])):
                    raise invalid()
                observation(item.get("source"))
                if item.get("target") is not None:
                    observation(item["target"])
                if item["kind"] == "rename":
                    destination = item.get("destination")
                    if (not isinstance(destination, dict) or set(destination) != {"parent", "name", "path"}
                            or not isinstance(destination.get("path"), str) or not destination["path"].startswith("/")):
                        raise invalid()
                elif item["destination"] is not None or item["target"] is not None:
                    raise invalid()
                if item.get("acknowledged") is not None:
                    ack = item["acknowledged"]
                    if (not isinstance(ack, dict) or ack.get("outcome") not in {"committed", "local_only", "conflict_copy", "not_applied"}
                            or not isinstance(ack.get("receipt"), str) or not ack["receipt"]):
                        raise invalid()
                records.append(item)
                after = item["action_id"]
                if len(records) > MAX_ACTIONS:
                    raise invalid()
            next_after = page.get("next_after")
            if next_after is None:
                self.finish_acknowledged(records)
                return records
            if not items or type(next_after) is not int or next_after != after:
                raise invalid()
        raise invalid()

    def finish_acknowledged(self, records):
        """Recover the last ledger fsync from the exact durable helper ACK.

        Only new records explicitly prepared after all other effects qualify.
        Replacement groups finish through their separate supersession replay.
        """
        by_id = {(item["snapshot"], item["action_id"]): item for item in records}
        for key, saved in list(self.sync.intents.data.items()):
            if (not key.startswith("namespace:") or not isinstance(saved, dict)
                    or saved.get("schema") != SCHEMA or saved.get("drive") != self.sync.sup.drive
                    or not saved.get("chain") or "items" not in saved
                    or saved.get("ready_to_ack") is not True or saved.get("finished") is True):
                continue
            members = saved["items"]
            if (not isinstance(members, list) or not members
                    or any(not isinstance(member, dict)
                           or type(member.get("action_id")) is not int or member["action_id"] <= 0
                           or not isinstance(member.get("snapshot"), str) or not member["snapshot"]
                           for member in members)
                    or len({member["action_id"] for member in members}) != len(members)
                    or len({member["snapshot"] for member in members}) != 1
                    or saved["chain"] != [member["action_id"] for member in members]):
                raise invalid()
            if all((current := by_id.get((member["snapshot"], member["action_id"]))) is not None
                   and {**current, "acknowledged": None} == member
                   and current.get("acknowledged") == {"receipt": saved.get("receipt"), "outcome": "committed"}
                   for member in members):
                with self.sync.intents.lock:
                    self.persist(key, {**saved, "finished": True})
        pending = {(item["snapshot"], item["action_id"]) for item in records if item.get("acknowledged") is None}
        _, paths, _ = self.sync.sup.tree.layout()
        for key, saved in list(self.sync.intents.data.items()):
            # A sent rename or delete whose record the
            # helper no longer holds pending although this client never
            # finished it (the helper settled it, or our settle stopped after
            # the helper's acknowledgement) was never said and its record
            # stayed. If the drive does not show it applied, it is said once
            # here (refused for good: not applied; otherwise discarded).
            item = saved.get("item") if isinstance(saved, dict) else None
            if (not key.startswith("namespace:") or not isinstance(item, dict)
                    or item.get("kind") not in {"rename", "unlink"} or saved.get("finished") is True
                    or not (saved.get("sent") or saved.get("refused")) or saved.get("receipt")
                    or saved.get("ready_to_ack") or saved.get("chain") or saved.get("replacement")
                    or (item.get("target") is not None and saved.get("refused") != "not_found")
                    or saved.get("drive") != self.sync.sup.drive
                    or (item.get("snapshot"), item.get("action_id")) in pending
                    or not isinstance(item.get("source"), dict)
                    or (item["kind"] == "rename" and not isinstance(item.get("destination"), dict))):
                continue
            document = saved.get("document") or (parse_source(item["source"].get("source") or "") or (None,))[0]
            applied = (document not in self.sync.sup.tree.documents if item["kind"] == "unlink"
                       else paths.get(document) == item["destination"]["path"])
            code = saved.get("refused")
            if item.get("target") is not None and (document in self.sync.sup.tree.documents
                                                   or (item["source"].get("dirty") is not None)):
                continue  # only a rename onto a name whose file the drive deleted
            if isinstance(document, str) and not applied:
                if code in NAME_TAKEN_CODES or code == "stale_version":
                    save_note(self.sync, "not_applied", {
                        "kind": item["kind"], "path": item["source"]["path"],
                        **({"to": item["destination"]["path"]} if item["kind"] == "rename" else {}),
                        **({"taken": True} if code in NAME_TAKEN_CODES else {})})
                else:
                    self.note_discarded([("delete" if item["kind"] == "unlink" else "rename", item["source"]["path"],
                                          item.get("mtime"))], code if isinstance(code, str) else "unknown")
            with self.sync.intents.lock:
                self.persist(key, {**saved, "finished": True})
        for item in records:
            ack = item.get("acknowledged")
            key = f"namespace:{item['snapshot']}:{item['action_id']}"
            saved = self.sync.intents.data.get(key)
            if (not ack or ack.get("outcome") != "committed" or not isinstance(saved, dict)
                    or saved.get("ready_to_ack") is not True or saved.get("finished") is True
                    or saved.get("replacement") is True or saved.get("chain") or saved.get("schema") != SCHEMA
                    or saved.get("drive") != self.sync.sup.drive or saved.get("receipt") != ack["receipt"]
                    or saved.get("item") != {**item, "acknowledged": None}):
                continue
            with self.sync.intents.lock:
                self.persist(key, {**saved, "finished": True})

    def hold_path(self, path: str, reason: str):
        self.blocked_paths.add(path)
        self.held_path_reasons.setdefault(path, set()).add(reason)

    def protect(self, item, reason, *, resting=False):
        self.pending += 1
        upgrade_required = reason == HELPER_UPGRADE_REQUIRED
        error_code = "namespace_recovery_unavailable" if upgrade_required else reason
        if item["source"].get("kind") == "file":
            # Why each held file waits (Sync.rescue_held saves its content).
            self.protected_codes.setdefault(item["source"]["id"], error_code)
        for entry in (item["source"], item.get("target")):
            if entry is None:
                continue
            source = parse_source(entry.get("source", ""))
            if source:
                self.protected.add(source[0])
        affected = {entry["path"] for entry in (item["source"], item.get("target"), item.get("destination")) if entry}
        ancestors = {directory for directory in getattr(self, "_unproven_dirs", [])
                     if any(path.startswith(directory.rstrip("/") + "/") for path in affected)}
        for path in affected | ancestors:
            self.hold_path(path, reason)
        unsaved = {"path": item["source"]["path"], "error": error_code}
        if upgrade_required:
            unsaved["helper_upgrade_required"] = True
        self.sync.unsaved.append(unsaved)
        if item["kind"] == "rename" and item.get("destination") and not item.get("target"):
            self.sync.__dict__.setdefault("held_renames", []).append(
                {"path": item["source"]["path"], "to": item["destination"]["path"], "error": error_code,
                 "edited": item["source"].get("dirty") is not None})
        self.sync.sup.flushed_clean = False
        if not resting:
            self.schedule(item, reason)

    # Per-record retry ---------------------------------------------------------
    #
    # A held record is not sent again on every pass. Each failure in a row
    # waits backoff_wait(count) (2 s doubling to 300 s, spread by a fifth;
    # only the first may be retried sooner by a pass something else starts),
    # and the next pass is due at the earliest record's retry, not 2 s after
    # every hold. A record whose own state changes starts again at once with
    # the count reset: its intent or acknowledgement, the view's entries for
    # its inodes and paths (an edit, a commit, a teammate's change shown),
    # the folders it touches, whether its documents have a commit in flight,
    # the pending records sharing an inode or path with it, or its saved
    # recovery record. Reconnecting after a pause and unmount's flush forget
    # every wait. Removals still settling retry when their burst is quiet.

    def key(self, item):
        return item["snapshot"], item["action_id"]

    def prepare_backoff(self, records, view):
        """Per pass: the view and the neighbourhoods signatures read, and the
        waits of records no longer listed dropped."""
        self._view, self._bumped = view, set()
        listed = {self.key(item) for item in records}
        self.backoff = {key: value for key, value in self.backoff.items() if key in listed}
        near = {}
        for item in records:
            if item.get("acknowledged") is not None:
                continue
            for name in self.touches(item):
                near.setdefault(name, set()).add(item["action_id"])
        self._near = near
        self._busy = {value.get("doc") for name, value in self.sync.intents.data.items()
                      if name.startswith(("patch:", "upload:", "merge:", "moved:")) and isinstance(value, dict)}

    @staticmethod
    def touches(item):
        sides = [entry for entry in (item["source"], item.get("target")) if entry]
        names = {("id", entry["id"]) for entry in sides} | {("path", entry["path"]) for entry in sides}
        if item.get("destination"):
            names.add(("path", item["destination"]["path"]))
        return names

    def target_create_in_flight(self, item):
        """A rename onto a new file whose create this machine has issued and
        not yet settled (no receipt either way)."""
        target = item.get("target")
        return (item["kind"] == "rename" and isinstance(target, dict) and target.get("kind") == "file"
                and target.get("source") == "new"
                and any(f"{prefix}:{target['id']}" in self.sync.intents.data for prefix in ("create", "upload", "nonce")))

    def signature(self, item):
        view = self._view or {"files": [], "dirs": []}
        names = self.touches(item)
        ids = {value for kind, value in names if kind == "id"}
        # The create records of its inodes: a held save over a file whose
        # create lands (or settles otherwise) is retried at once.
        created = sorted((name, repr(self.sync.intents.data.get(name)))
                         for inode in ids for name in (f"create:{inode}", f"upload:{inode}", f"nonce:{inode}",
                                                       f"created:{inode}")
                         if name in self.sync.intents.data)
        created += [("commit", repr(self.sync.commits.data.get(str(inode)))) for inode in sorted(ids)
                    if str(inode) in self.sync.commits.data]
        paths = {value for kind, value in names if kind == "path"}
        folders = paths | {parent_of(path) for path in paths}
        documents = {source[0] for entry in (item["source"], item.get("target"))
                     if entry and (source := parse_source(entry.get("source", "")))}
        state = [item,
                 sorted((repr(f) for f in view["files"] if f["id"] in ids or f["path"] in paths)),
                 sorted((repr(d) for d in view["dirs"] if d["path"] in folders)),
                 sorted(document for document in documents if document in self._busy),
                 sorted(set().union(*(self._near.get(name, set()) for name in names))),
                 self.sync.intents.data.get(f"namespace:{item['snapshot']}:{item['action_id']}"),
                 created]
        return hashlib.sha256(repr(state).encode()).hexdigest()

    def schedule(self, item, reason):
        """After a hold: when this record is tried again (once per pass)."""
        key = self.key(item)
        if key in self._bumped:
            return
        self._bumped.add(key)
        if reason == "deletion_confirmation_required":
            # Its confirmation starts the pass that releases it.
            self.backoff.pop(key, None)
            return
        signature, prior = self.signature(item), self.backoff.get(key)
        if reason == "deletion_settling":
            count, wait = 0, BURST_GAP_MS / 1000
        else:
            count = prior[1] + 1 if prior is not None and prior[0] == signature else 1
            wait = backoff_wait(count)
        self.backoff[key] = (signature, count, monotonic() + wait, reason)

    def resting(self, items):
        """Whether every one of these held records is still waiting out its
        retry with nothing changed for it; if so each is held again with its
        last reason and nothing is sent. A changed record forgets its wait."""
        if self.sync.flushing or not items:
            return False
        now, waits = monotonic(), []
        for item in items:
            key = self.key(item)
            wait = self.backoff.get(key)
            if wait is None or wait[3] in LOCAL_WAIT_CODES:
                return False
            if wait[0] != self.signature(item):
                self.backoff.pop(key, None)
                return False
            if wait[1] < 2 or wait[2] <= now:
                # The first retry is never held back: one failure is often
                # a reply still on its way, and a sooner pass may take it.
                return False
            waits.append(wait)
        for item, wait in zip(items, waits):
            self.protect(item, wait[3], resting=True)
        return True

    def retry_due(self, now):
        """A held record's retry has come since the last pass started."""
        return any(self.passed < wait[2] <= now for wait in list(self.backoff.values()))

    def forget_backoff(self):
        """Reconnected after a pause: every held record is tried again."""
        self.backoff = {}

    def blocked(self, path):
        return any(path == p or path.startswith(p.rstrip("/") + "/") for p in self.blocked_paths)

    @staticmethod
    def rename_dependencies(records, with_groups=False):
        """Find ambiguous pending namespace components before dispatching any.

        A later record can otherwise look clean in the final helper view while
        its original source depends on an unresolved earlier action.
        """
        pending = {item["action_id"]: item for item in records if item.get("acknowledged") is None}
        parents = {key: key for key in pending}
        identities, paths = {}, {}

        def root(key):
            while parents[key] != key:
                parents[key] = parents[parents[key]]
                key = parents[key]
            return key

        def join(keys):
            keys = iter(keys)
            first = next(keys)
            for key in keys:
                parents[root(key)] = root(first)

        for key, item in pending.items():
            for entry in (item["source"], item.get("target")):
                if entry is None:
                    continue
                identities.setdefault(("inode", entry["id"]), set()).add(key)
                original = parse_source(entry.get("source", ""))
                if original:
                    identities.setdefault(("document", original[0]), set()).add(key)
                paths.setdefault(entry["path"].rstrip("/") or "/", set()).add(key)
            if item.get("destination"):
                paths.setdefault(item["destination"]["path"].rstrip("/") or "/", set()).add(key)
        for owners in identities.values():
            join(owners)
        for path, owners in paths.items():
            join(owners)
            parent = path
            while parent != "/":
                parent = parent.rsplit("/", 1)[0] or "/"
                if parent in paths:
                    join(owners | paths[parent])
        groups = {}
        for key in pending:
            groups.setdefault(root(key), set()).add(key)
        found = [group for group in groups.values() if len(group) > 1
                 and any(pending[key]["kind"] == "rename" for key in group)]
        if with_groups:
            return found
        return set().union(*found)

    @staticmethod
    def rename_base(source):
        return source.get("source"), source.get("document_revision"), source.get("size")

    def adopted_rename_base(self, source, latest, original_path):
        """Prove the helper moved to a revision this mount committed itself."""
        dirty = source.get("dirty")
        observed = parse_source(source.get("source", ""))
        accepted = parse_source(latest.get("source", ""))
        if not (dirty and observed and accepted and observed[0] == accepted[0]
                and int(accepted[1]) > int(observed[1])):
            return False
        saved = self.sync.intents.data.get(f"merged:{source['id']}")
        adoption = saved.get("namespace_adoption") if isinstance(saved, dict) else None
        submitted = saved.get("submitted_snapshot") if isinstance(saved, dict) else None
        return (isinstance(adoption, dict) and isinstance(submitted, dict)
                and saved.get("schema") == OBSERVED_SCHEMA and saved.get("doc") == observed[0]
                and isinstance(saved.get("operation"), str) and saved["operation"].startswith("upload:")
                and saved.get("rev") == accepted[1] and saved.get("document_revision") == latest["document_revision"]
                and dirty["base"] == source["source"] == submitted.get("source")
                and type(adoption.get("generation")) is int and dirty["generation"] == adoption["generation"]
                and dirty["size"] == submitted.get("size")
                and source["document_revision"] == adoption.get("document_from")
                and latest["size"] == adoption.get("size") and original_path == adoption.get("remote_path"))

    def rename_chain_source(self, items, view):
        """Find the live base without dropping an uncommitted observation."""
        first, last = items[0], items[-1]
        source = first["source"]
        latest = last["source"]
        bases = [latest]
        live = next((entry for entry in view["files"] if entry["id"] == source["id"]), None)
        if live and self.rename_base(live) != self.rename_base(latest):
            # Adoption can also complete after every rename was captured.
            bases.append({**latest, "source": live.get("source"), "document_revision": live.get("document_revision"),
                          "size": live.get("size"), "dirty": None})
        for base in bases:
            final = {**last, "source": base}
            if not self.observed_rename(final, view, allow_same_path=True):
                continue
            if all(self.observed_rename({**item, "destination": last["destination"]}, view, allow_same_path=True)
                   if self.rename_base(item["source"]) == self.rename_base(base)
                   else self.adopted_rename_base(item["source"], base, source["path"])
                   for item in items):
                return base
        if all(self.rename_base(item["source"]) == self.rename_base(latest) for item in items):
            combined = {**first, "destination": last["destination"]}
            revision = self.rename_after_adopted_chain(combined, self.saved_chains(), view)
            if revision and all(self.observed_rename({**item, "destination": last["destination"],
                                                      "source": {**item["source"], "document_revision": revision}},
                                                     view, allow_same_path=True) for item in items):
                return latest
        return None

    def rename_chains(self, records, groups, view):
        """a drive file renamed more than once between passes (`mv a b
        && mv b sub/c`) is one move on the drive, to where the view shows it
        now. Only a group that is exactly such a chain qualifies: renames of
        one file, no targets, each starting where the last ended, all from
        the same drive revision or a proven local content commit, with any
        uncommitted drafts still present in the view.
        Returns the chains by their first
        action."""
        by_id = {item["action_id"]: item for item in records}
        chains = {}
        for group in groups:
            items = sorted((by_id[key] for key in group), key=lambda item: item["action_id"])
            first = items[0]
            saved = self.sync.intents.data.get(f"namespace:{first['snapshot']}:{first['action_id']}")
            if (isinstance(saved, dict) and saved.get("sent") is True and saved.get("chain")
                    and saved.get("ready_to_ack") is not True and not saved.get("refused")):
                # Resolve the exact request before following newly queued moves.
                members = saved.get("items")
                if isinstance(members, list) and 1 < len(members) <= len(items):
                    frozen = items[:len(members)]
                    if (members == frozen and saved["chain"] == [item["action_id"] for item in frozen]
                            and all(self.sync.scope is None or not self.sync.scope.namespace_blocked(item)
                                    for item in frozen)):
                        chains[first["action_id"]] = frozen
                continue
            source = first["source"]
            if any(item["kind"] != "rename" or item["source"]["kind"] != "file" or item.get("target") is not None
                   or not item.get("destination") or item["source"]["id"] != source["id"]
                   or item["snapshot"] != first["snapshot"]
                   for item in items):
                continue
            if any(any(later["source"][field] != earlier["destination"][field] for field in ("path", "parent"))
                   for earlier, later in zip(items, items[1:])):
                continue
            if self.rename_chain_source(items, view):
                chains[first["action_id"]] = items
        return chains

    def rename_chain(self, items, done, view):
        """Moves the chain's file once, to its final name, and settles every
        record of the chain with that one receipt."""
        first, sync = items[0], self.sync
        original = parse_source(first["source"]["source"])
        if any(isinstance(value, dict) and value.get("doc") == original[0]
               for key, value in sync.intents.data.items()
               if key.startswith(("patch:", "upload:", "merge:", "moved:"))):
            raise CLIError("namespace_commit_reconciliation_required", "the file has a commit in progress; recovery records are kept")
        synthetic = copy.deepcopy(first)
        synthetic["destination"] = copy.deepcopy(items[-1]["destination"])
        key = f"namespace:{first['snapshot']}:{first['action_id']}"
        saved = sync.intents.data.get(key)
        if isinstance(saved, dict) and saved.get("adopted_chain") is True and saved.get("sent") is True:
            saved_item = saved.get("item")
            latest = saved_item.get("source") if isinstance(saved_item, dict) else None
        else:
            latest = self.rename_chain_source(items, view)
        if not isinstance(latest, dict):
            raise invalid()
        crosses_adoption = self.rename_base(first["source"]) != self.rename_base(latest)
        if crosses_adoption:
            for field in ("source", "document_revision", "size", "dirty"):
                synthetic["source"][field] = copy.deepcopy(latest[field])
            original = parse_source(latest["source"])
        successor_revision = None
        if not crosses_adoption:
            settled = self.saved_chains()
            source = synthetic["source"]
            if ("base", source["source"], source["document_revision"]) in settled:
                successor_revision = self.rename_after_adopted_chain(synthetic, settled, view)
                if not successor_revision:
                    raise invalid()
        if synthetic["destination"]["path"] == first["source"]["path"]:
            # The complete observed chain has no remote metadata effect.
            # Persist that local proof before settling records, leaving the
            # live inode and any draft for ordinary content synchronization.
            proof = {"schema": SCHEMA, "drive": sync.sup.drive, "item": copy.deepcopy(synthetic),
                     "chain": [item["action_id"] for item in items], "no_remote_effect": True,
                     "items": [{**copy.deepcopy(item), "acknowledged": None} for item in items],
                     "receipt": key_for("namespace-return", sync.sup.drive, first["snapshot"],
                                        *[item["intent_hash"] for item in items]), "ready_to_ack": True}
            with sync.intents.lock:
                previous = sync.intents.data.get(key)
                if previous is not None and any(previous.get(field) != value for field, value in proof.items()):
                    raise invalid()
                saved = self.persist(key, previous if previous is not None else proof)
            receipt = saved["receipt"]
        else:
            receipt = self.rename(synthetic, original, done, view, acknowledge=False,
                                  chain=items if crosses_adoption or successor_revision else None,
                                  successor_revision=successor_revision)
            with sync.intents.lock:
                saved = self.persist(key, {**sync.intents.data[key], "chain": [item["action_id"] for item in items],
                                          "items": [{**copy.deepcopy(item), "acknowledged": None} for item in items]})
        # The later records first: the first is settled last, so a pass that
        # finds it alone still pending finishes the chain (`chain_rest`).
        for item in [*items[1:], first]:
            reply = sync.sup.acknowledge_namespace(item["snapshot"], item["action_id"], item["intent_hash"], receipt)
            if not isinstance(reply, dict) or reply.get("ok") is not True:
                raise CLIError("namespace_receipt_pending", "the rename acknowledgement is pending; recovery records are kept")
        with sync.intents.lock:
            self.persist(key, {**saved, "finished": True})
        done["moved"] = done.get("moved", 0) + 1

    def saved_chains(self):
        """Chains already moved on the drive (their receipt saved before any
        acknowledgement): every member, by (snapshot, action), with that
        receipt. A pending member is settled with it and never sent again."""
        out = {}
        for name, value in self.sync.intents.data.items():
            if (name.startswith("namespace:") and isinstance(value, dict) and value.get("chain")
                    and value.get("ready_to_ack") and isinstance(value.get("receipt"), str) and value["receipt"]):
                snapshot = (value.get("item") or {}).get("snapshot")
                for action_id in value["chain"]:
                    out[(snapshot, action_id)] = value["receipt"]
                source = (value.get("item") or {}).get("source") or {}
                # A later rename of the moved file: its observed base is the
                # one the chain's move advanced. It needs its own witness.
                if not value.get("no_remote_effect"):
                    out[("base", source.get("source"), source.get("document_revision"))] = value
        return out

    def rename_after_adopted_chain(self, item, settled, view):
        """Bind a queued successor to this mount's exact preceding move."""
        source = item["source"]
        prior = settled.get(("base", source.get("source"), source.get("document_revision")))
        if not (isinstance(prior, dict) and prior.get("adopted_chain") is True and prior.get("finished") is True):
            return None
        previous = prior["item"]
        if (item.get("target") is not None or not item.get("destination")
                or item["snapshot"] != previous["snapshot"] or item["action_id"] <= prior["chain"][-1]
                or source["id"] != previous["source"]["id"] or source["size"] != previous["source"]["size"]
                or any(source[field] != previous["destination"][field] for field in ("path", "parent"))):
            return None
        original = parse_source(source["source"])
        revision = revision_token(prior.get("accepted_revision"))
        sync = self.sync
        receipt = sync.intents.data.get(f"namespace:{item['snapshot']}:{item['action_id']}")
        if (revision and isinstance(receipt, dict) and receipt.get("adopted_successor") is True
                and receipt.get("sent") is True and receipt.get("item") == item
                and receipt.get("revision") == revision):
            return revision
        model = sync.sup.tree.documents.get(original[0]) if original else None
        if not (revision and model and model.get("document_revision") == revision and model["revision"] == original[1]):
            return None
        if sync.sup.tree.layout()[1].get(original[0]) != source["path"]:
            return None
        advanced = {**item, "source": {**source, "document_revision": revision}}
        return revision if self.observed_rename(item, view) or self.observed_rename(advanced, view) else None

    def chain_rest(self, item, settled):
        """A pending member of a chain already moved is settled with the
        chain's receipt. Whether it applied."""
        receipt = settled.get((item["snapshot"], item["action_id"]))
        if receipt is None:
            return False
        reply = self.sync.sup.acknowledge_namespace(item["snapshot"], item["action_id"], item["intent_hash"], receipt)
        if not isinstance(reply, dict) or reply.get("ok") is not True:
            raise CLIError("namespace_receipt_pending", "the rename acknowledgement is pending; recovery records are kept")
        return True

    def run(self, records, view, done):
        self.moved_layout = None
        self._sent = None
        self.pending = 0
        self.blocked_paths, self.protected = set(), set()
        self.held_path_reasons.clear()
        self.protected_codes = {}
        self.prepare_backoff(records, view)
        known_folders = set(self.sync.sup.tree.layout()[0].values())
        self._unproven_dirs = [directory["path"] for directory in view["dirs"] if directory["path"] not in known_folders]
        if self.retained:
            self.sync.unsaved.append({"path": "/", "error": "namespace_retained_drafts"})
        if self.recover_observed_replacement(records, view, done):
            return
        handled = self.finish_refused(records, view, done)
        if handled:
            records = [item for item in records if item["action_id"] not in handled]
        visible = {f["id"] for f in view["files"]}
        shown_paths = {f["path"] for f in view["files"]}
        shown_documents = {source[0] for f in view["files"] if (source := parse_source(f["source"]))}
        returned = self.folders_made_again(records, view)
        replacements, replacement_actions = self.replacement_groups(records, view)
        deletes = [item for item in records if item.get("acknowledged") is None and item["kind"] == "unlink"
                   and replacements.get(item["action_id"]) is None
                   and (self.sync.scope is None or not self.sync.scope.namespace_blocked(item))
                   and item["source"]["kind"] == "file" and item.get("target") is None
                   and parse_source(item["source"].get("source", ""))
                   and revision_token(item["source"].get("document_revision"))
                   and item["source"]["id"] not in visible
                   # A path that holds a file again, or a document some file
                   # still shows, is not a removal waiting for confirmation.
                   and item["source"]["path"] not in shown_paths
                   and parse_source(item["source"]["source"])[0] not in shown_documents]
        netted = self.netted_removals(records, view, replacement_actions, shown_paths)
        members = {member["action_id"] for _, _, group in netted.values() for member in group}
        fresh = [item for item in deletes if item["action_id"] not in members and not self.recorded(item)]
        # A group is timed by its newest member: the removal, not the save.
        fresh += [{**item, "mtime": max(member["mtime"] if type(member["mtime"]) is int else 0
                                        for member in netted[item["action_id"]][2])}
                  for item in records if item["action_id"] in netted
                  and not (self.sync.intents.data.get(f"namespace:{item['snapshot']}:{item['action_id']}") or {}).get("receipt")]
        held, settling = self.hold(records, fresh)
        bulk_held = bool(held)
        settled = self.saved_chains()
        groups = self.rename_dependencies([item for item in records if item["action_id"] not in replacement_actions
                                             and (item["snapshot"], item["action_id"]) not in settled
                                             and item["action_id"] not in members
                                             and (item["source"]["kind"] != "dir" or not item["source"].get("folder"))],
                                          with_groups=True)
        chains = self.rename_chains(records, groups, view)
        chained = {item["action_id"]: first for first, items in chains.items() for item in items}
        ambiguous = set().union(*groups) - set(chained) if groups else set()
        busy = {value.get("doc") for name, value in self.sync.intents.data.items()
                if name.startswith(("patch:", "upload:", "merge:", "moved:")) and isinstance(value, dict)}
        batch = []
        for item in records:
            successor_revision = None
            if item["action_id"] in members:
                if item["action_id"] in netted:
                    self.remove_netted(item, netted[item["action_id"]], held, settling, shown_documents, busy, batch)
                continue
            if item["action_id"] in returned:
                continue
            if item["action_id"] in replacement_actions and item["action_id"] not in replacements:
                continue
            if item.get("acknowledged") is not None and item["action_id"] not in replacements:
                continue
            if self.sync.scope is not None and self.sync.scope.namespace_blocked(item):
                self.protect(item, "git_admission_unavailable")
                continue
            # A held record waiting out its retry sends nothing this pass; a
            # chain waits as one (below), a replacement keeps its paths held.
            if (item["action_id"] not in chained and item["action_id"] not in replacements
                    and self.resting([item])):
                continue
            refused = self.sync.intents.data.get(f"namespace:{item['snapshot']}:{item['action_id']}")
            if (item["kind"] == "rename" and isinstance(refused, dict) and refused.get("refused")
                    and refused.get("finished") is not True):
                try:
                    self.settle_refused_rename(item, refused, view)
                except (CLIError, OSError) as error:
                    self.protect(item, error.error.get("code", "namespace_receipt_pending")
                                 if isinstance(error, CLIError) else "namespace_receipt_pending")
                continue
            if item["kind"] == "rename" and item["action_id"] not in chained:
                try:
                    if self.chain_rest(item, settled):
                        continue
                except CLIError as error:
                    self.protect(item, error.error.get("code", "namespace_receipt_pending"))
                    continue
                if ("base", item["source"].get("source"), item["source"].get("document_revision")) in settled:
                    successor_revision = self.rename_after_adopted_chain(item, settled, view)
                    if not successor_revision:
                        self.protect(item, "namespace_recovery_unavailable")
                        continue
            if item["action_id"] in chained:
                if chained[item["action_id"]] == item["action_id"] and not self.resting(chains[item["action_id"]]):
                    try:
                        self.rename_chain(chains[item["action_id"]], done, view)
                    except (CLIError, OSError) as error:
                        chain = chains[item["action_id"]]
                        try:
                            if self.answer(chain, parse_source(chain[0]["source"]["source"])[0], error, "rename"):
                                continue
                        except (CLIError, OSError) as failure:
                            error = failure
                        for member in chains[item["action_id"]]:
                            self.protect(member, error.error.get("code", "namespace_receipt_pending")
                                         if isinstance(error, CLIError) else "namespace_receipt_pending")
                continue
            if item["action_id"] in ambiguous:
                self.protect(item, "namespace_original_observation_unavailable")
                continue
            source = item["source"]
            replacement = replacements.get(item["action_id"])
            if replacement is not None:
                try:
                    if not self.resting([item]):
                        self.replace_file(item, replacement, done, view)
                except (CLIError, OSError, Pending) as error:
                    self.protect(item, error.error.get("code", "namespace_receipt_pending")
                                 if isinstance(error, CLIError) else "namespace_receipt_pending")
                # This view predates the helper commit, so it must not create
                # or upload the replacement a second time in the same pass.
                self.blocked_paths.add(replacement[0]["path"])
                for ancestor in self._replacement_ancestors.get(item["action_id"], []):
                    self.blocked_paths.update((ancestor["source"]["path"], ancestor["destination"]["path"]))
                self.protected.add(parse_source(replacement[1]["source"])[0])
                continue
            if self.moved_by_drive(item, view):
                continue
            if source["kind"] == "dir":
                try:
                    self.folder(item, records, view, done)
                except (CLIError, OSError) as error:
                    self.answer_or_protect([item], None, error, "folder", view)
                continue
            original = parse_source(source.get("source", ""))
            if (item["kind"] == "rename" and source.get("source") == "new"
                    and source.get("document_revision") is None and item.get("target") is None):
                created = self.sync.intents.data.get(f"created:{source['id']}")
                try:
                    if created is not None:
                        self.rename_created_file(item, view, done)
                    else:
                        self.rename_local_file(item, view)
                except (CLIError, OSError) as error:
                    self.answer_or_protect([item], created if isinstance(created, str) else None, error, "rename",
                                           view)
                continue
            if (item["kind"] == "unlink" and source["kind"] == "file" and source.get("source") == "new"
                    and source.get("document_revision") is None and item.get("target") is None):
                try:
                    self.unlink_local_file(item, view)
                except (CLIError, OSError) as error:
                    created = self.sync.intents.data.get(f"created:{source['id']}")
                    self.answer_or_protect([item], created if isinstance(created, str) else None, error, "unlink",
                                           view)
                continue
            if item["kind"] == "rename" and (successor_revision or self.observed_rename(item, view)
                                             or self.observed_replacement(item, view)):
                involved = {original[0]}
                if item.get("target"):
                    involved.add(parse_source(item["target"]["source"])[0])
                if any(isinstance(value, dict) and value.get("doc") in involved
                       for key, value in self.sync.intents.data.items()
                       if key.startswith(("patch:", "upload:", "merge:", "moved:"))):
                    self.protect(item, "namespace_commit_reconciliation_required")
                    continue
                try:
                    self.rename(item, original, done, view, successor_revision=successor_revision)
                except (CLIError, OSError) as error:
                    self.answer_or_protect([item], original[0], error, "rename", view)
                continue
            if (item["kind"] != "unlink" or source["kind"] != "file" or item.get("target") is not None
                    or original is None or not revision_token(source.get("document_revision"))):
                # A save over a file whose own create is still on its way
                # waits for that create's receipt (replacement_target binds
                # it next pass); it is not an unobservable original.
                self.protect(item, "commit_receipt_pending" if self.target_create_in_flight(item)
                             else "namespace_original_observation_unavailable")
                continue
            if source["id"] in visible:
                self.protect(item, "namespace_draft_recovery_required")
                continue
            if (not self.recorded(item)
                    and any(f["path"] == source["path"] for f in view["files"])):
                # A replacement that could not prove its complete chain must
                # not fall through into deleting the original document.
                self.protect(item, "namespace_original_observation_unavailable")
                continue
            if not self.recorded(item) and original[0] in shown_documents:
                # Another file still shows this document: not a removal.
                self.protect(item, "namespace_original_observation_unavailable")
                continue
            if bulk_held and (item["snapshot"], item["action_id"], item["intent_hash"]) in held:
                self.protect(item, "deletion_confirmation_required")
                continue
            if (item["snapshot"], item["action_id"], item["intent_hash"]) in settling:
                # The burst may still be growing; it is counted once it is quiet.
                self.protect(item, "deletion_settling")
                continue
            if any(isinstance(value, dict) and value.get("doc") == original[0]
                   for key, value in self.sync.intents.data.items()
                   if key.startswith(("patch:", "upload:", "merge:", "moved:"))):
                self.protect(item, "namespace_commit_reconciliation_required")
                continue
            try:
                self.unlink(item, original[0], done)
            except (CLIError, OSError) as error:
                self.answer_or_protect([item], original[0], error, "unlink", view)
        if batch:
            self.unlink_netted(batch, done)

    def recover_observed_replacement(self, records, view, done):
        """Finish one accepted save before processing later namespace work.

        A later immutable observation of its exact accepted byte identity
        proves replacement_observe landed even when that inode has since
        moved or disappeared. The later action and its draft remain pending.
        """
        sync = self.sync
        by_id = {entry["action_id"]: entry for entry in records}
        live = {file["id"]: file for file in view["files"]}
        parents = {directory["path"]: directory["id"] for directory in view["dirs"]}
        parents["/"] = 1
        by_inode = {}
        for entry in records:
            for side in (entry["source"], entry.get("target")):
                if side:
                    by_inode.setdefault(side["id"], []).append((entry, side))
        for key, saved in list(sync.intents.data.items()):
            if (not key.startswith("namespace:") or not isinstance(saved, dict)
                    or saved.get("replacement") is not True or saved.get("finished") is True
                    or not saved.get("receipt") or not isinstance(saved.get("accepted"), dict)
                    or not saved.get("items")):
                continue
            rec, members = saved["accepted"], saved["items"]
            later = next(((entry, side) for entry, side in by_inode.get(saved.get("inode"), [])
                          if entry["action_id"] > members[-1]["action_id"]), None)
            current = live.get(saved.get("inode"))
            if later is None:
                if current is None:
                    continue
                witness = None
                observed = {**current, "kind": "file", "name": current["path"].rsplit("/", 1)[-1],
                            "parent": parents.get(parent_of(current["path"]))}
            else:
                witness, observed = later
            source = f"v:{saved.get('doc')}:{rec.get('revision')}"
            unobserved = witness is None and observed.get("source") == "new" and observed.get("document_revision") is None
            if (observed.get("kind") != "file" or (not unobserved and (
                    observed.get("source") != source or observed.get("document_revision") != rec.get("document_revision")
                    or observed.get("size") != rec.get("size")))):
                continue
            prefix = saved.get("created_renames", [])
            incorporated = saved.get("replacement_ancestors", [])
            ancestors = []
            failure_code = None
            try:
                if (saved.get("schema") != SCHEMA or saved.get("drive") != sync.sup.drive
                        or not parse_source(source) or not revision_token(rec.get("document_revision"))
                        or type(rec.get("size")) is not int or rec["size"] < 0
                        or (witness is not None and witness["snapshot"] != saved["item"]["snapshot"])
                        or any((record := by_id.get(entry["action_id"])) is None
                               or {**record, "acknowledged": None} != entry
                               or record.get("acknowledged") not in
                                  (None, {"receipt": saved["receipt"], "outcome": "committed"})
                               for entry in [*members, *prefix])
                        or any((record := by_id.get(entry["action_id"])) is None
                               or {**record, "acknowledged": None} != entry for entry in incorporated)
                        or [entry["action_id"] for entry in incorporated] != sorted({entry["action_id"] for entry in incorporated})):
                    raise invalid()
                path = saved["path"]
                # saved.path already includes every ancestor frozen with the
                # accepted upload, including moves after its last file action.
                # Replaying those moves would duplicate proof members and
                # reinterpret the accepted path a second time.
                after_incorporated = max([members[-1]["action_id"], *[entry["action_id"] for entry in incorporated]])
                for entry in records:
                    if not after_incorporated < entry["action_id"] < (witness["action_id"] if witness else float("inf")):
                        continue
                    origin, destination, target = entry["source"], entry.get("destination"), entry.get("target")
                    if target and (path == target["path"] or path.startswith(target["path"].rstrip("/") + "/")):
                        raise invalid()
                    if origin["kind"] != "dir":
                        continue
                    if path.startswith(origin["path"].rstrip("/") + "/"):
                        if entry["kind"] != "rename" or target is not None or not destination:
                            raise invalid()
                        path = destination["path"].rstrip("/") + path[len(origin["path"].rstrip("/")):]
                        ancestors.append(entry)
                    elif destination and (path == destination["path"] or path.startswith(destination["path"].rstrip("/") + "/")):
                        raise invalid()
                if witness is None and not ancestors:
                    continue
                if "namespace_supersession_observed_after_v1" not in sync.sup.helper_info.get("features", []):
                    raise CLIError(HELPER_UPGRADE_REQUIRED, "Update the mount helper to finish this accepted save; recovery copies are kept")
                location = members[-1].get("destination") or members[-1]["source"]
                if (observed["path"] != path or observed["parent"] != location["parent"]
                        or observed["name"] != location["name"]
                        or any(entry["snapshot"] != saved["item"]["snapshot"] for entry in ancestors)):
                    raise invalid()
                subsequent = [*ancestors, *([witness] if witness else [])]
                if sync.scope is not None and any(sync.scope.namespace_blocked(entry)
                                                  for entry in [*members, *prefix, *subsequent]):
                    raise CLIError("git_admission_unavailable", "Namespace recovery is waiting for local admission")
                after = ({"action_id": witness["action_id"], "intent_hash": witness["intent_hash"], "size": rec["size"]}
                         if witness else None)
                ancestor_proofs = [{"action_id": entry["action_id"], "intent_hash": entry["intent_hash"]}
                                   for entry in [*saved.get("replacement_ancestors", []), *ancestors]]
                witness_item = {**copy.deepcopy(witness), "acknowledged": None} if witness else None
                ancestor_items = [{**copy.deepcopy(entry), "acknowledged": None} for entry in ancestors]
                previous_ancestors = saved.get("observed_after_ancestors", [])
                if ((saved.get("observed_after_item") is not None and saved["observed_after_item"] != witness_item)
                        or ancestor_items[:len(previous_ancestors)] != previous_ancestors):
                    raise invalid()
                for entry in prefix:
                    prefix_key = f"namespace:{entry['snapshot']}:{entry['action_id']}"
                    expected = {"schema": SCHEMA, "drive": sync.sup.drive, "item": entry,
                                "replacement_parent": key, "receipt": saved["receipt"], "finished": False}
                    if sync.intents.data.get(prefix_key) != expected:
                        raise invalid()
                # Persist the exact boundary before replaying any prior ACK.
                with sync.intents.lock:
                    saved = self.persist(key, {**saved, "observed_after_item": witness_item,
                                              "observed_after_ancestors": ancestor_items})
                if unobserved:
                    sync.remember_created(current, saved["doc"], rec, saved["taken"], force=True)
                    model = sync.sup.tree.documents.get(saved["doc"])
                    if model and model.get("document_revision") in {saved["revision"], rec["document_revision"]}:
                        sync.sup.tree.documents[saved["doc"]] = rec
                sync.save_model()
                if unobserved:
                    reply = sync.sup.helper_request("replacement_observe", {"id": saved["inode"],
                        "generation": saved["taken"]["gen"], "source": source,
                        "document_revision": rec["document_revision"], "size": rec["size"]})
                    if not isinstance(reply, dict) or reply.get("ok") is not True:
                        raise Pending("editor-save")
                for entry in [*members, *prefix]:
                    reply = sync.sup.acknowledge_namespace(entry["snapshot"], entry["action_id"],
                                                           entry["intent_hash"], saved["receipt"])
                    if not isinstance(reply, dict) or reply.get("ok") is not True:
                        raise Pending("editor-save")
                proof = {"snapshot": saved["item"]["snapshot"],
                         "actions": [entry["action_id"] for entry in members], "inode": saved["inode"],
                         "source": source, "document_revision": rec["document_revision"], "receipt": saved["receipt"],
                         **({"created": saved["created"]} if saved.get("created") else {})}
                if saved.get("supersession_after"):
                    proof["observed_after"] = saved["supersession_after"]
                if saved.get("supersession_ancestors"):
                    proof["ancestors"] = saved["supersession_ancestors"]
                elif saved.get("replacement_ancestors"):
                    proof["ancestors"] = [{"action_id": entry["action_id"], "intent_hash": entry["intent_hash"]}
                                          for entry in saved["replacement_ancestors"]]
                reply = sync.sup.helper_request("namespace_supersede", {"proof": proof})
                updated = {name: value for name, value in proof.items() if name not in {"observed_after", "ancestors"}}
                if after:
                    updated["observed_after"] = after
                if ancestor_proofs:
                    updated["ancestors"] = ancestor_proofs
                if (not isinstance(reply, dict) or reply.get("ok") is not True) and updated != proof:
                    # The original proof may already have landed before its
                    # reply was lost. Replay it first, then bind the witness.
                    with sync.intents.lock:
                        saved = self.persist(key, {**saved, "supersession_after": after,
                                                  "supersession_ancestors": ancestor_proofs})
                    reply = sync.sup.helper_request("namespace_supersede", {"proof": updated})
                if not isinstance(reply, dict) or reply.get("ok") is not True:
                    raise Pending("editor-save")
                with sync.intents.lock:
                    for entry in prefix:
                        prefix_key = f"namespace:{entry['snapshot']}:{entry['action_id']}"
                        sync.intents.data[prefix_key] = {**sync.intents.data[prefix_key], "finished": True}
                    self.persist(key, {**saved, "finished": True})
                done["uploaded"] += 1
            except (CLIError, OSError, Pending) as error:
                failure_code = error.error.get("code", "namespace_receipt_pending") if isinstance(error, CLIError) else "namespace_receipt_pending"
                for entry in [*members, *prefix, *ancestors, *([witness] if witness else [])]:
                    self.protect(entry, failure_code)
            # Yield before any successor upload, delete or rename. The next
            # pass observes the helper's completed prior work afresh.
            for entry in [*members, *prefix, *ancestors, *([witness] if witness else [])]:
                self.blocked_paths.add(entry["source"]["path"])
                if entry.get("destination"):
                    self.blocked_paths.add(entry["destination"]["path"])
                if entry.get("target"):
                    self.blocked_paths.add(entry["target"]["path"])
            # A rejected path proof must also hold the live parent folders.
            # Otherwise folder_pass could create that unproven destination
            # even though the file and its namespace records remain held.
            affected = [observed["path"], *([current["path"]] if current else [])]
            for directory in view["dirs"]:
                if any(path.startswith(directory["path"].rstrip("/") + "/") for path in affected):
                    if failure_code is None:
                        self.blocked_paths.add(directory["path"])
                    else:
                        self.hold_path(directory["path"], failure_code)
            self.protected.add(saved["doc"])
            return True
        return False

    def rename_created_file(self, item, view, done):
        """An immutable create receipt can supply a local rename's remote base.

        Keep the helper's original observation in the durable rename proof;
        neither a current document head nor the new path establishes that base.
        """
        sync, source, destination = self.sync, item["source"], item["destination"]
        inode = source["id"]
        doc = sync.intents.data.get(f"created:{inode}")
        record = sync.commits.data.get(str(inode)) or {}
        current = next((f for f in view["files"] if f["id"] == inode), None)
        observed = source.get("dirty")
        if observed is None:
            # A native empty create has no draft layer until its first write.
            if not (source.get("size") == record.get("size") == record.get("w") == record.get("generation") == 0):
                raise invalid()
            observed = {"generation": 0, "data_len": 0}
        name = destination.get("name")
        if (record.get("schema") != OBSERVED_SCHEMA or record.get("base") != "new"
                or not record.get("operation") or record.get("created_path") != source["path"]
                or not revision_token(record.get("document_revision")) or not revision_token(record.get("rev"))
                or type(record.get("generation")) is not int or type(record.get("size")) is not int
                or observed.get("generation", -1) < record["generation"]
                or observed.get("data_len", -1) < record.get("w", 0)
                or current is None or current["path"] != destination["path"]
                or current["source"] not in {"new", f"v:{doc}:{record['rev']}"}
                or not isinstance(name, str) or not name or name != name.strip() or len(name.encode()) > 255
                or re.search(r"[/\\\x00-\x1f\x7f]", name) or name in {".", ".."}
                or destination["path"].rsplit("/", 1)[-1] != name
                or any(f"{prefix}:{inode}" in sync.intents.data for prefix in ("create", "upload", "nonce"))):
            raise CLIError("namespace_commit_reconciliation_required", "The original upload needs reconciliation; local changes are kept")
        dirty = current.get("dirty")
        if ((dirty is not None and dirty.get("generation", -1) < observed["generation"])
                or (dirty is None and observed["generation"] != record["generation"])):
            raise invalid()
        self.rename(item, (doc, record["rev"]), done, view, created=record)

    def rename_local_file(self, item, view):
        """Settle only a never-published rename, leaving its dirty bytes active."""
        source, sync = item["source"], self.sync
        current = next((file for file in view["files"] if file["id"] == source["id"]), None)
        if (current is None or current["path"] != item["destination"]["path"]
                or current.get("source") != "new" or current.get("document_revision") is not None):
            if current is not None:
                self.hold_path(current["path"], "namespace_recovery_unavailable")
            raise invalid()
        # A nonce can represent a request whose result was lost. Do not derive
        # a new upload key/name from the current path while that request exists.
        with sync.intents.lock:
            if not self.never_sent(source["id"]):
                raise CLIError("namespace_commit_reconciliation_required",
                               "The original upload needs reconciliation; local changes are kept")
            receipt = key_for("namespace-local-file", item["snapshot"], item["action_id"], item["intent_hash"])
            reply = sync.sup.acknowledge_namespace(item["snapshot"], item["action_id"], item["intent_hash"],
                                                  receipt, "local_only")
        if not isinstance(reply, dict) or reply.get("ok") is not True:
            raise invalid()

    def never_sent(self, inode):
        """No record of this machine says the inode's bytes were or may have
        been sent: no upload, nonce, created binding, patch, merge, atomic
        save, commit record, conflict copy or namespace replacement names it.
        Callers hold the intents lock."""
        sync = self.sync
        state = (id(sync.intents.data), len(sync.intents.data), id(sync.commits.data), len(sync.commits.data),
                 len(sync.conflicts))
        if getattr(self, "_sent", None) is None or self._sent[0] != state:
            sent = {key for key in sync.commits.data} | {str(item.get("file")) for item in sync.conflicts}
            for name, value in sync.intents.data.items():
                if name.startswith(("create:", "upload:", "nonce:", "created:", "patch:", "merge:", "merged:", "mergenonce:",
                                    "atomic-save:", "conflict-copy:")):
                    sent.update(name.split(":")[1:2])
                if name.startswith("namespace:") and isinstance(value, dict):
                    sent.add(str(value.get("inode")))
                    sent.update(str(prior.get("inode")) for prior in value.get("predecessors") or []
                                if isinstance(prior, dict))
                    for entry in [value.get("item"), *(value.get("items") or [])]:
                        if isinstance(entry, dict):
                            sent.update(str((entry.get(side) or {}).get("id")) for side in ("source", "target"))
            self._sent = (state, sent)
        return str(inode) not in self._sent[1]

    def unlink_local_file(self, item, view):
        """Settle a removed file that never reached the drive.

        The intent stays held unless every record proves no bytes left this
        machine. The draft stays on disk as a resolved recovery copy.
        """
        sync, source = self.sync, item["source"]
        if "namespace_local_unlink_v1" not in sync.sup.helper_info.get("features", []):
            raise CLIError("namespace_original_observation_unavailable",
                           "Update the mount helper to settle this removed local file; its bytes are kept")
        if any(f["id"] == source["id"] for f in view["files"]):
            raise invalid()
        receipt = key_for("namespace-local-unlink", item["snapshot"], item["action_id"], item["intent_hash"])
        with sync.intents.lock:
            if not self.never_sent(source["id"]):
                raise CLIError("namespace_commit_reconciliation_required",
                               "The original upload needs reconciliation; local changes are kept")
            if source.get("dirty") is None:
                reply = sync.sup.acknowledge_namespace(item["snapshot"], item["action_id"], item["intent_hash"],
                                                      receipt, "local_only")
            else:
                reply = sync.sup.helper_request("namespace_delete_observe", {"proof": {
                    "snapshot": item["snapshot"], "action_id": item["action_id"],
                    "intent_hash": item["intent_hash"], "receipt": receipt, "outcome": "local_only"}})
        if not isinstance(reply, dict) or reply.get("ok") is not True:
            raise CLIError("namespace_receipt_pending", "The local removal is waiting for the helper; its bytes are kept")

    def hold(self, records, fresh):
        """Removals held for confirmation, and removals still settling.

        A burst is a run of removals whose helper times are less than
        BURST_GAP_MS apart. A burst of more than DELETE_HOLD removals is held,
        and so is any burst containing a removal held before: a removal that
        stops being one (its file came back) and returns rejoins its hold.
        Holds never push a later, separate burst over the limit. The held set
        is released only by a confirmation of exactly that set, consumed by
        this pass. A small burst is sent once its newest removal is quiet.
        A restart forgets this memory: the pending set is then judged again.
        """
        def key(item):
            return item["snapshot"], item["action_id"], item["intent_hash"]

        sync, previous = self.sync, self.held_actions
        count, sync.confirmed = sync.confirmed, 0
        chosen, sync.confirmed_set = getattr(sync, "confirmed_set", None), None
        live = {(item["snapshot"], item["action_id"]) for item in records if item.get("acknowledged") is None}
        remembered = {tuple(entry) for entry in self.held_ledger.data.get("held", [])
                       if isinstance(entry, list) and len(entry) == 2}
        self.burst_ids = (self.burst_ids | remembered) & live
        self.first_seen = {action: when for action, when in self.first_seen.items() if action in live}
        now, clock = time.monotonic(), time.time() * 1000
        for item in fresh:
            self.first_seen.setdefault((item["snapshot"], item["action_id"]), now)
        previous_ids = {action[:2] for action in previous}
        carried = frozenset(key(item) for item in fresh if key(item)[:2] in previous_ids)
        released = frozenset()
        if previous and carried == previous and count == len(previous) and chosen in (None, previous):
            released = previous
            self.burst_ids -= previous_ids
        bursts = []
        for item in sorted((item for item in fresh if key(item) not in released),
                           key=lambda item: (item["mtime"] if type(item["mtime"]) is int else 0, item["action_id"])):
            at = item["mtime"] if type(item["mtime"]) is int else 0
            if not bursts or at - bursts[-1][-1][0] > BURST_GAP_MS:
                bursts.append([])
            bursts[-1].append((at, item))
        held, settling, small = set(), set(), []
        for burst in bursts:
            actions = {key(item) for _, item in burst}
            if len(burst) > DELETE_HOLD or any(action[:2] in self.burst_ids for action in actions):
                held |= actions
                continue
            age = clock - burst[-1][0]
            newest = max(self.first_seen[action[:2]] for action in actions)
            if 0 <= age < BURST_GAP_MS or (age < 0 and now - newest < BURST_GAP_MS / 1000):
                settling |= actions
            small.append(actions)
        if settling:
            # A removal still arriving may belong with the earlier ones.
            for actions in small:
                settling |= actions
        self.burst_ids |= {action[:2] for action in held}
        if sorted(self.burst_ids) != sorted(remembered):
            # Kept beside the ledger so a restart cannot forget a hold.
            with self.held_ledger.lock:
                self.held_ledger.data["held"] = [list(action) for action in sorted(self.burst_ids)]
                self.held_ledger.save()
        self.held_actions = frozenset(held)
        self.held_paths = [(item.get("destination") or item["source"])["path"] for item in fresh if key(item) in held]
        return self.held_actions, frozenset(settling)

    def netted_removals(self, records, view, taken_actions, shown_paths):
        """Removals whose original document is proven although the removed
        inode is new to the helper.

        A temporary file renamed over a drive file and then removed: the
        rename's journal observation names the document and revision it
        replaced, and the temporary file never reached the drive. A file this
        mount uploaded and removed before the helper heard of the commit:
        this machine's own receipt names the document and revision. Either
        way the path ends absent, so the removal is of that document.
        """
        sync = self.sync
        if "namespace_committed_draft_deletion_v1" not in sync.sup.helper_info.get("features", []):
            return {}
        out, by_id = {}, {item["action_id"]: item for item in records}
        for name, saved in list(sync.intents.data.items()):
            # A group whose deletion was sent resumes from its saved members,
            # whatever their acknowledgement state.
            # Its saved document and revision stand, sent or not, so a lost
            # response is replayed with the same request.
            if (name.startswith("namespace:") and isinstance(saved, dict) and saved.get("netted") is True
                    and saved.get("finished") is not True):
                group = [by_id.get(entry.get("action_id")) for entry in saved.get("items") or []]
                if group and all(member is not None and member["intent_hash"] == entry.get("intent_hash")
                                 for member, entry in zip(group, saved["items"])):
                    out[saved["item"]["action_id"]] = (saved["document"], saved["revision"], group)
        resumed = {member["action_id"] for _, _, group in out.values() for member in group}
        pending = [item for item in records if item.get("acknowledged") is None and item["action_id"] not in taken_actions
                   and item["action_id"] not in resumed]
        by_inode, by_path = {}, {}
        for item in pending:
            for entry in (item["source"], item.get("target")):
                if entry:
                    by_inode.setdefault(entry["id"], []).append(item)
            for path in {item["source"]["path"], (item.get("destination") or {}).get("path")} - {None}:
                by_path.setdefault(path, []).append(item)
        visible = {f["id"] for f in view["files"]}
        layout = sync.sup.tree.layout()[1]
        with sync.intents.lock:
            # A shared inode renamed and then unlinked is one deletion of
            # its original document. Grouping all connected observations
            # excludes path reuse, replacements and unrelated later actions.
            for ids in self.rename_dependencies(pending, with_groups=True):
                group = sorted((by_id[key] for key in ids), key=lambda item: item["action_id"])
                first, last = group[0], group[-1]
                source = first["source"]
                original = parse_source(source.get("source", ""))
                if (not original or not revision_token(source.get("document_revision"))
                        or last["kind"] != "unlink" or source["id"] in visible
                        or last["source"]["path"] in shown_paths
                        or any(item["kind"] != "rename" for item in group[:-1])
                        or any(item.get("target") is not None or item["source"]["kind"] != "file"
                               or item["source"]["id"] != source["id"]
                               or item["source"].get("source") != source["source"]
                               or item["source"].get("document_revision") != source["document_revision"]
                               or item["source"].get("size") != source["size"]
                               or item["snapshot"] != first["snapshot"]
                               or (item["source"].get("dirty") is not None
                                   and (last["source"].get("dirty") is None
                                        or item["source"]["dirty"]["base"] != source["source"]
                                        or item["source"]["dirty"]["generation"] > last["source"]["dirty"]["generation"]))
                               or f"namespace:{item['snapshot']}:{item['action_id']}" in sync.intents.data
                               for item in group)
                        or any(not earlier.get("destination")
                               or earlier["destination"]["path"] != later["source"]["path"]
                               for earlier, later in zip(group, group[1:]))):
                    continue
                out[first["action_id"]] = (original[0], sync.resolve_document(original[0], source["document_revision"]), group)
            for item in pending:
                source = item["source"]
                if (item["kind"] != "unlink" or source["kind"] != "file" or source.get("source") != "new"
                        or source.get("document_revision") is not None or item.get("target") is not None
                        or source["path"] in shown_paths or source["id"] in visible):
                    continue
                others = [other for other in by_inode.get(source["id"], []) if other is not item]
                at_path = {other["action_id"] for other in by_path.get(source["path"], [])}
                if others:
                    rename = others[0]
                    target = rename.get("target") or {}
                    original = parse_source(target.get("source", ""))
                    if (len(others) == 1 and rename["kind"] == "rename" and rename["action_id"] < item["action_id"]
                            and rename["source"]["id"] == source["id"] and rename["source"].get("source") == "new"
                            and rename["source"].get("document_revision") is None
                            and target.get("kind") == "file" and original
                            and revision_token(target.get("document_revision")) and target.get("dirty") is None
                            and rename["destination"]["path"] == target["path"] == source["path"]
                            and at_path == {rename["action_id"], item["action_id"]}
                            and [entry["action_id"] for entry in by_inode.get(target["id"], [])] == [rename["action_id"]]
                            and (self.never_sent(source["id"]) or (sync.intents.data.get(
                                f"namespace:{rename['snapshot']}:{rename['action_id']}") or {}).get("items")
                                == [{**entry, "acknowledged": None} for entry in (rename, item)])):
                        out[rename["action_id"]] = (original[0], sync.resolve_document(original[0], target["document_revision"]),
                                                    [rename, item])
                    continue
                inode = str(source["id"])
                made = sync.intents.data.get(f"created:{inode}")
                record = sync.commits.data.get(inode) or {}
                # Only the document this file itself became at this path: never
                # a conflict copy the file's bytes were saved as elsewhere.
                if (isinstance(made, str) and record.get("schema") == OBSERVED_SCHEMA and record.get("base") == "new"
                        and record.get("operation") and revision_token(record.get("document_revision"))
                        and at_path == {item["action_id"]} and layout.get(made) == source["path"]
                        and not any(f"{prefix}:{inode}" in sync.intents.data
                                    for prefix in ("create", "upload", "nonce", "patch", "merge", "merged", "mergenonce",
                                                   "conflict-copy"))
                        and not any(name.startswith(f"atomic-save:{inode}:") for name in sync.intents.data)
                        and not any(entry.get("file") == source["id"] for entry in sync.conflicts)):
                    out[item["action_id"]] = (made, sync.resolve_document(made, record["document_revision"]), [item])
        return out

    def moved_by_drive(self, item, view) -> bool:
        """This machine removed a drive file or folder while a
        teammate moved it (with its folder). The drive still holds it, and
        this view shows it again at its new path, where the drive has it:
        the removal had no effect, and is settled as such, never held."""
        sync, source = self.sync, item["source"]
        if (item["kind"] != "unlink" or item.get("target") is not None or item.get("acknowledged") is not None
                or "namespace_moved_by_drive_v1" not in sync.sup.helper_info.get("features", [])):
            return False
        if getattr(self, "moved_layout", None) is None:
            self.moved_layout = sync.sup.tree.layout()
        dirs, files, _ = self.moved_layout
        if source["kind"] == "file":
            original = parse_source(source.get("source", ""))
            if original is None or source.get("dirty") is not None:
                return False
            now = files.get(original[0])
            shown = [f["path"] for f in view["files"]
                     if (parse_source(f.get("source", "")) or (None,))[0] == original[0]]
        else:
            folder = (source.get("folder") or {}).get("id")
            if not folder:
                return False
            now = dirs.get(folder)
            shown = [d["path"] for d in view["dirs"] if (d.get("folder") or {}).get("id") == folder]
        if not now or now == source["path"] or shown != [now]:
            return False
        # Only when its folder moved away (the old folder is no longer a
        # drive folder there), never a teammate's plain rename.
        if source["path"].rsplit("/", 1)[0] in set(dirs.values()):
            return False
        receipt = key_for("namespace-moved-by-drive", item["snapshot"], item["action_id"], item["intent_hash"])
        reply = sync.sup.acknowledge_namespace(item["snapshot"], item["action_id"], item["intent_hash"], receipt,
                                               "local_only")
        ok = isinstance(reply, dict) and reply.get("ok") is True
        if ok:
            # said once in `mounts`, by folder pair.
            moves = getattr(sync, "released_moves", None)
            if moves is None:
                moves = sync.released_moves = {}
            pair = (parent_of(source["path"]) or "/", parent_of(now) or "/")
            moves[pair] = moves.get(pair, 0) + 1
            sync.released_shown = False
        return ok

    def remove_netted(self, head, netted, held, settling, shown_documents, busy, batch):
        document, revision, group = netted
        identity = (head["snapshot"], head["action_id"], head["intent_hash"])
        scope = self.sync.scope
        reason = ("git_admission_unavailable" if scope is not None and any(scope.namespace_blocked(item) for item in group)
                  else "deletion_confirmation_required" if identity in held
                  else "deletion_settling" if identity in settling
                  else "namespace_original_observation_unavailable" if document in shown_documents
                  else "namespace_commit_reconciliation_required" if document in busy
                  else None)
        if reason is None and not self.resting(group):
            batch.append((head, document, revision, group))
            return
        if reason is None:
            # Waiting out its retry: held again above, nothing sent.
            self.protected.add(document)
            return
        for item in group:
            self.protect(item, reason)
        self.protected.add(document)

    def unlink_netted(self, batch, done):
        """One conditional deletion of the original document per group; each
        member is acknowledged with its receipt and a removed draft resolved,
        its bytes kept. The ledger is written once per phase, not per file:
        a confirmed burst can hold thousands of groups."""
        sync, ledger = self.sync, self.sync.intents
        jobs = []
        for head, document, revision, group in batch:
            key = f"namespace:{head['snapshot']}:{head['action_id']}"
            proof = {"schema": SCHEMA, "drive": sync.sup.drive, "netted": True,
                     "item": {**copy.deepcopy(head), "acknowledged": None},
                     "items": [{**copy.deepcopy(item), "acknowledged": None} for item in group],
                     "key": key_for("namespace-delete", sync.sup.drive, head["snapshot"], head["action_id"],
                                    head["intent_hash"]),
                     "document": document, "revision": revision}
            saved = ledger.data.get(key)
            if saved is not None and any(saved.get(field) != value for field, value in proof.items()):
                self.fail_group(group, document, invalid())
                continue
            # the saved group is its durable sent mark (published below,
            # before the first send).
            jobs.append([key, {**(saved if saved is not None else proof), "sent": True}, group, saved is not None])

        def publish(updates):
            with ledger.lock:
                previous = {key: ledger.data.get(key) for key in updates}
                ledger.data.update(copy.deepcopy(updates))
                self._sent = None
                try:
                    ledger.save()
                except Exception:
                    for key, value in previous.items():
                        if value is None:
                            ledger.data.pop(key, None)
                        else:
                            ledger.data[key] = value
                    raise

        try:
            publish({key: saved for key, saved, _, _ in jobs})
        except OSError as error:
            for _, saved, group, _ in jobs:
                self.fail_group(group, saved["document"], error)
            return
        receipts = {}
        for job in jobs:
            key, saved, group, retry = job
            if saved.get("receipt"):
                continue
            try:
                sync.sup.counter.add("delete")
                result, _ = sync.api("DELETE", f"/v1/drives/{sync.sup.drive}/documents/{saved['document']}",
                                     headers={"If-Match": f'"{saved["revision"]}"'}, key=saved["key"])
                receipt = result.get("operation_id") if isinstance(result, dict) else None
                if not isinstance(receipt, str) or not receipt or len(receipt) > 256:
                    raise CLIError("namespace_receipt_pending", "the deletion receipt is unavailable; recovery records are kept")
            except (CLIError, OSError) as error:
                # an unknown outcome ends after the bound, as a single
                # removal's does; only a permitted wait holds the group.
                try:
                    if self.answer(group, saved["document"], sent_mark(error, retry), "unlink"):
                        job[1] = None
                        continue
                except (CLIError, OSError) as failure:
                    error = failure
                self.fail_group(group, saved["document"], error)
                job[1] = None
                continue
            job[1] = receipts[key] = {**saved, "receipt": receipt}
        jobs = [job for job in jobs if job[1] is not None]
        try:
            if receipts:
                publish(receipts)
        except OSError as error:
            for _, saved, group, _ in jobs:
                self.fail_group(group, saved["document"], error)
            return
        for _, saved, _, _ in jobs:
            model = sync.sup.tree.documents.get(saved["document"])
            if model is not None and model.get("document_revision") == saved["revision"]:
                sync.sup.tree.documents.pop(saved["document"], None)
        sync.save_model()
        finished = {}
        for key, saved, group, _ in jobs:
            receipt = saved["receipt"]
            try:
                for item in group:
                    if item["kind"] == "unlink" and item["source"].get("dirty") is not None:
                        reply = sync.sup.helper_request("namespace_delete_observe", {"proof": {
                            "snapshot": item["snapshot"], "action_id": item["action_id"],
                            "intent_hash": item["intent_hash"], "receipt": receipt, "outcome": "committed"}})
                    else:
                        reply = sync.sup.acknowledge_namespace(item["snapshot"], item["action_id"], item["intent_hash"],
                                                              receipt)
                    if not isinstance(reply, dict) or reply.get("ok") is not True:
                        raise CLIError("namespace_receipt_pending",
                                       "the deletion acknowledgement is pending; recovery records are kept")
            except (CLIError, OSError) as error:
                self.fail_group(group, saved["document"], error)
                continue
            finished[key] = {**saved, "finished": True}
            for item in group[1:]:
                finished[f"namespace:{item['snapshot']}:{item['action_id']}"] = {
                    "schema": SCHEMA, "drive": sync.sup.drive, "item": {**copy.deepcopy(item), "acknowledged": None},
                    "receipt": receipt, "finished": True}
            done["deleted"] += 1
        if finished:
            try:
                publish(finished)
            except (CLIError, OSError):
                # Every member holds its receipt: the next pass finishes them.
                pass

    def fail_group(self, group, document, error):
        reason = error.error.get("code", "namespace_receipt_pending") if isinstance(error, CLIError) \
            else "namespace_receipt_pending"
        for item in group:
            self.protect(item, reason)
        self.protected.add(document)

    def folder_made_again(self, target, current, model, view):
        parent = parent_of(current["path"])
        if target["parent"] == 1 or any(d["id"] == target["parent"] for d in view["dirs"]) or self.blocked(parent):
            return None
        directory = next((d for d in view["dirs"] if d["path"] == parent), None)
        fid = model.get("folder")
        if (directory is None or fid is None or self.sync.sup.tree.layout()[0].get(fid) != parent
                or fid not in {(directory.get("folder") or {}).get("id"), self.sync.dirmap.data.get(str(directory["id"]))}):
            return None
        return fid

    def folders_made_again(self, records, view):
        """Settle removals of drive folders that exist again at the same path.

        The folder shown there now is bound to the same drive folder (its
        observed version comes from the journal), then the removal is
        acknowledged as having had no drive effect. Anything else is left
        to the ordinary folder handling.
        """
        sync, settled = self.sync, set()
        if "namespace_local_unlink_v1" not in sync.sup.helper_info.get("features", []):
            return settled
        layout = sync.sup.tree.layout()[0]
        for item in records:
            source = item["source"]
            observed = source.get("folder") if source["kind"] == "dir" else None
            if (item.get("acknowledged") is not None or item["kind"] != "unlink" or not observed
                    or item.get("target") is not None or layout.get(observed["id"]) != source["path"]
                    or (sync.scope is not None and sync.scope.namespace_blocked(item))):
                continue
            current = [d for d in view["dirs"] if d["path"] == source["path"] and d["id"] != source["id"]]
            if len(current) != 1 or (current[0].get("folder") or {}).get("id") not in {None, observed["id"]}:
                continue
            directory = current[0]
            if any(other is not item and other.get("acknowledged") is None
                   and any(entry and (entry["id"] == source["id"]
                                      or (entry.get("folder") or {}).get("id") == observed["id"])
                           for entry in (other["source"], other.get("target")))
                   for other in records):
                continue
            try:
                # The drive folder must still be exactly what was observed.
                row = sync.api("GET", f"/v1/drives/{sync.sup.drive}/folders/{observed['id']}")[0]
                model = sync.sup.tree.folders.get(observed["id"]) or {}
                if (not isinstance(row, dict) or str(row.get("version")) != observed["version"]
                        or row.get("name") != source["name"]
                        or sync.sup.tree.norm(row.get("parent_folder_id")) != model.get("parent")):
                    continue
                if directory.get("folder") is None:
                    if directory.get("local") is not True or str(directory["id"]) in sync.dirmap.data:
                        continue
                    reply = sync.sup.helper_request("folder_observe", {"snapshot": item["snapshot"],
                        "id": directory["id"], "path": directory["path"], "prior": None, "folder": observed})
                    if not isinstance(reply, dict) or reply.get("ok") is not True:
                        raise CLIError("namespace_receipt_pending", "The folder is waiting for the helper")
                    directory["folder"] = dict(observed)
                sync.map_dir(str(directory["id"]), observed["id"])
                receipt = key_for("namespace-folder-again", item["snapshot"], item["action_id"], item["intent_hash"])
                reply = sync.sup.acknowledge_namespace(item["snapshot"], item["action_id"], item["intent_hash"],
                                                      receipt, "local_only")
                if not isinstance(reply, dict) or reply.get("ok") is not True:
                    raise CLIError("namespace_receipt_pending", "The folder is waiting for the helper")
            except (CLIError, OSError) as error:
                self.protect(item, error.error.get("code", "namespace_receipt_pending")
                             if isinstance(error, CLIError) else "namespace_receipt_pending")
            settled.add(item["action_id"])
        return settled

    def replacement_groups(self, records, view):
        groups, covered = {}, set()
        self._replacement_records, self._created_renames = records, {}
        self._replacement_ancestors = {}
        # Indexed once: a checkout journals thousands of records per pass.
        by_id, by_inode, by_path, renames_over, unlinks_at = {}, {}, {}, {}, {}
        for entry in records:
            by_id[entry["action_id"]] = entry
            for side in (entry["source"], entry.get("target")):
                if side:
                    by_inode.setdefault(side["id"], []).append(entry)
            for path in {entry["source"]["path"], (entry.get("destination") or {}).get("path")} - {None}:
                by_path.setdefault(path, []).append(entry)
            if entry["kind"] == "rename" and entry.get("target"):
                renames_over.setdefault(entry["target"]["id"], []).append(entry)
            if (entry["kind"] == "unlink" and entry.get("acknowledged") is None and entry.get("target") is None
                    and entry["source"]["kind"] == "file" and entry["source"].get("source") == "new"
                    and entry["source"].get("document_revision") is None):
                unlinks_at.setdefault(entry["source"]["path"], []).append(entry)
        for item in records:
            if item["action_id"] in covered:
                continue
            saved = self.sync.intents.data.get(f"namespace:{item['snapshot']}:{item['action_id']}")
            if item.get("acknowledged") and (not saved or saved.get("finished") or not saved.get("replacement")):
                continue
            group = [item]
            target = self.replacement_target(item)
            ancestors = []
            if item["kind"] == "rename" and target and parse_source(target.get("source", "")):
                prior = item["source"]["id"]
                path = target["path"]
                while True:
                    later = next((later for later in renames_over.get(prior, [])
                                  if later["action_id"] > group[-1]["action_id"]
                                  and later["target"].get("source") == "new"
                                  and later["source"].get("source") == "new"), None)
                    if later is None:
                        break
                    moved = self.replacement_ancestor_path(path, group[-1]["action_id"], later["action_id"])
                    if (moved is None or later["destination"]["path"] != moved[0]
                            or any(later["target"][field] != value for field, value in
                                   {"path": moved[0], "parent": target["parent"], "name": target["name"]}.items())):
                        break
                    path = moved[0]
                    ancestors.extend(moved[1])
                    group.append(later)
                    prior = later["source"]["id"]
                moved = self.replacement_ancestor_path(path, group[-1]["action_id"], float("inf"))
                if moved is None:
                    continue
                ancestors.extend(moved[1])
                target = {**target, "path": moved[0]}
            if item["kind"] == "unlink" and parse_source(target.get("source", "")):
                # Git rewrites a file by unlink and create: later removals at
                # this path of inodes that never reached the drive, or of the
                # one this replacement is sending, are intermediate states.
                own = {saved.get("inode")} | {prior.get("inode") for prior in saved.get("predecessors", [])} if saved else set()
                if saved and saved.get("items"):
                    # The frozen members rejoin whatever their acknowledgement
                    # state: a lost ACK or supersession is replayed.
                    members = [by_id.get(entry.get("action_id")) for entry in saved["items"]]
                    if any(member is None or member["intent_hash"] != entry.get("intent_hash")
                           for member, entry in zip(members, saved["items"])):
                        continue
                    group = members
                with self.sync.intents.lock:
                    group += [later for later in unlinks_at.get(target["path"], [])
                              if later["action_id"] > group[-1]["action_id"]
                              and (later["source"]["id"] in own or self.never_sent(later["source"]["id"]))]
            if saved and saved.get("items"):
                expected = [entry["action_id"] for entry in saved["items"]]
                if [entry["action_id"] for entry in group[:len(expected)]] != expected:
                    continue
                if len(group) > len(expected) and any(entry.get("acknowledged") for entry in group):
                    continue
            self._replacement_ancestors[item["action_id"]] = ancestors
            candidate = self.replacement_candidate(item, view, group, target=target)
            if candidate is None:
                continue
            prefix = self._created_renames.get(item["action_id"], [])
            ids = {entry["action_id"] for entry in [*prefix, *group, *ancestors]}
            inodes = {entry["source"]["id"] for entry in group} | {target["id"]}
            nearby = [entry for inode in inodes for entry in by_inode.get(inode, [])] + by_path.get(target["path"], [])
            prefix_paths = {entry["source"]["path"] for entry in prefix}
            prefix_paths.update(entry["destination"]["path"] for entry in prefix)
            if prefix and any(entry["action_id"] not in ids and not entry.get("acknowledged")
                              and any(path == occupied or path.startswith(occupied.rstrip("/") + "/")
                                      or occupied.startswith(path.rstrip("/") + "/")
                                      for path in prefix_paths for occupied in
                                      [entry["source"]["path"], (entry.get("destination") or {}).get("path", ""),
                                       (entry.get("target") or {}).get("path", "")] if occupied)
                              for entry in records):
                continue
            if any(entry["action_id"] not in ids and not entry.get("acknowledged")
                   and (entry["source"]["id"] in inodes
                        or entry["source"]["path"] == target["path"]
                        or (entry.get("target") and entry["target"]["id"] in inodes)
                        or (entry.get("destination") and entry["destination"]["path"] == target["path"]))
                   for entry in nearby):
                continue
            # As the helper's supersession check: no later action outside the
            # group, even an acknowledged one, may name a covered inode.
            covered_inodes = inodes | {candidate[0]["id"]}
            if len(group) > 1 and any(
                    entry["action_id"] not in ids and entry["action_id"] >= group[0]["action_id"]
                    and (entry["source"]["id"] in covered_inodes
                         or (entry.get("target") and entry["target"]["id"] in covered_inodes))
                    for inode in covered_inodes for entry in by_inode.get(inode, [])):
                continue
            groups[item["action_id"]] = (*candidate, group)
            covered.update(ids)
        return groups, covered

    def replacement_ancestor_path(self, path, after, before):
        ancestors = []
        for entry in self._replacement_records:
            if not after < entry["action_id"] < before:
                continue
            source, target, destination = entry["source"], entry.get("target"), entry.get("destination")
            if target and (path == target["path"] or path.startswith(target["path"].rstrip("/") + "/")):
                return None
            if source["kind"] != "dir":
                continue
            if path.startswith(source["path"].rstrip("/") + "/"):
                if entry["kind"] != "rename" or target is not None or not destination:
                    return None
                path = destination["path"].rstrip("/") + path[len(source["path"].rstrip("/")):]
                ancestors.append(entry)
            elif destination and (path == destination["path"] or path.startswith(destination["path"].rstrip("/") + "/")):
                return None
        return path, ancestors

    def created_rename_prefix(self, item, source, record):
        """Prove every move of a created inode before its displacement."""
        prefix = [entry for entry in getattr(self, "_replacement_records", [])
                  if entry["action_id"] < item["action_id"]
                  and any(side and side["id"] == source["id"] for side in (entry["source"], entry.get("target")))]
        location, generation, written = None, record["generation"], record["w"]
        for entry in prefix:
            observed, destination = entry["source"], entry.get("destination")
            if (entry.get("acknowledged") is not None or entry["snapshot"] != item["snapshot"]
                    or entry["kind"] != "rename" or entry.get("target") is not None
                    or not destination or observed["kind"] != "file" or observed["id"] != source["id"]
                    or observed.get("source") != "new" or observed.get("document_revision") is not None
                    or observed["size"] != source["size"]
                    or (location is None and observed["path"] != record["created_path"])
                    or (location is not None and any(observed[field] != location[field] for field in ("parent", "name", "path")))):
                return None
            dirty = observed.get("dirty")
            gen, length = (dirty["generation"], dirty["data_len"]) if dirty is not None else (0, 0)
            if (dirty is not None and dirty["base"] != "new") or gen < generation or length < written:
                return None
            generation, written, location = gen, length, destination
        dirty = source.get("dirty")
        gen, length = (dirty["generation"], dirty["data_len"]) if dirty is not None else (0, 0)
        if (gen < generation or length < written
                or (location is None and source["path"] != record["created_path"])
                or (location is not None and any(source[field] != location[field] for field in ("parent", "name", "path")))):
            return None
        return prefix

    def replacement_target(self, item):
        """Bind a displaced new inode using its durable create receipt.

        The helper's original observation stays unchanged in the namespace
        proof. A saved replacement retains this base even after a lost ACK
        retires the old inode's create binding.
        """
        source = item.get("target") if item["kind"] == "rename" else item["source"]
        if not source or source.get("kind") != "file" or source.get("source") != "new":
            return source
        saved = self.sync.intents.data.get(f"namespace:{item['snapshot']}:{item['action_id']}") or {}
        if (saved.get("replacement") is True and saved.get("item") == {**item, "acknowledged": None}
                and saved.get("created_target")):
            prefix = saved.get("created_renames", [])
            current = {entry["action_id"]: {**entry, "acknowledged": None}
                       for entry in getattr(self, "_replacement_records", [])}
            if any(current.get(entry["action_id"]) != entry for entry in prefix):
                return source
            self._created_renames[item["action_id"]] = prefix
            return saved["created_target"]
        sync, inode = self.sync, source["id"]
        doc = sync.intents.data.get(f"created:{inode}")
        record = sync.commits.data.get(str(inode)) or {}
        dirty = source.get("dirty")
        if (not isinstance(doc, str) or record.get("schema") != OBSERVED_SCHEMA or record.get("base") != "new"
                or not isinstance(record.get("operation"), str)
                or not re.fullmatch(r"upload:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", record["operation"])
                or not isinstance(record.get("created_path"), str)
                or not revision_token(record.get("rev")) or not revision_token(record.get("document_revision"))
                or type(record.get("generation")) is not int or type(record.get("w")) is not int
                or record["generation"] < 0 or record["w"] < 0
                or any(f"{prefix}:{inode}" in sync.intents.data for prefix in ("create", "upload", "nonce"))):
            return source
        if dirty is None:
            if not (source["size"] == record.get("size") == record.get("w") == record.get("generation") == 0):
                return source
        elif (dirty.get("base") != "new" or dirty["generation"] < record.get("generation", float("inf"))
              or dirty["data_len"] < record.get("w", float("inf"))):
            return source
        prefix = self.created_rename_prefix(item, source, record)
        if prefix is None:
            return source
        if not hasattr(self, "_created_renames"):
            self._created_renames = {}
        self._created_renames[item["action_id"]] = prefix
        return {**source, "source": f"v:{doc}:{record['rev']}", "document_revision": record["document_revision"]}

    def replacement_candidate(self, item, view, group=None, *, target=None):
        """Pair a new inode with the exact displaced observation.

        A persisted deletion request cannot be reinterpreted as a save.
        A displaced draft remains a recovery copy. A rename of another
        document stays retained until its identity can be proved.
        """
        key = f"namespace:{item['snapshot']}:{item['action_id']}"
        saved = self.sync.intents.data.get(key)
        if saved is not None and saved.get("replacement") is not True:
            return None
        target = self.replacement_target(item) if target is None else target
        if (not target or target["kind"] != "file"
                or not parse_source(target.get("source", ""))
                or not revision_token(target.get("document_revision"))):
            return None
        if item["kind"] == "rename" and item["source"].get("source") != "new":
            return None
        if getattr(self, "_paths", (None,))[0] is not view:
            index = {}
            for f in view["files"]:
                index.setdefault(f["path"], []).append(f)
            self._paths = (view, index)
        matches = [f for f in self._paths[1].get(target["path"], []) if f["id"] != target["id"]]
        if len(matches) != 1:
            return None
        current = matches[0]
        if item["kind"] == "rename" and current["id"] != (group or [item])[-1]["source"]["id"]:
            return None
        if saved is not None:
            # An unlink chain may continue past the inode being sent, once
            # that inode was itself removed: its receipt is replayed first.
            removed = {entry["source"]["id"] for entry in (group or [])[1:]} if item["kind"] == "unlink" else set()
            if current["id"] != saved.get("inode") and (not group or (item["kind"] != "rename"
                                                                     and saved.get("inode") not in removed)):
                return None
        elif current["source"] != "new":
            return None
        elif any(f"{prefix}:{current['id']}" in self.sync.intents.data for prefix in ("create", "created")):
            return None
        return current, target

    def replace_file(self, item, candidate, done, view):
        """Freeze the replacement once, then replay its exact upload receipt."""
        sync = self.sync
        current, target, group = candidate
        original = item.get("target") if item["kind"] == "rename" else item["source"]
        created = original.get("source") == "new"
        ancestors = self._replacement_ancestors.get(item["action_id"], [])
        needs_supersession = created or len(group) > 1 or target.get("dirty") is not None or bool(ancestors)
        if needs_supersession and "namespace_supersession_v1" not in sync.sup.helper_info.get("features", []):
            raise CLIError(HELPER_UPGRADE_REQUIRED, "Update the mount helper to finish these editor saves; recovery copies are kept")
        if created and "namespace_created_supersession_v1" not in sync.sup.helper_info.get("features", []):
            raise CLIError(HELPER_UPGRADE_REQUIRED, "Update the mount helper to finish this recovered editor save; recovery copies are kept")
        if ancestors and "namespace_supersession_observed_after_v1" not in sync.sup.helper_info.get("features", []):
            raise CLIError(HELPER_UPGRADE_REQUIRED, "Update the mount helper to finish this relocated save; recovery copies are kept")
        doc, _ = parse_source(target["source"])
        key = f"namespace:{item['snapshot']}:{item['action_id']}"
        saved = sync.intents.data.get(key)
        if saved is None:
            if not sync.settled(current):
                raise Pending("editor-save")
            model = sync.sup.tree.documents.get(doc)
            if model is None:
                raise CLIError("stale_version", "The original file is unavailable; local changes are kept")
            if any(isinstance(value, dict) and value.get("doc") == doc
                   for name, value in sync.intents.data.items()
                   if name.startswith(("patch:", "upload:", "merge:", "moved:"))):
                raise CLIError("namespace_commit_reconciliation_required", "An earlier save still needs its receipt")
            frozen, sha, size = sync.materialize(current)
            from .uploads import replacement_metadata
            original = sync.document(doc)
            if original is None:
                raise CLIError("stale_version", "The original file is unavailable; local changes are kept")
            metadata = replacement_metadata(original.get("metadata"), fmt_of(current["path"]))
            try:
                folder = self.destination_folder({"destination": {"parent": target["parent"]}}, view)
            except CLIError:
                # Git removed and made the folder again: only the drive folder
                # that holds the document, bound to the folder now there.
                folder = self.folder_made_again(target, current, model, view)
                if folder is None:
                    raise
            with frozen.open("rb") as stream:
                os.fsync(stream.fileno())
            fd = os.open(frozen.parent, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            with sync.intents.lock:
                saved = self.persist(key, {"schema": SCHEMA, "replacement": True, "drive": sync.sup.drive,
                    "item": {**copy.deepcopy(item), "acknowledged": None},
                    "items": [{**copy.deepcopy(entry), "acknowledged": None} for entry in group],
                    "created_target": copy.deepcopy(self.replacement_target(item)) if created else None,
                    "replacement_ancestors": [{**copy.deepcopy(entry), "acknowledged": None} for entry in ancestors],
                    "created_renames": [{**copy.deepcopy(entry), "acknowledged": None}
                                        for entry in self._created_renames.get(item["action_id"], [])],
                    "created": {"inode": target["id"], "source": target["source"],
                                "document_revision": target["document_revision"],
                                "receipt": sync.commits.data[str(target["id"])]["operation"]} if created else None,
                    "inode": current["id"], "doc": doc,
                    "revision": sync.resolve_document(doc, target["document_revision"]),
                    "file": str(frozen), "sha": sha, "size": size,
                    "taken": taken(current), "path": current["path"], "folder": folder,
                    "external_id": model.get("external_id"),
                    "metadata": metadata,
                    "key": key_for("namespace-replace", sync.sup.drive, item["snapshot"], item["action_id"], item["intent_hash"])})
        elif (saved.get("item") != {**item, "acknowledged": None} or saved.get("drive") != sync.sup.drive
              or saved.get("doc") != doc or saved.get("items") != [{**entry, "acknowledged": None} for entry in group[:len(saved.get("items", []))]]):
            raise invalid()
        with sync.intents.lock:
            saved = self.persist(key, saved)
        if sync.server_finalization() and "receipt" not in saved and not saved.get("refused"):
            saved = self.server_replacement(key, saved, target)
        if saved.get("refused"):
            # Refused for good: finished as a conflict copy (finish_refused).
            raise CLIError("conflict_copy_pending", "the editor save is being saved as a conflict copy")
        if "receipt" not in saved:
            frozen = Path(saved["file"])
            if frozen.parent != sync.sup.state / "tmp" or not re.fullmatch(r"[0-9]+\.[0-9a-f]{8}", frozen.name):
                raise invalid()
            digest = hashlib.sha256()
            with frozen.open("rb") as stream:
                for chunk in iter(lambda: stream.read(8 * 1024 * 1024), b""):
                    digest.update(chunk)
            if frozen.stat().st_size != saved["size"] or digest.hexdigest() != saved["sha"]:
                raise CLIError("namespace_recovery_unavailable", "The saved replacement bytes failed verification")
            # Sent before (marked durably before its first request): an
            # answer now answers a retry (mount_sync.unknown_after).
            retry = saved.get("sent") is True
            def request(method, path, *args, **kwargs):
                nonlocal saved
                if saved.get("sent") is not True:
                    with sync.intents.lock:
                        saved = self.persist(key, {**saved, "sent": True})
                result = sync.request(method, path, *args, **kwargs)
                status = result[0]
                if (method == "GET" and path.startswith(f"/v1/drives/{sync.sup.drive}/uploads/")
                        and isinstance(status, dict) and status.get("document_id") == doc
                        and status.get("state") in {"accepted", "queued", "running"}
                        and (versions := committed_revisions(status)) is not None):
                    if int(versions[0]) < int(saved["revision"]) or int(versions[1]) < int(parse_source(target["source"])[1]):
                        raise invalid()
                    upload_id = path.rsplit("/", 1)[-1]
                    rec = {"folder": sync.sup.tree.norm(saved["folder"]), "filename": saved["path"].rsplit("/", 1)[-1],
                           "external_id": saved["external_id"], "revision": versions[1], "document_revision": versions[0],
                           "size": saved["size"], "format": fmt_of(saved["path"]), "operation": f"upload:{upload_id}"}
                    with sync.intents.lock:
                        saved = self.persist(key, {**saved, "receipt": rec["operation"], "accepted": rec})
                return result
            try:
                upload_file(request, sync.sup.drive, sync.sup.counter, frozen, saved["sha"], saved["size"],
                            saved["path"].rsplit("/", 1)[-1], saved["folder"],
                            (doc, saved["revision"], saved["external_id"]), node=saved["key"],
                            metadata=saved["metadata"], wait=sync.upload_wait)
            except Pending:
                if "receipt" not in saved:
                    raise
            except CLIError as error:
                # The drive refused this exact replacement for good on its
                # first send (another writer's version came first, or the
                # file is gone): it did not apply. Its frozen
                # bytes become a conflict copy. Recorded before anything else.
                # A pinned folder that is gone (404 folder_not_found) is such
                # a refusal too: its copy's folder is planned again there.
                if "receipt" in saved or error.error.get("code") not in {"stale_version", "not_found",
                                                                          "folder_not_found"}:
                    raise
                if retry and not sync.replayed_enough(key):
                    # Answering a retry, the refusal proves nothing about
                    # the earlier send, which may have landed: the same
                    # upload is replayed, and only the bound ends it this
                    # way (the copy beside the file its records need).
                    raise CLIError("namespace_receipt_pending",
                                   "the editor save is waiting for confirmation; local changes are kept") from None
                sync.forget_unknown(key)
                with sync.intents.lock:
                    self.persist(key, {**saved, "refused": error.error.get("code")})
                raise CLIError("conflict_copy_pending", "the editor save is being saved as a conflict copy") from None
            if "receipt" not in saved:
                raise Pending("editor-save")
            sync.forget_unknown(key)
        rec = saved["accepted"]
        if current["id"] != saved["inode"]:
            # A newer atomic save arrived while this immutable upload was in
            # flight. First reconcile its receipt, then start a successor
            # against that proven revision, never a refreshed remote head.
            prefix_ids = {entry["action_id"] for entry in saved.get("created_renames", [])}
            if (any(entry.get("acknowledged") for entry in group)
                    or any(entry.get("acknowledged") for entry in self._replacement_records
                           if entry["action_id"] in prefix_ids)):
                raise Pending("editor-save")
            if not sync.settled(current):
                raise Pending("editor-save")
            frozen, sha, size = sync.materialize(current)
            with frozen.open("rb") as stream:
                os.fsync(stream.fileno())
            fd = os.open(frozen.parent, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            predecessor = {"inode": saved["inode"], "receipt": saved["receipt"], "accepted": rec,
                           "file": saved["file"], "sha": saved["sha"], "size": saved["size"]}
            successor = {name: value for name, value in saved.items()
                         if name not in {"receipt", "accepted", "finished", "server_upload", "server_base_content_revision"}}
            successor.update(inode=current["id"], file=str(frozen), sha=sha, size=size, taken=taken(current),
                revision=rec["document_revision"], items=[{**copy.deepcopy(entry), "acknowledged": None} for entry in group],
                path=current["path"], replacement_ancestors=[{**copy.deepcopy(entry), "acknowledged": None} for entry in ancestors],
                predecessors=[*saved.get("predecessors", []), predecessor],
                key=key_for("namespace-replace-next", saved["key"], saved["receipt"], current["id"], group[-1]["intent_hash"]))
            if saved.get("server_upload"):
                successor["server_merge_base_upload_id"] = saved["server_upload"]
            with sync.intents.lock:
                self.persist(key, successor)
            return self.replace_file(item, candidate, done, view)
        sync.remember_created(current, doc, rec, saved["taken"], force=True)
        model = sync.sup.tree.documents.get(doc)
        own_versions = {target["document_revision"], saved["revision"], rec["document_revision"]}
        own_versions.update(prior["accepted"]["document_revision"] for prior in saved.get("predecessors", []))
        if model and model.get("document_revision") in own_versions:
            sync.sup.tree.documents[doc] = rec
        sync.save_model()
        # Prefix renames share this final conditional replacement receipt.
        # Their unfinished proofs prevent retirement until supersession is
        # durable, even if the helper accepted an ACK whose reply was lost.
        with sync.intents.lock:
            for entry in saved.get("created_renames", []):
                prefix_key = f"namespace:{entry['snapshot']}:{entry['action_id']}"
                proof = {"schema": SCHEMA, "drive": sync.sup.drive, "item": entry,
                         "replacement_parent": key, "receipt": saved["receipt"], "finished": False}
                previous = sync.intents.data.get(prefix_key)
                if previous is not None and previous != proof:
                    # A newer editor save can supersede an accepted upload
                    # before any ACK. Only that recorded predecessor permits
                    # advancing the still-unacknowledged prefix receipt.
                    prior_receipts = {prior["receipt"] for prior in saved.get("predecessors", [])}
                    if (previous != {**proof, "receipt": previous.get("receipt")}
                            or previous.get("receipt") not in prior_receipts
                            or any(current.get("acknowledged") for current in self._replacement_records
                                   if current["action_id"] == entry["action_id"])):
                        raise invalid()
                sync.intents.data[prefix_key] = proof
            if saved.get("created_renames"):
                sync.intents.save()
        reply = sync.sup.helper_request("replacement_observe", {"id": saved["inode"], "generation": saved["taken"]["gen"],
            "source": f"v:{doc}:{rec['revision']}", "document_revision": rec["document_revision"], "size": rec["size"]})
        if not isinstance(reply, dict) or reply.get("ok") is not True:
            raise Pending("editor-save")
        for entry in [*group, *saved.get("created_renames", [])]:
            reply = sync.sup.acknowledge_namespace(entry["snapshot"], entry["action_id"], entry["intent_hash"], saved["receipt"])
            if not isinstance(reply, dict) or reply.get("ok") is not True:
                raise Pending("editor-save")
        if needs_supersession:
            reply = sync.sup.helper_request("namespace_supersede", {"proof": {
                "snapshot": item["snapshot"], "actions": [entry["action_id"] for entry in group],
                "inode": saved["inode"], "source": f"v:{doc}:{rec['revision']}",
                "document_revision": rec["document_revision"], "receipt": saved["receipt"],
                **({"ancestors": [{"action_id": entry["action_id"], "intent_hash": entry["intent_hash"]}
                                  for entry in saved["replacement_ancestors"]]} if saved.get("replacement_ancestors") else {}),
                **({"created": saved["created"]} if created else {})}})
            if not isinstance(reply, dict) or reply.get("ok") is not True:
                raise Pending("editor-save")
        with sync.intents.lock:
            for entry in saved.get("created_renames", []):
                sync.intents.data[f"namespace:{entry['snapshot']}:{entry['action_id']}"]["finished"] = True
            self.persist(key, {**saved, "finished": True})
        done["uploaded"] += 1

    def server_replacement(self, key, saved, target):
        """Reconcile a frozen editor save through the server's final receipt."""
        sync = self.sync
        if "server_base_content_revision" not in saved:
            source = parse_source(target["source"])
            if source is None:
                raise invalid()
            with sync.intents.lock:
                saved = self.persist(key, {**saved, "server_base_content_revision": source[1]})
        expected = Submitted(saved["sha"], saved["size"], saved["revision"],
                             saved["server_base_content_revision"], saved["doc"])
        try:
            if saved.get("server_upload"):
                result = upload_status(sync.request, sync.sup.drive, sync.sup.counter,
                                       saved["server_upload"], 0, expected=expected)
            else:
                result = upload_file(sync.request, sync.sup.drive, sync.sup.counter,
                    Path(saved["file"]), saved["sha"], saved["size"], saved["path"].rsplit("/", 1)[-1],
                    saved["folder"], (saved["doc"], saved["revision"], saved["external_id"]),
                    node=saved["key"], metadata=saved["metadata"], wait=sync.upload_wait,
                    server_protocol=True, base_content_revision=saved["server_base_content_revision"],
                    merge_base_upload_id=saved.get("server_merge_base_upload_id"))
        except Pending as error:
            with sync.intents.lock:
                self.persist(key, {**saved, "server_upload": error.upload_id})
            raise
        if not isinstance(result, Finalization):
            raise invalid()
        if result.outcome in {"committed", "merged"}:
            row = document_snapshot(result.original, result.upload_id)
            rec = sync.rec_of(row)
            with sync.intents.lock:
                return self.persist(key, {**saved, "server_upload": result.upload_id,
                                          "receipt": rec["operation"], "accepted": rec})
        row = document_snapshot(result.recovery, result.upload_id)
        sync.m.ensure_folder(sync.sup.api, sync.sup.drive, sync.sup.tree, row["folder_id"], sync.sup.counter)
        rec = sync.rec_of(row)
        marker = sync.copy_marker({"name": row["filename"]})
        attempt = {"server_v1": True, "schema": OBSERVED_SCHEMA, "doc": saved["doc"],
            "path": saved["path"], "name": row["filename"], "folder": row["folder_id"],
            "node": f"{saved['inode']}:server:{result.upload_id}", "file": Path(saved["file"]).name,
            "sha": saved["sha"], "size": saved["size"], "taken": saved["taken"], "binary": False,
            "tried": [], "namespace": key, "row": row, "time": marker[0], "agent": marker[1],
            **({"kind": "orphaned", "dest": "/orphaned_files"} if result.outcome == "orphaned" else {})}
        with sync.intents.lock:
            sync.intents.data[f"conflict-copy:{saved['inode']}"] = attempt
            saved = self.persist(key, {**saved, "server_upload": result.upload_id,
                                      "refused": result.reason or result.outcome})
        sync.sup.tree.documents[row["id"]] = rec
        if result.original is not None:
            original = document_snapshot(result.original, result.upload_id)
            sync.sup.tree.documents[original["id"]] = sync.rec_of(original)
        sync.save_model()
        if result.outcome == "orphaned":
            sync.show_recovered(attempt)
        return saved

    def can_settle(self):
        return "namespace_not_applied_v1" in self.sync.sup.helper_info.get("features", [])

    def answer_or_protect(self, items, document, error, kind, view):
        """answer(), and the records held with the answer's code when they
        did not end (a permitted wait, or before the bound)."""
        try:
            if self.answer(items, document, error, kind, view):
                return
        except (CLIError, OSError) as failure:
            error = failure
        for item in items:
            self.protect(item, error.error.get("code", "namespace_receipt_pending") if isinstance(error, CLIError)
                         else "namespace_receipt_pending")
        if document:
            self.protected.add(document)

    def answer(self, items, document, error, kind, view=None) -> bool:
        """Resolve every answer to a rename or delete after bounded waiting.
        ``kind``: "rename" (a file's), "unlink" (a
        file's, or a netted group's one deletion) or "folder".

        1. A definitive refusal of the first send (``definitive``), and a 404
           answering a delete (the file is gone either way): not applied,
           the drive's state shown. A file rename is marked refused first and
           settled once its edit, if any, is safe (settle_refused_rename).
        2. A permitted wait (``waiting``, an older helper): held with its
           notice.
        3. Anything else, a code nobody listed, a timeout, a 5xx, a missing
           receipt, a refusal answering a retry: unknown, replayed up to the
           bound (Sync.replayed_enough), then discarded with its notice.
        A rename of a file the drive has not confirmed (no document: its
        create still unknown, M5) has no drive name to restore and settles
        at once; its content ends by its create's own rules.
        True when the records ended or were marked to end; False: held."""
        sync = self.sync
        if waiting(error):
            return False
        saved = [sync.intents.data.get(f"namespace:{item['snapshot']}:{item['action_id']}") for item in items]
        if any(isinstance(record, dict) and (record.get("receipt") or record.get("ready_to_ack")) for record in saved):
            # The drive's receipt is saved: it happened; only the helper's
            # acknowledgement is pending, which is never discarded.
            return False
        if not self.can_settle():
            if definitive(error):
                sync.__dict__.setdefault("needs_update", []).extend(item["source"]["path"] for item in items)
            return False
        retry = getattr(error, "retry", False)
        code, status = ((error.error.get("code"), error.error.get("status")) if isinstance(error, CLIError)
                        else ("unknown", None))
        if definitive(error, retry) or (kind == "unlink" and code == "not_found" and status == 404):
            if kind == "rename" and isinstance(document, str):
                self.mark_refused(items, error, document)
                return False
            if kind == "folder":
                self.settle_folder(items[0], error, view)
            else:
                self.settle_not_applied(items, document, error)
            return True
        bound = ("discard",) + tuple(self.key(item) for item in items)
        if not sync.replayed_enough(bound):
            return False
        sync.forget_unknown(bound)
        unknown = CLIError("outcome_unknown", "the outcome could not be confirmed")
        if kind == "rename" and isinstance(document, str):
            self.mark_refused(items, error, document, discarded=str(code or "unknown"))
            if view is None:
                return False
            # Settled now when its content is safe, else held for it.
            for item in items:
                self.settle_refused_rename(item, sync.intents.data[f"namespace:{item['snapshot']}:{item['action_id']}"],
                                           view)
            return True
        if kind == "folder":
            self.settle_folder(items[0], unknown, view)
        else:
            self.settle_not_applied(items, document, unknown)
        self.note_discarded([("delete" if items[-1]["kind"] == "unlink" else "rename", items[0]["source"]["path"],
                              items[-1].get("mtime"))], code)
        return True

    def mark_refused(self, items, error, document=None, discarded=None):
        """Record, durably and before anything else, that the drive refused
        these renames for good (or that their outcome stayed unknown past
        the bound: ``discarded``, told on the first): they are settled as not
        applied once the file's own content is safe (Sync.rescue_held)."""
        sync = self.sync
        with sync.intents.lock:
            for index, item in enumerate(items):
                key = f"namespace:{item['snapshot']}:{item['action_id']}"
                saved = sync.intents.data.get(key)
                base = saved if isinstance(saved, dict) else {
                    "schema": SCHEMA, "drive": sync.sup.drive, "item": {**copy.deepcopy(item), "acknowledged": None}}
                code = error.error.get("code") if isinstance(error, CLIError) else None
                sync.intents.data[key] = {**base, "refused": "outcome_unknown" if discarded else code or "unknown",
                                          **({"document": document} if isinstance(document, str) else {}),
                                          **({"discarded": discarded} if discarded and index == 0 else {})}
            sync.intents.save()

    def settle_not_applied(self, items, document, error):
        """Removals or renames the drive definitively refused: settled as not
        applied, the drive's current entry shown again, and said once."""
        sync = self.sync
        features = sync.sup.helper_info.get("features", [])
        # An older helper refuses a not-applied rename onto an existing name
        # (no target feature): the older-helper wait, never a retry for ever.
        if "namespace_not_applied_v1" not in features or (
                "namespace_not_applied_target_v1" not in features
                and any(item["kind"] == "rename" and item.get("target") is not None for item in items)):
            raise CLIError(HELPER_UPGRADE_REQUIRED,
                           "Update the mount helper to finish this change; local data is kept")
        code = error.error.get("code") if isinstance(error, CLIError) else str(error)
        row = sync.document(document) if isinstance(document, str) else None
        rec = sync.rec_of(row) if row else None
        tree = sync.sup.tree
        if rec is not None:
            tree.documents[document] = rec
            sync.save_model()
            _, paths, _ = tree.layout()
            if document in paths:
                # Shown again where the drive has it (outbox: durable).
                sync.sup.tell([{"op": "file", "path": paths[document], "source": f"v:{document}:{rec['revision']}",
                                "document_revision": rec.get("document_revision"), "size": rec["size"],
                                "mtime": rec.get("mtime", 0)}])
        elif isinstance(document, str) and row is None and tree.documents.pop(document, None) is not None:
            sync.save_model()  # gone from the drive
        # A rename ends with the drive's names only: its new name here shows
        # what the drive has there (another file, or nothing), unless the
        # drive has this document there (the rename landed after all).
        _, paths, _ = tree.layout()
        names = []
        for item in items:
            if item["kind"] != "rename" or item["source"]["kind"] != "file" or not item.get("destination"):
                continue
            there = item["destination"]["path"]
            if not isinstance(document, str) or paths.get(document) == there:
                continue
            other = next((doc for doc, path in paths.items() if path == there), None)
            model = tree.documents.get(other) if other else None
            names.append({"op": "file", "path": there, "source": f"v:{other}:{model['revision']}",
                          "document_revision": model.get("document_revision"), "size": model["size"],
                          "mtime": model.get("mtime", 0)} if model else {"op": "gone", "path": there})
        for item in items:
            reply = sync.sup.helper_request("namespace_not_applied", {"proof": {
                "snapshot": item["snapshot"], "action_id": item["action_id"], "intent_hash": item["intent_hash"],
                "receipt": f"not-applied:{code}", "outcome": "not_applied"}})
            if not isinstance(reply, dict) or reply.get("ok") is not True:
                helper_refusal("namespace_not_applied", reply)
                raise CLIError("namespace_receipt_pending", "settling the refused change is pending; data is kept")
        if names:
            sync.sup.tell(names)
        with sync.intents.lock:
            for item in items:
                key = f"namespace:{item['snapshot']}:{item['action_id']}"
                base = sync.intents.data.get(key)
                base = base if isinstance(base, dict) else {
                    "schema": SCHEMA, "drive": sync.sup.drive, "item": {**copy.deepcopy(item), "acknowledged": None}}
                sync.intents.data[key] = {**base, "finished": True, "not_applied": code}
            sync.intents.save()
        if row is None and code == "not_found" and isinstance(document, str):
            # Renamed here while a teammate deleted it: said once.
            for item in items:
                if item["kind"] == "rename" and item.get("destination"):
                    save_note(sync, "not_applied", {"kind": "rename", "path": item["source"]["path"],
                                                    "to": item["destination"]["path"], "gone": True})
        if rec is not None and (code == "stale_version" or code in NAME_TAKEN_CODES):
            for item in items:
                save_note(sync, "not_applied", {"kind": item["kind"], "path": item["source"]["path"],
                                                **({"to": item["destination"]["path"]} if item.get("destination") else {}),
                                                **({"taken": True} if code in NAME_TAKEN_CODES else {})})

    def settle_folder(self, item, error, view):
        """C4: a folder rename or delete that ends without applying. The
        drive's state is read first (the folder's row and what it holds
        now); the helper settles the record as not applied (its not-applied
        settle takes any record kind); then the mount shows the folder where
        the drive has it, with its content, and the local name of a refused
        rename keeps only what was written here (new or edited files, which
        their own changes save by path: a folder the drive lacks is made)."""
        sync, tree = self.sync, self.sync.sup.tree
        fid = (item["source"].get("folder") or {}).get("id")
        if fid:
            sync.sup.counter.add("folder")
            try:
                row = sync.api("GET", f"/v1/drives/{sync.sup.drive}/folders/{fid}")[0]
            except CLIError as failure:
                if failure.error.get("code") not in {"not_found", "folder_not_found"}:
                    raise
                row = None
            if not isinstance(row, dict):
                sync.m.drop_folder(tree, fid)
            else:
                tree.folders[fid] = {"name": row.get("name"), "parent": tree.norm(row.get("parent_folder_id")),
                                     "version": row.get("version")}
                sync.m.list_into(type("Api", (), {"request": staticmethod(sync.api)}), sync.sup.drive, tree, fid,
                                 sync.sup.counter)
            sync.save_model()
        self.settle_not_applied([item], None, error)
        dirs, paths, _ = tree.layout()
        view = view or {"files": [], "dirs": []}
        changes = []
        if item["kind"] == "rename":
            top = item["destination"]["path"].rstrip("/")
            for f in view["files"]:
                source = parse_source(f.get("source", ""))
                if (f["path"].startswith(top + "/") and source and not f.get("dirty")
                        and paths.get(source[0]) != f["path"]):
                    changes.append({"op": "gone", "path": f["path"]})
            for directory in sorted((d for d in view["dirs"] if d["path"] == top or d["path"].startswith(top + "/")),
                                    key=lambda d: -d["path"].count("/")):
                if directory["path"] not in dirs.values():
                    changes.append({"op": "gone", "path": directory["path"]})
            kept = [f for f in view["files"] if f["path"].startswith(top + "/") and {"op": "gone", "path": f["path"]}
                    not in changes]
            if kept and top not in dirs.values():
                # Kept for what was written here: no longer the drive's
                # folder (the drive has it at its own name, below).
                changes.append({"op": "dir", "path": top, "folder": None})
        base = dirs.get(fid) if fid else None
        if base:
            changes += [{"op": "dir", "path": path, "folder": sync.m.folder_observation(folder, tree.folders[folder])}
                        for folder, path in sorted(dirs.items(), key=lambda kv: kv[1])
                        if (path == base or path.startswith(base + "/"))
                        and revision_token(tree.folders[folder].get("version"))]
            for doc, path in sorted(paths.items(), key=lambda kv: kv[1]):
                if path.startswith(base + "/"):
                    model = tree.documents[doc]
                    changes.append({"op": "file", "path": path, "source": f"v:{doc}:{model['revision']}",
                                    "document_revision": model.get("document_revision"), "size": model["size"],
                                    "mtime": model.get("mtime", 0)})
        if changes:
            sync.sup.tell(changes)
        code = error.error.get("code") if isinstance(error, CLIError) else None
        if code != "outcome_unknown" and (item["kind"] == "rename" or code not in {"not_found", "folder_not_found"}):
            save_note(sync, "not_applied", {"kind": item["kind"], "path": item["source"]["path"], "folder": True,
                                            **({"to": item["destination"]["path"]} if item.get("destination") else {}),
                                            **({"taken": True} if code in NAME_TAKEN_CODES else {}),
                                            **({"gone": True} if code in {"not_found", "folder_not_found"} else {})})

    def discard_unknown(self, items, document, error) -> bool:
        """A delete or rename whose outcome stays unknown (no receipt, a
        timeout, a server error) after the bounded replay (Sync.replayed_enough:
        RESCUE_AFTER tries and HELD_AFTER seconds) is discarded: settled as
        not applied, so the path shows the drive's state; told once in
        mounts, one supervisor log line without names or paths, and counted.
        Nothing is reported over the network. Before
        the bound, or for a definitive or waiting answer, False. The routing
        itself is answer(); this is its unknown branch for removals."""
        if definitive(error, getattr(error, "retry", False)) or waiting(error):
            return False
        try:
            return self.answer(items, document, error, "unlink")
        except (CLIError, OSError):
            return False

    def note_discarded(self, entries, code):
        """A discarded delete or rename (kind, path, queued since): told
        once in mounts, one supervisor log line without names or paths, and
        counted."""
        sync = self.sync
        helper = sync.sup.helper_info.get("version", "unknown")
        from ._version import __version__
        import sys

        for kind, path, mtime in entries:
            save_note(sync, "discarded", {"kind": kind, "path": path})
            queued = max(0, int(time.time() - mtime / 1000)) if type(mtime) is int and mtime > 0 else 0
            print(f"wd-mount discarded kind={kind} reason={code or 'unknown'} client={__version__} helper={helper} "
                  f"queued_s={queued}", file=sys.stderr, flush=True)
            try:
                sync.recovery.increment(f"discarded_actions.{kind}")
            except OSError:
                pass

    def landed_replace(self, item, saved, document) -> bool:
        """A rename onto an existing name (`mv a b`) whose
        reply was lost and whose retries kept failing. The helper refuses to
        settle such a rename as not applied while its file is still here, so
        it stayed held for ever and refused unmount. When the drive shows the
        document under the requested name and folder, the rename landed: it
        is acknowledged as committed (True). Otherwise False."""
        sync, body = self.sync, saved.get("body") or {}
        if not isinstance(document, str) or not isinstance(body.get("filename"), str):
            return False
        try:
            row = sync.document(document)
        except (CLIError, OSError):
            return False
        if (not isinstance(row, dict) or row.get("filename") != body["filename"]
                or sync.sup.tree.norm(row.get("folder_id")) != sync.sup.tree.norm(body.get("folder_id"))):
            return False
        rec = sync.rec_of(row)
        if rec is None:
            return False
        tree = sync.sup.tree
        tree.documents[document] = rec
        displaced = (body.get("replace") or {}).get("document_id")
        if isinstance(displaced, str) and displaced != document:
            tree.documents.pop(displaced, None)
        sync.save_model()
        receipt = f"observed:{document}:{rec['revision']}"
        reply = sync.sup.acknowledge_namespace(item["snapshot"], item["action_id"], item["intent_hash"], receipt)
        if not isinstance(reply, dict) or reply.get("ok") is not True:
            raise CLIError("namespace_receipt_pending", "the rename acknowledgement is pending; recovery records are kept")
        key = f"namespace:{item['snapshot']}:{item['action_id']}"
        with sync.intents.lock:
            self.persist(key, {**saved, "finished": True, "receipt": receipt})
        return True

    def settle_refused_rename(self, item, saved, view):
        """A rename the drive refused: once the file holds nothing the drive
        lacks (its edit, if any, saved as a copy first), it is settled as not
        applied and the drive's name is shown again."""
        sync = self.sync
        current = next((f for f in view["files"] if f["id"] == item["source"]["id"]), None)
        if current is not None and current.get("dirty"):
            # Content first: held until Sync.rescue_held has saved it.
            self.protect(item, "stale_version")
            return
        if not self.can_settle():
            # An older helper cannot settle it: held as before.
            self.protect(item, saved["refused"])
            return
        document = saved.get("document") or parse_source(item["source"]["source"])[0]
        # Any refusal, including a 409 answering a retry: the drive's
        # state decides whether a rename onto a name landed.
        if item.get("target") is not None and self.landed_replace(item, saved, document):
            return
        self.settle_not_applied([item], document, CLIError(saved["refused"], "refused", status=412))
        if current is not None and parse_source(current["source"]) and parse_source(current["source"])[0] == document:
            # Still this document under the new name: the name goes, the
            # drive's (shown again above) stays.
            _, paths, _ = sync.sup.tree.layout()
            if paths.get(document) != current["path"] and current["path"] != item["destination"]["path"]:
                # (The destination itself was shown as the drive has it.)
                sync.sup.tell([{"op": "gone", "path": current["path"]}])
        elif current is not None and parse_source(current["source"]):
            # Bound to the copy its edit was saved as: shown where the drive
            # has that copy (the name here shows the drive's file, above).
            held = parse_source(current["source"])[0]
            _, paths, _ = sync.sup.tree.layout()
            model = sync.sup.tree.documents.get(held)
            if model is not None and paths.get(held) not in {None, current["path"]}:
                sync.sup.tell([{"op": "file", "path": paths[held], "source": f"v:{held}:{model['revision']}",
                                "document_revision": model.get("document_revision"), "size": model["size"],
                                "mtime": model.get("mtime", 0)}])
        if saved.get("discarded"):
            self.note_discarded([("rename", item["source"]["path"], item.get("mtime"))], saved["discarded"])

    def finish_refused(self, records, view, done):
        """Editor saves the drive refused for good, saved as conflict copies
        and then settled; the action ids this pass must not touch again."""
        sync = self.sync
        by_id = {entry["action_id"]: entry for entry in records}
        live = {f["id"]: f for f in view["files"]}
        handled = set()
        for key, saved in list(sync.intents.data.items()):
            if (not key.startswith("namespace:") or not isinstance(saved, dict) or saved.get("replacement") is not True
                    or saved.get("finished") is True or not saved.get("refused") or saved.get("receipt")):
                continue
            members = [*saved.get("created_renames", []), *saved.get("items", [])]
            ids = sorted({member["action_id"] for member in members})
            handled.update(ids)
            if self.resting([by_id.get(member["action_id"]) or member for member in members]):
                continue
            # The helper settled these records and pruned them (none
            # listed; a settle of a pruned id answers ok) while this record
            # stayed unfinished. Once the copy has its row, the rescue below
            # replays with the saved records and finishes as usual.
            attempt = sync.intents.data.get(f"conflict-copy:{saved.get('inode')}")
            retired = (bool(members) and all(by_id.get(member["action_id"]) is None for member in members)
                       and isinstance(attempt, dict) and attempt.get("namespace") == key
                       and isinstance(attempt.get("row"), dict))
            try:
                if (saved.get("schema") != SCHEMA or saved.get("drive") != sync.sup.drive or not members
                        or (not retired and any(by_id.get(member["action_id"]) is None
                                                or {**by_id[member["action_id"]], "acknowledged": None} != member
                                                for member in members))):
                    raise invalid()
                listed = {member["action_id"]: member for member in members} if retired else by_id
                self.rescue_refused(key, saved, ids, live, view, done,
                                    [listed[action_id] for action_id in ids])
                for member in members:
                    for entry in (member["source"], member.get("target"), member.get("destination")):
                        if entry:
                            self.blocked_paths.add(entry["path"])
            except (CLIError, OSError, Pending) as error:
                code = (error.error.get("code", "conflict_copy_pending") if isinstance(error, CLIError)
                        else "conflict_copy_pending")
                print(f"wd-mount refused save held code={code} kind={type(error).__name__} retired={retired} "
                      f"listed={sum(by_id.get(m['action_id']) is not None for m in members)}/{len(members)}",
                      file=sys.stderr, flush=True)
                for member in members:
                    self.protect(by_id.get(member["action_id"]) or member, code)
        return handled

    def rescue_refused(self, key, saved, ids, live, view, done, items=()):
        sync = self.sync
        # A removal then a new file at the path (Git's rewrite) has no rename
        # tying the new file to the removal: once the file is the copy, the
        # removal settles as not applied (the drive's file is shown there).
        rewrite = not any(item["kind"] == "rename" for item in items)
        if ("namespace_conflict_rescue_v1" not in sync.sup.helper_info.get("features", [])
                or (rewrite and not self.can_settle())):
            raise CLIError(HELPER_UPGRADE_REQUIRED,
                           "Update the mount helper to save this editor save as a conflict copy; local changes are kept")
        inode, doc = saved["inode"], saved["doc"]
        ckey = f"conflict-copy:{inode}"
        attempt = sync.intents.data.get(ckey)
        if attempt is None:
            shown = {f["path"] for f in view["files"]} | {d["path"] for d in view["dirs"]}
            attempt = sync.plan_frozen_copy(key, saved, shown)
        elif not sync.copy_attempt_ok(attempt) or attempt.get("namespace") != key:
            raise invalid()
        c = {"doc": doc, "name": attempt["name"], "path": attempt["path"], "binary": attempt["binary"]}
        if "row" not in attempt:
            attempt = sync.send_copy({"id": inode}, ckey, attempt, c)
            done["uploaded"] += 1
        row = attempt["row"]
        crec = sync.rec_of(row)
        if crec is None:
            raise CLIError("upload_failed", "the conflict copy has no original")
        if sync.sup.tree.documents.get(row["id"]) is None:
            sync.sup.tree.documents[row["id"]] = crec
            sync.save_model()
        copy_source = f"v:{row['id']}:{crec['revision']}"
        current = live.get(inode)
        if attempt.get("kind") in TERMINAL_KINDS and (current is not None or all(item.get("acknowledged")
                                                                                  for item in items)):
            self.end_orphaned_save(key, saved, ids, items, attempt, current, rewrite, done)
            return
        if current is None:
            # The save's file was removed here after the save: its bytes are
            # the conflict copy (receipt saved), so the save ends there. Its
            # records settle as not applied: the drive's file shows where the
            # drive has it. An older helper keeps them with its notice.
            # (settle_not_applied saves the record finished, as not applied:
            # history retires its records with that outcome.)
            self.settle_not_applied(items, doc, CLIError("conflict_copy", "saved as a conflict copy"))
            sync.drop_copy_attempt(inode)
            done["rescued"] = done.get("rescued", 0) + 1
            return
        if (parse_source(current["source"]) or (None,))[0] != row["id"]:
            # Written again since the save was frozen: those bytes replace
            # the same copy first, so the release covers the newest ones.
            attempt = sync.refresh_copy(current, ckey, attempt, done)
            row = attempt["row"]
            crec = sync.rec_of(row)
            copy_source = f"v:{row['id']}:{crec['revision']}"
            # Release only now that the copy's receipt is durable: the save's
            # file becomes the copy, its path shows the drive's version.
            if current["path"] == attempt["path"]:
                model = sync.sup.tree.documents.get(doc)
                if model is not None and revision_token(model.get("document_revision")):
                    sync.sup.tell_helper({
                        "event": "conflicted", "file": inode, "generation": attempt["taken"]["gen"],
                        "path": attempt["path"], "copy": attempt["name"], "source": copy_source,
                        "size": crec["size"], "document_revision": crec["document_revision"],
                        "drive_source": f"v:{doc}:{model['revision']}",
                        "drive_document_revision": model["document_revision"], "drive_size": model["size"]})
                else:
                    sync.sup.tell_helper({"event": "committed", "file": inode, "generation": attempt["taken"]["gen"],
                                          "source": copy_source, "document_revision": crec["document_revision"],
                                          "size": crec["size"]})
            raise Pending("conflict-copy")
        receipt = f"conflict-copy:{row.get('mount_operation') or row['id']}"[:256]
        if rewrite:
            # The file is the copy now: the removal settles as not applied.
            self.settle_not_applied(items, doc, CLIError("conflict_copy", "saved as a conflict copy"))
        else:
            reply = sync.sup.helper_request("namespace_rescue", {"proof": {
                "snapshot": saved["item"]["snapshot"], "actions": ids, "inode": inode,
                "source": current["source"], "document_revision": current["document_revision"], "receipt": receipt}})
            if not isinstance(reply, dict) or reply.get("ok") is not True:
                helper_refusal("namespace_rescue", reply)
                raise CLIError("namespace_receipt_pending", "the conflict copy is saved; settling its records is pending")
            with sync.intents.lock:
                self.persist(key, {**sync.intents.data[key], "finished": True, "rescued": receipt})
        model = sync.sup.tree.documents.get(doc)
        sync.record_conflict({"id": inode, "path": attempt["path"]},
                             parent_of(attempt["path"]).rstrip("/") + "/" + attempt["name"], doc, None,
                             model["revision"] if model else None, attempt["binary"])
        sync.drop_copy_attempt(inode)
        done["rescued"] = done.get("rescued", 0) + 1

    def end_orphaned_save(self, key, saved, ids, items, attempt, current, rewrite, done):
        """The copy's folder could not be made (Sync.folder_refused), so the
        save's bytes landed as an orphaned file under ``orphaned_files``
        (told once and counted when its receipt was saved). The save's file
        is bound to that file, its records settle as for a copy beside it,
        then its name shows the drive's state: the drive's file there, or
        nothing (under a ``discard-new:`` record, as a new file's potential
        duplicate ends). Each step is replayed after a crash; the record is
        finished last."""
        sync = self.sync
        inode, doc = saved["inode"], saved["doc"]
        row = attempt["row"]
        crec = sync.rec_of(row)
        copy_source = f"v:{row['id']}:{crec['revision']}"
        receipt = f"conflict-copy:{row.get('mount_operation') or row['id']}"[:256]
        if not all(item.get("acknowledged") for item in items):
            if current["source"] != copy_source or current.get("dirty"):
                # Written again since: those bytes replace the same file
                # first. Then the save's file is bound to it.
                attempt = sync.refresh_copy(current, f"conflict-copy:{inode}", attempt, done)
                row = attempt["row"]
                crec = sync.rec_of(row)
                copy_source = f"v:{row['id']}:{crec['revision']}"
                sync.sup.tell_helper({"event": "committed", "file": inode, "generation": attempt["taken"]["gen"],
                                      "source": copy_source, "document_revision": crec["document_revision"],
                                      "size": crec["size"]})
                raise Pending("conflict-copy")
            if rewrite:
                self.settle_not_applied(items, doc, CLIError("conflict_copy", "saved as an orphaned file"))
            else:
                reply = sync.sup.helper_request("namespace_rescue", {"proof": {
                    "snapshot": saved["item"]["snapshot"], "actions": ids, "inode": inode,
                    "source": current["source"], "document_revision": current["document_revision"],
                    "receipt": receipt}})
                if not isinstance(reply, dict) or reply.get("ok") is not True:
                    raise CLIError("namespace_receipt_pending",
                                   "the orphaned file is saved; settling its records is pending")
        if current is not None:
            model = sync.sup.tree.documents.get(doc)
            _, paths, _ = sync.sup.tree.layout()
            if model is not None and paths.get(doc) == attempt["path"]:
                # The drive's file at the name (outbox: durable).
                sync.sup.tell([{"op": "file", "path": attempt["path"], "source": f"v:{doc}:{model['revision']}",
                                "document_revision": model.get("document_revision"), "size": model["size"],
                                "mtime": model.get("mtime", 0)}])
            else:
                with sync.intents.lock:
                    sync.intents.data[f"discard-new:{inode}"] = {
                        "schema": OBSERVED_SCHEMA, "doc": row["id"], "path": attempt["path"],
                        "gen": attempt["taken"]["gen"], "source": copy_source,
                        "document_revision": crec.get("document_revision"), "size": crec["size"]}
                    sync.intents.save()
                sync.drive_discard_new(inode, sync.intents.data[f"discard-new:{inode}"], bind=False)
        with sync.intents.lock:
            self.persist(key, {**sync.intents.data[key], "finished": True,
                               **({} if rewrite else {"rescued": receipt})})
        sync.drop_copy_attempt(inode)
        done["rescued"] = done.get("rescued", 0) + 1

    def observed_rename(self, item, view, *, allow_same_path=False):
        """A file with the original byte identity may move with its draft.

        Dirty bytes remain in their layer while the metadata receipt advances
        only the document revision. Content sync follows the durable alias.
        Replacements and ambiguous chains retain their original records.
        """
        source, destination = item["source"], item.get("destination")
        if (source["kind"] != "file"
                or item.get("target") is not None or not destination
                or not parse_source(source.get("source", ""))
                or not revision_token(source.get("document_revision"))):
            return False
        name = destination.get("name")
        if (not isinstance(name, str) or not name or name != name.strip()
                or len(name.encode()) > 255 or re.search(r"[/\\\x00-\x1f\x7f]", name)
                or name in {".", ".."}
                or destination["path"].rsplit("/", 1)[-1] != name
                or (source["path"] == destination["path"] and not allow_same_path)):
            return False
        matches = [f for f in view["files"] if f["id"] == source["id"]]
        if len(matches) != 1:
            return False
        current = matches[0]
        dirty, original_dirty = current.get("dirty"), source.get("dirty")
        if dirty is not None and (dirty.get("base") != source["source"]
                or (original_dirty and dirty.get("generation", -1) < original_dirty["generation"])):
            return False
        if original_dirty is not None and dirty is None:
            return False
        saved = self.sync.intents.data.get(f"namespace:{item['snapshot']}:{item['action_id']}") or {}
        return (current["path"] == destination["path"]
                and current["source"] == source["source"] and current["size"] == source["size"]
                and revision_token(current.get("document_revision")) is not None
                and current.get("document_revision") in
                {source["document_revision"], saved.get("accepted_revision")})

    def rename(self, item, original, done, view, acknowledge=True, *, created=None, chain=None,
               successor_revision=None):
        sync = self.sync
        document, content_revision = original
        if created is None:
            key, proof = self.proof(item)
        else:
            key = f"namespace:{item['snapshot']}:{item['action_id']}"
            proof = {"schema": SCHEMA, "drive": sync.sup.drive, "item": copy.deepcopy(item),
                     "document": document, "revision": created["document_revision"], "created": copy.deepcopy(created)}
        proof.update(key=key_for("namespace-rename", sync.sup.drive, item["snapshot"],
                                 item["action_id"], item["intent_hash"]),
                     body={"filename": item["destination"]["name"]})
        if chain is not None:
            proof.update(adopted_chain=True, chain=[member["action_id"] for member in chain],
                         items=[{**copy.deepcopy(member), "acknowledged": None} for member in chain])
        if successor_revision is not None:
            proof.update(adopted_successor=True, revision=successor_revision)
        if item["destination"]["parent"] != item["source"]["parent"]:
            prior = sync.intents.data.get(key) if chain is not None or successor_revision is not None else None
            if isinstance(prior, dict) and prior.get("sent") is True:
                body = prior.get("body")
                if (not isinstance(body, dict) or set(body) != {"filename", "folder_id"}
                        or body["filename"] != item["destination"]["name"]
                        or (body["folder_id"] is not None and not isinstance(body["folder_id"], str))):
                    raise invalid()
                proof["body"]["folder_id"] = body["folder_id"]
            else:
                proof["body"]["folder_id"] = self.destination_folder(item, view)
        target = item.get("target")
        if target is not None:
            proof["body"].update(folder_id=self.destination_folder(item, view),
                                 replace={"document_id": parse_source(target["source"])[0],
                                          "expected_revision": target["document_revision"]})
        with sync.intents.lock:
            saved = sync.intents.data.get(key)
            if saved is not None and any(saved.get(field) != value for field, value in proof.items()):
                raise invalid()
            # the saved request is its durable sent mark, written before
            # the first send; an answer to a later send answers a retry.
            retry = saved is not None
            saved = self.persist(key, {**(saved if saved is not None else proof), "sent": True})
        if "receipt" not in saved:
            sync.sup.counter.add("move")
            try:
                result, _ = sync.api("PATCH", f"/v1/drives/{sync.sup.drive}/documents/{document}",
                                     proof["body"], headers={"If-Match": f'"document:{proof["revision"]}"'},
                                     key=proof["key"])
            except CLIError as error:
                raise sent_mark(error, retry)
            receipt = result.get("operation_id") if isinstance(result, dict) else None
            rows = result.get("documents", []) if isinstance(result, dict) else []
            revision = (revision_token(rows[0].get("revision"))
                        if isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict)
                        and rows[0].get("id") == document else None)
            if (not isinstance(receipt, str) or not receipt or len(receipt) > 256
                    or revision is None or int(revision) <= int(proof["revision"])):
                raise CLIError("namespace_receipt_pending", "the rename receipt is unavailable; recovery records are kept")
            with sync.intents.lock:
                saved = self.persist(key, {**saved, "receipt": receipt, "accepted_revision": revision})
        revision, receipt = saved.get("accepted_revision"), saved.get("receipt")
        if (not revision_token(revision) or int(revision) <= int(proof["revision"])
                or not isinstance(receipt, str) or not receipt or len(receipt) > 256):
            raise invalid()
        # The exact accepted response proves this metadata transition. Preserve
        # the alias before ACK so a later edit keeps its original content base.
        sync.record_transition(document, proof["revision"], revision, content_revision,
                               content_revision, created["size"] if created is not None else item["source"]["size"], receipt)
        model = sync.sup.tree.documents.get(document)
        # Never roll a later remote edit or rename back to this receipt.
        # Re-persist even when the previous save changed memory before failing.
        if model and model.get("document_revision") in {proof["revision"], revision}:
            model.update(filename=proof["body"]["filename"], document_revision=revision,
                         **({"folder": sync.sup.tree.norm(proof["body"]["folder_id"])} if "folder_id" in proof["body"] else {}))
            sync.save_model()
        elif chain is not None or successor_revision is not None:
            current_revision = revision_token(model.get("document_revision")) if model else None
            if not current_revision or int(current_revision) < int(revision):
                raise CLIError("namespace_commit_reconciliation_required", "The move receipt is saved; the current drive state is unavailable")
            _, paths, _ = sync.sup.tree.layout()
            bindings = [file for file in view["files"] if file["id"] == item["source"]["id"]
                        or (parse_source(file.get("source", "")) or (None,))[0] == document]
            if (len(bindings) != 1 or bindings[0]["path"] != paths.get(document)
                    or bindings[0].get("document_revision") != current_revision
                    or parse_source(bindings[0].get("source", "")) != (document, model["revision"])):
                # Keep the exact actions pending. Dropping their protection
                # could turn this stale local name into an inferred new move.
                raise CLIError("namespace_commit_reconciliation_required", "The move receipt is saved; waiting for the newer drive path")
        if target is not None:
            displaced = proof["body"]["replace"]
            target_model = sync.sup.tree.documents.get(displaced["document_id"])
            if target_model and target_model.get("document_revision") == displaced["expected_revision"]:
                sync.sup.tree.documents.pop(displaced["document_id"], None)
            sync.save_model()
        with sync.intents.lock:
            saved = self.persist(key, {**saved, "ready_to_ack": True})
        if not acknowledge:
            return receipt
        reply = sync.sup.acknowledge_namespace(item["snapshot"], item["action_id"], item["intent_hash"], receipt)
        if not isinstance(reply, dict) or reply.get("ok") is not True:
            raise CLIError("namespace_receipt_pending", "the rename acknowledgement is pending; recovery records are kept")
        with sync.intents.lock:
            self.persist(key, {**saved, "finished": True})
        done["moved"] = done.get("moved", 0) + 1

    def observed_replacement(self, item, view):
        """Prove both original file identities before one atomic move."""
        source, target = item["source"], item.get("target")
        if (not target or target["kind"] != "file" or target.get("dirty") is not None
                or not parse_source(target.get("source", ""))
                or not revision_token(target.get("document_revision"))
                or target["id"] == source["id"]
                or not self.observed_rename({**item, "target": None}, view)):
            return False
        document = parse_source(source["source"])[0]
        displaced = parse_source(target["source"])[0]
        destination = item["destination"]
        saved = self.sync.intents.data.get(f"namespace:{item['snapshot']}:{item['action_id']}") or {}
        replay = (saved.get("item") == item and isinstance(saved.get("body"), dict)
                  and saved["body"].get("replace") == {"document_id": displaced,
                                                       "expected_revision": target["document_revision"]})
        return (displaced != document
                and all(target[field] == destination[field] for field in ("parent", "name", "path"))
                # A later restored target does not invalidate exact replay,
                # including an accepted operation whose response was lost.
                # rename() still validates the persisted request and receipt.
                and (replay or not any(file["id"] == target["id"]
                            or (parse_source(file.get("source", "")) or (None,))[0] == displaced
                            for file in view["files"])))

    def destination_folder(self, item, view):
        destination = item["destination"]
        if destination["parent"] == 1:
            return self.sync.sup.tree.api_folder(None)
        parent = next((d for d in view["dirs"] if d["id"] == destination["parent"]), None)
        if parent is None:
            raise invalid()
        folder = parent.get("folder")
        if isinstance(folder, dict) and folder.get("id") in self.sync.sup.tree.folders:
            return folder["id"]
        mapped = self.sync.dirmap.data.get(str(parent["id"]))
        if mapped in self.sync.sup.tree.folders:
            return mapped
        if parent.get("local") is True and parent.get("folder") is None:
            fid = self.sync.folder_for(parent["path"])
            self.sync.map_dir(str(parent["id"]), fid)
            self.sync.bind_folder(parent, fid)
            return fid
        raise CLIError("folder_namespace_observation_unavailable", "The destination folder needs its original observation; local changes are kept")

    def folder(self, item, records, view, done):
        sync, source = self.sync, item["source"]
        folder = source.get("folder")
        if item.get("target") is not None:
            raise CLIError("namespace_original_observation_unavailable", "The replaced folder is kept for recovery")
        key = f"namespace:{item['snapshot']}:{item['action_id']}"
        if folder is None:
            # A wholly local directory can be published at its final name.
            # A previously mapped directory has a remote effect to reconcile.
            created = any(name.startswith("dir-created:") and isinstance(value, dict)
                          and value.get("path") == source["path"]
                          for name, value in sync.intents.data.items())
            # one made on the drive at this rename's destination (a
            # folder moved into it was settled first) is already there.
            mapped = sync.dirmap.data.get(str(source["id"]))
            at_final = (mapped is not None and item["kind"] == "rename"
                        and sync.sup.tree.layout()[0].get(mapped) == (item.get("destination") or {}).get("path"))
            if source.get("local") is not True or (mapped is not None and not at_final) or created:
                raise CLIError("namespace_original_observation_unavailable", "The folder needs its original observation; local changes are kept")
            receipt = key_for("namespace-local-folder", item["snapshot"], item["action_id"], item["intent_hash"])
            reply = sync.sup.acknowledge_namespace(item["snapshot"], item["action_id"], item["intent_hash"], receipt, "local_only")
            if not isinstance(reply, dict) or reply.get("ok") is not True:
                raise invalid()
            return
        fid, version = folder["id"], folder["version"]
        prior = sync.intents.data.get(key)
        # A later local action may have been recorded before the earlier
        # receipt reached the helper. Only our exact preceding transition
        # at this original path can advance its observed version.
        previous = [value for name, value in sync.intents.data.items()
                    if name.startswith("namespace:") and isinstance(value, dict)
                    and value.get("folder") == fid and value.get("receipt")
                    and value.get("item", {}).get("snapshot") == item["snapshot"]
                    and value["item"]["action_id"] < item["action_id"]
                    and (value["item"].get("destination") or {}).get("path") == source["path"]]
        if previous:
            latest = max(previous, key=lambda value: value["item"]["action_id"])
            if latest["item"]["source"].get("folder") == folder:
                version = latest["accepted_revision"]
        proof = {"schema": SCHEMA, "drive": sync.sup.drive, "item": copy.deepcopy(item),
                 "folder": fid, "revision": version,
                 "key": key_for("namespace-folder", sync.sup.drive, item["snapshot"], item["action_id"], item["intent_hash"])}
        if item["kind"] == "rename":
            destination = item["destination"]
            if not self.sync.m.valid_name(destination["name"]):
                raise invalid()
            current = next((d for d in view["dirs"] if d["id"] == source["id"]), None)
            later = [entry for entry in records if entry["action_id"] > item["action_id"]
                     and entry["source"]["id"] == source["id"]]
            final_path = (later[-1].get("destination") or {}).get("path") if later else destination["path"]
            # a folder moved into a new local folder that was then
            # renamed (`mkdir out; mv libs out/; mv out target`) ends under
            # that folder's final name: one move into the folder now there.
            for entry in sorted(records, key=lambda entry: entry["action_id"]):
                if (entry["action_id"] > item["action_id"] and entry["kind"] == "rename"
                        and entry["source"]["kind"] == "dir" and entry["source"]["id"] != source["id"]
                        and entry.get("destination") and isinstance(final_path, str)):
                    top = entry["source"]["path"].rstrip("/")
                    if final_path.startswith(top + "/"):
                        final_path = entry["destination"]["path"].rstrip("/") + final_path[len(top):]
            if not later and current is not None and current["path"] != final_path:
                # The same, when that rename's record is gone: the folder is
                # where it was moved, under the folder it was moved into.
                parent = next((d for d in view["dirs"] if d["id"] == destination["parent"]), None)
                parent_path = "" if destination["parent"] == 1 else (parent or {}).get("path")
                if isinstance(parent_path, str) and current["path"] == f"{parent_path.rstrip('/')}/{destination['name']}":
                    final_path = current["path"]
            if not later and (current is None or current["path"] != final_path):
                raise invalid()
            if current and current.get("folder") and current["folder"]["id"] != fid:
                raise invalid()
            proof["body"] = {"name": destination["name"], "parent_folder_id": self.destination_folder(item, view)}
        elif any(d["id"] == source["id"] for d in view["dirs"]):
            raise invalid()
        elif prior is None and any(other is not item and other.get("acknowledged") is None
                                   and other["source"]["path"].startswith(source["path"].rstrip("/") + "/")
                                   for other in records):
            # Its files' removals are pending or held: the drive would refuse.
            raise CLIError("folder_not_empty", "The folder still holds files on the drive; it is removed after them")
        if prior is not None:
            # Persisted requests remain exact even when other receipts advance.
            for field in ("schema", "drive", "item", "folder", "key"):
                if prior.get(field) != proof[field]:
                    raise invalid()
            proof = {field: value for field, value in prior.items() if field not in {"receipt", "accepted_revision"}}
        with sync.intents.lock:
            # the saved request is its durable sent mark.
            saved = self.persist(key, {**(prior if prior is not None else proof), "sent": True})
        if "receipt" not in saved:
            method = "PATCH" if item["kind"] == "rename" else "DELETE"
            sync.sup.counter.add("folder_move" if method == "PATCH" else "folder_delete")
            try:
                _, headers = sync.api(method, f"/v1/drives/{sync.sup.drive}/folders/{fid}",
                                      **({"body": proof["body"]} if method == "PATCH" else {}),
                                      headers={"If-Match": f'"{proof["revision"]}"'}, key=proof["key"])
            except CLIError as error:
                raise sent_mark(error, prior is not None)
            headers = {name.lower(): value for name, value in headers.items()}
            receipt = headers.get("x-operation-id")
            accepted = revision_token(headers.get("x-committed-folder-version"))
            if not isinstance(receipt, str) or not receipt or len(receipt) > 256 or not accepted or int(accepted) <= int(proof["revision"]):
                raise CLIError("namespace_receipt_pending", "The folder receipt is unavailable; recovery records are kept")
            with sync.intents.lock:
                saved = self.persist(key, {**saved, "receipt": receipt, "accepted_revision": accepted})
        accepted, receipt = saved["accepted_revision"], saved["receipt"]
        model = sync.sup.tree.folders.get(fid)
        if model and revision_token(model.get("version")) in {proof["revision"], accepted}:
            if item["kind"] == "rename":
                model.update(name=proof["body"]["name"], parent=sync.sup.tree.norm(proof["body"]["parent_folder_id"]), version=accepted)
            else:
                sync.sup.tree.folders.pop(fid, None)
            sync.save_model()
        elif item["kind"] == "unlink" and model is None:
            sync.save_model()
        if item["kind"] == "rename":
            current = next((d for d in view["dirs"] if d["id"] == source["id"]), None)
            if current:
                reply = sync.sup.helper_request("folder_observe", {"snapshot": item["snapshot"], "id": source["id"],
                    "path": current["path"], "prior": {"id": fid, "version": proof["revision"]}, "folder": {"id": fid, "version": accepted}})
                if not isinstance(reply, dict) or reply.get("ok") is not True:
                    raise CLIError("namespace_receipt_pending", "The folder receipt is waiting for the helper; recovery records are kept")
        with sync.intents.lock:
            saved = self.persist(key, {**saved, "ready_to_ack": True})
        reply = sync.sup.acknowledge_namespace(item["snapshot"], item["action_id"], item["intent_hash"], receipt)
        if not isinstance(reply, dict) or reply.get("ok") is not True:
            raise CLIError("namespace_receipt_pending", "The folder acknowledgement is pending; recovery records are kept")
        with sync.intents.lock:
            self.persist(key, {**saved, "finished": True})
        done["moved" if item["kind"] == "rename" else "deleted"] = done.get("moved" if item["kind"] == "rename" else "deleted", 0) + 1

    def proof(self, item):
        sync = self.sync
        key = f"namespace:{item['snapshot']}:{item['action_id']}"
        request_key = key_for("namespace-delete", sync.sup.drive, item["snapshot"], item["action_id"], item["intent_hash"])
        # For a removal, this machine's own accepted commits since the
        # observation advance the base; another writer's revision never does.
        # A saved request keeps the base it was first sent with.
        document = parse_source(item["source"]["source"])[0]
        revision = item["source"]["document_revision"]
        saved = sync.intents.data.get(key)
        if isinstance(saved, dict) and saved.get("item") == item and revision_token(saved.get("revision")):
            revision = saved["revision"]
        elif item["kind"] == "unlink":
            revision = sync.resolve_document(document, revision)
        return key, {"schema": SCHEMA, "drive": sync.sup.drive, "item": copy.deepcopy(item), "key": request_key,
                     "document": document, "revision": revision}

    def recorded(self, item):
        key, proof = self.proof(item)
        saved = self.sync.intents.data.get(key)
        return isinstance(saved, dict) and all(saved.get(field) == value for field, value in proof.items())

    def persist(self, key, value):
        """Publish the ledger before exposing the new proof to another pass."""
        ledger = self.sync.intents
        self._sent = None
        previous = ledger.data.get(key)
        ledger.data[key] = copy.deepcopy(value)
        try:
            ledger.save()
        except Exception:
            if previous is None:
                ledger.data.pop(key, None)
            else:
                ledger.data[key] = previous
            raise
        return ledger.data[key]

    def unlink(self, item, document, done):
        sync = self.sync
        dirty = item["source"].get("dirty") is not None
        if dirty and "namespace_dirty_actions_v1" not in sync.sup.helper_info.get("features", []):
            raise CLIError("namespace_draft_recovery_required", "Update the mount helper to delete this file while keeping its local recovery copy")
        key, proof = self.proof(item)
        with sync.intents.lock:
            saved = sync.intents.data.get(key)
            retry = saved is not None
            if saved is None:
                # the durable sent mark, before the first send.
                saved = self.persist(key, {**proof, "sent": True})
            elif any(saved.get(field) != value for field, value in proof.items()):
                raise invalid()
            else:
                # Visibility after rename does not prove the directory sync
                # succeeded in the previous process. Publish the exact saved
                # proof/receipt durably before replaying or acknowledging it.
                saved = self.persist(key, saved)
        receipt = saved.get("receipt")
        if receipt is None:
            # The exact DELETE replay is its immutable receipt. A later 404
            # or a current-head lookup cannot prove this action committed.
            sync.sup.counter.add("delete")
            try:
                result, _ = sync.api("DELETE", f"/v1/drives/{sync.sup.drive}/documents/{document}",
                                     headers={"If-Match": f'"{proof["revision"]}"'}, key=proof["key"])
            except CLIError as error:
                raise sent_mark(error, retry)
            receipt = result.get("operation_id") if isinstance(result, dict) else None
            if not isinstance(receipt, str) or not receipt or len(receipt) > 256:
                raise CLIError("namespace_receipt_pending", "the deletion receipt is unavailable; recovery records are kept")
            with sync.intents.lock:
                saved = self.persist(key, {**saved, "receipt": receipt})
        model = sync.sup.tree.documents.get(document)
        if model is not None and model.get("document_revision") == proof["revision"]:
            sync.sup.tree.documents.pop(document, None)
        sync.save_model()
        with sync.intents.lock:
            saved = self.persist(key, {**saved, "ready_to_ack": True})
        if dirty:
            reply = sync.sup.helper_request("namespace_delete_observe", {"proof": {
                "snapshot": item["snapshot"], "action_id": item["action_id"], "intent_hash": item["intent_hash"],
                "receipt": receipt, "outcome": "committed"}})
        else:
            reply = sync.sup.acknowledge_namespace(item["snapshot"], item["action_id"], item["intent_hash"], receipt)
        if not isinstance(reply, dict) or reply.get("ok") is not True:
            raise CLIError("namespace_receipt_pending", "the deletion acknowledgement is pending; recovery records are kept")
        with sync.intents.lock:
            self.persist(key, {**saved, "finished": True})
        done["deleted"] += 1
        # Keep the exact request and receipt even after helper acknowledgement.
        # A future checkpoint can retire both ledgers together with proof.
