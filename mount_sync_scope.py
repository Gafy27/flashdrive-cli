"""Keep Git namespaces out of ordinary sync, including retained recovery work.

The scope record is saved in the same envelope as the ordinary remote outbox.
Held feed batches are never treated as helper acknowledgements or discarded.
"""

from __future__ import annotations

import copy
import hashlib
import json
import uuid
from pathlib import PurePosixPath

from .errors import CLIError

SCHEMA = "flashdrive-mount-git-sync-scope.v1"
MAX_STATE_BYTES = 8 * 1024 * 1024
MAX_HELD_EVENTS = 4096


def unavailable():
    return CLIError("git_admission_unavailable", "Git scope recovery is unavailable; local changes are kept")


def canonical(path):
    return (isinstance(path, str) and path.startswith("/") and len(path.encode()) <= 4096
            and str(PurePosixPath(path)) == path and ".." not in path.split("/")
            and not any(c in path for c in ("\\", "\0")))


def inside(path, root):
    return path == root or path.startswith(root.rstrip("/") + "/")


def registry(state):
    path = state / "git-repositories.json"
    try:
        with path.open("rb") as stream:
            data = stream.read(65537)
    except FileNotFoundError:
        if path.is_symlink():
            raise unavailable()
        return None
    try:
        value = json.loads(data)
        if (len(data) > 65536 or not isinstance(value, dict) or set(value) != {"schema", "repositories"}
                or type(value["schema"]) is not int or value["schema"] != 1
                or not isinstance(value["repositories"], list) or len(value["repositories"]) > 128):
            raise ValueError()
        roots, repositories = [], set()
        for row in value["repositories"]:
            if not isinstance(row, dict) or set(row) != {"root", "repository_id", "session_id"}:
                raise ValueError()
            root = row["root"]
            if not canonical(root) or root == "/" or any(inside(root, old) or inside(old, root) for old in roots):
                raise ValueError()
            for key in ("repository_id", "session_id"):
                if str(uuid.UUID(row[key])) != row[key]:
                    raise ValueError()
            if row["repository_id"] in repositories:
                raise ValueError()
            repositories.add(row["repository_id"])
            roots.append(root)
        return value
    except (ValueError, TypeError, KeyError, AttributeError):
        raise unavailable() from None


class Scope:
    def __init__(self, registration, saved=None):
        self.registration = registration
        self.roots = tuple(row["root"] for row in registration["repositories"])
        self.documents, self.folders, self.paths = set(), set(), set()
        self.held = []
        self.shown = None
        if saved is not None:
            if (not isinstance(saved, dict) or set(saved) != {"schema", "registry", "documents", "folders", "paths", "held", "shown"}
                    or saved["schema"] != SCHEMA or saved["registry"] != registration):
                raise unavailable()
            for key in ("documents", "folders", "paths"):
                if not isinstance(saved[key], list) or any(not isinstance(v, str) or not v for v in saved[key]):
                    raise unavailable()
                setattr(self, key, set(saved[key]))
            if any(not canonical(path) for path in self.paths) or not isinstance(saved["held"], list):
                raise unavailable()
            previous = 0
            for batch in saved["held"]:
                if (not isinstance(batch, dict) or set(batch) not in ({"seq", "batch", "changes", "protected"}, {"seq", "batch", "changes", "protected", "feed"})
                        or type(batch["seq"]) is not int or batch["seq"] <= previous
                        or not isinstance(batch["batch"], str) or not batch["batch"]
                        or not isinstance(batch["changes"], list) or not isinstance(batch["protected"], list)
                        or any(type(i) is not int or not 0 <= i < len(batch["changes"]) for i in batch["protected"])):
                    raise unavailable()
                for change in batch["changes"]:
                    self.validate_change(change)
                if "feed" in batch:
                    FeedCapture.validate(batch["feed"])
                previous = batch["seq"]
            self.held = copy.deepcopy(saved["held"])
            self.shown = copy.deepcopy(saved["shown"])
            if self.shown is not None and (not isinstance(self.shown, dict)
                    or not isinstance(self.shown.get("folders"), dict) or not isinstance(self.shown.get("documents"), dict)):
                raise unavailable()
        self.check_bound()

    def value(self):
        return {"schema": SCHEMA, "registry": self.registration, "documents": sorted(self.documents),
                "folders": sorted(self.folders), "paths": sorted(self.paths), "held": self.held, "shown": self.shown}

    def check_bound(self):
        if (sum(len(batch["changes"]) + sum(len(p["changes"]) for p in batch.get("feed", {}).get("pages", [])) for batch in self.held) > MAX_HELD_EVENTS
                or len(json.dumps(self.value()).encode()) > MAX_STATE_BYTES):
            raise unavailable()

    def blocked(self, path):
        if not canonical(path):
            raise unavailable()
        return any(inside(path, root) or inside(root, path) for root in (*self.roots, *self.paths))

    def contents(self, path):
        return any(inside(path, root) for root in (*self.roots, *self.paths))

    @staticmethod
    def raw_folders(tree):
        """Resolve ancestry before presentation removes colliding names."""
        from .mount import valid_name

        paths = {None: "/"}
        for folder in tree.folders:
            chain, seen, current = [], set(), folder
            while current not in paths:
                if current in seen or current not in tree.folders:
                    paths[current] = None
                    break
                seen.add(current)
                chain.append(current)
                current = tree.folders[current].get("parent")
            for identity in reversed(chain):
                row = tree.folders[identity]
                parent, name = paths.get(row.get("parent")), row.get("name")
                paths[identity] = (parent.rstrip("/") + "/" + name
                                   if parent is not None and isinstance(name, str) and valid_name(name) else None)
        paths.pop(None)
        return paths

    def observe(self, tree):
        dirs, files, _ = tree.layout()
        raw = self.raw_folders(tree)
        for folder, path in raw.items():
            if (path is not None and self.contents(path)) or folder in self.folders:
                self.folders.add(folder)
                if path is not None:
                    self.paths.add(path)
        # Descendants of a known protected identity stay protected even when
        # their current ancestry is missing, cyclic, or hidden by a collision.
        children = {}
        for folder, row in tree.folders.items():
            children.setdefault(row.get("parent"), []).append(folder)
        todo, seen = list(self.folders), set()
        while todo:
            folder = todo.pop()
            if folder in seen:
                continue
            seen.add(folder)
            self.folders.add(folder)
            todo.extend(children.get(folder, ()))
        for document, path in files.items():
            if self.contents(path) or document in self.documents or tree.documents[document].get("folder") in self.folders:
                self.documents.add(document)
                self.paths.add(path)
        # A hidden/colliding row below a protected folder remains protected.
        for document, row in tree.documents.items():
            if row.get("folder") in self.folders:
                self.documents.add(document)
        self.check_bound()

    @staticmethod
    def source_document(source):
        from .mount_sync import parse_source

        parsed = parse_source(source)
        return parsed[0] if parsed else None

    @staticmethod
    def validate_change(change):
        if (not isinstance(change, dict) or change.get("op") not in {"file", "dir", "gone"}
                or not canonical(change.get("path"))):
            raise unavailable()

    def prepare_feed(self, changes, before, after, seq, batch, capture=None):
        """Prepare one atomic outbox envelope without changing live state."""
        candidate = Scope(self.registration, self.value())
        candidate.observe(before)
        if capture is not None:
            candidate.documents.update(capture.scope.documents)
            candidate.folders.update(capture.scope.folders)
            candidate.paths.update(capture.scope.paths)
        raw = capture.value if capture is not None and capture.protected else None
        old_dirs, old_files, _ = before.layout()
        new_dirs, new_files, _ = after.layout()
        old_raw, new_raw = self.raw_folders(before), self.raw_folders(after)
        for identity in before.folders.keys() & after.folders.keys():
            if any(before.folders[identity].get(key) != after.folders[identity].get(key) for key in ("parent", "name")):
                a, b = old_raw.get(identity), new_raw.get(identity)
                if (a is None or b is None or identity in candidate.folders
                        or candidate.blocked(a) or candidate.blocked(b)):
                    raise unavailable()
        for identity in before.documents.keys() & after.documents.keys():
            if (identity in candidate.documents or before.documents[identity].get("folder") in candidate.folders
                    or after.documents[identity].get("folder") in candidate.folders):
                if any(before.documents[identity].get(key) != after.documents[identity].get(key)
                       for key in ("folder", "filename", "external_id")):
                    raise unavailable()
        if (before.folders.keys() - after.folders.keys()) & candidate.folders:
            raise unavailable()
        for identity in old_dirs.keys() - new_dirs.keys():
            if candidate.blocked(old_dirs[identity]) or identity in candidate.folders:
                raise unavailable()
        # A cross-boundary move cannot be split into independent delete/create
        # events. Ancestor changes likewise affect an entire registered tree.
        for old, new in ((old_dirs, new_dirs), (old_files, new_files)):
            for identity in old.keys() & new.keys():
                a, b = old[identity], new[identity]
                if a != b and (candidate.blocked(a) or candidate.blocked(b)
                               or identity in candidate.documents or identity in candidate.folders):
                    raise unavailable()
        candidate.observe(after)
        if not changes and raw is None:
            candidate.shown = candidate.project(after, before).to_json()
            candidate.check_bound()
            return candidate, max(0, seq - 1), []
        for existing in candidate.held:
            if existing["batch"] == batch:
                if existing["changes"] != changes or existing.get("feed") != raw:
                    raise unavailable()
                return candidate, existing["seq"], [c for i, c in enumerate(changes) if i not in existing["protected"]]
        protected = []
        for i, change in enumerate(changes):
            self.validate_change(change)
            if candidate.blocked(change["path"]) or candidate.source_document(change.get("source")) in candidate.documents:
                protected.append(i)
        if protected or raw is not None:
            retained = {"seq": seq, "batch": batch, "changes": copy.deepcopy(changes), "protected": protected}
            if raw is not None:
                retained["feed"] = copy.deepcopy(raw)
            candidate.held.append(retained)
        candidate.shown = candidate.project(after, before).to_json()
        candidate.check_bound()
        return candidate, seq, [c for i, c in enumerate(changes) if i not in protected]

    def project(self, tree, fallback=None):
        from .mount import Tree

        previous = Tree.from_json(self.shown) if self.shown is not None else (fallback or tree)
        result = Tree.from_json(copy.deepcopy(tree.to_json()))
        old_dirs, old_files, _ = previous.layout()
        new_dirs, new_files, _ = tree.layout()
        for field, old_paths, new_paths, protected in (("folders", old_dirs, new_dirs, self.folders),
                                                      ("documents", old_files, new_files, self.documents)):
            old_rows, rows = getattr(previous, field), getattr(result, field)
            for identity in set(rows) | set(old_rows):
                if (identity in protected or (identity in old_paths and self.blocked(old_paths[identity]))
                        or (identity in new_paths and self.blocked(new_paths[identity]))):
                    rows.pop(identity, None)
                    if identity in old_rows:
                        rows[identity] = copy.deepcopy(old_rows[identity])
        return result

    def attest(self, view):
        expected = {"version": 1, "registry": self.registration}
        if json.dumps(view.get("git_sync_scope"), sort_keys=True) != json.dumps(expected, sort_keys=True):
            raise unavailable()

    def prepare_sync(self, sync, view, records):
        """Protect original identities before any ordinary receipt is replayed."""
        self.observe(sync.sup.tree)
        self.blocked_ids = set()
        paths = sync.sup.id_paths()
        visible = {str(f["id"]): f for f in (*view["files"], *view["dirs"])}
        for key, row in visible.items():
            document = self.source_document(row.get("source"))
            if self.blocked(row["path"]) or (paths.get(row["id"]) and self.blocked(paths[row["id"]])) or document in self.documents:
                self.blocked_ids.add(int(key))
                if document:
                    self.documents.add(document)
        for item in records:
            if self.namespace_blocked(item):
                for entry in (item["source"], item.get("target")):
                    if entry:
                        self.blocked_ids.add(entry["id"])
                        document = self.source_document(entry.get("source"))
                        if document:
                            self.documents.add(document)
        dirs, docs, _ = sync.sup.tree.layout()
        dependencies_by_node = []
        for key, value in sync.intents.data.items():
            prefix, _, identity = key.partition(":")
            if prefix == "namespace":
                item = value.get("item") if isinstance(value, dict) else None
                if (not isinstance(item, dict) or type(item.get("schema")) is not int or item["schema"] != 1
                        or item.get("kind") not in {"rename", "unlink"} or not isinstance(item.get("source"), dict)):
                    raise unavailable()
                from .mount_namespace import observation

                observation(item["source"])
                if self.namespace_blocked(item):
                    self.blocked_ids.add(item["source"]["id"])
                continue
            if prefix == "folder":
                parent, _, name = identity.partition(":")
                base = "/" if parent == "None" else dirs.get(parent)
                if base is None or not name:
                    raise unavailable()
                continue  # folder_for independently gates the final full path.
            if prefix == "moved":
                if identity not in docs and identity not in self.documents:
                    raise unavailable()
                continue
            node = identity.split(":", 1)[0]
            if not node.isdigit():
                raise unavailable()
            row = visible.get(node)
            original = paths.get(int(node))
            document = (value.get("doc") if isinstance(value, dict) else value if prefix == "created" else None)
            dependencies = {document} if document else set()
            visible_document = self.source_document(row.get("source")) if row else None
            if visible_document:
                dependencies.add(visible_document)
            if isinstance(value, dict):
                for source in (value.get("taken"), value.get("conflict")):
                    if isinstance(source, dict):
                        dependency = source.get("doc") or self.source_document(source.get("source"))
                        if dependency:
                            dependencies.add(dependency)
            if any(dependency not in docs and dependency not in self.documents for dependency in dependencies):
                raise unavailable()
            if not row and not original and document not in docs and document not in self.documents:
                raise unavailable()
            if (original and self.blocked(original)) or (row and self.blocked(row["path"])):
                self.blocked_ids.add(int(node))
            dependencies_by_node.append((int(node), dependencies))
        # An upload, patch, merge or conflict receipt is one connected recovery
        # operation. Protect its complete dependency closure before namespace
        # deletes or any unrelated file's reconciliation can run.
        changed = True
        while changed:
            changed = False
            for node, dependencies in dependencies_by_node:
                if node in self.blocked_ids or dependencies & self.documents:
                    changed |= node not in self.blocked_ids or not dependencies <= self.documents
                    self.blocked_ids.add(node)
                    self.documents.update(dependencies)
        self.observe(sync.sup.tree)
        self.check_bound()

    def namespace_blocked(self, item):
        for entry in (item.get("source"), item.get("destination"), item.get("target")):
            if entry is not None and (not isinstance(entry, dict) or self.blocked(entry.get("path"))
                    or self.source_document(entry.get("source")) in self.documents
                    or entry.get("id") in getattr(self, "blocked_ids", set())):
                return True
        return False

    def file_blocked(self, row):
        return (row["id"] in self.blocked_ids or self.blocked(row["path"])
                or self.source_document(row.get("source")) in self.documents)


def get_scope(sup):
    registration = registry(sup.state)
    if hasattr(sup, "sync_scope_registration") and sup.sync_scope_registration != registration:
        raise unavailable()
    sup.sync_scope_registration = copy.deepcopy(registration)
    current = getattr(sup, "sync_scope", None)
    if current is not None:
        if registration != current.registration:
            raise unavailable()
        return current
    from .mount import Tree, read_state

    saved = read_state(sup.state / "outbox.json", {}) or {}
    if not isinstance(saved, dict):
        raise unavailable()
    retained = saved.get("git_scope")
    if registration is None:
        if retained is not None:
            raise unavailable()
        return None
    current = Scope(registration, retained)
    shown = read_state(sup.state / "shown.json")
    if isinstance(shown, dict):
        current.observe(Tree.from_json(shown))
        if current.shown is None:
            current.shown = copy.deepcopy(shown)
    if hasattr(sup, "tree"):
        current.observe(sup.tree)
    sup.sync_scope = current
    return current


def envelope(seq, outbox, scope):
    scope.check_bound()
    return {"seq": seq, "outbox": {str(k): v for k, v in outbox.items()}, "git_scope": scope.value()}


def write_envelope(path, value):
    from .mount import write_state

    # A previous CLI must refuse this layout, not drop retained Git events
    # when rewriting an ordinary outbox that it believes it understands.
    write_state(path, value)


def tell_scoped(sup, changes, before, after, batch, capture=None):
    if before is None or after is None or not isinstance(batch, str) or not batch:
        raise unavailable()
    with sup.outbox_lock:
        scope, seq, outside = sup.sync_scope.prepare_feed(changes, before, after, sup.seq + 1, batch, capture)
        outbox = copy.deepcopy(sup.outbox)
        msg = {"event": "remote", "seq": seq, "changes": outside}
        if outside:
            if seq in outbox and outbox[seq] != msg:
                raise unavailable()
            outbox[seq] = msg
        # Retention, identity dependencies, exact sequence and outside
        # projection reach disk in one replace+directory-fsync before dispatch
        # or the caller's drive/cursor advancement. A failure changes no memory.
        write_envelope(sup.state / "outbox.json", envelope(max(sup.seq, seq), outbox, scope))
        sup.outbox, sup.seq, sup.sync_scope = outbox, max(sup.seq, seq), scope
    if outside and sup.conn is not None:
        sup.send(sup.conn, msg)


def restore_outbox(sup, saved):
    from .mount import Tree, read_state

    scope = Scope(sup.sync_scope.registration, sup.sync_scope.value())
    if type(saved.get("seq", 0)) is not int or saved.get("seq", 0) < 0:
        raise unavailable()
    if any(batch["seq"] > sup.seq for batch in scope.held):
        raise unavailable()
    shown = read_state(sup.state / "shown.json")
    before = Tree.from_json(shown) if isinstance(shown, dict) else sup.tree
    outbox = {}
    for seq, msg in sorted(sup.outbox.items()):
        if (seq <= 0 or seq > sup.seq or not isinstance(msg, dict)
                or set(msg) != {"event", "seq", "changes"} or msg["event"] != "remote"
                or msg["seq"] != seq or not isinstance(msg["changes"], list)):
            raise unavailable()
        if saved.get("git_scope") is None:
            if not isinstance(shown, dict):
                raise unavailable()
            scope, _, changes = scope.prepare_feed(msg["changes"], before, sup.tree, seq, f"legacy:{seq}")
        else:
            changes = msg["changes"]
            # A saved scoped outbox must contain only events already proven
            # independent of Git. Corruption never silently reclassifies it.
            for change in changes:
                scope.validate_change(change)
                if scope.blocked(change["path"]) or scope.source_document(change.get("source")) in scope.documents:
                    raise unavailable()
        if changes:
            outbox[seq] = {**msg, "changes": changes}
    if saved.get("git_scope") is None:
        # Legacy messages may cover only part of the current model. Startup
        # must still reconcile the remaining outside delta, excluding exact
        # changes already queued under their original sequence numbers.
        scope.shown = before.to_json()
    with sup.outbox_lock:
        write_envelope(sup.state / "outbox.json", envelope(sup.seq, outbox, scope))
        sup.outbox, sup.sync_scope = outbox, scope


def reconcile_startup(sup):
    from .mount import Tree, remote_changes

    scope = sup.sync_scope
    if scope.shown is None:
        raise unavailable()
    before = Tree.from_json(scope.shown)
    after = scope.project(sup.tree, before)
    last_queued = {}
    for _, message in sorted(sup.outbox.items()):
        for change in message["changes"]:
            last_queued[change["path"]] = change
    changes = [change for change in remote_changes(before, after)
               if last_queued.get(change["path"]) != change]
    if changes:
        identity = hashlib.sha256(json.dumps(changes, sort_keys=True).encode()).hexdigest()
        tell_scoped(sup, changes, before, after, "startup:" + sup.cursor + ":" + identity)
    else:
        with sup.outbox_lock:
            candidate = Scope(scope.registration, scope.value())
            candidate.shown = after.to_json()
            write_envelope(sup.state / "outbox.json", envelope(sup.seq, sup.outbox, candidate))
            sup.sync_scope = candidate


def acknowledge_applied(sup, seq):
    if get_scope(sup) is None:
        return False
    with sup.outbox_lock:
        outbox = dict(sup.outbox)
        outbox.pop(seq, None)
        write_envelope(sup.state / "outbox.json", envelope(sup.seq, outbox, sup.sync_scope))
        sup.outbox = outbox
    return True


class FeedCapture:
    """Retain original ordered rows with their starting identity dependencies.

    Historical classification never substitutes a current-head metadata read.
    Ambiguous ancestry and bounded retention stop the entire read atomically.
    """

    def __init__(self, scope, tree, cursor):
        self.registration, self.saved = scope.registration, scope.value()
        self.reset(tree, cursor)

    def reset(self, tree, cursor):
        self.scope = Scope(self.registration, self.saved)
        self.scope.observe(tree)
        self.value = {"start_cursor": cursor, "before": copy.deepcopy(tree.to_json()), "pages": []}
        self.protected = False

    @staticmethod
    def validate(value):
        if (not isinstance(value, dict) or set(value) != {"start_cursor", "before", "pages"}
                or not isinstance(value["start_cursor"], str) or not isinstance(value["before"], dict)
                or not isinstance(value["pages"], list)):
            raise unavailable()
        cursor, sequence = value["start_cursor"], -1
        for page in value["pages"]:
            if (not isinstance(page, dict) or set(page) != {"cursor", "next_cursor", "changes"}
                    or not isinstance(page["cursor"], str) or not isinstance(page["next_cursor"], str)
                    or not isinstance(page["changes"], list) or page["cursor"] != cursor):
                raise unavailable()
            cursor = page["next_cursor"]
            for row in page["changes"]:
                if not isinstance(row, dict) or not isinstance(row.get("sequence"), str) or not row["sequence"].isascii() or not row["sequence"].isdigit() or len(row["sequence"]) > 32:
                    raise unavailable()
                current = int(row["sequence"])
                if current < sequence:
                    raise unavailable()
                sequence = current

    def page(self, page, cursor):
        rows = page.get("changes")
        if not isinstance(rows, list) or not isinstance(page.get("cursor"), str):
            raise unavailable()
        self.value["pages"].append({"cursor": cursor, "next_cursor": page["cursor"], "changes": copy.deepcopy(rows)})
        self.validate(self.value)
        if (sum(len(p["changes"]) for p in self.value["pages"]) > MAX_HELD_EVENTS
                or len(json.dumps(self.value).encode()) > MAX_STATE_BYTES):
            raise unavailable()

    def before(self, tree, row):
        from .mount import Tree, DOC_KINDS, FOLDER_KINDS, ROW_FIELDS, doc_record

        kind = row.get("kind")
        if kind in DOC_KINDS:
            identity = row.get("document_id")
            if not isinstance(identity, str) or (kind == "delete" and identity not in tree.documents):
                raise unavailable()
            if kind == "upsert":
                folder = tree.norm(row.get("folder_id"))
                if (not ROW_FIELDS <= row.keys() or doc_record({**row, "id": identity}) is None
                        or (folder is not None and self.scope.raw_folders(tree).get(folder) is None)):
                    raise unavailable()
        elif kind in FOLDER_KINDS:
            identity = row.get("folder_id")
            if not isinstance(identity, str):
                raise unavailable()
            if kind == "folder_deleted":
                if identity not in tree.folders:
                    raise unavailable()
            else:
                parent = tree.norm(row.get("parent_folder_id"))
                if (not isinstance(row.get("name"), str) or "parent_folder_id" not in row
                        or (parent is not None and self.scope.raw_folders(tree).get(parent) is None)
                        or (identity not in tree.folders and kind != "folder_created")):
                    raise unavailable()
        else:
            raise unavailable()
        return Tree.from_json(copy.deepcopy(tree.to_json()))

    def after(self, before, after, row):
        shown = self.scope.shown
        candidate, _, _ = self.scope.prepare_feed([], before, after, 1, "classification")
        candidate.shown = shown
        self.scope = candidate
        if row.get("document_id") in candidate.documents or row.get("folder_id") in candidate.folders:
            self.protected = True
