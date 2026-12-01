"""Bounded native Git checkpoint import and fresh-directory recovery.

This transport preserves real Git objects and semantic staging. It does not
enable native shared mutations or claim that a watcher is an admission gate.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import selectors
import shutil
import stat
import subprocess
import tempfile
import time
import unicodedata
import uuid
import zlib
from pathlib import Path

from .errors import usage

# The service validates this wire format.
SCHEMA = "flashdrive.git-checkpoint.v1"
MAX_BYTES = 8 * 1024 * 1024
MAX_OBJECT = 1024 * 1024
MAX_ITEMS = 2048
PROTECTED = {
    ".git",
    ".ssh",
    ".aws",
    ".azure",
    ".gnupg",
    ".npmrc",
    ".netrc",
    ".pypirc",
    "credentials",
    "id_rsa",
    "id_ed25519",
}
GENERATED = {
    "node_modules",
    "target",
    "build",
    "dist",
    ".venv",
    "__pycache__",
    ".next",
    ".flashdrive",
}


def local_directory(path: Path):
    """Refuse directory aliases before creating recovery or journal files."""
    absolute = path.absolute()
    if absolute.resolve(strict=True) != absolute or not absolute.is_dir():
        raise usage(
            "Use an existing directory without symlink parents for Git recovery."
        )
    return absolute


def durable_directory(path: Path, *, exclusive=False):
    """Persist each directory entry before a remote operation can hold state."""
    path = path.absolute()
    missing = []
    ancestor = path
    while not ancestor.exists():
        missing.append(ancestor)
        ancestor = ancestor.parent
    local_directory(ancestor)
    if exclusive and not missing:
        raise FileExistsError(path)
    for directory in reversed(missing):
        directory.mkdir(mode=0o700)
        for entry in (directory, directory.parent):
            descriptor = os.open(entry, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
    return local_directory(path)


def path_name(value):
    if (
        not isinstance(value, str)
        or any(0xD800 <= ord(c) <= 0xDFFF for c in value)
        or len(value.encode()) > 1024
        or value != unicodedata.normalize("NFC", value)
        or any(ord(c) < 32 or ord(c) == 127 or c in "\\:" for c in value)
    ):
        raise usage(
            "This repository contains an unsupported path. The original is unchanged."
        )
    parts = value.split("/")
    if len(parts) > 64 or any(
        not p or len(p.encode()) > 255 or p in {".", ".."} or p.endswith((".", " "))
        for p in parts
    ):
        raise usage(
            "This repository contains an unsupported path. The original is unchanged."
        )
    for part in parts:
        lower = part.lower()
        # Git's HFS protection ignores these format characters when matching
        # .git. NTFS also exposes the reserved directory through git~1.
        git_name = re.sub("[\u200c-\u200f\u202a-\u202e\u206a-\u206f\ufeff]", "", lower)
        if (
            git_name == ".git"
            or lower == "git~1"
            or lower in PROTECTED
            or lower == ".env"
            or lower.startswith(".env.")
            or lower.endswith((".pem", ".key", ".p12", ".pfx"))
        ):
            raise usage(
                "Protected files occur in the selected working files, staging or history. Keep the repository local or prepare sanitized history separately."
            )
    return value


def git(root: Path, *args: str, data: bytes | None = None, limit=MAX_BYTES, timeout=30):
    """Real Git, no inherited Git overrides, optional locks, hooks or network."""
    executable = shutil.which("git")
    if not executable:
        raise usage("Install Git before importing a repository.")
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
    }
    command = [
        executable,
        "-c",
        "core.hooksPath=" + os.devnull,
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.untrackedCache=false",
        "-c",
        "protocol.allow=never",
        "-C",
        str(root),
        *args,
    ]
    # Input is bounded and supplied through a private temporary file, avoiding a
    # pipe deadlock while the child fills stdout. Never print captured contents.
    with tempfile.TemporaryFile() as source:
        if data is not None:
            if len(data) > MAX_BYTES:
                raise usage(
                    "The selected Git checkpoint exceeds the current import limit."
                )
            source.write(data)
            source.seek(0)
        process = subprocess.Popen(
            command,
            stdin=source,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        output = bytearray()
        errors = bytearray()
        deadline = time.monotonic() + timeout
        selector = selectors.DefaultSelector()
        selector.register(process.stdout, selectors.EVENT_READ, output)
        selector.register(process.stderr, selectors.EVENT_READ, errors)
        try:
            while selector.get_map():
                if time.monotonic() >= deadline:
                    raise usage(
                        "Git inspection timed out. The original and recovery files are kept."
                    )
                for key, _ in selector.select(
                    min(0.1, max(0, deadline - time.monotonic()))
                ):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    key.data.extend(chunk)
                    if len(output) > limit or len(errors) > 65536:
                        raise usage(
                            "The selected Git checkpoint exceeds the current import limit."
                        )
            if process.wait(timeout=max(0.01, deadline - time.monotonic())):
                raise usage(
                    "Git could not complete the checkpoint operation. Original and recovery files are kept."
                )
            return bytes(output)
        finally:
            selector.close()
            if process.poll() is None:
                process.kill()
                process.wait()
            process.stdout.close()
            process.stderr.close()


def object_entry(kind, data):
    oid = hashlib.sha1(f"{kind} {len(data)}\0".encode() + data).hexdigest()
    return oid, {"type": kind, "data": base64.b64encode(data).decode("ascii")}


def regular_bytes(root: Path, name: str):
    """Walk every parent by descriptor, refusing symlinks and special files."""
    parts = path_name(name).split("/")
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            child = os.open(
                part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor
            )
            os.close(descriptor)
            descriptor = child
        file = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=descriptor)
        try:
            before = os.fstat(file)
            if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_OBJECT:
                raise usage(
                    "Only bounded regular files are supported by this Git import."
                )
            chunks = []
            size = 0
            while block := os.read(file, min(65536, MAX_OBJECT + 1 - size)):
                chunks.append(block)
                size += len(block)
                if size > MAX_OBJECT:
                    raise usage("A file exceeds the current Git import limit.")
            after = os.fstat(file)
            if (
                before.st_ino,
                before.st_size,
                before.st_mtime_ns,
                before.st_ctime_ns,
            ) != (after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                raise usage(
                    "A file changed during Git import. Retry after the editor finishes saving."
                )
            return b"".join(chunks), "100755" if before.st_mode & 0o111 else "100644"
        finally:
            os.close(file)
    finally:
        os.close(descriptor)


def collect(root: Path, selected_untracked=(), *, shared_paths=()):
    root = local_directory(root)
    if git(root, "rev-parse", "--show-object-format").strip() != b"sha1":
        raise usage("This Git object format is not supported yet.")
    top = Path(os.fsdecode(git(root, "rev-parse", "--show-toplevel").strip()))
    if top != root:
        raise usage("Select the repository root for import.")
    head = git(root, "symbolic-ref", "HEAD").decode().strip()
    refs_before = git(root, "show-ref", "--heads")
    refs = {
        name: oid
        for oid, name in (
            line.split(" ", 1) for line in refs_before.decode().splitlines()
        )
    }
    if head not in refs or len(refs) > 64:
        raise usage(
            "Import currently requires a committed branch and at most 64 branch refs."
        )
    # Other refs need explicit retention semantics; never silently omit them.
    all_refs = git(root, "for-each-ref", "--format=%(refname)").decode().splitlines()
    if set(all_refs) != set(refs):
        raise usage(
            "Import currently supports branch refs only. Tags, stash and remote refs remain local."
        )
    revisions = git(root, "rev-list", "--all").decode().splitlines()
    if len(revisions) > 128:
        raise usage("This repository exceeds the current 128-commit import limit.")
    for commit in revisions:
        for name in git(root, "ls-tree", "-r", "--name-only", "-z", commit).split(
            b"\0"
        ):
            if name:
                path_name(name.decode("utf8"))
    index_before = git(root, "ls-files", "--stage", "-z")
    index_flags = git(root, "ls-files", "--debug", "-z")
    flags = re.findall(rb"\tflags: ([0-9a-fA-F]+)\n", index_flags)
    if (
        any(int(flag, 16) & ~0x3000 for flag in flags)
        or git(root, "rev-parse", "--shared-index-path").strip()
    ):
        raise usage(
            "Sparse, split, intent-to-add and flagged index entries are not supported yet. The original is unchanged."
        )
    index = []
    for item in index_before.split(b"\0"):
        if not item:
            continue
        meta, name = item.split(b"\t", 1)
        mode, oid, stage = meta.decode().split()
        index.append(
            {
                "path": path_name(name.decode("utf8")),
                "mode": mode,
                "oid": oid,
                "stage": int(stage),
            }
        )
    ids = set(
        git(root, "rev-list", "--objects", "--all", "--no-object-names")
        .decode()
        .splitlines()
    ) | {row["oid"] for row in index}
    if len(ids) > MAX_ITEMS or len(index) > MAX_ITEMS:
        raise usage("This repository exceeds the current Git import limit.")
    objects = {}
    for oid in sorted(ids):
        kind = git(root, "cat-file", "-t", oid, limit=64).decode().strip()
        if (
            kind not in {"commit", "tree", "blob"}
            or int(git(root, "cat-file", "-s", oid, limit=64)) > MAX_OBJECT
        ):
            raise usage("This repository contains an unsupported Git object.")
        data = git(root, "cat-file", kind, oid, limit=MAX_OBJECT)
        computed, entry = object_entry(kind, data)
        if computed != oid:
            raise usage("Git object verification failed. The original is unchanged.")
        objects[oid] = entry
    files = []
    selected = {path_name(name) for name in selected_untracked}
    shared = {path_name(name) for name in shared_paths}
    tracked = {row["path"] for row in index}
    if any(
        part.lower() in GENERATED
        for name in selected - tracked - shared
        for part in name.split("/")
    ):
        raise usage(
            "Generated dependencies, build output and local overlays are not selected for Git import."
        )
    if len(tracked | selected | shared) > MAX_ITEMS:
        raise usage("This repository exceeds the current Git import path limit.")
    for name in sorted(tracked | selected | shared):
        try:
            data, mode = regular_bytes(root, name)
        except FileNotFoundError:
            if name in selected:
                raise usage("A selected untracked file is missing.") from None
            continue
        oid, entry = object_entry("blob", data)
        objects[oid] = entry
        files.append({"path": name, "mode": mode, "oid": oid})
    if (
        refs_before != git(root, "show-ref", "--heads")
        or index_before != git(root, "ls-files", "--stage", "-z")
        or index_flags != git(root, "ls-files", "--debug", "-z")
        or head != git(root, "symbolic-ref", "HEAD").decode().strip()
    ):
        raise usage("Git changed during import. Retry after the operation finishes.")
    state = {
        "schema": SCHEMA,
        "object_format": "sha1",
        "head": head,
        "refs": refs,
        "objects": objects,
        "index": index,
        "files": files,
    }
    if len(json.dumps(state).encode()) > MAX_BYTES - 1024:
        raise usage("The selected Git checkpoint exceeds the current import limit.")
    return state


def durable_json(path: Path, value):
    local_directory(path.parent)
    with path.open("x", encoding="utf8") as output:
        os.fchmod(output.fileno(), 0o600)
        json.dump(value, output, separators=(",", ":"))
        output.flush()
        os.fsync(output.fileno())
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def durable_tree(root: Path):
    """Flush file metadata and every new directory, children before parents."""
    local_directory(root)
    for directory, children, files in os.walk(root, topdown=False, followlinks=False):
        for name in [*children, *files]:
            path = Path(directory) / name
            if path.is_symlink():
                raise usage(
                    "A recovery path changed into a link. Recovery files are retained."
                )
        for name in files:
            descriptor = os.open(Path(directory) / name, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                    raise usage("A recovery entry is not a regular file.")
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    descriptor = os.open(root.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def import_checkpoint(
    api, drive: str, source: Path, journal_root: Path, selected_untracked=()
):
    """Durably retain the exact request before its one API submission."""
    state = collect(source, selected_untracked)
    repository, session, operation = (
        str(uuid.uuid4()),
        str(uuid.uuid4()),
        str(uuid.uuid4()),
    )
    journal_root = durable_directory(journal_root)
    journal = journal_root / f"{operation}.json"
    body = {"session_id": session, "checkpoint": state}
    durable_json(
        journal,
        {
            "schema": 1,
            "repository_id": repository,
            "session_id": session,
            "operation_id": operation,
            "drive_id": drive,
            "body": body,
            "state": "prepared",
        },
    )
    result, _ = api.request(
        "PUT",
        f"/v1/drives/{drive}/git/checkpoints/{repository}",
        body=body,
        key=operation,
        attempts=1,
    )
    if (
        not isinstance(result, dict)
        or result.get("repository_id") != repository
        or result.get("session_id") != session
    ):
        raise usage(
            "The import outcome is unknown. The original and exact request journal are retained."
        )
    durable_json(
        journal_root / f"{operation}.ack.json", {"schema": 1, "result": result}
    )
    return result


def checkpoint_digest(checkpoint):
    return hashlib.sha256(
        json.dumps(checkpoint, ensure_ascii=False, separators=(",", ":")).encode()
    ).hexdigest()


def checkpoint_equal(left, right):
    def semantic(value):
        return {
            **value,
            "index": sorted(
                value["index"], key=lambda row: (row["path"], row["stage"])
            ),
            "files": sorted(value["files"], key=lambda row: row["path"]),
        }

    return semantic(left) == semantic(right)


def read_checkpoint(api, drive: str, repository: str):
    result, _ = api.request(
        "GET",
        f"/v1/drives/{uuid.UUID(drive)}/git/checkpoints/{uuid.UUID(repository)}",
        attempts=1,
    )
    if (
        not isinstance(result, dict)
        or result.get("repository_id") != repository
        or not isinstance(result.get("checkpoint"), dict)
        or checkpoint_digest(result["checkpoint"]) != result.get("checkpoint_sha256")
        or type(result.get("epoch")) is not int
        or result["epoch"] < 1
        or type(result.get("revision")) is not int
        or result["revision"] < 1
    ):
        raise usage(
            "The Git checkpoint could not be verified. No local files were replaced."
        )
    uuid.UUID(result["session_id"])
    return result


def reconcile_epoch_rotation(api, drive, repository, directory):
    """Replay only the retained transition, never turn an old command into a new one."""
    directory = local_directory(directory)
    saved = json.loads((directory / "rotation.json").read_text())
    if saved["drive_id"] != drive or saved["repository_id"] != repository:
        raise usage("This epoch journal belongs to another repository.")
    body = saved["body"]
    result, _ = api.request(
        "POST",
        f"/v1/drives/{drive}/git/checkpoints/{repository}/epoch",
        body=body,
        key=saved["key"],
        attempts=1,
    )
    if (
        result.get("epoch") != body["epoch"] + 1
        or result.get("revision") != body["expected_revision"] + 1
        or result.get("checkpoint_sha256") != body["checkpoint_sha256"]
    ):
        raise usage("The epoch rotation outcome is unknown. Keep its exact journal.")
    if not (directory / "rotated.json").exists():
        durable_json(directory / "rotated.json", result)
    return result


def recover_checkpoint(api, drive, repository, directory):
    """Explicitly activate a service-verified restored checkpoint, never a holder."""
    directory = directory.absolute()
    pending = directory / "recovery.json"
    if pending.exists():
        local_directory(directory)
        saved = json.loads(pending.read_text())
        if saved["drive_id"] != drive or saved["repository_id"] != repository:
            raise usage("This recovery journal belongs to another repository.")
        body, key = saved["body"], saved["key"]
    else:
        snapshot = read_checkpoint(api, drive, repository)
        if not snapshot.get("recovery_required"):
            raise usage("This repository has no verified restore recovery to activate.")
        directory = durable_directory(directory, exclusive=True)
        body = {
            "new_session_id": str(uuid.uuid4()),
            "expected_revision": snapshot["revision"],
            "checkpoint_sha256": snapshot["checkpoint_sha256"],
        }
        key = str(uuid.uuid4())
        durable_json(
            pending,
            {"drive_id": drive, "repository_id": repository, "body": body, "key": key},
        )
    result, _ = api.request(
        "POST",
        f"/v1/drives/{drive}/git/checkpoints/{repository}/recover",
        body=body,
        key=key,
        attempts=1,
    )
    if (
        result.get("repository_id") != repository
        or result.get("session_id") != body["new_session_id"]
        or result.get("epoch") != 1
        or result.get("revision") != body["expected_revision"] + 1
        or result.get("checkpoint_sha256") != body["checkpoint_sha256"]
    ):
        raise usage("The Git recovery outcome is unknown. Keep the exact journal.")
    if not (directory / "recovered.json").exists():
        durable_json(directory / "recovered.json", result)
    return result


class CheckoutTransaction:
    """One durable, exclusive server reservation and an independent checkout.

    The server never expires or steals this reservation. A lost response leaves
    the exact request and local checkout for reconciliation. This is not a mount
    admission permit: the native filesystem must also fence its installed view.
    """

    def __init__(self, api, drive, repository, directory):
        self.api, self.drive, self.repository = (
            api,
            str(uuid.UUID(drive)),
            str(uuid.UUID(repository)),
        )
        self.directory = local_directory(directory)
        self.path = f"/v1/drives/{self.drive}/git/checkpoints/{self.repository}"
        self.prepared = json.loads((self.directory / "reservation.json").read_text())
        self.operation = self.prepared["operation_id"]
        self.session = self.prepared["session_id"]
        self.epoch = self.prepared["epoch"]
        if type(self.epoch) is not int or self.epoch < 1:
            raise usage(
                "The retained Git operation has no verified epoch. Keep it for recovery."
            )
        self.ack = None
        self.live_materialization = False
        ack = self.directory / "reserved.json"
        if ack.exists():
            self.ack = json.loads(ack.read_text())

    @classmethod
    def begin(cls, api, drive, repository, directory):
        snapshot = read_checkpoint(api, drive, repository)
        if snapshot.get("operation_held") or snapshot.get("recovery_required"):
            raise usage("Another Git operation is awaiting publication or recovery.")
        directory = durable_directory(directory, exclusive=True)
        if snapshot.get("operations") == 1024:
            body = {
                key: snapshot[key]
                for key in ("session_id", "epoch", "checkpoint_sha256")
            }
            body["expected_revision"] = snapshot["revision"]
            durable_json(
                directory / "rotation.json",
                {
                    "drive_id": drive,
                    "repository_id": repository,
                    "body": body,
                    "key": str(uuid.uuid4()),
                },
            )
            reconcile_epoch_rotation(api, drive, repository, directory)
            snapshot = read_checkpoint(api, drive, repository)
            if snapshot.get("operation_held") or snapshot.get("recovery_required"):
                raise usage(
                    "Another Git operation is awaiting publication or recovery."
                )
        operation = str(uuid.uuid4())
        body = {
            "session_id": snapshot["session_id"],
            "epoch": snapshot["epoch"],
            "operation_id": operation,
            "expected_revision": snapshot["revision"],
            "checkpoint_sha256": snapshot["checkpoint_sha256"],
        }
        durable_json(directory / "reservation.json", body)
        durable_json(directory / "preimage.json", snapshot)
        transaction = cls(api, drive, repository, directory)
        transaction.reserve()
        transaction.materialize()
        return transaction

    def reserve(self):
        if self.ack is not None:
            return self.ack
        ack, _ = self.api.request(
            "POST",
            self.path + "/operations",
            body=self.prepared,
            key=self.operation,
            attempts=1,
        )
        if (
            not isinstance(ack, dict)
            or ack.get("operation_id") != self.operation
            or ack.get("epoch") != self.epoch
            or ack.get("repository_id") != self.repository
            or ack.get("session_id") != self.session
            or ack.get("checkpoint_sha256") != self.prepared["checkpoint_sha256"]
            or type(ack.get("token")) is not int
            or ack["token"] != self.prepared["expected_revision"] + 1
            or ack.get("expected_revision") != ack["token"]
        ):
            raise usage(
                "The Git reservation outcome is unknown. Keep the recovery directory."
            )
        durable_json(self.directory / "reserved.json", ack)
        self.ack = ack
        return ack

    def materialize(self):
        self.reserve()
        snapshot = json.loads((self.directory / "preimage.json").read_text())
        if (
            checkpoint_digest(snapshot["checkpoint"])
            != self.prepared["checkpoint_sha256"]
        ):
            raise usage("The retained Git preimage failed verification.")
        checkout = self.directory / "checkout"
        # A partial checkout is retained. Never treat its existence as success.
        if not (self.directory / "materialized.json").exists():
            materialize(snapshot["checkpoint"], checkout)
            durable_json(
                self.directory / "materialized.json",
                {
                    "operation_id": self.operation,
                    "token": self.ack["token"],
                    "checkpoint_sha256": self.prepared["checkpoint_sha256"],
                    "generation": 1,
                },
            )
        else:
            marker = json.loads((self.directory / "materialized.json").read_text())
            if marker != {
                "operation_id": self.operation,
                "token": self.ack["token"],
                "checkpoint_sha256": self.prepared["checkpoint_sha256"],
                "generation": 1,
            }:
                raise usage("The materialized Git generation could not be verified.")
            # A marker alone is not proof after a crash. Before allowing new
            # mutation, verify the complete semantic state and native closure.
            try:
                actual = collect(
                    checkout,
                    shared_paths=[
                        row["path"] for row in snapshot["checkpoint"]["files"]
                    ],
                )
                git(checkout, "fsck", "--strict", "--no-reflogs", limit=65536)
            except Exception as error:
                raise usage(
                    "The retained Git generation is uncertain. Keep it for recovery."
                ) from error
            if not checkpoint_equal(actual, snapshot["checkpoint"]):
                raise usage(
                    "The retained Git generation is uncertain or contains changes. Keep it for explicit recovery."
                )
        self.live_materialization = True
        return checkout

    def publish(self, selected_untracked=()):
        self.reserve()
        if not (self.directory / "materialized.json").is_file():
            raise usage("The exact Git checkpoint has not been materialized.")
        pending = self.directory / "publication.json"
        if pending.exists():
            body = json.loads(pending.read_text())
        else:
            if not self.live_materialization:
                raise usage(
                    "Revalidate the retained Git generation before publishing changes."
                )
            checkout = self.directory / "checkout"
            preimage = json.loads((self.directory / "preimage.json").read_text())[
                "checkpoint"
            ]
            known = {
                row["path"]
                for row in preimage["files"]
                if os.path.lexists(checkout / row["path"])
            }
            state = collect(checkout, selected_untracked, shared_paths=known)
            body = {
                "session_id": self.session,
                "epoch": self.epoch,
                "token": self.ack["token"],
                "expected_revision": self.ack["expected_revision"],
                "checkpoint": state,
            }
            durable_json(pending, body)
        result, _ = self.api.request(
            "POST",
            self.path + f"/operations/{self.operation}/publish",
            body=body,
            key=self.operation,
            attempts=1,
        )
        if (
            not isinstance(result, dict)
            or result.get("repository_id") != self.repository
            or result.get("session_id") != self.session
            or result.get("epoch") != self.epoch
            or result.get("checkpoint_sha256") != checkpoint_digest(body["checkpoint"])
            or result.get("revision") != self.ack["expected_revision"] + 1
        ):
            raise usage(
                "The Git publication outcome is unknown. Keep the exact publication and checkout."
            )
        acknowledged = self.directory / "published.json"
        if not acknowledged.exists():
            durable_json(acknowledged, result)
        return result

    def release(self):
        """Explicitly abandon publication, preserving every local recovery file."""
        self.reserve()
        if (self.directory / "publication.json").exists():
            raise usage(
                "Reconcile the pending publication before releasing this Git operation."
            )
        body = {
            "session_id": self.session,
            "epoch": self.epoch,
            "token": self.ack["token"],
            "expected_revision": self.ack["expected_revision"],
        }
        durable = self.directory / "release.json"
        if not durable.exists():
            durable_json(durable, body)
        result, _ = self.api.request(
            "POST",
            self.path + f"/operations/{self.operation}/release",
            body=body,
            key=self.operation,
            attempts=1,
        )
        if result.get("revision") != self.ack["expected_revision"] + 1:
            raise usage(
                "The Git release outcome is unknown. Keep the recovery directory."
            )
        acknowledged = self.directory / "released.json"
        if not acknowledged.exists():
            durable_json(acknowledged, result)
        return result


def materialize(checkpoint, destination: Path):
    """Restore into an exclusive new directory; retain partial recovery on error."""
    if checkpoint.get("schema") != SCHEMA or checkpoint.get("object_format") != "sha1":
        raise usage("This Git checkpoint format is not supported.")
    if len(json.dumps(checkpoint).encode()) > MAX_BYTES:
        raise usage("This Git checkpoint exceeds the recovery limit.")
    destination = destination.absolute()
    local_directory(destination.parent)
    destination.mkdir(mode=0o700, parents=False, exist_ok=False)
    git(destination, "init", "--quiet")
    durable_json(
        destination / ".git" / "flashdrive-recovery.json",
        {"schema": 1, "state": "materializing"},
    )
    for oid, obj in checkpoint["objects"].items():
        data = base64.b64decode(obj["data"], validate=True)
        computed, _ = object_entry(obj["type"], data)
        if computed != oid or obj["type"] not in {"blob", "tree", "commit"}:
            raise usage("Git object verification failed. Recovery files are retained.")
        folder = destination / ".git" / "objects" / oid[:2]
        folder.mkdir(mode=0o700, exist_ok=True)
        with (folder / oid[2:]).open("xb") as output:
            output.write(zlib.compress(f"{obj['type']} {len(data)}\0".encode() + data))
            output.flush()
            os.fsync(output.fileno())
    for name, oid in checkpoint["refs"].items():
        git(destination, "check-ref-format", name, limit=1024)
        if not name.startswith("refs/heads/"):
            raise usage("This recovery contains an unsupported ref.")
        git(destination, "update-ref", name, oid, "0" * 40)
    head = checkpoint["head"]
    if head not in checkpoint["refs"]:
        raise usage("The recovery HEAD is unavailable.")
    git(destination, "symbolic-ref", "HEAD", head)
    records = []
    for row in checkpoint["index"]:
        name = path_name(row["path"])
        if row["mode"] not in {"100644", "100755"} or row["stage"] not in {0, 1, 2, 3}:
            raise usage("The shared staging format is unsupported.")
        records.append(
            f"{row['mode']} {row['oid']} {row['stage']}\t{name}".encode() + b"\0"
        )
    git(destination, "update-index", "-z", "--index-info", data=b"".join(records))
    for row in checkpoint["files"]:
        name = path_name(row["path"])
        if row["mode"] not in {"100644", "100755"}:
            raise usage("The working file mode is unsupported.")
        obj = checkpoint["objects"][row["oid"]]
        if obj["type"] != "blob":
            raise usage("The working file object is invalid.")
        target = destination / name
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with target.open("xb") as output:
            output.write(base64.b64decode(obj["data"], validate=True))
            output.flush()
            os.fsync(output.fileno())
        os.chmod(target, 0o755 if row["mode"] == "100755" else 0o644)
    git(destination, "fsck", "--strict", "--no-reflogs", limit=65536)
    durable_tree(destination)
    durable_json(
        destination / ".git" / "flashdrive-recovered.json",
        {
            "schema": 1,
            "state": "verified",
            "checkpoint_sha256": checkpoint_digest(checkpoint),
        },
    )
    durable_tree(destination)
    return destination
