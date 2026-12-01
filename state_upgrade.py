"""Forward-only mount metadata migration with durable original copies."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
import uuid
from pathlib import Path

from .errors import CLIError

STATE_VERSION = 6
STATE_FILES = (
    "mount.json", "drive.json", "shown.json", "outbox.json", "aliases.json", "commits.json",
    "intents.json", "dirmap.json", "conflicts.json", "directory-observation.json", "flushed.json",
)


def _error(message: str) -> CLIError:
    return CLIError("state_invalid", message, exit_code=1)


def _sync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _read(path: Path) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise _error("The saved state changed type; all originals are kept")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            return stream.read()
    finally:
        os.close(fd)


def _preserve(path: Path, data: bytes) -> None:
    try:
        existing = _read(path)
    except FileNotFoundError:
        pass
    else:
        if existing != data:
            raise _error("A state upgrade backup differs; all originals are kept")
        return
    # A backup name only becomes visible once the full copy is durable.
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".copy-") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
        try:
            os.link(stream.name, path, follow_symlinks=False)
        except FileExistsError:
            if _read(path) != data:
                raise _error("A state upgrade backup differs; all originals are kept") from None


def migrate_mount_state(state: Path) -> None:
    """Run under the supervisor's exclusive lock before opening writable state.

    Only JSON envelopes change. Native snapshots, byte layers, upload journals'
    payloads and retry identifiers remain intact. An interrupted migration is
    resumed forward by a client that reads both the prior and new envelopes.
    """
    selected = []
    for name in STATE_FILES:
        path = state / name
        try:
            original = _read(path)
        except FileNotFoundError:
            continue
        try:
            value = json.loads(original)
        except (UnicodeError, ValueError) as error:
            raise _error("The saved state cannot be migrated; all originals are kept") from error
        if not isinstance(value, dict):
            raise _error("The saved state cannot be migrated; all originals are kept")
        if "state_version" in value:
            version = value["state_version"]
            if (set(value) != {"state_version", "data"} or type(version) is not int
                    or version < 0 or not isinstance(value["data"], dict)):
                raise _error("The saved state envelope is invalid; all originals are kept")
            if version > STATE_VERSION:
                raise CLIError("state_too_new", "This mount requires a newer CLI; its files are kept", exit_code=1)
            if version == STATE_VERSION:
                continue
            value = value["data"]
        upgraded = (json.dumps({"state_version": STATE_VERSION, "data": value}) + "\n").encode()
        selected.append((name, original, upgraded))
    if not selected:
        return
    backup = state / ".state-upgrade-v6"
    backup.mkdir(mode=0o700, exist_ok=True)
    if not stat.S_ISDIR(backup.lstat().st_mode):
        raise _error("The state upgrade backup is not a private directory; all originals are kept")
    # Finish every original copy before the first envelope is activated.
    for name, original, _ in selected:
        _preserve(backup / f"{name}.{hashlib.sha256(original).hexdigest()}", original)
    _sync_dir(backup)
    _sync_dir(state)
    for name, original, upgraded in selected:
        path = state / name
        if _read(path) != original:
            raise _error("The saved state changed during upgrade; all originals are kept")
        temporary = state / f".{name}.v6.{uuid.uuid4().hex}.tmp"
        _preserve(temporary, upgraded)
        # The downgrade fence, mount.json, is first in STATE_FILES.
        os.replace(temporary, path)
        _sync_dir(state)
