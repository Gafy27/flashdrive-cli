"""``flashdrive mount``: a drive as a local folder.

The CLI supervises ``wd-fs``, a helper that serves the drive over NFSv3 on
127.0.0.1 for the kernel's own NFS client and never touches the network.
The supervisor (this module, run as its own process) lists the drive into
``snapshot.json``, answers the helper's requests for blocks over a Unix
socket, follows the drive's change feed, keeps the block cache under its
limit, and mounts and watches the folder.

Block ``i`` of a version is bytes ``[i * B, (i + 1) * B)``. Blocks are
fetched by ranged GETs pinned to the version (``If-Match``), written to a
temporary name and renamed into ``<cache>/objects/block/<document>/
<revision>/<index>``; ``wd-fs`` accepts a block only at its exact length.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import random
import re
import select
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
import unicodedata
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Callable

from ._channel import DEFAULT_BASE_URL
from ._messages import local_message
from ._time_scale import scaled
from ._version import __version__
from .errors import CLIError, usage
from . import mount_lease as lease_reasons
from .mount_lease import LeaseBoundAPI, MountLease, MountLeaseLost, NativePermissionPipe
from .mount_sync import LIVE_QUIET, LIVE_SECONDS, MountPaused, MountViewChanged, pause_reason, public_conflicts, status_of
from . import mount_status, recovery_names
from .mount_watch import Watch, capabilities, features, poll_seconds
from .updates import SAFE, version as cli_version

INSTALLED_SUPERVISOR = "exec(" + repr(SAFE + (
    "import runpy; module = sys.argv[2]; sys.argv[:] = [module, sys.argv[3]]; "
    "runpy.run_module(module, run_name='__main__', alter_sys=True)"
)) + ")"

MIB = 1024 * 1024
BLOCK = 8 * MIB
# Fetch adjacent ranges together to reduce request overhead.
FETCH_MAX = 64 * MIB
# A read must finish inside the helper's 40 s READ deadline; read-ahead
# runs in the background and may take longer.
READ_DEADLINE = 35.0
AHEAD_DEADLINE = 100.0
# Temporary block files older than this are left by a crash.
TMP_STALE = 600.0
# Helper restarts in a row before the supervisor gives up.
RESTARTS_MAX = 5
# A FUSE helper's exit status once its folder was unmounted (not a crash).
UNMOUNTED = 4
MOUNT_PERMISSION_ENDED = 5
# Read-ahead runs are shorter than a read's run: a read that catches up
# with one waits for all of it, inside its 35 s (32 MiB at 1 MB/s).
AHEAD_MAX = 32 * MIB
# Where this build's install commands are (a missing helper points there).
RELEASES_URL = DEFAULT_BASE_URL + "/v1/releases"
# The helper's whole environment: only where fusermount3 may be.
# Written by `unmount` while it unmounts (see `finish`).
UNMOUNTING = "unmounting"
HELPER_ENV = {"PATH": "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
CACHE_DEFAULT = 10 * 1024 * MIB
CACHE_MIN = 256 * MIB
POLL_MIN, POLL_MAX = 30.0, 300.0
# The server can withhold drive-wide notifications from a folder grant.
# Bound its active polling independently of quiet full-drive mounts.
SCOPED_POLL_MAX = 15.0
# With a long-poll, the timer read only backs up a watcher that stopped.
LONGPOLL_BACKSTOP = 3600.0
# Idle (no change stream, no feed reads) after this long with no kernel call,
# open file or unsaved change, and no process holding a file or working
# folder in the mount (checked every HOLDERS_EVERY once quiet).
IDLE_AFTER = 120.0
HOLDERS_EVERY = 30.0
# Wall time running this far ahead of the monotonic clock: the system slept.
SLEPT_AFTER = 30.0
# How long after a holders probe its own lookups' activity notes arrive.
PROBE_GRACE = 5.0
OLD_SERVER_POLL = 60.0
WATCH_EVERY = 3.0
EVICT_EVERY = 120.0
SNAPSHOT_VERSION = 4
NAME_MAX = 255
SOCKET_PATH_MAX = 100
# Largest readable/recoverable file. Writable helpers also enforce the
# current service limit; keep old local files readable if that limit falls.
MAX_FILE = 1 << 44
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
REVISION = re.compile(r"[1-9][0-9]{0,18}")
CONTENT_RANGE = re.compile(r"bytes (\d+)-(\d+)/(\d+)")
SCOPED_RESUME_ENV = "FLASHDRIVE_MOUNT_SCOPED_RESUME"


# Paths ------------------------------------------------------------------


def tracked_api(config, base_url: str, token: str, kind: str):
    """An API client whose requests say they come from a mount."""
    from .api import API

    return API(base_url, token, kind, source="mount")


def supervisor_environment(base_url: str) -> dict[str, str]:
    """Bind a newly requested mount's inherited credentials to its explicit origin."""
    from flashdrive._environment import connection_environment
    from .config import origin

    key, token, _ = connection_environment(explicit_base=True, session=True)
    env = {**os.environ, "FLASHDRIVE_BASE_URL": origin(base_url),
           "FLASHDRIVE_API_KEY": key or "", "FLASHDRIVE_ACCESS_TOKEN": token or ""}
    env.pop(SCOPED_RESUME_ENV, None)
    return env


def supervisor_api(config, base_url: str):
    """A restart must not use credentials configured for another mount origin."""
    from .config import origin

    target = origin(base_url)
    if origin(config.get("base_url") or "") != target:
        raise usage(local_message("mount_credential_origin_mismatch"))
    kind, token = config.credentials()
    return tracked_api(config, target, token, kind)


def saved_mount_environment(config_root: Path, record: dict) -> dict[str, str]:
    """Resume a mount with its recorded origin and saved profile credentials."""
    from .config import origin

    if not isinstance(record.get("profile"), str) or not record["profile"]:
        raise usage("The saved mount has no profile. Its recovery files are unchanged.")
    suffixes = ("_API_KEY", "_ACCESS_TOKEN", "_BASE_URL")
    # Saved mounts never inherit credentials from a retired environment namespace.
    retired_prefixes = {
        "eea2afc883687950da271468f4040eb09b1995af8ba27811d633336f4be1e1ef",
        "fa5842ffd897c0b9b05c0231402f11d195a4b77a51c0fd3016b2f4aa742a3ef1",
        "8ef5e1f3cf075eea32e5401866e02fa6d6bab6cd5a49ddb76e83e09196f45457",
    }
    env = dict(os.environ)
    env.pop(SCOPED_RESUME_ENV, None)
    for key in os.environ:
        for suffix in suffixes:
            if key.endswith(suffix):
                prefix = key[:-len(suffix)]
                if prefix == "FLASHDRIVE" or hashlib.sha256(os.fsencode(prefix)).hexdigest() in retired_prefixes:
                    env.pop(key)
                break
    env["FLASHDRIVE_CONFIG_DIR"] = str(config_root)
    env["FLASHDRIVE_BASE_URL"] = origin(record.get("base_url") or "")
    return env


def scoped_resume_api(config, record: dict, token: str):
    from .config import origin

    target = origin(record["base_url"])
    if origin(config.get("base_url") or "") != target:
        raise usage(local_message("mount_credential_origin_mismatch"))
    if not token or any(char.isspace() for char in token):
        raise usage("Set FLASHDRIVE_API_KEY to a sandbox token for the saved mount.")
    api = tracked_api(config, target, token, "key")
    try:
        scope = api.discover().get("sandbox")
        access = scope.get("access") if isinstance(scope, dict) else None
        if (
            not isinstance(scope, dict)
            or scope.get("drive_id") != record["drive"]
            or "folder_id" not in scope
            or scope["folder_id"] != record.get("root_folder")
            or access not in ("read", "read_write")
            or (access == "read" and record.get("read_only") is not True)
        ):
            raise usage("Use a sandbox token for the same drive and folder with access suitable for the saved mount.")
    except BaseException:
        api.close()
        raise
    return api


def mount_restart_environment(config_root: Path, record: dict) -> dict[str, str]:
    from .config import Config

    env = saved_mount_environment(config_root, record)
    saved = Config.read(config_root / "credentials.json", {}).get(record["profile"])
    if isinstance(saved, dict) and saved.get("origin") == env["FLASHDRIVE_BASE_URL"]:
        if saved.get("kind") == "browser":
            return env
        token = saved.get("token")
        if (saved.get("kind") in ("key", "session") and isinstance(token, str)
                and token and not any(c.isspace() for c in token)):
            return env
    raise CLIError("login_required", local_message("log_in_or_provide_credentials_for_this_api"))


def mounts_root(config_root: Path) -> Path:
    return Path(os.environ.get("FLASHDRIVE_MOUNTS_DIR") or config_root / "mounts")


def cache_root() -> Path:
    explicit = os.environ.get("FLASHDRIVE_CACHE_DIR")
    if explicit:
        return Path(explicit)
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "flashdrive"
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "flashdrive"


def mount_id(folder: Path) -> str:
    return hashlib.sha256(str(folder).encode()).hexdigest()[:16]


def private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path, 0o700)
    return path


def write_json(path: Path, value) -> None:
    """Whole or not at all: a temporary file renamed into place."""
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(value, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def read_json(path: Path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


# The layout of the files under a mount's state folder and a working copy's
# manifest. A file written by a newer CLI is refused rather than misread; a
# file from before versioning (no envelope) is version 0 and reads as is.
STATE_VERSION = 6
# Moving forward is one-way: an older CLI reads a newer layout unchecked.


def write_state(path: Path, value) -> None:
    write_json(path, {"state_version": STATE_VERSION, "data": value})


def read_state(path: Path, default=None):
    from .mount_sync_scope import SCHEMA as GIT_SCOPE_SCHEMA
    try:
        v = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default
    except (OSError, ValueError) as error:
        raise CLIError("state_invalid", "the saved state cannot be read; the original file is kept", exit_code=1) from error
    if isinstance(v, dict) and "state_version" in v:
        if set(v) != {"state_version", "data"} or type(v["state_version"]) is not int or v["state_version"] < 0:
            raise CLIError("state_invalid", "the saved state envelope is unsupported; the original file is kept", exit_code=1)
        scoped_outbox = (path.name == "outbox.json" and v["state_version"] in {3, 4}
                         and isinstance(v["data"], dict) and isinstance(v["data"].get("git_scope"), dict)
                         and v["data"]["git_scope"].get("schema") == GIT_SCOPE_SCHEMA)
        lazy_state = v["state_version"] == 5 and path.name in {"drive.json", "shown.json", "outbox.json", "directory-observation.json"}
        if v["state_version"] > STATE_VERSION and not scoped_outbox and not lazy_state:
            raise CLIError("state_too_new", local_message("state_too_new", str(path), v["state_version"]), exit_code=1)
        return v["data"]
    return v


def validate_mount_layout(state: Path) -> bool:
    """Check owned schemas before rewriting state. True needs legacy recovery."""
    for name in ("mount.json", "drive.json", "shown.json", "outbox.json", "aliases.json", "commits.json",
                 "intents.json", "dirmap.json", "conflicts.json"):
        if (state / name).exists():
            if not isinstance(read_state(state / name), dict):
                raise CLIError("state_invalid", "the saved mount state is unsupported; the original file is kept", exit_code=1)
    snapshot = state / "snapshot.json"
    if not snapshot.exists():
        if (state / "changes.log").exists():
            raise CLIError("state_invalid", "the namespace log has no snapshot; the original files are kept", exit_code=1)
        return False
    value = read_json(snapshot)
    version = value.get("version") if isinstance(value, dict) else None
    if type(version) is not int or version not in {1, 2, 3, SNAPSHOT_VERSION, 5}:
        raise CLIError("state_invalid", "the snapshot schema is unsupported; the original files are kept", exit_code=1)
    return version < 3 and (state / "changes.log").exists()


def helper_info(helper: str, why: dict | None = None) -> dict | None:
    """What `wd-fs version` says, or None when it cannot say: a helper older
    than that command or not a helper (``why["reason"]`` "unknown_helper"),
    or one that could not run here, such as another architecture or a slow
    first start ("helper_did_not_run")."""
    why = why if why is not None else {}
    why["reason"] = "helper_did_not_run"
    try:
        done = subprocess.run(
            [helper, "version"], capture_output=True, text=True, timeout=5,
            stdin=subprocess.DEVNULL, env=HELPER_ENV,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    why["reason"] = "unknown_helper"
    try:
        found = json.loads((done.stdout.splitlines() or [""])[0])
    except ValueError:
        return None
    if (
        done.returncode != 0
        or not isinstance(found, dict)
        or found.get("name") != "wd-fs"
        or type(found.get("protocol")) is not int
        or not isinstance(found.get("version"), str)
    ):
        return None
    return {"version": found["version"], "protocol": found["protocol"]}


def helper_features(helper: str) -> list[str]:
    """The optional abilities `wd-fs version` names (none when it cannot say)."""
    try:
        done = subprocess.run(
            [helper, "version"], capture_output=True, text=True, timeout=5,
            stdin=subprocess.DEVNULL, env=HELPER_ENV,
        )
        found = json.loads((done.stdout.splitlines() or [""])[0]) if done.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return []
    features = found.get("features") if isinstance(found, dict) else None
    return [f for f in features if isinstance(f, str)] if isinstance(features, list) else []


def icon_args(fuse: bool, helper: str) -> list[str]:
    """Finder shows a drive with our icon: macOS NFS mounts, from a helper
    that serves it (older ones would refuse the option)."""
    icon = volume_icon() if sys.platform == "darwin" and not fuse else None
    return ["--volume-icon", icon] if icon and "volume_icon" in helper_features(helper) else []


def volume_icon() -> str | None:
    """The icon a mount shows in Finder (MNTICON1): shipped in the package,
    or from the source tree when run from it."""
    here = Path(__file__).resolve().parent
    for p in (here / "assets" / "VolumeIcon.icns",
              here.parent.parent / "assets" / "volume-icon" / "VolumeIcon.icns"):
        if p.is_file():
            return str(p)
    return None


def usable_helper() -> str:
    """The helper a new mount starts, refused before anything is mounted when
    it is missing or speaks no protocol this CLI does (the ready line is
    checked again when it starts)."""
    helper = find_helper()
    if not helper:
        raise CLIError("mount_helper_missing", missing_helper_message(), exit_code=2)
    why: dict = {}
    info = helper_info(helper, why)
    if info is None or info["protocol"] not in HELPER_PROTOCOLS:
        raise CLIError(
            "mount_helper_version",
            local_message("mount_helper_version", info["version"] if info else "older", info["protocol"] if info else "unknown"),
            exit_code=2,
            details={
                "helper": helper,
                "reason": "protocol" if info else why["reason"],
                "helper_protocol": info["protocol"] if info else None,
                "protocols": sorted(HELPER_PROTOCOLS),
            },
        )
    return helper


def missing_helper_message() -> str:
    """Why no helper: a FLASHDRIVE_WD_FS that names no executable, or an
    install from a package without one."""
    explicit = os.environ.get("FLASHDRIVE_WD_FS")
    if explicit:
        return local_message("mount_helper_override_missing", explicit)
    return local_message("mount_helper_missing", RELEASES_URL)


def find_helper() -> str | None:
    explicit = os.environ.get("FLASHDRIVE_WD_FS")
    if explicit:
        return explicit if os.access(explicit, os.X_OK) else None
    beside = Path(__file__).parent / "bin" / "wd-fs"
    if os.access(beside, os.X_OK):
        return str(beside)
    return shutil.which("wd-fs")


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


# The drive's tree -------------------------------------------------------


def valid_name(name: str) -> bool:
    return (
        bool(name)
        and name not in {".", ".."}
        and len(name.encode()) <= NAME_MAX
        and not any(c in "/\\" or ord(c) < 32 or ord(c) == 127 for c in name)
    )


def with_suffix(name: str, tag: str) -> str:
    """``report.pdf`` and ``1a2b3c4d`` give ``report (1a2b3c4d).pdf``."""
    stem, dot, ext = name.rpartition(".")
    if not dot or not stem:
        return f"{name} ({tag})"
    return f"{stem} ({tag}).{ext}"


def iso_ms(value) -> int:
    if not isinstance(value, str):
        return 0
    try:
        return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp() * 1000)
    except ValueError:
        return 0


def doc_record(row: dict) -> dict | None:
    """What the mount keeps of a document row; None when it has no original
    to read (text written as JSON has a size but no original) or a field
    the mount cannot use."""
    # The bytes' revision: text extracted later lands as a newer
    # latest_revision of the same bytes, which is no change to the file.
    size, fmt = row.get("source_bytes"), row.get("source_format")
    revision = str(row.get("content_revision") or row.get("latest_revision"))
    document_revision = str(row.get("latest_revision") or row.get("revision"))
    if size is None or fmt in {None, "text"} or not REVISION.fullmatch(revision):
        return None
    try:
        size = int(size)
    except (TypeError, ValueError):
        return None
    if not 0 <= size <= MAX_FILE or not UUID.fullmatch(str(row.get("id"))):
        return None
    return {
        "folder": row.get("folder_id"),
        "filename": row.get("filename"),
        "external_id": row.get("external_id"),
        "revision": revision,
        "document_revision": document_revision if REVISION.fullmatch(document_revision) else None,
        "size": size,
        "format": row.get("source_format"),
        "mtime": iso_ms(row.get("updated_at")),
    }


def doc_name(doc_id: str, d: dict) -> str:
    name = d.get("filename") or ""
    if not valid_name(name):
        ext = (d.get("external_id") or "").rstrip("/").rsplit("/", 1)[-1]
        name = ext if valid_name(ext) else doc_id
    return name


def folder_observation(folder_id, row):
    from .mount_sync import revision_token
    version = revision_token(row.get("version"))
    return {"id": folder_id, "version": version} if version else None


class Tree:
    """Folders by parent and name, documents by folder and file name, as
    the Console shows them. ``layout()`` gives every path.

    The supervisor's tree is changed only under ``metadata_lock``:
    lazy directory observation (mount_lazy.unchanged) relies on it."""

    def __init__(self, folders=None, documents=None, hidden=0, root=None, lazy=False, loaded=None, observations=None):
        self.folders: dict[str, dict] = folders or {}
        self.documents: dict[str, dict] = documents or {}
        self.hidden = hidden
        # A folder-scoped sandbox token's folder: shown as the mount's root
        # (kept as None in the tree), and named again in requests that make
        # something at the root.
        self.root: str | None = root
        self.lazy = lazy
        self.loaded = set(loaded or [])
        self.observations = observations or {}

    def to_json(self):
        value = {"folders": self.folders, "documents": self.documents, "hidden": self.hidden, "root": self.root}
        if self.lazy:
            value.update(lazy_directories=True, loaded_directories=sorted(self.loaded, key=lambda v: v or ""),
                         directory_observations=self.observations)
        return value

    @classmethod
    def from_json(cls, v):
        return cls(v.get("folders", {}), v.get("documents", {}), v.get("hidden", 0), v.get("root"),
                   v.get("lazy_directories") is True, v.get("loaded_directories", []), v.get("directory_observations", {}))

    def norm(self, folder):
        """A folder id as the tree keeps it (the root folder is None)."""
        return None if folder == self.root else folder

    def api_folder(self, folder):
        """A folder id as the API wants it (None is the root folder)."""
        return self.root if folder is None else folder

    def layout(self, fold=None):
        """``(dirs, files, skipped)``: folder id to path, document id to
        path. Names a mount cannot hold, folders whose parent is unknown
        and what lies below them are skipped and counted. A name taken in a
        folder (by a folder, or a document with a smaller id) gets the
        document's id prefix. ``fold`` gives the key a file system compares
        names by (one ignoring case or Unicode form takes them as one)."""
        fold = fold or (lambda n: n)
        dirs: dict[str, str] = {}
        skipped = 0
        children: dict[str | None, list[str]] = {}
        for fid, f in self.folders.items():
            children.setdefault(f.get("parent"), []).append(fid)
        taken: dict[str, set[str]] = {"/": set()}
        stack: list[tuple[str | None, str]] = [(None, "/")]
        reached = 0
        while stack:
            parent, base = stack.pop()
            for fid in sorted(children.get(parent, []), key=lambda i: (self.folders[i].get("name") or "", i)):
                reached += 1
                name = self.folders[fid].get("name") or ""
                if not valid_name(name) or fold(name) in taken[base]:
                    skipped += 1
                    continue
                taken[base].add(fold(name))
                path = ("" if base == "/" else base) + "/" + name
                dirs[fid] = path
                taken[path] = set()
                stack.append((fid, path))
        skipped += len(self.folders) - reached
        files: dict[str, str] = {}
        for doc_id in sorted(self.documents):
            d = self.documents[doc_id]
            folder = d.get("folder")
            found = "/" if folder is None else dirs.get(folder)
            if found is None:
                skipped += 1
                continue
            base = found
            name = doc_name(doc_id, d)
            if fold(name) in taken[base]:
                name = with_suffix(name, doc_id.replace("-", "")[:8])
            if fold(name) in taken[base] or len(name.encode()) > NAME_MAX:
                skipped += 1
                continue
            taken[base].add(fold(name))
            files[doc_id] = ("" if base == "/" else base) + "/" + name
        return dirs, files, skipped

    def snapshot(self, commit: str, block: int = BLOCK):
        dirs, files, skipped = self.layout()
        # A folder's time is its newest file's (the drive keeps none).
        newest: dict[str, int] = {}
        for doc_id, path in files.items():
            t = self.documents[doc_id].get("mtime", 0)
            up = path.rsplit("/", 1)[0]
            while up:
                newest[up] = max(newest.get(up, 0), t)
                up = up.rsplit("/", 1)[0]
        entries = [{"kind": "dir", "path": p, "mtime": newest.get(p, 0),
                    "folder": folder_observation(fid, self.folders[fid])}
                   for fid, p in sorted(dirs.items(), key=lambda item: item[1])]
        for doc_id, path in sorted(files.items(), key=lambda kv: kv[1]):
            d = self.documents[doc_id]
            entries.append(
                {
                    "kind": "file",
                    "path": path,
                    "size": d["size"],
                    "source": f"v:{doc_id}:{d['revision']}",
                    "document_revision": d.get("document_revision"),
                    "mtime": d.get("mtime", 0),
                }
            )
        return {"version": 5 if self.lazy else SNAPSHOT_VERSION, "commit": commit, "block_size": block,
                **({"lazy_directories": True} if self.lazy else {}), "entries": entries}, skipped


def remote_changes(old: Tree, new: Tree) -> list[dict]:
    """What the helper must change to show ``new`` instead of ``old``:
    removals first (a path may be taken again), then folders, then files."""
    od, of, _ = old.layout()
    nd, nf, _ = new.layout()
    gone, made = [], []
    for doc_id, path in of.items():
        if nf.get(doc_id) != path:
            gone.append({"op": "gone", "path": path})
    for doc_id, path in nf.items():
        d, before = new.documents[doc_id], old.documents.get(doc_id)
        if (of.get(doc_id) != path or before is None or before["revision"] != d["revision"]
                or before.get("document_revision") != d.get("document_revision") or before["size"] != d["size"]):
            made.append({"op": "file", "path": path, "source": f"v:{doc_id}:{d['revision']}",
                         "document_revision": d.get("document_revision"), "size": d["size"], "mtime": d.get("mtime", 0)})
    # Remove empty directories only after their old children. The helper keeps
    # a nonempty directory and every unsaved draft instead of dropping it.
    gone += [{"op": "gone", "path": p} for fid, p in
             sorted(od.items(), key=lambda item: (-item[1].count("/"), item[1])) if nd.get(fid) != p]
    dirs = [{"op": "dir", "path": p, "folder": folder_observation(fid, new.folders[fid])}
            for fid, p in sorted(nd.items(), key=lambda kv: kv[1])
            if od.get(fid) != p or old.folders.get(fid) != new.folders[fid]]
    return gone + dirs + made


# Requests ---------------------------------------------------------------


class Counter:
    def __init__(self):
        self.lock = threading.Lock()
        self.requests: dict[str, int] = {}
        self.bytes = 0

    def add(self, kind: str, n: int = 1, fetched: int = 0):
        with self.lock:
            self.requests[kind] = self.requests.get(kind, 0) + n
            self.bytes += fetched

    def to_json(self):
        with self.lock:
            return {"requests": dict(self.requests), "fetched_bytes": self.bytes}


def paged(api, path, params, counter, kind):
    params = dict(params)
    seen = set()
    while True:
        counter.add(kind)
        page = api.request("GET", path, params=params)[0]
        yield from page.get("data") or []
        cursor = page.get("next_cursor")
        if not cursor or cursor in seen:
            return
        seen.add(cursor)
        params["cursor"] = cursor


# Change kinds this client applies; any other is a newer server's, ignored.
DOC_KINDS = {"upsert", "delete"}
FOLDER_KINDS = {"folder_created", "folder_renamed", "folder_moved", "folder_deleted"}
# A cursor the feed can no longer continue from (older than its tombstones,
# or signed with a retired key): the drive is listed again in place.
RESET_CODES = {"cursor_reset", "invalid_cursor"}
# Feed version 2 has folder rows and document fields; an older server
# ignores the parameter.
FEED = {"version": 2}
# A row with all of these needs no GET of its document.
ROW_FIELDS = {"source_bytes", "source_format", "content_revision", "updated_at", "folder_id", "filename"}


class JournalTooNew(OSError):
    """The helper could not read the mount's change journal because a newer
    FlashDrive wrote a change kind it does not know. The journal is kept as
    it is; only a newer helper can replay it."""

    def __init__(self):
        super().__init__(local_message("mount_journal_newer"))


# How a helper's change-journal parser (serde) names a change kind it does
# not know, e.g. "wd-fs: loading the mount's changes: changes.log: unknown
# variant `namespacerescued`, expected one of `gitmutation`, ... at line 1
# column 25". Nothing else in the helper's startup says "unknown variant"
# after "changes.log: ".
JOURNAL_UNKNOWN_KIND = re.compile(rb"changes\.log: unknown variant `[^`\n]+`, expected ")


def journal_too_new(log: Path, start: int) -> bool:
    """Whether the helper output appended to ``log`` from ``start`` reports
    a change journal written by a newer FlashDrive."""
    try:
        with open(log, "rb") as f:
            f.seek(start)
            text = f.read(256 * 1024)
    except OSError:
        return False
    return JOURNAL_UNKNOWN_KIND.search(text) is not None


class FeedReset(Exception):
    """The feed cannot continue from this cursor: list the drive again."""


def feed_cursor(api, drive, counter, meta: dict | None = None) -> str:
    counter.add("feed")
    page = api.request("GET", f"/v1/drives/{drive}/changes", params=FEED)[0]
    if meta is not None:
        meta["ticket"] = page.get("longpoll_ticket")
    return page["cursor"]


def drop_folder(tree: "Tree", folder: str) -> None:
    """A folder deleted on the drive, with everything below it (its later
    document tombstones then find nothing)."""
    gone = {folder}
    while True:
        more = {f for f, v in tree.folders.items() if v.get("parent") in gone} - gone
        if not more:
            break
        gone |= more
    for f in gone:
        tree.folders.pop(f, None)
        tree.loaded.discard(f)
        tree.observations.pop(f, None)
    for d in [d for d, rec in tree.documents.items() if rec.get("folder") in gone]:
        del tree.documents[d]


def list_into(api, drive, tree: "Tree", folder: str, counter) -> None:
    """A folder that came into view (moved in from outside a folder token's
    subtree): what it holds was never in this mount's feed."""
    queue = [folder]
    while queue:
        here = queue.pop()
        for f in paged(api, f"/v1/drives/{drive}/folders", {"limit": 100, "parent_folder_id": here}, counter, "folders"):
            if isinstance(f.get("id"), str) and f["id"] not in tree.folders:
                tree.folders[f["id"]] = {"name": f.get("name"), "parent": tree.norm(f.get("parent_folder_id")), "version": f.get("version")}
                queue.append(f["id"])
        for row in paged(api, f"/v1/drives/{drive}/documents", {"limit": 100, "folder_id": here}, counter, "documents"):
            rec = doc_record(row)
            if rec is not None:
                rec["folder"] = tree.norm(rec["folder"])
                tree.documents[row["id"]] = rec


def list_folders(api, drive, counter, root=None) -> dict[str, dict]:
    """Every folder (below ``root`` for a folder-scoped token), level by level."""
    folders: dict[str, dict] = {}
    queue: list[str | None] = [root]
    norm = Tree(root=root).norm
    while queue:
        parent = queue.pop()
        params = {"limit": 100, **({"parent_folder_id": parent} if parent else {})}
        for f in paged(api, f"/v1/drives/{drive}/folders", params, counter, "folders"):
            if f.get("id") in folders or f.get("id") == root:
                continue
            folders[f["id"]] = {"name": f.get("name"), "parent": norm(f.get("parent_folder_id")), "version": f.get("version")}
            queue.append(f["id"])
    return folders


def list_tree(api, drive, counter, progress=None, root=None) -> Tree:
    """The whole drive: folders level by level, then documents by page. With
    ``root`` (a folder-scoped sandbox token's folder) only that folder's
    subtree: the token sees documents one folder at a time."""
    tree = Tree(root=root)
    tree.folders = list_folders(api, drive, counter, root)
    pages: list[dict] = [{"limit": 100}] if root is None else [{"limit": 100, "folder_id": f} for f in [root, *tree.folders]]
    for params in pages:
        for row in paged(api, f"/v1/drives/{drive}/documents", params, counter, "documents"):
            rec = doc_record(row)
            if rec is None:
                tree.hidden += 1
                continue
            rec["folder"] = tree.norm(rec["folder"])
            tree.documents[row["id"]] = rec
            if progress and len(tree.documents) % 5000 == 0:
                progress(len(tree.documents))
    return tree


def ensure_folder(api, drive, tree: Tree, folder_id, counter):
    """Fetches a folder the tree does not know, and those above it."""
    while folder_id and folder_id != tree.root and folder_id not in tree.folders:
        counter.add("folder")
        try:
            f = api.request("GET", f"/v1/drives/{drive}/folders/{folder_id}")[0]
        except CLIError as e:
            if e.error.get("code") in {"not_found", "folder_not_found"}:
                return
            raise
        tree.folders[folder_id] = {"name": f.get("name"), "parent": tree.norm(f.get("parent_folder_id")), "version": f.get("version")}
        folder_id = f.get("parent_folder_id")


def follow_folder(api, drive, new: Tree, kind: str, folder: str, c: dict, counter, need: set) -> None:
    """One folder row. Created, renamed and moved all carry the folder as it
    is now (the feed is state-based)."""
    if kind == "folder_deleted":
        if folder == new.root:
            # A folder token's own folder is gone: nothing is left to show.
            new.folders.clear()
            new.documents.clear()
        else:
            drop_folder(new, folder)
        return
    if folder == new.root:
        return
    name, parent, version = c.get("name"), c.get("parent_folder_id"), c.get("version")
    if not isinstance(name, str) or "parent_folder_id" not in c or version is None:
        # A row without its fields: the folder as the drive has it.
        counter.add("folder")
        try:
            f = api.request("GET", f"/v1/drives/{drive}/folders/{folder}")[0]
        except CLIError as e:
            if e.error.get("code") in {"not_found", "folder_not_found"}:
                drop_folder(new, folder)
                return
            raise
        name, parent, version = f.get("name"), f.get("parent_folder_id"), f.get("version")
    appeared = folder not in new.folders
    new.folders[folder] = {"name": name, "parent": new.norm(parent), "version": version}
    need.add(new.norm(parent))
    if appeared and kind != "folder_created" and not new.lazy:
        list_into(api, drive, new, folder, counter)


def follow_feed(api, drive, tree: Tree, cursor: str, counter, meta: dict | None = None, capture=None) -> tuple[Tree, str, int]:
    """Applies the feed since ``cursor`` to a copy of the tree: the new
    tree, the next cursor, and how many changes were read. ``meta`` gets
    the last page's long-poll ticket. FeedReset when the cursor is too old."""
    if capture is not None:
        capture.reset(tree, cursor)
    new = Tree.from_json(json.loads(json.dumps(tree.to_json())))
    read = 0
    pages = 0
    # Folders rows refer to, fetched only if no row of this read brought
    # them (one transaction's rows can name a parent before it arrives).
    need: set = set()
    seen: set = set()
    while True:
        counter.add("feed")
        try:
            page = api.request("GET", f"/v1/drives/{drive}/changes",
                               params={**FEED, "cursor": cursor, "limit": 1000})[0]
        except CLIError as e:
            if e.error.get("code") in RESET_CODES:
                raise FeedReset(e.error.get("code")) from None
            raise
        if capture is not None:
            capture.page(page, cursor)
        pages += 1
        for c in page.get("changes") or []:
            previous = capture.before(new, c) if capture is not None else None
            try:
                kind = c.get("kind", "upsert")
                if kind in FOLDER_KINDS:
                    folder = c.get("folder_id")
                    if isinstance(folder, str):
                        read += 1
                        if (new.lazy and folder not in new.folders and folder != new.root
                                and new.norm(c.get("parent_folder_id")) not in new.loaded):
                            continue
                        seen.add(folder)
                        follow_folder(api, drive, new, kind, folder, c, counter, need)
                    continue
                doc_id = c.get("document_id")
                if kind not in DOC_KINDS or not isinstance(doc_id, str):
                    continue
                read += 1
                if new.lazy and doc_id not in new.documents and new.norm(c.get("folder_id")) not in new.loaded:
                    continue
                if kind == "delete":
                    new.documents.pop(doc_id, None)
                    continue
                known = new.documents.get(doc_id)
                if (
                    known
                    and known["revision"] == str(c.get("content_revision") or c.get("revision"))
                    and known.get("document_revision") == str(c.get("revision"))
                    and known["folder"] == new.norm(c.get("folder_id"))
                    and known["filename"] == c.get("filename")
                ):
                    continue
                if ROW_FIELDS <= c.keys():
                    # The row carries the document's fields: no GET needed.
                    rec = doc_record({**c, "id": doc_id})
                    if rec is None:
                        new.documents.pop(doc_id, None)
                    else:
                        rec["folder"] = new.norm(rec["folder"])
                        need.add(rec["folder"])
                        new.documents[doc_id] = rec
                    continue
                counter.add("document")
                try:
                    row = api.request("GET", f"/v1/drives/{drive}/documents/{doc_id}")[0]
                except CLIError as e:
                    if e.error.get("code") == "not_found":
                        new.documents.pop(doc_id, None)
                        continue
                    raise
                rec = doc_record(row)
                if rec is None:
                    new.documents.pop(doc_id, None)
                    continue
                rec["folder"] = new.norm(rec["folder"])
                need.add(rec["folder"])
                new.documents[doc_id] = rec
            finally:
                if new.lazy:
                    from .mount_lazy import note_change
                    note_change(new, c)
                if capture is not None:
                    capture.after(previous, new, c)
        cursor = page.get("cursor") or cursor
        complete = not page.get("has_more")
        if complete or (new.lazy and pages >= 8):
            for folder in need - seen:
                if capture is not None and folder is not None and folder not in new.folders:
                    from .mount_sync_scope import unavailable
                    raise unavailable()
                ensure_folder(api, drive, new, folder, counter)
            if meta is not None:
                meta["ticket"] = page.get("longpoll_ticket")
                meta["complete"] = complete
            return new, cursor, read


# The block cache ----------------------------------------------------------


class Stale(Exception):
    """The file changed on the drive: its pinned version is gone."""


class Blocks:
    """Fetches blocks into the cache: each missing run in one ranged GET,
    each block fetched once however many readers want it."""

    def __init__(self, api_ref, drive, cache: Path, counter: Counter, block=BLOCK):
        self.api_ref, self.drive, self.root, self.counter, self.block = api_ref, drive, cache, counter, block
        self.lock = threading.Lock()
        # Held while block folders are made or written, and while eviction
        # removes empty ones, so neither removes the other's folder.
        self.dirs = threading.Lock()
        self.inflight: dict[tuple, threading.Event] = {}
        self.fetched_since_evict = 0
        # The revision to fetch a version's blocks from, and its size: the
        # same (size None), or a newer one this mount made that equals it
        # where they are still read.
        self.resolve: Callable[[str, str], tuple[str, int | None]] = lambda document, revision: (revision, None)

    def path(self, document, revision, index) -> Path:
        return self.root / "objects" / "block" / document / revision / str(index)

    def length(self, index, size) -> int:
        return max(0, min(self.block, size - index * self.block))

    def present(self, document, revision, index, size) -> bool:
        try:
            return self.path(document, revision, index).stat().st_size == self.length(index, size)
        except OSError:
            return False

    def fetch(self, document: str, revision: str, size: int, first: int, count: int, ahead=False):
        if not UUID.fullmatch(document) or not REVISION.fullmatch(revision):
            raise ValueError("bad version")
        if not 0 <= size <= MAX_FILE or first < 0 or not 1 <= count <= 1024:
            raise ValueError("bad range")
        last = min(first + count, -(-size // self.block)) - 1
        wanted = [i for i in range(first, last + 1) if not self.present(document, revision, i, size)]
        mine, waits = [], []
        with self.lock:
            for i in wanted:
                key = (document, revision, i)
                if key in self.inflight:
                    waits.append(self.inflight[key])
                else:
                    self.inflight[key] = threading.Event()
                    mine.append(i)
        deadline = time.monotonic() + (AHEAD_DEADLINE if ahead else READ_DEADLINE)
        limit = max(1, (AHEAD_MAX if ahead else FETCH_MAX) // self.block)
        runs: list[list[int]] = []
        for i in mine:
            if runs and i == runs[-1][-1] + 1 and len(runs[-1]) < limit:
                runs[-1].append(i)
            else:
                runs.append([i])
        try:
            for run in runs:
                try:
                    self.fetch_run(document, revision, size, run[0], run[-1], deadline)
                finally:
                    # Readers waiting on these blocks go on as soon as they land.
                    self.release(document, revision, run)
        finally:
            for run in runs:
                self.release(document, revision, run)
        for ev in waits:
            ev.wait(max(0.0, deadline - time.monotonic()))
        missing = [i for i in wanted if not self.present(document, revision, i, size)]
        if missing:
            raise OSError(f"blocks {missing[0]}.. of {document} were not fetched")

    def carry(self, document, old, new, old_size, new_size, unchanged_to):
        """After this mount's own commit: blocks of the old revision wholly
        below ``unchanged_to`` hold the new revision's bytes too, so they are
        linked under its name instead of being fetched again."""
        same = unchanged_to >= old_size == new_size
        # Identical bytes (a move): the last, shorter block too.
        last = -(-old_size // self.block) if same else min(unchanged_to, old_size, new_size) // self.block
        with self.dirs:
            target = private_dir(self.path(document, new, 0).parent)
            for i in range(last):
                src = self.path(document, old, i)
                if self.present(document, old, i, old_size) and not (target / str(i)).exists():
                    try:
                        os.link(src, target / str(i))
                    except OSError:
                        pass

    def release(self, document, revision, run):
        with self.lock:
            for i in run:
                ev = self.inflight.pop((document, revision, i), None)
                if ev is not None:
                    ev.set()

    def fetch_run(self, document, revision, size, lo_block, hi_block, deadline):
        lo = lo_block * self.block
        hi = min(size, (hi_block + 1) * self.block) - 1
        source, source_size = self.resolve(document, revision)
        want_hi = hi
        if source_size is not None:
            # A newer revision of this mount's may be shorter: what lies past
            # its end is never read (the layer covers it), so it is zeros.
            hi = min(hi, source_size - 1)
        if hi < lo:
            return self.store(document, revision, size, lo_block, hi_block, lo, b"\0" * (want_hi - lo + 1))
        api = self.api_ref()
        self.counter.add("blocks", fetched=hi - lo + 1)
        try:
            content, headers = api.request(
                "GET",
                f"/v1/drives/{self.drive}/documents/{document}/source",
                headers={"Range": f"bytes={lo}-{hi}", "If-Match": f'"{source}"'},
                raw=True,
                deadline=deadline,
            )
        except CLIError as e:
            if e.error.get("code") in {"stale_version", "not_found"}:
                raise Stale(document) from None
            raise
        m = CONTENT_RANGE.fullmatch(headers.get("content-range", ""))
        # A newer revision of this mount's may be longer or shorter; only the
        # bytes asked for must be there.
        whole = int(m[3]) if m else -1
        if not m or (int(m[1]), int(m[2])) != (lo, hi) or (whole != size and source == revision) or len(content) != hi - lo + 1:
            raise OSError(f"the service did not answer bytes {lo}-{hi} of {document}")
        self.store(document, revision, size, lo_block, hi_block, lo, content + b"\0" * (want_hi - hi))

    def store(self, document, revision, size, lo_block, hi_block, lo, content):
        """Blocks ``lo_block..=hi_block`` of a version from ``content``
        (starting at byte ``lo``), each written whole and renamed in."""
        directory = self.path(document, revision, 0).parent
        for i in range(lo_block, hi_block + 1):
            start = i * self.block - lo
            data = content[start : start + self.length(i, size)]
            tmp = directory / f".{i}.{os.getpid()}.{uuid.uuid4().hex[:8]}"
            # The folder is made and the file created under the lock; once
            # the file is in it, eviction cannot remove the folder.
            with self.dirs:
                private_dir(directory)
                f = open(tmp, "wb")
            try:
                with f:
                    f.write(data)
                os.replace(tmp, directory / str(i))
            except OSError:
                tmp.unlink(missing_ok=True)
                raise
        with self.lock:
            self.fetched_since_evict += len(content)


def evict(
    cache: Path,
    limit: int,
    keep: frozenset[tuple[str, str]] | set[tuple[str, str]] = frozenset(),
    dirs: threading.Lock | None = None,
) -> int:
    """Removes the least recently used blocks until the cache is at 90% of
    its limit, never those of a version in ``keep``, and temporary files a
    crash left. Returns the cache's size. ``dirs`` is held while empty
    folders are removed (fetches make them under it)."""
    root = cache / "objects" / "block"
    entries = []
    total = 0
    now = time.time()
    for doc in root.glob("*") if root.exists() else []:
        for rev in doc.glob("*"):
            for blk in rev.iterdir():
                try:
                    st = blk.stat()
                except OSError:
                    continue
                if blk.name.startswith("."):
                    if now - st.st_mtime > TMP_STALE:
                        blk.unlink(missing_ok=True)
                        continue
                    total += st.st_size
                    continue
                total += st.st_size
                if (doc.name, rev.name) not in keep:
                    entries.append((st.st_mtime, st.st_size, blk))
    if total <= limit:
        return total
    entries.sort()
    target = int(limit * 0.9)
    for _, size, blk in entries:
        if total <= target:
            break
        try:
            blk.unlink()
            total -= size
        except OSError:
            pass
    with dirs or threading.Lock():
        for doc in root.glob("*"):
            for rev in doc.glob("*"):
                try:
                    rev.rmdir()
                except OSError:
                    pass
            try:
                doc.rmdir()
            except OSError:
                pass
    return total


# The kernel's mount -------------------------------------------------------


COMMAND_TIMED_OUT = 124


def run(cmd: list[str], timeout=60) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
    except subprocess.TimeoutExpired as e:
        return COMMAND_TIMED_OUT, str(e)
    except OSError as e:
        return 1, str(e)
    return p.returncode, (p.stdout + p.stderr).strip()


def nfs_options(port: int, read_only: bool) -> str:
    if sys.platform == "darwin":
        opts = [
            "vers=3", "tcp", f"port={port}", f"mountport={port}",
            # Advisory locks stay on this machine (SQLite, DuckDB lock).
            "locallocks",
            "rdirplus", "rsize=1048576", "wsize=1048576", "readahead=4",
            # Drive names are NFC; Finder and some programs send NFD.
            "nfc",
            # Keep the timeout above the helper's 45-second metadata deadline.
            # Local cached replies otherwise train macOS's RTT estimator to
            # time out a cold lookup in less than a second. The fixed timer
            # still bounds an unresponsive helper through this soft mount.
            "soft", "intr", "dumbtimer", "timeo=600", "retrans=2",
            # A peer can add a name after the kernel caches a failed lookup.
            "nonegnamecache",
        ]
    else:
        opts = [
            "vers=3", "proto=tcp", f"port={port}", f"mountport={port}", "mountproto=tcp",
            "nolock", "rsize=1048576", "wsize=1048576",
            "soft", "timeo=600", "retrans=2",
        ]
    # The helper applies peer updates independently of the kernel. Ask it for
    # current attributes so cached sizes cannot hide a newly published file.
    opts.append("actimeo=0")
    if read_only:
        opts.insert(0, "rdonly" if sys.platform == "darwin" else "ro")
    return ",".join(opts)


def kernel_mount(port: int, export: str, folder: Path, read_only: bool) -> str | None:
    # 127.0.0.1, not localhost: another user could listen on [::1]:port.
    source = f"127.0.0.1:{export}"
    if sys.platform == "darwin":
        code, out = run(["/sbin/mount_nfs", "-o", nfs_options(port, read_only), source, str(folder)])
    else:
        code, out = run(["mount", "-t", "nfs", "-o", nfs_options(port, read_only), source, str(folder)])
    return None if code == 0 else (out or f"mount exited with {code}")


FOLDER_MODE = "folder_mode.json"


def guard_folder(state: Path, folder: Path) -> None:
    """A stopped mount's folder (its lease ended, or it failed) is made
    read-only for its owner, best effort, so a program still writing into it
    fails loudly instead of leaving a file the drive never gets; the mode it
    had is kept in the mount's state and restored by release_folder."""
    try:
        st = os.lstat(folder)
        if not stat.S_ISDIR(st.st_mode) or any(folder.iterdir()):
            return
        if read_state(state / FOLDER_MODE, None) is None:
            write_state(state / FOLDER_MODE, {"mode": stat.S_IMODE(st.st_mode)})
        os.chmod(folder, stat.S_IMODE(st.st_mode) & ~0o222)
    except (OSError, CLIError):
        pass


def release_folder(state: Path, folder: Path) -> None:
    """Gives a folder guard_folder made read-only its mode back (before it
    is mounted or resumed again)."""
    try:
        saved = read_state(state / FOLDER_MODE, None)
    except CLIError:
        saved = None
    if not isinstance(saved, dict) or not isinstance(saved.get("mode"), int):
        return
    try:
        if stat.S_ISDIR(os.lstat(folder).st_mode):
            os.chmod(folder, saved["mode"] & 0o7777)
        (state / FOLDER_MODE).unlink(missing_ok=True)
    except OSError:
        pass


def folder_entries(folder: Path, most: int = 5) -> str:
    """Up to ``most`` names in a folder, for a message."""
    names = sorted(p.name for p in folder.iterdir())
    shown = ", ".join(names[:most])
    return shown + (f" and {len(names) - most} more" if len(names) > most else "")


def kernel_unmount(folder: Path | str, force=False) -> str | None:
    if sys.platform != "darwin" and os.geteuid() != 0:
        # A FUSE mount made without root is undone by its own helper.
        code, out = run(["fusermount3", "-u"] + (["-z"] if force else []) + [str(folder)])
        return None if code == 0 else (out or f"fusermount3 exited with {code}")
    cmd = ["/sbin/umount" if sys.platform == "darwin" else "umount"]
    if force:
        cmd.append("-f" if sys.platform == "darwin" else "-l")
    code, out = run(cmd + [str(folder)])
    if sys.platform == "darwin" and code == COMMAND_TIMED_OUT:
        return local_message("macos_unmount_timeout")
    return None if code == 0 else (out or f"umount exited with {code}")


def volume_holders(folder: Path) -> list[dict] | None:
    """The programs with files open on a mount (lsof: names, pids and
    whether a file is open for writing; no paths or arguments). None when
    lsof cannot tell: unknown counts as held, as in `holders`."""
    try:
        lsof = lsof_path()
        if lsof is None:
            return None
        done = subprocess.run([lsof, "-F", "pcfa", "-w", "+f", "--", str(folder)],
                              capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if done.returncode not in (0, 1) or (done.returncode == 1 and done.stderr.strip()):
        return None
    by: dict[int, dict] = {}
    pid = None
    for line in done.stdout.splitlines():
        kind, value = line[:1], line[1:]
        if kind == "p" and value.isdigit():
            pid = int(value)
            by.setdefault(pid, {"pid": pid, "program": "", "writing": False})
        elif pid is not None and kind == "c":
            by[pid]["program"] = value
        elif pid is not None and kind == "a" and value in ("w", "u"):
            by[pid]["writing"] = True
    return [h for h in by.values() if h["pid"] != os.getpid()]


def unmount_busy(folder: Path):
    """A busy mount (Finder, QuickLook or another program holds it): says
    which programs, and stays mounted. Never forced: a program can start
    writing after any check, and its bytes still in the kernel's cache
    would be lost (MNTBUSY1)."""
    holders = volume_holders(folder)
    if holders is None:
        raise CLIError("mount_busy_unknown", local_message("mount_busy_unknown"), exit_code=1)
    names = ", ".join(sorted({h["program"] or str(h["pid"]) for h in holders})) or "another program"
    raise CLIError("mount_busy", local_message("mount_busy", names), exit_code=1, details={"holders": holders})


def lsof_path() -> str | None:
    """lsof on PATH, or where the system keeps it (cron's PATH lacks /usr/sbin)."""
    return shutil.which("lsof", path=os.pathsep.join([os.environ.get("PATH", ""), HELPER_ENV["PATH"]]))


# Helper line protocols this CLI speaks (wd-fs's ready line names its own).
HELPER_PROTOCOLS = {3}
VOLUME_MAX = 80
# macOS mounts only ASCII export paths, and Finder shows a ":" in a volume
# name as "/": the export's last part "Org : Workspace : Drive" reads as
# "Org / Workspace / Drive" (tested with Finder, 2026-11-05).
VOLUME_SEP = " : "


def _volume_part(text) -> str:
    """One part of a volume name, made safe as wd-fs checks it: ASCII
    letters, digits, space and ``._-()``; accented letters lose their accents,
    anything else becomes "-"."""
    out = []
    for ch in unicodedata.normalize("NFKD", str(text or "")):
        if unicodedata.combining(ch):
            continue
        out.append(ch if ch.isascii() and (ch.isalnum() or ch in " ._-()") else "-")
    part = re.sub(r"\s+", " ", re.sub(r"-{2,}", "-", "".join(out)))
    return part.strip(" .-")


def _cut(text: str, size: int) -> str:
    """``text`` in at most ``size`` bytes, ending in "..." when cut."""
    return text if len(text) <= size else text[: max(size - 3, 1)].rstrip(" .") + "..."


def volume_name(parts, taken) -> str | None:
    """The name a mount shows (Finder's volume name on macOS), as
    "organization : workspace : drive" (Finder shows "/"): parts made safe
    for the mount table (as wd-fs checks it), at most VOLUME_MAX bytes with
    the organization and workspace cut first, never " on ", numbered when
    another mount shows it already. Missing parts are left out; None when
    nothing is left."""
    parts = [p for p in (_volume_part(x) for x in ([parts] if isinstance(parts, str) else parts or [])) if p]
    if not parts:
        return None
    room = VOLUME_MAX - 3 - len(VOLUME_SEP) * (len(parts) - 1)
    # The drive's own name first: the parts above it keep at least 12 bytes.
    drive = _cut(parts[-1], max(room // 2, room - 12 * len(parts[:-1])))
    rest = room - len(drive)
    upper = [_cut(p, max(rest // len(parts[:-1]), 4)) for p in parts[:-1]] if parts[:-1] else []
    name = VOLUME_SEP.join([*upper, drive])
    # " on " splits macOS `mount` output; a name ending in " on" would too.
    while re.search(r"(?i) on( |$)", name):
        name = re.sub(r"(?i) (on)( |$)", r" \1-\2", name)
    for k in range(1, 100):
        candidate = name if k == 1 else f"{name} {k}"
        if candidate not in taken:
            return candidate
    return None


def mount_volume_name(record: dict, taken) -> str:
    """The name Finder shows for a mount: the drive's own name,
    numbered when another mount shows it already. Older
    records name the organization and workspace too; only the drive is used."""
    parts = record.get("volume_parts") or [record.get("drive_name")]
    # A name with nothing the mount table takes (all non-ASCII) falls back to
    # the parts above it, then to ours: never the export's secret path.
    return volume_name(parts[-1:], taken) or volume_name(parts, taken) or volume_name("FlashDrive", taken) or ""


def shown_volume(name):
    """A volume name as Finder shows it ("Org / Workspace / Drive")."""
    return name.replace(VOLUME_SEP, " / ") if name else name


def shown_names() -> set[str]:
    """The names mounts show now (the last part of each source path)."""
    return {source.rstrip("/").rsplit("/", 1)[-1] for source, _ in mount_table() or []}


def unescape_mount_field(field: str) -> str:
    """A field of /proc/self/mounts, whose space, tab, newline and backslash
    are octal escapes."""
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), field)


def mount_table() -> list[tuple[str, str]] | None:
    """``(source, folder)`` of every mount; None when the table cannot be
    read (never taken for "not mounted")."""
    if sys.platform != "darwin" and os.path.exists("/proc/self/mounts"):
        try:
            lines = Path("/proc/self/mounts").read_text().splitlines()
        except OSError:
            return None
        out = []
        for line in lines:
            parts = line.split()
            if len(parts) >= 2:
                out.append((unescape_mount_field(parts[0]), unescape_mount_field(parts[1])))
        return out
    code, text = run(["/sbin/mount" if sys.platform == "darwin" else "mount"], timeout=10)
    if code != 0:
        return None
    out = []
    for line in text.splitlines():
        m = re.match(r"^(.+?) on (.+?) (?:type \S+ )?\(", line)
        if m:
            out.append((m[1], m[2]))
    return out


def mounted(source: str) -> bool | None:
    t = mount_table()
    return None if t is None else any(s == source for s, _ in t)


# What the kernel answers on a FUSE mount whose helper has exited.
DEAD_MOUNT_ERRNOS = {errno.ENOTCONN, errno.ECONNABORTED}


def dead_fuse_mount(folder: Path, table=None, timeout: float = 5.0) -> bool:
    """Whether ``folder`` is a FlashDrive FUSE mount whose helper has exited
    (the kernel answers "not connected"). Callers first make sure no
    supervisor runs for it. A live helper that does not answer within
    ``timeout`` counts as alive: never detached."""
    if not uses_fuse():
        return False
    table = mount_table() if table is None else table
    sources = [s for s, p in table or [] if p == str(folder)]
    if not sources or not all(s.startswith("flashdrive:") for s in sources):
        return False
    seen: list[int | None] = []

    def probe():
        try:
            # statfs always reaches the helper; a stat may be answered from
            # attributes the kernel cached before the helper exited.
            os.statvfs(folder)
            seen.append(None)
        except OSError as e:
            seen.append(e.errno)

    t = threading.Thread(target=probe, daemon=True)
    t.start()
    t.join(timeout)
    return bool(seen) and seen[0] in DEAD_MOUNT_ERRNOS


# The localhost NFS export and port recorded before attaching a macOS mount.
NFS_MOUNT = "nfs-mount.json"


def legacy_nfs_options(folder: Path, source: str) -> list[str]:
    """Read the kernel's current mount options on macOS without JSON support."""
    code, output = run(["/usr/bin/nfsstat", "-m"], timeout=5)
    if code:
        return []
    options: list[str] = []
    matched = current = False
    for line in output.splitlines():
        if line and not line[0].isspace():
            matched = line == f"{folder} from {source}"
            current = False
        elif matched:
            field = line.strip()
            if field.startswith("-- "):
                current = field == "-- Current mount parameters:"
            elif current and field.startswith("NFS parameters:"):
                if options:
                    return []
                options = [option.strip() for option in field.removeprefix("NFS parameters:").split(",")]
    return options


def matches_nfs_mount(folder: Path, source: str, port: int) -> bool:
    """Check the kernel's current NFS options without accessing the mount."""
    # A path argument makes nfsstat resolve it inside the stale filesystem.
    code, output = run(["/usr/bin/nfsstat", "-f", "JSON", "-m"], timeout=5)
    if code:
        if "illegal option -- f" not in output:
            return False
        options = legacy_nfs_options(folder, source)
    else:
        try:
            mounts = json.loads(output)
        except ValueError:
            return False
        mount = mounts.get(source) if isinstance(mounts, dict) else None
        if not isinstance(mount, dict) or mount.get("Mount Point") != str(folder):
            return False
        current = mount.get("Current mount parameters")
        options = current.get("NFS parameters") if isinstance(current, dict) else None
    if not isinstance(options, list) or not all(isinstance(option, str) for option in options):
        return False
    ports = [option for option in options if option.startswith(("port=", "mountport="))]
    return ("tcp" in options or "proto=tcp" in options) and "vers=3" in options and sorted(ports) == [
        f"mountport={port}", f"port={port}",
    ]


def saved_nfs_identity(state: Path) -> tuple[str, int] | None:
    """Read the localhost export and port of the helper that attached the mount."""
    saved = read_json(state / NFS_MOUNT)
    if not isinstance(saved, dict):
        return None
    source, port = saved.get("source"), saved.get("port")
    if not (isinstance(source, str) and source.startswith("127.0.0.1:/") and type(port) is int and 0 < port < 65536):
        return None
    return source, port


def nfs_mount_entries(folder: Path, source: str, table: list[tuple[str, str]]) -> list[tuple[str, str]]:
    path = str(folder)
    return [(s, p) for s, p in table if s == source or p == path]


def nfs_mount_absent(folder: Path, source: str, *, settle=False) -> bool:
    """Confirm the kernel has no mount at this path or for this export."""
    table = mount_table()
    if table is None or nfs_mount_entries(folder, source, table):
        return False
    if settle:
        time.sleep(WATCH_EVERY)
        table = mount_table()
    return table is not None and not nfs_mount_entries(folder, source, table)


def retry_busy_macos_unmount(
    state: Path, folder: Path, identity: tuple[str, int], pid: int, *, read_only: bool, managed_git: bool,
) -> bool:
    """Try Disk Arbitration, then give macOS time to release a busy volume."""
    source, port = identity
    expected = [(source, str(folder))]
    deadline = time.monotonic() + 90
    commands = (["/usr/sbin/diskutil", "unmount", str(folder)], ["/sbin/umount", source])
    for attempt, command in enumerate(commands):
        retry = attempt > 0
        if retry and not read_only:
            remaining = deadline - time.monotonic()
            if remaining < 15 or supervisor_pid(state) != pid:
                return False
            left = flush(state, timeout=remaining - 10, expected_pid=pid)
            if not left or left.get("ok") is not True or left.get("kept_local"):
                raise CLIError("unsaved_changes", "The drive is still mounted. Run flashdrive mounts to check changes that need attention.", exit_code=1)
            if managed_git and left.get("git_drained") is not True:
                return False
        if (
            volume_holders(folder) != []
            or not matches_nfs_mount(folder, source, port)
            or saved_nfs_identity(state) != identity
            or supervisor_pid(state) != pid
        ):
            return False
        table = mount_table()
        if table is None or nfs_mount_entries(folder, source, table) != expected:
            return False
        # Disk Arbitration gives observers a chance to release the volume.
        # The ordinary unmount still refuses open files in the kernel.
        remaining = deadline - time.monotonic()
        if remaining <= 0 or (retry and remaining < 10):
            return False
        code, _ = run(command, timeout=min(remaining, 65))
        table = mount_table()
        if table is None:
            return False
        entries = nfs_mount_entries(folder, source, table)
        if not entries:
            # A failed request can leave the mount temporarily invisible.
            return code == 0 or nfs_mount_absent(folder, source, settle=True)
        # Leave time to wait for macOS, check for new writes and then retry.
        # A native approval timeout leaves too little time for that.
        if retry or entries != expected or code == COMMAND_TIMED_OUT or deadline - time.monotonic() < 45:
            return False
        time.sleep(30)
    return False


def dead_nfs_mount(state: Path, folder: Path, table=None) -> bool:
    """Find our localhost NFS mount with a stopped helper. Callers check the supervisor."""
    identity = saved_nfs_identity(state)
    if identity is None:
        return False
    source, port = identity
    if not matches_nfs_mount(folder, source, port):
        return False
    table = mount_table() if table is None else table
    if table is None or nfs_mount_entries(folder, source, table) != [(source, str(folder))]:
        return False
    # macOS can return cached statfs data after the NFS listener has stopped.
    try:
        socket.create_connection(("127.0.0.1", port), timeout=2).close()
        return False  # something serves the port: never forced
    except ConnectionRefusedError:
        return True
    except OSError:
        return False


def dead_mount(state: Path, folder: Path, table=None) -> bool:
    """A dead FlashDrive mount at ``folder``: FUSE on Linux, NFS on macOS."""
    return dead_fuse_mount(folder, table) or (not uses_fuse() and dead_nfs_mount(state, folder, table))


def force_unmount_command(folder: Path) -> str:
    """The command a person can run to detach a dead mount (as kernel_unmount
    with force=True does)."""
    if sys.platform != "darwin" and os.geteuid() != 0:
        return shlex.join(["fusermount3", "-u", "-z", str(folder)])
    return shlex.join(["umount", "-f" if sys.platform == "darwin" else "-l", str(folder)])


# The supervisor -----------------------------------------------------------


def private_tmp(uid: int) -> Path:
    """``/tmp/flashdrive-mount-<uid>``, made 0700 by this user; one that
    is a link, or another user's, is refused (it could be planted)."""
    d = Path("/tmp") / f"flashdrive-mount-{uid}"
    try:
        d.mkdir(mode=0o700)
    except FileExistsError:
        pass
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != uid:
        raise OSError(f"{d} is not a folder of this user's")
    os.chmod(d, 0o700)
    return d


class Supervisor:
    def __init__(self, state: Path, api_factory, helper: str):
        self.state = state
        self.legacy_recovery = validate_mount_layout(state)
        self.record = read_state(state / "mount.json")
        self.volume: str | None = None
        if not isinstance(self.record, dict):
            raise OSError("the mount's record is missing")
        self.drive = self.record["drive"]
        self.folder = Path(self.record["folder"])
        self.read_only = bool(self.record.get("read_only"))
        # The cache folder may be shared or named by the user: only the
        # objects folder inside it is made private. A writable mount keeps
        # its own: it stores blocks of a version it replaced read from its
        # newer one, which another mount of that version must not see.
        self.cache = Path(self.record["cache"]) if self.read_only else self.state / "cache"
        private_dir(self.cache / "objects")
        self.limit = int(self.record.get("cache_limit") or CACHE_DEFAULT)
        # This mount's agent part of recovery names (pinned in its state so a
        # resumed mount keeps it) and its recovery counters. A listing aid
        # only: never used for ownership, access or any permission decision.
        self.recovery = recovery_names.MountRecovery(state)
        if not self.read_only:
            try:
                self.recovery.agent
            except OSError as error:
                # Retried when a copy is named; content is kept meanwhile.
                print(f"wd-mount no recovery agent yet: {error}", file=sys.stderr, flush=True)
        self.mount_lease = None
        self.native_permission_pipe = None
        self.api_factory = lambda: LeaseBoundAPI(api_factory(), lambda: self.mount_lease)
        self.api = self.api_factory()
        self.api_lock = threading.Lock()
        self.metadata_lock = threading.RLock()
        # Monotonic start of the last successful feed read (lazy observation).
        self.feed_read_at = None
        self.directory_receipts = {}
        self.directory_receipts_lock = threading.Lock()
        self.directory_recovery_seq: int | None = None
        self.directory_receipt_pool = ThreadPoolExecutor(max_workers=1)
        self.directory_pool = ThreadPoolExecutor(max_workers=8)
        self.directory_slots = threading.BoundedSemaphore(8)
        self.lazy_directories = False
        self.retired: list = []
        self.helper = helper
        self.counter = Counter()
        self.blocks = Blocks(lambda: self.api, self.drive, self.cache, self.counter)
        self.pool = ThreadPoolExecutor(max_workers=8)
        self.base_custody_pool = ThreadPoolExecutor(max_workers=1)
        self.base_custody_slot = threading.BoundedSemaphore(2)
        self.base_custody_window = None
        self.stop = threading.Event()
        self.shutdown_started = threading.Event()
        self.lease_fenced = threading.Event()
        self.fuse = uses_fuse()
        self.source = ""
        self.sock_path: Path | None = None
        self.wdfs: subprocess.Popen | None = None
        self.port = 0
        self.export = ""
        self.conn: socket.socket | None = None
        self.conn_lock = threading.Lock()
        self.outbox: dict[int, dict] = {}
        self.outbox_lock = threading.Lock()
        self.directory_changed = threading.Condition(self.outbox_lock)
        self.directory_retry = None
        self.directory_unpublished: int | None = None
        self.outbox_wait_started: float | None = None
        self.seq = 0
        self.last_error: str | None = None
        self.helper_failed = False
        self.last_read = time.monotonic()
        self.tree = Tree()
        self.cursor = ""
        self.skipped = 0
        self.cache_bytes: int | None = None
        self.next_poll = time.monotonic() + POLL_MIN
        # The feed's long-poll (when the server offers it): its watcher, the
        # ticket the last feed read minted, and the timer polls' floor.
        self.watch: Watch | None = None
        self.watch_thread: threading.Thread | None = None
        self.last_change_at: float | None = None
        # In use or idle (5.4): told by the helper's activity notes.
        self.last_activity = time.monotonic()
        self.open_files = 0
        self.idle = False
        self.holders_at = 0.0
        self.held = False
        self.clocks = (time.monotonic(), time.time())
        self.catch_up = False
        # Activity notes until then come from the holders probe itself (it
        # looks the mount up, which is a kernel call).
        self.probing_until = 0.0
        self.use_lock = threading.Lock()
        # When to ask for the server's capabilities again (None: known).
        self.caps_due: float | None = None
        self.caps_wait = POLL_MIN
        self.ticket: str | None = None
        self.poll_min = SCOPED_POLL_MAX if self.record.get("root_folder") else POLL_MIN
        # Writable mounts: the commit engine, and whether snapshot.json may
        # be replaced (only when nothing unsaved was made over it).
        from .mount_sync import Sync

        self.sync = None if self.read_only else Sync(self)
        self.git = None
        self.git_broker = None
        registry_path = self.state / "git-repositories.json"
        if not self.read_only and registry_path.exists():
            from .mount_git import MountGit

            with registry_path.open("rb") as registry_file:
                registry_bytes = registry_file.read(65537)
            if len(registry_bytes) > 65536:
                raise OSError("The managed Git registry exceeds its limit")
            self.git = MountGit(self, json.loads(registry_bytes))
        if self.sync is not None:
            self.blocks.resolve = self.sync.resolve_sized
        self.snapshot_free = self.read_only
        self.views: dict[int, dict] = {}
        self.view_ready = threading.Condition()
        self.rid = 0
        self.flush_wanted = threading.Event()
        self.last_sync: dict = {}
        # The helper's version, protocol and features (its ready line).
        self.helper_info: dict = {}
        # Set while the mount cannot reach the drive as it is (offline,
        # signed out, upgrade required): no passes, one probe at growing
        # intervals. {"reason", "since", "attempts", "next_try"}.
        self.paused: dict | None = None
        # The last pause, kept after resuming until a pass saves cleanly.
        self.pause_streak: dict | None = None
        # True from a flush that saved everything until the next change: the
        # shutdown after it marks the state clean.
        self.flushed_clean = False
        # The second-repository guard: refusals the helper reported,
        # and what the helper was last told about taken-over folders.
        from .mount_git_guard import Refusals

        self.git_refused = Refusals()
        self.git_take_over_told = None
        self.git_take_over_at = 0.0

    # Credentials: a refused one is read again once (a refreshed sign-in).
    # Requests run on several threads (block reads, parallel uploads): the
    # client is replaced once per refusal; the old one finishes what other
    # threads still send through it and is closed at the next replacement.
    def call(self, fn):
        api = self.api
        try:
            return fn()
        except CLIError as e:
            if e.error.get("code") not in {"invalid_credentials", "unauthorized"}:
                raise
            with self.api_lock:
                if self.api is api:
                    replacement = self.api_factory()
                    for old in self.retired:
                        old.close()
                    self.retired = [api]
                    self.api = replacement
            return fn()

    def unsaved_state(self) -> bool:
        """Whether a writable run left changes the drive does not have."""
        return unsaved_on_disk(self.state)

    def load(self, progress=None):
        if getattr(self, "lazy_directories", False):
            from .mount_lazy import load
            return load(self)
        from .mount_sync_scope import get_scope, restore_outbox

        saved = read_state(self.state / "drive.json")
        scope = get_scope(self)
        original = Tree.from_json(saved["tree"]) if isinstance(saved, dict) and saved.get("drive") == self.drive else None
        if scope is not None:
            if original is not None:
                self.tree = original
            outbox = read_state(self.state / "outbox.json", {}) or {}
            with self.outbox_lock:
                self.outbox = {int(k): v for k, v in outbox.get("outbox", {}).items()}
                self.seq = outbox.get("seq", 0)
            restore_outbox(self, outbox)

        capture = None

        def accept(tree, cursor):
            if scope is not None:
                if original is not None:
                    self.tell(remote_changes(original, tree), before=original, after=tree, batch="feed:" + cursor, capture=capture)
                else:
                    self.sync_scope.observe(tree)
                    self.sync_scope.shown = tree.to_json()
                    self.save_outbox()
            self.commit(tree, cursor)

        if isinstance(saved, dict) and saved.get("drive") == self.drive and saved.get("cursor"):
            tree, cursor = Tree.from_json(saved["tree"]), saved["cursor"]
            meta: dict = {}
            from .mount_sync_scope import FeedCapture
            capture = FeedCapture(scope, tree, cursor) if scope is not None else None
            try:
                tree, cursor, _ = self.call(lambda: follow_feed(self.api, self.drive, tree, cursor, self.counter, meta, capture))
                accept(tree, cursor)
                self.ticket = meta.get("ticket")
                return
            except FeedReset:
                if scope is not None:
                    from .mount_sync_scope import unavailable
                    raise unavailable()
                pass
        accept(*self.relist(progress))

    def relist(self, progress=None, *, deadline=None) -> tuple["Tree", str]:
        """The whole drive again, cursor first (so nothing between the two
        is missed)."""
        meta: dict = {}
        from .mount_lazy import DirectoryReadAPI

        cursor = self.call(lambda: feed_cursor(
            self.api if deadline is None else DirectoryReadAPI(self.api, deadline), self.drive, self.counter, meta))
        if self.tree.lazy:
            tree = Tree.from_json(json.loads(json.dumps(self.tree.to_json())))
            tree.loaded.clear()
            tree.observations.clear()
            self.tell_helper({"event": "directories_stale"})
            self.ticket = meta.get("ticket")
            return tree, cursor
        root = self.record.get("root_folder")
        tree = self.call(lambda: list_tree(self.api, self.drive, self.counter, progress, root))
        self.ticket = meta.get("ticket")
        return tree, cursor

    def commit(self, tree: Tree, cursor: str):
        """Saves a tree and its cursor, then makes them current: a failed
        save leaves the old ones, so the next poll reads the same changes.
        A writable helper's snapshot stays until a clean start: its changes
        log replays only over the snapshot it was made on."""
        commit = "feed:" + hashlib.sha256(cursor.encode()).hexdigest()[:16]
        snap, skipped = tree.snapshot(commit)
        write_state(self.state / "drive.json", {"drive": self.drive, "cursor": cursor, "tree": tree.to_json()})
        if self.snapshot_free:
            # Read by wd-fs, which checks the snapshot's own version.
            write_json(self.state / "snapshot.json", snap)
        self.tree, self.cursor, self.skipped = tree, cursor, skipped

    def clean_start(self):
        """Keep recovery records until the helper can validate them.

        A clean marker does not prove an existing journal or intent is
        understood by this client. Only an empty recovery state may start
        from a fresh snapshot; otherwise replay the retained outbox.
        """
        from .mount_lazy import observation_pending, restore_confirmed
        from .mount_sync_scope import get_scope

        scope = get_scope(self)
        clean = self.state / "clean"
        upper = self.state / "upper"
        layers = upper.exists() and any(p.suffix == ".map" for p in upper.iterdir())
        log = self.state / "changes.log"
        self.legacy_recovery = validate_mount_layout(self.state)
        intents = read_state(self.state / "intents.json", {})
        initial_scope = (scope is not None and not (self.state / "snapshot.json").exists()
                         and not (self.state / "ids").exists() and not scope.held and not self.outbox)
        if (scope is None or initial_scope) and not layers and not intents and not self.legacy_recovery and not log.exists():
            self.snapshot_free = True
            self.commit(self.tree, self.cursor)
            if scope is None:
                (self.state / "outbox.json").unlink(missing_ok=True)
            else:
                self.save_outbox()
            if self.sync is not None:
                # Keyed by the helper's file ids, which a fresh snapshot may
                # give to other paths: nothing in them is owed after a clean
                # run.
                for ledger in (self.sync.dirmap, self.sync.commits):
                    ledger.data = {}
                    ledger.save()
            self.save_shown()
        else:
            saved = read_state(self.state / "outbox.json", {}) or {}
            with self.outbox_lock:
                self.outbox = {int(k): v for k, v in saved.get("outbox", {}).items()}
                self.seq = int(saved.get("seq", 0))
            if scope is not None:
                from .mount_sync_scope import restore_outbox

                restore_outbox(self, saved)
            # The drive's changes since the helper last showed everything
            # (made while it was down, or told and never acknowledged): told
            # again, after what was waiting. Without them its first pass
            # would take a file made elsewhere for one deleted here.
            shown = read_state(self.state / "shown.json")
            if scope is not None:
                from .mount_sync_scope import reconcile_startup

                reconcile_startup(self)
            elif observation_pending(self):
                # Replaying a directory page must preserve its folder guard.
                # A receipt saved before the restart already proves delivery.
                restore_confirmed(self)
            elif isinstance(shown, dict):
                before = Tree.from_json(shown)
                changes = remote_changes(before, self.tree)
                self.tell(changes)
        clean.unlink(missing_ok=True)
        self.snapshot_free = False

    def save_shown(self):
        """The model as the helper shows it: written whenever nothing told
        waits to be acknowledged (its changes and the helper's own commits
        are then all in the helper's state)."""
        if not self.read_only:
            with self.outbox_lock:
                if self.outbox:
                    return
                from .mount_sync_scope import get_scope

                scope = get_scope(self)
                shown = self.tree
                if scope is not None:
                    scope.observe(self.tree)
                    shown = scope.project(self.tree)
                    scope.shown = shown.to_json()
                    from .mount_sync_scope import envelope, write_envelope

                    write_envelope(self.state / "outbox.json", envelope(self.seq, self.outbox, scope))
                write_state(self.state / "shown.json", shown.to_json())

    def save_outbox(self):
        with self.outbox_lock:
            Supervisor._save_outbox_locked(self)

    def _save_outbox_locked(self):
        if not self.read_only:
            value = {"seq": self.seq, "outbox": {str(k): v for k, v in self.outbox.items()}}
            if getattr(self, "sync_scope", None) is not None:
                self.sync_scope.check_bound()
                value["git_scope"] = self.sync_scope.value()
                from .mount_sync_scope import write_envelope

                write_envelope(self.state / "outbox.json", value)
            else:
                write_state(self.state / "outbox.json", value)
        self.directory_unpublished = None

    def git_refused_now(self) -> list[dict]:
        from .mount_git_guard import read

        try:
            taken = {f["path"] for f in read(self.state)}
        except CLIError:
            taken = set()
        return self.git_refused.current(taken)

    def tell_git_take_over(self, every: float = 60.0) -> None:
        """Gives the helper the drive folder ids taken over for Git, with each
        one's current drive path (used only for a folder whose drive record
        the helper does not hold): when the take-over file or the helper
        changes, and every minute while any folder is taken over (a folder
        may have moved). Until told, the helper refuses a new .git wherever
        the drive holds files."""
        from .mount_git_guard import read, signature

        helper = self.wdfs.pid if self.wdfs is not None else None
        key = (signature(self.state), helper)
        due = key != self.git_take_over_told or (
            key[0] is not None and time.monotonic() - getattr(self, "git_take_over_at", 0.0) >= every)
        if not due:
            return
        try:
            folders = read(self.state)
        except CLIError as error:
            self.last_error = str(error)
            return
        ids = sorted({f["folder_id"] for f in folders})
        dirs = self.tree.layout()[0] if folders else {}
        paths = sorted({"/" if f["folder_id"] == "root" else dirs[f["folder_id"]]
                        for f in folders if f["folder_id"] == "root" or f["folder_id"] in dirs})
        conn = self.conn
        if conn is None or not self.send(conn, {"event": "git_take_over", "folders": ids, "paths": paths}):
            return
        if key[0] != (self.git_take_over_told or (None,))[0]:
            # A new take-over answers what was refused before.
            self.git_refused.items.clear()
        self.git_take_over_told, self.git_take_over_at = key, time.monotonic()

    def id_paths(self) -> dict[int, str]:
        """The helper's id log: the path each id was first given."""
        out: dict[int, str] = {}
        try:
            text = (self.state / "ids").read_text(encoding="utf-8")
        except OSError:
            return out
        for line in text.splitlines():
            i, _, path = line.partition(" ")
            if i.isdigit() and path and int(i) not in out:
                out[int(i)] = path
        return out

    def request_view(self, timeout=60.0):
        asked = time.time()
        view = self.helper_request("view", {}, timeout)
        if isinstance(view, dict) and isinstance(view.get("files"), list):
            # `status --file` answers from this view while no change is
            # noted after it was asked for (mount_status.file_answer).
            self.view_asked_at, self.last_view = asked, view
        mount_status.observe_view(self, view)
        return view

    def request_namespace_intents(self, after=0, limit=128):
        return self.helper_request("namespace_intents", {"after": after, "limit": limit})

    def acknowledge_namespace(self, snapshot, action_id, intent_hash, receipt, outcome="committed"):
        return self.helper_request("namespace_ack", {
            "snapshot": snapshot, "action_id": action_id, "intent_hash": intent_hash,
            "receipt": receipt, "outcome": outcome,
        })

    def helper_request(self, event, fields, timeout=60.0):
        conn = self.conn
        if conn is None:
            return None
        deadline = time.monotonic() + timeout
        flush_deadline = getattr(self, "flush_deadline", None)
        if flush_deadline is not None:
            deadline = min(deadline, flush_deadline)
            if time.monotonic() >= deadline:
                return None
        with self.view_ready:
            self.rid += 1
            rid = self.rid
        if not self.send(conn, {"event": event, "rid": rid, **fields}):
            return None
        with self.view_ready:
            while rid not in self.views:
                left = deadline - time.monotonic()
                if left <= 0:
                    return None
                self.view_ready.wait(left)
            return self.views.pop(rid)

    def tell_helper(self, msg: dict):
        conn = self.conn
        if conn is not None:
            self.send(conn, msg)

    def socket_path(self) -> Path:
        p = self.state / "sock"
        if len(str(p).encode()) <= SOCKET_PATH_MAX:
            return p
        return private_tmp(os.getuid()) / f"{self.state.name}.sock"

    # The helper's line -----------------------------------------------------

    def listen(self):
        path = self.socket_path()
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        old = os.umask(0o177)
        try:
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(str(path))
        finally:
            os.umask(old)
        os.chmod(path, 0o600)
        server.listen(8)
        self.sock_path = path
        threading.Thread(target=self.accept, args=(server,), daemon=True).start()
        if self.git is not None:
            from .git_broker import Broker
            self.git_broker = Broker(self.git)
            self.git_broker.start()

    def accept(self, server):
        while not self.shutdown_started.is_set():
            try:
                conn, _ = server.accept()
            except OSError:
                return
            threading.Thread(target=self.serve_conn, args=(conn,), daemon=True).start()

    def send(self, conn, value) -> bool:
        line = (json.dumps(value) + "\n").encode()
        try:
            with self.conn_lock:
                conn.sendall(line)
            return True
        except OSError:
            return False

    def serve_conn(self, conn: socket.socket):
        reader = conn.makefile("rb")
        try:
            for raw in reader:
                try:
                    v = json.loads(raw)
                except ValueError:
                    continue
                if not isinstance(v, dict):
                    continue
                op = v.get("op")
                if op == "hello":
                    from .mount_lazy import watch_replayed_receipt

                    self.conn = conn
                    # A new helper holds nothing open yet.
                    self.open_files = 0
                    with self.outbox_lock:
                        unpublished = getattr(self, "directory_unpublished", None)
                        waiting = [self.outbox[k] for k in sorted(self.outbox)
                                   if k != unpublished]
                    for msg in waiting:
                        self.send(conn, msg)
                        if "directory_path" in msg:
                            watch_replayed_receipt(self, msg["seq"])
                    if self.paused and self.paused.get("wiped"):
                        # A helper started since the wipe holds nothing; one
                        # that reconnected may.
                        self.forget()
                elif op == "git_init_refused":
                    self.git_refused.add(v)
                    # `mounts` explains it at once, not at the next tick.
                    self.status_soon()
                elif op == "kept_changed":
                    # Local Git data moved out of (or into) a folder
                    # kept here: a pass refreshes what `mounts` says.
                    if self.sync is not None:
                        self.sync.resync()
                elif op == "activity":
                    open_files = int(v["open"]) if type(v.get("open")) is int else 0
                    if not open_files and time.monotonic() < self.probing_until:
                        continue
                    with self.use_lock:
                        self.last_activity = time.monotonic()
                        self.open_files = open_files
                        was_idle = self.idle
                    if was_idle:
                        self.wake_up("activity")
                elif op == "apply_failed" and type(v.get("seq")) is int:
                    from .mount_lazy import report_failed_receipt
                    if report_failed_receipt(self, v["seq"]):
                        continue
                    with self.outbox_lock:
                        pending = v["seq"] in self.outbox
                    if pending:
                        self.last_error = "The mount helper refused a drive update. Update the CLI and helper together; local changes are kept."
                        self.last_sync = {"error": "mount_helper_update_required"}
                elif op == "applied" and type(v.get("seq")) is int:
                    from .mount_lazy import receipt
                    if receipt(self, v):
                        continue
                    from .mount_sync_scope import acknowledge_applied

                    if not acknowledge_applied(self, v["seq"]):
                        with self.outbox_lock:
                            self.outbox.pop(v["seq"], None)
                        self.save_outbox()
                    self.save_shown()
                    if v.get("kept") is True and self.sync is not None:
                        # A folder holding local Git data or .env
                        # files moved or was detached: a pass reports it.
                        self.sync.resync()
                elif op in {"view", "namespace_intents", "namespace_ack", "namespace_supersede", "namespace_rescue", "namespace_not_applied", "namespace_prune", "namespace_delete_observe", "replacement_observe", "folder_observe", "local_only_ids", "local_only_at", "git_materialize", "git_export", "git_finish"} and type(v.get("rid")) is int:
                    with self.view_ready:
                        self.views[v["rid"]] = v
                        self.view_ready.notify_all()
                elif op == "changed" and self.sync is not None:
                    self.sync.note(v)
                    mount_status.noted_change(self, v)
                elif op == "resync" and self.sync is not None:
                    self.sync.resync()
                elif op == "blocks":
                    self.pool.submit(self.answer_blocks, conn, v)
                elif op == "list_directory":
                    from .mount_lazy import dispatch_directory
                    dispatch_directory(self, conn, v)
                elif op == "base_chunk":
                    self.dispatch_base_chunk(conn, v)
                elif op == "git_admit":
                    self.pool.submit(self.answer_git_admission, conn, v)
                elif v.get("id") is not None:
                    self.send(conn, {"id": v["id"], "ok": False, "error": "unsupported"})
        except OSError:
            pass
        finally:
            if self.conn is conn:
                self.conn = None
            conn.close()

    def answer_git_admission(self, conn, v):
        """Native Git waits here before the helper reads or mutates a repo.

        An unavailable coordinator never falls through to ordinary file sync.
        Its future success must follow durable reservation and materialization,
        not merely checkpoint import or a process observer notification.
        """
        coordinator = getattr(self, "git", None)
        answer = {"ok": False, "error": "git_admission_unavailable"}
        if coordinator is not None:
            try:
                result = coordinator.admit(v)
                if isinstance(result, dict):
                    answer = result
            except (CLIError, OSError, ValueError, KeyError, TypeError):
                # Keep the candidate and journal. Only a subsequent admission
                # against the same durable operation may resolve uncertainty.
                pass
        self.send(conn, {**answer, "id": v.get("id")})

    def answer_blocks(self, conn, v):
        self.last_read = time.monotonic()
        try:
            self.call(
                lambda: self.blocks.fetch(
                    str(v["document"]), str(v["revision"]), int(v["size"]),
                    int(v["first"]), int(v["count"]), bool(v.get("ahead")),
                )
            )
            answer = {"id": v.get("id"), "ok": True}
        except Stale:
            answer = {"id": v.get("id"), "ok": False, "error": "stale"}
            self.next_poll = 0
        except (CLIError, OSError, ValueError, KeyError, TypeError) as e:
            self.last_error = str(e)
            answer = {"id": v.get("id"), "ok": False, "error": "offline" if isinstance(e, CLIError) else "failed"}
        self.send(conn, answer)
        if self.blocks.fetched_since_evict >= self.limit // 20:
            self.blocks.fetched_since_evict = 0
            self.pool.submit(self.evict)

    def dispatch_base_chunk(self, conn, request):
        received_at = time.monotonic()
        # Allow the next serial request to arrive as this worker sends its
        # reply. One active job and one waiting job bound the custody queue.
        if self.base_custody_slot.acquire(blocking=False):
            try:
                pending = self.base_custody_pool.submit(self.answer_base_chunk, conn, request, received_at)
            except RuntimeError:
                self.base_custody_slot.release()
            else:
                pending.add_done_callback(lambda _: self.base_custody_slot.release())
                return
        self.send(conn, {"id": request.get("id"), "ok": False, "error": "base_custody_unavailable"})

    def answer_base_chunk(self, conn, v, received_at):
        """Read an exact original revision for durable draft custody.

        The helper holds its mutation lock while waiting. This path neither
        asks for a helper view nor resolves revisions through the block cache.
        """
        answer = {"id": v.get("id"), "ok": False}
        window, self.base_custody_window = self.base_custody_window, None
        try:
            document, revision = v["document"], v["revision"]
            size, offset, count, remaining = (v[key] for key in ("size", "offset", "count", "remaining_ms"))
            if (self.read_only or not isinstance(document, str) or not UUID.fullmatch(document)
                    or not isinstance(revision, str) or not REVISION.fullmatch(revision)
                    or any(type(value) is not int for value in (size, offset, count, remaining))
                    or not 0 < size <= MAX_FILE or not 0 <= offset < size
                    or not 1 <= count <= MIB or offset + count > size
                    or not 1 <= remaining <= 45_000):
                raise ValueError("invalid original-byte request")
            deadline = received_at + remaining / 1000
            lease = self.mount_lease
            pin = (document, revision, size, self.api, lease, conn)
            if lease is not None:
                deadline = min(deadline, lease.request_deadline())
            if time.monotonic() >= deadline or self.lease_fenced.is_set():
                raise OSError("the original-byte request expired")
            if (window is not None and window[0] == pin and window[1] == offset
                    and len(window[2]) >= count and time.monotonic() < window[3]):
                content = window[2]
                deadline = min(deadline, window[3])
            else:
                # Keep one bounded read-ahead window for the helper's sequential
                # requests. The regular mount cache can follow revision aliases.
                length = min(BLOCK, size - offset) if count == MIB else count
                end = offset + length - 1
                self.counter.add("base_custody", fetched=length)

                def fetch():
                    api = self.api
                    data, headers = api.request(
                        "GET", f"/v1/drives/{self.drive}/documents/{document}/source",
                        headers={"Range": f"bytes={offset}-{end}", "If-Match": f'"{revision}"'},
                        raw=True, deadline=deadline,
                    )
                    return api, data, headers

                api, data, headers = self.call(fetch)
                if len(data) != length or headers.get("content-range") != f"bytes {offset}-{end}/{size}":
                    raise OSError("the service did not return the exact original bytes")
                content = memoryview(data)
                pin = (document, revision, size, api, lease, conn)
            if (time.monotonic() >= deadline or self.lease_fenced.is_set()
                    or self.mount_lease is not lease):
                raise OSError("the original-byte request expired")
            if len(content) > count:
                self.base_custody_window = (pin, offset + count, content[count:], deadline)
            answer.update(ok=True, data_hex=content[:count].hex(), source=f"v:{document}:{revision}",
                          size=size, offset=offset, count=count)
        except (CLIError, OSError, ValueError, KeyError, TypeError) as error:
            self.last_error = f"preserving original bytes: {error}"
            answer["error"] = error.error.get("code") if isinstance(error, CLIError) else "base_custody_unavailable"
        self.send(conn, answer)

    def tell(self, changes: list[dict], *, before=None, after=None, batch=None, capture=None, directory=None):
        from .mount_sync_scope import get_scope, tell_scoped

        if get_scope(self) is not None:
            if directory is not None:
                raise OSError("Directory observation is unavailable for this managed Git scope")
            tell_scoped(self, changes, before, after, batch, capture)
            return
        if not changes and directory is None:
            return
        with self.outbox_lock:
            self.seq += 1
            msg = {"event": "remote", "seq": self.seq, "changes": changes}
            if directory is not None:
                msg.update(directory)
            self.outbox[self.seq] = msg
            if directory is not None:
                # A reconnect must see only rows with a durable outbox copy.
                self.directory_unpublished = self.seq
                Supervisor._save_outbox_locked(self)
        if directory is None:
            self.save_outbox()
        conn = self.conn
        if conn is not None:
            self.send(conn, msg)

    # The helper process ---------------------------------------------------

    def start_helper(self):
        """Starts the helper on the saved snapshot. A read-only one holds
        every change told so far, so nothing waiting to be told is owed; a
        writable one replays its log, and what was not acknowledged is told
        again when it says hello."""
        self.require_mount_lease()
        if self.mount_lease is not None and "mount_permission_v1" not in helper_features(self.helper):
            raise MountLeaseLost("The mount helper needs an update before it can mount this folder.",
                                 reason=lease_reasons.CLIENT_OLD)
        max_file_bytes = None
        if not self.read_only:
            # Refresh on every start, including crash recovery. Never fall
            # back to the local format ceiling for writes when offline.
            deadline = time.monotonic() + 10
            limits = self.call(lambda: self.api.request(
                "GET", "/v1/limits", deadline=deadline,
            )[0])
            served = limits.get("max_file_bytes") if isinstance(limits, dict) else None
            if type(served) is not int or served <= 0:
                raise CLIError("invalid_response", local_message("server_returned_an_invalid_response"))
            max_file_bytes = min(served, MAX_FILE)
        if self.read_only:
            with self.directory_changed:
                self.outbox.clear()
                self.directory_retry = None
                self.directory_unpublished = None
                self.directory_changed.notify_all()
        # A new handle secret every start: handles a helper gave out (and
        # anyone who saw them) are never valid again.
        (self.state / "secret").unlink(missing_ok=True)
        args = [
            self.helper, "fuse" if self.fuse else "serve",
            "--state", str(self.state), "--cache", str(self.cache), "--socket", str(self.sock_path),
            "--uid", str(os.getuid()), "--gid", str(os.getgid()),
        ]
        if self.lazy_directories:
            args.append("--lazy-directories")
        args += ["--mountpoint", str(self.folder)] if self.fuse else ["--allow-mount"]
        if not self.read_only:
            from .mount_exclusions import prepare
            from .config import Config
            if not (self.state / "local-exclusions.json").exists():
                prepare(Config(self.record.get("profile")).root, self.state)
            args += ["--writable", "--max-file-bytes", str(max_file_bytes)]
        if self.volume is None:
            # Chosen once: a restarted helper shows the same name.
            self.volume = mount_volume_name(self.record, shown_names())
        if self.volume:
            args += ["--volume-name", self.volume]
        args += icon_args(self.fuse, self.helper)
        self.require_mount_lease()
        permission_id = None
        if self.mount_lease is not None:
            permission_id = str(uuid.uuid4())
            permission = {"id": permission_id, **self.mount_lease.permission_snapshot()}
            args += ["--mount-permission", json.dumps(permission, separators=(",", ":"))]
        previous = getattr(self, "native_permission_pipe", None)
        if previous is not None:
            previous.close()
            self.native_permission_pipe = None
        with open(self.state / "wd-fs.log", "ab") as log:
            log_start = log.tell()
            self.wdfs = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=log, env=HELPER_ENV, stdin=subprocess.PIPE if permission_id else subprocess.DEVNULL, bufsize=0)
        p = self.wdfs
        try:
            if permission_id is not None:
                self.native_permission_pipe = NativePermissionPipe(p.stdin, permission_id)
                self.send_mount_permission(self.mount_lease.permission_snapshot())
            self.require_mount_lease()
        except MountLeaseLost as error:
            self.fence_mount_lease(error)
            raise
        assert p.stdout is not None
        ready = None
        if select.select([p.stdout], [], [], 60)[0]:
            try:
                ready = json.loads(p.stdout.readline())
            except ValueError:
                pass
        self.require_mount_lease()
        if not isinstance(ready, dict) or not ready.get("ready") or not (
            isinstance(ready.get("source"), str) if self.fuse else isinstance(ready.get("port"), int) and isinstance(ready.get("export"), str)
        ):
            self.refuse_helper(p, ready)
            if journal_too_new(self.state / "wd-fs.log", log_start):
                raise JournalTooNew()
            raise OSError(f"wd-fs did not start (exit {p.returncode}); see {self.state / 'wd-fs.log'}")
        protocol = ready.get("protocol")
        if (self.state / "git-repositories.json").exists() and (
            not self.fuse or "git_admission_v1" not in (ready.get("features") or [])
        ):
            self.refuse_helper(p, ready)
            raise OSError("Managed Git requires a helper with synchronous Linux admission")
        if protocol not in HELPER_PROTOCOLS:
            # A helper too old to name its protocol, or one this CLI does not
            # speak: neither may serve this mount.
            self.refuse_helper(p, ready)
            raise OSError(local_message("mount_helper_version", ready.get("version") or "older", protocol))
        if max_file_bytes is not None and "observed_revisions" not in (ready.get("features") or []):
            self.refuse_helper(p, ready)
            raise OSError("wd-fs cannot preserve observed document revisions; update the mount helper")
        if max_file_bytes is not None and "namespace_intents" not in (ready.get("features") or []):
            self.refuse_helper(p, ready)
            raise OSError("wd-fs cannot preserve namespace recovery records; update the mount helper")
        if max_file_bytes is not None and (
            type(ready.get("max_file_bytes")) is not int or ready["max_file_bytes"] != max_file_bytes
        ):
            self.refuse_helper(p, ready)
            raise OSError("wd-fs did not acknowledge the service's file limit; update the mount helper")
        if max_file_bytes is not None and "folder_observations_v1" not in (ready.get("features") or []):
            self.refuse_helper(p, ready)
            raise OSError("The mount helper cannot preserve folder versions; update the CLI and helper together")
        if max_file_bytes is not None and "namespace_supersession_v1" not in (ready.get("features") or []):
            self.refuse_helper(p, ready)
            raise OSError("The mount helper cannot safely finish editor replacements; update the CLI and helper together. Local recovery files are kept")
        if max_file_bytes is not None and not {"namespace_prune_v1", "namespace_dirty_actions_v1"} <= set(ready.get("features") or []):
            self.refuse_helper(p, ready)
            raise OSError("The mount helper cannot safely finish file operations and preserve recovery history; update the CLI and helper together. Local recovery files are kept")
        if max_file_bytes is not None and "local_exclusions_v1" not in (ready.get("features") or []):
            self.refuse_helper(p, ready)
            raise OSError("The mount helper cannot keep dependency directories local; update the mount helper")
        if max_file_bytes is not None and "local_git_env_v1" not in (ready.get("features") or []):
            # An older helper would upload .git data and .env files.
            self.refuse_helper(p, ready)
            raise OSError("The mount helper cannot keep Git data and .env files local; update the mount helper")
        if max_file_bytes is not None and "git_init_guard_v1" not in (ready.get("features") or []):
            # An older helper would let a second Git repository be made over the team's files.
            self.refuse_helper(p, ready)
            raise OSError("The mount helper cannot guard against a second Git repository; update the mount helper")
        if max_file_bytes is not None and "base_custody_v1" not in (ready.get("features") or []):
            self.refuse_helper(p, ready)
            raise OSError("The mount helper cannot preserve original bytes for pending edits; update the CLI and helper together. Local recovery files are kept")
        self.helper_info = {"version": ready.get("version"), "protocol": protocol,
                            "features": [f for f in ready.get("features") or [] if isinstance(f, str)]}
        if max_file_bytes is not None:
            self.helper_info["max_file_bytes"] = max_file_bytes
        if self.fuse:
            self.source = str(ready["source"])
        else:
            self.port, self.export = int(ready["port"]), str(ready["export"])
            self.source = f"127.0.0.1:{self.export}"
        threading.Thread(target=self.drain, args=(p,), daemon=True).start()

    def refuse_helper(self, p, ready):
        """Stops a helper that started but may not serve. A FUSE helper has
        mounted already: SIGTERM unmounts it; a forced unmount follows if it
        did not."""
        p.terminate()
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
        source = ready.get("source") if isinstance(ready, dict) else None
        if self.fuse and isinstance(source, str) and mounted(source):
            kernel_unmount(self.folder, force=True)

    def drain(self, p):
        for _ in p.stdout or []:
            pass

    def mount_fresh(self):
        """A new helper and, on macOS, a new kernel mount of it."""
        self.require_mount_lease()
        self.start_helper()
        self.require_mount_lease()
        if not self.fuse:
            # Recovery needs this even if the supervisor exits just after attach.
            write_json(self.state / NFS_MOUNT, {"source": self.source, "port": self.port})
            err = kernel_mount(self.port, self.export, self.folder, self.read_only)
            if err:
                raise OSError(err)

    def sync_pass(self):
        from .mount_lazy import model_lock
        with model_lock(self):
            if getattr(self, "sync_pass_owner", None) is not None:
                return False
            self.sync_pass_owner = threading.get_ident()
            try:
                return Supervisor._sync_pass(self)
            finally:
                self.sync_pass_owner = None

    def transfer_packed_upload(self, send):
        """Allow directory reads during a request whose bytes are already frozen."""
        lock = self.metadata_lock
        if getattr(self, "sync_pass_owner", None) != threading.get_ident():
            return send(), False
        tree, cursor, seq = self.tree, self.cursor, self.seq
        self.packed_transfer_unlocked = True
        lock.release()
        try:
            result = send()
        finally:
            lock.acquire()
            self.packed_transfer_unlocked = False
        return result, self.tree is not tree or self.cursor != cursor or self.seq != seq

    def _sync_pass(self):
        """Commits what is due, unless the drive's changes still wait to be
        acknowledged (the view would not yet show them)."""
        self.last_sync = {}
        if self.sync is None:
            return False
        if self.outbox:
            now = time.monotonic()
            if self.outbox_wait_started is None:
                self.outbox_wait_started = now
            elif now - self.outbox_wait_started >= 30:
                self.last_error = ("The mount helper has not applied the drive changes. "
                                   "Update the CLI and mount helper together, then remount. "
                                   "Local changes and recovery records are kept.")
                self.last_sync = {"error": "mount_helper_changes_pending"}
            return False
        self.outbox_wait_started = None
        confirm = self.state / "confirm_deletes"
        if confirm.exists():
            requested = read_json(confirm)
            if requested and requested == deletion_confirmation(self.sync):
                self.sync.confirmed = requested["count"]
                self.sync.confirmed_set = frozenset(self.sync.namespace.held_actions)
            else:
                self.last_error = "The held removals changed. Run flashdrive mounts and review them again before confirming."
            confirm.unlink(missing_ok=True)
        try:
            self.in_pass = True
            if report := getattr(self, "report_sync_progress", None):
                report(start=True)
            done = self.sync.run_pass()
            mount_status.after_pass(self, done)
            self.last_sync = done
            if done.get("remaining_folders", 0) > 0:
                self.save_progress = {"phase": "creating_folders", "remaining_folders": done["remaining_folders"]}
            elif done.get("remaining_creates", 0) > 0:
                self.save_progress = {"phase": "uploading", "remaining_creates": done["remaining_creates"]}
            else:
                self.save_progress = None
            self.save_shown()
            self.pause_streak = None
            # What `mounts` says follows each pass, not the next tick.
            soon = getattr(self, "status_soon", None)
            if soon is not None:
                soon()
            return not done.get("error")
        except MountViewChanged:
            self.sync.resync()
        except MountPaused as p:
            self.last_sync = {}
            self.save_progress = None
            self.last_error = f"saving changes: {p.error}"
            self.pause(p.reason)
        except (CLIError, OSError, ValueError, KeyError) as e:
            self.last_sync = {}
            self.save_progress = None
            self.last_error = f"saving changes: {e}"
            self.sync.resync()
        finally:
            self.in_pass = False
        return False

    # Paused (offline, signed out, upgrade required): the feed poll is the
    # probe; its first success resumes the mount.
    PAUSE_WAIT = {reason: (scaled(first), scaled(most)) for reason, (first, most) in
                  {"offline": (5.0, 300.0), "signed_out": (60.0, 300.0), "no_access": (60.0, 300.0),
                   "upgrade_required": (3600.0, 3600.0)}.items()}

    def pause(self, reason: str):
        if not self.paused or self.paused["reason"] != reason:
            # A pause again soon after resuming (the feed answers, a file's
            # request still fails) keeps counting, so its waits keep growing.
            streak = self.pause_streak if self.pause_streak and self.pause_streak["reason"] == reason else None
            self.paused = streak or {"reason": reason, "since": time.time(), "attempts": 0}
        self.paused["attempts"] += 1
        first, most = self.PAUSE_WAIT[reason]
        wait = min(most, first * 2 ** (self.paused["attempts"] - 1))
        self.paused["next_try"] = time.time() + wait
        self.next_poll = time.monotonic() + wait

    def resume(self):
        # Counted until a pass saves (or a read-only mount polls) cleanly.
        self.pause_streak, self.paused = self.paused, None
        if self.sync is not None:
            # Held namespace records are tried again at once, not after
            # the backoff their failures while offline built up.
            namespace = getattr(self.sync, "namespace", None)
            if namespace is not None:
                namespace.forget_backoff()
            self.sync.resync()

    def flush(self) -> dict:
        """Saves everything now (unmount asks first): passes until nothing
        is left or nothing more can be saved. Writes ``flushed.json``."""
        drained = False
        if self.unmount_in_progress():
            from .mount_sync_scope import registry, unavailable

            if registry(self.state) is not None:
                if self.git_broker is None:
                    raise unavailable()
                self.git_broker.fence(self.git_unmount_fence_held)
                try:
                    self.git_broker.drain()
                    drained = True
                except RuntimeError as error:
                    left = {"ok": False, "error": str(error), "git_drained": False}
                    write_state(self.state / "flushed.json", {**left, "at": time.time()})
                    return left
        left: dict = {"ok": True}
        if self.sync is not None:
            # The retry counts are kept: a script looping `status --wait`
            # must never keep a change from reaching its end.
            self.sync.flushing = True
        try:
            left = self.flush_passes()
        except (CLIError, OSError, ValueError, RuntimeError) as error:
            left = {"ok": False, "error": str(error)}
        finally:
            if self.sync is not None:
                self.sync.flushing = False
        if drained:
            left["git_drained"] = True
        write_state(self.state / "flushed.json", {**left, "at": time.time()})
        return left

    def flush_passes(self) -> dict:
        self.flush_deadline = time.monotonic() + 420
        try:
            return Supervisor._flush_passes(self)
        finally:
            self.flush_deadline = None

    def _flush_passes(self) -> dict:
        from .mount_lazy import APPLY_FAILED, failed_receipt_pending, retry_retained_receipt

        left: dict = {"ok": True}
        if self.sync is not None:
            flush_deadline = self.flush_deadline
            for n in range(100_000):
                if n:
                    last = getattr(self, "last_sync", {})
                    progressing = (
                        last.get("uploaded", 0) > 0
                        or (last.get("remaining_folders", 0) > 0 and last.get("folders", 0) > 0)
                    )
                    retry_at = getattr(self.sync, "flush_receipt_retry_at", None)
                    if retry_at is not None and not progressing:
                        self.stop.wait(max(0.0, min(retry_at, flush_deadline) - time.monotonic()))
                    elif n >= 5 and not progressing:
                        break
                    if self.stop.is_set():
                        # Stopping (unmount's SIGTERM): what is left stays here.
                        left = {"ok": False, "stopped": True, "last_error": self.last_error}
                        break
                if time.monotonic() >= flush_deadline:
                    left.update(ok=False, error="Files are still being saved. Review the remaining files and retry unmount; local changes are kept.")
                    break
                deadline = min(time.monotonic() + 30, flush_deadline)
                while self.outbox and (remaining := deadline - time.monotonic()) > 0:
                    retry_retained_receipt(self)
                    if self.stop.wait(min(0.2, remaining)):
                        break
                if self.stop.is_set():
                    left = {"ok": False, "stopped": True, "last_error": self.last_error}
                    break
                if failed_receipt_pending(self):
                    left = {"ok": False, "error": APPLY_FAILED}
                    break
                if self.outbox and time.monotonic() >= flush_deadline:
                    left.update(ok=False, error="Files are still being saved. Review the remaining files and retry unmount; local changes are kept.")
                    break
                self.sync.changed[0] = 0.0
                pass_completed = self.sync_pass()
                if self.paused:
                    left = {"ok": False, "paused": self.paused["reason"], "last_error": self.last_error}
                    break
                view = self.request_view()
                if view is None:
                    left = {"ok": False, "error": "the helper did not answer"}
                    break
                pending = [f["path"] for f in view["files"] if f.get("dirty") or f["source"] == "new"]
                kept = [p for p in pending if p in self.sync.kept_local]
                pending = [p for p in pending if p not in kept]
                pending_operations = self.sync.pending_operations()
                namespace_pending, retained_layers = view.get("namespace_pending"), view.get("retained_layers")
                if (type(namespace_pending) is not int or namespace_pending < 0
                        or type(retained_layers) is not int or retained_layers < 0):
                    left = {"ok": False, "error": "the helper did not report its recovery state"}
                    break
                remaining_folders = getattr(self, "last_sync", {}).get("remaining_folders", 0)
                unbound_folders = getattr(self.sync, "unbound_folders", None)
                if unbound_folders is not None:
                    remaining_folders = max(remaining_folders, unbound_folders(view))
                if (pass_completed is not False and not pending and not remaining_folders
                        and not self.sync.held_deletes and not self.sync.unsaved and not pending_operations
                        and not self.legacy_recovery and not namespace_pending and not retained_layers):
                    left = {"ok": True, "kept_local": kept,
                            "local_only_kept": sorted(set(self.sync.local_only_kept))[:100]}
                    break
                left = {"ok": False, "pending": pending[:20], "held_deletes": len(self.sync.held_deletes),
                        "held_delete_paths": self.sync.held_deletes[:100],
                        "delete_confirmation": deletion_confirmation(self.sync),
                        "conflicts": public_conflicts(self.sync.conflicts[-20:]),
                        "unsaved": self.sync.unsaved[-20:], "pending_operations": len(pending_operations),
                        "held_renames": getattr(self.sync, "held_renames", [])[:20],
                        "legacy_recovery": self.legacy_recovery,
                        "namespace_pending": namespace_pending, "retained_layers": retained_layers,
                        "last_error": self.last_error}
            # Clean only when nothing at all is left: files kept on this
            # machine (their base version is gone from the drive) keep the
            # log, and so themselves.
            self.flushed_clean = bool(left.get("ok")) and not left.get("kept_local")
        return left

    def supervise_helper(self):
        """Keep monitoring after a refused shutdown resumes the same mount."""
        while not self.shutdown_started.is_set():
            if not self.stop.is_set():
                self.keep_helper()
            self.shutdown_started.wait(1)

    def keep_helper(self):
        """A helper that dies takes its mount with it: the folder is
        unmounted at once and mounted again from a new helper on a new port
        with a new secret. Restarting under the live mount would leave its
        port free for another local user to take while the kernel still
        sends there, and keep handles they could have seen. Open files must
        be opened again. Gives up after RESTARTS_MAX failures in a row."""
        failures = 0
        started = time.monotonic()
        while not self.stop.is_set():
            p = self.wdfs
            if p is not None and p.poll() is not None and not self.stop.is_set():
                if p.returncode == MOUNT_PERMISSION_ENDED:
                    if self.mount_lease is not None:
                        self.mount_lease.invalidate()
                    self.fence_mount_lease()
                    return
                if self.fuse and p.returncode == UNMOUNTED:
                    # Unmounted from outside (umount, fusermount3 -u): done.
                    self.stop.set()
                    return
                target = self.source if not self.fuse and self.source.startswith("127.0.0.1:/") else self.folder
                err = kernel_unmount(target, force=True)
                if err and mounted(self.source) is not False:
                    # Never stack a new mount on a dead one.
                    self.last_error = f"could not clear the stopped mount: {err}"
                    self.helper_failed = True
                    self.stop.set()
                    return
                if failures >= RESTARTS_MAX:
                    self.last_error = f"wd-fs kept stopping (exit {p.returncode}); see {self.state / 'wd-fs.log'}"
                    self.helper_failed = True
                    self.stop.set()
                    return
                time.sleep(min(30, 2**failures - 1))
                while not self.fuse and self.unmount_in_progress():
                    if self.stop.wait(1):
                        return
                if not self.fuse:
                    table = mount_table()
                    if table is None or any(path == str(self.folder) for _, path in table):
                        self.last_error = "Could not verify an empty mountpoint after the helper stopped."
                        self.helper_failed = True
                        self.stop.set()
                        return
                failures += 1
                try:
                    self.mount_fresh()
                except (CLIError, OSError, subprocess.SubprocessError, ValueError) as e:
                    self.last_error = str(e)
                    continue
                started = time.monotonic()
            elif failures and time.monotonic() - started > 60:
                failures = 0
            time.sleep(1)

    # Freshness and the cache ------------------------------------------------

    def poll(self, via: str = "timer") -> int | None:
        """Reads the feed; then (the cursor moved) the watcher gets the
        ticket for its next long-poll. ``via`` says what asked (logged)."""
        read = self.read_feed()
        if read is None:
            return None
        if self.watch is not None:
            self.watch.give(self.ticket)
        if read:
            self.last_change_at = time.time()
            # One line per read that changed the mount (gates time it).
            at = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(self.last_change_at))
            ms = int(self.last_change_at * 1000) % 1000
            print(f"wd-mount feed applied={read} at={at}.{ms:03d}Z via={via}", file=sys.stderr, flush=True)
        return read

    def read_feed(self, *, deadline=None) -> int | None:
        from .mount_lazy import model_lock, observation_pending
        with model_lock(self):
            # A late directory receipt must settle its saved tree and cursor
            # before another feed read changes the model.
            if getattr(self, "lazy_directories", False) and observation_pending(self):
                return None
            return Supervisor._read_feed(self, deadline=deadline)

    def _read_feed(self, *, deadline=None) -> int:
        from .mount_lazy import DirectoryReadAPI
        from .mount_sync_scope import FeedCapture, get_scope, unavailable

        scope = get_scope(self)
        capture = FeedCapture(scope, self.tree, self.cursor) if scope is not None else None
        meta: dict = {}
        # Taken before the request: a reused read is never newer than this.
        began = time.monotonic()
        try:
            new, cursor, read = self.call(
                lambda: follow_feed(self.api if deadline is None else DirectoryReadAPI(self.api, deadline),
                                    self.drive, self.tree, self.cursor, self.counter, meta, capture))
            self.ticket = meta.get("ticket")
            self.feed_complete = meta.get("complete", True)
        except FeedReset:
            if scope is not None:
                raise unavailable()
            # Listed again in place: the helper is told the difference like
            # any other change.
            new, cursor = self.relist() if deadline is None else self.relist(deadline=deadline)
            self.feed_complete = True
            read = max(1, len(remote_changes(self.tree, new)))
        if not read:
            # Moved past changes this mount does not see (another folder's,
            # for a folder token): kept in memory only, or every long-poll
            # would answer at once. Saved with the next change.
            self.cursor = cursor
            self.feed_read_at = began
            return 0
        changes = remote_changes(self.tree, new)
        # Told (and kept in outbox.json) before the model moves on, so a
        # crash between them tells the changes again rather than losing them.
        from .mount_sync_scope import get_scope

        if get_scope(self) is None:
            self.tell(changes)
        else:
            self.tell(changes, before=self.tree, after=new, batch="feed:" + cursor, capture=capture)
        self.commit(new, cursor)
        self.feed_read_at = began
        if changes and self.sync is not None and self.sync.conflicts:
            # A conflict copy deleted or renamed on the drive is resolved:
            # a pass drops it from the list.
            self.sync.resync()
        return read

    def feed_failed(self, e) -> bool:
        """A failed feed read: pauses the mount when the failure is the
        mount's (True). Signed out (no credentials left either), or the API
        itself refusing this mount: the cached bytes go too, since they stay
        only while this mount may read them. A 403 page from a proxy or
        firewall in between is not the API's answer."""
        api = isinstance(e, CLIError) and e.error.get("kind") == "api"
        status = e.error.get("status") if isinstance(e, CLIError) else None
        reason = pause_reason(e) or ({401: "signed_out", 403: "no_access"}.get(int(status or 0)) if api else None)
        if not reason:
            return False
        wiped = bool(self.paused and self.paused["reason"] == reason and self.paused.get("wiped"))
        self.pause(reason)
        if reason in {"signed_out", "no_access"} and not wiped and self.paused is not None:
            # Once a pause: its probes fail the same way.
            self.paused["wiped"] = self.wipe_cache()
        return True

    def wipe_cache(self) -> bool:
        """Removes this mount's cached blocks (True), and tells the helper to
        drop those it holds in memory. Read-only mounts share one cache: only
        this drive's documents go. A writable mount keeps the versions its
        unsaved edits are made over (their unchanged ranges are read from
        there when saved); with unsaved edits it cannot see, it keeps all."""
        if self.read_only:
            docs: list[str] | None = list(self.tree.documents)
        else:
            keep = self.edited_bases()
            if keep is None:
                self.last_error = "the cache is kept: unsaved changes are made over it"
                return False
            block = self.cache / "objects" / "block"
            docs = [d.name for d in block.iterdir() if d.name not in keep] if keep and block.exists() else None
        with self.blocks.dirs:
            aside = set_aside(self.cache, docs)
        remove_aside(self.cache, aside)
        self.cache_bytes = 0
        self.forget()
        return True

    def edited_bases(self) -> set[str] | None:
        """Documents unsaved edits are made over (None: not known now)."""
        if not self.unsaved_state():
            return set()
        view = self.request_view(timeout=5) if self.conn is not None else None
        if view is None:
            return None
        return {f["source"].split(":")[1] for f in view.get("files", [])
                if f.get("dirty") and str(f.get("source", "")).startswith("v:")}

    def forget(self):
        if "forget" in self.helper_info.get("features", []) and self.conn is not None:
            self.send(self.conn, {"event": "forget"})

    def evict(self):
        try:
            self.cache_bytes = evict(self.cache, self.limit, dirs=self.blocks.dirs)
        except OSError as e:
            self.last_error = str(e)

    def status(self, state="mounted"):
        write_json(
            self.state / "status.json",
            {
                "state": "helper_failed" if self.helper_failed else "paused" if self.paused and state == "mounted"
                else state,
                "paused": {k: v for k, v in self.paused.items() if k not in {"attempts", "wiped"}} if self.paused else None,
                "pid": os.getpid(), "folder": str(self.folder), "drive": self.drive,
                "read_only": self.read_only, "file_count": len(self.tree.documents), "helper": self.helper_info,
                "volume_name": shown_volume(self.volume) or None,
                "not_shown": {"no_original": self.tree.hidden, "names": self.skipped},
                "cache_bytes": self.cache_bytes, "cache_limit": self.limit,
                "last_error": self.last_error, "updated": time.time(), **self.counter.to_json(),
                "last_change_at": self.last_change_at, "idle": self.idle, "cli_version": __version__,
                "credential_source": getattr(self, "credential_source", None),
                "saving": getattr(self, "save_progress", None),
                "git_init_refused": self.git_refused_now(),
                # The mount lease ended: the mount stopped (fence_mount_lease).
                "lease_ended": bool(getattr(self, "lease_fenced", None) and self.lease_fenced.is_set()),
                # Why it ended (mount_lease.STOP_REASONS); only "unreachable" is a transport failure.
                "lease_reason": getattr(self, "lease_reason", None)
                if getattr(self, "lease_fenced", None) is not None and self.lease_fenced.is_set() else None,
                **status_of(self.sync),
                **self.recovery.to_status(),
                "delete_confirmation": deletion_confirmation(self.sync),
                **mount_status.queue_status(self),
            },
        )

    # The whole run ------------------------------------------------------------

    def require_mount_lease(self):
        if getattr(self, "lease_fenced", None) is not None and self.lease_fenced.is_set():
            raise MountLeaseLost()
        lease = getattr(self, "mount_lease", None)
        if lease is not None:
            lease.require_live()

    def fence_mount_lease(self, error=None):
        """Stop serving without synchronization, transport, or journal locks."""
        fenced = getattr(self, "lease_fenced", None)
        if fenced is None:
            fenced = self.lease_fenced = threading.Event()
        fenced.set()
        self.shutdown_started.set()
        self.stop.set()
        # Wording only: name why the lease ended. The lease records its loss
        # before calling this; a pipe failure passes its own error.
        lease = getattr(self, "mount_lease", None)
        lost = error if error is not None else getattr(lease, "lost", None) if lease is not None else None
        if getattr(self, "lease_reason", None) is None:
            self.lease_reason = getattr(lost, "reason", None) or lease_reasons.UNREACHABLE
        self.last_error = lease_reasons.stop_message(self.lease_reason)
        # The helper owns crash-recoverable on-disk journals. Kill only its
        # process, leaving its upper layer, journals and recovery records intact.
        # No wait, unmount, flush, socket write, or lock can delay this fence.
        helper = self.wdfs
        if helper is not None:
            try:
                helper.kill()
            except ProcessLookupError:
                pass
            except OSError as error:
                self.last_error = f"The mount helper could not be stopped: {error}"
        watch = self.watch
        if watch is not None:
            watch.wake.set()

    def send_mount_permission(self, snapshot):
        pipe = self.native_permission_pipe
        if pipe is not None:
            self.require_mount_lease()
            pipe.send(snapshot)

    def run(self, report):
        from .mount_lazy import starting
        if getattr(self, "state", None) is not None:
            starting(self, "connecting")
        # Validate local recovery before requesting an organization slot.
        if self.read_only and self.unsaved_state():
            raise OSError(local_message("mount_unsaved_read_only"))
        self.mount_lease = MountLease(
            self.drive, lambda *a, **k: self.call(lambda: self.api.request(*a, **k)), self.fence_mount_lease, on_permission=self.send_mount_permission,
        )
        try:
            self.mount_lease.start()
            self._run_mount(report)
        except (CLIError, OSError):
            # A lost lease stops hosted requests and the helper, including when
            # an open file makes the kernel refuse unmount. The upper layer and
            # journal remain available for the next authorized mount.
            self.shutdown("paused" if self.mount_lease.lost else "failed")
            here = mounted(self.source) if self.source else False
            if here is not False:
                # shutdown stopped the helper: nothing serves this mount, and a
                # plain NFS unmount of it can block or fail busy, leaving
                # the folder mounted to a dead server.
                helper = getattr(self, "wdfs", None)
                gone = helper is None or helper.poll() is not None
                kernel_unmount(self.folder, force=here is True and gone)
            if getattr(self, "state", None) is not None and (not self.source or mounted(self.source) is False):
                guard_folder(self.state, self.folder)
            raise
        finally:
            self.mount_lease.close(unmounted=not self.source or mounted(self.source) is False)

    def _run_mount(self, report):
        """Mounts, reports ``{"mounted": ...}`` through ``report`` and
        serves until the folder is unmounted or SIGTERM arrives."""
        self.legacy_recovery = validate_mount_layout(self.state)
        from .mount_lazy import FEATURE, starting
        from .mount_sync_scope import get_scope
        # Managed Git keeps its existing complete-tree admission contract.
        # The deferred integration is not migrated to partial metadata here.
        self.lazy_directories = get_scope(self) is None
        if self.lazy_directories and FEATURE not in helper_features(self.helper):
            raise OSError("Update Flashdrive and its mount helper together to load folders on demand. Local changes are kept.")
        starting(self, "recovering")
        if self.read_only and self.unsaved_state():
            raise OSError(local_message("mount_unsaved_read_only"))
        if self.unmount_in_progress():
            raise OSError("An unmount is in progress. Wait for it to finish before mounting again.")
        # A marker an interrupted unmount left behind is not this run's.
        (self.state / UNMOUNTING).unlink(missing_ok=True)
        if not self.read_only:
            # A take-over record this client cannot keep refuses the start.
            from .mount_git_guard import read

            read(self.state)
        self.load(progress=lambda n: report({"listing": n}))
        if not self.read_only:
            self.clean_start()
        self.listen()
        self.mount_lease.require_live()
        starting(self, "mounting")
        try:
            self.mount_fresh()
        except (CLIError, OSError):
            self.shutdown("failed")
            raise
        report({
            "mounted": True, "folder": str(self.folder), "drive": self.drive,
            "volume_name": shown_volume(self.volume) or None,
            "file_count": len(self.tree.documents), "read_only": self.read_only,
        })
        threading.Thread(target=self.supervise_helper, daemon=True).start()
        if self.sync is not None:
            # Changes saved before a stop, a crash or an upgrade get no new
            # note from the helper: the first pass looks at everything.
            self.sync.resync()
        signal.signal(signal.SIGTERM, lambda *_: self.end())
        signal.signal(signal.SIGUSR1, lambda *_: self.flush_wanted.set())
        self.listen_for_changes()
        while True:
            external = self.run_until_stopped()
            self.mount_lease.require_live()
            if self.finish(external):
                return
            # A busy/failed unmount retained the same helper and broker. Resume
            # serving it instead of exiting and leaving an orphaned mount.
            self.stop.clear()

    def run_until_stopped(self):
        from .mount_lazy import retry_retained_receipt

        interval = self.poll_min
        self.next_poll = time.monotonic() + interval
        next_evict = next_status = 0.0
        gone = 0
        external = False
        while not self.stop.is_set():
            self.mount_lease.require_live()
            retry_retained_receipt(self)
            if not self.read_only:
                # First, so a take-over reaches the helper within one wait.
                self.tell_git_take_over()
            now = time.monotonic()
            # A helper being replaced is not an unmount (keep_helper owns it).
            here = mounted(self.source) if self.wdfs and self.wdfs.poll() is None else None
            if here is False and not self.fuse and self.unmount_in_progress():
                # The kernel can omit an NFS mount while attempting eject.
                # Keep serving until the CLI verifies detach and signals us.
                here = None
            gone = gone + 1 if here is False else 0
            if gone >= 2:
                external = True
                break
            if self.watch is not None and not self.long_polling():
                # The watcher stopped: timer polls until it is started again,
                # asked for later and later while long-polls keep failing.
                self.caps_wait = self.poll_min if self.watch.ok else min(LONGPOLL_BACKSTOP, self.caps_wait * 2)
                self.watch, self.caps_due = None, now + self.caps_wait
                self.next_poll = min(self.next_poll, now + self.poll_min)
            self.check_use()
            woken = False
            if self.watch is not None and self.watch.wake.is_set():
                self.watch.wake.clear()
                # A paused mount probes on its own backoff.
                woken = not self.paused
            # Idle: no feed reads at all, save the one that catches up.
            with self.use_lock:
                catching_up, self.catch_up = self.catch_up and not self.paused, False
            if catching_up or (not self.idle and (now >= self.next_poll or woken)):
                try:
                    read = self.poll("wake" if catching_up else "longpoll" if woken else "timer")
                    if read is not None:
                        if self.paused:
                            self.resume()
                        elif self.sync is None:
                            self.pause_streak = None
                        if self.caps_due is not None and now >= self.caps_due:
                            self.listen_for_changes()
                    if read is None:
                        interval = self.poll_min
                    elif self.long_polling() and self.ticket:
                        # The watcher wakes the next read; this timer only
                        # covers a watcher that stopped.
                        interval = LONGPOLL_BACKSTOP
                    elif self.record.get("root_folder"):
                        interval = self.poll_min
                    else:
                        busy = read or now - self.last_read < POLL_MAX
                        interval = self.poll_min if busy else min(max(POLL_MAX, self.poll_min), interval * 2)
                    self.next_poll = time.monotonic() + interval
                except (CLIError, OSError) as e:
                    self.last_error = str(e)
                    if not self.feed_failed(e):
                        # The watcher waits for this read's ticket: retried
                        # on the timer meanwhile.
                        interval = min(max(POLL_MAX, self.poll_min),
                                       (self.poll_min if interval >= LONGPOLL_BACKSTOP else interval) * 2)
                        self.next_poll = time.monotonic() + interval
            mount_status.answer_queries(self)
            if self.flush_wanted.is_set():
                self.flush_wanted.clear()
                self.flush()
            elif self.sync is not None and not self.paused and self.sync.due():
                self.sync_pass()
            if now >= next_evict:
                self.evict()
                next_evict = now + EVICT_EVERY
            if now >= next_status or getattr(self, "status_now", False):
                self.status_now = False
                self.status()
                next_status = now + mount_status.REPORT_EVERY
            # A change wakes the loop at once (end() sets both).
            wait = WATCH_EVERY
            if self.sync is not None and not self.paused and self.sync.live_active():
                wait = min(wait, LIVE_QUIET)
            (self.watch.wake if self.watch is not None and not self.paused else self.stop).wait(wait)
        return external

    def status_soon(self):
        """Writes status.json on the loop's next turn."""
        self.status_now = True
        if self.watch is not None:
            self.watch.wake.set()

    def sync_progress(self, progress: dict):
        """Report bounded upload work without waiting for a whole pass."""
        self.save_progress = dict(progress)
        now = time.monotonic()
        if now >= getattr(self, "save_progress_after", 0):
            self.status()
            self.save_progress_after = now + 1

    def report_sync_progress(self, *, start=False):
        """Publish a busy report at pass start and while synchronous requests progress."""
        # Parallel creates already report from the supervisor while it waits.
        # A worker sending bytes must never read or publish a model snapshot.
        if (not getattr(self, "in_pass", False) or getattr(self, "packed_transfer_unlocked", False)
                or threading.current_thread() is not threading.main_thread()):
            return
        now = time.monotonic()
        if start or now >= getattr(self, "report_sync_after", 0):
            self.report_sync_after = now + mount_status.REPORT_EVERY
            try:
                self.status()
            except OSError:
                # A status-file write failure must not interrupt an upload.
                # The reader will detect the missing report.
                pass

    def unmount_in_progress(self) -> bool:
        """`flashdrive unmount` is unmounting this folder now: its marker
        names a live process (a killed one leaves a marker that counts for
        nothing)."""
        try:
            pid = int((self.state / UNMOUNTING).read_text().strip() or 0)
        except (OSError, ValueError):
            return False
        return pid > 0 and alive(pid)

    def finish(self, external: bool):
        """The end of a run. Unmounted from outside the CLI on macOS (Finder's
        Eject or Force Eject, umount): a writable mount saves what is pending
        now, while wd-fs still serves its changes, instead of at the next
        mount (MNTBUSY1). Not during `flashdrive unmount` (its marker),
        which saved just before (and with --force chose to keep the rest
        here); a FUSE helper has already exited, so Linux keeps them until
        the next mount."""
        try:
            if self.git_broker is not None:
                self.git_broker.fence()
                self.git_broker.drain()
            ours = self.unmount_in_progress()
            if external and not self.read_only and not ours and not self.stop.is_set():
                left = self.flush()
                if not left.get("ok") and mounted(self.source) is not False:
                    raise OSError("Changes could not be saved; mount retained.")
            if mounted(self.source) is not False:
                error = kernel_unmount(self.folder)
                if error and "not currently mounted" not in error and "not mounted" not in error:
                    raise OSError(error)
        except (CLIError, OSError, ValueError, RuntimeError) as error:
            self.last_error = f"unmount: {error}"
            if self.git_broker is not None:
                self.git_broker.fence(self.git_unmount_fence_held)
            return False
        self.shutdown("stopped")
        return True

    def git_unmount_fence_held(self):
        # A removed/dead CLI marker proves cancellation only if this mount is
        # still present. Never reopen into a successfully unmounted directory.
        try:
            pid = int((self.state / UNMOUNTING).read_text().strip())
        except FileNotFoundError:
            pid = None
        except (OSError, ValueError):
            return True
        if pid is not None and (pid <= 0 or alive(pid)):
            return True
        return mounted(self.source) is not True

    def listen_for_changes(self):
        """Long-polls the feed when the server offers it; otherwise polls on
        a timer at the server's ``poll_seconds`` (or the default)."""
        try:
            caps = self.call(lambda: capabilities(self.api))
        except (CLIError, OSError) as e:
            # Asked again after the next feed read that works.
            self.last_error = f"capabilities: {e}"
            self.caps_due = time.monotonic() + self.poll_min
            return
        self.caps_due = None
        # A server without the document (404) polls every 60 s.
        self.poll_min = poll_seconds(caps) or OLD_SERVER_POLL
        if self.record.get("root_folder"):
            self.poll_min = min(self.poll_min, SCOPED_POLL_MAX)
        offered = features(caps)
        if "changes.longpoll" in offered:
            self.watch = Watch(self, offered["changes.longpoll"])
            self.watch.give(self.ticket)
            if not self.ticket:
                self.watch.read_feed()
            self.watch_thread = threading.Thread(target=self.watch.run, daemon=True)
            self.watch_thread.start()

    def end(self):
        self.stop.set()
        if self.watch is not None:
            self.watch.wake.set()

    def long_polling(self) -> bool:
        return self.watch_thread is not None and self.watch_thread.is_alive()

    def listening(self) -> bool:
        """Whether the watcher should hold a long-poll open now."""
        return not self.paused and not self.idle

    def wake_up(self, why: str):
        """Out of idle (or back from sleep): one feed read at once catches
        up from the cursor, then the stream opens again. A paused mount
        probes at once too (its waits ran on a clock that slept)."""
        with self.use_lock:
            self.idle = False
            self.catch_up = True
        if self.paused:
            self.next_poll = time.monotonic()
        print(f"wd-mount awake via={why}", file=sys.stderr, flush=True)
        if self.watch is not None:
            self.watch.wake.set()

    def pending(self) -> bool:
        """Changes on their way to or from the drive: the mount is in use."""
        if self.outbox:
            return True
        s = self.sync
        return s is not None and bool(s.changed or s.unsaved or s.waiting or s.held_deletes)

    def check_use(self, now: float | None = None):
        """Idle once nothing has used the mount for IDLE_AFTER: no kernel
        call, no open file, nothing unsaved, and no process holding a file
        or working folder in it. Only a helper that tells activity can say."""
        now, wall = (time.monotonic() if now is None else now), time.time()
        seen = self.last_activity
        slept = (wall - self.clocks[1]) - (now - self.clocks[0])
        self.clocks = (now, wall)
        if slept > SLEPT_AFTER:
            # The monotonic clock stops while the system sleeps: back from
            # sleep, the drive is caught up at once.
            self.wake_up("sleep")
            return
        if "activity" not in self.helper_info.get("features", []):
            return
        # Never idle while paused: the feed read is a paused mount's probe.
        if now - seen < IDLE_AFTER or self.open_files or self.pending() or self.paused:
            if self.idle:
                self.wake_up("use")
            return
        if now - self.holders_at >= HOLDERS_EVERY:
            self.holders_at = now
            held = holders(self.folder)
            self.probing_until = time.monotonic() + PROBE_GRACE
            if held and self.idle:
                self.wake_up("process")
            self.held = held
        with self.use_lock:
            # A note that came in meanwhile wins.
            if not self.held and not self.idle and self.last_activity == seen:
                self.idle = True
                print("wd-mount idle", file=sys.stderr, flush=True)

    def shutdown(self, state):
        self.shutdown_started.set()
        self.stop.set()
        if self.git_broker is not None:
            self.git_broker.close()
        if self.flushed_clean and state == "stopped":
            # Saved everything, and nothing changed since (the folder is
            # unmounted now): the next start may drop the log.
            (self.state / "clean").touch()
        if self.wdfs and self.wdfs.poll() is None:
            self.wdfs.terminate()
            try:
                self.wdfs.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.wdfs.kill()
        if getattr(self, "native_permission_pipe", None) is not None:
            self.native_permission_pipe.close()
            self.native_permission_pipe = None
        if self.sock_path is not None:
            self.sock_path.unlink(missing_ok=True)
        self.status(state)
        self.base_custody_pool.shutdown(wait=False, cancel_futures=True)
        self.directory_pool.shutdown(wait=False, cancel_futures=True)
        self.directory_receipt_pool.shutdown(wait=False, cancel_futures=True)
        self.pool.shutdown(wait=False, cancel_futures=True)


# The commands ---------------------------------------------------------------


# The supervisor holds an exclusive flock on this file for its whole life.
# The kernel drops it when the process ends however it ends (SIGKILL too, and
# before the process is reaped), so a pid file left behind by a crash, a pid
# the system has since given to another program, or an unreaped zombie never
# reads as a running mount.
SUPERVISOR_LOCK = "supervisor.lock"
# Each supervisor's lock descriptor, kept open until the process exits.
_held_locks: dict[str, int] = {}


def supervisor_lock_held(state: Path) -> bool | None:
    """Whether a live supervisor holds ``state``'s lock; None when the state
    has no readable lock file (a supervisor from a FlashDrive before the lock
    holds none).

    A probe, never a hold: the shared lock is released at once, with no I/O
    while it is held, so a crowd of readers (``flashdrive status``, ``mounts``)
    only ever holds it for instants and a starting supervisor gets through."""
    import fcntl

    try:
        fd = os.open(state / SUPERVISOR_LOCK, os.O_RDONLY)
    except OSError:
        return None
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return True
    except OSError:
        os.close(fd)
        return None
    fcntl.flock(fd, fcntl.LOCK_UN)
    os.close(fd)
    return False


# The module a supervisor runs as (launch).
SUPERVISOR_MODULES = ("flashdrive_cli.mount",)


def process_command(pid: int) -> list[str] | str | None:
    """``pid``'s command line only (never its environment): its argv from
    /proc where there is one, else the line ``ps`` shows. "" for no such
    process; None when it cannot be read."""
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            raw = f.read()
    except FileNotFoundError:
        if os.path.isdir("/proc/self"):
            return ""
    except OSError:
        return None
    else:
        return [a.decode(errors="replace") for a in raw.split(b"\0") if a] if raw else ""
    try:
        done = subprocess.run(["ps", "-ww", "-o", "command=", "-p", str(pid)], capture_output=True, timeout=5,
                              stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        # ps exits 1 when no process has this pid.
        return "" if not done.stdout.strip() else None
    return done.stdout.decode(errors="replace").strip()


def is_state_supervisor(pid: int, state: Path) -> bool:
    """Whether ``pid`` is a FlashDrive mount supervisor for this state
    directory, judged by its command line. Only for a state whose lock is
    not held (a supervisor from before the lock): the pid file alone could name any
    process the system gave that pid since. A command line that cannot be
    read at all keeps the old answer (the pid is alive), so a real older
    supervisor is never run over."""
    if not (pid and alive(pid)):
        return False
    command = process_command(pid)
    if command is None:
        return True
    names = {str(state), os.path.abspath(state)}
    try:
        names.add(str(Path(state).resolve()))
    except OSError:
        pass
    if isinstance(command, list):
        return len(command) >= 3 and command[-3] == "-m" and command[-2] in SUPERVISOR_MODULES \
            and command[-1] in names
    if any(command.endswith(f" -m {module} {name}") for module in SUPERVISOR_MODULES for name in names):
        return True
    # ps escapes characters it cannot show (as backslash codes), which only a
    # parent path can hold; the state directory's own name (a hex mount id)
    # is never escaped.
    return "\\" in command and any(f" -m {module} " in command for module in SUPERVISOR_MODULES) \
        and command.endswith(f"/{Path(state).name}")


def older_supervisor(state: Path) -> int:
    """The pid in ``<state>/pid`` when it names a running supervisor for this
    state that does not hold the lock (one from a FlashDrive before it), else 0."""
    try:
        pid = int((state / "pid").read_text().strip() or 0)
    except (OSError, ValueError):
        return 0
    return pid if is_state_supervisor(pid, state) else 0


# A starting supervisor waits this long for readers' instant shared probes
# to clear, whatever its ``wait`` for another supervisor.
SHARED_HOLDER_WAIT = 10.0


def take_lock(state: Path, wait: float = 2.0) -> bool:
    """Takes ``state``'s supervisor lock for this process's life and names
    this process in ``<state>/pid``. False while another supervisor holds it.
    Another supervisor (an exclusive holder) is waited for up to ``wait``
    seconds. Readers' checks hold the lock shared for an instant; however many
    there are, the start keeps retrying with a short jittered backoff for up
    to ``SHARED_HOLDER_WAIT`` seconds rather than failing.

    A pid file a crashed supervisor left is removed while this process holds
    the lock shared, before it holds it exclusively: no supervisor can run
    meanwhile, and a command that sees the lock held never reads that stale
    pid (between taking the lock and naming itself, the pid file is absent,
    which reads as no running mount)."""
    import fcntl

    lock_path = state / SUPERVISOR_LOCK
    had_lock = lock_path.exists()
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    p = state / "pid"
    began = time.monotonic()
    deadline, shared_deadline = began + wait, began + max(wait, SHARED_HOLDER_WAIT)
    delay = 0.001
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            # Held exclusively: a supervisor, or another start converting.
            if time.monotonic() >= deadline:
                os.close(fd)
                return False
            time.sleep(0.05)
            continue
        except OSError:
            # No flock on this filesystem (ENOTSUP or ENOLCK on some network
            # homes): only the pid file can tell a running supervisor, as for
            # one from before the lock (supervisor_lock_held reads None).
            os.close(fd)
            if older_supervisor(state) not in (0, os.getpid()):
                return False
            tmp = state / f"pid.{os.getpid()}.tmp"
            tmp.write_text(str(os.getpid()))
            os.replace(tmp, p)
            return True
        # A supervisor started by an older FlashDrive holds no lock, even when
        # a lock file from an earlier run is here: its pid file is the only
        # sign of it, and only a process that is that supervisor counts.
        if older_supervisor(state) not in (0, os.getpid()):
            if not had_lock:
                lock_path.unlink(missing_ok=True)
            os.close(fd)
            return False
        p.unlink(missing_ok=True)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            # Other shared holders: readers probing, or another start. A
            # failed conversion may keep the shared lock: drop it, so two
            # starts never hold each other off.
            fcntl.flock(fd, fcntl.LOCK_UN)
            if time.monotonic() >= shared_deadline:
                os.close(fd)
                return False
            time.sleep(delay * (0.5 + random.random()))
            delay = min(delay * 2, 0.02)
    # Another start may have removed the file while this one waited (below):
    # a lock on a removed file guards nothing.
    try:
        current = lock_path.stat()
    except FileNotFoundError:
        current = None
    opened = os.fstat(fd)
    if current is None or (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino):
        os.close(fd)
        return False
    tmp = state / f"pid.{os.getpid()}.tmp"
    tmp.write_text(str(os.getpid()))
    os.replace(tmp, p)
    _held_locks[str(state)] = fd
    return True


def uses_fuse() -> bool:
    """Linux mounts through FUSE (the helper mounts itself); macOS through
    its own NFS client."""
    return sys.platform.startswith("linux")


def supported() -> bool:
    return sys.platform == "darwin" or (uses_fuse() and os.path.exists("/dev/fuse"))


def default_folder(name: str) -> Path:
    safe = name if valid_name(name) else "drive"
    return Path.home() / "FlashDrive" / safe


def start(
    config_root: Path, profile, base_url: str, drive: str, drive_name: str, at: str | None,
    cache_size: int | None, read_only=False, timeout=600.0, root_folder: str | None = None, volume_parts=None,
    *, live_file: str | None = None,
):
    """``flashdrive mount``: starts the supervisor and waits for it to
    report the mount."""
    if live_file is not None:
        from .mount_exclusions import always_local
        from .mount_sync import fmt_of

        path = PurePosixPath(live_file)
        if (read_only or path.is_absolute() or ".." in path.parts or "\0" in live_file
                or live_file.endswith("/") or always_local(str(path)) or fmt_of(str(path)) not in {"md", "txt"}):
            raise usage("--live-file requires a writable mount and a relative Markdown or text file path.")
        live_file = "/" + str(path)
    if not supported():
        raise CLIError(
            "mount_unsupported",
            local_message("mount_unsupported"),
            exit_code=2,
        )
    if uses_fuse() and os.geteuid() != 0 and not shutil.which("fusermount3", path=HELPER_ENV["PATH"]):
        raise CLIError("mount_needs_fusermount", local_message("mount_needs_fusermount"), exit_code=2)
    usable_helper()
    if cache_size is not None and cache_size < CACHE_MIN:
        raise usage(local_message("file_option_out_of_range", "--cache-size", CACHE_MIN, 2**62))
    folder = Path(at).expanduser() if at else default_folder(drive_name)
    folder.mkdir(parents=True, exist_ok=True)
    folder = folder.resolve()
    if any(folder.iterdir()):
        raise usage(local_message("mount_folder_not_empty", str(folder)))
    state = private_dir(mounts_root(config_root) / mount_id(folder))
    if supervisor_pid(state):
        raise usage(local_message("mount_already_running", str(folder)))
    release_folder(state, folder)
    if not read_only:
        from .mount_exclusions import prepare
        prepare(config_root, state)
    live = {} if live_file is None else {"live_file": live_file, "live_until": time.time() + LIVE_SECONDS}
    write_state(
        state / "mount.json",
        {
            "drive": drive, "drive_name": drive_name, "folder": str(folder), "base_url": base_url,
            "profile": profile, "cache": str(cache_root()), "cache_limit": cache_size or CACHE_DEFAULT,
            "read_only": read_only, "root_folder": root_folder, "volume_parts": volume_parts or [drive_name],
            **live,
        },
    )
    return launch(state, timeout, env=supervisor_environment(base_url))


def startup_lines(stream, deadline):
    """Read bounded startup records without buffered-read or partial-line stalls."""
    pending = bytearray()
    fd = stream.fileno()
    while time.monotonic() < deadline:
        while b"\n" in pending:
            line, _, rest = pending.partition(b"\n")
            if len(line) > 65536:
                raise OSError("The mount supervisor returned an oversized startup record")
            pending = bytearray(rest)
            yield bytes(line)
            if time.monotonic() >= deadline:
                return
        if len(pending) > 65536:
            raise OSError("The mount supervisor returned an oversized startup record")
        if not select.select([fd], [], [], max(0, deadline - time.monotonic()))[0]:
            return
        # This pipe has one reader. os.read consumes only available bytes;
        # readline could wait past the deadline or strand a buffered line.
        chunk = os.read(fd, 65536)
        if not chunk:
            if pending:
                yield bytes(pending)
            return
        pending.extend(chunk)


def launch(state: Path, timeout=600.0, *, env=None, installed_only=False) -> dict:
    """Starts a mount's supervisor (this installation's code) and waits for
    it to report the mount."""
    command = [sys.executable, "-m", "flashdrive_cli.mount", str(state)]
    if installed_only:
        # Pass the module launch to the bootstrap so older CLIs can still
        # identify the supervisor by its trailing module and state arguments.
        command[1:1] = ["-E", "-c", INSTALLED_SUPERVISOR]
    with open(state / "supervisor.log", "ab") as log:
        p = subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=log, stdin=subprocess.DEVNULL,
            start_new_session=True, env=env,
        )
    deadline = time.monotonic() + timeout
    assert p.stdout is not None
    for raw in startup_lines(p.stdout, deadline):
        try:
            v = json.loads(raw)
        except ValueError:
            continue
        if "listing" in v:
            print(f"Listing the drive: {v['listing']} files so far", file=sys.stderr)
        elif v.get("mounted"):
            p.stdout.close()
            return v
        elif "error" in v and v.get("code") == "mount_journal_newer":
            # Said as it is: the mount did not fail, this FlashDrive is older.
            raise CLIError("mount_journal_newer", local_message("mount_journal_newer"), exit_code=1)
        elif "error" in v:
            raise CLIError("mount_failed", local_message("mount_failed", v["error"]), exit_code=1)
        if time.monotonic() > deadline:
            break
    raise CLIError("mount_failed", local_message("mount_failed", f"see {state / 'supervisor.log'}"), exit_code=1)


def restart_all(config_root: Path, version: str) -> dict:
    """Restart eligible older mounts and report each mount's outcome."""
    target = cli_version(version)
    if target is None:
        raise ValueError("Invalid installed CLI version")
    restarted, kept, failed = [], [], []
    for state, rec in list(records(config_root)):
        folder = rec.get("folder")
        if not isinstance(folder, str) or not folder:
            failed.append({"folder": str(state), "error": "The mount record has no folder"})
            continue
        try:
            outcome, detail = restart_mount(config_root, state, rec, target)
        except (CLIError, OSError, ValueError, RuntimeError) as e:
            failed.append({"folder": folder, "error": str(e)})
        else:
            if outcome == "restarted":
                restarted.append(folder)
            elif outcome == "kept_running":
                kept.append({"folder": folder, "reason": detail})
    return {"restarted": restarted, "kept_running": kept, "failed": failed}


def restart_mount(config_root, state, record, target):
    pid = supervisor_pid(state)
    if not (pid and alive(pid)):
        return None, None
    st = read_json(state / "status.json", {})
    if not isinstance(st, dict) or type(st.get("pid")) is not int or st["pid"] != pid:
        return "kept_running", "unknown_credential_source"
    running_version = cli_version(st.get("cli_version"))
    if running_version is None:
        return "kept_running", "unknown_cli_version"
    if running_version == target:
        return None, None
    if running_version > target:
        return "kept_running", "newer_cli_version"
    paused = st.get("paused")
    if paused is not None and not isinstance(paused, dict):
        return "kept_running", "unknown_mount_status"
    reason = paused.get("reason") if paused is not None else None
    if reason is not None and not isinstance(reason, str):
        return "kept_running", "unknown_mount_status"
    if reason and reason != "upgrade_required":
        return "kept_running", reason
    credential_source = st.get("credential_source")
    if credential_source != "profile":
        return "kept_running", (
            "environment_credentials" if credential_source == "environment" else "unknown_credential_source"
        )
    try:
        env = mount_restart_environment(config_root, record)
    except CLIError as e:
        return "kept_running", e.error.get("code")
    try:
        unmount_record(config_root, state, record, expected_pid=pid)
    except CLIError as e:
        if not supervisor_pid(state):
            raise
        return "kept_running", e.error.get("code")
    deadline = time.monotonic() + 30
    while (current := supervisor_pid(state)) == pid and alive(pid) and time.monotonic() < deadline:
        time.sleep(0.2)
    if current == pid and alive(pid):
        raise CLIError("mount_failed", "the old supervisor is still stopping")
    if current and alive(current):
        return "kept_running", "mount_changed"
    launch(state, env=env, installed_only=True)
    return "restarted", None


def records(config_root: Path):
    root = mounts_root(config_root)
    for state in sorted(root.glob("*")) if root.exists() else []:
        try:
            rec = read_state(state / "mount.json")
        except CLIError:
            # A newer CLI's mount: that CLI lists it.
            continue
        if isinstance(rec, dict):
            yield state, rec


def status(config_root: Path):
    out = []
    for state, rec in records(config_root):
        st = read_json(state / "status.json", {}) or {}
        running = bool(live_supervisor_pid(state))
        out.append(
            {
                "folder": rec["folder"], "drive": rec["drive"], "drive_name": rec.get("drive_name"),
                "state": st.get("state", "unknown") if running else "not_mounted",
                **{
                    k: st.get(k)
                    for k in (
                        "volume_name", "read_only", "file_count", "not_shown", "cache_bytes", "cache_limit", "requests",
                        "fetched_bytes", "last_error", "held_deletes", "held_delete_paths", "conflicts", "unsaved", "saving",
                        "kept_local", "paused", "local_only_kept", "git_init_refused", "kept_folders", "local_only_removed", "shadowed", "gitignore_unreadable", "removals_released", "recreated_folders", "held_renames", "not_applied", "needs_update", "lease_ended", "lease_reason",
                        "recovered", "discarded",
                    )
                },
                "recovery": recovery_details(config_root, state, rec, st, running=running),
                **recovery_counts(state),
                "sync": mount_status.mount_sync(state, rec, st, running),
            }
        )
    helper = find_helper()
    # The helper a new mount would start, and whether this CLI speaks its protocol.
    info = helper_info(helper) if helper else None
    return {
        "mounts": out,
        "installed_helper": {
            "found": bool(helper),
            "version": info["version"] if info else None,
            "protocol": info["protocol"] if info else None,
            "compatible": info is not None and info["protocol"] in HELPER_PROTOCOLS,
        },
    }


def recovery_counts(state: Path) -> dict:
    """The mount's agent part of recovery names and its recovery counters
    (zero until something happens), read from its state."""
    record = recovery_names.read_mount_record(state)
    return {"recovery_agent": record.pop("agent"), **record}


def deletion_confirmation(sync) -> dict | None:
    """Bind a confirmation to the exact observed namespace removals."""
    namespace = getattr(sync, "namespace", None)
    actions = getattr(namespace, "held_actions", None)
    if not actions:
        return None
    digest = hashlib.sha256(json.dumps(sorted(actions), separators=(",", ":")).encode()).hexdigest()
    return {"count": len(actions), "token": digest}


def recovery_command(config_root: Path, state: Path, rec: dict, *args: str) -> str:
    return shlex.join(["env", f"FLASHDRIVE_CONFIG_DIR={config_root}", f"FLASHDRIVE_MOUNTS_DIR={state.parent}",
                       "flashdrive", "--profile", rec.get("profile") or "default", "mounts", "--at", rec["folder"], *args])


def local_only_notice(detail: dict) -> str | None:
    """One line for files kept here because the drive does not store them."""
    kept = detail.get("local_only_kept")
    if not isinstance(kept, list) or not kept:
        return None
    paths = [p for p in kept if isinstance(p, str)]
    shown = ", ".join(paths[:3]) + (f" and {len(paths) - 3} more" if len(paths) > 3 else "")
    return (f"{len(paths)} file{'s' if len(paths) != 1 else ''} stayed on this machine and "
            f"{'were' if len(paths) != 1 else 'was'} not sent, because FlashDrive does not store Git data "
            f"or .env files: {shown}.")


QUOTA_NOTICE_CODES = {"storage_capacity_exceeded", "drive_limit_exceeded", "storage_entitlement_required",
                      "workspace_storage_restricted", "workspace_storage_grace", "workspace_storage_insufficient_credits"}
PERMISSION_NOTICE_CODES = {"forbidden", "fair_use_limit_reached"}


def size_words(value: int) -> str:
    """A byte count as a notice says it: 1000000000 is "1 GB"."""
    for unit, scale in (("TB", 10**12), ("GB", 10**9), ("MB", 10**6), ("KB", 10**3)):
        if value >= scale:
            return f"{round(value / scale, 1):g} {unit}"
    return f"{value} bytes"


def public_answer(code) -> str:
    """A drive's answer code as a notice may quote it: a short code only."""
    return code if isinstance(code, str) and re.fullmatch(r"[a-z0-9_]{1,64}", code) else "an unexpected answer"


def content_notices(rec: dict, detail: dict) -> list[str]:
    """One line per saved conflict copy, and one per file whose save waits on
    something the user can act on."""
    out = []
    notes = [n for n in detail.get("not_applied") or [] if isinstance(n, dict) and isinstance(n.get("path"), str)]
    # A rename the drive refused whose path then took a conflict copy (an
    # editor's `f` to `f~` save meeting a teammate's edit) is one event:
    # told once, below, with the copy.
    renamed_away = {rec["folder"] + n["path"] for n in notes
                    if n.get("kind") == "rename" and isinstance(n.get("to"), str)}
    copies = {}
    for c in detail.get("conflicts") or []:
        if not (isinstance(c, dict) and isinstance(c.get("path"), str) and isinstance(c.get("conflict_copy"), str)):
            continue
        if c["path"] in renamed_away:
            copies[c["path"]] = c["conflict_copy"]
            continue
        if c.get("held") is True:
            # rescue_held: a held rename's edit saved as a second document.
            out.append(f"The drive could not apply a rename of {c['path']}, so your changes were saved as a "
                       f"separate file. Both files are now on the drive: {c['conflict_copy']} has your changes, "
                       f"and {c['path']} is the drive's version without them.")
        else:
            out.append(f"Your changes to {c['path']} could not be saved over the drive's version. "
                       f"They were saved as {c['conflict_copy']}.")
    seen = set()
    # Held renames: a chain (a to b, b to c) is told once, from where the
    # drive still has the file to where it is here now.
    edited = any(isinstance(e, dict) and e.get("edited") for e in detail.get("held_renames") or [])
    renames = {e["path"]: e["to"] for e in detail.get("held_renames") or []
               if isinstance(e, dict) and isinstance(e.get("path"), str) and isinstance(e.get("to"), str)
               and e.get("error") in {"stale_version", "namespace_original_observation_unavailable"}}
    for origin in [p for p in renames if p not in renames.values()][:5]:
        final, hops = renames[origin], 0
        while final in renames and hops < 100:
            final, hops = renames[final], hops + 1
        if final == origin:
            continue  # renamed back to where it was: nothing to say
        was, now = rec["folder"] + origin, rec["folder"] + final
        kept = (f"Your changes are kept in {now}, which is saved to the drive as a separate file, so both "
                f"{was} and {now} will be on the drive and only {now} has your changes." if edited
                else f"It stays {now} on this machine until this is settled.")
        out.append(f"{was} was renamed to {now} on this machine, but the drive could not apply the rename: the "
                   f"file changed there, or the rename could not be confirmed. The drive still has {was}. {kept} "
                   f"Rename or delete {was} again once it shows here, if you still want it changed.")
    seen.update(renames)
    for path in [p for p in detail.get("needs_update") or [] if isinstance(p, str)][:5]:
        out.append(f"{rec['folder'] + path} was changed on the drive while it was removed or renamed here. Nothing "
                   "is lost; update FlashDrive and remount to settle it.")
    moved = {n["path"]: n["to"] for n in notes if n.get("kind") == "rename" and isinstance(n.get("to"), str)}
    for note in notes[-5:]:
        if note["path"] in moved.values():
            # Told from the start of its chain, a later delete there too
            # (vim's save, then removing `f~`): the file shows at the start.
            continue
        shown = rec["folder"] + note["path"]
        if note.get("kind") == "rename" and isinstance(note.get("to"), str):
            final, hops = note["to"], 0
            while final in moved and hops < 100:
                final, hops = moved[final], hops + 1
            if note.get("gone"):
                out.append(f"{shown} was renamed to {rec['folder'] + final} here, but it was deleted on the drive "
                           "in the meantime, so the rename was not applied.")
                continue
            why = ("the drive already has a file or folder with that name" if note.get("taken")
                   else "it was changed on the drive in the meantime")
            if shown in copies:
                out.append(f"{shown} was renamed to {rec['folder'] + final} here, but {why}, so the rename was not "
                           f"applied and {shown} shows the drive's version. "
                           f"The file saved here at {shown} was kept as {copies.pop(shown)}.")
                continue
            out.append(f"{shown} was renamed to {rec['folder'] + final} here, but {why}, so the rename was not "
                       f"applied and FlashDrive shows it as {shown} again. "
                       + ("Rename it to another name if you still want it renamed." if note.get("taken")
                          else "Rename it again if you still want it renamed."))
        elif note.get("folder"):
            out.append(f"The folder {shown} was deleted here, but it was changed on the drive in the meantime "
                       "(for example, a file was added to it), so FlashDrive kept it as the drive has it. Delete it "
                       "again if you still want it removed.")
        else:
            out.append(f"{shown} was deleted here, but it was changed on the drive in the meantime, so FlashDrive "
                       "kept it. Delete it again if you still want it removed.")
    for path, copy in copies.items():
        # Its rename's note fell outside the last five: the copy alone.
        out.append(f"Your changes to {path} could not be saved over the drive's version. They were saved as {copy}.")
    # Terminal rules (mount_sync): content kept under orphaned_files, and
    # deletes or renames whose outcome could not be confirmed.
    recovered = [n for n in detail.get("recovered") or []
                 if isinstance(n, dict) and isinstance(n.get("path"), str) and isinstance(n.get("copy"), str)]
    for note in recovered[-5:]:
        shown, copy = rec["folder"] + note["path"], note["copy"].lstrip("/")
        if note.get("kind") == "potential_duplicate":
            out.append(f"FlashDrive could not confirm whether {shown} was saved, so it kept a copy in orphaned_files "
                       f"as {copy}. If {shown} is already on the drive, delete the copy.")
        elif note.get("kind") == "orphaned":
            out.append(f"FlashDrive could not save {shown} in its folder, which is gone from the drive, so it kept "
                       f"it in orphaned_files as {copy}.")
    if len(recovered) > 5:
        out.append(f"FlashDrive also kept {len(recovered) - 5} more files in orphaned_files.")
    discarded = [n for n in detail.get("discarded") or []
                 if isinstance(n, dict) and isinstance(n.get("path"), str) and n.get("kind") in {"delete", "rename"}]
    for note in discarded[-5:]:
        done, again = ("deleted", "Delete") if note["kind"] == "delete" else ("renamed", "Rename")
        out.append(f"FlashDrive could not confirm that {rec['folder'] + note['path']} was {done}, so it left "
                   f"the drive as it is. {again} it again if you still want that.")
    if len(discarded) > 5:
        out.append(f"FlashDrive also could not confirm {len(discarded) - 5} more deletes or renames, and left the "
                   "drive as it is for them.")
    for entry in detail.get("unsaved") or []:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str) or entry["path"] in seen:
            continue
        shown, code = rec["folder"] + entry["path"], entry.get("error")
        if entry.get("refused") is True:
            line = (f"The drive could not take {shown} (it answered {public_answer(code)}). It stays on this "
                    "machine and is not on the drive. Save it again, changed, to try again.")
        elif code in QUOTA_NOTICE_CODES:
            line = (f"{shown} could not be saved because there is no storage left. Free up space or upgrade "
                    "storage; FlashDrive keeps your changes and tries again.")
        elif code in PERMISSION_NOTICE_CODES:
            line = (f"{shown} could not be saved because you do not have write access. Ask the drive's owner "
                    "for write access; FlashDrive keeps your changes and tries again.")
        elif code == "upload_limit":
            line = f"{shown} is waiting for the upload queue; FlashDrive keeps your changes and tries again."
        elif code == "namespace_recovery_unavailable" and entry.get("helper_upgrade_required") is True:
            line = (f"{shown} has a change this version of the mount helper cannot finish. It is kept on this "
                    "machine; update Flashdrive and remount to finish it.")
        elif code == "namespace_recovery_unavailable":
            line = f"A change at {shown} needs recovery. Flashdrive keeps the local changes on this machine."
        elif code == "conflict_copy_unexpected_document":
            line = (f"Your changes to {shown} are kept on this machine: saving them as a conflict copy got an "
                    "unexpected answer from the drive, and FlashDrive tries again later.")
        elif code == "conflict_copy_pending":
            line = (f"Your changes to {shown} are being saved as a conflict copy. Unmount waits until the copy "
                    "is on the drive.")
        elif code == "file_too_large":
            limit = entry.get("limit")
            limit = f" ({size_words(limit)})" if type(limit) is int and limit > 0 else ""
            line = (f"{shown} is larger than this drive's limit for one file{limit}. It stays on this machine and "
                    "is not on the drive. Make it smaller or upgrade the plan.")
        elif code == "invalid_filename":
            line = (f"The drive cannot store a file named {shown.rsplit('/', 1)[-1]} ({shown}). Rename it; until "
                    "then it stays on this machine.")
        elif code == "recovery_copy_refused":
            line = (f"The drive refused to save {shown}, also as a copy in orphaned_files (it answered "
                    f"{public_answer(entry.get('code'))}). Your changes stay on this machine and FlashDrive tries "
                    "again later. If this keeps happening, contact FlashDrive support.")
        else:
            continue
        seen.add(entry["path"])
        out.append(line)
        if len(seen) >= 5:
            break
    paused = detail.get("paused")
    # A mount whose lease ended has stopped: recovery_details says so.
    if isinstance(paused, dict) and paused.get("reason") == "offline" and detail.get("lease_ended") is not True:
        out.append("FlashDrive cannot reach the drive. Your changes are kept on this machine and are saved when "
                   "it reconnects.")
    return out


def recovery_details(config_root: Path, state: Path, rec: dict, detail: dict, *, running: bool) -> dict:
    """Human instructions accompany, never replace, the original error codes."""
    confirmation = detail.get("delete_confirmation")
    notices = []
    result = {"state_directory": str(state), "notices": notices}
    if isinstance(detail.get("error"), str) and detail["error"]:
        notices.append(detail["error"])
    count = detail.get("held_deletes") or 0
    if count:
        notices.append(f"{count} removals are held. Those files have not been deleted from the drive.")
        if running and isinstance(confirmation, dict) and type(confirmation.get("count")) is int and confirmation["count"] > 0:
            command = recovery_command(config_root, state, rec, "--confirm-deletes", str(confirmation["count"]),
                                       "--delete-set", confirmation["token"])
            result["confirm_deletes_command"] = command
            notices.append(f"Review held_delete_paths. To confirm the {confirmation['count']} verifiable removals, run: {command}")
        else:
            notices.append("Remount to inspect the saved removals. Removals without an original file version cannot be confirmed.")
    copies = detail.get("recovery_copies")
    if type(copies) is int and copies > 0:
        size = detail.get("recovery_copy_bytes") if type(detail.get("recovery_copy_bytes")) is int else 0
        result["recovery_copies"] = {"count": copies, "bytes": size}
        notices.append(f"{copies} recovery copies ({size} bytes on disk) of drafts this machine replaced or removed "
                       f"are kept in {state}. Nothing waits on them.")
    notice = local_only_notice(detail)
    if notice:
        notices.append(notice)
    for sent in detail.get("local_only_removed") or []:
        if isinstance(sent, dict) and isinstance(sent.get("path"), str):
            shown = rec["folder"] + sent["path"]
            notices.append(f"An earlier upload had sent {shown} to the drive; that copy was removed, since FlashDrive "
                           "does not store Git data or .env files." if sent.get("removed") else
                           f"An earlier upload had sent {shown} to the drive and that copy is still there "
                           "(it was changed since, or it updated a copy the drive already had); delete it from "
                           "the drive if it should not be shared.")
    for made in detail.get("recreated_folders") or []:
        if isinstance(made, dict) and isinstance(made.get("path"), str) and type(made.get("files")) is int:
            n = made["files"]
            notices.append(f"{rec['folder'] + made['path']} was deleted by someone else while you had unsent changes "
                           f"there; your {n} file{'s were' if n != 1 else ' was'} kept and {'are' if n != 1 else 'is'} "
                           "being uploaded to a new folder of that name. An edited file is saved there as a new "
                           "file, since its original went with the folder.")
    for released in detail.get("removals_released") or []:
        if (isinstance(released, dict) and type(released.get("count")) is int
                and isinstance(released.get("from"), str) and isinstance(released.get("to"), str)):
            n, was, now = released["count"], rec["folder"] + released["from"], rec["folder"] + released["to"]
            notices.append(f"{n} removal{'s' if n != 1 else ''} made in {was} {'were' if n != 1 else 'was'} not applied "
                           f"because someone moved that folder to {now}; the files are there again. Remove them "
                           "again there if you meant to.")
    unreadable = [p for p in detail.get("gitignore_unreadable") or [] if isinstance(p, str)]
    if unreadable:
        shown = ", ".join(rec["folder"] + p for p in unreadable[:3]) + (
            f" and {len(unreadable) - 3} more" if len(unreadable) > 3 else "")
        notices.append(f"Some new files stayed on this machine because their .gitignore could not be read ({shown}). "
                       "To share one, rename it once the folder's .gitignore can be read.")
    shadowed = [p for p in detail.get("shadowed") or [] if isinstance(p, str)]
    if shadowed:
        shown = ", ".join(rec["folder"] + p for p in shadowed[:3]) + (
            f" and {len(shadowed) - 3} more" if len(shadowed) > 3 else "")
        notices.append(f"{len(shadowed)} file{'s are' if len(shadowed) != 1 else ' is'} in the drive where this "
                       f"machine keeps a local-only file or folder of the same name ({shown}); the drive's copy is "
                       "not shown here. Rename the local one to see the drive's.")
    for kept in detail.get("kept_folders") or []:
        if not isinstance(kept, dict) or not isinstance(kept.get("path"), str):
            continue
        old = rec["folder"] + kept["path"]
        if isinstance(kept.get("moved_to"), str):
            new = rec["folder"] + kept["moved_to"]
            notices.append(f"Someone moved the drive folder {old} to {new}, but this machine's Git data and .env "
                           f"files stayed in {old}; move them into {new} by hand if you want them there.")
        else:
            notices.append(f"{old} holds only this machine's Git data and .env files: its drive folder was "
                           "removed, so it stays on this machine and is not synced.")
    from .mount_git_guard import notices as git_guard_notices

    refused = [{**r, "shown": rec["folder"] + (r["path"] if r["path"] != "/" else "")}
               for r in detail.get("git_init_refused") or [] if isinstance(r, dict) and isinstance(r.get("path"), str)]
    notices.extend(git_guard_notices(refused, lambda path: recovery_command(
        config_root, state, rec, "--take-over-git", rec["folder"] + (path if path != "/" else ""))))
    notices.extend(content_notices(rec, detail))
    unsaved = detail.get("unsaved") or []
    if unsaved or detail.get("retained_layers") or detail.get("namespace_pending") or detail.get("pending"):
        notices.append("Some local changes have not reached the drive. Their saved records remain on this machine.")
    if detail.get("lease_ended") is True:
        reason = lease_reasons.stop_reason(detail.get("lease_reason"))
        because = lease_reasons.STOP_REASONS[reason][0]
        step = lease_reasons.next_step(reason)
        if running:
            notices.append(f"This mount is stopping because {because}. Your changes are kept on this machine."
                           + (f" {step}, then mount it again." if step else ""))
        else:
            saved = read_json(state / "unmount_recovery.json", {}) or {}
            if saved:
                result["preserved"] = saved.get("details", detail)
            result["resume_command"] = recovery_command(config_root, state, rec, "--resume")
            then = ("To mount it again once the drive can be reached, run:" if reason == lease_reasons.UNREACHABLE
                    else f"{step}, then mount it again. Run:" if step else "To mount it again, run:")
            notices.append(f"This mount stopped because {because}. Your changes are kept "
                           f"on this machine, with its recovery files at {state}; do not delete that directory. "
                           f"{then} {result['resume_command']}")
    elif not running:
        saved = read_json(state / "unmount_recovery.json", {}) or {}
        if saved or count or unsaved or detail.get("kept_local"):
            result["preserved"] = saved.get("details", detail)
            result["resume_command"] = recovery_command(config_root, state, rec, "--resume")
            notices.append(f"Recovery files are kept at {state}. Do not delete this directory. To reopen this same drive, run: {result['resume_command']}")
    return result


def take_over_git(config_root: Path, at: str | None, folder: str, release: bool = False) -> dict:
    """``mounts --at MOUNT --take-over-git FOLDER`` / ``--release-git FOLDER``."""
    from .mount_git_guard import take_over

    if not at:
        raise usage("Choose the mount with --at PATH.")
    state, rec = pick(config_root, at)
    if rec.get("read_only"):
        raise usage("A read-only mount cannot hold Git data.")
    return take_over(state, rec, folder, release)


def resume(config, at: str | None, *, with_sandbox_token: bool = False, base_url: str | None = None):
    """Reopen the recorded drive with its original local journals and profile."""
    from .config import origin

    if not at:
        raise usage("Choose the saved mount with --at PATH.")
    state, rec = pick(config.root, at)
    saved_origin = origin(rec.get("base_url") or "")
    if (rec.get("profile") != config.profile or saved_origin != origin(config.get("base_url") or "")
            or base_url is not None and saved_origin != origin(base_url)):
        raise usage("Select the original profile and API address before resuming this mount. Its recovery files are unchanged.")
    if not isinstance(rec.get("drive"), str) or not rec["drive"]:
        raise usage("The saved mount has no drive identity. Its recovery files are unchanged.")
    if supervisor_pid(state):
        raise usage("This mount is already running. Use mounts to review its pending changes.")
    env = saved_mount_environment(config.root, rec)
    if with_sandbox_token:
        from flashdrive._environment import connection_environment

        try:
            key, session, _ = connection_environment(explicit_base=True, session=True)
        except ValueError as error:
            raise usage(str(error)) from None
        if session:
            raise usage("A sandbox resume uses FLASHDRIVE_API_KEY without FLASHDRIVE_ACCESS_TOKEN.")
        key = key or ""
        scoped_resume_api(config, rec, key).close()
        env.update({SCOPED_RESUME_ENV: "1", "FLASHDRIVE_API_KEY": key})
    folder = Path(rec["folder"])
    table = mount_table()
    dead = table is not None and any(str(folder) == p for _, p in table) and dead_mount(state, folder, table)
    if dead:
        if supervisor_lock_held(state) is True or supervisor_pid(state):
            raise usage("This mount is already running. Use mounts to review its pending changes.")
        # A stopped or crashed supervisor's helper is gone and its mount
        # answers nothing ("not connected" on Linux, a dead localhost NFS
        # server on macOS). Detach it, then check the folder as usual.
        # macOS can unmount by export. This avoids selecting a different
        # filesystem that another process mounted at the same folder.
        source = next((s for s, p in table or [] if p == str(folder)), "")
        target = source if sys.platform == "darwin" and source.startswith("127.0.0.1:/") else folder
        kernel_unmount(target, force=True)
        table = mount_table()
    if table is None or any(str(folder) == p for _, p in table) or folder.is_symlink() or folder.resolve() != folder:
        if dead and table is not None and any(
            p == str(folder) and (target == folder or s == target) for s, p in table
        ):
            raise usage(f"FlashDrive could not detach the stopped mount at {folder}. Run {force_unmount_command(folder)}, "
                        "then resume again. Its recovery files are unchanged.")
        raise usage("The original mount folder is mounted or cannot be verified. Its recovery files are unchanged.")
    if not folder.is_dir():
        raise usage("The original mount folder must exist and be empty before resuming. No local files were changed.")
    if any(folder.iterdir()):
        raise usage(f"The mount folder {folder} is not empty: {folder_entries(folder)}. These were written after the "
                    "mount stopped and are not on the drive. Move them out of the folder, resume, then put them back "
                    "in the mount. No local files were changed.")
    release_folder(state, folder)
    if not supported():
        raise CLIError("mount_unsupported", local_message("mount_unsupported"), exit_code=2)
    usable_helper()
    validate_mount_layout(state)
    return launch(state, env=env)


def pick(config_root: Path, at: str | None):
    entries = list(records(config_root))
    if at:
        folder = Path(at).expanduser().resolve()
        entries = [(s, r) for s, r in entries if r["folder"] == str(folder)]
    else:
        # Only mounts whose supervisor holds its lock: a pid file a crashed
        # supervisor left behind names no running mount.
        entries = [(s, r) for s, r in entries if supervisor_pid(s)]
    if len(entries) != 1:
        raise usage(local_message("mount_not_found" if not entries else "mount_which"))
    return entries[0]


def set_aside(cache: Path, docs=None) -> list[Path]:
    """Moves cached blocks out of readers' way (quick: renames), all of them
    or only ``docs``'. Deleted after by remove_aside, outside any lock."""
    block = cache / "objects" / "block"
    moved = []
    for src in [block / d for d in docs] if docs is not None else [cache / "objects"]:
        aside = cache / f".wiped-{uuid.uuid4().hex}"
        try:
            src.rename(aside)
        except FileNotFoundError:
            continue
        except OSError:
            aside = src
        moved.append(aside)
    return moved


def remove_aside(cache: Path, moved: list[Path]) -> None:
    """Deletes what set_aside moved, and anything an earlier wipe left."""
    for p in [*moved, *cache.glob(".wiped-*")] if cache.exists() else moved:
        shutil.rmtree(p, ignore_errors=True)


def wipe_cache(cache: Path) -> None:
    """Removes every cached block of a cache no mount is reading."""
    remove_aside(cache, set_aside(cache))


def holders(folder: Path) -> bool:
    """Whether any process has a file or its working folder in the mount
    (an editor holding a file it reads from the kernel's cache sends no
    calls). Unknown counts as held: a mount is never idled on a guess."""
    try:
        lsof = lsof_path()
        if lsof is None:
            raise FileNotFoundError("lsof")
        out = subprocess.run([lsof, "-t", "-w", "-n", "-P", "+f", "--", str(folder)],
                             capture_output=True, text=True, timeout=10)
        if out.returncode not in (0, 1) or (out.returncode == 1 and out.stderr.strip()):
            return True
        pids = {int(p) for p in out.stdout.split() if p.isdigit()}
        return bool(pids - {os.getpid()})
    except FileNotFoundError:
        pass
    except (OSError, subprocess.TimeoutExpired):
        return True
    # Linux without lsof: each process's working folder and open files. The
    # folder was resolved when mounted; resolving it again would look it up.
    root = str(folder)
    try:
        procs = [p for p in Path("/proc").iterdir() if p.name.isdigit() and p.name != str(os.getpid())]
    except OSError:
        return True
    for p in procs:
        links = [p / "cwd"]
        try:
            links += list((p / "fd").iterdir())
        except OSError:
            pass
        for link in links:
            try:
                target = os.readlink(link)
            except OSError:
                continue
            if target == root or target.startswith(root + "/"):
                return True
    return False


def sign_out(config_root: Path, profile: str) -> dict:
    """At logout: this profile's mounts stop (unless they hold unsaved
    changes), then the blocks they read are wiped: a read-only mount's
    documents from the cache it shares, a writable mount's own cache unless
    unsaved changes are still made over it."""
    from .config import Config

    stopped, kept, cache_kept = [], [], []
    for state, rec in list(records(config_root)):
        try:
            mine = Config(rec.get("profile")).profile == profile
        except CLIError:
            mine = False
        if not mine:
            continue
        pid = supervisor_pid(state)
        if pid and alive(pid):
            try:
                unmount(config_root, rec["folder"])
                stopped.append(rec["folder"])
            except CLIError:
                kept.append(rec["folder"])
                continue
        if rec.get("read_only"):
            saved = read_state(state / "drive.json") or {}
            docs = list(((saved.get("tree") or {}).get("documents") or {}))
            cache = Path(rec.get("cache") or cache_root())
            remove_aside(cache, set_aside(cache, docs))
        elif unsaved_on_disk(state):
            cache_kept.append(rec["folder"])
        else:
            wipe_cache(state / "cache")
    return {"unmounted": stopped, "still_mounted": kept, "cache_kept_for_unsaved": cache_kept}


def unsaved_on_disk(state: Path) -> bool:
    """Whether recovery records must be preserved before a read-only run."""
    upper = state / "upper"
    layers = upper.exists() and any(p.suffix == ".map" for p in upper.iterdir())
    log = (state / "changes.log").exists()
    intents = read_state(state / "intents.json", {})
    return layers or log or bool(intents)


def supervisor_pid(state: Path) -> int:
    """The running supervisor's pid, or 0. A pid file whose supervisor no
    longer holds the lock is stale, whatever process now has that pid."""
    return live_supervisor_pid(state)


def live_supervisor_pid(state: Path) -> int:
    # The lock first, then the pid: a start removes a stale pid file before
    # it holds the lock (take_lock), so a pid read after the lock was seen
    # held is never one a crashed supervisor left.
    held = supervisor_lock_held(state)
    if held is not True:
        # Not held: a supervisor from before the lock (a lock file left by an
        # earlier run does not rule one out), or a crashed one whose pid the
        # system may have reused. Trust the pid only if it is that supervisor.
        return older_supervisor(state)
    try:
        pid = int((state / "pid").read_text().strip() or 0)
    except (OSError, ValueError):
        return 0
    return pid if pid and alive(pid) else 0


def flush(state: Path, timeout=600.0, *, expected_pid=None) -> dict | None:
    """Asks the supervisor to save everything now; its answer, or None when
    no supervisor runs."""
    pid = supervisor_pid(state)
    if expected_pid is not None and pid != expected_pid:
        raise CLIError("unmount_failed", "The mount changed during update. Check its status.")
    if not pid:
        return None
    asked = time.time()
    try:
        os.kill(pid, signal.SIGUSR1)
    except ProcessLookupError:
        return None
    deadline = time.monotonic() + timeout
    # A supervisor that dies while saving releases its lock: stop waiting then,
    # even while its pid lingers as an unreaped process.
    while time.monotonic() < deadline and supervisor_pid(state) == pid:
        v = read_state(state / "flushed.json")
        if isinstance(v, dict) and v.get("at", 0) >= asked:
            return v
        time.sleep(0.3)
    return {"ok": False, "error": "the mount did not finish saving in time"}


def unmount(config_root: Path, at: str | None, force=False):
    """Saves what is pending, then unmounts. `force` unmounts even if some
    changes could not be saved (they stay on this machine). A drive that
    programs hold open stays mounted and the error names them."""
    state, rec = pick(config_root, at)
    return unmount_record(config_root, state, rec, force)


def unmount_record(config_root, state, rec, force=False, *, expected_pid=None):
    from .mount_sync_scope import registry

    managed_git = not rec.get("read_only") and registry(state) is not None
    folder = Path(rec["folder"])
    if expected_pid is not None and (
        not folder.is_absolute() or str(folder) != rec["folder"] or folder.resolve() != folder
    ):
        raise CLIError("unmount_failed", "The saved mount folder is invalid. Local changes are kept.")
    import fcntl

    # The live marker makes the supervisor fence admission and drain Git
    # publication before reporting a fresh flush result to this process. Hold
    # its inode lock until removal so another unmount cannot replace our PID
    # and then have its own admission fence removed by our finally clause.
    marker = state / UNMOUNTING
    marker_lock = marker.open("a+")
    try:
        try:
            fcntl.flock(marker_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise CLIError("unmount_failed", "Another unmount attempt is already in progress.", exit_code=1)
        except OSError:
            pass  # No flock on this filesystem: the marker still names this process.
        opened = os.fstat(marker_lock.fileno())
        try:
            current = marker.stat()
        except FileNotFoundError:
            raise CLIError("unmount_failed", "The unmount attempt changed; retry after it finishes.", exit_code=1)
        if (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino):
            raise CLIError("unmount_failed", "The unmount attempt changed; retry after it finishes.", exit_code=1)
        marker_lock.seek(0)
        marker_lock.truncate()
        marker_lock.write(str(os.getpid()))
        marker_lock.flush()
        return _unmount_locked(state, rec, folder, managed_git, force, marker, config_root, expected_pid)
    finally:
        marker_lock.close()


def wait_for_supervisor_exit(state: Path, pid: int) -> None:
    deadline = time.monotonic() + 20
    while pid and supervisor_pid(state) == pid and time.monotonic() < deadline:
        time.sleep(0.2)


def _unmount_locked(state, rec, folder, managed_git, force, marker, config_root, expected_pid=None):
    from .mount_sync_scope import unavailable

    recovery = None
    left = None
    try:
        starting_pid = supervisor_pid(state)
        if expected_pid is not None and starting_pid != expected_pid:
            raise CLIError("unmount_failed", "The mount changed during update. Check its status.")
        if expected_pid is not None and read_state(state / "mount.json") != rec:
            raise CLIError("unmount_failed", "The saved mount changed during update. Check its status.")
        nfs_identity = saved_nfs_identity(state) if sys.platform == "darwin" else None
        # A mount whose supervisor and helper are gone answers nothing and
        # holds nothing unsaved in the kernel: detach it even if a program
        # still has it open. Nothing can drain its Git publication; its
        # recovery files stay for the next resume.
        dead = not starting_pid and dead_mount(state, folder)
        if not rec.get("read_only"):
            left = flush(state) if expected_pid is None else flush(state, expected_pid=expected_pid)
            if managed_git and not dead and (left is None or left.get("git_drained") is not True):
                raise unavailable()
            # An API-rejected supervisor cannot save pending writes. Its
            # fresh response authorizes carrying the journal into the upgrade.
            preserve_upgrade = (
                expected_pid is not None and left is not None and left.get("paused") == "upgrade_required"
            )
            if left is not None and not left.get("ok") and not (force or preserve_upgrade):
                details = recovery_details(config_root, state, rec, left, running=True)
                message = ("The drive is still mounted because some changes have not been saved. " + " ".join(details["notices"])
                           + " To unmount anyway, run unmount with --force: those changes stay on this machine.")
                raise CLIError("unsaved_changes", message, exit_code=1)
            saved_after_crash = False
            if left is None and not force:
                try:
                    saved_after_crash = unsaved_on_disk(state)
                except (CLIError, OSError):
                    # Unreadable recovery data still needs to be preserved.
                    saved_after_crash = True
            if saved_after_crash or ((force or preserve_upgrade)
                                     and (left is None or not left.get("ok") or left.get("kept_local"))):
                saved = left if left is not None else {"unknown": True, "message": "The supervisor did not report a fresh saved state."}
                write_json(state / "unmount_recovery.json", {"at": time.time(), "details": saved})
                recovery = recovery_details(config_root, state, rec, saved, running=False)
                recovery["notices"].insert(0, "Unmounting without confirming that every change reached the drive. Local recovery files are preserved.")
            elif left is not None and local_only_notice(left):
                recovery = {"notices": [local_only_notice(left)]}
        dead = dead and not supervisor_pid(state)
        target = folder
        if nfs_identity is not None:
            source, _ = nfs_identity
            table = mount_table()
            if (saved_nfs_identity(state) != nfs_identity or table is None
                    or nfs_mount_entries(folder, source, table) not in ([], [(source, str(folder))])):
                raise CLIError("unmount_failed", "The mount changed during eject. Check its status before trying again.", exit_code=1)
            target = source
        if expected_pid is not None and (folder.resolve() != folder or supervisor_pid(state) != expected_pid):
            raise CLIError("unmount_failed", "The mount changed during update. Check its status.")
        err = kernel_unmount(target, force=True) if dead else kernel_unmount(target)
        # The kernel can finish ejecting even when its caller times out.
        if (err and nfs_identity is not None and saved_nfs_identity(state) == nfs_identity
                and nfs_mount_absent(folder, nfs_identity[0], settle=True)):
            err = None
        if dead and err and "not currently mounted" not in err and "not mounted" not in err:
            raise CLIError("unmount_failed", f"FlashDrive could not detach the stopped mount at {folder}. Run "
                           f"{force_unmount_command(folder)}. Its recovery files are unchanged.", exit_code=1)
        if err and "busy" in err.lower():
            saved_cleanly = rec.get("read_only") or (left is not None and left.get("ok") is True)
            if not saved_cleanly or nfs_identity is None or not retry_busy_macos_unmount(
                state, folder, nfs_identity, starting_pid, read_only=bool(rec.get("read_only")), managed_git=managed_git,
            ):
                unmount_busy(folder)
            err = None
        if err and "not currently mounted" not in err and "not mounted" not in err:
            raise CLIError("unmount_failed", local_message("unmount_failed", err), exit_code=1)
        if nfs_identity is not None:
            source, _ = nfs_identity
            detached = nfs_mount_absent(folder, source, settle=err is not None)
            pid = supervisor_pid(state)
            if not detached or pid not in (0, starting_pid):
                raise CLIError("unmount_failed", "Could not confirm this mount detached. Check its status before trying again.", exit_code=1)
        else:
            pid = starting_pid if expected_pid is not None else supervisor_pid(state)
            wait_for_supervisor_exit(state, pid)
        if pid and supervisor_pid(state) == pid:
            if nfs_identity is not None and saved_nfs_identity(state) != nfs_identity:
                raise CLIError("unmount_failed", "The mount changed during eject. Check its status before trying again.", exit_code=1)
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        if nfs_identity is not None:
            wait_for_supervisor_exit(state, pid)
    finally:
        marker.unlink(missing_ok=True)
    return {"unmounted": True, "folder": rec["folder"], **({"recovery": recovery} if recovery else {})}


def confirm_deletes(config_root: Path, at: str | None, count: int, token: str | None = None):
    state, rec = pick(config_root, at)
    st = read_json(state / "status.json", {}) or {}
    confirmation = st.get("delete_confirmation")
    if (not supervisor_pid(state) or type(count) is not int or count <= 0 or not isinstance(confirmation, dict)
            or count != confirmation.get("count") or not isinstance(token, str)
            or not re.fullmatch(r"[0-9a-f]{64}", token) or token != confirmation.get("token")):
        raise usage("The requested removal set does not match the verifiable removals held by a running mount. Run mounts and use its current confirmation command.")
    write_json(state / "confirm_deletes", confirmation)
    return {"confirmation_requested": count, "folder": rec["folder"],
            "message": "Only this observed set of removals is approved. Run mounts again to check completion."}


def detach_stdout():
    """After the ready handshake nobody reads the supervisor's stdout: the
    starter has closed its end. Point it at the supervisor's log (its
    stderr), or /dev/null, so a later write, or the flush at exit of a line
    the closed pipe refused, lands there instead of failing. Only a pipe is
    replaced: a file or terminal the supervisor was given stays."""
    try:
        if not stat.S_ISFIFO(os.fstat(1).st_mode):
            return
    except OSError:
        pass
    try:
        target = sys.stderr.fileno()
        if stat.S_ISFIFO(os.fstat(target).st_mode):
            target = None  # a pipe can close as well
    except (AttributeError, OSError, ValueError):
        target = None
    try:
        if target is None:
            null = os.open(os.devnull, os.O_WRONLY)
            os.dup2(null, 1)
            os.close(null)
        else:
            os.dup2(target, 1)
    except OSError:
        return
    try:
        sys.stdout.flush()
    except (OSError, ValueError):
        pass


def serve_main(state: Path) -> int:
    """The supervisor process (``python -m flashdrive_cli.mount <state>``)."""
    from .config import Config

    def report(v):
        try:
            sys.stdout.write(json.dumps(v) + "\n")
            sys.stdout.flush()
        except (OSError, ValueError):
            pass
        if v.get("mounted") or "error" in v:
            # The starter reads up to this line, then closes the pipe.
            detach_stdout()

    # Until the run loop listens for it, a flush request is remembered, never
    # the default action (which would end this process).
    early = threading.Event()
    signal.signal(signal.SIGUSR1, lambda *_: early.set())
    if not take_lock(state):
        report({"error": "another supervisor holds this mount"})
        return 1
    try:
        try:
            validate_mount_layout(state)
            from .state_upgrade import migrate_mount_state

            migrate_mount_state(state)
            rec = read_state(state / "mount.json") or {}
        except CLIError as e:
            report({"error": str(e)})
            return 1
        config = Config(rec.get("profile"))

        def factory():
            if os.environ.get(SCOPED_RESUME_ENV) == "1":
                return scoped_resume_api(config, rec, os.environ.get("FLASHDRIVE_API_KEY") or "")
            return supervisor_api(config, rec["base_url"])

        helper = find_helper()
        if not helper:
            report({"error": missing_helper_message()})
            return 1
        try:
            sup = Supervisor(state, factory, helper)
            env_credential = os.environ.get("FLASHDRIVE_API_KEY") or os.environ.get("FLASHDRIVE_ACCESS_TOKEN")
            sup.credential_source = "environment" if env_credential else "profile"
        except CLIError as e:
            report({"error": str(e)})
            return 1
        sup.flush_wanted = early
        try:
            sup.run(report)
        except JournalTooNew as e:
            report({"error": str(e), "code": "mount_journal_newer"})
            return 1
        except (CLIError, OSError) as e:
            report({"error": str(e)})
            return 1
        return 0
    finally:
        (state / "pid").unlink(missing_ok=True)


if __name__ == "__main__":
    # `python -m` runs this file as __main__; the rest of the client imports
    # flashdrive_cli.mount. Serve from that one module, so an exception class
    # such as Stale raised here is the one mount_sync catches.
    from flashdrive_cli import mount as _package

    raise SystemExit(_package.serve_main(Path(sys.argv[1])))
