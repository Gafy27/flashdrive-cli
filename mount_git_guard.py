"""The second-repository guard's supervisor side.

The helper refuses a new `.git` in a folder holding files that are in the
drive. A user who means to run Git for such a folder on this machine takes
it over with `mounts --at MOUNT --take-over-git FOLDER`; the take-over is
kept in ``<state>/git-take-over.json`` keyed by the drive folder id (with
its path when it was taken). The supervisor gives the helper those drive
folder ids, which the helper matches against each folder's own drive
observation, so a local rename cannot dodge it::

    {"schema": 1, "folders": [{"folder_id": str, "path": str}]}

``folder_id`` is the drive folder id, or "root" for the mount's root.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from .errors import CLIError, usage

FILE = "git-take-over.json"
SCHEMA = 1
MAX_BYTES = 1 << 20
MAX_FOLDERS = 10_000
# Refusals shown by `mounts`: at most this many, each for this long.
REFUSED_MAX = 20
REFUSED_FOR = 3600.0


def _invalid(path: Path) -> CLIError:
    return CLIError("state_invalid", f"{path} cannot be read; the original file is kept", exit_code=1)


def read(state: Path) -> list[dict]:
    """The taken-over folders. Refuses (never rewrites) a newer or bad file."""
    path = state / FILE
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
    except FileNotFoundError:
        return []
    try:
        value = json.loads(raw)
    except ValueError:
        value = None
    if len(raw) > MAX_BYTES or not isinstance(value, dict):
        raise _invalid(path)
    if type(value.get("schema")) is int and value["schema"] > SCHEMA:
        raise CLIError("state_too_new", f"{path} is from a newer client; update to use this mount", exit_code=1)
    folders = value.get("folders")
    if (value.get("schema") != SCHEMA or set(value) != {"schema", "folders"} or not isinstance(folders, list)
            or len(folders) > MAX_FOLDERS
            or not all(isinstance(f, dict) and set(f) == {"folder_id", "path"} and isinstance(f["folder_id"], str)
                       and f["folder_id"] and isinstance(f["path"], str) and f["path"].startswith("/")
                       for f in folders)):
        raise _invalid(path)
    return folders


def signature(state: Path):
    """Changes whenever the take-over file does."""
    try:
        st = (state / FILE).stat()
    except FileNotFoundError:
        return None
    return (st.st_mtime_ns, st.st_size, st.st_ino)


def _folder_id(state: Path, path: str):
    from .mount import Tree, read_state

    saved = read_state(state / "drive.json") or {}
    tree = Tree.from_json(saved.get("tree") or {})
    return next((f for f, p in tree.layout()[0].items() if p == path), None)


def take_over(state: Path, rec: dict, folder: str, release: bool) -> dict:
    """``mounts --at MOUNT --take-over-git FOLDER`` (or ``--release-git``)."""
    from .mount import write_json

    mount = Path(rec["folder"])
    target = Path(folder).expanduser()
    if not target.is_absolute():
        # Relative to the current folder when it is inside the mount. From
        # outside, only a plain name below the mount's root is taken (never
        # `.` or `..`, which would name a folder the user is not looking at).
        try:
            here = Path.cwd().resolve(strict=False)
        except FileNotFoundError:
            raise usage("The current folder no longer exists; name the folder by its full path.") from None
        root = mount.resolve(strict=False)
        if here == root or root in here.parents:
            target = here / target
        elif any(part in {".", ".."} for part in folder.replace("\\", "/").split("/")):
            raise usage(f"Name the folder by its full path, or as a path inside {mount}.")
        else:
            target = mount / target
    target = target.resolve(strict=False)
    try:
        rel = target.relative_to(mount)
    except ValueError:
        raise usage(f"{folder} is not inside the mounted folder {mount}.") from None
    path = "/" + rel.as_posix() if rel.parts else "/"
    folders = read(state)
    fid = "root" if path == "/" else _folder_id(state, path)
    if release:
        kept = [f for f in folders if f["path"] != path and f["folder_id"] != fid]
        if len(kept) == len(folders):
            raise usage(f"Git was not taken over for {target}.")
        write_json(state / FILE, {"schema": SCHEMA, "folders": kept})
        return {"git_taken_over": False, "folder": str(target),
                "note": "New .git folders are refused there again. A .git already there keeps working."}
    if fid is None:
        raise usage(f"{target} is not a folder in the drive yet. Wait until it is saved, then run this again.")
    folders = [f for f in folders if f["folder_id"] != fid] + [{"folder_id": fid, "path": path}]
    write_json(state / FILE, {"schema": SCHEMA, "folders": folders})
    return {"git_taken_over": True, "folder": str(target),
            "note": "Within a few seconds, Git commands on this machine can rewrite the drive's files in this folder "
                    "and all its subfolders for everyone."}


class Refusals:
    """Recent refusals the helper reported, for `mounts`."""

    def __init__(self):
        self.items: list[dict] = []

    def add(self, v: dict) -> None:
        path, reason = v.get("path"), v.get("reason")
        if not isinstance(path, str) or reason not in {"drive_files", "take_over_unknown", "moved_into_repository"}:
            return
        self.items = [i for i in self.items if i["path"] != path][-(REFUSED_MAX - 1):]
        self.items.append({"path": path, "reason": reason, "at": time.time()})

    def current(self, taken_paths: set[str]) -> list[dict]:
        now = time.time()
        self.items = [i for i in self.items if now - i["at"] < REFUSED_FOR and i["path"] not in taken_paths]
        return [{"path": i["path"], "reason": i["reason"]} for i in self.items]


def notices(refused, command) -> list[str]:
    """Plain words for each refusal; ``command(path)`` is its take-over command."""
    out = []
    for r in refused if isinstance(refused, list) else []:
        if not isinstance(r, dict) or not isinstance(r.get("path"), str):
            continue
        shown = r.get("shown") or r["path"]
        if r.get("reason") == "take_over_unknown":
            out.append(f"FlashDrive stopped Git from being set up in {shown} while the mount was still starting. "
                       "Try again in a moment.")
            continue
        if r.get("reason") == "moved_into_repository":
            out.append(f"FlashDrive stopped files that are in the drive from moving into the Git repository in {shown}, "
                       "where Git commands could rewrite them for everyone. "
                       f"If you mean to run Git over those files on this machine, run: {command(r['path'])}. "
                       "Then move them again.")
            continue
        out.append(f"FlashDrive stopped Git from being set up in {shown} because it holds files that are in the drive. "
                   "Files this machine added before the mount last started count as files in the drive. "
                   f"If you mean to run Git for this folder on this machine, run: {command(r['path'])}. "
                   "Git commands here can then rewrite those files for everyone.")
    return out
