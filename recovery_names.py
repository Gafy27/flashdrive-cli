"""Recovery file names, format version 1.

A file the client cannot put where it belongs is saved under a name that
says what happened::

    <stem> (<kind> <time> <agent>)<extension>

This module is the client's one formatter (``recovery_name``) and one
parser (``parse``). The mount helper uses the same format.

The agent part comes from ``install_agent``: the first eight hexadecimal
characters of the SHA-256 of a random install id this CLI keeps in its
configuration folder. When that id cannot be read or made, a mount or work
copy uses ``local_agent`` instead, pinned in its own state: naming never
stops a recovery file. It is a convenience for listing a client's own files.
It is not ownership and not access control: nothing may grant or refuse
access, or decide any permission, because of it.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

KINDS = ("conflict", "potential_duplicate", "orphaned")
NAME_MAX = 255
ORPHANED_FOLDER = "orphaned_files"
TIME = re.compile(r"[0-9]{8}T[0-9]{6}Z", re.ASCII)
AGENT = re.compile(r"[0-9a-f]{8}", re.ASCII)
# The spec's pattern. ASCII digits only, and anchored at the very end
# (``$`` would also match before a final newline).
MARKER = re.compile(
    r" \((conflict|potential_duplicate|orphaned) ([0-9]{8}T[0-9]{6}Z) ([0-9a-f]{8})(-[0-9]+)?\)(\.[^./]*)?\Z",
    re.ASCII | re.DOTALL,
)
# Tags of the names this client gave copies before format version 1:
# "a (conflict).txt" and "a (conflict) 2.txt" up to " (conflict) 999".
LEGACY_TAG = " (conflict)"
LEGACY_NUMBER = re.compile(r"[2-9]|[1-9][0-9]{1,2}", re.ASCII)


@dataclass(frozen=True)
class Recovery:
    """A recovery name read back: ``stem + marker + ext`` is the name."""

    stem: str
    kind: str
    time: str
    agent: str
    clash: int
    ext: str

    @property
    def original(self) -> str:
        """The name with the marker removed: a hint at the original's name
        (it may have been shortened), never proof of where the file came
        from."""
        return self.stem + self.ext


def utf8_len(text: str) -> int:
    """Bytes of ``text`` as a name on disk: a byte that was not UTF-8 (read
    as U+DC80 to U+DCFF, os.fsdecode's surrogateescape) is the one byte it
    was; any other lone surrogate counts the three bytes it would take."""
    return sum(1 if "\udc80" <= ch <= "\udcff" else len(ch.encode("utf-8", "surrogatepass")) for ch in text)


def clock() -> float:
    """Seconds since the epoch; tests replace it."""
    return time.time()


def stamp(seconds: float | None = None) -> str:
    """``YYYYMMDDTHHMMSSZ`` in UTC for ``seconds`` (now when None)."""
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(clock() if seconds is None else seconds))


def parse(name: str) -> Recovery | None:
    """The marker in ``name``, or None when it is not a recovery name.
    Only the spec's pattern counts: ``notes (draft).txt`` is not one."""
    m = MARKER.search(name)
    if not m:
        return None
    return Recovery(stem=name[:m.start()], kind=m[1], time=m[2], agent=m[3],
                    clash=int(m[4][1:]) if m[4] else 1, ext=m[5] or "")


def split(name: str) -> tuple[str, str]:
    """``(stem, extension)``: the extension runs from the last dot; a name
    with no dot, or a dot-file with no other dot, has none."""
    i = name.rfind(".")
    return (name[:i], name[i:]) if i > 0 else (name, "")


def strip_legacy(stem: str) -> str:
    """``stem`` without trailing pre-version-1 copy tags."""
    while True:
        if stem.endswith(LEGACY_TAG):
            stem = stem[:-len(LEGACY_TAG)]
            continue
        head, sep, number = stem.rpartition(LEGACY_TAG + " ")
        if sep and LEGACY_NUMBER.fullmatch(number):
            stem = head
            continue
        return stem


def strip_tags(stem: str) -> str:
    """``stem`` without the copy tags at its end: pre-version-1 tags and
    version-1 markers, in any order and however many (``a (conflict T A)
    (conflict)`` is ``a``), so markers never stack. Tags inside the user's
    own name are kept."""
    while True:
        bare = strip_legacy(stem)
        found = parse(bare)
        if found is not None and not found.ext:
            bare = found.stem
        if bare == stem:
            return stem
        stem = bare


def parts(name: str) -> tuple[str, str]:
    """The stem and extension a new marker goes between. A recovery name
    keeps its own stem and extension (the new marker takes the old one's
    place), and copy tags at the end of the stem are dropped, so markers
    never stack."""
    found = parse(name)
    stem, ext = (found.stem, found.ext) if found else split(name)
    return strip_tags(stem), ext


def cut_utf8(text: str, budget: int) -> str:
    """The longest prefix of ``text`` within ``budget`` UTF-8 bytes."""
    used = 0
    for i, ch in enumerate(text):
        used += utf8_len(ch)
        if used > budget:
            return text[:i]
    return text


def marker(kind: str, time_part: str, agent: str, clash: int = 1) -> str:
    if kind not in KINDS:
        raise ValueError(f"unknown recovery kind {kind!r}")
    if not TIME.fullmatch(time_part) or not AGENT.fullmatch(agent):
        raise ValueError("the recovery time or agent is malformed")
    if type(clash) is not int or clash < 1:
        raise ValueError("the clash counter starts at 1")
    return f" ({kind} {time_part} {agent}{'' if clash == 1 else f'-{clash}'})"


def recovery_name(name: str, kind: str, time_part: str, agent: str, clash: int = 1) -> str:
    """The recovery name for a file named ``name``. ``clash`` 1 is the
    plain name; 2, 3 and on add ``-2``, ``-3`` after the agent.

    At most 255 UTF-8 bytes: the stem is shortened on a character boundary
    and the marker and extension are kept whole. An extension so long that
    the marker and the stem's first character do not fit beside it is
    treated as no extension: the marker goes at the end and the whole name
    is shortened. Every name gets a recovery name,
    so a name never stops a recovery file from being made."""
    stem, ext = parts(name)
    tag = marker(kind, time_part, agent, clash)
    budget = NAME_MAX - utf8_len(tag) - utf8_len(ext)
    if utf8_len(stem) <= budget:
        return (stem if ext else unmarked(stem)) + tag + ext
    if stem and budget >= utf8_len(stem[0]):
        # A cut can end on a legacy tag or a marker: dropped too, so
        # nothing stacks.
        cut = strip_tags(cut_utf8(stem, budget))
        return (cut if ext else unmarked(cut)) + tag + ext
    return unmarked(strip_tags(cut_utf8(stem + ext, NAME_MAX - utf8_len(tag)))) + tag


def unmarked(stem: str) -> str:
    """``stem`` for a name with no extension after its marker: a marker
    with a dotted tail inside it (``a (conflict T A).b``) would be read as
    the name's marker, so it is dropped, and markers never stack."""
    while (found := parse(stem)) is not None:
        stem = strip_tags(found.stem + found.ext)
    return stem


def free_name(name: str, kind: str, time_part: str, agent: str, taken, limit: int = 1000) -> str:
    """The first of ``recovery_name(name, ..., clash)`` for clash 1, 2, ...
    that ``taken(candidate)`` refuses."""
    for clash in range(1, limit + 1):
        candidate = recovery_name(name, kind, time_part, agent, clash)
        if not taken(candidate):
            return candidate
    raise FileExistsError(name)


def original_path(path: str, found: Recovery | None = None) -> str | None:
    """Where a recovery file at ``path`` belongs:
    a conflict copy's original is in its own folder; a potential duplicate
    or orphaned file's is its path beneath the top ``orphaned_files``
    folder (or its own folder when it is not under one). The marker is
    removed. A leading "/" is kept. None for other names. The original may
    have been renamed, moved or deleted since."""
    folder, slash, name = path.rpartition("/")
    found = found or parse(name)
    if found is None:
        return None
    result = folder + slash + found.original
    if found.kind != "conflict":
        lead = "/" if result.startswith("/") else ""
        prefix = ORPHANED_FOLDER + "/"
        if result[len(lead):].startswith(prefix):
            result = lead + result[len(lead) + len(prefix):]
    return result


def list_recovery_files(paths, agent: str | None = None) -> list[dict]:
    """The recovery files among drive ``paths`` (conflict, potential
    duplicate and orphaned), only ``agent``'s when given: path, kind, time,
    agent, clash and ``original_hint``, the path each one probably belongs
    at. A listing aid only.

    Every field is derived from the name, and anyone can give a file a name
    that matches the marker. ``original_hint`` is a hint, not a record: it
    may be a shortened name, or the original may have been renamed, moved
    or deleted. Never use any of it for ownership, deletion or permission
    decisions."""
    out = []
    for path in paths:
        found = parse(path.rpartition("/")[2])
        if found is None or (agent is not None and found.agent != agent):
            continue
        out.append({"path": path, "kind": found.kind, "time": found.time, "agent": found.agent,
                    "clash": found.clash, "original_hint": original_path(path, found)})
    return sorted(out, key=lambda r: (r["original_hint"], r["kind"], r["time"], r["clash"], r["path"]))


# The agent identifier ---------------------------------------------------------

INSTALL_FILE = "install.json"
INSTALL_SCHEMA = 1


def agent_of(install_id: str) -> str:
    """Eight lowercase hex of SHA-256 of the install id."""
    return hashlib.sha256(install_id.encode("ascii")).hexdigest()[:8]


def _read_install_id(path: Path) -> str | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        raise OSError(f"{path} cannot be read") from None
    if (not isinstance(value, dict) or value.get("schema") != INSTALL_SCHEMA
            or not isinstance(value.get("install_id"), str) or not re.fullmatch(r"[0-9a-f]{32}", value["install_id"])):
        raise OSError(f"{path} is not an install id")
    return value["install_id"]


def install_id(root: Path) -> str:
    """This installation's random id, made once in ``root/install.json``
    (``{"schema": 1, "install_id": "<32 lowercase hex>"}``, mode 0600) and
    reused by every later CLI version. Not a secret, and derived from
    nothing about the user or the machine. Two first runs at once agree:
    the file is linked into place only if it is not there yet."""
    path = root / INSTALL_FILE
    found = _read_install_id(path)
    if found:
        return found
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = root / f".{INSTALL_FILE}.{os.getpid()}.{uuid.uuid4().hex[:8]}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump({"schema": INSTALL_SCHEMA, "install_id": uuid.uuid4().hex}, stream)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(tmp, path)
        except FileExistsError:
            pass
    finally:
        tmp.unlink(missing_ok=True)
    found = _read_install_id(path)
    if not found:
        raise OSError(f"{path} could not be made")
    return found


def install_agent(root: Path) -> str:
    """The agent part for files this installation makes."""
    return agent_of(install_id(root))


def local_agent() -> str:
    """A random agent part for one mount or work copy whose install id
    cannot be read or made (``install.json`` corrupt, the configuration
    folder read-only). The caller pins it in its own state."""
    return agent_of(uuid.uuid4().hex)


def agent_or_local(root: Path | None = None) -> tuple[str, bool]:
    """``(agent, from_install)``: this installation's agent part, else a
    fresh ``local_agent``. Never raises: the agent token is a listing aid
    and must never stop a recovery file from being made."""
    try:
        if root is None:
            from .config import config_root
            root = config_root()
        return install_agent(root), True
    except (OSError, RuntimeError):
        return local_agent(), False


# A mount's own record ---------------------------------------------------------

MOUNT_FILE = "recovery.json"
COUNTS = ("conflict_copies", "potential_duplicates", "orphaned")
DISCARDED = ("delete", "rename")


def zero_counts() -> dict:
    return {**{k: 0 for k in COUNTS}, "discarded_actions": {k: 0 for k in DISCARDED}}


def _clean_counts(value) -> dict:
    counts = zero_counts()
    if isinstance(value, dict):
        for k in COUNTS:
            if type(value.get(k)) is int and value[k] >= 0:
                counts[k] = value[k]
        discarded = value.get("discarded_actions")
        if isinstance(discarded, dict):
            for k in DISCARDED:
                if type(discarded.get(k)) is int and discarded[k] >= 0:
                    counts["discarded_actions"][k] = discarded[k]
    return counts


def read_mount_record(state: Path) -> dict:
    """``{"agent": str | None, **counts}`` from a mount's state folder,
    zeros when it has none yet. Never creates anything."""
    try:
        value = json.loads((state / MOUNT_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        value = None
    agent = value.get("agent") if isinstance(value, dict) else None
    return {"agent": agent if isinstance(agent, str) and AGENT.fullmatch(agent) else None,
            **_clean_counts(value.get("counts") if isinstance(value, dict) else None)}


class MountRecovery:
    """A mount's agent part and recovery counters, kept in
    ``<mount state>/recovery.json`` (``{"schema": 1, "agent": "<8 hex>",
    "counts": {...}}``). The supervisor pins the agent there when the mount
    starts, so a resumed mount names files with the same
    agent even if the install id could not be read again. When the install
    id cannot be read or made at all, the mount pins a random agent of its
    own instead and keeps going. Listing only: never a permission input."""

    def __init__(self, state: Path, root: Path | None = None):
        self.state = state
        self.root = root
        saved = read_mount_record(state)
        self.counts = {k: v for k, v in saved.items() if k != "agent"}
        self._agent = saved["agent"]
        self.lock = threading.Lock()

    @property
    def agent(self) -> str:
        """Never raises: a missing or corrupt ``install.json``, a read-only
        configuration folder, or a state folder that cannot be written
        must never stop a recovery file. Pinned once, never recomputed."""
        with self.lock:
            if self._agent is None:
                self._agent, from_install = agent_or_local(self.root)
                if not from_install:
                    print("wd-mount recovery names use an agent part of this mount: "
                          "the install id cannot be read or made", file=sys.stderr, flush=True)
                try:
                    self.save()
                except OSError:
                    # Kept in memory; the next counter save pins it.
                    pass
            return self._agent

    def increment(self, counter: str, by: int = 1) -> None:
        """Adds to ``conflict_copies``, ``potential_duplicates``,
        ``orphaned``, or ``discarded_actions.delete`` / ``.rename``."""
        head, _, tail = counter.partition(".")
        if not ((head in COUNTS and not tail) or (head == "discarded_actions" and tail in DISCARDED)):
            raise ValueError(f"unknown recovery counter {counter!r}")
        with self.lock:
            if tail:
                self.counts["discarded_actions"][tail] += by
            else:
                self.counts[head] += by
            self.save()

    def save(self) -> None:
        from .mount import write_json
        write_json(self.state / MOUNT_FILE, {"schema": 1, "agent": self._agent, "counts": self.counts})

    def to_status(self) -> dict:
        with self.lock:
            return {"recovery_agent": self._agent, **self.counts,
                    "discarded_actions": dict(self.counts["discarded_actions"])}
