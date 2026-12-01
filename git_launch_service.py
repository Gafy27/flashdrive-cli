"""Bounded private intent/ref transport for an activation-disabled launch.

Trace2 supplies diagnostic intent only. No path here reserves, publishes,
materializes, or acknowledges a native operation. Managed ref requests always
refuse until the durable component protocol is implemented and reviewed.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import sys
import threading
import time

from .git_process import process_identity, require_same_user

MAX_CONNECTIONS = 4
MAX_FRAME = 65_536
MAX_STREAM = 1_048_576
MAX_INTENTS = 32
CONNECTION_SECONDS = 5.0
INTENT_SECONDS = 60.0


@dataclass(frozen=True)
class Peer:
    pid: int
    start_ticks: int
    boot_id: str


def authenticated_peer(connection: socket.socket) -> Peer:
    require_same_user(connection)
    if sys.platform == "darwin":
        # Darwin sys/un.h: LOCAL_PEERPID. Never trust JSON or Trace2's SID.
        pid = struct.unpack("i", connection.getsockopt(0, 0x002, 4))[0]
    elif sys.platform == "linux":
        pid, _, _ = struct.unpack(
            "3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )
    else:
        raise OSError("Native peer identity is unavailable.")
    identity, _ = process_identity(pid)
    return Peer(**identity)


@dataclass(frozen=True, repr=False)
class Intent:
    peer: Peer
    argv: tuple[str, ...]
    expires: float


def _object(line: bytes):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate request key.")
            result[key] = value
        return result

    value = json.loads(line, object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise ValueError("Invalid private request.")
    return value


class LaunchService:
    """One private, non-admitting service with fixed immutable registry roots."""

    def __init__(self, directory: Path, roots: tuple[Path, ...]):
        if (
            not directory.is_absolute()
            or directory.parent.resolve() != directory.parent
            or len(roots) > 128
            or any(not p.is_absolute() or p.resolve() != p for p in roots)
        ):
            raise ValueError("Invalid private service paths.")
        if len(set(roots)) != len(roots) or any(
            a != b and a in b.parents for a in roots for b in roots
        ):
            raise ValueError("Managed roots must be disjoint.")
        self.directory = directory
        self.roots = roots
        self.paths = {kind: directory / kind for kind in ("trace", "control")}
        if any(len(os.fsencode(p)) > 103 for p in self.paths.values()):
            raise ValueError("Private socket path exceeds Unix bound.")
        self.lock = threading.Lock()
        self.stopping = threading.Event()
        self.servers = []
        self.acceptors = []
        self.connections = set()
        self.workers = set()
        self.intents: dict[Peer, Intent] = {}
        self.socket_ids = {}
        self.started = False

    def start(self):
        if self.started or self.stopping.is_set():
            raise ValueError("Private service cannot be restarted or adopted.")
        self.directory.mkdir(mode=0o700)
        self.started = True
        try:
            for kind, path in self.paths.items():
                server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.servers.append(server)
                server.bind(str(path))
                os.chmod(path, 0o600)
                identity = path.lstat()
                self.socket_ids[path] = (identity.st_dev, identity.st_ino)
                server.listen(MAX_CONNECTIONS)
                server.settimeout(0.1)
                thread = threading.Thread(
                    target=self._accept, args=(server, kind), daemon=True
                )
                self.acceptors.append(thread)
                thread.start()
        except BaseException:
            self.close()
            raise
        return self

    def close(self):
        self.stopping.set()
        for server in self.servers:
            server.close()
        with self.lock:
            connections = list(self.connections)
        for connection in connections:
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        for thread in self.acceptors:
            thread.join(timeout=1)
        with self.lock:
            workers = list(self.workers)
        for thread in workers:
            thread.join(timeout=CONNECTION_SECONDS + 1)
        with self.lock:
            if self.connections or any(t.is_alive() for t in self.workers):
                raise RuntimeError("Private service did not drain.")
            self.intents.clear()
        for path, expected in self.socket_ids.items():
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            if stat.S_ISSOCK(info.st_mode) and (info.st_dev, info.st_ino) == expected:
                path.unlink()
        # Retain the private directory. Never remove unknown files or sockets.

    def _accept(self, server, kind):
        while not self.stopping.is_set():
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with self.lock:
                if self.stopping.is_set() or len(self.connections) >= MAX_CONNECTIONS:
                    conn.close()
                    continue
                self.connections.add(conn)
                thread = threading.Thread(
                    target=self._serve, args=(conn, kind), daemon=True
                )
                self.workers.add(thread)
                thread.start()

    def _serve(self, conn, kind):
        deadline = time.monotonic() + CONNECTION_SECONDS
        try:
            peer = authenticated_peer(conn)
            data = bytearray()
            total = 0
            saw_start = False
            while not self.stopping.is_set():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return
                conn.settimeout(remaining)
                chunk = conn.recv(8192)
                if not chunk:
                    return
                total += len(chunk)
                if total > MAX_STREAM:
                    return
                data.extend(chunk)
                while b"\n" in data:
                    line, _, tail = data.partition(b"\n")
                    data = bytearray(tail)
                    if len(line) > MAX_FRAME or time.monotonic() >= deadline:
                        return
                    value = _object(line)
                    if kind == "trace":
                        if value.get("event") == "start":
                            if saw_start:
                                return
                            saw_start = True
                            self._intent(peer, value)
                    else:
                        reply = self._reference(peer, value)
                        conn.sendall(json.dumps(reply).encode() + b"\n")
                        return
                if len(data) > MAX_FRAME:
                    return
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            # Do not log request bytes, argv, credentials or trace records.
            pass
        finally:
            conn.close()
            with self.lock:
                self.connections.discard(conn)
                self.workers.discard(threading.current_thread())

    def _intent(self, peer: Peer, value):
        argv = value.get("argv")
        if (
            not isinstance(argv, list)
            or not argv
            or len(argv) > 2048
            or any(
                not isinstance(a, str) or "\0" in a or len(a.encode()) > 8192
                for a in argv
            )
        ):
            raise ValueError("Invalid native intent.")
        now = time.monotonic()
        with self.lock:
            self.intents = {k: v for k, v in self.intents.items() if v.expires > now}
            if peer in self.intents or len(self.intents) >= MAX_INTENTS:
                raise ValueError("Native intent capacity is unavailable.")
            self.intents[peer] = Intent(peer, tuple(argv), now + INTENT_SECONDS)

    def _reference(self, peer: Peer, value):
        if (
            set(value) != {"op", "phase", "cwd", "updates"}
            or value["op"] != "reference"
        ):
            raise ValueError("Invalid reference request.")
        if value["phase"] not in {"preparing", "prepared", "committed", "aborted"}:
            raise ValueError("Unknown reference phase.")
        cwd = value["cwd"]
        rows = value["updates"]
        if (
            not isinstance(cwd, str)
            or len(cwd.encode()) > 4096
            or not Path(cwd).is_absolute()
            or not isinstance(rows, list)
            or len(rows) > 512
        ):
            raise ValueError("Invalid reference request.")
        seen = set()
        for row in rows:
            if (
                not isinstance(row, list)
                or len(row) != 3
                or any(
                    not isinstance(s, str)
                    or not s
                    or len(s.encode()) > 1024
                    or any(ord(c) < 33 or ord(c) > 126 for c in s)
                    for s in row
                )
            ):
                raise ValueError("Invalid reference update.")
            if row[2] in seen or not re.fullmatch(
                r"(?:refs/[A-Za-z0-9_./-]+|[A-Z_]+)", row[2]
            ):
                raise ValueError("Invalid reference identity.")
            seen.add(row[2])
        # cwd is never authorization. Even an unmanaged-looking request gets
        # no admission or shared mutation capability from this preparation.
        return {
            "ok": False,
            "error": "native_component_protocol_unavailable",
            "native_operations": False,
        }
