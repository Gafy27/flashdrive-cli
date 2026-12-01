"""Private same-user terminal adapter for supported shared Git commands.

A request is durable before launch. Reconnecting with its exact ID observes
that request; it never turns an uncertain native command into a new command.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import socket
import shlex
import stat
import sys
import threading
import selectors
import time
import uuid

from . import git_sessions as gs
from .errors import CLIError
from .git_process import require_peer_support, require_same_user

MAX_REQUEST = 65536
MAX_REPLY = 2 * 1024 * 1024


def native_arguments(arguments):
    """Validate a narrow grammar without rewriting the native argv."""
    if (
        not isinstance(arguments, list)
        or not arguments
        or len(arguments) > 2048
        or any(
            not isinstance(arg, str) or "\0" in arg or len(arg.encode()) > 8192
            for arg in arguments
        )
    ):
        raise ValueError("unsupported Git arguments")
    verb, *args = arguments
    if verb == "status":
        allowed = {
            "--short",
            "-s",
            "--branch",
            "-b",
            "--porcelain",
            "--porcelain=v1",
            "--porcelain=v2",
            "-z",
            "--untracked-files=no",
            "--untracked-files=normal",
            "--untracked-files=all",
        }
        if any(arg not in allowed for arg in args):
            raise ValueError("unsupported status option")
    elif verb == "add":
        if args[:1] == ["--"]:
            args = args[1:]
        if not args or any(arg.startswith("-") for arg in args):
            raise ValueError("add requires explicit file paths")
        for arg in args:
            gs.path_name(arg)
            if any(c in arg for c in "*?[]:"):
                raise ValueError("add requires literal file paths")
            if any(part.lower() in gs.GENERATED for part in arg.split("/")):
                raise ValueError("generated files stay local")
    elif verb == "commit":
        # Editor, signing, hooks, amend and multi-command workflows require
        # separate attribution and completion contracts.
        if len(args) != 2 or args[0] != "-m" or not args[1]:
            raise ValueError("only commit -m MESSAGE is supported")
    else:
        raise ValueError("unsupported Git command")
    return arguments


def receive(conn, maximum):
    data = bytearray()
    while len(data) <= maximum:
        chunk = conn.recv(min(65536, maximum + 1 - len(data)))
        if not chunk:
            raise ValueError("incomplete broker message")
        data.extend(chunk)
        if b"\n" in chunk:
            line, extra = bytes(data).split(b"\n", 1)
            if extra or len(line) > maximum:
                raise ValueError("invalid broker message")
            return json.loads(line)
    raise ValueError("broker message exceeds bound")


def send(conn, value):
    conn.sendall(json.dumps(value, separators=(",", ":")).encode() + b"\n")


class Broker:
    def __init__(self, coordinator):
        self.coordinator = coordinator
        self.directory = gs.durable_directory(coordinator.state / "broker")
        gs.local_directory(self.directory)
        self.requests = gs.durable_directory(self.directory / "requests")
        self.path = self.directory / "socket"
        self.server = None
        self.lock = threading.Lock()
        self.stopping = threading.Event()
        self.fenced = threading.Event()
        self.fence_lock = threading.Lock()
        self.fence_held = None
        self.execution = threading.Lock()
        self.connections = set()
        self.connections_lock = threading.Lock()

    def start(self):
        require_peer_support()
        if self.path.exists():
            # Supervisor owns the private state lock. Preserve the old socket
            # name as evidence rather than unlinking an unknown endpoint.
            old = self.path.lstat()
            if not stat.S_ISSOCK(old.st_mode) or old.st_uid != os.getuid():
                raise ValueError("unsafe broker socket")
            self.path.rename(self.directory / ("retired-socket-" + str(uuid.uuid4())))
        if len(os.fsencode(self.path)) > 103:
            raise ValueError("private broker socket path exceeds Unix bound")
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(self.path))
        os.chmod(self.path, 0o600)
        server.listen(4)
        server.settimeout(0.2)
        self.server = server
        self.install_shim()
        threading.Thread(target=self.accept, daemon=True).start()

    def install_shim(self):
        directory = gs.durable_directory(self.directory / "bin")
        journals = gs.durable_directory(self.directory / "client-requests")
        source = (
            "#!/bin/sh\nexec "
            + shlex.quote(sys.executable)
            + " -m flashdrive_cli.git_broker --new "
            + shlex.quote(str(self.path))
            + " "
            + shlex.quote(str(journals))
            + ' "$@"\n'
        )
        target = directory / "git"
        if target.exists():
            if target.is_symlink() or target.read_text() != source:
                raise ValueError(
                    "existing Git adapter differs; preserve it before replacement"
                )
            return
        with target.open("x") as output:
            os.fchmod(output.fileno(), 0o700)
            output.write(source)
            output.flush()
            os.fsync(output.fileno())
        gs.durable_tree(directory)

    def fence(self, held=None):
        """Stop new admission without retiring the socket or admitted work.

        A conditional fence may lift only when its caller proves the failed
        unmount ended and the original mount still serves requests.
        """
        with self.fence_lock:
            self.fence_held = held
            self.fenced.set()

    def drain(self, timeout=130):
        if not self.execution.acquire(timeout=timeout):
            raise RuntimeError(
                "Active Git command did not drain; helper retained for recovery."
            )
        self.execution.release()

    def close(self):
        self.stopping.set()
        if self.server is not None:
            self.server.close()
        with self.connections_lock:
            for conn in self.connections:
                try:
                    conn.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        # Finish an already admitted command before its helper is shut down.
        # Timeout preserves the helper and recovery evidence instead of racing
        # termination with a publication whose acknowledgment is pending.
        self.drain()

    def accept(self):
        while not self.stopping.is_set():
            try:
                conn, _ = self.server.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            # Bound active connections instead of creating an unlimited queue.
            if not self.lock.acquire(blocking=False):
                conn.close()
                continue
            with self.connections_lock:
                if self.stopping.is_set():
                    conn.close()
                    self.lock.release()
                    return
                self.connections.add(conn)
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        try:
            conn.settimeout(80)
            require_same_user(conn)
            value = self.handle(receive(conn, MAX_REQUEST))
            send(conn, value)
        except (OSError, ValueError, TypeError, CLIError) as error:
            try:
                send(conn, {"ok": False, "state": "refused", "error": str(error)})
            except OSError:
                pass
        finally:
            conn.close()
            with self.connections_lock:
                self.connections.discard(conn)
            self.lock.release()

    def handle(self, request):
        with self.execution:
            if self.stopping.is_set():
                raise ValueError("Git broker is stopped")
            with self.fence_lock:
                if self.fenced.is_set():
                    if self.fence_held is None or self.fence_held():
                        raise ValueError("Git broker admission is fenced for unmount")
                    self.fenced.clear()
                    self.fence_held = None
            return self._handle(request)

    def _handle(self, request):
        if (
            not isinstance(request, dict)
            or set(request) != {"schema", "request_id", "cwd", "argv", "stdin"}
            or request["schema"] != 1
        ):
            raise ValueError("invalid broker request")
        identity = str(uuid.UUID(request["request_id"]))
        if identity != request["request_id"]:
            raise ValueError("noncanonical request ID")
        arguments = list(request["argv"]) if isinstance(request["argv"], list) else None
        cwd = request["cwd"]
        if (
            not isinstance(cwd, str)
            or not os.path.isabs(cwd)
            or os.path.normpath(cwd) != cwd
        ):
            raise ValueError("invalid command directory")
        if arguments and arguments[0] == "-C":
            if (
                len(arguments) < 3
                or not os.path.isabs(arguments[1])
                or os.path.normpath(arguments[1]) != arguments[1]
            ):
                raise ValueError("one absolute -C directory is required")
            cwd, arguments = arguments[1], arguments[2:]
        native_arguments(arguments)
        if not isinstance(request["stdin"], str):
            raise ValueError("invalid native stdin")
        stdin = base64.b64decode(request["stdin"], validate=True)
        if len(stdin) > 16384:
            raise ValueError("stdin exceeds supported bound")
        repository = next(
            (
                key
                for key, row in self.coordinator.repositories.items()
                if str(self.coordinator.supervisor.folder / row["root"].lstrip("/"))
                == cwd
            ),
            None,
        )
        if repository is None:
            raise ValueError("command must target a registered repository root")
        command = {
            "kind": "native",
            "argv": arguments,
            "stdin": request["stdin"],
            "request_id": identity,
        }
        directory = self.requests / identity
        if directory.exists():
            if json.loads((directory / "request.json").read_text()) != request:
                raise ValueError("request ID reused with different command")
            result = directory / "result.json"
            if result.exists():
                recorded = json.loads(result.read_text())
                return self.reconciled(directory, recorded, repository, command)
            command = {
                "kind": "native",
                "argv": arguments,
                "stdin": request["stdin"],
                "request_id": identity,
            }
            try:
                reconstructed = self.coordinator.finished_native(repository, command)
            except (FileNotFoundError, CLIError):
                reconstructed = None
            if reconstructed is not None:
                gs.durable_json(directory / "result.json", reconstructed)
                return reconstructed
            return {
                "ok": False,
                "state": "unknown",
                "request_id": identity,
                "error": "Original command outcome is unresolved; no command was relaunched.",
            }
        if any(
            path.is_dir() and not (path / "result.json").exists()
            for path in self.requests.iterdir()
        ):
            raise ValueError(
                "An earlier broker request is unresolved; recover it before a new command."
            )
        gs.durable_directory(directory, exclusive=True)
        gs.durable_json(directory / "request.json", request)
        command = {
            "kind": "native",
            "argv": arguments,
            "stdin": request["stdin"],
            "request_id": identity,
        }
        failure = None
        try:
            self.coordinator.run(repository, command)
        except (CLIError, OSError, ValueError) as error:
            failure = str(error)
        launch = self.coordinator.launches / identity
        completion = launch / "completion.json"
        code = (
            json.loads(completion.read_text()).get("exit_code")
            if completion.exists()
            else None
        )
        result = {
            "ok": failure is None,
            "state": "published" if failure is None else "recovery_required",
            "request_id": identity,
            "exit_code": code,
            "error": failure,
        }
        active = getattr(self.coordinator, "active", {}).get(repository)
        if active and active.get("transaction") is not None:
            result["recovery_directory"] = str(active["transaction"].directory)
        for stream in ("stdout", "stderr"):
            path = launch / stream
            data = path.read_bytes() if path.exists() else b""
            if len(data) > 1024 * 1024:
                raise ValueError("native output exceeds bound")
            result[stream] = base64.b64encode(data).decode()
        gs.durable_json(directory / "result.json", result)
        return result

    def reconciled(self, directory, recorded, repository, command):
        if (
            recorded.get("state") != "recovery_required"
            or recorded.get("exit_code") != 0
        ):
            return recorded
        recovered = directory / "reconciled-result.json"
        if recovered.exists():
            return json.loads(recovered.read_text())
        value = recorded.get("recovery_directory")
        if not isinstance(value, str):
            return recorded
        transaction = Path(value)
        if (
            transaction.parent != self.coordinator.transactions
            or str(uuid.UUID(transaction.name)) != transaction.name
        ):
            raise ValueError("Invalid broker recovery directory")
        finished = transaction / "finished.json"
        if not finished.exists():
            return recorded
        launcher = json.loads((transaction / "launcher.json").read_text())
        if launcher != {"id": recorded["request_id"]}:
            raise ValueError("Recovery receipt belongs to another command")
        # recover() validates the original native request and exact API/helper
        # receipts before writing finished.json. Keep the earlier failure intact.
        reply = self.coordinator.finished_native(repository, command)
        gs.durable_json(recovered, reply)
        return reply


def exchange(path, request):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(80)
        conn.connect(str(path))
        send(conn, request)
        return receive(conn, MAX_REPLY)


def bounded_input(stream, deadline_seconds=0.5):
    if stream.isatty():
        return b""
    result = bytearray()
    deadline = time.monotonic() + deadline_seconds
    descriptor = stream.fileno()
    selector = selectors.DefaultSelector()
    metadata = os.fstat(descriptor)
    regular = stat.S_ISREG(metadata.st_mode) or (
        stat.S_ISCHR(metadata.st_mode)
        and metadata.st_rdev == os.stat(os.devnull).st_rdev
    )
    try:
        if not regular:
            selector.register(descriptor, selectors.EVENT_READ)
        while len(result) <= 16384:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or (not regular and not selector.select(remaining)):
                raise ValueError("Streaming stdin is unsupported; no command was sent.")
            data = os.read(descriptor, min(4096, 16385 - len(result)))
            if not data:
                return bytes(result)
            result.extend(data)
        raise ValueError("Git adapter input exceeds 16 KiB.")
    finally:
        selector.close()


def shell_exit(code, acknowledged):
    if type(code) is int and code != 0:
        return 128 - code if code < 0 else code
    return 0 if acknowledged else 1


def main():
    # Explicit launcher form: python -m flashdrive_cli.git_broker SOCKET JOURNAL git-args...
    arguments = sys.argv[1:]
    fresh = arguments[:1] == ["--new"]
    if fresh:
        arguments = arguments[1:]
    if len(arguments) < 3:
        raise SystemExit("Usage: git_broker SOCKET JOURNAL git-arguments...")
    socket_path, journal = Path(arguments[0]), Path(arguments[1])
    argv = arguments[2:]
    if fresh:
        journal = journal / (str(uuid.uuid4()) + ".json")
    gs.local_directory(journal.parent)
    if journal.exists():
        request = json.loads(journal.read_text())
        if request["argv"] != argv or request["cwd"] != os.getcwd():
            raise SystemExit(
                "Retained request does not match these arguments and directory."
            )
    else:
        # The adapter accepts bounded noninteractive input. A terminal does not
        # get read to EOF, since these supported command families do not need it.
        stdin = bounded_input(sys.stdin.buffer)
        if len(stdin) > 16384:
            raise SystemExit("Git adapter input exceeds 16 KiB.")
        request = {
            "schema": 1,
            "request_id": str(uuid.uuid4()),
            "cwd": os.getcwd(),
            "argv": argv,
            "stdin": base64.b64encode(stdin).decode(),
        }
        gs.durable_json(journal, request)
    try:
        reply = exchange(socket_path, request)
    except (OSError, ValueError):
        raise SystemExit(
            f"Git outcome unknown. Retry only this retained journal: {journal}"
        )
    for stream in ("stdout", "stderr"):
        getattr(sys, stream).buffer.write(
            base64.b64decode(reply.get(stream, ""), validate=True)
        )
    if not reply.get("ok"):
        print(reply.get("error", "Git outcome unresolved."), file=sys.stderr)
    code = reply.get("exit_code")
    raise SystemExit(shell_exit(code, reply.get("ok") is True))


if __name__ == "__main__":
    main()
