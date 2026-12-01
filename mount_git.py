"""Synchronous Git admission backed by durable API reservations and local leases.

The helper must implement atomic materialize/export/finish and retain the lease
through each filesystem operation. An incomplete or mismatched reply refuses
admission, leaving all server and local recovery state in place.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import selectors
import shutil
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path, PurePosixPath

from .errors import usage
from . import git_sessions as gs
from .git_process import process_identity


def same_process(expected):
    try:
        return process_identity(expected["pid"])[0] == expected
    except (OSError, ValueError, KeyError, IndexError):
        return False


def descendant(process, owner):
    if not same_process(owner) or not same_process(process):
        return False
    current = process
    for _ in range(64):
        if current == owner:
            return True
        try:
            _, parent = process_identity(current["pid"])
            if parent <= 1:
                return False
            current, _ = process_identity(parent)
        except (OSError, ValueError, IndexError):
            return False
    return False


def git_entry_path(path):
    if not isinstance(path, str) or len(path.encode()) > 1024:
        raise ValueError("invalid Git entry")
    if path.startswith(".git/"):
        if path in {".git/HEAD", ".git/index"} or re.fullmatch(
            r"\.git/objects/[a-f0-9]{2}/[a-f0-9]{38}", path
        ):
            return path
        if path.startswith(".git/refs/heads/"):
            gs.path_name(path[len(".git/") :])
            return path
        raise ValueError("unsupported Git local state")
    return gs.path_name(path)


def checkpoint_entries(checkout, checkpoint):
    paths = {row["path"] for row in checkpoint["files"]}
    paths.update({".git/HEAD", ".git/index"})
    paths.update(".git/" + name for name in checkpoint["refs"])
    paths.update(f".git/objects/{oid[:2]}/{oid[2:]}" for oid in checkpoint["objects"])
    if len(paths) > gs.MAX_ITEMS:
        raise usage("This Git checkout exceeds the native materialization path limit.")
    entries = []
    total = 0
    for path in sorted(paths):
        git_entry_path(path)
        # Every entry was just created in our exclusive native checkout. Still
        # refuse a replacement link rather than following it into local files.
        file = checkout / path
        if file.is_symlink() or not file.is_file():
            raise usage("The materialized Git checkout changed unexpectedly.")
        with file.open("rb") as stream:
            data = stream.read(gs.MAX_OBJECT + 1)
        total += len(data)
        if len(data) > gs.MAX_OBJECT or total > gs.MAX_BYTES:
            raise usage(
                "This Git checkout exceeds the native materialization byte limit."
            )
        entries.append(
            {
                "path": path,
                "mode": "100755" if file.stat().st_mode & 0o111 else "100644",
                "data": list(data),
            }
        )
    return entries


def export_directory(entries, directory):
    if not isinstance(entries, list) or len(entries) > gs.MAX_ITEMS:
        raise ValueError("invalid Git export")
    checked = []
    seen = set()
    total = 0
    for row in entries:
        if not isinstance(row, dict) or set(row) != {"path", "mode", "data"}:
            raise ValueError("invalid Git export entry")
        name = git_entry_path(row["path"])
        folded = name.casefold()
        if folded in seen or row["mode"] not in {"100644", "100755"}:
            raise ValueError("aliased Git export entry")
        seen.add(folded)
        values = row["data"]
        if (
            not isinstance(values, list)
            or len(values) > gs.MAX_OBJECT
            or any(type(v) is not int or not 0 <= v <= 255 for v in values)
        ):
            raise ValueError("invalid Git export bytes")
        data = bytes(values)
        total += len(data)
        if total > gs.MAX_BYTES:
            raise ValueError("Git export exceeds byte limit")
        checked.append((name, row["mode"], data))
    for path in seen:
        parent = PurePosixPath(path).parent
        while str(parent) != ".":
            if str(parent) in seen:
                raise ValueError("Git export path collision")
            parent = parent.parent
    gs.local_directory(directory.parent)
    directory.mkdir(mode=0o700)
    for name, mode, data in checked:
        target = directory / name
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(target, 0o755 if mode == "100755" else 0o644)
    return directory


def verify_export(entries, directory):
    """A durable export marker cannot substitute for its complete file closure."""
    gs.local_directory(directory)
    expected = {row["path"] for row in entries}
    actual = set()
    for parent, children, files in os.walk(directory, followlinks=False):
        for name in [*children, *files]:
            path = Path(parent) / name
            if path.is_symlink():
                raise usage("The retained native export contains an unexpected link.")
        actual.update(
            str((Path(parent) / name).relative_to(directory)) for name in files
        )
        if len(actual) > gs.MAX_ITEMS:
            raise usage("The retained native export has unexpected files.")
    if actual != expected:
        raise usage("The retained native export is incomplete or changed.")
    for row in entries:
        path = git_entry_path(row["path"])
        base, name = (
            (directory / ".git", path[5:])
            if path.startswith(".git/")
            else (directory, path)
        )
        data, mode = gs.regular_bytes(base, name)
        if data != bytes(row["data"]) or mode != row["mode"]:
            raise usage("The retained native export failed byte verification.")


def identity_config(executable, directory, environment):
    """Read only the two global identity values into a private safe config.

    Local repository identity still wins. Routing, credentials, hooks, aliases,
    signing and arbitrary global configuration never enter the native child.
    """
    values = {}
    for field in ("name", "email"):
        env = {
            key: value
            for key, value in environment.items()
            if key != "GIT_CONFIG_GLOBAL"
        }
        process = subprocess.Popen(
            [executable, "config", "--global", "--get", "user." + field],
            cwd=directory,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        selector = selectors.DefaultSelector()
        data = bytearray()
        deadline = time.monotonic() + 3
        selector.register(process.stdout, selectors.EVENT_READ)
        try:
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise usage(
                        "Global Git identity could not be read within its bound."
                    )
                for key, _ in selector.select(remaining):
                    chunk = os.read(key.fd, 512)
                    if not chunk:
                        selector.unregister(key.fileobj)
                    data.extend(chunk)
                    if len(data) > 512:
                        raise usage("Global Git identity exceeds the supported bound.")
            code = process.wait(timeout=max(0.01, deadline - time.monotonic()))
            if code not in (0, 1):
                raise usage("Global Git identity could not be read.")
            if code == 0:
                value = data.decode("utf-8").rstrip("\n")
                if (
                    not value
                    or len(value.encode()) > 256
                    or any(ord(c) < 32 or c in "<>" for c in value)
                ):
                    raise usage("Global Git identity is invalid.")
                values[field] = value
        finally:
            selector.close()
            if process.poll() is None:
                process.kill()
            process.wait()
            process.stdout.close()
    target = directory / "identity-config"
    with target.open("x") as output:
        os.fchmod(output.fileno(), 0o600)
        output.write("[user]\n")
        for field, value in values.items():
            escaped = value.replace("\\", "\\\\").replace('"', '\\"')
            output.write(f'    {field} = "{escaped}"\n')
        output.flush()
        os.fsync(output.fileno())
    return target


def command_arguments(command):
    if not isinstance(command, dict):
        raise ValueError("unsupported Git command")
    kind = command.get("kind")
    if kind == "native" and set(command) == {"kind", "argv", "stdin", "request_id"}:
        from .git_broker import native_arguments

        if str(uuid.UUID(command["request_id"])) != command["request_id"]:
            raise ValueError("invalid native request ID")
        data = base64.b64decode(command["stdin"], validate=True)
        if len(data) > 16384:
            raise ValueError("native stdin exceeds bound")
        return native_arguments(command["argv"])
    if kind == "status" and set(command) == {"kind"}:
        arguments = ["status", "--porcelain=v1", "-z"]
    elif kind == "add" and set(command) == {"kind", "paths"}:
        paths = command["paths"]
        if not isinstance(paths, list) or not paths or len(paths) > gs.MAX_ITEMS:
            raise ValueError("unsupported Git paths")
        paths = [gs.path_name(path) for path in paths]
        if any(
            part.lower() in gs.GENERATED for path in paths for part in path.split("/")
        ):
            raise ValueError("generated files stay local")
        arguments = ["add", "--", *paths]
    elif kind == "commit" and set(command) in (
        {"kind", "message"},
        {"kind", "message", "identity"},
    ):
        message = command["message"]
        if (
            not isinstance(message, str)
            or not message
            or len(message.encode()) > 8192
            or "\0" in message
        ):
            raise ValueError("unsupported Git commit message")
        identity = command.get("identity")
        identity_args = []
        if identity is not None:
            if (
                not isinstance(identity, dict)
                or set(identity) != {"name", "email"}
                or any(
                    not isinstance(identity[key], str)
                    or not identity[key].strip()
                    or len(identity[key].encode()) > 256
                    or any(ord(c) < 32 or c in "<>" for c in identity[key])
                    for key in ("name", "email")
                )
                or "@" not in identity["email"]
                or " " in identity["email"]
            ):
                raise ValueError("unsupported Git identity")
            identity_args = [
                "-c",
                "user.name=" + identity["name"],
                "-c",
                "user.email=" + identity["email"],
            ]
        arguments = [*identity_args, "commit", "--no-gpg-sign", "-m", message]
    else:
        raise ValueError("unsupported Git command")
    return arguments


class MountGit:
    def __init__(self, supervisor, registry):
        self.supervisor = supervisor
        self.lock = threading.RLock()
        self.repositories = {}
        self.active = {}
        self.pending = {}
        self.state = supervisor.state / "git-operations"
        gs.durable_directory(self.state)
        gs.local_directory(self.state)
        self.transactions = self.state / "transactions"
        gs.durable_directory(self.transactions)
        self.launches = self.state / "launches"
        gs.durable_directory(self.launches)
        if (
            not isinstance(registry, dict)
            or set(registry) != {"schema", "repositories"}
            or registry["schema"] != 1
            or not isinstance(registry["repositories"], list)
            or len(registry["repositories"]) > 128
        ):
            raise ValueError("invalid Git registry")
        for row in registry["repositories"]:
            if not isinstance(row, dict) or set(row) != {
                "root",
                "repository_id",
                "session_id",
            }:
                raise ValueError("invalid Git registry entry")
            root = row["root"]
            if (
                not isinstance(root, str)
                or root == "/"
                or not root.startswith("/")
                or str(PurePosixPath(root)) != root
            ):
                raise ValueError("invalid Git root")
            gs.path_name(root[1:])
            for existing in self.repositories.values():
                if (
                    root == existing["root"]
                    or root.startswith(existing["root"] + "/")
                    or existing["root"].startswith(root + "/")
                ):
                    raise ValueError("overlapping Git roots")
            repository, session = (
                str(uuid.UUID(row["repository_id"])),
                str(uuid.UUID(row["session_id"])),
            )
            if repository in self.repositories:
                raise ValueError("duplicate Git repository")
            self.repositories[repository] = {
                "root": root,
                "repository_id": repository,
                "session_id": session,
            }
        # Recovery is explicit after a supervisor restart. Never adopt a former
        # process, reuse cached grants, or materialize over an uncertain result.
        self.recovery_required = any(
            path.is_dir() and not (path / "finished.json").is_file()
            for path in self.transactions.iterdir()
        )

    def blocks_path(self, path):
        return any(
            path == row["root"]
            or path.startswith(row["root"] + "/")
            or row["root"].startswith(path.rstrip("/") + "/")
            for row in self.repositories.values()
        )

    def _helper(self, event, fields):
        reply = self.supervisor.helper_request(event, fields, timeout=60.0)
        if (
            not isinstance(reply, dict)
            or reply.get("ok") is not True
            or any(
                reply.get(key) != value
                for key, value in fields.items()
                if key != "entries"
            )
        ):
            raise usage(
                "The native Git state is uncertain. Recovery files are retained."
            )
        return reply

    def admit(self, request):
        with self.lock:
            repository = request.get("repository_id")
            row = self.repositories.get(repository)
            process = request.get("process")
            if (
                self.recovery_required
                or not row
                or request.get("schema") != 1
                or request.get("session_id") != row["session_id"]
                or not isinstance(process, dict)
                or set(process) != {"pid", "start_ticks", "boot_id"}
                or not same_process(process)
            ):
                return {"ok": False, "error": "git_admission_unavailable"}
            paths = [request.get("path")]
            if "destination" in request:
                paths.append(request["destination"])
            if any(
                not isinstance(path, str)
                or not (path == row["root"] or path.startswith(row["root"] + "/"))
                for path in paths
            ):
                return {"ok": False, "error": "git_admission_unavailable"}
            if request.get("action") in {"rename", "remove"} and any(
                path in {row["root"], row["root"] + "/.git"} for path in paths
            ):
                return {"ok": False, "error": "git_protected_root"}
            active = self.active.get(repository)
            if active is None:
                pending = self.pending.get(repository)
                if pending is None or not descendant(process, pending["process"]):
                    return {"ok": False, "error": "git_command_unqualified"}
                directory = self.transactions / str(uuid.uuid4())
                try:
                    transaction = gs.CheckoutTransaction.begin(
                        self.supervisor.api,
                        self.supervisor.drive,
                        repository,
                        directory,
                    )
                except Exception:
                    # A request may have reserved the server even when no reply
                    # arrived. Never start a replacement operation automatically.
                    self.recovery_required = directory.exists()
                    raise
                if transaction.session != row["session_id"]:
                    self.recovery_required = True
                    return {"ok": False, "error": "git_session_mismatch"}
                gs.durable_json(directory / "process.json", process)
                gs.durable_json(
                    directory / "launcher.json", {"id": pending["run"].name}
                )
                gs.durable_json(
                    pending["run"] / "transaction.json", {"id": directory.name}
                )
                preimage = json.loads((directory / "preimage.json").read_text())
                lease = {
                    "schema": 1,
                    **row,
                    "operation_id": transaction.operation,
                    "token": transaction.ack["token"],
                    "expected_revision": transaction.ack["expected_revision"],
                    "epoch": transaction.epoch,
                    "checkpoint_sha256": transaction.prepared["checkpoint_sha256"],
                    "materialized_generation": transaction.ack["token"],
                }
                active = {
                    "transaction": transaction,
                    "lease": lease,
                    "process": pending["process"],
                    "processes": [process],
                    "phase": "preparing",
                }
                self.active[repository] = active
                self._helper(
                    "git_materialize",
                    {
                        **lease,
                        "entries": checkpoint_entries(
                            directory / "checkout", preimage["checkpoint"]
                        ),
                    },
                )
                gs.durable_json(directory / "installed.json", lease)
                active["phase"] = "installed"
            if active["phase"] != "installed" or not descendant(
                process, active["process"]
            ):
                return {"ok": False, "error": "git_operation_busy"}
            if process not in active["processes"]:
                active["processes"].append(process)
            return {**request, **active["lease"], "ok": True, "native_operations": True}

    def run(self, repository, command):
        """Execute a constructed native command, with a known child completion.

        Direct shell/library callers are intentionally not classified by PID or
        filesystem patterns. This launcher is the initial qualified entry point.
        """
        row = self.repositories[repository]
        arguments = command_arguments(command)
        executable = shutil.which("git")
        if executable and Path(executable).resolve().is_relative_to(
            self.state / "broker"
        ):
            raise usage(
                "Start the supervisor with the original Git executable on PATH."
            )
        if not executable:
            raise usage("Install Git before using a shared repository.")
        with self.lock:
            if (
                self.recovery_required
                or repository in self.active
                or repository in self.pending
            ):
                raise usage(
                    "Recover the pending Git operation before starting another."
                )
            run = self.launches / (
                command["request_id"]
                if command.get("kind") == "native"
                else str(uuid.uuid4())
            )
            gs.durable_directory(run, exclusive=True)
            gs.durable_json(
                run / "command.json", {"repository_id": repository, "command": command}
            )
            read_gate, write_gate = os.pipe()
            child = None
            input_stream = None
            try:
                # The child cannot touch the mounted repository until its exact
                # process identity and constructed command have been recorded.
                program = "import os,sys; gate=int(sys.argv[1]); ok=os.read(gate,1); os.close(gate); assert ok==b'1'; os.chdir(sys.argv[2]); os.execv(sys.argv[3],sys.argv[3:])"
                target = str(self.supervisor.folder / row["root"].lstrip("/"))
                env = {
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "LC_ALL": "C",
                    "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_CONFIG_GLOBAL": os.devnull,
                    "GIT_TERMINAL_PROMPT": "0",
                }
                if command.get("kind") == "native":
                    # Preserve local identity configuration without forwarding
                    # Git routing overrides or credentials through the broker.
                    for key in ("HOME", "XDG_CONFIG_HOME", "USER", "LOGNAME"):
                        if key in os.environ:
                            env[key] = os.environ[key]
                    env["GIT_CONFIG_GLOBAL"] = str(
                        identity_config(executable, run, env)
                    )
                    with (run / "stdin").open("xb") as saved_input:
                        os.fchmod(saved_input.fileno(), 0o600)
                        saved_input.write(
                            base64.b64decode(command["stdin"], validate=True)
                        )
                    input_stream = (run / "stdin").open("rb")
                child = subprocess.Popen(
                    [
                        sys.executable,
                        "-c",
                        program,
                        str(read_gate),
                        target,
                        executable,
                        "-c",
                        "core.hooksPath=" + os.devnull,
                        "-c",
                        "core.worktree=" + target,
                        "-c",
                        "core.bare=false",
                        "-c",
                        "core.fsmonitor=false",
                        "-c",
                        "core.untrackedCache=false",
                        "-c",
                        "protocol.allow=never",
                        "-c",
                        "commit.gpgSign=false",
                        *arguments,
                    ],
                    pass_fds=(read_gate,),
                    env=env,
                    stdin=input_stream
                    if input_stream is not None
                    else subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                identity, _ = process_identity(child.pid)
                gs.durable_json(run / "process.json", identity)
                self.pending[repository] = {
                    "process": identity,
                    "child": child,
                    "command": command,
                    "run": run,
                }
                os.write(write_gate, b"1")
            except Exception:
                if child is not None:
                    child.kill()
                    child.wait()
                raise
            finally:
                os.close(read_gate)
                os.close(write_gate)
                if input_stream is not None:
                    input_stream.close()
        try:
            deadline = time.monotonic() + 60
            selector = selectors.DefaultSelector()
            total = 0
            code = None
            with (
                (run / "stdout").open("xb") as stdout,
                (run / "stderr").open("xb") as stderr,
            ):
                selector.register(child.stdout, selectors.EVENT_READ, stdout)
                selector.register(child.stderr, selectors.EVENT_READ, stderr)
                try:
                    while (
                        selector.get_map()
                        and time.monotonic() < deadline
                        and total <= 1024 * 1024
                    ):
                        for key, _ in selector.select(0.1):
                            data = os.read(key.fd, 65536)
                            if not data:
                                selector.unregister(key.fileobj)
                                continue
                            total += len(data)
                            if total <= 1024 * 1024:
                                key.data.write(data)
                    if not selector.get_map() and total <= 1024 * 1024:
                        code = child.wait(
                            timeout=max(0.01, deadline - time.monotonic())
                        )
                except subprocess.TimeoutExpired:
                    pass
                finally:
                    selector.close()
                    if child.poll() is None:
                        child.kill()
                        child.wait()
                    child.stdout.close()
                    child.stderr.close()
                stdout.flush()
                stderr.flush()
                os.fsync(stdout.fileno())
                os.fsync(stderr.fileno())
            if command.get("kind") == "native":
                output_proof = {}
                for stream in ("stdout", "stderr"):
                    data = (run / stream).read_bytes()
                    output_proof[stream] = {
                        "bytes": len(data),
                        "sha256": hashlib.sha256(data).hexdigest(),
                    }
                gs.durable_json(run / "output.json", output_proof)
            gs.durable_json(run / "completion.json", {"exit_code": code})
            with self.lock:
                active = self.active.get(repository)
                if active is None:
                    raise usage(
                        "The native Git command did not obtain a verified materialization."
                    )
                if code != 0:
                    active["phase"] = "uncertain"
                    self._helper("git_export", active["lease"])
                    raise usage(
                        "Git did not complete successfully. Its isolated changes are retained for recovery."
                    )
                result = self.finish(repository)
                return {
                    "exit_code": code,
                    "result": result,
                    "recovery_directory": str(active["transaction"].directory),
                }
        finally:
            with self.lock:
                self.pending.pop(repository, None)

    def finish(self, repository):
        with self.lock:
            active = self.active[repository]
            pending_command = self.pending.get(repository)
            if pending_command is None or pending_command["child"].poll() != 0:
                raise usage("A successful supported Git command has not been verified.")
            transaction, lease = active["transaction"], active["lease"]
            active["phase"] = "frozen"
            if (transaction.directory / "finish-intent.json").exists():
                return self._complete_finish(repository, transaction, lease)
            reply = self._helper("git_export", lease)
            exported = transaction.directory / "exported.json"
            if not exported.exists():
                # Retain any interrupted export. The frozen helper is the
                # authoritative local candidate, so a new exclusive directory
                # can safely receive the same bytes without replacing it.
                export = transaction.directory / ("export-" + str(uuid.uuid4()))
                export_directory(reply["entries"], export)
                gs.durable_tree(export)
                gs.durable_json(
                    exported,
                    {
                        "lease": lease,
                        "directory": export.name,
                        "entries_sha256": gs.checkpoint_digest(reply["entries"]),
                    },
                )
            else:
                saved = json.loads(exported.read_text())
                if (
                    saved["entries_sha256"] != gs.checkpoint_digest(reply["entries"])
                    or saved["lease"] != lease
                    or not re.fullmatch(r"export-[a-f0-9-]{36}", saved["directory"])
                ):
                    raise usage(
                        "The native export differs from its retained frozen state."
                    )
                export = transaction.directory / saved["directory"]
            verify_export(reply["entries"], export)
            # Preserve known shared working files. Newly generated or ignored
            # paths stay local unless Git actually staged them.
            preimage = json.loads(
                (transaction.directory / "preimage.json").read_text()
            )["checkpoint"]
            exported_paths = {entry["path"] for entry in reply["entries"]}
            selected = [
                row["path"]
                for row in preimage["files"]
                if row["path"] in exported_paths
            ]
            checkpoint = gs.collect(export, shared_paths=selected)
            if gs.checkpoint_equal(checkpoint, preimage):
                result = {
                    **transaction.release(),
                    "repository_id": repository,
                    "session_id": transaction.session,
                    "epoch": transaction.epoch,
                    "checkpoint_sha256": lease["checkpoint_sha256"],
                }
            else:
                body = {
                    "session_id": transaction.session,
                    "epoch": transaction.epoch,
                    "token": lease["token"],
                    "expected_revision": lease["expected_revision"],
                    "checkpoint": checkpoint,
                }
                pending = transaction.directory / "publication.json"
                if not pending.exists():
                    gs.durable_json(pending, body)
                elif json.loads(pending.read_text()) != body:
                    raise usage(
                        "The frozen native Git state differs from its pending publication."
                    )
                result = transaction.publish()
            accepted_paths = sorted(
                (
                    {row["path"] for row in checkpoint["files"]}
                    | {".git/HEAD", ".git/index"}
                    | {".git/" + name for name in checkpoint["refs"]}
                    | {
                        f".git/objects/{oid[:2]}/{oid[2:]}"
                        for oid in checkpoint["objects"]
                    }
                )
                & exported_paths
            )
            request = {
                **lease,
                "published_revision": result["revision"],
                "published_checkpoint_sha256": result["checkpoint_sha256"],
                "accepted_paths": accepted_paths,
            }
            gs.durable_json(
                transaction.directory / "finish-intent.json",
                {"request": request, "result": result},
            )
            return self._complete_finish(repository, transaction, lease)

    def _validated_finish(self, repository, transaction, lease):
        """Validate the saved publication/release and exact helper finish intent."""
        saved = json.loads((transaction.directory / "finish-intent.json").read_text())
        if not isinstance(saved, dict) or set(saved) != {"request", "result"}:
            raise usage("The native finish intent could not be verified.")
        request, result = saved["request"], saved["result"]
        publication = transaction.directory / "publication.json"
        if publication.exists():
            body = json.loads(publication.read_text())
            receipt = json.loads((transaction.directory / "published.json").read_text())
            if (
                body.get("epoch") != transaction.epoch
                or body.get("session_id") != transaction.session
                or body.get("token") != lease["token"]
                or body.get("expected_revision") != lease["expected_revision"]
            ):
                raise usage("The retained publication differs from its native lease.")
            expected_sha = gs.checkpoint_digest(body["checkpoint"])
        else:
            body = json.loads((transaction.directory / "release.json").read_text())
            receipt = json.loads((transaction.directory / "released.json").read_text())
            if body != {
                "session_id": transaction.session,
                "epoch": transaction.epoch,
                "token": lease["token"],
                "expected_revision": lease["expected_revision"],
            }:
                raise usage("The retained release differs from its native lease.")
            expected_sha = lease["checkpoint_sha256"]
        expected = {
            "repository_id": repository,
            "session_id": transaction.session,
            "epoch": transaction.epoch,
            "revision": lease["expected_revision"] + 1,
            "checkpoint_sha256": expected_sha,
        }
        if (
            not isinstance(result, dict)
            or any(result.get(key) != value for key, value in expected.items())
            or receipt.get("revision") != expected["revision"]
            or (
                publication.exists()
                and any(receipt.get(key) != value for key, value in expected.items())
            )
            or not isinstance(request, dict)
            or set(request)
            != set(lease)
            | {"published_revision", "published_checkpoint_sha256", "accepted_paths"}
            or any(request.get(key) != value for key, value in lease.items())
            or request.get("published_revision") != expected["revision"]
            or request.get("published_checkpoint_sha256") != expected_sha
        ):
            raise usage("The native finish receipt could not be verified.")
        paths = request["accepted_paths"]
        if (
            not isinstance(paths, list)
            or len(paths) > gs.MAX_ITEMS
            or len(set(paths)) != len(paths)
        ):
            raise usage("The native finish paths could not be verified.")
        for path in paths:
            git_entry_path(path)
        return request, result

    def _complete_finish(self, repository, transaction, lease):
        """Replay a durable final helper mutation without reopening its export."""
        request, result = self._validated_finish(repository, transaction, lease)
        self._helper("git_finish", request)
        finished = transaction.directory / "finished.json"
        if not finished.exists():
            gs.durable_json(finished, result)
        elif json.loads(finished.read_text()) != result:
            raise usage("The retained native Git outcome differs from its receipt.")
        del self.active[repository]
        return result

    def finished_native(self, repository, command):
        """Read a completed native request's exact durable receipts, never execute it."""
        command_arguments(command)
        if command["kind"] != "native":
            raise ValueError("not a native broker request")
        launch = gs.local_directory(self.launches / command["request_id"])
        if json.loads((launch / "command.json").read_text()) != {
            "repository_id": repository,
            "command": command,
        }:
            raise usage("The retained native command differs from its broker request.")
        if json.loads((launch / "completion.json").read_text()) != {"exit_code": 0}:
            raise usage("The native command has no successful durable completion.")
        link = json.loads((launch / "transaction.json").read_text())
        if (
            not isinstance(link, dict)
            or set(link) != {"id"}
            or str(uuid.UUID(link["id"])) != link["id"]
        ):
            raise usage("Invalid native transaction ownership.")
        directory = gs.local_directory(self.transactions / link["id"])
        if json.loads((directory / "launcher.json").read_text()) != {
            "id": command["request_id"]
        }:
            raise usage("The native transaction belongs to another launcher.")
        transaction = gs.CheckoutTransaction(
            self.supervisor.api, self.supervisor.drive, repository, directory
        )
        lease = json.loads((directory / "installed.json").read_text())
        row = self.repositories[repository]
        if (
            transaction.ack is None
            or transaction.session != row["session_id"]
            or any(lease.get(key) != value for key, value in row.items())
            or lease.get("epoch") != transaction.epoch
            or lease.get("operation_id") != transaction.operation
            or lease.get("token") != transaction.ack["token"]
            or lease.get("expected_revision") != transaction.ack["expected_revision"]
            or lease.get("checkpoint_sha256")
            != transaction.prepared["checkpoint_sha256"]
            or lease.get("materialized_generation") != transaction.ack["token"]
        ):
            raise usage("The native completion lease does not match its reservation.")
        _, result = self._validated_finish(repository, transaction, lease)
        if json.loads((directory / "finished.json").read_text()) != result:
            raise usage("The native finish acknowledgment differs from its receipts.")
        proof = json.loads((launch / "output.json").read_text())
        output = {}
        if not isinstance(proof, dict) or set(proof) != {"stdout", "stderr"}:
            raise usage("The native output receipt is missing.")
        for stream in ("stdout", "stderr"):
            with (launch / stream).open("rb") as saved:
                data = saved.read(1024 * 1024 + 1)
            if len(data) > 1024 * 1024 or proof[stream] != {
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }:
                raise usage("The retained native output failed verification.")
            output[stream] = base64.b64encode(data).decode()
        return {
            "ok": True,
            "state": "published",
            "request_id": command["request_id"],
            "exit_code": 0,
            "error": None,
            "recovery_directory": str(directory),
            **output,
        }

    def recover(self, repository, directory):
        """Reconcile only an owned command with a durable successful outcome.

        A failed/unknown command requires explicit user recovery of its retained
        candidate; recovery never infers completion from process disappearance.
        """
        with self.lock:
            row = self.repositories[repository]
            directory = gs.local_directory(Path(directory))
            if (
                directory.parent != self.transactions
                or str(uuid.UUID(directory.name)) != directory.name
            ):
                raise ValueError("invalid Git recovery directory")
            if repository in self.active or repository in self.pending:
                raise usage("A native Git operation is already active.")
            finished = directory / "finished.json"
            if finished.exists():
                return json.loads(finished.read_text())
            process = json.loads((directory / "process.json").read_text())
            if same_process(process):
                raise usage("The original Git command is still running.")
            launcher = json.loads((directory / "launcher.json").read_text())["id"]
            launch = self.launches / str(uuid.UUID(launcher))
            completion = json.loads((launch / "completion.json").read_text())
            command = json.loads((launch / "command.json").read_text())
            if (
                completion != {"exit_code": 0}
                or command.get("repository_id") != repository
                or command.get("command", {}).get("kind")
                not in {"add", "commit", "status", "native"}
            ):
                raise usage(
                    "The command outcome is uncertain. Keep its candidate for explicit recovery."
                )
            saved_command = command["command"]
            command_arguments(saved_command)
            if saved_command["kind"] == "native":
                request_id = saved_command["request_id"]
                if request_id != launcher or launch.name != request_id:
                    raise usage("Native request does not match the retained launcher.")
                request = json.loads(
                    (
                        self.state / "broker" / "requests" / request_id / "request.json"
                    ).read_text()
                )
                arguments = request.get("argv", [])
                cwd = request.get("cwd")
                if arguments[:1] == ["-C"]:
                    cwd, arguments = arguments[1], arguments[2:]
                if (
                    request.get("schema") != 1
                    or request.get("request_id") != request_id
                    or arguments != saved_command["argv"]
                    or request.get("stdin") != saved_command["stdin"]
                    or cwd != str(self.supervisor.folder / row["root"].lstrip("/"))
                ):
                    raise usage(
                        "Native recovery request differs from its durable journal."
                    )
            transaction = gs.CheckoutTransaction(
                self.supervisor.api, self.supervisor.drive, repository, directory
            )
            lease = json.loads((directory / "installed.json").read_text())
            if (
                transaction.ack is None
                or transaction.session != row["session_id"]
                or any(lease.get(key) != value for key, value in row.items())
                or lease.get("epoch") != transaction.epoch
                or lease.get("operation_id") != transaction.operation
                or lease.get("token") != transaction.ack["token"]
                or lease.get("expected_revision")
                != transaction.ack["expected_revision"]
                or lease.get("checkpoint_sha256")
                != transaction.prepared["checkpoint_sha256"]
                or lease.get("materialized_generation") != transaction.ack["token"]
            ):
                raise usage("The retained native Git lease could not be verified.")

            class Completion:
                @staticmethod
                def poll():
                    return 0

            self.pending[repository] = {
                "child": Completion(),
                "process": process,
                "command": command["command"],
                "run": launch,
            }
            self.active[repository] = {
                "transaction": transaction,
                "lease": lease,
                "process": process,
                "processes": [],
                "phase": "frozen",
            }
            try:
                result = self.finish(repository)
                self.recovery_required = any(
                    path.is_dir() and not (path / "finished.json").is_file()
                    for path in self.transactions.iterdir()
                )
                return result
            finally:
                self.pending.pop(repository, None)
