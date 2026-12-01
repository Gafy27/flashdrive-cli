"""Managed-launch preparation, without a native admission capability.

Environment delivery and hook discovery do not enable shared Git. The caller
must not start a managed session until the filesystem/server protocol exists.
"""

from __future__ import annotations

from dataclasses import dataclass
import errno
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import time
from typing import Mapping, Sequence

INDEX = "FLASHDRIVE_GIT_HOOK_CONFIG_INDEX"
HOOKS = "FLASHDRIVE_GIT_HOOK_DIRECTORY"
MAX_CONFIG = 64
MAX_QUERY = 16_384
QUERY_SECONDS = 3.0


class LaunchUnavailable(RuntimeError):
    """No native component publication capability is available."""


def require_activation():
    # No environment variable, feature flag or injected callback can enable it.
    raise LaunchUnavailable("Native component publication is not available.")


def _config_count(environment: Mapping[str, str]) -> int:
    value = environment.get("GIT_CONFIG_COUNT", "0")
    if not value.isascii() or not value.isdecimal() or len(value) > 2:
        raise ValueError("Invalid Git environment configuration.")
    count = int(value)
    if count > MAX_CONFIG or any(
        f"GIT_CONFIG_{kind}_{i}" not in environment
        for i in range(count)
        for kind in ("KEY", "VALUE")
    ):
        raise ValueError("Invalid Git environment configuration.")
    return count


def build_environment(
    base: Mapping[str, str], trace_socket: Path, hooks: Path
) -> dict[str, str]:
    """Append scoped configuration without changing argv or user config files.

    A command-line hooksPath can override this setting. Missing dispatcher
    registration must therefore remain a filesystem refusal, never a fallback.
    """
    if INDEX in base or HOOKS in base:
        raise ValueError("A managed environment is already present.")
    if not trace_socket.is_absolute() or len(os.fsencode(trace_socket)) > 103:
        raise ValueError("Invalid private Git socket path.")
    if not hooks.is_absolute():
        raise ValueError("Invalid managed hook path.")
    count = _config_count(base)
    if count == MAX_CONFIG:
        raise ValueError("Git environment configuration is full.")
    if base.get("GIT_TRACE2_EVENT") not in (None, "", "0"):
        raise ValueError("An existing Trace2 target must be resolved before setup.")
    result = dict(base)
    result.update(
        {
            "GIT_CONFIG_COUNT": str(count + 1),
            f"GIT_CONFIG_KEY_{count}": "core.hooksPath",
            f"GIT_CONFIG_VALUE_{count}": str(hooks),
            INDEX: str(count),
            HOOKS: str(hooks),
            "GIT_TRACE2_EVENT": "af_unix:stream:" + str(trace_socket),
        }
    )
    return result


def original_environment(environment: Mapping[str, str]) -> dict[str, str]:
    """Remove only our verified entry, preserving later/nested Git overrides."""
    result = dict(environment)
    marker = result.pop(INDEX, None)
    directory = result.pop(HOOKS, None)
    if marker is not None or directory is not None:
        count = _config_count(result)
        if (
            marker is None
            or not marker.isascii()
            or not marker.isdecimal()
            or len(marker) > 2
        ):
            raise ValueError("Invalid managed hook configuration.")
        index = int(marker)
        if (
            index >= count
            or not directory
            or result.get(f"GIT_CONFIG_KEY_{index}") != "core.hooksPath"
            or result.get(f"GIT_CONFIG_VALUE_{index}") != directory
        ):
            raise ValueError("Managed hook configuration changed unexpectedly.")
        entries = [
            (result[f"GIT_CONFIG_KEY_{i}"], result[f"GIT_CONFIG_VALUE_{i}"])
            for i in range(count)
            if i != index
        ]
        for i in range(count):
            result.pop(f"GIT_CONFIG_KEY_{i}", None)
            result.pop(f"GIT_CONFIG_VALUE_{i}", None)
        result["GIT_CONFIG_COUNT"] = str(len(entries))
        for i, (key, value) in enumerate(entries):
            result[f"GIT_CONFIG_KEY_{i}"] = key
            result[f"GIT_CONFIG_VALUE_{i}"] = value
    # Query subprocesses must not recursively register as native commands or
    # copy raw config/argv through any inherited trace target.
    for key in list(result):
        if (
            key == "GIT_TRACE"
            or key.startswith("GIT_TRACE_")
            or key.startswith("GIT_TRACE2")
        ):
            result.pop(key)
    return result


def invocation_prefix(argv: Sequence[str]) -> list[str]:
    """Keep native global options for config discovery, never rewrite argv."""
    if len(argv) > 2048 or any(
        not isinstance(a, str) or "\0" in a or len(a.encode()) > 8192 for a in argv
    ):
        raise ValueError("Invalid native Git invocation.")
    paired = {"-c", "-C", "--git-dir", "--work-tree", "--namespace", "--config-env"}
    standalone = {
        "--bare",
        "--no-pager",
        "--paginate",
        "--no-optional-locks",
        "--literal-pathspecs",
        "--glob-pathspecs",
        "--noglob-pathspecs",
        "--icase-pathspecs",
        "--no-replace-objects",
    }
    result = []
    i = 0
    while i < len(argv):
        value = argv[i]
        if value == "--" or not value.startswith("-"):
            break
        if value in paired:
            if i + 1 == len(argv):
                raise ValueError("Incomplete native Git option.")
            result.extend(argv[i : i + 2])
            i += 2
        elif value in standalone or any(
            value.startswith(k + "=") for k in paired if k.startswith("--")
        ):
            result.append(value)
            i += 1
        elif (value.startswith("-c") or value.startswith("-C")) and len(value) > 2:
            result.append(value)
            i += 1
        else:
            raise ValueError("Native Git option requires explicit discovery support.")
    return result


def _query(
    executable: Path, cwd: Path, env: Mapping[str, str], arguments: Sequence[str]
) -> str:
    if not executable.is_absolute() or not cwd.is_absolute():
        raise ValueError("Git discovery requires absolute paths.")
    process = subprocess.Popen(
        [str(executable), *arguments],
        cwd=cwd,
        env=dict(env),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    selector = selectors.DefaultSelector()
    data = bytearray()
    deadline = time.monotonic() + QUERY_SECONDS
    try:
        selector.register(process.stdout, selectors.EVENT_READ)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ValueError("Git discovery deadline exceeded.")
            for key, _ in selector.select(remaining):
                block = os.read(key.fd, 4096)
                if not block:
                    selector.unregister(key.fileobj)
                data.extend(block)
                if len(data) > MAX_QUERY:
                    raise ValueError("Git discovery output exceeded its bound.")
        code = process.wait(timeout=max(0.001, deadline - time.monotonic()))
        if code or time.monotonic() > deadline:
            raise ValueError("Git repository discovery failed.")
        value = data.decode("utf-8")
        if not value.endswith("\n") or "\0" in value or "\n" in value[:-1]:
            raise ValueError("Git discovery returned an unsupported path.")
        return value[:-1]
    except BaseException:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        raise
    finally:
        selector.close()
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
        process.wait()
        process.stdout.close()


@dataclass(frozen=True)
class HookPolicy:
    path: Path
    cwd: Path
    git_directory: Path
    common_directory: Path
    executable: bool


def resolve_original_hook(
    executable: Path,
    argv: Sequence[str],
    cwd: Path,
    environment: Mapping[str, str],
    hook: str,
) -> HookPolicy:
    """Resolve each invocation through Git itself, including includes/worktrees.

    No hook policy is cached across repositories or commands. Git expands
    relative, empty and includeIf configuration using its native rules.
    """
    if not re.fullmatch(r"[a-z][a-z-]{0,63}", hook):
        raise ValueError("Unsupported native hook.")
    env = original_environment(environment)
    prefix = invocation_prefix(argv)

    def query(*args):
        return _query(executable, cwd, env, [*prefix, *args])

    git_dir = Path(query("rev-parse", "--absolute-git-dir"))
    common = Path(query("rev-parse", "--path-format=absolute", "--git-common-dir"))
    bare = query("rev-parse", "--is-bare-repository")
    receive_hook = hook in {
        "pre-receive",
        "update",
        "post-receive",
        "post-update",
        "push-to-checkout",
    }
    hook_cwd = (
        git_dir
        if bare == "true" or receive_hook
        else Path(query("rev-parse", "--show-toplevel"))
    )
    # Relative core.hooksPath resolves at Git's hook cwd, not the shell's cwd.
    # Preserve command-line configuration, without replaying -C or path options
    # a second time from the hook cwd.
    options = []
    i = 0
    while i < len(prefix):
        p = prefix[i]
        if p in {"-c", "--config-env"}:
            options.extend(prefix[i : i + 2])
            i += 2
        elif p.startswith("-c") or p.startswith("--config-env="):
            options.append(p)
            i += 1
        else:
            i += 2 if p in {"-C", "--git-dir", "--work-tree", "--namespace"} else 1
    path = Path(
        _query(
            executable,
            hook_cwd,
            env,
            [
                *options,
                "--git-dir=" + str(git_dir),
                "rev-parse",
                "--path-format=absolute",
                "--git-path",
                "hooks/" + hook,
            ],
        )
    )
    if not path.is_absolute() or not common.is_absolute() or not hook_cwd.is_absolute():
        raise ValueError("Git discovery returned relative paths.")
    return HookPolicy(
        path, hook_cwd, git_dir, common, path.is_file() and os.access(path, os.X_OK)
    )


def invoke_original_hook(
    policy: HookPolicy,
    arguments: Sequence[str],
    data: bytes,
    environment: Mapping[str, str],
    *,
    timeout: float = 30,
) -> int:
    """Run the resolved local hook, retaining its veto and nested Git environment.

    Output stays on the native caller's streams, never in a service journal.
    This is not a shared publication or native admission acknowledgment.
    """
    if len(data) > 65_536 or not 0 < timeout <= 60 or len(arguments) > 16:
        raise ValueError("Native hook request exceeds its bound.")
    if not policy.executable:
        return 0

    def start(command):
        return subprocess.Popen(
            command,
            cwd=policy.cwd,
            env=dict(environment),
            stdin=subprocess.PIPE,
            start_new_session=True,
        )

    try:
        process = start([str(policy.path), *arguments])
    except OSError as error:
        if error.errno != errno.ENOEXEC:
            raise
        # Native Git's execvp fallback runs executable scripts without a
        # shebang through its POSIX shell. Other execution errors stay errors.
        process = start(["/bin/sh", str(policy.path), *arguments])
    try:
        process.communicate(data, timeout=timeout)
        return process.returncode
    except BaseException:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        raise
    finally:
        process.wait()
        process.stdin.close()


def dispatch_original_hook(
    executable: Path,
    argv: Sequence[str],
    cwd: Path,
    environment: Mapping[str, str],
    hook: str,
    arguments: Sequence[str],
    data: bytes,
    registered_roots: Sequence[Path],
) -> int:
    """Preserve local hooks and unmanaged repositories; refuse managed prepare.

    This callable is not installed into a user's hooks directory or wired into
    the CLI. An authenticated invocation context is required by its future
    caller. Neither success on an unmanaged hook nor a post-hook enables Git.
    """
    policy = resolve_original_hook(executable, argv, cwd, environment, hook)
    managed = any(
        root == path or root in path.parents
        for root in registered_roots
        for path in (policy.cwd.resolve(), policy.common_directory.resolve())
    )
    code = invoke_original_hook(policy, arguments, data, environment)
    if code:
        return code
    if (
        managed
        and hook == "reference-transaction"
        and list(arguments) in (["preparing"], ["prepared"])
    ):
        return 1
    return 0
