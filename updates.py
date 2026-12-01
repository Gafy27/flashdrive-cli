"""In-place updates through the installer that installed the CLI. Versions come
from the service's release manifest, never from a package registry."""

from ._messages import local_message

import json
import hashlib
import os
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from importlib import metadata
from pathlib import Path

from packaging.version import InvalidVersion, Version

from ._api import API_MAJOR
from . import _channel, release_policy
from ._version import __version__
from .config import Config, private_write
from .errors import CLIError

PACKAGE = "flashdrive-cli"
DAY = 86_400
INSTALL_SECONDS = 600


def installer():
    """The tool that installed this CLI and its upgrade command builder.
    Unknown or source installs are refused rather than guessed."""
    try:
        dist = metadata.distribution(PACKAGE)
    except metadata.PackageNotFoundError:
        dist = None
    if dist is not None:
        direct = dist.read_text("direct_url.json")
        if direct:
            try:
                local = json.loads(direct).get("url", "").startswith("file:")
            except (ValueError, AttributeError):
                local = True
            # Installed from a local checkout or file, not from a release.
            if local:
                raise CLIError(
                    "update_unavailable",
                    local_message("update_source_install"),
                    exit_code=2,
                )
    # pipx records its own metadata in the environment it manages.
    if (Path(sys.prefix) / "pipx_metadata.json").is_file():
        pipx = shutil.which("pipx")
        if not pipx:
            raise CLIError(
                "update_unavailable",
                local_message("update_installer_missing", "pipx"),
                exit_code=2,
            )
        prefix = Path(sys.prefix).resolve()
        try:
            pipx_metadata = json.loads((prefix / "pipx_metadata.json").read_text())
            valid = prefix.parent.name == "venvs" and pipx_metadata["main_package"]["package"] == PACKAGE
        except (OSError, ValueError, KeyError, TypeError):
            valid = False
        if not valid:
            raise CLIError("update_unavailable", local_message("update_unknown_installer", "pipx"))
        # A version constraint is supplied only for this invocation by install().
        # upgrade preserves the recorded backend and injected packages.
        return "pipx", lambda version: [pipx, "upgrade", prefix.name]
    # uv keeps a receipt next to each tool environment it manages.
    if (Path(sys.prefix) / "uv-receipt.toml").is_file():
        uv = shutil.which("uv")
        if not uv:
            raise CLIError(
                "update_unavailable",
                local_message("update_installer_missing", "uv"),
                exit_code=2,
            )
        receipt = uv_receipt()
        if receipt is None:
            raise CLIError("update_unavailable", local_message("update_unknown_installer", "uv"), exit_code=2)
        if receipt.get("custom"):
            raise CLIError("update_unavailable", local_message("update_uv_upgrade_yourself"), exit_code=2)
        # The exact version with the tool's other packages and Python. uv syncs
        # the environment in place (no --force, which would rebuild it under
        # this process) and records the version as the tool's pin.
        return "uv", lambda version: [
            uv, "tool", "install", "--no-progress",
            f"{receipt['package']}=={version}", *receipt["args"],
        ]
    tool = (dist.read_text("INSTALLER") or "").strip() if dist is not None else ""
    if tool == "pip":
        return "pip", lambda version: [
            sys.executable, "-m", "pip", "install", "--upgrade", "--no-input",
            f"{PACKAGE}=={version}",
        ]
    raise CLIError(
        "update_unavailable",
        local_message("update_unknown_installer", tool or "unknown"),
        exit_code=2,
    )


# Receipt options that choose where packages come from; a reinstall would not
# carry them over, so such tools are left to `uv tool upgrade`.
UV_SOURCE_OPTIONS = {
    "index", "index-url", "extra-index-url", "find-links", "no-index", "prerelease",
    "index-strategy", "exclude-newer", "no-sources",
}


def uv_receipt() -> dict | None:
    """This tool's uv receipt: the other packages and Python to keep, and the
    tool and command folders. None when it is not this CLI's own tool; a
    "custom" entry when the tool was installed in a way a reinstall from the
    receipt would not repeat (packages from paths, URLs or Git, markers, or
    its own package index)."""
    prefix = Path(sys.prefix).resolve()
    try:
        import tomllib  # type: ignore[import-untyped,unused-ignore]  # Python 3.11+
    except ImportError:
        return {"custom": "python"}
    try:
        tool = tomllib.loads((prefix / "uv-receipt.toml").read_text(encoding="utf-8"))["tool"]
        requirements = tool["requirements"]
        if prefix.name != PACKAGE or requirements[0]["name"] != PACKAGE:
            return None
        if any(set(r) - {"name", "extras", "specifier"} for r in requirements) or (
            set(tool.get("options") or {}) & UV_SOURCE_OPTIONS
        ):
            return {"custom": "source"}

        def spec(r, specifier=True):
            extras = r.get("extras") or []
            return r["name"] + (f"[{','.join(extras)}]" if extras else "") + ((r.get("specifier") or "") if specifier else "")

        args = []
        for r in requirements[1:]:
            args += ["--with", spec(r)]
        if isinstance(tool.get("python"), str):
            args += ["--python", tool["python"]]
        bins = {
            str(Path(e["install-path"]).parent) for e in tool.get("entrypoints", []) if isinstance(e, dict) and e.get("install-path")
        }
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError):
        return None
    return {
        # The CLI itself, keeping the extras it was installed with.
        "package": spec(requirements[0], specifier=False),
        "args": args,
        "tool_dir": str(prefix.parent),
        "bin_dir": bins.pop() if len(bins) == 1 else None,
    }


def manifest(context) -> dict:
    compatibility = context.get("compatibility") if isinstance(context, dict) else None
    value = compatibility.get("cli") if isinstance(compatibility, dict) else None
    return value if isinstance(value, dict) else {}


def version(value):
    try:
        return Version(value)
    except (TypeError, InvalidVersion):
        return None


def versions(context, *, base: str | None = None):
    m = manifest(context)
    latest = version(m.get("latest_stable_cli_version"))
    if latest is not None and latest.is_prerelease and not release_policy.prereleases(base, m):
        latest = None
    return version(m.get("minimum_cli_version")), latest


# Child interpreters never import from the user's current directory.
SAFE = "import sys\nif not getattr(sys.flags, 'safe_path', False): del sys.path[0]\n"
PROBE = SAFE + "import importlib.metadata as m; print(m.version('flashdrive-cli'))"
STARTUP = SAFE + "from flashdrive_cli.main import main; raise SystemExit(main(['--version']))"
RERUN = SAFE + "from flashdrive_cli.main import main; sys.exit(main(sys.argv[1:]))"


@contextmanager
def environment_lock(prefix=None):
    """Serialize installers for one environment across profiles and processes.

    The lock is in the installed package directory, which is also writable for
    pip --user installs. It is retained, since unlinking permits a second lock.
    """
    environment = Path(prefix or str(metadata.distribution(PACKAGE).locate_file(""))).resolve()
    identity = hashlib.sha256(os.fsencode(environment)).hexdigest()[:24]
    path = environment / f".flashdrive-update-{identity}.lock"
    handle = None
    locked = False
    try:
        fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
        handle = os.fdopen(fd, "r+b")
        if sys.platform == "win32":
            import msvcrt

            if os.fstat(handle.fileno()).st_size == 0:
                handle.write(b"\0")
                handle.flush()
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        locked = True
    except OSError:
        if handle:
            handle.close()
        raise CLIError("update_busy", local_message("update_busy")) from None
    try:
        yield
    finally:
        if handle is not None:
            try:
                if locked and sys.platform == "win32":
                    import msvcrt

                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                elif locked:
                    import fcntl

                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            finally:
                handle.close()


def workdir(root: Path) -> Path:
    """A private directory for installer processes, away from the user's files."""
    path = root / "update"
    try:
        if path.is_symlink() or any(p.is_symlink() for p in path.parents):
            raise OSError
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError:
        raise CLIError("update_failed", local_message("update_no_workdir")) from None
    return path


def _installed_python_env():
    env = os.environ.copy()
    # Verify and run the installed package, without checkout paths taking precedence.
    env.pop("PYTHONPATH", None)
    return env


def installed_version(cwd, *, startup=False):
    try:
        done = subprocess.run(
            [sys.executable, "-c", STARTUP if startup else PROBE], cwd=cwd, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=60, env=_installed_python_env(),
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return version(done.stdout.strip()) if done.returncode == 0 else None


def run_installer(argv, *, cwd, env):
    """Stop the installer tree before releasing the lock on interruption."""
    process = subprocess.Popen(
        argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True, env=env,
        start_new_session=sys.platform != "win32",
    )
    try:
        stdout, stderr = process.communicate(timeout=INSTALL_SECONDS)
    except BaseException:
        if sys.platform == "win32":
            subprocess.run(
                ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                stdin=subprocess.DEVNULL, capture_output=True, timeout=30,
            )
            process.kill()
        else:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        process.communicate()
        raise
    return subprocess.CompletedProcess(argv, process.returncode, stdout, stderr)


def install(target, progress, root, *, base: str | None = None) -> dict:
    """Install a stable production release. Staging upgrades remain manual."""
    target = version(str(target)) if target is not None else None
    if target is None or target.local is not None:
        raise CLIError("update_unavailable", local_message("update_no_manifest"))
    if release_policy.staging():
        if not release_policy.staging_origin(base):
            raise CLIError("update_incompatible", local_message("update_origin_incompatible"))
        _, instruction = staging_instruction(target)
        raise CLIError("update_unavailable", instruction, exit_code=2,
                       details={"manual_update_required": True, "target_version": str(target)})
    if target.is_prerelease:
        raise CLIError("update_unavailable", local_message("update_no_manifest"))
    name, command = installer()
    cwd = workdir(root)
    argv = command(str(target))
    with environment_lock():
        before = installed_version(cwd)
        if before is None or before > target:
            raise CLIError("update_failed", local_message("update_version_conflict"))
        if before != target:
            progress(local_message("update_installing", target))
            try:
                with installation_environment(name, target, cwd) as env:
                    done = run_installer(argv, cwd=cwd, env=env)
            except subprocess.TimeoutExpired:
                raise CLIError(
                    "update_failed", local_message("update_timed_out", shell_command(argv))
                ) from None
            except OSError:
                raise CLIError("update_failed", local_message("update_failed", name)) from None
            for stream in (done.stdout, done.stderr):
                if stream:
                    sys.stderr.write(stream)
            if done.returncode != 0:
                raise CLIError(
                    "update_failed", local_message("update_failed", name),
                    details={"installer": name, "exit_code": done.returncode},
                )
        now = installed_version(cwd)
        if now != target or installed_version(cwd, startup=True) != target:
            raise CLIError(
                "update_failed", local_message("update_verification_failed", target),
                details={"installer": name, "target_version": str(target), "installed_version": str(now) if now else None},
            )
    return {
        "installer": name,
        "target_version": str(target),
        "new_version": str(now),
        "updated": before != target,
    }


@contextmanager
def installation_environment(name, target, cwd):
    env = {**_installed_python_env(), "PIP_NO_INPUT": "1"}
    if name == "uv":
        # The same tool and command folders, whatever this shell has set.
        receipt = uv_receipt() or {}
        env["UV_TOOL_DIR"] = receipt.get("tool_dir") or str(Path(sys.prefix).resolve().parent)
        if receipt.get("bin_dir"):
            env["UV_TOOL_BIN_DIR"] = receipt["bin_dir"]
        yield env
        return
    if name != "pipx":
        yield env
        return
    # Environment constraints are understood by both pipx backends and are not
    # persisted in pipx metadata as permanent upgrade arguments.
    with tempfile.TemporaryDirectory(prefix="release-", dir=cwd) as directory:
        constraint = Path(directory) / "constraints.txt"
        constraint.write_text(f"{PACKAGE}=={target}\n", encoding="utf-8")
        for key in ("PIP_CONSTRAINT", "UV_CONSTRAINT"):
            env[key] = " ".join(filter(None, (env.get(key), constraint.as_uri())))
        env["PIPX_HOME"] = str(Path(sys.prefix).resolve().parent.parent)
        yield env


def shell_command(argv) -> str:
    return subprocess.list2cmdline(argv) if os.name == "nt" else shlex.join(argv)


def target_of(minimum, latest):
    """The release to install: the newer of latest and minimum."""
    found = [v for v in (minimum, latest) if v is not None]
    return max(found) if found else None


def compatibility_error(context, target, *, allow_major=False, base: str | None = None):
    """Missing legacy metadata is trusted only within this package major."""
    m = manifest(context)
    if release_policy.staging() and not release_policy.staging_origin(base):
        return CLIError("update_incompatible", local_message("update_origin_incompatible"))
    for field in ("api_major", "server_api_major"):
        if field in m and (type(m[field]) is not int or m[field] != API_MAJOR):
            return CLIError("update_incompatible", local_message("update_api_incompatible"))
    if "channel" in m and m["channel"] != "stable":
        return CLIError("update_incompatible", local_message("update_channel_incompatible"))
    if target is None:
        return CLIError("update_unavailable", local_message("update_no_manifest"))
    if (target.is_prerelease and not release_policy.prereleases(base, m)) or target.local is not None:
        return CLIError("update_incompatible", local_message("update_channel_incompatible"))
    installed = Version(__version__)
    if target > installed and target.major != installed.major:
        if "api_major" not in m or "channel" not in m:
            return CLIError("update_incompatible", local_message("update_major_metadata"))
        if not allow_major:
            return CLIError("update_major_required", local_message("update_major_required", target))
    return None


def staging_instruction(target):
    """Locally constructed advice, never a command supplied by a manifest.

    A tool receipt can carry custom sources and settings. Leave those to its
    owner, and never replace a managed tool with a pip command.
    """
    name = None
    prior = ""
    try:
        name, _ = installer()
    except CLIError as error:
        prior = error.error["message"] + " "
    message = local_message("update_staging_manual", f"{PACKAGE}=={target}", _channel.PACKAGE_INDEX_URL)
    if name == "pip":
        command = [sys.executable, "-m", "pip", "install", "--upgrade", "--index-url",
                   _channel.PACKAGE_INDEX_URL, "--extra-index-url", "https://pypi.org/simple/", f"{PACKAGE}=={target}"]
        message += " " + local_message("update_manual_command", shell_command(command))
    return name, prior + message


def update_command(context, cwd, check=False, progress=print, *, allow_major=False, base: str | None = None):
    """``flashdrive update``: compare with the release manifest and upgrade."""
    minimum, latest = versions(context, base=base)
    installed = Version(__version__)
    target = target_of(minimum, latest)
    blocked = compatibility_error(context, target, allow_major=allow_major, base=base)
    result = {
        "installed_version": str(installed),
        "latest_stable_cli_version": str(latest) if latest else None,
        "minimum_cli_version": str(minimum) if minimum else None,
        "target_version": str(target) if target else None,
        "update_available": bool(target and installed < target),
        "update_allowed": blocked is None,
        "blocked_reason": blocked.error["code"] if blocked else None,
    }
    if blocked is None and release_policy.staging():
        if installed >= target:
            return {**result, "updated": False}
        name, instruction = staging_instruction(target)
        result.update(installer=name, update_allowed=False, blocked_reason="update_unavailable",
                      manual_update_required=True, instructions=instruction)
        if check:
            return result
        raise CLIError("update_unavailable", instruction, exit_code=2, details=result)
    if check:
        try:
            result["installer"] = installer()[0]
        except CLIError:
            result["installer"] = None
        return result
    if blocked:
        raise blocked
    if installed >= target:
        return {**result, "updated": False}
    return {**result, **install(target, progress, cwd, base=base)}


class Checker:
    """When to install automatically, at most once a day per kind of update."""

    def __init__(self, config: Config):
        self.path = config.root / "update-check.json"
        try:
            self.state = Config.read(self.path, {})
        except CLIError:
            self.state = {}
        if not isinstance(self.state, dict):
            self.state = {}

    @staticmethod
    def disabled() -> bool:
        return os.environ.get("FLASHDRIVE_NO_UPDATE_CHECK") == "1"

    def due(self, field="checked_at") -> bool:
        last = self.state.get(field)
        if not isinstance(last, (int, float)):
            return True
        elapsed = time.time() - last
        # A timestamp from the future (a corrected clock) counts as due.
        return not 0 <= elapsed < DAY

    def mark(self, field="checked_at"):
        self.state[field] = time.time()
        try:
            private_write(self.path, self.state)
        except (OSError, CLIError):
            pass

    def plan(self, context, required=False, *, base: str | None = None):
        """Only compatible, same-major exact releases install automatically."""
        if self.disabled() or release_policy.staging():
            return False, None
        minimum, latest = versions(context, base=base)
        installed = Version(__version__)
        target = target_of(minimum, latest)
        if compatibility_error(context, target, base=base):
            return False, None
        if required or (minimum is not None and installed < minimum):
            if not self.due("installed_at"):
                return False, None
            self.mark("installed_at")
            if target is not None and target <= installed:
                return False, None
            return True, target
        if os.environ.get("FLASHDRIVE_AUTO_UPDATE") != "1" or not self.due():
            return False, None
        self.mark()
        return (True, latest) if latest is not None and installed < latest else (False, None)


def refusal_context(error: CLIError) -> dict:
    """Release versions from a client_upgrade_required refusal's details."""
    details = error.error.get("details")
    details = details if isinstance(details, dict) else {}
    cli = {
        "minimum_cli_version": details.get("minimum_version"),
        "latest_stable_cli_version": details.get("latest_version"),
    }
    cli = {k: v for k, v in cli.items() if version(v) is not None}
    cli.update({k: details[k] for k in ("api_major", "channel") if k in details})
    return {"compatibility": {"cli": cli}}


def rerun(argv) -> int:
    """Runs the command again with the updated CLI, without another check. It
    keeps the current directory for relative paths but never imports from it."""
    env = {**_installed_python_env(), "FLASHDRIVE_NO_UPDATE_CHECK": "1"}
    try:
        code = subprocess.call([sys.executable, "-c", RERUN, *argv], env=env)
    except (OSError, TypeError):
        raise CLIError("update_rerun_failed", local_message("update_rerun_failed")) from None
    return 128 - code if code < 0 else code
