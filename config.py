"""Private local configuration; credentials never enter config display output."""

from ._messages import local_message
from flashdrive._environment import connection_environment

import json
import os
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ._channel import CONFIG_DIR_NAME, DEFAULT_BASE_URL
from .errors import NOT_SIGNED_IN_EXIT, CLIError, usage

FIELDS = {"base_url", "workspace", "drive", "organization"}


def origin(value: str) -> str:
    if not isinstance(value, str):
        raise usage(local_message("api_url_must_be_a_string"))
    p = urlsplit(value)
    if (
        not p.hostname
        or p.username
        or p.password
        or p.query
        or p.fragment
        or p.path not in {"", "/"}
        or (
            p.scheme != "https"
            and not (
                p.scheme == "http" and p.hostname in {"localhost", "127.0.0.1", "::1"}
            )
        )
    ):
        raise usage(local_message("api_url_must_be_an_https_origin_http"))
    return value.rstrip("/")


def fsync_dir(path: Path) -> None:
    """Make the directory's entries durable: a file created, renamed or
    removed in it survives a crash only after this."""
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def private_write(path: Path, value: Any) -> None:
    if path.is_symlink() or any(p.is_symlink() for p in path.parents):
        raise usage(
            local_message("configuration_recovery_paths_must_not_contain_symlinks")
        )
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".write-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, indent=2)
            stream.write("\n")
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


@contextmanager
def recovery_lock(path: Path):
    """Serialize a journal and its remote writes across command processes."""
    if path.is_symlink() or any(p.is_symlink() for p in path.parents):
        raise usage(local_message("configuration_recovery_paths_must_not_contain_symlinks"))
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "r+b") as stream:
        try:
            if os.name == "nt":
                import msvcrt

                if os.fstat(fd).st_size == 0:
                    stream.write(b"\0")
                    stream.flush()
                stream.seek(0)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise usage("Another command is using this recovery journal.") from None
        # Closing the descriptor releases the lock, including after a crash.
        yield


def config_root() -> Path:
    """The CLI's configuration folder, shared by every profile."""
    return Path(
        os.environ.get(
            "FLASHDRIVE_CONFIG_DIR", str(Path.home() / ".config" / CONFIG_DIR_NAME)
        )
    )


class Config:
    def __init__(self, profile: str | None = None):
        self.root = config_root()
        self.path = self.root / "config.json"
        self.data = self.read(self.path, {"active": "default", "profiles": {}})
        self.profile = (
            profile
            or os.environ.get("FLASHDRIVE_PROFILE")
            or self.data.get("active", "default")
        )
        if (
            not isinstance(self.profile, str)
            or not self.profile
            or len(self.profile) > 120
        ):
            raise usage(local_message("invalid_profile_name"))
        profiles = self.data.get("profiles", {})
        if not isinstance(profiles, dict):
            raise usage(local_message("configuration_profiles_must_be_an_object"))
        settings = profiles.get(self.profile, {})
        if not isinstance(settings, dict) or any(
            not isinstance(value, str)
            for key, value in settings.items()
            if key in FIELDS
        ):
            raise usage(local_message("profile_settings_must_contain_string_values"))
        self.settings = dict(settings)

    @staticmethod
    def read(path: Path, default: Any) -> Any:
        if path.is_symlink() or any(p.is_symlink() for p in path.parents):
            raise usage(
                local_message("configuration_recovery_paths_must_not_contain_symlinks")
            )
        if not path.exists():
            return default
        if os.name != "nt" and stat.S_IMODE(path.stat().st_mode) & 0o077:
            raise usage(
                local_message("private_configuration_recovery_file_must_have_mode_0600")
            )
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(value, dict):
                raise ValueError()
            return value
        except (ValueError, OSError):
            raise usage(
                local_message("cannot_read_private_configuration_recovery_file")
            ) from None

    def save(self) -> None:
        self.data.setdefault("profiles", {})[self.profile] = self.settings
        private_write(self.path, self.data)

    def environment(self, base_url=None):
        try:
            return connection_environment(explicit_base=base_url is not None, session=True)
        except ValueError as error:
            raise usage(str(error)) from None

    def get(self, name: str, explicit: Any = None) -> Any:
        if name == "base_url":
            _, _, base = self.environment(explicit)
            return explicit if explicit is not None else base or self.settings.get(name, DEFAULT_BASE_URL)
        return (
            explicit
            if explicit is not None
            else os.environ.get(
                "FLASHDRIVE_" + name.upper(),
                self.settings.get(
                    name, DEFAULT_BASE_URL if name == "base_url" else None
                ),
            )
        )

    def browser_origin(self) -> str | None:
        saved = self.read(self.root / "credentials.json", {}).get(self.profile, {})
        return (
            saved.get("origin")
            if isinstance(saved, dict) and saved.get("kind") == "browser"
            else None
        )

    def credentials(self, *, base_url=None) -> tuple[str, str]:
        key, token, _ = self.environment(base_url)
        if key and token:
            raise usage(local_message("set_only_one_of_flashdrive_api_key_and"))
        if key or token:
            return ("key", key) if key else ("session", token or "")
        saved = self.read(self.root / "credentials.json", {}).get(self.profile, {})
        if isinstance(saved, dict) and saved.get("kind") == "browser":
            base = origin(self.get("base_url"))
            if saved.get("origin") != base:
                raise usage(
                    local_message("saved_credential_belongs_to_a_different_api_origin")
                )
            from .browser_login import browser_token

            return "session", browser_token(self, base)
        if not isinstance(saved, dict) or (
            saved
            and (
                not isinstance(saved.get("kind"), str)
                or saved.get("kind") not in {"key", "session"}
                or not isinstance(saved.get("token"), str)
                or not saved["token"]
                or any(c.isspace() for c in saved["token"])
                or not isinstance(saved.get("origin"), str)
            )
        ):
            raise usage(local_message("invalid_saved_credential_record_log_in_again"))
        if not saved.get("token") or saved.get("origin") != origin(
            self.get("base_url") or ""
        ):
            raise CLIError(
                "login_required",
                local_message("log_in_or_provide_credentials_for_this_api"),
                exit_code=NOT_SIGNED_IN_EXIT,
            )
        return saved["kind"], saved["token"]

    def credential(
        self, kind: str | None, token: str | None, base: str | None = None
    ) -> None:
        path = self.root / "credentials.json"
        data = self.read(path, {})
        if kind == "browser":
            data[self.profile] = {"kind": "browser", "origin": base}
        elif token:
            data[self.profile] = {"kind": kind, "token": token, "origin": base}
        else:
            data.pop(self.profile, None)
        private_write(path, data)
