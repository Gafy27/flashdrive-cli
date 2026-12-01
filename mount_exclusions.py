"""Additive, machine-local directory exclusions for mounted drives."""

import json
from pathlib import Path

from .config import private_write
from .errors import usage

# These directory exclusions match the mount helper's rules.
BUILTIN_DIRS = (
    "node_modules", ".npm", ".pnpm-store", ".yarn/cache", ".yarn/unplugged",
    ".bun/install/cache", "bower_components", "__pycache__", ".venv", "venv",
    ".tox", ".nox", ".pytest_cache", ".mypy_cache", ".ruff_cache", "target",
    ".gradle", ".dart_tool", ".pub-cache", ".build",
    ".next", ".nuxt", ".svelte-kit", ".turbo", ".parcel-cache",
    ".vite", ".nyc_output",
)
# Fixed exclusions remain separate from the list above: these settings
# can neither name nor remove them.
ALWAYS_LOCAL = (".git (a folder or file, at any depth)", ".env (a file, in every folder)")
FILENAME = "mount-exclusions.json"


def always_local(path: str, directory: bool = False, temporaries: bool = True) -> bool:
    """The helper's fixed rule, with the same behaviour: a path with a
    component named .git (a folder or a file), or a file named .env, ASCII
    case-insensitively. A folder named .env and names like .env.local or
    .envrc do not match. ``temporaries=False`` leaves out the .env
    temporaries: the helper keeps new ones local, but one the drive already
    holds is an ordinary file (the service refuses only .git and .env)."""
    parts = [p for p in path.split("/") if p]
    if any(_ascii_lower(p) == ".git" for p in parts):
        return True
    return bool(parts) and not directory and (
        _ascii_lower(parts[-1]) == ".env" or (temporaries and env_temporary(parts[-1])))


ENV_TEMPORARIES = (".env~", ".env.tmp", ".env.swp", ".env.swx", ".env___jb_tmp___", ".env___jb_old___", "#.env#")


def env_temporary(name: str) -> bool:
    """The helper's exclusions::env_temporary: names editors and tools give
    a .env's new content or backup (and .!<digits>!.env from BSD sed -i)."""
    lower = _ascii_lower(name)
    if lower in ENV_TEMPORARIES:
        return True
    middle = lower[2:-5] if lower.startswith(".!") and lower.endswith("!.env") else ""
    return bool(middle) and all(c in "0123456789" for c in middle)


def _ascii_lower(name: str) -> str:
    return "".join(c.lower() if c.isascii() else c for c in name)
MAX_RULES = 128
MAX_BYTES = 65536


def directory(value):
    """Literal directory names or relative directory paths, at any depth."""
    if (not isinstance(value, str) or not value or len(value) > 512
            or any(not (c.isascii() and (c.isalnum() or c in "._-/")) for c in value)
            or any(p in {"", ".", "..", ".git"} for p in value.lower().split("/"))):
        raise usage("Use a relative directory name or path, without wildcards, '..', or .git.")
    return value.lower()


def read(root: Path):
    path = root / FILENAME
    if path.is_symlink() or any(p.is_symlink() for p in path.parents):
        raise usage("Mount exclusion settings must not use symbolic links.")
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
    except FileNotFoundError:
        return []
    try:
        value = json.loads(raw)
        if (len(raw) > MAX_BYTES or not isinstance(value, dict)
                or set(value) != {"schema", "additional_dirs"} or type(value["schema"]) is not int
                or value["schema"] != 1 or not isinstance(value["additional_dirs"], list)
                or len(value["additional_dirs"]) > MAX_RULES):
            raise ValueError()
        return sorted({directory(p) for p in value["additional_dirs"]} - set(BUILTIN_DIRS))
    except (ValueError, TypeError):
        raise usage("Mount exclusion settings are invalid; the original file is kept.") from None


def command(root: Path, action: str, values):
    added = set(read(root))
    if action == "list":
        if values:
            raise usage("mount-excludes list takes no directory names.")
    else:
        if not values:
            raise usage("Provide at least one directory name or relative directory path.")
        selected = {directory(p) for p in values}
        if action == "add":
            added.update(selected - set(BUILTIN_DIRS))
        elif action == "remove":
            if selected & set(BUILTIN_DIRS):
                raise usage("Built-in exclusions cannot be removed; remove only your own additions.")
            added.difference_update(selected)
        else:
            raise usage("Choose list, add, or remove.")
        if len(added) > MAX_RULES:
            raise usage("At most 128 additional mount exclusions are supported.")
        settings = {"schema": 1, "additional_dirs": sorted(added)}
        if len(json.dumps(settings, indent=2).encode()) + 1 > MAX_BYTES:
            raise usage("Mount exclusion settings exceed 64 KiB.")
        private_write(root / FILENAME, settings)
    return {"always_local": list(ALWAYS_LOCAL), "built_in": list(BUILTIN_DIRS), "added": sorted(added),
            "settings_file": str(root / FILENAME),
            "applies": "New mounts. Unmount and remount to apply changes. No local or remote files are deleted."}


def prepare(root: Path, state: Path):
    """Pin one policy per helper run; changing settings cannot race a write."""
    private_write(state / "local-exclusions.json", {"schema": 1, "additional_dirs": read(root)})
