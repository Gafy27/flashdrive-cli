"""The public release manifest (GET /v1/releases), read without signing in.

The CLI never runs a command it receives here. It upgrades only its own
allowlisted package through updates.installer(); install text for a renamed or
moved package is shown for a person or agent to run.
"""

from ._messages import local_message

import json
import re
import time

import httpx
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from ._api import API_MAJOR
from . import release_policy
from ._version import __version__
from .api import sandbox_proxy
from .config import Config, private_write

PATH = "/v1/releases"
# The manifest only grows: v1 and any v1.N are read the same way, ignoring
# fields this CLI does not know.
SCHEMA = re.compile(r"flashdrive-releases\.v1(?:\.[0-9]+)?")
PACKAGE = "flashdrive-cli"
COMMAND = "flashdrive"
SECONDS = 3
MAX_BYTES = 65_536
DAY = 86_400
# A last good manifest older than this is no longer used or kept.
KEEP = 30 * DAY
TEXT_LIMIT = 500
NAME = r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}"
# Install text is relayed only in these exact forms, for a valid package name.
INSTALL = {
    "pipx": re.compile(rf"pipx install {NAME}"),
    "pip": re.compile(rf"python -m pip install --upgrade {NAME}"),
    "uv": re.compile(rf"uv tool install {NAME}"),
}


def text(value) -> str | None:
    """Printable text from the manifest: no control characters, bounded."""
    if not isinstance(value, str):
        return None
    clean = "".join(c for c in value if c.isprintable()).strip()
    return clean[:TEXT_LIMIT] or None


def version(value, prerelease=False):
    """A valid version; prereleases only where ``prerelease`` allows them."""
    try:
        found = Version(value)
    except (TypeError, InvalidVersion):
        return None
    return None if found.is_prerelease and not prerelease else found


def client():
    """No credentials, cookies or redirects; a sandbox's HTTPS proxy is used
    the way API calls use it."""
    return httpx.Client(follow_redirects=False, trust_env=False, timeout=SECONDS, **sandbox_proxy())


def fetch(base: str):
    """The manifest's cli section, or None on any failure. The body is capped
    and the whole request bounded, so commands are not held up."""
    deadline = time.monotonic() + SECONDS * 2
    try:
        with client() as http, http.stream(
            "GET",
            base + PATH,
            headers={
                "Accept": "application/json",
                # Uncompressed only, so the size cap applies to what is read.
                "Accept-Encoding": "identity",
                "User-Agent": f"flashdrive-cli/{__version__}",
                "Flashdrive-Client": f"flashdrive-cli/{__version__}",
            },
        ) as response:
            if response.status_code != 200 or response.headers.get(
                "content-encoding", "identity"
            ).lower() not in {"", "identity"}:
                return None
            data = b""
            # Encoded bodies were refused above, so these are the raw bytes.
            for block in response.iter_bytes():
                data += block
                if len(data) > MAX_BYTES or time.monotonic() > deadline:
                    return None
        value = json.loads(data)
        if not isinstance(value, dict) or not isinstance(value.get("schema"), str) or not SCHEMA.fullmatch(value["schema"]):
            return None
        cli = value.get("cli")
        if not isinstance(cli, dict):
            return None
        api = value.get("api")
        if isinstance(api, dict) and "major" in api:
            cli = {**cli, "server_api_major": api["major"]}
        return parse(cli, base=base)
    except Exception:
        # Any failure (network, URL, decoding, nesting) leaves commands alone.
        return None


def parse(cli: dict, *, base: str | None = None) -> dict | None:
    """Only the fields the CLI uses, validated; unknown fields are ignored.
    None when the section names no usable version and no other package."""
    found = cli.get("install")
    install: dict = found if isinstance(found, dict) else {}
    listed = cli.get("notices")
    raw: list = listed if isinstance(listed, list) else []
    minimum = version(cli.get("minimum_version"), prerelease=True)
    latest = version(cli.get("latest_version"), prerelease=release_policy.prereleases(base, cli))
    docs = text(cli.get("docs_url"))
    items = []
    for n in raw[:20]:
        if isinstance(n, dict) and text(n.get("id")) and text(n.get("message")):
            items.append({"id": text(n["id"]), "message": text(n["message"])})
    result = {
        "package": text(cli.get("package")),
        "command": text(cli.get("command")),
        "minimum_version": str(minimum) if minimum else None,
        "latest_version": str(latest) if latest else None,
        "install": {
            k: v
            for k in ("pipx", "pip", "uv")
            if (v := text(install.get(k)))
            and INSTALL[k].fullmatch(v)
            # The relayed command installs the package the manifest names.
            and canonicalize_name(v.rsplit(" ", 1)[-1])
            == canonicalize_name(text(cli.get("package")) or PACKAGE)
        },
        "docs_url": docs if docs and docs.startswith("https://") else None,
        "notices": items,
        **{key: cli[key] for key in ("api_major", "server_api_major", "channel") if key in cli},
    }
    if not minimum and not latest and not moved(result):
        return None
    return result


def moved(cli: dict) -> bool:
    """True when the service names another package or command for the CLI."""
    package = canonicalize_name(cli.get("package") or PACKAGE)
    return package != canonicalize_name(PACKAGE) or (cli.get("command") or COMMAND) != COMMAND


def context(cli: dict) -> dict:
    """The manifest in the shape updates.versions() reads."""
    return {
        "compatibility": {
            "cli": {
                "minimum_cli_version": cli.get("minimum_version"),
                "latest_stable_cli_version": cli.get("latest_version"),
                **{key: cli[key] for key in ("api_major", "server_api_major", "channel") if key in cli},
            }
        }
    }


def instructions(cli: dict) -> str:
    """How to install the moved CLI, as text; never executed."""
    install = cli.get("install") or {}
    steps = [v for v in (install.get("pipx"), install.get("uv"), install.get("pip")) if v]
    parts = [
        local_message(
            "cli_moved", cli.get("package") or PACKAGE, cli.get("command") or COMMAND
        )
    ]
    if steps:
        parts.append(local_message("cli_moved_install", " or ".join(steps)))
    if cli.get("docs_url"):
        parts.append(local_message("api_feature_docs", cli["docs_url"]))
    return " ".join(parts)


def notices(cli: dict, *, base: str | None = None) -> list[dict]:
    """Release notices, and an update notice an agent can act on."""
    # The service's own notice ids, so they match those sent after sign-in.
    items = [
        {"id": n["id"], "severity": "notice", "message": n["message"]}
        for n in cli.get("notices", [])
    ]
    if moved(cli):
        items.append({
            "id": "cli-moved-" + (cli.get("package") or PACKAGE),
            "severity": "upgrade",
            "message": instructions(cli),
        })
        return items
    installed = Version(__version__)
    minimum = version(cli.get("minimum_version"), prerelease=True)
    latest = version(cli.get("latest_version"), prerelease=release_policy.prereleases(base, cli))
    if minimum is not None and installed < minimum:
        items.append({
            "id": f"cli-minimum-{minimum}",
            "severity": "deprecation",
            "message": local_message("cli_below_minimum", installed, minimum),
        })
    elif latest is not None and installed < latest:
        items.append({
            "id": f"cli-upgrade-{latest}",
            "severity": "upgrade",
            "message": local_message("cli_release_available", latest, installed),
        })
    return items


class Cache:
    """The last good manifest per API origin. Fetched on first start and then
    at most once a day; a failed fetch keeps the last good one."""

    def __init__(self, config: Config):
        self.path = config.root / "releases.json"
        try:
            value = Config.read(self.path, {})
        except Exception:
            value = {}
        origins = value.get("origins") if isinstance(value, dict) else None
        self.origins: dict = origins if isinstance(origins, dict) else {}

    def entry(self, base: str) -> dict:
        found = self.origins.get(base)
        if not isinstance(found, dict):
            return {}
        at = found.get("fetched_at")
        # A manifest fetched for another API major (a CLI before this one wrote it) is no answer.
        if found.get("api_major") != API_MAJOR or not isinstance(at, (int, float)) or not 0 <= time.time() - at < KEEP:
            # Without its manifest the entry is due again at once, not after a day.
            dropped = {"cli", "fetched_at", "api_major"} | ({"attempted_at"} if found.get("api_major") != API_MAJOR else set())
            return {k: v for k, v in found.items() if k not in dropped}
        return found

    def due(self, base: str) -> bool:
        at = self.entry(base).get("attempted_at")
        # A timestamp from the future (a corrected clock) counts as due.
        return not isinstance(at, (int, float)) or not 0 <= time.time() - at < DAY

    def cli(self, base: str, refresh=False):
        """The cli section for this origin. Daily reads fall back to the last
        good section; ``refresh`` returns only a fresh one (or None)."""
        entry = self.entry(base)
        if not refresh and not self.due(base):
            cached = entry.get("cli")
            return parse(cached, base=base) if isinstance(cached, dict) else None
        found = fetch(base)
        entry = {**entry, "attempted_at": time.time(), "api_major": API_MAJOR}
        if found is not None:
            entry.update(cli=found, fetched_at=time.time(), api_major=API_MAJOR)
        self.origins[base] = entry
        now = time.time()
        self.origins = {
            k: v
            for k, v in self.origins.items()
            if isinstance(v, dict)
            and isinstance(v.get("attempted_at"), (int, float))
            and 0 <= now - v["attempted_at"] < KEEP
        }
        try:
            private_write(self.path, {"origins": self.origins})
        except Exception:
            pass
        if found is not None or refresh:
            return found
        cached = entry.get("cli")
        return parse(cached, base=base) if isinstance(cached, dict) else None
