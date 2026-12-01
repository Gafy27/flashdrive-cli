"""Compatibility, release and deprecation notices, with an independent CLI version."""

from ._api import API_MAJOR
from ._messages import local_message

import re
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

from packaging.version import InvalidVersion, Version

from ._version import __version__
from .errors import CLIError


def notices(metadata) -> list[dict]:
    if not isinstance(metadata, dict):
        return []
    major = metadata.get("api_major")
    if type(major) is int and major != API_MAJOR:
        raise CLIError(
            "unsupported_api_major",
            local_message("this_server_requires_a_different_cli_api_major"),
            kind="compatibility",
        )
    installed = Version(__version__)

    def version(field):
        try:
            return Version(metadata[field])
        except (KeyError, TypeError, InvalidVersion):
            return None

    minimum, latest = (
        version("minimum_cli_version"),
        version("latest_stable_cli_version"),
    )
    if minimum is not None and installed < minimum:
        raise CLIError(
            "unsupported_cli_version",
            local_message("upgrade_flashdrive_cli_to_at_least_0", minimum),
            kind="compatibility",
        )
    raw = metadata.get("notices", [])
    items = (
        [
            v
            for v in raw
            if isinstance(v, dict)
            and isinstance(v.get("id"), str)
            and isinstance(v.get("message"), str)
        ]
        if isinstance(raw, list)
        else []
    )
    if latest and not latest.is_prerelease and installed < latest:
        items.append(
            {
                "id": f"cli-upgrade-{latest}",
                "severity": "upgrade",
                "message": local_message("cli_upgrade_available", latest),
            }
        )
    return list({v["id"]: v for v in items}.values())


def links(value: str) -> list[str]:
    """Targets of rel="deprecation" entries in a Link header."""
    found = []
    for target, params in re.findall(r"<([^>]*)>\s*((?:;[^,]*)?)", value or ""):
        for param in params.split(";"):
            name, _, rel = param.partition("=")
            if name.strip().lower() == "rel" and "deprecation" in rel.strip().strip('"').lower().split():
                found.append(target)
    return found


def sunset_date(value) -> str | None:
    """An ISO date from an HTTP-date or an ISO timestamp."""
    if not isinstance(value, str) or not value:
        return None
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        try:
            when = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    try:
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        return when.astimezone(timezone.utc).date().isoformat()
    except (OverflowError, ValueError):
        return None


def deprecation_message(replacement, sunset, link, message=None):
    parts = [message or local_message("api_feature_deprecated")]
    if sunset:
        parts.append(local_message("api_feature_sunset", sunset))
    if replacement and str(replacement) not in parts[0]:
        parts.append(local_message("api_feature_replacement", replacement))
    if link:
        parts.append(local_message("api_feature_docs", link))
    return " ".join(parts)


def client_notice(value: str) -> list[dict]:
    """Flashdrive-Client-Notice: upgrade; latest=V or deprecation; minimum=V."""
    if not isinstance(value, str) or not value.strip():
        return []
    kind, *params = [p.strip() for p in value.split(";")]
    kind = kind.lower()
    fields = {k.strip().lower(): x.strip() for k, x in (p.split("=", 1) for p in params if "=" in p)}
    installed = Version(__version__)
    try:
        if kind == "upgrade":
            latest = Version(fields["latest"].strip('"'))
            if latest.is_prerelease or installed >= latest:
                return []
            return [{
                "id": f"cli-upgrade-{latest}",
                "severity": "upgrade",
                "message": local_message("cli_upgrade_available", latest),
            }]
        if kind == "deprecation":
            minimum = Version(fields["minimum"].strip('"'))
            if installed >= minimum:
                return []
            return [{
                "id": f"cli-deprecation-{minimum}",
                "severity": "deprecation",
                "message": local_message("cli_version_deprecated", installed, minimum),
            }]
    except (KeyError, InvalidVersion):
        return []
    return []


def response_notices(headers, data) -> list[dict]:
    """Deprecation and client notices from one response's headers and body."""
    headers = {k.lower(): v for k, v in (headers or {}).items()}
    link = next(iter(links(headers.get("link", ""))), None)
    sunset = sunset_date(headers.get("sunset"))
    items = client_notice(headers.get("flashdrive-client-notice", ""))
    # The service lists deprecations in a top-level `deprecations` array;
    # `warnings` entries with code "deprecated" are read too.
    entries = []
    for field in ("deprecations", "warnings"):
        values = data.get(field) if isinstance(data, dict) else None
        entries += [
            w for w in (values if isinstance(values, list) else [])
            if isinstance(w, dict) and w.get("code") == "deprecated"
        ]
    seen = set()
    for w in entries:
        text = lambda name: w.get(name) if isinstance(w.get(name), str) and w.get(name) else None  # noqa: E731
        replacement, message = text("replacement"), text("message")
        docs = text("docs_url")
        docs = docs if docs and docs.startswith("https://") else link
        when = sunset_date(w.get("sunset_at")) or sunset
        key = text("id") or replacement or message or docs or "api"
        # The same item may appear in both lists, with or without an id.
        content = (message, replacement, docs)
        if key in seen or (any(content) and content in seen):
            continue
        seen.add(key)
        if any(content):
            seen.add(content)
        items.append({
            "id": "deprecated:" + key,
            "severity": "deprecation",
            "message": deprecation_message(replacement, when, docs, message),
            "replacement": replacement,
            "sunset_at": when,
            "link": docs,
        })
    if not entries and headers.get("deprecation"):
        items.append({
            "id": "deprecated:" + (link or headers["deprecation"]),
            "severity": "deprecation",
            "message": deprecation_message(None, sunset, link),
            "replacement": None,
            "sunset_at": sunset,
            "link": link,
        })
    return items


DAY = 86_400


def due(notices, shown: dict, now=None) -> list[dict]:
    """Notices not displayed in the last day; updates shown in place."""
    now = time.time() if now is None else now
    result = []
    for notice in notices:
        last = shown.get(notice["id"])
        # A timestamp from the future (a corrected clock) counts as due.
        if isinstance(last, (int, float)) and 0 <= now - last < DAY:
            continue
        shown[notice["id"]] = now
        result.append(notice)
    for key in [k for k, v in shown.items() if not isinstance(v, (int, float)) or not 0 <= now - v < 30 * DAY]:
        shown.pop(key, None)
    return result
