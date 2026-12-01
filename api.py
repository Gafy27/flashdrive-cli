"""Bounded API calls and credential-isolated streaming transfers."""

from ._messages import QUOTA_CODES, local_message, throttle_line

import ipaddress
import math
import os
import re
import random
import ssl
import threading
import time
import uuid
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Callable
from urllib.parse import quote, urlsplit

import certifi
import httpx
from flashdrive import client_core

from ._version import __version__
from .config import origin
from .errors import TIMEOUT_EXIT, CLIError, catalogue_message, error_text, exit_status, usage
from .mount_watch import features, setting
from .notices import links, notices, response_notices


def response_fields(value, **fields):
    if not isinstance(value, dict) or any(
        name not in value or not isinstance(value[name], expected)
        for name, expected in fields.items()
    ):
        raise CLIError(
            "invalid_response",
            local_message("server_response_is_missing_required_fields_or_has"),
            kind="transport",
        )
    return value


def json_body(response):
    """The parsed JSON body, or None when there is none."""
    if not response.content:
        return None
    try:
        return response.json()
    except ValueError:
        return None


def _retry_after_seconds(value: str | None) -> float | None:
    """Read a usable Retry-After delay in seconds or HTTP-date form."""
    if not value:
        return None
    try:
        delay = float(value)
    except ValueError:
        try:
            date = parsedate_to_datetime(value)
            return max(0.0, (date - datetime.now(timezone.utc)).total_seconds())
        except (ValueError, TypeError, OverflowError):
            return None
    return delay if math.isfinite(delay) and delay >= 0 else None


def retired_message(code, details, headers) -> str:
    """Catalogue text for retired APIs and unsupported clients, with the
    replacement and documentation the service names."""
    parts = [catalogue_message(code) or local_message(code)]
    details = details if isinstance(details, dict) else {}
    if code == "client_upgrade_required":
        minimum = details.get("minimum_version")
        if isinstance(minimum, str) and minimum:
            parts.append(local_message("minimum_cli_version_is", minimum))
        parts.append(local_message("run_flashdrive_update"))
        return " ".join(parts)
    replacement = details.get("replacement")
    if isinstance(replacement, str) and replacement:
        parts.append(local_message("api_feature_replacement", replacement))
    link = next(
        (
            v
            for v in (details.get("docs_url"), details.get("docs"), details.get("link"))
            if isinstance(v, str) and v.startswith("https://")
        ),
        next(iter(links(headers.get("link", ""))), None),
    )
    if link:
        parts.append(local_message("api_feature_docs", link))
    # A retired API version is fixed by a newer client: say so.
    if code == "api_version_retired":
        parts.append(local_message("run_flashdrive_update"))
    return " ".join(parts)


def ident(value: str) -> str:
    try:
        return str(uuid.UUID(value))
    except (ValueError, TypeError, AttributeError):
        raise usage(local_message("expected_a_resource_uuid")) from None


def segment(value: str) -> str:
    return quote(value, safe="")


def remaining(deadline: float) -> float:
    value = deadline - time.monotonic()
    if value <= 0:
        raise CLIError(
            "timeout",
            local_message("operation_timed_out_accepted_server_work_continues"),
            exit_code=TIMEOUT_EXIT,
        )
    return value


def document_revision(value):
    """Keep an explicit caller token exact; reject non-revision header syntax."""
    try:
        return client_core.document_revision(value)
    except client_core.InvalidRevision:
        raise usage(local_message("expected_revision_must_be_a_document_revision")) from None


def file_revision(value):
    """The file commands use --revision for the same observed token."""
    try:
        return client_core.document_revision(value)
    except client_core.InvalidRevision:
        raise usage(local_message("file_revision_is_required")) from None


_UNSET = object()


def custom_ca_context() -> ssl.SSLContext | None:
    """Add explicitly configured CA files to the public roots."""
    files = [os.environ.get(name) for name in ("REQUESTS_CA_BUNDLE", "SSL_CERT_FILE")]
    if not any(files):
        return None
    context = ssl.create_default_context(cafile=certifi.where())
    for path in files:
        if path:
            context.load_verify_locations(cafile=path)
    return context


def sandbox_proxy(transport=None) -> dict:
    """Client settings for a sandbox's network proxy (HTTPS_PROXY), so a token
    the proxy adds reaches the API. Only https:// goes through it; NO_PROXY
    hosts and loopback stay direct, and an injected transport wins. Explicit
    CA files apply to both direct and proxied TLS connections.
    Other environment settings (netrc, plain HTTP_PROXY) stay ignored."""
    if transport is not None:
        return {}
    context = custom_ca_context()
    options: dict = {"verify": context} if context is not None else {}
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    if not proxy:
        return options
    skip = os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or ""
    hosts = [h.strip().lstrip(".") for h in skip.split(",") if h.strip()]
    if "*" in hosts:
        return options
    mounts: dict = {
        "https://": httpx.HTTPTransport(proxy=proxy, verify=context or True, trust_env=False)
    }
    for host in ["localhost", "127.0.0.1", "::1", *hosts]:
        host = host.removeprefix("*.")
        # CIDR ranges, port-only and URL-like entries are not matched.
        if not host or not host.isprintable() or any(c in host for c in "/@#?\\ "):
            continue
        try:
            address = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            address = None
        if address is not None:
            key = f"all://[{address}]" if address.version == 6 else f"all://{address}"
        elif host.startswith(":"):
            continue
        else:
            key = f"all://{host}" if host.startswith("[") else f"all://*{host}"
        try:
            httpx.URL(key)  # an entry httpx cannot match would fail every request
        except httpx.InvalidURL:
            continue
        mounts[key] = None
    options["mounts"] = mounts
    return options


class API:
    def __init__(
        self, base: str, token: str, kind: str, *, transport=None, source: str = "cli"
    ):
        self.base, self.kind = origin(base), kind
        self.sandbox_key = kind == "key" and token.startswith("ws_sbx_")
        self.headers = {
            "Authorization": "Bearer " + token,
            "User-Agent": f"flashdrive-cli/{__version__}",
            # Every v2 request names its client; a version below the minimum is refused with 426.
            "Flashdrive-Client": f"flashdrive-cli/{__version__}",
            # What the writes are for (cli, or mount for a mounted folder): the document's `source`.
            "Flashdrive-Source": source,
            "Flashdrive-Write-Protocol": "server-v1",
            "Accept-Encoding": "identity",
        }
        self.http = httpx.Client(
            follow_redirects=False,
            transport=transport,
            trust_env=False,
            **sandbox_proxy(transport),
        )
        self.context: dict = {}
        self._server_finalization: dict[str, bool] = {}
        self._packed_uploads: dict[str, dict] = {}
        self._server_sources: dict[tuple[str, str, str], str] = {}
        self._status_wait: int | None = None
        self._status_retried = False
        self.notices: list[dict] = []
        self._notice_lock = threading.Lock()

    def server_finalization(self, drive: str, *, deadline: float | None = None) -> bool:
        """Whether this drive advertises server-owned upload outcomes."""
        if not self._server_finalization.get(drive):
            timing = {} if deadline is None else {"deadline": deadline}
            value = self.request("GET", f"/v1/drives/{drive}/uploads/capabilities", **timing)[0]
            if not isinstance(value, dict):
                raise CLIError("invalid_response", "The upload capabilities response is invalid")
            self._server_finalization[drive] = value.get("server_finalization") == "server-v1"
            pack = value.get("packed_upload")
            if isinstance(pack, dict):
                self._packed_uploads[drive] = pack
        return self._server_finalization[drive]

    def packed_upload(self, drive: str, *, deadline: float | None = None) -> dict | None:
        return self._packed_uploads.get(drive) if self.server_finalization(drive, deadline=deadline) else None

    def register_server_source(self, drive: str, document: str, revision: str, source: dict) -> None:
        """Keep an authorized upload snapshot address for pinned file reads."""
        path = source.get("url")
        expected = rf"/v1/drives/{re.escape(drive)}/uploads/[0-9a-f-]{{36}}/result/(original|recovery|submitted)"
        if isinstance(path, str) and re.fullmatch(expected, path):
            self._server_sources[(drive, document, revision)] = path

    def status_wait(self, deadline: float) -> int:
        """Seconds a status read may ask the service to hold it (``?wait=N``)
        until something changes: what /v1/capabilities advertises for
        "status.wait", 0 when it is not advertised. Within a third of the time
        left, less a second, so the read and its retries all fit. Read once
        per client; a read lost to the network or the deadline is asked again
        once, on a later call."""
        if self._status_wait is None:
            try:
                found = self.request(
                    "GET", "/v1/capabilities",
                    deadline=min(time.monotonic() + 5, deadline), attempts=1,
                )[0]
                conf = features(found if isinstance(found, dict) else {}).get("status.wait")
                # Each request is bounded at 60 s, with room to answer.
                self._status_wait = 0 if conf is None else setting(conf, "max_seconds", 25, 50)
            except Exception as error:
                answered = isinstance(error, CLIError) and error.error.get("status") is not None
                if not answered and not self._status_retried:
                    self._status_retried = True
                    return 0
                self._status_wait = 0
        return max(0, min(self._status_wait, int((deadline - time.monotonic()) / 3) - 1))

    def add_notices(self, items):
        with self._notice_lock:
            known = {n["id"] for n in self.notices}
            for item in items:
                if item["id"] not in known:
                    known.add(item["id"])
                    self.notices.append(item)

    def close(self):
        self.http.close()

    def discover(self, enforce=True):
        """Identity and compatibility. ``enforce=False`` keeps the context of a
        CLI below the minimum version, for ``flashdrive update``."""
        self.context = self.request(
            "GET", "/v1/sdk/context" if self.kind == "key" else "/v1/me"
        )[0]
        if self.kind == "key":
            response_fields(self.context, workspace_id=str)
        compatibility = self.context.get("compatibility")
        try:
            self.add_notices(
                notices(compatibility.get("cli") if isinstance(compatibility, dict) else None)
            )
        except CLIError:
            if enforce:
                raise
            return self.context
        if self.kind == "session" and not self.context.get("provisioned"):
            raise CLIError(
                "account_setup_required",
                local_message("complete_account_setup_in_the_console_first"),
            )
        return self.context

    def human(self):
        if self.kind != "session":
            raise CLIError(
                "human_session_required",
                local_message("sign_in_with_a_user_session_to_run"),
            )

    def request(
        self,
        method: str,
        path: str,
        body=None,
        *,
        params=None,
        headers=None,
        key: str | None = None,
        deadline: float | None = None,
        file: Path | None = None,
        content: bytes | None = None,
        external=False,
        raw=False,
        raw_status=False,
        attempts: int = 3,
        idempotent=False,
        timeout: float = 60,
        progress: Callable[[], None] | None = None,
    ):
        """``idempotent`` marks a request without a key as safe to repeat, and
        ``attempts`` bounds its retries; defaults keep the original behavior.
        ``timeout`` caps each wait (a held long-poll needs more than 60 s)."""
        deadline = deadline if deadline is not None else time.monotonic() + timeout
        if external:
            p = urlsplit(path)
            forbidden = {"authorization", "cookie", "host", "idempotency-key"}
            if (
                p.scheme != "https"
                or not p.hostname
                or p.username
                or p.password
                or p.fragment
                or any(k.lower() in forbidden for k in headers or {})
            ):
                raise CLIError(
                    "invalid_transfer", local_message("unsafe_transfer_destination")
                )
            url, merged = path, dict(headers or {})
        else:
            pinned = (headers or {}).get("If-Match") or (headers or {}).get("if-match")
            match = re.fullmatch(r"/v1/drives/([0-9a-f-]{36})/documents/([0-9a-f-]{36})/source", path)
            if method in {"GET", "HEAD"} and match and isinstance(pinned, str):
                path = self._server_sources.get((match[1], match[2], pinned.strip('"')), path)
            if not path.startswith("/v1/") or "?" in path or "#" in path:
                raise usage(local_message("invalid_api_path"))
            url, merged = self.base + path, {**self.headers, **(headers or {})}
            if key:
                merged["Idempotency-Key"] = key
        safe = method == "GET" or bool(key) or external or idempotent
        for attempt in range(attempts):
            try:

                def chunks():
                    assert file is not None
                    with file.open("rb") as stream:
                        while True:
                            remaining(deadline)
                            data = stream.read(65536)
                            if not data:
                                return
                            yield data
                            if progress is not None:
                                progress()

                # Construct directly, so response cookies can never leak across requests.
                request = httpx.Request(
                    method,
                    url,
                    params=params,
                    headers=merged,
                    content=chunks() if file else content,
                    json=body if file is None and content is None else None,
                    extensions={
                        "timeout": dict.fromkeys(
                            ["connect", "read", "write", "pool"],
                            min(timeout, remaining(deadline)),
                        )
                    },
                )
                if progress is not None:
                    progress()
                response = self.http.send(request, follow_redirects=False)
                remaining(deadline)
                if progress is not None:
                    progress()
            except httpx.TransportError:
                if attempt == attempts - 1 or not safe:
                    raise CLIError(
                        "transport_error",
                        local_message("network_request_failed"),
                        kind="transport",
                    ) from None
                time.sleep(min(0.25 * 2**attempt, 30, remaining(deadline)))
                continue
            if raw and response.is_success:
                if not external:
                    self.add_notices(response_notices(response.headers, None))
                if raw_status:
                    return response.content, dict(response.headers), response.status_code
                return response.content, dict(response.headers)
            parsed = None if external else json_body(response)
            if not external:
                self.add_notices(response_notices(response.headers, parsed))
            # Retired APIs and unsupported clients keep their meaning without a JSON body.
            if parsed is None and not external and response.status_code in {410, 426}:
                code = "api_version_retired" if response.status_code == 410 else "client_upgrade_required"
                raise CLIError(
                    code,
                    retired_message(code, None, response.headers),
                    status=response.status_code,
                    kind="api",
                    request_id=response.headers.get("x-request-id"),
                    exit_code=exit_status(code, response.status_code),
                )
            try:
                if parsed is None and response.content and not external:
                    raise ValueError
                data = parsed if parsed is not None else {}
            except ValueError:
                raise CLIError(
                    "invalid_response",
                    local_message("server_returned_a_non_json_response"),
                    kind="transport",
                    status=response.status_code,
                ) from None
            if not isinstance(data, dict):
                raise CLIError(
                    "invalid_response",
                    local_message("server_returned_an_invalid_response"),
                    kind="transport",
                )
            existing = (
                external and method == "PUT" and response.status_code == 412
                and request.headers.get("if-none-match") == "*"
            )
            # Completion verifies the existing object before accepting a retry.
            if response.is_success or existing:
                return data, dict(response.headers)
            error = data.get("error", {})
            if not isinstance(error, dict):
                error = {}
            code = error_text(error.get("code")) or ("transfer_failed" if external else "request_failed")
            retry_after = _retry_after_seconds(response.headers.get("retry-after"))
            if (
                safe
                and attempt < attempts - 1
                and (
                    response.status_code in {429, 502, 503, 504}
                    or code == "request_in_progress"
                )
            ):
                delay = retry_after if retry_after is not None else min(0.25 * 2**attempt, 30)
                if not (response.status_code == 429 and delay >= remaining(deadline)):
                    # Retry-After is a floor; up to half again (at most 1 s)
                    # spreads the replays of clients refused together.
                    delay += random.uniform(0, min(1.0, delay / 2))
                    time.sleep(min(delay, remaining(deadline)))
                    continue
                # Waiting would outlast the deadline: report the throttle instead.
            message = error_text(error.get("message")) or local_message("api_request_failed")
            request_id = error_text(error.get("request_id")) or response.headers.get("x-request-id")
            if response.status_code == 429 and not external and code not in QUOTA_CODES:
                # Every rate throttle reads the same, whichever limit it was.
                details = error.get("details") if isinstance(error.get("details"), dict) else {}
                try:
                    message = throttle_line(retry_after or details.get("retry_after_seconds"))
                except (OverflowError, OSError, ValueError):
                    # The service can report a wait outside the platform's clock range.
                    message = throttle_line()
            if code in {"api_version_retired", "client_upgrade_required"} and not external:
                message = retired_message(code, error.get("details"), response.headers)
            elif error.get("type") == "upgrade" and not external:
                # An upgrade error with a code newer than this CLI: say what to do.
                message = f"{message} {local_message('run_flashdrive_update')}"
            raise CLIError(
                code,
                message,
                kind="api" if not external else "transport",
                status=response.status_code,
                request_id=request_id,
                details=error.get("details"),
                # An object store's reply is not the API's: transfers keep the plain failure.
                exit_code=1 if external else exit_status(code, response.status_code, error.get("type")),
            )
        raise AssertionError("unreachable")

    def pages(self, path: str, params=None, *, all_pages=False):
        params = dict(params or {})
        result = None
        seen = set()
        while True:
            page, _ = self.request("GET", path, params=params)
            response_fields(page, data=list)
            if any(
                not isinstance(row, dict) or not isinstance(row.get("id"), str)
                for row in page["data"]
            ) or (
                page.get("next_cursor") is not None
                and not isinstance(page["next_cursor"], str)
            ):
                raise CLIError(
                    "invalid_response",
                    local_message("server_returned_invalid_pagination_data"),
                    kind="transport",
                )
            if result is None:
                result = page
            else:
                result["data"].extend(page["data"])
                result["next_cursor"] = page.get("next_cursor")
            cursor = page.get("next_cursor")
            if not all_pages or not cursor:
                return result
            if cursor in seen:
                raise CLIError(
                    "invalid_response",
                    local_message("repeated_pagination_cursor"),
                    kind="transport",
                )
            seen.add(cursor)
            params["cursor"] = cursor

    def document_mutation(self, method, path, body=None, *, expected_revision=None, body_from_snapshot=None, key=None):
        """Execute the public SDK's shared handler with this CLI's transport."""
        flow = client_core.conditional_document_mutation(
            method, path, body, operation=key or str(uuid.uuid4()),
            expected_revision=expected_revision, body_from_snapshot=body_from_snapshot,
        )
        value = None
        try:
            while True:
                action = flow.send(value)
                value = self.request(
                    action.method, action.path, action.body,
                    headers=action.headers,
                    key=(action.headers or {}).get("Idempotency-Key"),
                )
        except StopIteration as done:
            return done.value[0]
        except client_core.InvalidRevision:
            raise usage(local_message("expected_revision_must_be_a_document_revision")) from None
        except client_core.InvalidValidator:
            raise CLIError(
                "invalid_response",
                local_message("resource_is_missing_its_concurrency_etag"),
                kind="transport",
            ) from None
        finally:
            flow.close()

    def mutate(self, method, path, body=None, *, versioned=False, etag=_UNSET, key=None, params=None):
        headers = {}
        if versioned and etag is _UNSET:
            current, read_headers = self.request("GET", path)
            etag = read_headers.get("etag")
        if versioned or etag is not _UNSET:
            if not isinstance(etag, str) or len(etag) < 3 or etag[0] != '"' or etag[-1] != '"' or not etag[1:-1].isascii() or not etag[1:-1].isdigit():
                raise CLIError(
                    "invalid_response",
                    local_message("resource_is_missing_its_concurrency_etag"),
                    kind="transport",
                )
            headers["If-Match"] = etag
        return self.request(
            method, path, body, key=key or str(uuid.uuid4()), headers=headers, params=params
        )[0]
