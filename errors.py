"""Preserve API envelopes; keep local failures distinct."""

from ._messages import local_message
from flashdrive._diagnostics import human_error_message

import json
from importlib import resources
from typing import Any

from ._exit_codes import TYPE_EXITS


def load_catalogue() -> dict:
    """The bundled public error catalogue; empty if it cannot be read."""
    try:
        text = (
            resources.files(__package__)
            .joinpath("error-catalogue.json")
            .read_text(encoding="utf-8")
        )
        value = json.loads(text)
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


CATALOGUE = load_catalogue()


def catalogue_message(code: str) -> str | None:
    entry = CATALOGUE.get(code)
    if isinstance(entry, dict) and isinstance(entry.get("message"), str):
        return entry["message"]
    return None


# The error type of a failure from its HTTP status alone: an answer with no
# type and a code this CLI does not know.
_STATUS_TYPES = {
    400: "invalid", 401: "auth", 402: "payment_required", 403: "permission",
    404: "not_found", 408: "unavailable", 409: "conflict", 412: "precondition",
    413: "too_large", 426: "upgrade", 410: "upgrade", 428: "precondition",
    429: "rate_limit", 500: "unavailable", 502: "unavailable", 503: "unavailable",
    504: "unavailable",
}


# Statuses that are not an API error type. 12: waiting for accepted server work
# ran out of time (the work continues; check it, do not repeat it). 3 is only
# "not signed in".
TIMEOUT_EXIT = 12
NOT_SIGNED_IN_EXIT = TYPE_EXITS["auth"]


def exit_status(code: str, status: int | None = None, error_type: Any = None) -> int:
    """The process exit status for an API failure: the registry's for the code,
    else its type's (the service's own, else the HTTP status's), else 1. A code
    or type newer than this CLI still exits by its type."""
    entry = CATALOGUE.get(code)
    if isinstance(entry, dict) and isinstance(entry.get("cli_exit"), int):
        return entry["cli_exit"]
    kind = error_type if isinstance(error_type, str) and error_type in TYPE_EXITS else None
    kind = kind or _STATUS_TYPES.get(status or 0)
    return TYPE_EXITS.get(kind, 1) if kind else 1


class CLIError(Exception):
    def __init__(
        self,
        code: str,
        message: str,
        *,
        kind: str = "local",
        exit_code: int | None = None,
        status: int | None = None,
        request_id: str | None = None,
        details: Any = None,
    ):
        super().__init__(message)
        # A code in the registry exits by its type, whoever raised it; any other local failure exits 1.
        entry = CATALOGUE.get(code)
        if exit_code is None:
            exit_code = entry["cli_exit"] if isinstance(entry, dict) and isinstance(entry.get("cli_exit"), int) else 1
        self.exit_code = exit_code
        self.error = {
            "kind": kind,
            "code": code,
            "message": message,
            "status": status,
            "request_id": request_id,
            "details": details,
        }

    def __str__(self) -> str:
        return human_error_message(self.error["code"], self.error["message"])


def usage(message: str) -> CLIError:
    return CLIError("invalid_argument", message, exit_code=2)


def error_text(value: object) -> str | None:
    """Keep nonblank wire error text and reject all other types."""
    return value if isinstance(value, str) and value.strip() else None


def processing(value: dict) -> CLIError:
    code = (
        error_text(value.get("error_code"))
        or error_text(value.get("processing_error_code"))
        or "processing_failed"
    )
    message = (
        error_text(value.get("error_message"))
        or error_text(value.get("processing_error_message"))
        or local_message("processing_failed")
    )
    return CLIError(code, message, kind="processing", exit_code=1)
