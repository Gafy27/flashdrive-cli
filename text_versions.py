"""Text identity checks and explicit access to repository-only legacy merging."""

from __future__ import annotations

import importlib

from .errors import CLIError

MERGE_MAX_BYTES = 8 * 1024 * 1024
TEXT_FORMATS = frozenset({"txt", "md"})


def as_text(data: bytes) -> str | None:
    """Decode bounded UTF-8 text without NUL bytes."""
    if b"\0" in data or len(data) > MERGE_MAX_BYTES:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def mergeable(fmt: str | None) -> bool:
    return fmt in TEXT_FORMATS or fmt == "file"


def merge3(base: str, ours: str, theirs: str, *, filename: str = "") -> str | None:
    """Historical source checkouts may replay their legacy calculation tests.

    Released clients omit that implementation. Already-issued upload receipt
    reconciliation runs before this calculation is reached.
    """
    try:
        legacy = importlib.import_module(".merge3", __package__)
    except ModuleNotFoundError as error:
        if error.name != f"{__package__}.merge3":
            raise
        raise CLIError(
            "server_finalization_required",
            "This drive needs server-owned file merging. Local changes and recovery records are kept.",
        ) from None
    return legacy.merge3(base, ours, theirs, filename=filename)
