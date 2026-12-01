"""Validate server-owned upload outcomes without inferring a later file version."""

from __future__ import annotations

import math
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Literal, NoReturn, overload
from uuid import UUID

WRITE_PROTOCOL_HEADER = "Flashdrive-Write-Protocol"
WRITE_PROTOCOL = "server-v1"
FINALIZATION_VERSION = 1
MAX_FILE_BYTES = 10_000_000_000
MAX_REVISION = 9_223_372_036_854_775_807
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_REVISION = re.compile(r"[1-9][0-9]{0,18}\Z")
_STATES = frozenset({"received", "processing", "accepted", "failed", "paused"})
_OUTCOMES = frozenset({"committed", "merged", "conflict", "orphaned"})


class FinalizationInvalid(ValueError):
    """The server response cannot prove the submitted operation's outcome."""


class FinalizationPending(Exception):
    """The operation is retained on the server and should be polled again."""

    def __init__(self, upload_id: str, retry_after: float = 0):
        self.upload_id = upload_id
        self.retry_after = retry_after
        super().__init__(upload_id)


class FinalizationPaused(FinalizationPending):
    """The server retained this upload but cannot continue with its authority."""

    def __init__(self, result: Finalization):
        self.result = result
        super().__init__(result.upload_id)


def write_protocol_headers(headers: Mapping[str, str] | None = None) -> dict[str, str]:
    """Add the supported write contract without retaining a conflicting alias."""
    return {**{key: value for key, value in (headers or {}).items()
               if key.lower() != WRITE_PROTOCOL_HEADER.lower()}, WRITE_PROTOCOL_HEADER: WRITE_PROTOCOL}


def document_snapshot(receipt: FileReceipt, upload_id: str) -> dict[str, Any]:
    """Translate a validated immutable receipt into the existing document view."""
    def thaw(value):
        if isinstance(value, Mapping):
            return {key: thaw(item) for key, item in value.items()}
        if isinstance(value, tuple):
            return [thaw(item) for item in value]
        return value

    return {"id": receipt.id, "latest_revision": receipt.revision,
            "content_revision": receipt.content_revision, "source_bytes": receipt.size_bytes,
            "source_sha256": receipt.sha256, "filename": receipt.filename, "folder_id": receipt.folder_id,
            "external_id": receipt.external_id, "source_format": receipt.format,
            "metadata": thaw(receipt.metadata), "mount_operation": f"upload:{upload_id}",
            "server_source": thaw(receipt.source), "server_upload_id": upload_id}


def _invalid() -> NoReturn:
    raise FinalizationInvalid("The server returned an invalid upload finalization response")


def _object(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else _invalid()


@overload
def _string(value: Any, *, nullable: Literal[False] = False) -> str: ...


@overload
def _string(value: Any, *, nullable: Literal[True]) -> str | None: ...


def _string(value: Any, *, nullable: bool = False) -> str | None:
    if value is None and nullable:
        return None
    return value if isinstance(value, str) else _invalid()


@overload
def _uuid(value: Any, *, nullable: Literal[False] = False) -> str: ...


@overload
def _uuid(value: Any, *, nullable: Literal[True]) -> str | None: ...


def _uuid(value: Any, *, nullable: bool = False) -> str | None:
    if value is None and nullable:
        return None
    if not isinstance(value, str):
        return _invalid()
    try:
        if str(UUID(value)) != value:
            return _invalid()
    except ValueError:
        return _invalid()
    return value


@overload
def _revision(value: Any, *, nullable: Literal[False] = False) -> str: ...


@overload
def _revision(value: Any, *, nullable: Literal[True]) -> str | None: ...


def _revision(value: Any, *, nullable: bool = False) -> str | None:
    if value is None and nullable:
        return None
    if not isinstance(value, str) or not _REVISION.fullmatch(value) or int(value) > MAX_REVISION:
        return _invalid()
    return value


def _hash(value: Any) -> str:
    return value if isinstance(value, str) and _SHA256.fullmatch(value) else _invalid()


def _size(value: Any) -> int:
    return value if type(value) is int and 0 <= value <= MAX_FILE_BYTES else _invalid()


def _freeze(value: Any, *, depth: int = 0, budget: list[int] | None = None) -> Any:
    """Detach receipt metadata from the mutable response supplied by a caller."""
    budget = [8192] if budget is None else budget
    budget[0] -= 1
    if depth > 32 or budget[0] < 0:
        return _invalid()
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else _invalid()
    if isinstance(value, list):
        return tuple(_freeze(item, depth=depth + 1, budget=budget) for item in value)
    if isinstance(value, dict) and all(isinstance(key, str) for key in value):
        return MappingProxyType({key: _freeze(item, depth=depth + 1, budget=budget)
                                 for key, item in value.items()})
    return _invalid()


@dataclass(frozen=True)
class Submitted:
    """The exact frozen local snapshot and base submitted under one upload ID."""

    sha256: str
    size_bytes: int
    base_revision: str | None
    base_content_revision: str | None
    document_id: str | None = None

    @classmethod
    def parse(cls, value: Any) -> Submitted:
        value = _object(value)
        if not {"sha256", "size_bytes", "base_revision", "base_content_revision", "document_id"} <= value.keys():
            return _invalid()
        base = _revision(value["base_revision"], nullable=True)
        content = _revision(value["base_content_revision"], nullable=True)
        if (base is None) != (content is None):
            return _invalid()
        if content is not None and base is not None and int(content) > int(base):
            return _invalid()
        document = _uuid(value["document_id"], nullable=True)
        if (document is None) != (base is None):
            return _invalid()
        return cls(_hash(value["sha256"]), _size(value["size_bytes"]), base, content, document)


@dataclass(frozen=True)
class FileReceipt:
    """One server-reported immutable file identity, independent of its later head."""

    id: str
    revision: str
    content_revision: str
    size_bytes: int
    sha256: str
    filename: str | None
    folder_id: str | None
    external_id: str
    format: str
    metadata: Mapping[str, Any]
    source: Mapping[str, Any]

    @classmethod
    def parse(cls, value: Any) -> FileReceipt:
        value = _object(value)
        required = {"id", "revision", "content_revision", "size_bytes", "sha256", "filename",
                    "folder_id", "external_id", "format", "metadata", "source"}
        if not required <= value.keys():
            return _invalid()
        revision = _revision(value["revision"])
        content = _revision(value["content_revision"])
        sha256 = _hash(value["sha256"])
        source = _object(value["source"])
        if (int(content) > int(revision) or _revision(source.get("revision")) != content
                or _hash(source.get("sha256")) != sha256):
            return _invalid()
        return cls(
            id=_uuid(value["id"]), revision=revision, content_revision=content,
            size_bytes=_size(value["size_bytes"]), sha256=sha256,
            filename=_string(value["filename"], nullable=True),
            folder_id=_uuid(value["folder_id"], nullable=True),
            external_id=_string(value["external_id"]), format=_string(value["format"]),
            metadata=_freeze(_object(value["metadata"])), source=_freeze(source),
        )


@dataclass(frozen=True)
class Finalization:
    """Validated server work, including recovery outcomes that kept the draft."""

    upload_id: str
    state: str
    submitted: Submitted
    outcome: str | None
    reason: str | None
    original: FileReceipt | None
    recovery: FileReceipt | None
    retry_after_ms: int
    error_code: str | None = None
    error_message: str | None = None

    @property
    def terminal(self) -> bool:
        return self.state in {"accepted", "failed"}

    @property
    def stored(self) -> bool:
        return self.state == "accepted"

    @property
    def paused(self) -> bool:
        return self.state == "paused"


def parse_finalization(value: Any, expected: Submitted, *, upload_id: str | None = None) -> Finalization:
    """Validate the upload and submitted identities before adopting any file."""
    value = _object(value)
    identifier = _uuid(value.get("id"))
    if upload_id is not None and identifier != upload_id:
        return _invalid()
    state = value.get("state")
    if not isinstance(state, str) or state not in _STATES:
        return _invalid()
    if state != "accepted" and value.get("finalization") is None:
        receipt = {}
        submitted = Submitted.parse(value.get("submitted"))
    else:
        receipt = _object(value.get("finalization"))
        if type(receipt.get("version")) is not int or receipt["version"] != FINALIZATION_VERSION:
            return _invalid()
        submitted = Submitted.parse(receipt.get("submitted"))
    if submitted != expected:
        return _invalid()
    reason = _string(receipt.get("reason"), nullable=True)
    outcome = receipt.get("outcome")
    original = FileReceipt.parse(receipt["original"]) if receipt.get("original") is not None else None
    recovery = FileReceipt.parse(receipt["recovery"]) if receipt.get("recovery") is not None else None
    if state != "accepted":
        if outcome is not None or original is not None or recovery is not None:
            return _invalid()
    else:
        if not isinstance(outcome, str) or outcome not in _OUTCOMES:
            return _invalid()
        if outcome in {"committed", "merged"} and (original is None or recovery is not None):
            return _invalid()
        if outcome == "conflict" and (original is None or recovery is None or original.id == recovery.id):
            return _invalid()
        if outcome == "orphaned" and (original is not None or recovery is None):
            return _invalid()
        if submitted.document_id is not None:
            if original is not None and original.id != submitted.document_id:
                return _invalid()
            if recovery is not None and recovery.id == submitted.document_id:
                return _invalid()
        saved = original if outcome == "committed" else recovery
        if saved is not None and (saved.sha256 != submitted.sha256 or saved.size_bytes != submitted.size_bytes):
            return _invalid()
    retry = value.get("retry_after_ms", 1000)
    if type(retry) is not int or retry < 0:
        return _invalid()
    error_code = _string(value.get("error_code"), nullable=True)
    error_message = _string(value.get("error_message"), nullable=True)
    if state in {"failed", "paused"} and not error_code:
        return _invalid()
    if state not in {"failed", "paused"} and (error_code is not None or error_message is not None):
        return _invalid()
    return Finalization(identifier, state, submitted, outcome, reason, original, recovery,
                        min(5000, max(250, retry)), error_code, error_message)


def poll_finalization(
    read_status: Callable[[], Any], expected: Submitted, upload_id: str, *, deadline: float,
    clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep,
) -> Finalization:
    """Read at least once; a timeout retains the original server operation ID."""
    while True:
        result = parse_finalization(read_status(), expected, upload_id=upload_id)
        if result.terminal:
            return result
        if result.paused:
            raise FinalizationPaused(result)
        delay = result.retry_after_ms / 1000
        if clock() + delay > deadline:
            raise FinalizationPending(upload_id, delay)
        sleep(delay)
