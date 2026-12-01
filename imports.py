"""Bulk imports of text files. The journal never holds transfer URLs,
credentials or document text."""

from ._messages import local_message
from .text_files import text_format

import codecs
import hashlib
import json
import os
import shlex
import struct
import threading
import time
import uuid
from contextlib import nullcontext
from pathlib import Path
from typing import NamedTuple

from flashdrive import _local_only

from .api import ident, remaining, response_fields
from .config import Config, fsync_dir, recovery_lock
from .errors import CATALOGUE, TIMEOUT_EXIT, CLIError, catalogue_message, usage

SCHEMA = "flashdrive-import-chunk.v1"
JOURNAL_SCHEMA = "flashdrive-cli-import.v1"
FORMATS = {"txt", "md"}
# Service limits for one import (the service enforces them).
CHUNK_BYTES = 32_000_000
CHUNK_DOCUMENTS = 10_000
MANIFEST_BYTES = 4_000_000
MAX_SOURCE_BYTES = 100_000_000_000
MAX_DOCUMENTS = 100_000
MAX_CHUNKS = 100_000
METADATA_BYTES = 8_000
# Room for one manifest entry; larger files belong in flashdrive upload.
MAX_FILE_BYTES = CHUNK_BYTES - 16_384
MAX_COMBINE_BYTES = 1_000_000
# Combined documents stay just inside the service's metadata limit.
METADATA_LIMIT = METADATA_BYTES - 100
PATH_BYTES = 2_000
SEPARATOR = b"\n\n"
CONCURRENCY = 6
ATTEMPTS = 8
CHUNK_ATTEMPTS = 10
CONTROL_SECONDS = 120
TRANSFER_SECONDS = 900
PROGRESS_SECONDS = 2
STALL_SECONDS = 60
STEADY_SECONDS = 600
TRANSIENT_CODES = {
    "request_in_progress",
    "temporarily_unavailable",
    "transport_error",
    "transfer_failed",
    "invalid_response",
    "timeout",
}
# Generic codes whose catalogue text describes uploads, not imports.
IMPORT_MESSAGES = {
    "invalid_upload_batch": "import_rejected_content",
    "idempotency_conflict": "import_conflict",
    "upload_expired": "import_closed",
    "not_found": "import_not_found",
    "request_in_progress": "import_busy",
}




def import_error(error: CLIError, *, existing=True) -> CLIError:
    """Explain a service error in import terms, keeping its code, status and
    request ID. Unknown codes keep the service's public message. Before an
    import exists, not_found means its drive or the import service."""
    code = error.error["code"]
    if code in IMPORT_MESSAGES and (existing or code != "not_found"):
        message = local_message(IMPORT_MESSAGES[code])
    else:
        message = catalogue_message(code) or error.error["message"]
    error.error["message"] = message
    error.args = (message,)
    return error


def transient(error: CLIError) -> bool:
    return error.error["code"] in TRANSIENT_CODES or error.error["status"] in {
        429,
        500,
        502,
        503,
        504,
    }


class File(NamedTuple):
    rel: str
    path: str
    size: int
    mtime_ns: int
    format: str


class Document(NamedTuple):
    external_id: str
    filename: str
    format: str
    metadata: dict
    members: tuple
    size: int


def clean(value: str, forbidden: str = "") -> str:
    """Portable text: undecodable bytes become U+FFFD, control characters and
    the forbidden characters become underscores."""
    value = value.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
    return "".join(
        "_" if ord(c) < 32 or ord(c) == 127 or c in forbidden else c for c in value
    )


def truncate(value: str, limit: int) -> str:
    return value.encode("utf-8")[:limit].decode("utf-8", "ignore")


def text_error(path: Path, deadline=None):
    """Reads one file; returns an error code if the service would refuse it."""
    decoder = codecs.getincrementaldecoder("utf-8")("strict")
    text = False
    first = True
    try:
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1 << 20), b""):
                if deadline is not None:
                    remaining(deadline)
                piece = decoder.decode(block)
                if "\x00" in piece:
                    return "invalid_text"
                if first and piece:
                    # The service drops a leading byte-order mark.
                    piece, first = piece.removeprefix("﻿"), False
                text = text or bool(piece)
            piece = decoder.decode(b"", final=True)
            if first and piece:
                piece = piece.removeprefix("﻿")
            text = text or bool(piece)
    except UnicodeDecodeError:
        return "invalid_text"
    return None if text else "invalid_text"


# The file selection a new import records. 2: hidden files are sent; Git data,
# .env, system leftovers and .gitignore matches are not. 1 (hidden paths
# skipped, text detected by content) and 0 (by suffix) resume older imports
# with the selection they were planned with.
SELECTION = 2


def scan(paths, *, validate=True, excluded=frozenset(), deadline=None, text_detection=SELECTION):
    """Regular .txt and .md files in a stable order. Validation reads each
    file; resumption only stats them and reuses the saved exclusions."""
    files, skipped, errors = [], [], []
    legacy = text_detection < 2

    def visit(path: Path, rel: tuple, ignore=None):
        if path.is_symlink():
            skipped.append({"path": str(path), "reason": "symlink"})
            return
        # Git data, .env files, system leftovers and what the tree's
        # .gitignore files ignore stay on this machine (the same rule as
        # uploads). An older import resumes with its own selection.
        is_dir = path.is_dir()
        if ignore is None:
            reason = _local_only.local_reason(path, system=not legacy)
        else:
            reason = _local_only.rule(rel[1:], is_dir, None if legacy else ignore, system=not legacy)
        if reason:
            skipped.append({"path": str(path), "reason": reason})
            return
        if legacy and any(p.startswith(".") and p not in {".", ".."} for p in rel):
            skipped.append({"path": str(path), "reason": "hidden"})
            return
        name = "/".join(rel)
        try:
            if path.is_dir():
                tree = _local_only.GitIgnore(path) if ignore is None else ignore
                try:
                    # A .gitignore that cannot be applied keeps its folder here.
                    if not legacy:
                        tree.check(() if ignore is None else rel[1:])
                except _local_only.GitIgnoreUnsupported:
                    skipped.append({"path": str(path), "reason": _local_only.UNSUPPORTED})
                    return
                for child in sorted(path.iterdir()):
                    visit(child, rel + (child.name,), tree)
                return
            info = path.stat()
            fmt = (text_format(path) if text_detection else path.suffix.lower().lstrip(".")) if path.is_file() else None
            if not path.is_file() or fmt not in FORMATS:
                skipped.append({"path": str(path), "reason": "unsupported_format"})
                return
            if info.st_size == 0:
                skipped.append({"path": str(path), "reason": "empty"})
                return
            if info.st_size > MAX_FILE_BYTES:
                raise CLIError(
                    "file_too_large", local_message("import_file_too_large")
                )
            if name in excluded or (validate and text_error(path, deadline)):
                raise CLIError("invalid_text", local_message("import_invalid_text"))
            files.append(
                File(name, str(path.absolute()), info.st_size, info.st_mtime_ns, fmt)
            )
        except OSError:
            errors.append(
                {
                    "path": str(path),
                    "rel": name,
                    "error": {
                        "kind": "local",
                        "code": "unreadable_file",
                        "message": local_message("unreadable_file"),
                    },
                }
            )
        except CLIError as e:
            if e.error["code"] == "timeout":
                raise
            errors.append({"path": str(path), "rel": name, "error": e.error})

    for p in paths:
        path = Path(p)
        if any(parent.is_symlink() for parent in path.parents):
            skipped.append({"path": str(path), "reason": "symlink"})
            continue
        visit(path, (path.absolute().name,))
    return files, skipped, errors


def stable(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def service_bytes(value) -> int:
    """UTF-8 bytes of the service's canonical JSON for metadata limits."""
    return len(
        json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
    )


def index_entry(rel: str, offset: int, size: int) -> str:
    return json.dumps([clean(rel), offset, size], separators=(",", ":"), ensure_ascii=False)


def document(import_id: str, members: list) -> Document:
    first = members[0]
    rel = clean(first.rel)
    name = clean(first.rel.rsplit("/", 1)[-1], "/\\")
    metadata: dict = {"path": rel} if len(rel.encode()) <= PATH_BYTES else {}
    external = f"{import_id}/{rel}"
    if len(members) > 1:
        entries, offset = [], 0
        for f in members:
            entries.append(index_entry(f.rel, offset, f.size))
            offset += f.size + len(SEPARATOR)
        metadata["combined_files"] = "[" + ",".join(entries) + "]"
        external += f"+{len(members)}"
    if len(external.encode()) > 1024:
        external = (
            f"{import_id}/sha256:{hashlib.sha256(external.encode()).hexdigest()}"
        )
    size = sum(f.size for f in members) + len(SEPARATOR) * (len(members) - 1)
    return Document(
        external, truncate(name, 255) or "document.txt", first.format, metadata,
        tuple(members), size,
    )


def documents(files, import_id: str, combine_bytes: int):
    """Consecutive files smaller than combine_bytes join, separated by a blank
    line, into one document of about that size. Each combined document lists
    its files with byte offsets in metadata.combined_files."""
    group: list = []
    size = cost = 0

    def entry_cost(f, offset):
        # Escaped length inside the combined_files string, plus its comma.
        return service_bytes(index_entry(f.rel, offset, f.size)) - 2 + 1

    for f in files:
        if combine_bytes and f.size < combine_bytes:
            if group:
                offset = size + len(SEPARATOR)
                if (
                    group[0].format != f.format
                    or cost + entry_cost(f, offset) > METADATA_LIMIT
                ):
                    yield document(import_id, group)
                    group = []
            if not group:
                rel = clean(f.rel)
                base = {"combined_files": "[]"}
                if len(rel.encode()) <= PATH_BYTES:
                    base["path"] = rel
                size, cost = 0, service_bytes(base) - 1
                group.append(f)
                size, cost = f.size, cost + entry_cost(f, 0)
            else:
                cost += entry_cost(f, size + len(SEPARATOR))
                size += len(SEPARATOR) + f.size
                group.append(f)
            if size >= combine_bytes:
                yield document(import_id, group)
                group = []
            continue
        if group:
            yield document(import_id, group)
            group = []
        yield document(import_id, [f])
    if group:
        yield document(import_id, group)


HEAD = b'{"schema":"' + SCHEMA.encode() + b'","mode":"create","documents":['
TAIL = b"]}"


def entry(doc: Document, offset: int, sha256: str) -> bytes:
    return json.dumps(
        {
            "external_id": doc.external_id,
            "filename": doc.filename,
            "format": doc.format,
            "metadata": doc.metadata,
            "expected_revision": None,
            "offset": offset,
            "size_bytes": doc.size,
            "sha256": sha256,
        },
        separators=(",", ":"),
    ).encode()


def pack(docs):
    """Deterministic chunks from document sizes alone: every SHA-256 has the
    same length, so the layout is known before any file is read."""
    chunks: list = []
    current: list = []
    manifest, body = len(HEAD) + len(TAIL), 0
    for doc in docs:
        size = len(entry(doc, body, "0" * 64)) + (1 if current else 0)
        if current and (
            len(current) >= CHUNK_DOCUMENTS
            or manifest + size > MANIFEST_BYTES
            or 4 + manifest + size + body + doc.size > CHUNK_BYTES
        ):
            chunks.append(current)
            current, manifest, body = [], len(HEAD) + len(TAIL), 0
            size = len(entry(doc, 0, "0" * 64))
        assert 4 + manifest + size + body + doc.size <= CHUNK_BYTES
        current.append(doc)
        manifest += size
        body += doc.size
    if current:
        chunks.append(current)
    return chunks


def planned_bytes(docs) -> int:
    """The encoded size build() will produce for these documents."""
    size, offset = 4 + len(HEAD) + len(TAIL) + max(len(docs) - 1, 0), 0
    for doc in docs:
        size += len(entry(doc, offset, "0" * 64)) + doc.size
        offset += doc.size
    return size


def digest(files, settings) -> str:
    h = hashlib.sha256(stable(settings))
    for f in files:
        h.update(stable([f.rel, f.size, f.mtime_ns, f.format]))
    return h.hexdigest()


def read_member(f: File) -> bytes:
    path = Path(f.path)
    info = path.stat()
    data = path.read_bytes()
    if (
        info.st_size != f.size
        or info.st_mtime_ns != f.mtime_ns
        or len(data) != f.size
        or path.is_symlink()
    ):
        raise CLIError("import_source_changed", local_message("import_source_changed"), exit_code=2)
    return data


def build(sequence: int, docs: list):
    """The chunk payload: a four-byte big-endian manifest length, the UTF-8
    JSON manifest, then the document bytes."""
    entries, bodies, offset = [], [], 0
    for doc in docs:
        data = SEPARATOR.join(read_member(f) for f in doc.members)
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            raise CLIError(
                "import_source_changed",
                local_message("import_source_changed"),
                exit_code=2,
            ) from None
        entries.append(entry(doc, offset, hashlib.sha256(data).hexdigest()))
        bodies.append(data)
        offset += len(data)
    manifest = HEAD + b",".join(entries) + TAIL
    payload = b"".join([struct.pack(">I", len(manifest)), manifest, *bodies])
    return payload, {
        "sequence": sequence,
        "sha256": hashlib.sha256(payload).hexdigest(),
        "encoded_bytes": len(payload),
        "source_bytes": offset,
        "documents": len(docs),
    }


class Journal:
    """Append-only private JSON lines; the last record of a kind wins."""

    def __init__(self, path: Path):
        self.path = path
        self.guard = threading.Lock()
        self.records: list = []
        self.torn = False
        if path.is_symlink() or any(p.is_symlink() for p in path.parents):
            raise usage(
                local_message("configuration_recovery_paths_must_not_contain_symlinks")
            )
        if path.exists():
            try:
                text = path.read_text(encoding="utf-8")
                self.torn = bool(text) and not text.endswith("\n")
                lines = text.split("\n")
                # A final line without its newline is a torn append; skip it.
                for line in lines[:-1]:
                    if line.strip():
                        record = json.loads(line)
                        if not isinstance(record, dict) or "kind" not in record:
                            raise ValueError
                        self.records.append(record)
            except ValueError:
                raise usage(local_message("import_record_invalid")) from None

    def add(self, kind: str, **fields):
        record = {"kind": kind, "at": time.time(), **fields}
        line = json.dumps(record, sort_keys=True) + "\n"
        with self.guard:
            if self.torn:
                # End the torn fragment so this record starts on its own line.
                line, self.torn = "\n" + line, False
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            created = not self.path.exists()
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                os.write(fd, line.encode())
                os.fsync(fd)
            finally:
                os.close(fd)
            if created:
                # The new journal's name must be durable too, or a crash can
                # lose the whole journal although its first record was synced.
                fsync_dir(self.path.parent)
            self.records.append(record)
        return record

    def last(self, kind: str):
        for record in reversed(self.records):
            if record["kind"] == kind:
                return record
            if record["kind"] == "plan":
                break
        return None

    def all(self, kind: str):
        records = []
        for record in reversed(self.records):
            if record["kind"] == kind:
                records.append(record)
            if record["kind"] == "plan":
                break
        return records[::-1]


def _require_journal_schema(plan):
    if not isinstance(plan, dict) or plan.get("schema") != JOURNAL_SCHEMA:
        raise CLIError(
            "import_journal_schema_unsupported",
            "Cannot resume this import because its journal schema is missing or unsupported. "
            "The original journal is unchanged. Keep it and the source files; use a compatible "
            "CLI to reconcile the existing import before starting another.",
            exit_code=2,
            details={"supported_schema": JOURNAL_SCHEMA},
        )


def completion_counts(status):
    mode = status.get("completion_mode", "searchable")
    if mode not in ("stored", "searchable"):
        raise CLIError("invalid_response", "Invalid import completion mode.")
    prefix = "stored" if mode == "stored" else "searchable"
    response_fields(status, **{prefix + "_bytes": int, prefix + "_documents": int})
    return status[prefix + "_bytes"], status[prefix + "_documents"]


def finished(status) -> bool:
    completed_bytes, completed_documents = completion_counts(status)
    return (
        status.get("failed_documents") == 0
        and status.get("acknowledged_bytes") == completed_bytes
        and status.get("acknowledged_documents") == completed_documents
    )


def public_code(code):
    """Only catalogued codes reach customers; others become processing_failed."""
    return code if isinstance(code, str) and code in CATALOGUE else "processing_failed"


def size_text(value: int) -> str:
    for unit, scale in (("GB", 10**9), ("MB", 10**6), ("KB", 10**3)):
        if value >= scale:
            return f"{value / scale:.1f} {unit}"
    return f"{value} B"


class ImportRun:
    def __init__(
        self, api, config, workspace, drive, *, timeout=86_400, progress=None
    ):
        self.base = ""
        self.handoff = False
        self.api, self.config = api, config
        self.workspace, self.drive = workspace, drive
        self.timeout = timeout
        self.deadline = time.monotonic() + timeout
        self.progress = progress or (lambda _: None)
        self.journal: Journal | None = None
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.shown = 0.0

    # Binding to origin, profile and identity prevents resuming across accounts.
    def binding(self):
        return {
            "origin": self.api.base,
            "profile": self.config.profile,
            "actor": self.api.context.get("user_id")
            if self.api.kind == "session"
            else self.workspace,
            "credential": self.api.kind,
            "workspace": self.workspace,
            "drive": self.drive,
        }

    def journal_path(self, paths) -> Path:
        key = hashlib.sha256(
            stable(
                [
                    self.api.base,
                    self.config.profile,
                    self.workspace,
                    self.drive,
                    sorted(str(Path(p).absolute()) for p in paths),
                ]
            )
        ).hexdigest()[:32]
        return self.config.root / "imports" / (key + ".jsonl")

    def call(
        self, method, path, body=None, *, seconds=CONTROL_SECONDS, params=None, existing=True
    ):
        try:
            return self.api.request(
                method,
                path,
                body,
                params=params,
                deadline=min(self.deadline, time.monotonic() + seconds),
                attempts=ATTEMPTS,
                idempotent=True,
            )[0]
        except CLIError as error:
            raise import_error(error, existing=existing) from None

    def steady(self, method, path, body=None, *, params=None, existing=True):
        """Waits out transient failures for up to STEADY_SECONDS."""
        delay, until = 1.0, time.monotonic() + STEADY_SECONDS
        while True:
            try:
                return self.call(method, path, body, params=params, existing=existing)
            except CLIError as error:
                if not transient(error) or time.monotonic() >= until:
                    raise
            self.show("The service is busy; retrying.")
            time.sleep(min(delay, remaining(self.deadline)))
            delay = min(delay * 2, 30)

    def limits(self, documents: int, source_bytes: int, *, served=None):
        """Advisory: the service enforces the current limits either way."""
        try:
            value = served if served is not None else self.api.request(
                "GET", "/v1/limits", deadline=time.monotonic() + 5
            )[0]
            limit_documents = int(value["max_drive_documents"])
            limit_bytes = int(value["max_drive_source_bytes"])
        except Exception:
            return {"checked": False}
        return {
            "checked": True,
            "max_drive_documents": limit_documents,
            "max_drive_source_bytes": limit_bytes,
            "within": documents <= limit_documents and source_bytes <= limit_bytes,
        }

    def plan(self, paths, combine_bytes, resume):
        path = self.journal_path(paths)
        journal = Journal(path)
        saved = journal.last("plan")
        if resume:
            if not saved or journal.last("closed"):
                raise usage(local_message("import_no_unfinished_run"))
            _require_journal_schema(saved)
            if any(saved.get(k) != v for k, v in self.binding().items()):
                raise usage(local_message("import_record_mismatch"))
            try:
                import_id = ident(saved["import_id"])
                saved_combine = int(saved["combine_bytes"])
                excluded = frozenset(str(v) for v in saved["excluded"])
            except (KeyError, TypeError, ValueError, CLIError):
                raise usage(local_message("import_record_invalid")) from None
            if combine_bytes is not None and combine_bytes != saved_combine:
                raise usage(
                    local_message("import_option_conflicts_with_saved_run", "combine-bytes")
                )
            combine_bytes = saved_combine
        else:
            if saved and not journal.last("closed"):
                raise usage(local_message("import_unfinished_exists"))
            import_id, excluded = str(uuid.uuid4()), frozenset()
            combine_bytes = combine_bytes or 0
        text_detection = saved.get("text_detection", 0) if resume else SELECTION
        if type(text_detection) is not int or text_detection not in (0, 1, 2):
            raise usage(local_message("import_record_invalid"))
        files, skipped, errors = scan(
            paths, validate=not resume, excluded=excluded, deadline=self.deadline,
            text_detection=text_detection,
        )
        docs = list(documents(files, import_id, combine_bytes))
        seen: set = set()
        for doc in docs:
            if doc.external_id in seen:
                raise CLIError(
                    "import_duplicate_paths",
                    local_message("import_duplicate_paths", doc.members[0].rel),
                    exit_code=2,
                )
            seen.add(doc.external_id)
        chunks = pack(docs)
        totals = {
            "file_count": len(files),
            "documents": len(docs),
            "source_bytes": sum(d.size for d in docs),
            "chunks": len(chunks),
        }
        settings = {"combine_bytes": combine_bytes, "schema": SCHEMA}
        plan = {
            "schema": JOURNAL_SCHEMA,
            "transport": "legacy",
            "text_detection": text_detection,
            "import_id": import_id,
            "paths": [str(Path(p).absolute()) for p in paths],
            "combine_bytes": combine_bytes,
            "digest": digest(files, settings),
            "excluded": sorted(e["rel"] for e in errors if e["error"]["code"] == "invalid_text"),
            "handoff": bool(saved.get("handoff")) if resume and saved else False,
            **totals,
            **self.binding(),
        }
        if resume and any(
            saved.get(k) != plan[k] for k in ("digest", *totals)
        ):
            raise CLIError("import_source_changed", local_message("import_source_changed"), exit_code=2)
        return journal, plan, chunks, skipped, errors

    def resume_command(self, paths) -> str:
        return (
            "flashdrive import "
            + " ".join(shlex.quote(str(Path(p).absolute())) for p in paths)
            + f" --drive {self.drive} --resume"
        )

    def run(self, paths, **options):
        try:
            return self.start(paths, **options)
        except CLIError as error:
            if error.error["code"] == "timeout" and not self.base:
                raise CLIError(
                    "timeout", local_message("import_scan_timed_out"), exit_code=TIMEOUT_EXIT
                ) from None
            if self.handoff and "Run the same command with --resume" in error.error["message"]:
                error.error["message"] = error.error["message"].replace(
                    "Run the same command with --resume", "Run " + self.resume_command(paths)
                )
                error.args = (error.error["message"],)
            raise
        except KeyboardInterrupt:
            self.stop.set()
            message = local_message("import_interrupted")
            if self.handoff:
                message = message.replace(
                    "Run the same command with --resume", "Run " + self.resume_command(paths)
                )
            raise CLIError(
                "interrupted", message, exit_code=130,
                details={"import_id": getattr(self, "import_id", None)},
            ) from None

    def start(
        self, paths, *, combine_bytes=None, dry=False, resume=False, retry_failed=False,
        planned=None, handoff=False, wait=True, checked=False,
    ):
        """``planned`` reuses a plan() result. ``handoff`` leaves skipped and
        refused files to the upload that runs beside it. Without ``wait`` the
        command returns once the import is sealed; --resume follows it."""
        journal, plan, chunks, skipped, errors = planned or self.plan(
            paths, combine_bytes, resume
        )
        # Reused plans must not bypass the saved-format check above, even if
        # an internal caller accidentally omits its resume flag.
        _require_journal_schema(plan)
        current_journal = Journal(journal.path)
        saved = current_journal.last("plan")
        if resume or saved is not None:
            _require_journal_schema(saved)
        if current_journal.records != journal.records or current_journal.torn != journal.torn:
            raise CLIError(
                "import_journal_changed",
                "The saved import journal changed after this plan was prepared. "
                "Its bytes are unchanged. Run the import again with --resume to reconcile it.",
                exit_code=2,
            )
        journal = current_journal
        if handoff:
            plan["handoff"] = True
        if plan["handoff"]:
            skipped, errors = [], []
        self.handoff = plan["handoff"]
        self.wait = wait
        self.import_id = plan["import_id"] if not dry else None
        report = {
            "import_id": plan["import_id"],
            "drive_id": self.drive,
            **{k: plan[k] for k in ("file_count", "documents", "source_bytes", "chunks", "combine_bytes")},
            "skipped": skipped,
            "local_only": _local_only.report_of(skipped),
            "errors": [{k: v for k, v in e.items() if k != "rel"} for e in errors],
        }
        if not resume and not checked:
            report["errors"] += self.checks(plan, dry)
            report["limits"] = self.checked_limits
        if dry:
            report.pop("import_id")
            return {
                "dry_run": True,
                **report,
                "largest_chunk_bytes": max(map(planned_bytes, chunks), default=0),
            }
        return self.send(paths, journal, plan, chunks, report, resume, retry_failed)

    def checks(self, plan, dry, extra_documents=0, extra_bytes=0, *, served=None):
        """Local checks before anything is sent. ``extra_*`` counts files an
        upload beside this import sends. Returns errors kept for a dry run."""
        found = []
        if plan.get("file_count", plan["documents"]) + extra_documents > MAX_DOCUMENTS:
            raise usage("One upload can contain at most 100,000 files. Split the files into separate uploads.")
        if not plan["documents"]:
            raise usage(local_message("import_has_nothing_to_send"))
        if (
            plan["documents"] > MAX_DOCUMENTS
            or plan["source_bytes"] > MAX_SOURCE_BYTES
            or plan["chunks"] > MAX_CHUNKS
        ):
            raise CLIError(
                "import_limit_exceeded",
                local_message(
                    "import_exceeds_service_limits",
                    plan["documents"], plan["source_bytes"], plan["chunks"],
                    MAX_DOCUMENTS, MAX_SOURCE_BYTES, MAX_CHUNKS,
                ),
                details={
                    "max_import_documents": MAX_DOCUMENTS,
                    "max_import_source_bytes": MAX_SOURCE_BYTES,
                    "max_import_chunks": MAX_CHUNKS,
                },
            )
        documents = plan["documents"] + extra_documents
        source_bytes = plan["source_bytes"] + extra_bytes
        limits = self.limits(documents, source_bytes, served=served)
        self.checked_limits = limits
        if limits.get("within") is False:
            error = CLIError(
                "drive_limit_exceeded",
                local_message(
                    "upload_exceeds_drive_limits" if extra_documents else "import_exceeds_drive_limits",
                    documents, source_bytes,
                    limits["max_drive_documents"], limits["max_drive_source_bytes"],
                ),
                details={
                    "max_drive_documents": limits["max_drive_documents"],
                    "max_drive_source_bytes": limits["max_drive_source_bytes"],
                },
            )
            if not dry:
                raise error
            found.append({"error": error.error})
        return found

    def send(self, paths, journal, plan, chunks, report, resume, retry_failed):
        self.journal = journal
        if not resume:
            remaining(self.deadline)
            journal.add("plan", **plan)
        self.base = f"/v1/drives/{self.drive}/imports/{plan['import_id']}"
        self.progress(
            f"Import {plan['import_id']}: {plan['documents']} documents, "
            f"{size_text(plan['source_bytes'])}, {plan['chunks']} chunks. "
            f"Continue with: {self.resume_command(paths)}"
        )
        try:
            status = self.execute(plan, chunks, retry_failed)
        except CLIError as error:
            if error.error["code"] == "import_failed":
                # Documents that failed cannot be retried: close the import so
                # their files can be imported again.
                try:
                    self.steady("POST", self.base + "/close", {})
                    journal.add("closed", state="closed")
                    self.archive(journal, plan)
                except CLIError:
                    pass
            if error.error["code"] == "timeout":
                error = CLIError(
                    "timeout", local_message("import_timed_out"), exit_code=TIMEOUT_EXIT,
                    details={"import_id": plan["import_id"]},
                )
            elif error.error["code"] == "upload_expired":
                self.archive(journal, plan)
            elif transient(error):
                # Retries ran out; the accepted work is kept for --resume.
                error.error["message"] = local_message("import_service_unavailable")
                error.args = (error.error["message"],)
                error.error["details"] = {
                    "import_id": plan["import_id"], "cause": error.error["details"]
                }
            raise error
        return {**report, **status}

    def execute(self, plan, chunks, retry_failed):
        journal = self.journal
        assert journal
        if not journal.last("created"):
            try:
                status = self.steady(
                    "PUT", self.base,
                    {"source_bytes": plan["source_bytes"], "documents": plan["documents"]},
                    existing=False,
                )
            except CLIError as error:
                # A refused creation leaves no import on the service to resume.
                if 400 <= (error.error["status"] or 0) < 500 and not transient(error):
                    self.archive(journal, plan)
                raise
            journal.add("created", state=status.get("state"), expires_at=status.get("expires_at"))
        else:
            try:
                status = self.steady("GET", self.base, params={"limit": 1})
            except CLIError as error:
                if error.error["code"] != "not_found":
                    raise
                try:
                    status = self.steady("POST", self.base + "/recover", {})
                except CLIError as error:
                    if error.error["code"] == "not_found":
                        self.archive(journal, plan)
                    raise
        response_fields(status, state=str)
        if status["state"] == "closed":
            if journal.last("sealed") and finished(status):
                # The close was accepted, but its response was lost.
                return self.finish(plan, status, status)
            raise import_error(CLIError("upload_expired", "", kind="api"))
        if status["state"] != "sealed" and not journal.last("sealed"):
            self.upload(plan, chunks)
            status = self.steady(
                "POST", self.base + "/seal",
                {k: plan[k] for k in ("chunks", "source_bytes", "documents")},
            )
            journal.add("sealed")
        if not getattr(self, "wait", True):
            self.progress(local_message("import_sealed_follow", self.resume_command(plan["paths"])))
            return {
                "state": "sealed",
                "closed": False,
                **{
                    k: status.get(k)
                    for k in ("completion_mode", "stored_documents", "stored_bytes", "searchable_documents", "searchable_bytes", "failed_documents", "failed_bytes")
                },
            }
        status = self.follow(plan, chunks, retry_failed)
        closed = self.steady("POST", self.base + "/close", {})
        return self.finish(plan, status, closed)

    def finish(self, plan, status, closed):
        journal = self.journal
        assert journal
        journal.add("closed", state=closed.get("state"))
        self.archive(journal, plan)
        self.progress(f"Import {plan['import_id']} complete.")
        return {
            "state": "complete",
            "closed": True,
            **{
                k: status.get(k)
                for k in (
                    "completion_mode", "stored_documents", "stored_bytes",
                    "searchable_documents", "searchable_bytes",
                    "failed_documents", "failed_bytes",
                )
            },
        }

    def archive(self, journal, plan):
        target = journal.path.parent / "finished" / (plan["import_id"] + ".jsonl")
        try:
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.replace(journal.path, target)
            fsync_dir(target.parent)
            fsync_dir(journal.path.parent)
        except OSError:
            pass

    def show(self, message, force=False):
        now = time.monotonic()
        with self.lock:
            if not force and now - self.shown < PROGRESS_SECONDS:
                return
            self.shown = now
        self.progress(message)

    def upload(self, plan, chunks):
        journal = self.journal
        assert journal
        declared = {r["sequence"]: r for r in journal.all("chunk")}
        acknowledged = {r["sequence"] for r in journal.all("acknowledged")}
        done = {
            "chunks": len(acknowledged),
            "bytes": sum(declared[s]["source_bytes"] for s in acknowledged if s in declared),
        }

        def report(force=False):
            self.show(
                f"Uploaded {done['chunks']} of {plan['chunks']} chunks "
                f"({size_text(done['bytes'])} of {size_text(plan['source_bytes'])})",
                force,
            )

        def one(sequence):
            payload, chunk = build(sequence, chunks[sequence])
            previous = declared.get(sequence)
            if previous and any(previous[k] != chunk[k] for k in chunk):
                raise CLIError(
                    "import_source_changed",
                    local_message("import_source_changed"),
                    exit_code=2,
                )
            if not previous:
                declared[sequence] = journal.add("chunk", **chunk)
            attempt = 0
            while True:
                if self.stop.is_set():
                    return
                try:
                    self.transfer(payload, chunk)
                    break
                except CLIError as error:
                    # The service accepts more chunks as earlier ones become searchable.
                    if error.error["code"] == "request_in_progress":
                        self.show("Waiting for the service to accept more chunks.")
                        time.sleep(min(30, remaining(self.deadline)))
                        continue
                    attempt += 1
                    if not transient(error) or attempt >= CHUNK_ATTEMPTS:
                        raise
                    time.sleep(min(2**attempt, 30, remaining(self.deadline)))
            journal.add("acknowledged", sequence=sequence)
            with self.lock:
                done["chunks"] += 1
                done["bytes"] += chunk["source_bytes"]
            report()

        # At most CONCURRENCY chunks are built and in flight, which bounds memory.
        slots = threading.Semaphore(CONCURRENCY)
        failures: list = []

        def task(sequence):
            try:
                one(sequence)
            except BaseException as error:
                failures.append(error)
                self.stop.set()
            finally:
                slots.release()

        report(True)
        # Daemon workers: an interrupt never waits for a transfer in flight.
        # The journal records a chunk only after its acknowledgement.
        workers = []
        try:
            for sequence in range(len(chunks)):
                if sequence in acknowledged:
                    continue
                while not slots.acquire(timeout=1):
                    remaining(self.deadline)
                if self.stop.is_set():
                    slots.release()
                    break
                worker = threading.Thread(target=task, args=(sequence,), daemon=True)
                worker.start()
                workers.append(worker)
            for worker in workers:
                while worker.is_alive():
                    worker.join(1)
                    if not self.stop.is_set():
                        remaining(self.deadline)
        except BaseException:
            self.stop.set()
            raise
        if failures:
            raise failures[0]
        report(True)

    def transfer(self, payload, chunk):
        rows = self.call("POST", self.base + "/chunks", {"chunks": [chunk]})
        response_fields(rows, chunks=list)
        row = rows["chunks"][0] if rows["chunks"] else None
        if not isinstance(row, dict) or row.get("sha256") != chunk["sha256"]:
            raise CLIError(
                "invalid_response",
                local_message("server_response_is_missing_required_fields_or_has"),
                kind="transport",
            )
        if row.get("acknowledged_at") is None:
            target = response_fields(row.get("transfer"), url=str, headers=dict)
            if any(
                not isinstance(k, str) or not isinstance(v, str)
                for k, v in target["headers"].items()
            ):
                raise CLIError(
                    "invalid_response",
                    local_message("transfer_headers_must_be_strings"),
                    kind="transport",
                )
            # Create-only destination; an existing object is verified on acknowledgement.
            self.api.request(
                "PUT",
                target["url"],
                headers=target["headers"],
                content=payload,
                external=True,
                deadline=min(self.deadline, time.monotonic() + TRANSFER_SECONDS),
            )
        try:
            receipt = self.call(
                "POST", f"{self.base}/chunks/{chunk['sequence']}/acknowledge", {}
            )
        except CLIError as error:
            if error.error["code"] != "not_found":
                raise
            # The chunk's bytes did not arrive; declare and send it again.
            raise CLIError(
                "transfer_failed", local_message("network_request_failed"), kind="transport"
            ) from None
        if receipt.get("sha256") != chunk["sha256"]:
            raise CLIError(
                "invalid_response",
                local_message("server_response_is_missing_required_fields_or_has"),
                kind="transport",
            )

    def problems(self):
        """Failed chunks and failed publication operations, from the chunk list."""
        after, chunks, operations = -1, [], []
        for _ in range(MAX_CHUNKS // 1000):
            page = self.steady("GET", self.base, params={"after": after, "limit": 1000})
            rows = page.get("chunks")
            if not isinstance(rows, list):
                break
            for row in rows:
                if not isinstance(row, dict) or not isinstance(row.get("sequence"), int):
                    continue
                if row.get("state") == "failed":
                    chunks.append(
                        {"sequence": row["sequence"], "code": public_code(row.get("last_error"))}
                    )
                for op in row.get("failed_operations") or []:
                    if not isinstance(op, dict):
                        continue
                    value = op.get("id", op.get("operation_id"))
                    if isinstance(value, str):
                        operations.append({
                            "sequence": row["sequence"],
                            "operation_id": value,
                            "code": public_code(op.get("error_code", op.get("code"))),
                        })
            if len(rows) < 1000:
                break
            last = rows[-1].get("sequence") if isinstance(rows[-1], dict) else None
            if not isinstance(last, int):
                break
            after = last
        return chunks, operations

    def retry(self, operations):
        journal = self.journal
        assert journal
        results: list[dict] = []
        for item in operations:
            op = ident(item["operation_id"])
            count = sum(1 for r in journal.all("retry") if r.get("operation_id") == op)
            # Stable per attempt, so a repeated request is answered from its first result.
            request = str(uuid.uuid5(uuid.UUID(op), f"retry-{count}"))
            try:
                self.call(
                    "POST", f"{self.base}/operations/{op}/retry", {"request_id": request}
                )
                journal.add("retry", operation_id=op, request_id=request)
                results.append({"operation_id": op, "status": "queued"})
            except CLIError as error:
                results.append({"operation_id": op, "error": error.error})
        return results

    def follow(self, plan, chunks, retry_failed):
        delay, retried = 1.0, set[str]()
        attempts: list[dict] = []
        progress, moved, checked = None, time.monotonic(), 0.0
        first = True
        while True:
            # Held by the service until the import moves, when it offers that
            # (never the first read, which may find it finished already).
            started = time.monotonic()
            held = 0 if first else self.api.status_wait(self.deadline)
            first = False
            status = self.steady("GET", self.base, params={"limit": 1, **({"wait": held} if held else {})})
            response_fields(status, state=str)
            for field in (
                "acknowledged_documents", "searchable_bytes",
                "searchable_documents", "failed_bytes", "failed_documents",
            ):
                response_fields(status, **{field: int})
            completed_bytes, completed_documents = completion_counts(status)
            label = "Stored" if status.get("completion_mode") == "stored" else "Searchable"
            line = (
                f"{label} {completed_documents} of {plan['documents']} "
                f"documents ({size_text(completed_bytes)} of "
                f"{size_text(plan['source_bytes'])})"
            )
            if status.get("complete") is True:
                self.show(line, force=True)
                return status
            if status["state"] == "closed":
                raise import_error(CLIError("upload_expired", "", kind="api"))
            self.show(line)
            now = time.monotonic()
            if completed_bytes != progress:
                progress, moved = completed_bytes, now
            settled = (
                completed_documents + status["failed_documents"]
                >= status["acknowledged_documents"]
            )
            # Failed operations stall ordered publication; look for them then.
            if settled or (now - moved >= STALL_SECONDS and now - checked >= STALL_SECONDS):
                checked = now
                failed, operations = self.problems()
                fresh = [o for o in operations if o["operation_id"] not in retried]
                if operations and retry_failed and fresh:
                    results = self.retry(fresh)
                    attempts.extend(results)
                    retried.update(o["operation_id"] for o in fresh)
                    refused = [
                        r for r in results
                        if "error" in r and not transient(CLIError(
                            r["error"]["code"], "", status=r["error"]["status"]
                        ))
                    ]
                    if len(refused) == len(results):
                        sequences = {o["sequence"] for o in fresh}
                        raise CLIError(
                            "import_failed",
                            local_message("import_operations_not_retryable"),
                            kind="processing",
                            details={
                                "import_id": plan["import_id"],
                                "failed_operations": operations[:100],
                                "retries": attempts[:100],
                                "failed_chunk_files": [
                                    f.rel
                                    for seq in sorted(sequences)
                                    if isinstance(seq, int) and 0 <= seq < len(chunks)
                                    for d in chunks[seq]
                                    for f in d.members
                                ][:1000],
                            },
                        )
                    self.show(f"Retrying {len(results)} failed operations.", force=True)
                    moved, delay = now, 1.0
                elif operations:
                    raise CLIError(
                        "import_operations_failed",
                        local_message("import_failed_operations"),
                        kind="processing",
                        details={
                            "import_id": plan["import_id"],
                            "failed_operations": operations[:100],
                            "retries": attempts[:100],
                        },
                    )
                elif settled and status["failed_documents"]:
                    files = [
                        f.rel
                        for c in failed
                        if 0 <= c["sequence"] < len(chunks)
                        for d in chunks[c["sequence"]]
                        for f in d.members
                    ]
                    raise CLIError(
                        "import_failed",
                        local_message("import_failed_documents", status["failed_documents"]),
                        kind="processing",
                        details={
                            "import_id": plan["import_id"],
                            "failed_documents": status["failed_documents"],
                            "failed_bytes": status["failed_bytes"],
                            "failed_chunks": failed[:100],
                            "failed_chunk_files": files[:1000],
                        },
                    )
            # Rounds stay ``delay`` apart, held or not: a service that answers
            # a held read at once is not asked again in a tight loop.
            pause = delay - (time.monotonic() - started) if held else delay
            if pause > 0:
                time.sleep(min(pause, remaining(self.deadline)))
            delay = min(delay * 1.5, 10)


# Uploads above these sizes send their text files as an import.
SWITCH_FILES = 1_000
SWITCH_BYTES = 1_000_000_000


class Enough(Exception):
    pass


def large(paths, recursive) -> bool:
    """More than SWITCH_FILES files or SWITCH_BYTES bytes, by stat alone."""
    count = size = 0

    def visit(path: Path, rel: tuple, ignore=None):
        nonlocal count, size
        if path.is_symlink():
            return
        try:
            # Counted as upload sends them (uploads.prepare's rule).
            is_dir = path.is_dir()
            if ignore is None:
                if _local_only.local_reason(path):
                    return
            elif _local_only.rule(rel[1:], is_dir, ignore):
                return
            if is_dir:
                if recursive:
                    tree = _local_only.GitIgnore(path) if ignore is None else ignore
                    tree.check(() if ignore is None else rel[1:])
                    for child in path.iterdir():
                        visit(child, rel + (child.name,), tree)
                return
            if path.is_file():
                count += 1
                size += path.stat().st_size
        except (OSError, _local_only.GitIgnoreUnsupported):
            return
        if count > SWITCH_FILES or size > SWITCH_BYTES:
            raise Enough

    try:
        for p in paths:
            path = Path(p)
            visit(path, (path.absolute().name,))
    except Enough:
        return True
    return False


def _import_lock(legacy_path, dry):
    return (nullcontext() if dry else recovery_lock(
        legacy_path.parent.parent / "import-locks" / legacy_path.with_suffix(".lock").name
    ))


def _active_upload(path):
    record = Config.read(path.with_suffix(".uploads.json"), {})
    return bool(record) and record.get("directory_import_finished") is not True


def run_directory_import(importer, uploader, paths, *, combine_bytes, dry, resume, retry_failed):
    """Keep legacy and per-file recovery journals bound to the original invocation."""
    legacy_path = importer.journal_path(paths)
    upload_path = legacy_path.with_suffix(".uploads.json")
    with _import_lock(legacy_path, dry):
        legacy = Journal(legacy_path)
        legacy_active = legacy.last("plan") is not None and legacy.last("closed") is None
        uploads_active = _active_upload(legacy_path)
        if legacy_active and uploads_active:
            raise usage(local_message("import_record_invalid"))
        if resume and not uploads_active:
            return importer.run(paths, combine_bytes=combine_bytes, dry=dry,
                                resume=True, retry_failed=retry_failed)
        if not resume and (legacy_active or uploads_active):
            raise usage(local_message("import_unfinished_exists"))
        if not resume:
            try:
                metered = uploader.directory_import_uploads()
            except CLIError as error:
                if error.error["code"] != "timeout":
                    raise
                raise CLIError("timeout", local_message("import_scan_timed_out"),
                               exit_code=TIMEOUT_EXIT) from None
            if not metered:
                return importer.run(paths, combine_bytes=combine_bytes, dry=dry)
        if combine_bytes:
            raise usage("This drive uploads each file separately. Omit --combine-bytes.")
        if retry_failed:
            raise usage("Use --resume for interrupted uploads. For files that permanently failed, "
                        "check what was stored and upload only the missing files.")
        if resume:
            result = uploader.resume_from(upload_path, True)
        else:
            files, skipped, errors = scan(paths, deadline=uploader.deadline)
            seen = set()
            for file in files:
                if file.rel in seen:
                    raise CLIError("import_duplicate_paths",
                                   local_message("import_duplicate_paths", file.rel), exit_code=2)
                seen.add(file.rel)
            plan = uploader.prepare(paths, recursive=True, include={f.path for f in files})
            for file in files:
                try:
                    stat = Path(file.path).stat()
                except OSError:
                    raise usage(local_message("import_source_changed")) from None
                if (stat.st_size, stat.st_mtime_ns) != (file.size, file.mtime_ns):
                    raise usage(local_message("import_source_changed"))
            plan["skipped"] = list({
                (item["path"], item["reason"]): item for item in skipped + plan["skipped"]
            }.values())
            plan["local_only"] = _local_only.report_of(plan["skipped"])
            plan["errors"] = [{k: v for k, v in e.items() if k != "rel"} for e in errors] + plan["errors"]
            if not plan["files"] and not dry and not plan["errors"]:
                raise usage("No eligible text files to import.")
            result = uploader.start(
                paths, recursive=True, dry=dry, wait=True, plan=plan,
                journal_path=upload_path, resume_command=importer.resume_command(paths),
            )
        if not dry and all(f.get("state") in {"accepted", "searchable"} and not f.get("error")
                           for f in result["files"]):
            result["directory_import_finished"] = True
            uploader.save()
        return result


def upload_with_import(
    runner: "ImportRun", uploader, paths, *, recursive, dry, wait, upload_timeout
):
    """Sends importable text files as one import and every other file through
    ``uploader`` (an UploadRun), whose folders are kept for those files.
    Returns None when the upload should go file by file instead."""
    path = runner.journal_path(paths)
    with _import_lock(path, dry):
        journal = Journal(path)
        if _active_upload(path) or (journal.last("plan") and not journal.last("closed")):
            raise usage(local_message("import_unfinished_exists"))
        if uploader.directory_import_uploads():
            # Keep the automatic import's transfer budget for large directories.
            uploader.deadline = runner.deadline
            return uploader.start(paths, recursive=recursive, dry=dry, wait=wait)
        return _upload_with_import(runner, uploader, paths, recursive, dry, wait, upload_timeout)


def _upload_with_import(runner, uploader, paths, recursive, dry, wait, upload_timeout):
    try:
        planned = runner.plan(paths, 0, False)
    except CLIError as error:
        if error.error["code"] == "import_duplicate_paths":
            return None
        if error.error["code"] == "timeout":
            raise CLIError("timeout", local_message("import_scan_timed_out"), exit_code=TIMEOUT_EXIT) from None
        raise
    imported = frozenset(f.path for c in planned[2] for d in c for f in d.members)
    if not imported:
        return None
    uploader.deadline = time.monotonic() + upload_timeout
    rest = uploader.prepare(paths, recursive, exclude=imported)
    # Checked before any file is sent, counting both parts against the drive.
    errors = runner.checks(
        planned[1],
        dry,
        len(rest["files"]),
        sum(f["body"]["size_bytes"] for f in rest["files"]),
        served=uploader.limits(),
    )
    uploader.deadline = time.monotonic() + upload_timeout
    upload = (
        uploader.start(paths, recursive=recursive, dry=dry, wait=wait, plan=rest)
        if rest["files"]
        else {"drive_id": runner.drive, **rest, **({"dry_run": True} if dry else {})}
    )
    runner.deadline = time.monotonic() + runner.timeout
    try:
        result = runner.run(
            paths, dry=dry, planned=planned, handoff=True, wait=wait, checked=True
        )
    except CLIError as error:
        if upload.get("run_id"):
            details = error.error["details"]
            error.error["details"] = {
                **(details if isinstance(details, dict) else {"cause": details}),
                "upload_run_id": upload["run_id"],
            }
        raise
    result["limits"] = runner.checked_limits
    errors = list(upload.get("errors", [])) + errors + list(result.get("errors", []))
    return {**upload, "transport": "import", "import": result, "errors": errors}
