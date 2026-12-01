"""Readable terminal output for command results.

main() uses this only when stdout is a terminal and --json is not given.
Each renderer returns the lines to print, or None for a value it does not
recognise; render() returns None on any error, so the caller falls back to
the JSON dump and a renderer bug cannot break a command.

Text that comes from the service (names, paths, snippets, errors) is untrusted:
control characters are replaced before anything is printed.
"""

from __future__ import annotations

import datetime as dt
import os
import re
import shutil
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

__all__ = ["Column", "is_tty", "render", "size", "table", "use_color", "when"]

UTC = dt.timezone.utc  # noqa: UP017 -- datetime.UTC needs Python 3.11; this package supports 3.10
SYMBOLS = {"ok": ("✓", "+"), "fail": ("✗", "x"), "warn": ("⚠", "!")}
_CODES = {
    "bold": "1",
    "dim": "2",
    "red": "31",
    "green": "32",
    "yellow": "33",
    "cyan": "36",
    "match": "1;33",
}
_KIND_STYLE: dict[str, tuple[str, ...]] = {
    "ok": ("green",),
    "warn": ("yellow",),
    "fail": ("red",),
}
_OK = frozenset(
    {
        "synced",
        "complete",
        "completed",
        "finished",
        "succeeded",
        "success",
        "searchable",
        "active",
        "indexed",
        "ready",
        "done",
        "saved",
    }
)
_WARN = frozenset(
    {
        "saving",
        "offline",
        "running",
        "pending",
        "queued",
        "processing",
        "in_progress",
        "uploading",
        "waiting",
        "indexing",
        "paused",
        "partial",
    }
)
_FAIL = frozenset(
    {
        "failed",
        "error",
        "needs_attention",
        "expired",
        "conflict",
        "quarantined",
        "orphaned",
        "missing",
        "cancelled",
        "canceled",
        "unavailable",
    }
)
_MIN_CELL = 6
_CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_UPDATE_KEYS = frozenset(
    {
        "installed_version",
        "new_version",
        "update_available",
        "moved",
        "package",
        "instructions",
        "mounts",
    }
)
_MOUNT_STATES = {
    "synced": ("ok", "synced"),
    "saving": ("warn", "saving"),
    "offline": ("warn", "offline"),
    "needs_attention": ("fail", "needs attention"),
    "not_mounted": (None, "stopped"),
}


def use_color(stream: Any = None) -> bool:
    """Colour is on for a terminal, unless NO_COLOR is set or TERM is dumb.
    FORCE_COLOR turns it on even when stdout is not a terminal; NO_COLOR still wins."""
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    if os.environ.get("TERM") == "dumb":
        return False
    return is_tty(stream)


def is_tty(stream: Any = None) -> bool:
    stream = sys.stdout if stream is None else stream
    try:
        return bool(stream.isatty())
    except (AttributeError, OSError, ValueError):
        return False


def _can_print(text: str, stream: Any) -> bool:
    encoding = getattr(stream, "encoding", None) or "ascii"
    try:
        text.encode(encoding)
    except (UnicodeEncodeError, LookupError):
        return False
    return True


def paint(text: str, *styles: str, color: bool) -> str:
    if not color or not text or not styles:
        return text
    return f"\x1b[{';'.join(_CODES[s] for s in styles)}m{text}\x1b[0m"


def _safe(text: str) -> str:
    """Replace terminal control characters, which service data can contain."""
    return _CONTROL.sub("�", text)


def _plain(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, int):
        return f"{value:,}"
    return " ".join(_safe(str(value)).split())


def size(n: float) -> str:
    """Human size with binary steps: 512 B, 1.2 KB, 1.2 GB."""
    value = float(n)
    unit = "B"
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if abs(value) < 1024 or unit == "PB":
            break
        value /= 1024
    if unit == "B":
        return f"{int(n)} B"
    return f"{value:.1f} {unit}"


def when(stamp: Any, now: dt.datetime | None = None) -> str:
    """'5 min ago', '3 h ago', '2 d ago', or the date for anything older."""
    if not isinstance(stamp, str) or not stamp:
        return "-"
    text = re.sub(
        r"\.(\d+)", lambda m: "." + m.group(1)[:6].ljust(6, "0"), stamp.strip()
    )
    try:
        moment = dt.datetime.fromisoformat(
            text[:-1] + "+00:00" if text.endswith("Z") else text
        )
    except ValueError:
        return _plain(stamp)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)  # naive stamps are UTC by contract
    now = now or dt.datetime.now(UTC)
    seconds = (now - moment).total_seconds()
    if seconds < 60:
        return "just now" if seconds >= 0 else moment.strftime("%Y-%m-%d")
    if seconds < 3600:
        return f"{int(seconds // 60)} min ago"
    if seconds < 86400:
        return f"{int(seconds // 3600)} h ago"
    if seconds < 30 * 86400:
        return f"{int(seconds // 86400)} d ago"
    return moment.strftime("%Y-%m-%d")


@dataclass(frozen=True)
class Column:
    """A table column. ``key`` is a field name or a function of the row.
    ``fixed`` columns (IDs, states) are never shortened to fit the width."""

    title: str
    key: Any
    right: bool = False
    fixed: bool = False
    style: Callable[[str, dict], Sequence[str]] | None = None


def _ellipsis(unicode: bool) -> str:
    return "…" if unicode else "..."


def _clip(text: str, width: int, unicode: bool = True) -> str:
    if len(text) <= width:
        return text
    mark = _ellipsis(unicode)
    if width <= len(mark):
        return text[:width]
    return text[: width - len(mark)] + mark


def _cell_text(column: Column, row: dict) -> str:
    raw = column.key(row) if callable(column.key) else row.get(column.key)
    return _plain(raw)


def _fit(widths: list[int], fixed: list[bool], available: int) -> list[int]:
    widths = list(widths)
    while sum(widths) > available:
        open_ = [i for i, w in enumerate(widths) if not fixed[i] and w > _MIN_CELL]
        if not open_:
            break
        widest = max(open_, key=lambda i: widths[i])
        widths[widest] -= 1
    return widths


def table(
    rows: list[dict],
    columns: list[Column],
    *,
    width: int = 80,
    color: bool = False,
    unicode: bool = True,
    gap: int = 2,
) -> list[str]:
    """Aligned columns, a bold header, and text cut to fit ``width``."""
    cells = [[_cell_text(c, row) for c in columns] for row in rows]
    widths = [
        max([len(c.title)] + [len(r[i]) for r in cells]) for i, c in enumerate(columns)
    ]
    available = max(width - gap * (len(columns) - 1), len(columns))
    widths = _fit(widths, [c.fixed for c in columns], available)

    def fmt(text: str, column: Column, index: int, styles: Sequence[str]) -> str:
        clipped = _clip(text, widths[index], unicode)
        body = paint(clipped, *styles, color=color)
        pad = " " * (widths[index] - len(clipped))
        return pad + body if column.right else body + pad

    lines = [
        (" " * gap)
        .join(fmt(c.title, c, i, ("bold",)) for i, c in enumerate(columns))
        .rstrip()
    ]
    for row, values in zip(rows, cells):
        parts = []
        for i, column in enumerate(columns):
            styles = tuple(column.style(values[i], row)) if column.style else ()
            parts.append(fmt(values[i], column, i, styles))
        lines.append((" " * gap).join(parts).rstrip())
    return lines


@dataclass(frozen=True)
class Look:
    color: bool
    width: int
    unicode: bool
    now: dt.datetime
    highlight: str | None = None

    def sym(self, kind: str) -> str:
        return SYMBOLS[kind][0 if self.unicode else 1]

    def paint(self, text: str, *styles: str) -> str:
        return paint(text, *styles, color=self.color)

    def ok(self, text: str) -> str:
        return f"{self.paint(self.sym('ok'), 'green')} {text}"

    def warn(self, text: str) -> str:
        return f"{self.paint(self.sym('warn'), 'yellow')} {self.paint(text, 'yellow')}"

    def fail(self, text: str) -> str:
        return f"{self.paint(self.sym('fail'), 'red')} {text}"


def _kind(state: Any) -> str | None:
    text = str(state or "").lower()
    if text in _OK:
        return "ok"
    if text in _WARN:
        return "warn"
    if text in _FAIL:
        return "fail"
    return None


def _state_label(state: Any, look: Look) -> str:
    text = _plain(state).replace("_", " ")
    kind = _kind(state)
    return f"{look.sym(kind)} {text}" if kind else text


def _state_style(state: Any) -> tuple[str, ...]:
    kind = _kind(state)
    return _KIND_STYLE.get(kind or "", ())


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _nested(value: Any, *keys: str) -> Any:
    for key in keys:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _count(n: int, one: str, many: str) -> str:
    return f"{n:,} {one if n == 1 else many}"


def _opt(fn: Callable[[Any], str], value: Any) -> str | None:
    return None if value is None else fn(value)


def _rel(stamp: Any, look: Look) -> str | None:
    return None if stamp is None else when(stamp, look.now)


def _kv(rows: list[tuple[str, Any]], look: Look) -> list[str]:
    items = [
        (label, value) for label, value in rows if value is not None and value != ""
    ]
    if not items:
        return []
    width = max(len(label) for label, _ in items)
    return [
        f"{look.paint(label.ljust(width), 'dim')}  {_plain(value)}"
        for label, value in items
    ]


def _error_text(error: Any) -> str:
    if isinstance(error, dict):
        return _plain(error.get("message") or error.get("code") or error)
    return _plain(error)


def _pages(
    value: dict, columns: list[Column], look: Look, one: str, many: str
) -> list[str] | None:
    rows = value.get("data")
    if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
        return None
    if rows:
        lines = table(
            rows, columns, width=look.width, color=look.color, unicode=look.unicode
        )
        lines.append(look.paint(_count(len(rows), one, many), "dim"))
    else:
        lines = [f"No {many}."]
    if value.get("complete") is False:
        lines.append(
            look.warn(f"Not every {one} is listed yet. Use --all to read every page.")
        )
    cursor = value.get("next_cursor")
    if isinstance(cursor, str) and cursor:
        lines.append(look.paint(f"More: add --cursor {_plain(cursor)}", "dim"))
    return lines


def _detail(title: str, rows: list[tuple[str, Any]], look: Look) -> list[str]:
    return [look.paint(_plain(title), "bold"), *_kv(rows, look)]


def _receipt(value: dict, look: Look) -> list[str]:
    documents = value.get("documents")
    count = len(documents) if isinstance(documents, list) else None
    head = (
        look.ok("Accepted")
        if count is None
        else look.ok(f"Accepted {_count(count, 'document', 'documents')}")
    )
    return [head, *_kv([("Operation", value.get("operation_id"))], look)]


# ---------------------------------------------------------------- renderers


def _whoami(value: Any, look: Look) -> list[str] | None:
    if not isinstance(value, dict):
        return None
    rows = [
        ("Account", value.get("email") or _nested(value, "user", "email")),
        ("Workspace", value.get("workspace_id")),
        ("Permission", value.get("permission")),
        ("Default drive", value.get("default_drive_id")),
        ("API version", value.get("default_version")),
        (
            "Latest CLI",
            _nested(value, "compatibility", "cli", "latest_stable_cli_version"),
        ),
    ]
    if not any(v for _, v in rows[:4]):
        return None
    return _kv(rows, look)


def _limits(value: Any, look: Look) -> list[str] | None:
    if not isinstance(value, dict) or "max_file_bytes" not in value:
        return None
    return _kv(
        [
            (
                "Documents per drive",
                _opt(lambda n: f"{n:,}", value.get("max_drive_documents")),
            ),
            ("Source bytes per drive", _opt(size, value.get("max_drive_source_bytes"))),
            ("Largest file", _opt(size, value.get("max_file_bytes"))),
            ("Largest text", _opt(size, value.get("max_text_bytes"))),
        ],
        look,
    )


def _drive(value: Any, look: Look) -> list[str] | None:
    if not isinstance(value, dict):
        return None
    if isinstance(value.get("data"), list):
        deleted = any(isinstance(r, dict) and "deleted_at" in r for r in value["data"])
        columns = [Column("Name", "name"), Column("ID", "id", fixed=True)]
        if deleted:
            columns += [
                Column(
                    "Deleted", lambda r: _rel(r.get("deleted_at"), look), fixed=True
                ),
                Column(
                    "Recoverable until",
                    lambda r: _rel(r.get("recoverable_until"), look),
                    fixed=True,
                ),
            ]
        else:
            columns += [
                Column(
                    "Status",
                    lambda r: _state_label(r.get("status"), look),
                    fixed=True,
                    style=lambda _t, r: _state_style(r.get("status")),
                ),
                Column("Documents", "document_count", right=True, fixed=True),
            ]
        return _pages(value, columns, look, "drive", "drives")
    if "stored_bytes" in value and "document_count" in value and "id" not in value:
        return _kv(
            [
                ("Documents", _opt(lambda n: f"{n:,}", value.get("document_count"))),
                ("Source size", _opt(size, value.get("source_bytes"))),
                ("Stored size", _opt(size, value.get("stored_bytes"))),
                (
                    "Deleted documents",
                    _opt(lambda n: f"{n:,}", value.get("deleted_document_count")),
                ),
                ("Deleted size", _opt(size, value.get("deleted_source_bytes"))),
            ],
            look,
        )
    if set(value) == {"drive_id"}:
        return [look.ok(f"Default drive set to {_plain(value['drive_id'])}.")]
    if "operation_id" in value and "documents" in value:
        return _receipt(value, look)
    if "id" in value and "name" in value:
        return _detail(
            value["name"],
            [
                ("ID", value.get("id")),
                (
                    "Status",
                    _state_label(value.get("status"), look)
                    if value.get("status")
                    else None,
                ),
                ("Documents", _opt(lambda n: f"{n:,}", value.get("document_count"))),
                (
                    "Indexed",
                    _opt(lambda n: f"{n:,}", value.get("indexed_document_count")),
                ),
                ("Mode", value.get("mode")),
                (
                    "Full text",
                    _opt(lambda b: "yes" if b else "no", value.get("full_text")),
                ),
                ("Last searchable", _rel(value.get("last_searchable_at"), look)),
                ("Deleted", _rel(value.get("deleted_at"), look)),
                ("Recoverable until", _rel(value.get("recoverable_until"), look)),
            ],
            look,
        )
    return None


def _folder(value: Any, look: Look) -> list[str] | None:
    if not isinstance(value, dict):
        return None
    if isinstance(value.get("data"), list):
        columns = [
            Column("Folder", lambda r: r.get("path") or r.get("name")),
            Column("ID", "id", fixed=True),
        ]
        return _pages(value, columns, look, "folder", "folders")
    if "operation_id" in value and "folders_total" in value:
        done = value.get("state") == "finished"
        total = value.get("documents_total")
        deleted = value.get("documents_deleted")
        head = (look.ok if done else look.warn)(
            f"Deleted {_count(deleted or 0, 'file', 'files')} of {_count(total or 0, 'file', 'files')}"
            f" in {_count(value.get('folders_total') or 0, 'folder', 'folders')}."
            if done
            else f"Folder deletion {_plain(value.get('state'))}: "
            f"{deleted or 0:,} of {total or 0:,} files removed."
        )
        return [head, *_kv([("Operation", value.get("operation_id"))], look)]
    if "operation_id" in value and "documents" in value:
        return _receipt(value, look)
    if "id" in value and "name" in value:
        return _detail(
            value["name"],
            [
                ("ID", value.get("id")),
                ("Path", value.get("path")),
                ("Created", _rel(value.get("created_at"), look)),
            ],
            look,
        )
    return None


def _document(value: Any, look: Look) -> list[str] | None:
    if not isinstance(value, dict):
        return None
    if isinstance(value.get("data"), list):
        columns = [
            Column("Name", lambda r: r.get("filename") or r.get("external_id")),
            Column("ID", "id", fixed=True),
            Column(
                "Size",
                lambda r: _opt(size, r.get("source_bytes")),
                right=True,
                fixed=True,
            ),
            Column("Updated", lambda r: _rel(r.get("updated_at"), look), fixed=True),
        ]
        return _pages(value, columns, look, "document", "documents")
    if "idempotency_key" in value:
        lines = [
            look.ok("Delete accepted."),
            *_kv([("Idempotency key", value["idempotency_key"])], look),
        ]
        if isinstance(value.get("operation"), dict):
            lines += _operation(value["operation"], look) or []
        return lines
    if "operation_id" in value and "documents" in value:
        return _receipt(value, look)
    if "id" in value and ("filename" in value or "external_id" in value):
        return _detail(
            value.get("filename") or value.get("external_id") or "",
            [
                ("ID", value.get("id")),
                ("Format", value.get("source_format")),
                ("Size", _opt(size, value.get("source_bytes"))),
                ("Folder", value.get("folder_id")),
                ("Text", value.get("text_status")),
                ("Updated", _rel(value.get("updated_at"), look)),
                ("Created", _rel(value.get("created_at"), look)),
            ],
            look,
        )
    return None


def _operation(value: Any, look: Look) -> list[str] | None:
    if not isinstance(value, dict) or "status" not in value or "id" not in value:
        return None
    progress = _dict(value.get("progress"))
    error = None
    if value.get("error_code") or value.get("error_message"):
        error = f"{_plain(value.get('error_code'))}: {_plain(value.get('error_message'))}".strip(
            ": "
        )
    return _detail(
        f"Operation {_plain(value['id'])}",
        [
            ("Status", _state_label(value["status"], look)),
            ("Documents", _opt(lambda n: f"{n:,}", value.get("document_count"))),
            ("Accepted", _opt(lambda n: f"{n:,}", progress.get("accepted_documents"))),
            ("Indexed", _opt(lambda n: f"{n:,}", progress.get("indexed_documents"))),
            ("Failed", _opt(lambda n: f"{n:,}", progress.get("failed_documents"))),
            ("Created", _rel(value.get("created_at"), look)),
            ("Completed", _rel(value.get("completed_at"), look)),
            ("Error", error),
        ],
        look,
    )


def _transfer(value: Any, look: Look) -> list[str] | None:
    """An upload or import run: files, bytes, skipped and per-file errors."""
    if not isinstance(value, dict):
        return None
    if "upload_id" in value and "files" not in value:
        return _upload_status(value, look)
    imported = None
    if value.get("transport") == "import" and isinstance(value.get("import"), dict):
        imported = value["import"]
    elif "import_id" in value:
        imported = value
    files = value.get("files") if isinstance(value.get("files"), list) else None
    if imported is None and files is None:
        return None
    files = files or []
    count = imported.get("file_count") if imported else len(files)
    total = (
        imported.get("source_bytes")
        if imported
        else sum(
            f["body"].get("size_bytes", 0)
            for f in files
            if isinstance(f, dict) and isinstance(f.get("body"), dict)
        )
    )
    skipped = value.get("skipped", imported.get("skipped") if imported else None)
    skipped_count = len(skipped) if isinstance(skipped, list) else 0
    # (path, error) pairs: a file's error sits on the file, the others carry their path.
    errors: list[tuple[Any, Any]] = [
        (f.get("path"), f["error"])
        for f in files
        if isinstance(f, dict) and f.get("error")
    ]
    for field in ("errors", "folder_errors"):
        for entry in _list(value.get(field)):
            if isinstance(entry, dict):
                errors.append((entry.get("path"), entry.get("error", entry)))
    title = "Import" if imported else "Upload"
    ident = _plain(value.get("run_id") or (imported or {}).get("import_id") or "")
    lines = [look.paint(f"{title} {ident}".strip(), "bold")]
    summary = f"{_count(count or 0, 'file', 'files')} · {size(total or 0)}"
    if imported and isinstance(imported.get("documents"), int):
        summary += f" · {_count(imported['documents'], 'document', 'documents')}"
    if errors:
        lines.append(look.warn(f"{summary} · {_count(len(errors), 'error', 'errors')}"))
    else:
        lines.append(look.ok(summary))
    if skipped_count:
        lines.append(
            look.paint(
                f"Skipped {skipped_count:,} (not uploaded; they stay on this machine).",
                "dim",
            )
        )
    for path, error in errors:
        lines.append(look.fail(f"{_plain(path)}: {_error_text(error)}".lstrip(": ")))
    return lines


def _upload_status(value: dict, look: Look) -> list[str] | None:
    if not isinstance(value.get("status"), str):
        return None
    warnings = _list(value.get("warnings"))
    error = None
    if value.get("error_code") or value.get("error_message"):
        error = f"{_plain(value.get('error_code'))}: {_plain(value.get('error_message'))}".strip(
            ": "
        )
    return _detail(
        f"Upload {_plain(value.get('upload_id'))}",
        [
            ("Status", _state_label(value["status"], look)),
            ("File", value.get("filename")),
            ("Document", value.get("document_id")),
            ("Operation", value.get("operation_id")),
            ("Error", error),
            ("Warnings", "; ".join(_plain(w) for w in warnings) or None),
        ],
        look,
    )


_MATCH_SPACE = re.compile(r"\s*\n\s*")


def _line_text(text: Any) -> str:
    return (
        _MATCH_SPACE.sub(" ⏎ ", _safe(str(text or ""))).replace("\t", "    ").rstrip()
    )


def _highlight(text: str, pattern: str | None, look: Look) -> str:
    if not look.color or not pattern:
        return text
    try:
        regex = re.compile(pattern, re.IGNORECASE)
    except re.error:
        return text
    return regex.sub(
        lambda m: look.paint(m.group(0), "match") if m.group(0) else "", text
    )


def _context_line(
    number: int, text: Any, look: Look, width: int, pattern: str | None, current: bool
) -> str:
    body = _clip(_line_text(text), width, look.unicode)
    if current:
        line = (
            f"  {look.paint(f'{number:>6}', 'bold')}  {_highlight(body, pattern, look)}"
        )
    else:
        line = f"  {look.paint(f'{number:>6}', 'dim')}  {look.paint(body, 'dim')}"
    return line.rstrip()


def _match_lines(match: dict, look: Look, pattern: str | None) -> list[str]:
    path = _plain(match.get("path") or match.get("filename") or "(unnamed)")
    start = match.get("start_line") if _is_int(match.get("start_line")) else None
    heading = look.paint(path, "cyan")
    if start is not None:
        heading += look.paint(f":{start}", "dim")
    if match.get("kind") not in (None, "", "content"):
        heading += look.paint(f"  ({_plain(match['kind'])} match)", "dim")
    width = max(10, look.width - 9)
    if start is None:
        body = _clip(_line_text(match.get("text")), width, look.unicode)
        return [heading, f"      {_highlight(body, pattern, look)}"]
    before = _list(match.get("before"))
    after = _list(match.get("after"))
    lines = [heading]
    first = start - len(before)
    lines += [
        _context_line(first + i, line, look, width, None, False)
        for i, line in enumerate(before)
    ]
    lines.append(_context_line(start, match.get("text"), look, width, pattern, True))
    lines += [
        _context_line(start + 1 + i, line, look, width, None, False)
        for i, line in enumerate(after)
    ]
    return lines


def _search(value: Any, look: Look, pattern: str | None) -> list[str] | None:
    if not isinstance(value, dict) or not isinstance(value.get("results"), list):
        return None
    results = value["results"]
    if not all(isinstance(r, dict) for r in results):
        return None
    lines: list[str] = []
    for index, match in enumerate(results):
        if index:
            lines.append("")
        lines.extend(_match_lines(match, look, pattern))
    if not results:
        lines.append("No matches.")
    else:
        lines.append("")
        lines.append(look.paint(_count(len(results), "match", "matches"), "dim"))
    state = _nested(value, "index", "state")
    if state and str(state) not in ("ready", "complete", "searchable"):
        lines.append(
            look.warn(
                f"Search index is {_plain(state).replace('_', ' ')}; results may be incomplete."
            )
        )
    cursor = value.get("next_cursor")
    if value.get("complete") is False:
        if isinstance(cursor, str) and cursor:
            lines.append(
                look.warn(
                    f"The search stopped before covering the whole drive. Continue with --cursor {_plain(cursor)}."
                )
            )
        else:
            lines.append(
                look.warn(
                    "The index is still catching up; more matches may appear later."
                )
            )
    elif isinstance(cursor, str) and cursor:
        lines.append(look.paint(f"More: add --cursor {_plain(cursor)}", "dim"))
    return lines


def _file(value: Any, look: Look) -> list[str] | None:
    if not isinstance(value, dict):
        return None
    if isinstance(value.get("data"), list):
        columns = [
            Column("Path", lambda r: r.get("path")),
            Column(
                "Size",
                lambda r: _opt(size, r.get("size_bytes")),
                right=True,
                fixed=True,
            ),
            Column("Format", "format", fixed=True),
            Column("Search", lambda r: _mark(r.get("searchable"), look), fixed=True),
            Column("ID", "document_id", fixed=True),
        ]
        return _pages(value, columns, look, "file", "files")
    if isinstance(value.get("text"), str):
        return _file_text(value, look)
    if {"document_id", "path", "size_bytes", "etag"} <= set(value):
        return [
            look.ok(f"Saved {_plain(value['path'])}"),
            *_kv(
                [
                    ("Document", value.get("document_id")),
                    ("Size", _opt(size, value.get("size_bytes"))),
                    ("Revision", value.get("etag")),
                ],
                look,
            ),
        ]
    if "url" in value and "expires_at" in value:
        return [
            look.paint(f"Link expires {when(value['expires_at'], look.now)}", "dim"),
            _safe(str(value["url"])),
        ]
    if "upload_id" in value and "base_revision" in value:
        return [
            look.ok("Edit accepted."),
            *_kv(
                [
                    ("Document", value.get("document_id")),
                    ("Operation", value.get("operation_id")),
                    ("State", value.get("state")),
                    ("Bytes", _opt(size, value.get("size_bytes"))),
                ],
                look,
            ),
        ]
    return None


def _mark(flag: Any, look: Look) -> str | None:
    if flag is True:
        return look.sym("ok")
    if flag is False:
        return look.sym("fail")
    return None


def _file_text(value: dict, look: Look) -> list[str]:
    text = value["text"]
    if not text:
        return [look.paint("(empty)", "dim")]
    lines = [_safe(line.rstrip("\r")) for line in text.split("\n")]
    if lines and lines[-1] == "" and text.endswith("\n"):
        lines.pop()
    next_line = value.get("next_line")
    if _is_int(next_line):
        start, end, total = (
            value.get("start_line"),
            value.get("end_line"),
            value.get("total_lines"),
        )
        span = (
            f"Lines {start:,}-{end:,}"
            if _is_int(start) and _is_int(end)
            else "Lines shown"
        )
        of = f" of {total:,}" if _is_int(total) else ""
        lines.append(
            look.paint(f"{span}{of}. Continue with --start-line {next_line}.", "dim")
        )
    return lines


def _config(value: Any, look: Look) -> list[str] | None:
    if not isinstance(value, dict):
        return None
    if isinstance(value.get("settings"), dict) and "profile" in value:
        lines = _kv(
            [
                ("Profile", value["profile"]),
                ("Settings from", value.get("settings_source")),
            ],
            look,
        )
        settings = value["settings"]
        lines += _kv(
            [
                (key, "(unset)" if settings[key] is None else settings[key])
                for key in sorted(settings)
            ],
            look,
        )
        return lines
    if "effective_profile" in value:
        return _kv(
            [
                ("Profile", value.get("effective_profile")),
                ("Saved default", value.get("saved_default_profile")),
                ("Environment override", value.get("environment_override")),
            ],
            look,
        )
    if len(value) == 1:
        ((name, item),) = value.items()
        if isinstance(name, str):
            return _kv([(name, "(unset)" if item is None else item)], look)
    return None


def _workspace(value: Any, look: Look) -> list[str] | None:
    if not isinstance(value, dict):
        return None
    if isinstance(value.get("data"), list):
        columns = [Column("Name", "name"), Column("ID", "id", fixed=True)]
        return _pages(value, columns, look, "workspace", "workspaces")
    if set(value) == {"workspace_id"}:
        return [look.ok(f"Workspace set to {_plain(value['workspace_id'])}.")]
    if "default_drive_id" in value:
        return _kv(
            [
                ("Default drive", value.get("default_drive_id")),
                ("Version", value.get("version")),
            ],
            look,
        )
    if "id" in value and "name" in value:
        return _detail(
            value["name"],
            [
                ("ID", value.get("id")),
                ("Organization", value.get("organization_id")),
            ],
            look,
        )
    return None


def _keys(value: Any, look: Look) -> list[str] | None:
    if not isinstance(value, dict):
        return None
    if isinstance(value.get("data"), list):
        columns = [
            Column("Name", "name"),
            Column("ID", "id", fixed=True),
            Column("Permission", "permission", fixed=True),
            Column("Expires", lambda r: _rel(r.get("expires_at"), look), fixed=True),
        ]
        return _pages(value, columns, look, "key", "keys")
    if "permission" in value and "id" in value and "name" in value:
        lines = _detail(
            value["name"],
            [
                ("ID", value.get("id")),
                ("Permission", value.get("permission")),
                ("Expires", _rel(value.get("expires_at"), look)),
            ],
            look,
        )
        if "secret" in value:
            lines.append(look.warn("Shown once. Store it now."))
            lines.append(_safe(str(value["secret"])))
        return lines
    return None


def _login(value: Any, look: Look) -> list[str] | None:
    if not isinstance(value, dict) or value.get("logged_in") is not True:
        return None
    identity = _dict(value.get("identity"))
    email = identity.get("email") or _nested(identity, "user", "email")
    head = look.ok("Signed in" + (f" as {_plain(email)}." if email else "."))
    return [head, *_kv([("Credential", value.get("kind"))], look)]


def _logout(value: Any, look: Look) -> list[str] | None:
    if not isinstance(value, dict) or value.get("logged_out") is not True:
        return None
    lines = [look.ok("Signed out.")]
    if isinstance(value.get("mounts"), list) and value["mounts"]:
        lines.append(f"Stopped {_count(len(value['mounts']), 'mount', 'mounts')}.")
    if value.get("note"):
        lines.append(_plain(value["note"]))
    return lines


def _update(value: Any, look: Look) -> list[str] | None:
    if not isinstance(value, dict) or "installed_version" not in value:
        return None
    if not set(value) <= _UPDATE_KEYS:
        return None
    lines = _kv(
        [
            ("Installed", value.get("installed_version")),
            ("Available", value.get("new_version")),
            ("Update available", value.get("update_available")),
            ("Package", value.get("package")),
        ],
        look,
    )
    if isinstance(value.get("mounts"), list):
        lines.append(f"Mounts checked: {len(value['mounts'])}.")
    if value.get("instructions"):
        lines.append(_plain(value["instructions"]))
    return lines


def _unmount(value: Any, look: Look) -> list[str] | None:
    if not isinstance(value, dict) or value.get("unmounted") is not True:
        return None
    return [look.ok(f"Unmounted {_plain(value.get('folder'))}.")]


def _mounts(value: Any, look: Look) -> list[str] | None:
    if not isinstance(value, dict) or not isinstance(value.get("mounts"), list):
        return None
    mounts = [m for m in value["mounts"] if isinstance(m, dict)]
    if len(mounts) != len(value["mounts"]):
        return None
    if not mounts:
        lines = ["No Flashdrive mounts."]
    else:

        def mount_state(row: dict) -> tuple[str | None, str]:
            raw = _plain(row.get("state")) or "unknown"
            return _MOUNT_STATES.get(raw, (_kind(raw), raw.replace("_", " ")))

        def state_text(row: dict) -> str:
            kind, label = mount_state(row)
            return f"{look.sym(kind)} {label}" if kind else label

        def state_styles(row: dict) -> tuple[str, ...]:
            kind, _label = mount_state(row)
            return _KIND_STYLE.get(kind or "", ())

        columns = [
            Column("Folder", "folder"),
            Column(
                "State", state_text, fixed=True, style=lambda _t, r: state_styles(r)
            ),
            Column(
                "Unsaved", lambda r: _count_of(r.get("unsaved")), right=True, fixed=True
            ),
            Column(
                "Conflicts",
                lambda r: _count_of(r.get("conflicts")),
                right=True,
                fixed=True,
            ),
            Column("Drive", lambda r: r.get("drive_name") or r.get("drive")),
        ]
        lines = table(
            mounts, columns, width=look.width, color=look.color, unicode=look.unicode
        )
        for row in mounts:
            if row.get("last_error"):
                lines.append(
                    look.fail(
                        f"{_plain(row.get('folder'))}: {_error_text(row['last_error'])}"
                    )
                )
    helper = value.get("installed_helper")
    if isinstance(helper, dict):
        if helper.get("found") is False:
            lines.append(look.warn("The mount helper is not installed."))
        elif helper.get("compatible") is False:
            lines.append(
                look.warn("The installed mount helper is not compatible with this CLI.")
            )
    return lines


def _count_of(value: Any) -> str | None:
    if isinstance(value, list):
        return f"{len(value):,}"
    if _is_int(value):
        return f"{value:,}"
    return None


RENDERERS: dict[str, Callable[[Any, Look], list[str] | None]] = {
    "whoami": _whoami,
    "limits": _limits,
    "workspace": _workspace,
    "keys": _keys,
    "operation": _operation,
    "drive": _drive,
    "import": _transfer,
    "upload": _transfer,
    "grep": lambda v, look: _search(v, look, look.highlight),
    "fulltext": lambda v, look: _search(v, look, _terms(look.highlight)),
    "file": _file,
    "folder": _folder,
    "document": _document,
    "config": _config,
    "login": _login,
    "logout": _logout,
    "update": _update,
    "unmount": _unmount,
    "mounts": _mounts,
}


def _terms(query: str | None) -> str | None:
    words = [w for w in (query or "").split() if w]
    return "|".join(re.escape(w) for w in words) or None


def render(
    command: str,
    value: Any,
    *,
    highlight: str | None = None,
    color: bool | None = None,
    width: int | None = None,
    unicode: bool | None = None,
    now: dt.datetime | None = None,
) -> str | None:
    """The terminal text for a command's value, or None to print JSON instead.

    ``highlight`` is the search the command ran (a regex for grep, words for
    fulltext); its matches are marked when colour is on. Never raises."""
    try:
        renderer = RENDERERS.get(command)
        if renderer is None:
            return None
        stream = sys.stdout
        look = Look(
            color=use_color(stream) if color is None else color,
            width=(
                shutil.get_terminal_size((80, 24)).columns if width is None else width
            ),
            unicode=_can_print("✓⚠✗…", stream) if unicode is None else unicode,
            now=now or dt.datetime.now(UTC),
            highlight=highlight,
        )
        lines = renderer(value, look)
        if not lines:
            return None
        text = "\n".join(lines)
        # Characters the terminal cannot show become "?" instead of a print() error.
        encoding = getattr(stream, "encoding", None) or "utf-8"
        return text.encode(encoding, "replace").decode(encoding, "replace")
    except Exception:  # noqa: BLE001 -- a renderer bug must never break a command
        return None
