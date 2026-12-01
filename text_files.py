"""Bounded text classification. File names never bypass byte validation."""
import codecs
import re
from pathlib import Path

SAMPLE_BYTES = 65_536
TEXT_SUFFIXES = frozenset("txt md markdown rst csv tsv json jsonl ndjson yaml yml toml ini cfg conf log xml html htm css scss sass less js jsx ts tsx mjs cjs py pyi rs go java c h cc cpp hpp cs sh bash zsh fish sql rb php swift kt kts scala pl lua r tex dockerfile makefile cmake gradle properties gitignore editorconfig".split())
BINARY_CONTROLS = re.compile(r"[\x00-\x08\x0b\x0e-\x1f\x7f]")


def candidate(path: Path) -> bool:
    suffix = path.suffix.lower().lstrip(".")
    return not suffix or suffix in TEXT_SUFFIXES


def text_format(path: Path) -> str | None:
    if not path.is_file() or path.is_symlink():
        return None
    suffix = path.suffix.lower().lstrip(".")
    # Existing explicit text formats retain their validation/error path.
    if suffix in ("txt", "md"):
        return suffix
    if not candidate(path):
        return None
    with path.open("rb") as stream:
        sample = stream.read(SAMPLE_BYTES + 1)
    try:
        decoder = codecs.getincrementaldecoder("utf-8-sig")("strict")
        text = decoder.decode(sample[:SAMPLE_BYTES], final=len(sample) <= SAMPLE_BYTES)
    except UnicodeDecodeError:
        return None
    return "txt" if text and not BINARY_CONTROLS.search(text) else None


def upload_format(path: Path) -> str:
    suffix = path.suffix.lower().lstrip(".")
    if suffix in ("pdf", "docx"):
        return suffix
    return text_format(path) or "file"
