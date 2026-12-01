"""Flashdrive terminal interface."""

from ._messages import local_message

import argparse
import base64
import getpass
import json
import math
import os
import re
import sys
import time
import uuid
from pathlib import Path

from ._channel import CHANNEL
from ._version import __version__
from .api import API, ident, response_fields, remaining, document_revision, file_revision
from .config import Config, FIELDS, origin
from .browser_login import browser_login, browser_logout, store_session, auth_request
from .errors import TIMEOUT_EXIT, CLIError, exit_status, processing, usage
from .mount_sync import CONFLICT_EXIT
from .imports import ImportRun, large, run_directory_import, upload_with_import
from .notices import due
from .updates import Checker, install, refusal_context, rerun, update_command
from . import releases
from . import mount as mounts
from . import render
from packaging.version import Version
from flashdrive import _local_only
from .config import private_write
from .uploads import UploadRun, poll


RETIRED_FOLDER_COMMANDS = frozenset({"pull", "push", "workcopy-status", "workcopy-budget"})


def refuse_folder_sync(command):
    """Reject retired commands before inspecting a session or local paths."""
    if command in RETIRED_FOLDER_COMMANDS:
        raise usage(local_message("folder_sync_retired"))


class Parser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        kwargs["allow_abbrev"] = False
        super().__init__(*args, **kwargs)

    def error(self, message):
        raise usage(message)


def parsers(upload_action=None):
    global_parser = Parser(add_help=False, allow_abbrev=False)
    for name in ("profile", "base-url", "workspace", "drive", "folder", "organization"):
        global_parser.add_argument("--" + name)
    for name in ("json", "no-update-notice", "yes"):
        global_parser.add_argument("--" + name, action="store_true")
    global_parser.add_argument(
        "--output", choices=["auto", "json", "table"],
        help="Terminal output: table (readable text), json (as in a pipe); default auto: text on a terminal",
    )
    parser = Parser(
        prog="flashdrive",
        description="Upload, organize and search Flashdrive content.",
        allow_abbrev=False,
        epilog="Global flags (before or after commands): --profile --base-url --workspace --drive --folder --organization --json --output {auto,json,table} --no-update-notice --yes",
    )
    # A staging build says so (its defaults are the staging host).
    parser.add_argument(
        "--version", action="version",
        version=__version__ if CHANNEL == "production" else f"{__version__} ({CHANNEL})",
    )
    commands = parser.add_subparsers(dest="command", required=True, parser_class=Parser)
    login = commands.add_parser(
        "login",
        help="Sign in through your browser, or save a workspace API key",
    )
    login.add_argument(
        "--api-key",
        action="store_true",
        help="Read a workspace API key instead of a human access token",
    )
    login.add_argument(
        "--token-stdin",
        action="store_true",
        help="Read the secret from stdin rather than a hidden prompt",
    )
    login.add_argument(
        "--access-token",
        action="store_true",
        help="Save an existing access token instead of opening the browser",
    )
    login.add_argument(
        "--no-browser",
        action="store_true",
        help="Print the sign-in URL without opening it; use a browser on this computer",
    )
    login.add_argument(
        "--timeout",
        type=float,
        default=300,
        help="Seconds to wait for browser sign-in (default: 300, maximum: 300)",
    )
    for cmd in ("logout", "whoami"):
        commands.add_parser(cmd)
    update = commands.add_parser(
        "update",
        help="Upgrade the CLI in place with the installer that installed it",
        description="Compare this CLI with the current release the service reports, "
        "and upgrade it with pipx or pip, whichever installed it.",
    )
    update.add_argument(
        "--check", action="store_true", help="Report whether an update is available"
    )
    update.add_argument(
        "--allow-major", action="store_true", help="Allow a compatible stable release from a new CLI major version"
    )
    commands.add_parser(
        "limits",
        help="Show the service's drive and file limits (enforced by the service)",
    )
    config = commands.add_parser("config")
    config.add_argument("action", choices=["get", "set", "list", "use"])
    config.add_argument("name", nargs="?")
    config.add_argument("value", nargs="?")
    excludes = commands.add_parser("mount-excludes", help="Keep dependency directories local to this machine")
    excludes.add_argument("action", choices=["list", "add", "remove"])
    excludes.add_argument("directories", nargs="*", help="Directory names or relative directory paths, matched at any depth")
    for group, choices in {
        "workspace": [
            "list",
            "create",
            "get",
            "rename",
            "use",
            "overview",
            "default-drive",
        ],
        "drive": ["list", "deleted", "create", "get", "rename", "delete", "deletion", "restore", "use", "metrics", "usage"],
        "folder": ["list", "create", "get", "rename", "move", "ensure", "delete", "continue-delete"],
        "document": ["list", "get", "delete", "replace", "move", "delete-many"],
        "file": ["list", "glob", "read", "cat", "get", "link", "patch", "edit"],
        "keys": ["list", "create", "revoke"],
        "sandbox-token": ["create", "list", "extend", "revoke"],
    }.items():
        p = commands.add_parser(group)
        actions = p.add_subparsers(dest="action", required=True, parser_class=Parser)
        for action in choices:
            command = actions.add_parser(action)
            command.add_argument("values", nargs="*")
            if group == "file" and action == "read":
                command.add_argument("--start-line", type=int, help="First line, counting from 1")
                command.add_argument("--line-count", type=int, help="Lines to read (default 500, at most 2000)")
                command.add_argument("--offset", type=int, help="Byte range: first byte, counting from 0")
                command.add_argument("--length", type=int, help="Byte range: bytes to read (at most 32768)")
                command.add_argument("--revision", help="Fail if the file's revision differs")
                command.add_argument("--raw", action="store_true", help="Print only the text")
            if group == "file" and action == "cat":
                command.add_argument("--bytes", dest="byte_range", required=True, help="Bytes of the original to print: A-B (inclusive), A- or -N (the last N), at most 64 MiB")
            if group == "file" and action == "patch":
                where = command.add_mutually_exclusive_group(required=True)
                where.add_argument("--offset", type=int, help="Write at this byte (at most the file's size)")
                where.add_argument("--append", action="store_true", help="Write at the end of the file")
                command.add_argument("--truncate", type=int, help="Cut the file to this many bytes first")
                command.add_argument("--revision", help="Required revision from your original file read")
                command.add_argument("--idempotency-key", help="Reuse to retry the same edit")
                command.add_argument("--processing-timeout", type=float, default=3600,
                                     help="Total seconds for the edit, including continuation (default 3600)")
            if group == "file" and action == "edit":
                command.add_argument("--old", action="append", default=[],
                                     help="Exact text that occurs once in the file (repeat with --new for more edits)")
                command.add_argument("--new", action="append", default=[], help="Text that replaces the --old before it")
                command.add_argument("--edits", help='A JSON list of {"old", "new"} edits from a file, or - for stdin')
                command.add_argument("--revision", help="Required revision from your original file read")
                command.add_argument("--idempotency-key", help="Reuse to retry the same edit")
            if group == "file" and action == "link":
                command.add_argument("--ttl", type=int, help="Seconds the link works, 60 to 3600 (default 900)")
            if action in {"list", "deleted"} or (group == "file" and action == "glob"):
                command.add_argument("--limit", type=int, default=50)
                command.add_argument("--cursor")
                command.add_argument(
                    "--all", action="store_true", help="Fetch every page"
                )
            if group == "sandbox-token" and action == "create":
                command.add_argument(
                    "--access", choices=["read", "read_write"], default="read",
                    help="read (default) or read_write",
                )
                command.add_argument("--name")
                command.add_argument("--out", help="Save the token to this file, readable only by you")
                command.add_argument("--print", dest="print_token", action="store_true", help="Show the token once in the output")
            if group == "sandbox-token" and action in {"create", "extend"}:
                command.add_argument(
                    "--ttl-seconds", type=int,
                    help="Lifetime from now, 300 to 43200 seconds (default 3600)",
                )
            if group == "sandbox-token" and action == "list":
                command.add_argument("--state", choices=["live", "recent"], default="live")
            if group == "keys" and action == "create":
                command.add_argument(
                    "--permission", choices=["search", "read_write"], default="search"
                )
                command.add_argument("--expires-at")
            if group == "document" and action == "move":
                command.add_argument("--to", help="Destination folder, or root for the drive's top level")
                command.add_argument("--name", help="New file name")
            if group == "document" and action in {"move", "replace", "delete"}:
                command.add_argument("--expected-revision", type=document_revision, help="Revision from your earlier read; a newer file returns stale_version")
            if group == "document" and action == "delete-many":
                # Positional values are DOCUMENT_ID:REVISION pairs.
                command.description = (
                    "Move up to 1,000 files to the trash in one request, all or none: "
                    "each file is DOCUMENT_ID:REVISION, the revision from your earlier read. "
                    "A file missing or at another revision refuses the whole request and nothing is deleted. "
                    "The files stay in the trash for one hour, as with any delete."
                )
                command.add_argument(
                    "--documents",
                    help='A JSON list of {"id", "expected_revision"} from a file, or - for stdin',
                )
                command.add_argument("--idempotency-key", help="Reuse to retry the same delete")
                command.add_argument("--wait", action="store_true", help="Wait until the delete's operation finishes")
                command.add_argument("--timeout", type=float, default=600, help="Seconds to wait with --wait (default 600)")
            if group == "folder" and action == "move":
                command.add_argument("--to", help="New parent folder, or root for the drive's top level")
                command.add_argument("--name", help="Also rename the folder")
            if group == "folder" and action == "delete":
                command.add_argument(
                    "--recursive",
                    action="store_true",
                    help="Delete the folder with its subfolders and every file in them (cannot be undone)",
                )
                command.add_argument(
                    "--no-wait",
                    action="store_true",
                    help="With --recursive, return after starting; finish with: folder continue-delete OPERATION_ID",
                )
            if group == "drive" and action == "create":
                command.add_argument("--wait", action="store_true")
                command.add_argument("--timeout", type=float, default=600)
    upload = commands.add_parser(
        "upload",
        help="Upload files; use upload status/resume <id> for progress and recovery",
    )
    upload.add_argument("paths", nargs="+")
    upload.set_defaults(recursive=False, dry_run=False, replace=None, no_import=False)
    if upload_action not in {"status", "resume"}:
        upload.add_argument("--recursive", action="store_true")
        upload.add_argument("--dry-run", action="store_true")
        upload.add_argument("--replace")
        upload.add_argument("--expected-revision", type=document_revision, help="With --replace, require the revision from your earlier read")
        upload.add_argument(
            "--no-import",
            action="store_true",
            help="Upload files one by one even above 1,000 files or 1 GB, "
            "where text files otherwise go as an import",
        )
    upload.add_argument(
        "--wait",
        action="store_true",
        help="Wait until the files are stored durably; being searchable is reported separately",
    )
    if upload_action != "status":
        upload.add_argument(
            "--timeout",
            type=float,
            default=600,
            help="Transfer phase budget in seconds",
        )
    upload.add_argument(
        "--processing-timeout",
        type=float,
        default=600,
        help="Seconds to wait for the files to be stored durably; requires --wait",
    )
    imports = commands.add_parser(
        "import",
        help="Import a large collection of UTF-8 .txt and .md files into a drive",
        description="Import UTF-8 .txt and .md files from files or directories. "
        "Directories are read recursively; symbolic links, Git data, .env files, system leftovers "
        "such as .DS_Store and what .gitignore ignores are skipped. "
        "The command uploads the files, then waits for import completion. "
        "Drives that report durable storage finish without waiting for search indexing.",
    )
    imports.add_argument("paths", nargs="+")
    imports.add_argument(
        "--resume",
        action="store_true",
        help="Continue the unfinished import of the same paths to the same drive",
    )
    imports.add_argument(
        "--dry-run",
        action="store_true",
        help="Report files, documents, chunks and limit checks without uploading",
    )
    imports.add_argument(
        "--combine-bytes",
        type=int,
        help="Combine consecutive files smaller than this many bytes into one "
        "document of about this size (0-1000000; default 0, off)",
    )
    imports.add_argument(
        "--retry-failed",
        action="store_true",
        help="With --resume, retry failed documents in the import",
    )
    imports.add_argument(
        "--timeout",
        type=float,
        default=86_400,
        help="Seconds for reading files, uploading and waiting (default: 86400)",
    )
    grep = commands.add_parser(
        "grep",
        help="Find lines matching a regular expression across a drive's text",
        description="Regular expression per line (linear-time engine: no look-around or backreferences). "
        "Prints file path, line number and the line as JSON; continue with --cursor. "
        "Keyword search is managed by the service. If unavailable, the service answers full_text_search_off.",
    )
    grep.add_argument("pattern")
    grep.add_argument("--glob", help="Only files whose path matches, such as '**/*.md'")
    grep.add_argument("--case-sensitive", action="store_true")
    grep.add_argument("-C", "--context", type=int, default=0, help="Lines of context (0-5)")
    grep.add_argument("--limit", type=int, default=20)
    grep.add_argument("--cursor")
    fulltext = commands.add_parser(
        "fulltext",
        help="Keyword search over a drive's text: all the words, or an exact phrase",
        description="Finds passages with every word, or the exact phrase with --phrase. "
        "Keyword search is managed by the service. If unavailable, the service answers full_text_search_off.",
    )
    fulltext.add_argument("query")
    fulltext.add_argument("--phrase", action="store_true", help="Match the words as an exact phrase")
    fulltext.add_argument("--glob", help="Only files whose path matches, such as '**/*.md'")
    fulltext.add_argument("--limit", type=int, default=20)
    fulltext.add_argument("--cursor")
    changes = commands.add_parser(
        "changes",
        help="What changed in a drive since a cursor",
        description="Without --cursor, prints the current cursor and no changes: take it first, "
        "then list the drive, then follow with the printed cursor. With a sandbox token, only its scope.",
    )
    changes.add_argument("--cursor")
    changes.add_argument("--limit", type=int, default=500)
    operation = commands.add_parser(
        "operation",
        description="An operation belongs to the drive it was made in and is looked up there: "
        "the drive given with --drive, else the saved or default drive, else a sandbox token's drive.",
    )
    operation.add_argument("action", choices=["status"])
    operation.add_argument("id")
    operation.add_argument("--wait", action="store_true")
    operation.add_argument("--timeout", type=float, default=600)
    use = commands.add_parser(
        "usage",
        description="Organization-wide usage by default. Only explicit --workspace UUID filters a workspace; saved and environment workspace settings are not used.",
    )
    use.add_argument("--from", dest="from_date")
    use.add_argument("--to", dest="to_date")
    use.add_argument("--key-id")
    mount = commands.add_parser(
        "mount",
        help="Show a drive as a local folder you can edit (macOS, or Linux with FUSE)",
        description="Serves the drive from a local helper (NFS on 127.0.0.1 on macOS, FUSE on Linux). "
        "Files show at full size and download by range only as programs read them. "
        + local_message("macos_mount_access"),
    )
    mount.add_argument("name", nargs="?", help="Drive name or id (default: the selected drive)")
    mount.add_argument("--at", help="Folder to mount on (default ~/FlashDrive/<drive name>)")
    mount.add_argument("--cache-size", type=int, help="Bytes of downloaded blocks to keep (default 10 GiB)")
    mount.add_argument("--read-only", action="store_true", help="Show the drive without allowing changes")
    mount.add_argument("--live-file", metavar="PATH",
                       help="Save one small Markdown or text file sooner for 30 minutes (path relative to the mount)")
    unmount = commands.add_parser("unmount", help="Save what is pending, then unmount a mounted drive")
    unmount.add_argument("folder", nargs="?")
    unmount.add_argument("--force", action="store_true", help="Unmount even if some changes could not be saved (they stay on this machine)")
    mount_list = commands.add_parser("mounts", help="Mounted drives: state, unsaved changes, cache and requests made")
    recovery = mount_list.add_mutually_exclusive_group()
    recovery.add_argument("--confirm-deletes", type=int, metavar="N", help="Allow the currently held deletion of N files in the mount named by --at")
    recovery.add_argument("--resume", action="store_true", help="Reopen the saved mount at --at with its original drive and local recovery files")
    recovery.add_argument("--take-over-git", metavar="FOLDER",
                          help="Allow git init in FOLDER of the mount at --at, on this machine. Git commands here can then "
                               "rewrite the team's files in that folder for everyone; run it only if you mean to")
    recovery.add_argument("--release-git", metavar="FOLDER",
                          help="Refuse a new .git in FOLDER again (a .git already there keeps working)")
    mount_list.add_argument("--delete-set", help="Exact removal set from the mounts confirmation command")
    mount_list.add_argument("--at", dest="mount_folder", help="The mounted folder (with --confirm-deletes or --resume)")
    mount_list.add_argument("--with-sandbox-token", action="store_true",
                            help="With --resume, use the scoped token in FLASHDRIVE_API_KEY for the saved drive and folder")
    sync_status = commands.add_parser(
        "status",
        help="Whether a mount's changes are on the drive: synced, saving, offline, stopped or needs_attention",
        description="Shows each Flashdrive mount of this profile, or the one at --at: its state, what waits to be "
        "saved, and the recovery files and notices made so far. State is one of synced (everything is on the "
        "drive), saving (uploads are in progress), offline (the drive cannot be reached; changes are kept and "
        "saved on reconnect), stopped (the mount is not running), needs_attention (changes will not reach the "
        "drive until you act; reason says what to do). With --file, one file: synced, waiting, not_shared (with "
        "the reason it stays on this machine), saved_as (with the recovery file's name and kind) or missing. "
        "--file may name a folder: it is synced only when nothing under it waits. On macOS a file still open "
        "for writing may not be counted until it is closed or fsynced.",
        epilog="Exit status: without --at, 0 whenever the status was shown. With --at alone, the mount's state: "
        "0 synced or saving, 10 offline, 13 stopped (run flashdrive mounts --at FOLDER --resume), 14 "
        "needs_attention, 16 no Flashdrive mount of this profile is at --at. With --file: 0 the file is synced "
        "or saved_as, 5 missing, 12 the mount did not answer in time, 13 stopped, 15 not shared, 17 waiting. "
        "With --wait: 0 synced (with --file: the file is synced or saved_as), 10 offline (with --file: the file "
        "waits and the drive cannot be reached), 12 the wait ran out, 13 stopped, 14 needs_attention (with "
        "--file: the file itself needs your action); it returns at once when the mount is stopped, and without "
        "--file when it is offline or needs attention. Always: 1 the mount could not answer "
        "(mount_status_unavailable), 2 usage error.",
    )
    sync_status.add_argument("--at", dest="mount_folder", metavar="FOLDER",
                             help="The mounted folder (default: every mount of this profile)")
    sync_status.add_argument("--file", metavar="PATH",
                             help="One file or folder in the mount at --at: an absolute path, or one relative to "
                             "the mount")
    sync_status.add_argument("--wait", nargs="?", type=float, const=300.0, metavar="SECONDS",
                             help="Ask the mount at --at to save now, then wait until it is synced (with --file: "
                             "until that file is synced or saved_as), up to SECONDS (default 300)")
    sync_status.add_argument("--require-published", action="store_true",
                             help="With --file, verify its committed revision at the exact path on the drive. "
                             "Exit 6 for a recovery copy, or 14 when verification fails.")
    sync_status.add_argument("--expect-revision", metavar="CONTENT_REVISION",
                             help="With --require-published, require this content revision from the write receipt.")
    storage = commands.add_parser("storage")
    storage.add_argument("action", nargs="?", choices=["capacity"])
    return global_parser, parser


def validate_file_arguments(args):
    """Local checks for the file commands, before any request is made."""
    if args.command in {"grep", "fulltext"}:
        checks = [("--limit", args.limit, 1, 100)]
        if args.command == "grep":
            checks.append(("--context", args.context, 0, 5))
        for name, value, low, high in checks:
            if not low <= value <= high:
                raise usage(local_message("file_option_out_of_range", name, low, high))
        text = args.pattern if args.command == "grep" else args.query
        if not text.strip() or len(text) > 1000:
            raise usage(local_message("file_text_required", 1000, "the query"))
    if args.command == "file" and args.action == "glob" and args.values:
        if not args.values[0].strip() or len(args.values[0]) > 500:
            raise usage(local_message("file_text_required", 500, "the pattern"))


def validate_arguments(args):
    validate_file_arguments(args)
    # Refuse unguarded edits before discovery, update checks or confirmation.
    if args.command == "document" and args.action in {"replace", "move", "delete"}:
        document_revision(args.expected_revision)
    if args.command == "file" and args.action in {"edit", "patch"}:
        file_revision(args.revision)
        if args.action == "patch":
            budget = args.processing_timeout
            if not math.isfinite(budget) or budget <= 0:
                raise usage("--processing-timeout must be a positive finite number")
    if args.command == "document" and args.action == "delete-many":
        args.bulk_documents = bulk_documents(args)
        idempotency_key(args.idempotency_key)
    if args.command == "upload" and args.paths[0] not in {"status", "resume"}:
        if args.replace:
            document_revision(args.expected_revision)
        elif args.expected_revision is not None:
            raise usage(local_message("expected_revision_requires_replace"))
    counts = {
        "config": {"get": (1, 1), "set": (2, 2), "list": (0, 0), "use": (1, 1)},
        "workspace": {
            "list": (0, 0),
            "create": (1, 1),
            "get": (0, 1),
            "rename": (2, 2),
            "use": (0, 1),
            "overview": (0, 0),
            "default-drive": (1, 2),
        },
        "drive": {
            "list": (0, 0),
            "deleted": (0, 0),
            "deletion": (1, 1),
            "restore": (1, 1),
            "create": (1, 1),
            "get": (0, 1),
            "rename": (2, 2),
            "mode": (2, 2),
            "full-text": (2, 2),
            "delete": (0, 1),
            "use": (0, 1),
            "metrics": (0, 1),
            "usage": (0, 1),
        },
        "folder": {
            "list": (0, 0),
            "create": (1, 1),
            "get": (1, 1),
            "rename": (2, 2),
            "move": (1, 1),
            "ensure": (1, 500),
            "delete": (1, 1),
            "continue-delete": (1, 1),
        },
        "document": {
            "list": (0, 0),
            "get": (1, 1),
            "delete": (1, 1),
            "replace": (2, 2),
            "move": (1, 1),
            # Checked with the pairs themselves (bulk_documents).
            "delete-many": (0, BULK_DELETE_MAX),
        },
        "keys": {"list": (0, 0), "create": (1, 1), "revoke": (1, 1)},
        "sandbox-token": {"create": (0, 0), "list": (0, 0), "extend": (1, 1), "revoke": (1, 1)},
        "file": {"list": (0, 0), "glob": (1, 1), "read": (1, 1), "cat": (1, 1), "get": (2, 2), "link": (1, 1), "patch": (2, 2), "edit": (1, 1)},
    }
    if args.command not in counts:
        return
    values = (
        [v for v in (args.name, args.value) if v is not None]
        if args.command == "config"
        else args.values
    )
    low, high = counts[args.command][args.action]
    if args.command == "workspace" and args.action == "default-drive" and values:
        low = high = 2 if values[0] == "set" else 1
    if not low <= len(values) <= high:
        raise usage(local_message("incorrect_number_of_command_arguments_see_help"))


# Most files one bulk delete names; a drive may be set lower, and the service
# then answers invalid_batch_size with its limit.
BULK_DELETE_MAX = 1000


def bulk_documents(args):
    """The files of ``document delete-many``, each with the revision the caller
    read: DOCUMENT_ID:REVISION arguments, or a JSON list with --documents.
    Checked before any request, so a file without its revision deletes nothing."""
    if args.documents is not None and args.values:
        raise usage(local_message("delete_many_one_source"))
    if args.documents is not None:
        raw = sys.stdin.read() if args.documents == "-" else Path(args.documents).read_text(encoding="utf-8")
        try:
            listed = json.loads(raw)
        except ValueError:
            raise usage(local_message("delete_many_bad_list")) from None
        if not isinstance(listed, list) or not all(
            isinstance(e, dict) and set(e) == {"id", "expected_revision"} and all(isinstance(v, str) for v in e.values())
            for e in listed
        ):
            raise usage(local_message("delete_many_bad_list"))
        pairs = [(e["id"], e["expected_revision"]) for e in listed]
    else:
        pairs = [value.rpartition(":")[::2] if ":" in value else (value, None) for value in args.values]
    if not 1 <= len(pairs) <= BULK_DELETE_MAX:
        raise usage(local_message("delete_many_count", BULK_DELETE_MAX))
    documents = []
    for document, revision in pairs:
        try:
            # The revision stays exactly as read (the SDK's shared rule).
            documents.append({"id": ident(document), "expected_revision": document_revision(revision)})
        except CLIError:
            raise usage(local_message("delete_many_pairs")) from None
    if len({d["id"] for d in documents}) != len(documents):
        raise usage(local_message("delete_many_duplicate"))
    return documents


def idempotency_key(value):
    """A caller's own Idempotency-Key, as the service accepts it."""
    if value is not None and (not 1 <= len(value) <= 128 or any(ord(c) < 33 or ord(c) > 126 for c in value)):
        raise usage(local_message("idempotency_key_must_be_1_128_visible_ascii"))
    return value


def argument(args, index=0):
    try:
        return args.values[index]
    except IndexError:
        raise usage(local_message("missing_command_argument_see_help")) from None


def validate_options(args, options, argv):
    command, action = args.command, getattr(args, "action", None)
    upload_action = args.paths[0] if command == "upload" else None
    supplied = {part.split("=", 1)[0] for part in argv if part.startswith("--")}
    if "--timeout" in supplied and command not in {"upload", "import"}:
        if command == "login":
            if args.api_key or args.access_token or args.token_stdin:
                raise usage(local_message("timeout_applies_only_to_browser_login"))
        elif not getattr(args, "wait", False):
            raise usage(local_message("timeout_requires_wait"))
    if command == "import":
        if args.dry_run and args.resume:
            raise usage(local_message("import_resume_or_dry_run"))
        if args.retry_failed and not args.resume:
            raise usage(local_message("import_retry_requires_resume"))
        if args.combine_bytes is not None and not 0 <= args.combine_bytes <= 1_000_000:
            raise usage(local_message("import_invalid_combine_bytes"))
    if command == "upload":
        if "--processing-timeout" in supplied and not args.wait:
            raise usage(local_message("processing_timeout_requires_wait"))
        if args.dry_run and args.wait:
            raise usage(local_message("dry_run_cannot_be_combined_with_wait"))
    allowed = {"profile", "json", "no_update_notice", "output"}
    if command != "config":
        allowed.add("base_url")
    if command in {
        "workspace",
        "drive",
        "folder",
        "document",
        "keys",
        "upload",
        "import",
        "operation",
        "storage",
        "usage",
        "file",
        "grep",
        "fulltext",
        "sandbox-token",
        "changes",
        "mount",
    }:
        allowed.add("organization")
        if not (command == "workspace" and action in {"list", "create"}):
            allowed.add("workspace")
    if command in {"folder", "document", "upload", "import", "file", "grep", "fulltext", "changes", "mount", "operation"} or (
        command == "drive" and action not in {"list", "deleted", "create"}
    ) or (command == "sandbox-token" and action in {"create", "list"}):
        allowed.add("drive")
    if (
        command in {"grep", "fulltext"}
        or (command == "file" and action in {"list", "glob"})
        or (command == "folder" and action in {"list", "create"})
        or (command == "document" and action in {"list", "replace"})
        or (command == "upload" and upload_action not in {"status", "resume"})
        or (command == "sandbox-token" and action == "create")
    ):
        allowed.add("folder")
    if (command in {"drive", "folder", "document"} and action == "delete") or (
        command == "document" and action == "delete-many"
    ) or (
        command in {"keys", "sandbox-token"} and action == "revoke"
    ):
        allowed.add("yes")
    for name, value in vars(options).items():
        if value not in (None, False) and name not in allowed:
            raise usage(
                local_message(
                    "0_is_not_supported_for_this_command", name.replace("_", "-")
                )
            )
    if command == "usage" and options.workspace:
        ident(options.workspace)
    if command == "drive" and args.values and options.drive:
        raise usage(local_message("use_either_a_positional_drive_or_drive_not"))
    if (
        command == "workspace"
        and action in {"get", "rename", "use"}
        and args.values
        and options.workspace
    ):
        raise usage(local_message("use_either_a_positional_workspace_or_workspace_not"))


def select(value, rows, label):
    try:
        return ident(value)
    except CLIError:
        matches = [r for r in rows if r.get("name") == value]
        if len(matches) != 1:
            raise usage(
                local_message(
                    "0_name_must_match_exactly_one_accessible_resource", label
                )
            ) from None
        return matches[0]["id"]


def operation_drive(s):
    """The drive an operation is looked up in, and whether the user chose it.

    An operation lives in the drive it was made in, so the service needs the
    drive to find it. The user's choice (--drive, the saved drive, or a
    sandbox token's own drive) is used as given. Without one the workspace's
    default drive is used, as for every other command; a workspace without a
    usable default sends no drive, which still finds operations of drives
    that are looked up by id alone."""
    scope = s.api.context.get("sandbox") if s.api.kind == "key" else None
    if s.config.get("drive", s.o.drive) or isinstance(scope, dict):
        return s.drive(), True
    try:
        return s.drive(), False
    except CLIError:
        # Picking a default is best effort: the command worked without a
        # drive before, and a real failure shows on the operation's own read.
        return None, False


class Session:
    def __init__(self, api, config, options):
        self.api, self.config, self.o = api, config, options
        self._workspace = None
        self._drive = None

    def organization(self):
        self.api.human()
        value = self.config.get("organization", self.o.organization)
        rows = self.api.pages("/v1/organizations", all_pages=True)["data"]
        if value:
            return select(value, rows, "Organization")
        if len(rows) != 1:
            raise usage(
                local_message("select_an_organization_with_organization_or_config_set")
            )
        return rows[0]["id"]

    def workspace(self):
        if self._workspace:
            return self._workspace
        value = self.config.get("workspace", self.o.workspace)
        if self.api.kind == "key":
            result = self.api.context["workspace_id"]
            if value and value != result:
                raise usage(local_message("this_api_key_is_scoped_to_a_different"))
        else:
            if value:
                try:
                    result = ident(value)
                except CLIError:
                    rows = self.api.pages(
                        f"/v1/organizations/{self.organization()}/workspaces",
                        all_pages=True,
                    )["data"]
                    result = select(value, rows, "Workspace")
            else:
                rows = self.api.pages(
                    f"/v1/organizations/{self.organization()}/workspaces",
                    all_pages=True,
                )["data"]
                if len(rows) != 1:
                    raise usage(
                        local_message(
                            "select_a_workspace_with_workspace_or_workspace_use"
                        )
                    )
                result = rows[0]["id"]
            self.api.request("GET", f"/v1/workspaces/{result}")
        self._workspace = result
        return result

    def drive(self, override=None):
        if self._drive and override is None:
            return self._drive
        workspace = self.workspace()
        value = override or self.config.get("drive", self.o.drive)
        # A sandbox token reaches one drive and may not list the others.
        scope = self.api.context.get("sandbox") if self.api.kind == "key" else None
        if isinstance(scope, dict):
            result = ident(scope.get("drive_id"))
            if value and ident(value) != result:
                raise usage(local_message("this_token_is_limited_to_another_drive"))
            if override is None:
                self._drive = result
            return result
        rows = self.api.pages(f"/v1/workspaces/{workspace}/drives", all_pages=True)[
            "data"
        ]
        if not value:
            defaults = self.api.request(
                "GET", f"/v1/workspaces/{workspace}/default-drive"
            )[0]
            value = response_fields(defaults, default_drive_id=(str, type(None)))[
                "default_drive_id"
            ]
        result = select(value, rows, "Drive")
        if not any(r["id"] == result for r in rows):
            raise usage(
                local_message("drive_is_not_accessible_in_the_selected_workspace")
            )
        if override is None:
            self._drive = result
        return result

    def folder(self):
        value = self.o.folder
        if not value:
            # A folder-scoped sandbox token writes into its own folder.
            scope = self.api.context.get("sandbox") if self.api.kind == "key" else None
            if isinstance(scope, dict) and isinstance(scope.get("folder_id"), str):
                return ident(scope["folder_id"])
            return None
        if value == "root":
            return None
        try:
            result = ident(value)
        except CLIError:
            rows = self.api.pages(f"/v1/drives/{self.drive()}/folders", all_pages=True)[
                "data"
            ]
            result = select(value, rows, "Root folder")
        self.api.request("GET", f"/v1/drives/{self.drive()}/folders/{result}")
        return result


def confirm(options):
    if options.yes:
        return
    if not sys.stdin.isatty():
        raise usage(
            local_message(
                "deletion_revocation_requires_confirmation_use_yes_in_scripts"
            )
        )
    print("Confirm deletion/revocation? [y/N] ", end="", file=sys.stderr, flush=True)
    try:
        answer = input()
    except EOFError:
        answer = ""
    if answer.lower() != "y":
        raise usage(local_message("deletion_revocation_was_not_confirmed"))


def config_command(config, args):
    if args.action == "use":
        if not args.name or len(args.name) > 120:
            raise usage(
                local_message("profile_names_must_contain_1_through_120_characters")
            )
        if args.name not in config.data.get("profiles", {}):
            raise usage(
                local_message("unknown_profile_create_it_with_login_profile_name")
            )
        config.data["active"] = args.name
        config.save()
        override = os.environ.get("FLASHDRIVE_PROFILE")
        effective = override or args.name
        if override and override != args.name:
            print(
                f"Saved default profile: {args.name}. FLASHDRIVE_PROFILE still selects {override}; unset it to use the saved default.",
                file=sys.stderr,
            )
        return {
            "profile": effective,
            "saved_default_profile": args.name,
            "effective_profile": effective,
            "environment_override": override,
        }
    if args.action == "list":
        return {
            "profile": config.profile,
            "settings_source": "saved_profile",
            "settings": {k: v for k, v in config.settings.items() if k in FIELDS},
        }
    if args.name not in FIELDS:
        raise usage(
            local_message("allowed_config_keys")
            + local_message("").join(sorted(FIELDS))
        )
    if args.action == "get":
        return {args.name: config.get(args.name)}
    if args.value is None:
        raise usage(local_message("provide_a_configuration_value"))
    value = origin(args.value) if args.name == "base_url" else args.value
    config.settings[args.name] = value
    config.save()
    return {args.name: value}


def wait_for_drive(api, drive, timeout):
    drive_id = ident(response_fields(drive, id=str)["id"])
    deadline = time.monotonic() + timeout
    try:
        while True:
            remaining(deadline)
            status = response_fields(drive, status=str)["status"]
            if status == "ready":
                return drive
            if status == "failed":
                raise CLIError(
                    "drive_provisioning_failed",
                    local_message("drive_provisioning_failed"),
                    kind="processing",
                )
            if status not in {"creating", "provisioning"}:
                raise CLIError(
                    "invalid_response",
                    local_message("unknown_drive_provisioning_status"),
                    kind="transport",
                )
            time.sleep(min(1, remaining(deadline)))
            drive = api.request("GET", f"/v1/drives/{drive_id}", deadline=deadline)[0]
    except KeyboardInterrupt:
        raise CLIError(
            "interrupted",
            local_message(
                "waiting_interrupted_drive_0_continues_provisioning_check_it",
                drive_id,
                drive_id,
            ),
            exit_code=130,
            details={"drive_id": drive_id},
        ) from None
    except CLIError as error:
        error.error["details"] = {"drive_id": drive_id, "cause": error.error["details"]}
        error.error["message"] += f" Check the created drive with drive get {drive_id}."
        error.args = (error.error["message"],)
        raise


def remove_quietly(path):
    try:
        os.unlink(path)
    except OSError:
        pass


def sandbox_token(s, args):
    """Mint, list, extend and revoke sandbox tokens: one drive (optionally one
    folder), read or read_write, 5 minutes to 12 hours."""
    api = s.api
    if args.action == "create":
        if bool(args.out) == bool(args.print_token):
            raise usage(local_message("choose_out_or_print"))
        if args.ttl_seconds is not None and not 300 <= args.ttl_seconds <= 43200:
            raise usage(local_message("file_option_out_of_range", "--ttl-seconds", 300, 43200))
        drive = s.drive()
        body = {"access": args.access}
        folder = s.folder()
        if folder:
            body["folder_id"] = folder
        if args.ttl_seconds is not None:
            body["ttl_seconds"] = args.ttl_seconds
        if args.name:
            body["name"] = args.name
        # The file is created first, private and new, so the token is never
        # minted for a path it cannot be written to.
        handle = None
        if args.out:
            try:
                fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            except FileExistsError:
                raise usage(local_message("token_file_exists")) from None
            handle = os.fdopen(fd, "w")
        try:
            # Never repeated: a retry would mint a second token.
            result = api.request("POST", f"/v1/drives/{drive}/sandbox-tokens", body, attempts=1)[0]
        except BaseException:
            if handle:
                handle.close()
                remove_quietly(args.out)
            raise
        if handle:
            token = result.pop("token")
            try:
                with handle:
                    handle.write(token + "\n")
            except BaseException:
                remove_quietly(args.out)
                # The token is live but was not saved: name it so it can be revoked.
                print(local_message("token_not_saved", result.get("id", "")), file=sys.stderr)
                raise
            result["token_file"] = str(Path(args.out))
        return result
    path = f"/v1/workspaces/{s.workspace()}/sandbox-tokens"
    if args.action == "list":
        params = page_params(args)
        params["state"] = args.state
        if s.o.drive:
            params["drive_id"] = s.drive()
        return api.pages(path, params, all_pages=args.all)
    path += "/" + ident(argument(args))
    if args.action == "extend":
        if args.ttl_seconds is not None and not 300 <= args.ttl_seconds <= 43200:
            raise usage(local_message("file_option_out_of_range", "--ttl-seconds", 300, 43200))
        body = {} if args.ttl_seconds is None else {"ttl_seconds": args.ttl_seconds}
        return api.request("POST", path + "/extend", body, idempotent=True)[0]
    confirm(s.o)
    return api.request("DELETE", path, idempotent=True)[0]


def mount_path_names(api, workspace: str, name: str, drive: str) -> list[str]:
    """Organization, workspace and drive names for the name a mount shows
    (owner: "org/workspace/drive"); a name the caller may not read is left
    out. A drive name with nothing ASCII in it shows as "drive-<id>"."""
    parts = [name if mounts.volume_name(name, set()) else f"drive-{drive[:8]}"]
    try:
        ws = api.request("GET", f"/v1/workspaces/{ident(workspace)}")[0]
        parts.insert(0, str(ws.get("name") or ""))
        org = api.request("GET", f"/v1/organizations/{ident(ws['organization_id'])}")[0]
        parts.insert(0, str(org.get("name") or ""))
    except (CLIError, KeyError, TypeError, ValueError):
        pass
    return [p for p in parts if p]


def dispatch(s, args):
    refuse_folder_sync(args.command)
    api, cfg, o = s.api, s.config, s.o
    cmd = args.command
    if cmd == "whoami":
        return api.context
    if cmd == "limits":
        return api.request("GET", "/v1/limits")[0]
    if cmd == "usage":
        api.human()
        params = {
            k: v
            for k, v in {
                "from": args.from_date,
                "to": args.to_date,
                "key_id": args.key_id,
                "workspace_id": ident(o.workspace) if o.workspace else None,
            }.items()
            if v is not None
        }
        organization = s.organization()
        result = api.request(
            "GET", f"/v1/organizations/{organization}/usage", params=params
        )[0]
        return {
            **result,
            "scope": {
                "organization_id": organization,
                "workspace_id": params.get("workspace_id"),
                "kind": "workspace" if "workspace_id" in params else "organization",
            },
        }
    if cmd == "storage":
        api.human()
        return api.request(
            "GET",
            f"/v1/workspaces/{s.workspace()}/storage"
            + ("/capacity" if args.action else ""),
        )[0]
    if cmd == "workspace":
        action = args.action
        if action in {"list", "create", "get", "rename", "overview"}:
            api.human()
        if action in {"list", "create"}:
            path = f"/v1/organizations/{s.organization()}/workspaces"
            if action == "create":
                return api.mutate("POST", path, {"name": argument(args)})
            return api.pages(path, page_params(args), all_pages=args.all)
        if action in {"get", "rename", "use"} and args.values:
            o.workspace = argument(args)
        workspace = s.workspace()
        path = f"/v1/workspaces/{workspace}"
        if action == "use":
            cfg.settings["workspace"] = workspace
            cfg.settings.pop("drive", None)
            cfg.save()
            return {"workspace_id": workspace}
        if action == "rename":
            return api.mutate(
                "PATCH", path, {"name": argument(args, 1)}, versioned=True
            )
        if action == "default-drive":
            mode = argument(args)
            if mode not in {"get", "set"}:
                raise usage(
                    local_message("use_workspace_default_drive_get_or_set_drive")
                )
            path += "/default-drive"
            return (
                api.mutate(
                    "PUT",
                    path,
                    {"drive_id": s.drive(argument(args, 1))},
                    versioned=True,
                )
                if mode == "set"
                else api.request("GET", path)[0]
            )
        return api.request(
            "GET",
            path + ("/overview" if action == "overview" else ""),
        )[0]
    if cmd == "keys":
        api.human()
        path = f"/v1/workspaces/{s.workspace()}/api-keys"
        if args.action == "list":
            return api.pages(path, page_params(args), all_pages=args.all)
        if args.action == "create":
            body = {"name": argument(args), "permission": args.permission}
            if args.expires_at:
                body["expires_at"] = args.expires_at
            result = api.mutate("POST", path, body)
            if result.get("secret_available") is False:
                print(
                    "Secret cannot be recovered from replay. Revoke the key and create a replacement.",
                    file=sys.stderr,
                )
            return result
        confirm(o)
        return api.request("DELETE", path + "/" + ident(argument(args)))[0]
    if cmd == "sandbox-token":
        return sandbox_token(s, args)
    if cmd == "operation":
        path = f"/v1/workspaces/{s.workspace()}/operations/{ident(args.id)}"
        drive, chosen = operation_drive(s)
        deadline = time.monotonic() + args.timeout

        def read(drive):
            return (
                poll(api, s.workspace(), drive=drive, operation=args.id, deadline=deadline)
                if args.wait
                else api.request(
                    "GET", path, params={"drive_id": drive} if drive else None
                )[0]
            )

        try:
            return read(drive)
        except CLIError as error:
            if error.error.get("code") != "not_found" or chosen:
                raise
            # The drive was the CLI's pick, not the user's. An operation of
            # a drive that is found by id alone is still there without one.
            if drive:
                try:
                    return read(None)
                except CLIError as second:
                    if second.error.get("code") != "not_found":
                        raise
            print(
                local_message("operation_is_looked_up_in_one_drive", drive or "none"),
                file=sys.stderr,
            )
            raise
    if cmd == "drive":
        action = args.action
        if action in {"list", "deleted", "create"}:
            path = f"/v1/workspaces/{s.workspace()}/drives"
            if action in {"list", "deleted"}:
                params = page_params(args)
                if action == "deleted":
                    params["state"] = "deleted"
                return api.pages(path, params, all_pages=args.all)
            drive = api.mutate(
                "POST",
                path,
                {
                    "name": argument(args),
                },
            )
            return wait_for_drive(api, drive, args.timeout) if args.wait else drive
        if action in {"deletion", "restore"}:
            rows = api.pages(f"/v1/workspaces/{s.workspace()}/drives", {"state": "deleted"}, all_pages=True)["data"]
            drive = select(argument(args), rows, "Drive")
            if not any(row["id"] == drive for row in rows):
                raise usage(local_message("drive_is_not_accessible_in_the_selected_workspace"))
            path = f"/v1/drives/{drive}"
            deletion, headers = api.request("GET", path + "/deletion")
            if action == "deletion":
                return deletion
            return api.mutate("POST", path + "/restore", {}, etag=headers.get("etag"), versioned=True)
        drive = s.drive(argument(args) if args.values else None)
        path = f"/v1/drives/{drive}"
        if action == "use":
            cfg.settings.update(workspace=s.workspace(), drive=drive)
            cfg.save()
            return {"drive_id": drive}
        if action == "rename":
            return api.mutate(
                "PATCH", path, {"name": argument(args, 1)}, versioned=True
            )
        if action == "delete":
            confirm(o)
            return api.mutate("DELETE", path, versioned=True)
        return api.request(
            "GET", path + {"metrics": "/ingestion-metrics", "usage": "/usage"}.get(action, "")
        )[0]
    # A sandbox token reaches one drive, or one folder of it, read or write.
    scope = api.context.get("sandbox") if api.kind == "key" else None
    scope = scope if isinstance(scope, dict) else {}
    if cmd == "mount":
        drive = s.drive(args.name)
        if scope:
            name, parts = drive, [drive]
        else:
            row = api.request("GET", f"/v1/drives/{drive}")[0]
            name = str(row.get("name") or drive)
            parts = mount_path_names(api, s.workspace(), name, drive)
        return mounts.start(
            cfg.root, cfg.profile, api.base, drive, name, args.at, args.cache_size,
            read_only=args.read_only or scope.get("access") == "read", root_folder=scope.get("folder_id"),
            volume_parts=parts,
            **({"live_file": args.live_file} if args.live_file is not None else {}),
        )
    drive = s.drive()
    base = f"/v1/drives/{drive}"
    if cmd == "import":
        workspace = s.workspace()
        def progress(message):
            print(message, file=sys.stderr)

        return run_directory_import(
            ImportRun(api, cfg, workspace, drive, timeout=args.timeout, progress=progress),
            UploadRun(api, cfg, workspace, drive, s.folder(), timeout=args.timeout,
                      processing_timeout=args.timeout, progress=progress),
            args.paths,
            combine_bytes=args.combine_bytes,
            dry=args.dry_run,
            resume=args.resume,
            retry_failed=args.retry_failed,
        )
    if cmd == "upload":
        if args.paths[0] == "status":
            if len(args.paths) != 2:
                raise usage(local_message("use_upload_status_upload_id"))
            return (
                poll(
                    api,
                    s.workspace(),
                    drive=drive,
                    upload=args.paths[1],
                    deadline=time.monotonic() + args.processing_timeout,
                )
                if args.wait
                else api.request("GET", base + "/uploads/" + ident(args.paths[1]))[0]
            )
        runner = UploadRun(
            api,
            cfg,
            s.workspace(),
            drive,
            s.folder(),
            timeout=args.timeout,
            processing_timeout=args.processing_timeout,
            folder_explicit=o.folder is not None,
            progress=lambda message: print(message, file=sys.stderr),
        )
        if args.paths[0] == "resume":
            if len(args.paths) != 2 or args.dry_run or args.recursive or args.replace:
                raise usage(local_message("use_upload_resume_run_id_wait"))
            return runner.resume(args.paths[1], args.wait)
        if args.expected_revision is not None and not args.replace:
            raise usage(local_message("expected_revision_requires_replace"))
        # Large uploads send their text files as an import.
        # Imports cannot target a folder or replace a document.
        if (
            not args.no_import
            and not args.replace
            and o.folder is None
            and (args.recursive or not any(Path(p).is_dir() for p in args.paths))
            and large(args.paths, args.recursive)
        ):
            routed = upload_with_import(
                ImportRun(
                    api,
                    cfg,
                    s.workspace(),
                    drive,
                    timeout=args.timeout if "--timeout" in args.supplied else 86_400,
                    progress=lambda message: print(message, file=sys.stderr),
                ),
                runner,
                args.paths,
                recursive=args.recursive,
                dry=args.dry_run,
                wait=args.wait,
                upload_timeout=args.timeout,
            )
            if routed is not None:
                return routed
            # Per-file upload starts its own transfer budget after the checks.
            runner.deadline = time.monotonic() + args.timeout
        return runner.start(
            args.paths,
            recursive=args.recursive,
            dry=args.dry_run,
            replacement=args.replace,
            expected_revision=args.expected_revision,
            wait=args.wait,
        )
    if cmd == "changes":
        if not 1 <= args.limit <= 1000:
            raise usage(local_message("file_option_out_of_range", "--limit", 1, 1000))
        params = {"cursor": args.cursor, "limit": args.limit if args.limit != 500 else None}
        params = {k: v for k, v in params.items() if v is not None}
        try:
            return api.request("GET", base + "/changes", params=params)[0]
        except CLIError as error:
            # A folder sandbox token follows the version 2 feed; the cursor
            # it returns is one that version accepts.
            if error.error.get("code") != "api_version_retired":
                raise
            return api.request("GET", base + "/changes", params={**params, "version": 2})[0]
    if cmd in {"grep", "fulltext"}:
        text = args.pattern if cmd == "grep" else args.query
        body = {"query": text, "mode": "regex" if cmd == "grep" else ("phrase" if args.phrase else "keyword")}
        if args.glob:
            body["path_glob"] = args.glob
        if args.limit != 20:
            body["limit"] = args.limit
        if args.cursor:
            body["cursor"] = args.cursor
        if cmd == "grep":
            if args.case_sensitive:
                body["case_sensitive"] = True
            if args.context:
                body["context_lines"] = args.context
        if o.folder:
            body["folder_id"] = "root" if o.folder == "root" else s.folder()
        # A read: repeating it is safe, so it carries no request key.
        return api.request("POST", base + "/full-text-search", body, idempotent=True)[0]
    if cmd == "file":
        if args.action == "read":
            return read_file(api, base, args, ident(argument(args)))
        if args.action == "cat":
            return cat_bytes(api, base, args, ident(argument(args)))
        if args.action == "get":
            return get_file(api, base, ident(argument(args)), Path(argument(args, 1)))
        if args.action == "patch":
            return patch_file(api, base, args, ident(argument(args)), argument(args, 1))
        if args.action == "edit":
            return edit_file(api, base, args, ident(argument(args)))
        if args.action == "link":
            body = {} if args.ttl is None else {"ttl_seconds": args.ttl}
            if args.ttl is not None and not 60 <= args.ttl <= 3600:
                raise usage(local_message("file_option_out_of_range", "--ttl", 60, 3600))
            # Making a link changes nothing, so a retry is safe without a key.
            return api.request("POST", f"{base}/documents/{ident(argument(args))}/source/link", body, idempotent=True)[0]
        params = page_params(args)
        if args.action == "glob":
            params["pattern"] = argument(args)
        if o.folder:
            params["folder_id"] = s.folder() or "root"
        return file_pages(api, base + "/files", params, args.all)
    if cmd == "folder":
        path = base + "/folders"
        if args.action == "list":
            params = page_params(args)
            if o.folder and o.folder != "root":
                params["parent_folder_id"] = s.folder()
            return api.pages(path, params, all_pages=args.all)
        if args.action == "create":
            return api.mutate(
                "POST", path, {"name": argument(args), "parent_folder_id": s.folder()}
            )
        if args.action == "ensure":
            return api.mutate("POST", path + "/ensure", {"paths": list(args.values)})
        if args.action == "continue-delete":
            # Resume a recursive deletion that was interrupted or started with --no-wait.
            # The operation lives in the drive whose folder is being deleted.
            progress = api.request(
                "GET",
                f"/v1/workspaces/{s.workspace()}/operations/{ident(argument(args))}",
                params={"drive_id": drive},
            )[0]["progress"]
            started = {
                "operation_id": argument(args),
                "folders_total": progress.get("folders_total", 0),
                "documents_total": progress["accepted_documents"],
            }
            return step_folder_deletion(api, base, started, progress["indexed_documents"], False)
        path += "/" + ident(argument(args))
        if args.action == "get":
            return api.request("GET", path)[0]
        if args.action == "rename":
            return api.mutate(
                "PATCH", path, {"name": argument(args, 1)}, versioned=True
            )
        if args.action == "move":
            body = {}
            if args.to is not None:
                body["parent_folder_id"] = None if args.to == "root" else ident(args.to)
            if args.name:
                body["name"] = args.name
            if not body:
                raise usage(local_message("folder_move_needs_a_target"))
            return api.mutate("PATCH", path, body, versioned=True)
        confirm(o)
        if args.recursive:
            return delete_folder_tree(api, base, path, args.no_wait)
        return api.mutate("DELETE", path, versioned=True)
    if cmd == "document":
        path = base + "/documents"
        if args.action == "list":
            params = page_params(args)
            if o.folder:
                params["folder_id"] = s.folder() or "root"
            return api.pages(path, params, all_pages=args.all)
        if args.action == "delete-many":
            return delete_documents(s, base, drive, args)
        path += "/" + ident(argument(args))
        if args.action == "get":
            return api.request("GET", path)[0]
        expected = getattr(args, "expected_revision", None)
        if args.action == "move":
            body = {}
            if args.to is not None:
                body["folder_id"] = None if args.to == "root" else ident(args.to)
            if args.name:
                body["filename"] = args.name
            if not body:
                raise usage(local_message("folder_move_needs_a_target"))
            return api.document_mutation("PATCH", path, body, expected_revision=expected)
        if args.action == "replace":
            def replacement_body(doc):
                text = Path(argument(args, 1)).read_text(encoding="utf-8")
                if len(text.encode()) > 2_000_000:
                    raise usage(local_message("document_text_exceeds_2_000_000_bytes"))
                return {
                    "text": text,
                    "metadata": doc.get("metadata") or {},
                    "folder_id": s.folder()
                    if o.folder is not None
                    else doc.get("folder_id"),
                }
            result = api.document_mutation(
                "PUT", path, expected_revision=expected,
                body_from_snapshot=replacement_body,
            )
        else:
            confirm(o)
            result = api.document_mutation("DELETE", path, expected_revision=expected)
        return result
    raise usage(local_message("unsupported_command"))


def restart_mounts(value, check: bool, root):
    """After ``update``: running mounts on another version than the one now
    installed save, stop and start again on it (a mount paused for an
    upgrade resumes). Also mounts an earlier automatic update left."""
    version = value.get("new_version") or value.get("installed_version") if isinstance(value, dict) else None
    if not check and version:
        value["mounts"] = mounts.restart_all(root, str(version))


def report_automatic_mount_restarts(root, version, progress):
    """Report mount outcomes before replaying the original command."""
    try:
        outcomes = mounts.restart_all(root, str(version))
    except Exception as failure:
        # Mount recovery reads local state. Keep command replay independent of it.
        detail = str(failure) if isinstance(failure, (CLIError, OSError)) else type(failure).__name__
        progress(local_message("update_mount_restart_error", json.dumps(detail)))
    else:
        for folder in outcomes["restarted"]:
            progress(local_message("update_mount_restarted", json.dumps(folder)))
        for kept in outcomes["kept_running"]:
            progress(local_message(
                "update_mount_kept_running", json.dumps(kept["folder"]), json.dumps(kept["reason"]),
            ))
        for failed in outcomes["failed"]:
            progress(local_message(
                "update_mount_restart_failed", json.dumps(failed["folder"]), json.dumps(failed["error"]),
            ))
        if not (outcomes["kept_running"] or outcomes["failed"]):
            return
    progress(local_message("update_mounts_need_attention"))


def run_update(api, args, progress, cwd):
    try:
        api.discover(enforce=False)
    except CLIError as error:
        # A refused version reads the versions from the refusal itself.
        if error.error["code"] != "client_upgrade_required" or args.check:
            raise
        api.context = refusal_context(error)
    return update_command(api.context, cwd, args.check, progress, allow_major=args.allow_major, base=api.base)


def release_update(cli, check, progress, root, *, allow_major=False, base=None):
    """``flashdrive update`` from the public release manifest. A renamed or
    moved CLI is never installed automatically; its instructions are shown."""
    if releases.moved(cli):
        message = releases.instructions(cli)
        if check:
            return {
                "installed_version": __version__,
                "update_available": True,
                "moved": True,
                "package": cli.get("package"),
                "instructions": message,
            }
        raise CLIError(
            "update_moved",
            message,
            exit_code=2,
            details={"package": cli.get("package"), "install": cli.get("install")},
        )
    return update_command(releases.context(cli), root, check, progress, allow_major=allow_major, base=base)


def release_check(config, options, argv):
    """On first start and then once a day: release notices, and an automatic
    install below the minimum version or with FLASHDRIVE_AUTO_UPDATE=1.
    Returns the notices, or the exit code of the command run again after an
    update. An unreachable manifest changes nothing."""
    if Checker.disabled():
        return []
    try:
        base = origin(config.get("base_url", options.base_url) or "")
    except CLIError:
        return []
    cli = releases.Cache(config).cli(base)
    if not cli:
        return []
    items = releases.notices(cli, base=base)
    if releases.moved(cli):
        return items
    go, target = Checker(config).plan(releases.context(cli), base=base)
    if go:
        progress = lambda message: print(message, file=sys.stderr)  # noqa: E731
        try:
            install(target, progress, config.root, base=base)
        except CLIError as failure:
            # An automatic update never blocks the command.
            print(failure, file=sys.stderr)
        else:
            report_automatic_mount_restarts(config.root, target, progress)
            progress(local_message("update_rerun"))
            try:
                return rerun(argv)
            except CLIError:
                # Updated, but not rerun: this command runs on the current version.
                print(local_message("update_continues"), file=sys.stderr)
    return items


def merged(*groups):
    """Notices by id, first wins; of several upgrade notices only the newest
    version stays, so a day-old manifest and sign-in data never both show."""
    seen, result = set(), []
    for group in groups:
        for notice in group:
            if notice["id"] not in seen:
                seen.add(notice["id"])
                result.append(notice)
    upgrades = [n for n in result if n["id"].startswith("cli-upgrade-")]
    if len(upgrades) > 1:
        def newest(notice):
            return releases.version(notice["id"].removeprefix("cli-upgrade-"), prerelease=True) or Version("0")

        keep = max(upgrades, key=newest)
        result = [n for n in result if n is keep or not n["id"].startswith("cli-upgrade-")]
    # A moved CLI is not updated in place, so update notices would mislead.
    if any(n["id"].startswith("cli-moved-") for n in result):
        result = [
            n for n in result
            if not n["id"].startswith(("cli-upgrade-", "cli-minimum-", "cli-deprecation-"))
        ]
    return result


def display(config, notices):
    """Prints each notice at most once a day; JSON output keeps all of them."""
    shown: dict = {}
    path = config.root / "notices.json" if config else None
    if path:
        try:
            saved = Config.read(path, {})
            shown = saved if isinstance(saved, dict) else {}
        except (CLIError, OSError, ValueError):
            shown = {}
    for notice in due(notices, shown):
        print(notice["message"], file=sys.stderr)
    if path and notices:
        try:
            private_write(path, shown)
        except (CLIError, OSError):
            pass


def write_raw(text):
    """Print file text with terminal control characters replaced, whatever the stdout encoding."""
    safe = "".join(
        "\ufffd" if (c < " " and c not in "\n\t\r") or "\x7f" <= c <= "\x9f" else c
        for c in text
    )
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    sys.stdout.write(safe.encode(encoding, "replace").decode(encoding, "replace"))


class RawBytes(bytes):
    """Bytes written to stdout as they are (``file cat --bytes``)."""


CAT_MAX = 64 * 1024 * 1024
GET_PART = 64 * 1024 * 1024
CONTENT_RANGE = re.compile(r"bytes ([0-9]{1,16})-([0-9]{1,16})/([0-9]{1,16})")


def check_download_range(content, status, headers, start, length, size=None, *, suffix=False):
    if (status == 200 and size in (None, 0) and not content
            and headers.get("content-length") == "0" and not headers.get("content-range")):
        return
    match = CONTENT_RANGE.fullmatch(headers.get("content-range", "")) if status == 206 else None
    if match:
        first, last, total = map(int, match.groups())
        expected_first = max(0, total - length) if suffix else start
        expected_last = total - 1 if suffix else min(start + length - 1, total - 1)
        if (0 <= first <= last < total and first == expected_first and last == expected_last
                and (size is None or total == size) and len(content) == last - first + 1):
            return
    raise CLIError("invalid_response", local_message("file_download_unexpected_answer"))


def cat_bytes(api, base, args, document_id):
    """One byte range of a file's original, read with the caller's own key."""
    match = re.fullmatch(r"(\d{1,15})-(\d{1,15})?|-(\d{1,15})", args.byte_range.strip())
    if not match:
        raise usage(local_message("file_bytes_range_invalid"))
    first, last, suffix = match.groups()
    if suffix is not None:
        if not 1 <= int(suffix) <= CAT_MAX:
            raise usage(local_message("file_option_out_of_range", "--bytes -N", 1, CAT_MAX))
        start, length = 0, int(suffix)
        header = f"bytes=-{suffix}"
    else:
        start = int(first)
        end = int(last) if last is not None else start + CAT_MAX - 1
        if end < start or end - start + 1 > CAT_MAX:
            raise usage(local_message("file_option_out_of_range", "--bytes length", 1, CAT_MAX))
        length = end - start + 1
        header = f"bytes={start}-{end}"
    content, headers, status = api.request(
        "GET", f"{base}/documents/{document_id}/source", headers={"Range": header},
        raw=True, raw_status=True,
    )
    check_download_range(content, status, headers, start, length, suffix=suffix is not None)
    return RawBytes(content)


def get_file(api, base, document_id, target):
    """Download a file's original to ``target`` by ranges, pinned to the
    version it started on and resuming a ``.part`` file of that version."""
    path = f"{base}/documents/{document_id}/source"
    doc = api.request("GET", f"{base}/documents/{document_id}")[0]
    etag = f'"{doc.get("latest_revision")}"'
    size = int(doc.get("source_bytes") or 0)
    part = target.with_name(target.name + ".part")
    marker = part.with_name(part.name + ".etag")
    done = part.stat().st_size if part.exists() else 0
    if done and (not marker.exists() or marker.read_text() != etag):
        done = 0
    if done > size:
        raise CLIError("invalid_response", local_message("file_download_unexpected_answer"))
    marker.write_text(etag)
    with open(part, "r+b" if done else "wb") as out:
        out.truncate(done)
        out.seek(done)
        while done < size:
            length = min(size - done, GET_PART)
            content, headers, status = api.request(
                "GET",
                path,
                headers={"Range": f"bytes={done}-{done + length - 1}", "If-Match": etag},
                raw=True,
                raw_status=True,
                deadline=time.monotonic() + 600,
            )
            check_download_range(content, status, headers, done, length, size)
            out.write(content)
            done += len(content)
    os.replace(part, target)
    marker.unlink(missing_ok=True)
    return {"document_id": document_id, "path": str(target), "size_bytes": done, "etag": etag}


def delete_documents(s, base, drive, args):
    """``document delete-many``: the files to the trash in one request, all or
    none, each at the revision the caller read. One Idempotency-Key covers the
    request: network failures retry under it, and passing it again with
    --idempotency-key replays the first answer. A refusal (412 stale_version,
    a file not found) deletes nothing and is never retried."""
    key = args.idempotency_key or str(uuid.uuid4())
    confirm(s.o)
    # Printed before the request, so an interrupted delete can be retried.
    print(local_message("delete_many_idempotency_key", key), file=sys.stderr)
    result = s.api.request(
        "POST", base + "/documents/delete", {"documents": args.bulk_documents}, key=key
    )[0]
    result = {**result, "idempotency_key": key}
    if args.wait:
        operation = response_fields(result, operation_id=str)["operation_id"]
        # The operation lives in the drive the files were deleted from.
        result["operation"] = poll(
            s.api, s.workspace(), drive=drive, operation=operation,
            deadline=time.monotonic() + args.timeout,
        )
    return result


def delete_folder_tree(api, base, path, no_wait):
    """Recursive delete: the folders go at once, then the files in batches until done."""
    started = api.mutate("DELETE", path, versioned=True, params={"recursive": "true"})
    return step_folder_deletion(api, base, started, 0, no_wait)


def step_folder_deletion(api, base, started, deleted, no_wait):
    operation = started["operation_id"]
    done = deleted >= started["documents_total"]
    result = {**started, "state": "finished" if done else "running", "documents_deleted": deleted}
    retries = 0
    key = str(uuid.uuid4())
    while result["state"] != "finished" and not no_wait:
        try:
            step = api.request("POST", f"{base}/folder-deletions/{ident(operation)}/step", {}, key=key)[0]
        except CLIError as error:
            if retries >= 3:
                raise
            retries += 1
            # A file changed under the step (cancelled): start a fresh one. Anything else
            # retries the same step with its own key, so it is not started twice.
            if error.error["code"] in {"stale_version", "intent_expired"}:
                key = str(uuid.uuid4())
            continue
        retries = 0
        key = str(uuid.uuid4())
        result = {**result, **step}
        print(
            local_message("folder_deletion_progress", result["documents_deleted"], result["documents_total"]),
            file=sys.stderr,
        )
    return result


PATCH_MAX = 64 * 1024 * 1024


def patch_file(api, base, args, document_id, source):
    """Write a local file's bytes (or stdin with ``-``) into a drive file at
    --offset, or at its end with --append, as a new version."""
    revision = file_revision(args.revision)
    if source != "-" and Path(source).stat().st_size > PATCH_MAX:
        raise usage(local_message("file_option_out_of_range", "patch size", 0, PATCH_MAX))
    data = sys.stdin.buffer.read(PATCH_MAX + 1) if source == "-" else Path(source).read_bytes()
    if len(data) > PATCH_MAX:
        raise usage(local_message("file_option_out_of_range", "patch size", 0, PATCH_MAX))
    for name, value in (("--offset", args.offset), ("--truncate", args.truncate)):
        if value is not None and not 0 <= value <= MAX_COUNT:
            raise usage(local_message("file_option_out_of_range", name, 0, MAX_COUNT))
    params = {"append": "true"} if args.append else {"offset": args.offset}
    if args.truncate is not None:
        params["truncate"] = args.truncate
    from .file_edits import patch

    return patch(
        api.request, f"{base}/documents/{document_id}/source",
        document_id=document_id, revision=revision, params=params, body=data,
        key=idempotency_key(args.idempotency_key) or str(uuid.uuid4()),
        deadline=time.monotonic() + args.processing_timeout,
    )


def edit_file(api, base, args, document_id):
    """Replace exact text in a text file, as one new version: each --old
    must occur exactly once in the file as the earlier edits left it; all
    or nothing."""
    revision = file_revision(args.revision)
    if args.edits is not None and (args.old or args.new):
        raise usage(local_message("file_edit_one_source"))
    if args.edits is not None:
        raw = sys.stdin.read() if args.edits == "-" else Path(args.edits).read_text(encoding="utf-8")
        try:
            edits = json.loads(raw)
        except ValueError:
            raise usage(local_message("file_edit_bad_list")) from None
        if not isinstance(edits, list) or not all(
            isinstance(e, dict) and set(e) == {"old", "new"} and all(isinstance(v, str) for v in e.values())
            for e in edits
        ):
            raise usage(local_message("file_edit_bad_list"))
    else:
        if not args.old or len(args.old) != len(args.new):
            raise usage(local_message("file_edit_pairs"))
        edits = [{"old": o, "new": n} for o, n in zip(args.old, args.new)]
    if not edits or any(not e["old"] for e in edits):
        raise usage(local_message("file_edit_pairs"))
    return api.request(
        "POST",
        f"{base}/documents/{document_id}/edits",
        {"expected_revision": revision, "edits": edits},
        key=args.idempotency_key or str(uuid.uuid4()),
    )[0]


class RawText(str):
    """Text printed as it is, without the JSON envelope (``file read --raw``)."""


FILE_PAGE_LIMIT = 1000
# The service accepts whole numbers of at most 15 digits.
MAX_COUNT = 10**15 - 1


def file_pages(api, path, params, all_pages):
    """One page of files, or with --all every page by following the cursor."""
    params = dict(params)
    result = None
    seen = set()
    for _ in range(FILE_PAGE_LIMIT):
        page, _headers = api.request("GET", path, params=params)
        response_fields(page, data=list)
        cursor = page.get("next_cursor")
        if cursor is not None and not isinstance(cursor, str):
            raise CLIError(
                "invalid_response",
                local_message("server_returned_invalid_pagination_data"),
                kind="transport",
            )
        if result is None:
            result = page
        else:
            result["data"].extend(page["data"])
            result["next_cursor"] = cursor
            result["complete"] = page.get("complete")
        if not all_pages or not cursor:
            return result
        if cursor in seen:
            raise CLIError(
                "invalid_response", local_message("repeated_pagination_cursor"), kind="transport"
            )
        seen.add(cursor)
        params["cursor"] = cursor
    # The page cap: what was read is returned, with next_cursor to continue.
    print(local_message("file_pages_exceeded", FILE_PAGE_LIMIT, params["cursor"]), file=sys.stderr)
    return result


def read_file(api, base, args, document_id):
    by_lines = args.start_line is not None or args.line_count is not None
    by_bytes = args.offset is not None or args.length is not None
    if by_lines and by_bytes:
        raise usage(local_message("file_range_modes_conflict"))
    params = {}
    for name, value, low, high in (
        ("--start-line", args.start_line, 1, MAX_COUNT),
        ("--line-count", args.line_count, 1, 2000),
        ("--offset", args.offset, 0, MAX_COUNT),
        ("--length", args.length, 1, 32768),
    ):
        if value is None:
            continue
        if not low <= value <= high:
            raise usage(local_message("file_option_out_of_range", name, low, high))
        params[name[2:].replace("-", "_")] = value
    if args.revision:
        params["revision"] = args.revision
    value = api.request("GET", f"{base}/documents/{document_id}/text", params=params)[0]
    return RawText(value.get("text", "")) if args.raw else value


def page_params(args):
    if not 1 <= args.limit <= 100:
        raise usage(local_message("list_limit_must_be_between_1_and_100"))
    return {"limit": args.limit, **({"cursor": args.cursor} if args.cursor else {})}


def table_text(options) -> bool:
    """Whether stdout gets readable text rather than JSON (--output, or a terminal)."""
    mode = options.output or "auto"
    return mode == "table" or (mode == "auto" and render.is_tty())


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    json_mode = "--json" in argv
    api = None
    config = options = None
    release_notices: list[dict] = []
    try:
        globals_parser, parser = parsers()
        options, rest = globals_parser.parse_known_args(argv)
        if not rest:
            # No command given: list what there is to run, not a bare error.
            parser.print_help()
            return 0
        refuse_folder_sync(rest[0])
        if rest[:1] == ["upload"]:
            # First parse identifies status/resume even when options precede them.
            help_requested = any(flag in rest for flag in ("--help", "-h"))
            probe_args = [part for part in rest if part not in {"--help", "-h"}]
            if help_requested:
                probe_args.append("__help__")
            probe, _ = parser.parse_known_args(probe_args)
            action = probe.paths[0]
            _, parser = parsers(action)
        args = parser.parse_args(rest)
        args.supplied = {part.split("=", 1)[0] for part in rest if part.startswith("--")}
        validate_arguments(args)
        validate_options(args, options, rest)
        for name in ("timeout", "processing_timeout"):
            val = getattr(args, name, 600)
            if not math.isfinite(val) or val <= 0:
                raise usage(local_message("timeouts_must_be_finite_and_positive"))
        config = Config(options.profile)
        if args.command == "mount-excludes":
            from .mount_exclusions import command
            value = command(config.root, args.action, args.directories)
            print(json.dumps({"data": value, "notices": []} if json_mode else value, indent=None if json_mode else 2))
            return 0
        if args.command == "status":
            # Publication checks use the mount's own credentials through the supervisor.
            from . import mount_status
            if args.wait is not None and not math.isfinite(args.wait):
                raise usage("--wait takes a number of seconds.")
            value, status = mount_status.status(
                config.root, config.profile, args.mount_folder, args.file, args.wait,
                require_published=args.require_published, expected_revision=args.expect_revision,
                notices=not json_mode and table_text(options),
            )
            if json_mode:
                print(json.dumps({"data": value, "notices": []}, ensure_ascii=True))
            else:
                print("\n".join(mount_status.lines(value)) or "No Flashdrive mounts.")
            return status
        if args.command != "update":
            try:
                checked = release_check(config, options, argv)
            except Exception:
                # The release check never blocks or breaks a command.
                checked = []
            if isinstance(checked, int):
                return checked
            release_notices = checked
        if args.command == "config":
            value = config_command(config, args)
        elif args.command == "mounts":
            if args.with_sandbox_token and not args.resume:
                raise usage("--with-sandbox-token requires --resume.")
            if args.delete_set is not None and args.confirm_deletes is None:
                raise usage("--delete-set is only used with --confirm-deletes.")
            value = (
                mounts.take_over_git(config.root, args.mount_folder, args.take_over_git or args.release_git,
                                     release=args.release_git is not None)
                if args.take_over_git is not None or args.release_git is not None else
                mounts.resume(config, args.mount_folder, with_sandbox_token=args.with_sandbox_token,
                              base_url=options.base_url) if args.resume else
                mounts.confirm_deletes(config.root, args.mount_folder, args.confirm_deletes, args.delete_set)
                if args.confirm_deletes is not None
                else mounts.status(config.root)
            )
        elif args.command == "unmount":
            value = mounts.unmount(config.root, args.folder, force=args.force)
        elif args.command == "logout":
            saved_origin = config.browser_origin()
            if saved_origin:
                if options.base_url and origin(options.base_url) != saved_origin:
                    raise usage(
                        local_message("select_the_profile_for_this_api_origin_before")
                    )
            # Mounts stop first, while they can still save what they hold.
            stopped = mounts.sign_out(config.root, config.profile)
            if saved_origin:
                browser_logout(config, saved_origin)
            config.credential(None, None)
            value = {
                "logged_out": True,
                "mounts": stopped,
                "note": "CLI session revoked and saved credentials removed. Your browser stays signed in."
                if saved_origin
                else "Removed local saved credential. Environment credentials and server sessions are unchanged.",
            }
        else:
            base = origin(config.get("base_url", options.base_url) or "")
            progress = lambda message: print(message, file=sys.stderr)  # noqa: E731
            # Updates read the public release manifest; signing in is the fallback.
            cli_release = (
                releases.Cache(config).cli(base, refresh=True)
                if args.command == "update"
                else None
            )
            if cli_release is not None:
                    value = release_update(cli_release, args.check, progress, config.root, allow_major=args.allow_major, base=base)
                    restart_mounts(value, args.check, config.root)
            elif args.command == "login":
                manual = args.api_key or args.access_token or args.token_stdin
                if (
                    (args.api_key and args.access_token)
                    or (manual and args.no_browser)
                    or args.timeout > 300
                ):
                    raise usage(
                        local_message("choose_browser_sign_in_or_one_credential_type")
                    )
                kind = "key" if args.api_key else "session"
                session = (
                    None
                    if manual
                    else browser_login(
                        base, no_browser=args.no_browser, timeout=args.timeout
                    )
                )
                token = (
                    session["access_token"]
                    if session
                    else (
                        sys.stdin.readline().strip()
                        if args.token_stdin
                        else getpass.getpass(
                            "API key: "
                            if args.api_key
                            else "Existing account access token: "
                        )
                    )
                )
                if not token or any(c.isspace() for c in token):
                    raise usage(
                        local_message(
                            "provide_a_nonempty_credential_without_whitespace"
                        )
                    )
                api = API(base, token, kind)
                try:
                    api.discover()
                    saved_origin = config.browser_origin()
                    if saved_origin:
                        browser_logout(config, saved_origin)
                    if session:
                        store_session(config, base, session)
                except Exception:
                    if session:
                        try:
                            auth_request(base, "logout", {"access_token": token})
                        except CLIError:
                            pass
                    raise
                config.settings["base_url"] = base
                config.save()
                config.credential(
                    "browser" if session else kind, None if session else token, base
                )
                value = {"logged_in": True, "kind": kind, "identity": api.context}
            else:
                # Saved credentials are bound to their origin; explicit alternate origins must not receive them.
                env_key, env_token, _ = config.environment(options.base_url)
                if (
                    options.base_url
                    and not (env_key or env_token)
                    and base != origin(config.get("base_url") or "")
                ):
                    raise usage(
                        local_message(
                            "saved_credential_belongs_to_a_different_api_origin"
                        )
                    )
                kind, token = config.credentials(base_url=options.base_url)
                api = API(base, token, kind)
                if args.command == "update":
                    value = run_update(api, args, progress, config.root)
                    restart_mounts(value, args.check, config.root)
                else:
                    checker = Checker(config)
                    try:
                        api.discover()
                    except CLIError as refused:
                        if refused.error["code"] not in {
                            "unsupported_cli_version",
                            "client_upgrade_required",
                        }:
                            raise
                        context = (
                            refusal_context(refused)
                            if refused.error["code"] == "client_upgrade_required"
                            else api.context
                        )
                        go, target = checker.plan(context, required=True, base=base)
                        # A CLI the manifest says has moved is never reinstalled.
                        known = releases.Cache(config).entry(base).get("cli")
                        if not go or (isinstance(known, dict) and releases.moved(known)):
                            raise
                        try:
                            install(target, progress, config.root, base=base)
                        except CLIError as failure:
                            print(failure, file=sys.stderr)
                            raise refused from None
                        report_automatic_mount_restarts(config.root, target, progress)
                        progress(local_message("update_rerun"))
                        return rerun(argv)
                    value = dispatch(Session(api, config, options), args)
        if (
            args.command == "operation"
            or (args.command == "upload" and args.paths[0] == "status")
        ) and (
            value.get("state") in {"failed", "expired"}
            or value.get("status") == "failed"
        ):
            raise processing(value)
        notices = merged(release_notices, api.notices if api else [])
        if not options.no_update_notice:
            display(config, notices)
        if not json_mode and args.command == "mount" and sys.platform == "darwin":
            print(local_message("macos_mount_access"), file=sys.stderr)
        if not json_mode and args.command in {"mounts", "unmount"} and isinstance(value, dict):
            entries = value.get("mounts", [value])
            if args.command == "mounts" and table_text(options):
                # Terminal text: `flashdrive status` shows the notices under each mount.
                waiting = sum(1 for entry in entries if (entry.get("recovery") or {}).get("notices"))
                if waiting:
                    print(f"{waiting} mount{'s have' if waiting != 1 else ' has'} recovery notices. "
                          "Run flashdrive status for the details.", file=sys.stderr)
            else:
                for entry in entries:
                    for message in (entry.get("recovery") or {}).get("notices", []):
                        print(message, file=sys.stderr)
        # What stayed on this machine (Git data, .env, .gitignore matches).
        # JSON callers read the same counts under data.local_only.
        if (
            not json_mode
            and args.command in {"upload", "import"}
            and isinstance(value, dict)
            and isinstance(value.get("local_only"), dict)
        ):
            for line in _local_only.lines(value["local_only"]):
                print(line, file=sys.stderr)
        if json_mode:
            if isinstance(value, RawBytes):
                value = {"data_base64": base64.b64encode(value).decode(), "length": len(value)}
            print(json.dumps({"data": value, "notices": notices}, ensure_ascii=True))
        elif args.command == "login" and session:
            identity = api.context if api else {}
            label = identity.get("email") or identity.get("user", {}).get("email")
            print(f"Signed in as {label}." if label else "Signed in to Flashdrive.")
        elif isinstance(value, RawBytes):
            sys.stdout.buffer.write(value)
            sys.stdout.flush()
        elif isinstance(value, RawText):
            write_raw(value)
        else:
            # A terminal gets readable text; pipes and redirects keep the indented JSON.
            text = (
                render.render(
                    args.command, value,
                    highlight=args.pattern if args.command == "grep" else getattr(args, "query", None),
                )
                if table_text(options) else None
            )
            print(text if text is not None else json.dumps(value, indent=2, ensure_ascii=True))
        errors = list(value.get("errors", [])) if isinstance(value, dict) else []
        for field in ("files", "batches", "folder_errors"):
            errors.extend(
                v for v in value.get(field, []) if v.get("error")
            ) if isinstance(value, dict) else None
        if errors:
            # Per-file failures: the shared status when every one failed the same way, else 1.
            statuses = {
                TIMEOUT_EXIT
                if v.get("error", {}).get("code") == "timeout"
                else 1
                if v.get("error", {}).get("kind") == "transport"
                else exit_status(
                    str(v.get("error", {}).get("code")),
                    v.get("error", {}).get("status"),
                    v.get("error", {}).get("type"),
                )
                for v in errors
            }
            return statuses.pop() if len(statuses) == 1 else 1
        # A conflict waits for a merge: its own exit code, so agents notice.
        # Only running mounts count (a stopped one's status is its last).
        conflicts = (
            [c for m in value.get("mounts", []) if m.get("state") != "not_mounted"
                  for c in m.get("conflicts") or []]
            if args.command == "mounts" and isinstance(value, dict) else []
        )
        if conflicts:
            if not json_mode:
                print(local_message("conflicts_wait", len(conflicts)), file=sys.stderr)
            return CONFLICT_EXIT
        return 0
    except CLIError as e:
        notices = merged(release_notices, api.notices if api else [])
        if notices and not (options and options.no_update_notice):
            display(config, notices)
        if json_mode:
            print(
                json.dumps(
                    {"error": e.error, "notices": notices},
                    ensure_ascii=True,
                )
            )
        else:
            print(f"{e.error['code']}: {e}", file=sys.stderr)
            details = e.error.get("details")
            if isinstance(details, dict) and isinstance(details.get("file_edit"), dict):
                print("File edit recovery (keep the same credentials and patch bytes): "
                      + json.dumps(details["file_edit"], ensure_ascii=True), file=sys.stderr)
        return e.exit_code
    except EOFError:
        error = usage(local_message("input_ended_before_a_credential_was_provided"))
        print(
            json.dumps({"error": error.error}) if json_mode else str(error),
            file=sys.stdout if json_mode else sys.stderr,
        )
        return 2
    except (OSError, UnicodeError, ValueError):
        error = usage(local_message("cannot_read_write_a_local_file_or_parse"))
        print(
            json.dumps({"error": error.error}) if json_mode else str(error),
            file=sys.stdout if json_mode else sys.stderr,
        )
        return 2
    except KeyboardInterrupt:
        print(
            "Interrupted; accepted server work continues. Use the printed run ID to recover uploads.",
            file=sys.stderr,
        )
        return 130
    finally:
        if api:
            api.close()


if __name__ == "__main__":
    raise SystemExit(main())
