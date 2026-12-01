"""Recoverable file and folder uploads. Recovery records never contain transfer URLs."""

from ._messages import local_message
from .text_files import upload_format

import hashlib
import json
import os
import re
import stat
import struct
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from itertools import islice
from pathlib import Path
from threading import RLock

from flashdrive import _local_only

from .api import ident, remaining, response_fields, document_revision
from .config import Config, private_write
from .errors import CLIError, processing, usage
from .multipart import MULTIPART_THRESHOLD, transfer as transfer_multipart
from .server_finalization import FinalizationInvalid, Submitted, parse_finalization

FORMATS = {"pdf", "docx", "txt", "md"}
TRANSFER_CONCURRENCY = 6
TRANSFER_CHECKPOINT_FILES = 64
MAX_BATCH_ITEMS = 1000
MAX_BATCH_BYTES = 4 * 1024 * 1024
MAX_OUTSTANDING = 1000
# The capabilities version of a drive that has the batch routes. Version 2
# (API v2 contract, GET uploads/capabilities) is a drive that takes files one
# at a time and answers {"version": 2, "max_items": 1, "max_body_bytes":
# 65536}; that, and any version this client does not know, uploads singly.
BATCH_VERSION = 1
# How long a batch transfer destination is used when it states no lifetime:
# the shortest any drive issues. A stated expires_in is used as given.
UNSTATED_LINK_SECONDS = 600
COMPLETION_SOURCE_BYTES = 64_000_000
# JSON integer representation bound, independent of current service admission.
MAX_RECORDED_FILE_BYTES = 2**53 - 1
JOURNAL_SCHEMA = "flashdrive-cli-upload.v1"
DIRECTORY_UPLOADS = "uploads-v1"
PACK_CONTENT_TYPE = "application/vnd.flashdrive.upload-pack"
PACK_MAX_FILES = 32
PACK_MANIFEST_BYTES = 65536
PACK_CONCURRENCY = 4
FOLDER_CONCURRENCY = 8
REPLACEMENT_INTENT_SCHEMA = "flashdrive-cli-upload-replacement.v1"


def file_too_large(maximum):
    return CLIError(
        "file_too_large",
        local_message("upload_file_exceeds_limit", maximum),
        status=413,
        details={"max_bytes": maximum},
    )


def file_limit(value):
    maximum = value.get("max_file_bytes") if isinstance(value, dict) else None
    if type(maximum) is not int or not 0 < maximum <= MAX_RECORDED_FILE_BYTES:
        raise CLIError(
            "invalid_response",
            local_message("server_response_is_missing_required_fields_or_has"),
            kind="transport",
        )
    return maximum


def ancestors(parts):
    return {tuple(parts[:n]) for n in range(1, len(parts) + 1)}


def encoded(value):
    return json.dumps(
        value, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def batch_key(action, body):
    canonical = json.dumps(
        body, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    )
    return (
        "upload-" + action + "-" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    )


def digest(path: Path, deadline=None):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            if deadline is not None:
                remaining(deadline)
            h.update(chunk)
    return h.hexdigest()


def prepare(paths, recursive=False, deadline=None, exclude=frozenset(), *, max_file_bytes, include=None):
    """``exclude`` holds absolute paths sent by an import instead; folders are
    then created only where the remaining files need them."""
    files: list[dict] = []
    folders: set = set()
    empty_folders: set = set()
    skipped: list = []
    errors: list = []

    def visit(path, remote, ignore=None):
        if path.is_symlink() or any(p.is_symlink() for p in path.parents):
            skipped.append({"path": str(path), "reason": "symlink"})
            return
        # Git data, .env files, system leftovers and what the tree's
        # .gitignore files ignore stay on this machine; other hidden files are
        # sent. A named path is checked whole.
        is_dir = path.is_dir()
        reason = (
            _local_only.local_reason(path)
            if ignore is None
            else _local_only.rule(remote[1:], is_dir, ignore)
        )
        if reason:
            skipped.append({"path": str(path), "reason": reason})
            return
        if exclude and str(path.absolute()) in exclude:
            return
        try:
            if path.is_dir():
                if not recursive:
                    raise usage(local_message("directories_require_recursive"))
                tree = _local_only.GitIgnore(path) if ignore is None else ignore
                try:
                    # A .gitignore that cannot be applied keeps its folder here.
                    tree.check(() if ignore is None else remote[1:])
                except _local_only.GitIgnoreUnsupported:
                    skipped.append({"path": str(path), "reason": _local_only.UNSUPPORTED})
                    return
                folders.add(remote)
                children = sorted(path.iterdir())
                if not children:
                    empty_folders.update(ancestors(remote))
                for child in children:
                    visit(child, remote + (child.name,), tree)
                return
            if include is not None and str(path.absolute()) not in include:
                return
            size = path.stat().st_size
            # pdf, docx, txt and md are read and indexed; any other file is stored as is.
            fmt = upload_format(path)
            if not path.is_file() or size < 0:
                raise usage(
                    local_message("upload_expected_regular_file")
                )
            if size > max_file_bytes:
                raise file_too_large(max_file_bytes)
            files.append(
                {
                    "path": str(path.absolute()),
                    "parents": list(remote[:-1]),
                    "key": str(uuid.uuid4()),
                    "body": {
                        "filename": path.name,
                        "format": fmt,
                        "size_bytes": size,
                        "sha256": digest(path, deadline),
                        "external_id": str(uuid.uuid4()),
                        "metadata": {},
                        "folder_id": None,
                    },
                }
            )
        except (OSError, CLIError) as e:
            errors.append(
                {
                    "path": str(path),
                    "error": e.error
                    if isinstance(e, CLIError)
                    else {
                        "kind": "local",
                        "code": "unreadable_file",
                        "message": local_message("unreadable_file"),
                    },
                }
            )

    for p in paths:
        path = Path(p)
        visit(path, (path.absolute().name,))
    needed = {parent for f in files for parent in ancestors(f["parents"])}
    if not exclude and include is None:
        needed.update(empty_folders)
    folders.intersection_update(needed)
    return {
        "files": files,
        "folders": [list(v) for v in sorted(folders, key=lambda x: (len(x), x))],
        "skipped": skipped,
        "local_only": _local_only.report_of(skipped),
        "errors": errors,
    }


# Uploads at least this large fetch the service limits before transferring.
CHECK_FILES = 1000
CHECK_BYTES = 1_000_000_000
# Seconds the advisory limits check may take before it is skipped.
LIMITS_DEADLINE = 5


def replacement_metadata(metadata, new_format):
    """The uploader's own metadata for a replacement upload.

    A stored file's document also carries server-written ``media.*`` facts,
    which an upload may not send (nor the ``index.*`` text status), and its tags as one string ("a, b") where an
    upload takes a list. The new file's facts are read again.
    """
    metadata = dict(metadata or {})
    stored = "media.kind" in metadata
    metadata = {
        k: v for k, v in metadata.items() if not k.startswith(("media.", "index."))
    }
    if stored and new_format == "file" and isinstance(metadata.get("tags"), str):
        metadata["tags"] = [t for t in (x.strip() for x in metadata["tags"].split(",")) if t]
    return metadata


def check_drive_limits(api, plan, replacement=None, *, limits=None):
    """Refuse an upload that alone exceeds a drive limit, from limits fetched
    once per command (``GET /v1/limits``). Advisory only: the service enforces
    the current limits, so a failed fetch skips the check, and a stale or
    changed limit is caught by the service's drive_limit_exceeded refusal.
    Uploads below CHECK_FILES and CHECK_BYTES make no extra request."""
    files = plan["files"]
    if len(files) > 100_000:
        raise usage("One upload can contain at most 100,000 files. Split the files into separate uploads.")
    total = sum(f["body"]["size_bytes"] for f in files)
    if len(files) < CHECK_FILES and total < CHECK_BYTES:
        return None
    try:
        if limits is None:
            limits = api.request(
                "GET", "/v1/limits", deadline=time.monotonic() + LIMITS_DEADLINE
            )[0]
        documents = int(limits["max_drive_documents"])
        size = int(limits["max_drive_source_bytes"])
    except Exception:
        return None
    if (not replacement and len(files) > documents) or total > size:
        raise CLIError(
            "drive_limit_exceeded",
            local_message(
                "upload_exceeds_drive_limits", len(files), total, documents, size
            ),
            details={"max_drive_documents": documents, "max_drive_source_bytes": size},
        )
    return limits


# The longest the one observation read after an accepted upload may take.
OBSERVE_SECONDS = 30


def stored(status):
    """Whether an upload read says the file is stored durably:
    its state is accepted and processing_status does not report failure.
    Otherwise, processing_status describes search readiness and never ends
    a wait."""
    return status.get("state") == "accepted" and status.get("processing_status") != "failed"


def settled_operation(op):
    """Whether an operation read says it has settled:
    completed_at is set. Its status is search readiness and never ends a
    wait. Settled is not stored: some of its documents may have failed."""
    completed = op.get("completed_at")
    return isinstance(completed, str) and bool(completed)


def stored_operation(op):
    """Whether a settled operation stored every document it names: where
    progress counts them, none failed and the accepted count covers
    document_count."""
    if not settled_operation(op):
        return False
    progress = op.get("progress")
    if isinstance(progress, dict):
        accepted = progress.get("accepted_documents")
        failed = progress.get("failed_documents")
        count = op.get("document_count")
        if type(failed) is int and failed > 0:
            return False
        if type(accepted) is int and type(count) is int and accepted < count:
            return False
    return True


def poll(api, workspace, *, drive=None, upload=None, operation=None, deadline, expected=None):
    # Wait until the work is stored durably, never for search
    # readiness. With ``upload``, end on its accepted state (after one read
    # of the operation it names, which may report a failure absent from
    # the upload read), else on that operation once it is stored (completed_at);
    # return the upload's read, with the operation's under "operation". Otherwise
    # wait for ``operation`` to settle (completed_at) and return its read.
    # A service that holds status reads until they change is asked to, but
    # never on a resource's first read (it may be final already), on at most
    # one read a round, and rounds stay at least a second apart.
    seen_upload = seen_operation = False
    while True:
        remaining(deadline)
        started = time.monotonic()
        held = False
        if upload:
            wait = api.status_wait(deadline) if seen_upload and not operation else 0
            held = bool(wait)
            value = api.request(
                "GET", f"/v1/drives/{drive}/uploads/{ident(upload)}",
                params={"wait": wait} if wait else None,
                deadline=deadline,
            )[0]
            seen_upload = True
            response_fields(value, state=str)
            if expected is not None:
                try:
                    final = parse_finalization(value, expected, upload_id=upload)
                except FinalizationInvalid:
                    raise CLIError("invalid_response", "The server upload result could not be verified") from None
                if final.state in {"failed", "paused"}:
                    raise processing(value)
                if final.stored:
                    saved = final.original if final.outcome in {"committed", "merged"} else final.recovery
                    return {**value, "document_id": saved.id}
                if time.monotonic() >= deadline:
                    remaining(deadline)
                time.sleep(min(final.retry_after_ms / 1000, remaining(deadline)))
                continue
            if value.get("state") in {"failed", "expired"}:
                raise processing(value)
            if value.get("processing_status") == "failed":
                # A processing failure prevents reporting stored success.
                raise processing(value)
            operation = value.get("operation_id")
            if value.get("state") == "awaiting_content":
                raise CLIError(
                    "upload_transfer_incomplete",
                    local_message("upload_bytes_are_incomplete_use_upload_resume_with"),
                )
            if stored(value):
                if not operation:
                    return value
                op = api.request(
                    "GET",
                    f"/v1/workspaces/{workspace}/operations/{ident(operation)}",
                    params={"drive_id": ident(drive)} if drive else None,
                    deadline=deadline,
                )[0]
                response_fields(op, status=str)
                if op.get("status") == "failed" or (
                    settled_operation(op) and not stored_operation(op)
                ):
                    raise processing(op)
                return {**value, "operation": op}
        if operation:
            params = {"drive_id": ident(drive)} if drive else {}
            wait = api.status_wait(deadline) if seen_operation and not held else 0
            if wait:
                params["wait"] = wait
                held = True
            op = api.request(
                "GET",
                f"/v1/workspaces/{workspace}/operations/{ident(operation)}",
                params=params or None,
                deadline=deadline,
            )[0]
            seen_operation = True
            response_fields(op, status=str)
            if op.get("status") == "failed":
                raise processing(op)
            if settled_operation(op) and not upload:
                # An operation wait ends once it settles; its progress
                # reports any documents that failed.
                return op
            if settled_operation(op) and not stored_operation(op):
                # The upload's own document did not store: an error, never
                # stored success.
                raise processing(op)
            if stored_operation(op):
                # Completion can precede document creation: read the upload
                # once more for the document it made.
                value = api.request(
                    "GET", f"/v1/drives/{drive}/uploads/{ident(upload)}",
                    deadline=deadline,
                )[0]
                response_fields(value, state=str)
                if (
                    value.get("state") in {"failed", "expired"}
                    or value.get("processing_status") == "failed"
                ):
                    raise processing(value)
                return {**value, "operation": op}
        pause = 1 - (time.monotonic() - started) if held else 1
        if pause > 0:
            time.sleep(min(pause, remaining(deadline)))


class UploadRun:
    def __init__(
        self,
        api,
        config,
        workspace,
        drive,
        parent=None,
        *,
        timeout=600,
        processing_timeout=600,
        progress=None,
        folder_explicit=False,
    ):
        self.api, self.config = api, config
        self.workspace, self.drive, self.parent = workspace, drive, parent
        self.folder_explicit = folder_explicit
        self.deadline = time.monotonic() + timeout
        self.processing_timeout = processing_timeout
        self.progress = progress or (lambda _: None)
        self.record: dict = {}
        self.path: Path | None = None
        self._lock = RLock()
        self._reserved: dict = {}
        self._completed: dict = {}
        self._batch = False
        self._capabilities: dict = {}
        self._max_items = 1
        self._max_body_bytes = 65536
        self._limits = None

    def limits(self):
        if self._limits is None:
            value = self.api.request(
                "GET", "/v1/limits",
                deadline=min(self.deadline, time.monotonic() + LIMITS_DEADLINE),
            )[0]
            file_limit(value)
            self._limits = value
        return self._limits

    def prepare(self, paths, recursive=False, *, exclude=frozenset(), include=None):
        return prepare(
            paths, recursive, self.deadline, exclude,
            max_file_bytes=file_limit(self.limits()),
            include=include,
        )

    def directory_import_uploads(self):
        if not self._capabilities:
            self.discover_uploads()
        return self._capabilities.get("directory_import") == DIRECTORY_UPLOADS

    def discover_uploads(self):
        try:
            value = self.api.request(
                "GET",
                f"/v1/drives/{self.drive}/uploads/capabilities",
                deadline=self.deadline,
            )[0]
        except CLIError as error:
            if error.error.get("status") != 404:
                raise
            self._capabilities = {"version": 0, "max_items": 1, "max_body_bytes": 65536}
            self._max_items, self._max_body_bytes = 1, 65536
            return
        if not isinstance(value, dict) or any(
            type(value.get(key)) is not int or value[key] <= 0
            for key in ("version", "max_items", "max_body_bytes")
        ):
            raise CLIError(
                "invalid_response",
                local_message("server_response_is_missing_required_fields_or_has"),
                kind="transport",
            )
        self._capabilities = {
            key: value[key] for key in ("version", "max_items", "max_body_bytes")
        }
        if value.get("server_finalization") == "server-v1":
            self._capabilities["server_finalization"] = "server-v1"
        if value.get("directory_import") == DIRECTORY_UPLOADS:
            self._capabilities["directory_import"] = DIRECTORY_UPLOADS
        pack = value.get("packed_upload")
        if (
            isinstance(pack, dict)
            and type(pack.get("version")) is int
            and pack["version"] == 1
            and value.get("server_finalization") == "server-v1"
            and all(type(pack.get(k)) is int and pack[k] > 0
                    for k in ("max_files", "max_bytes", "max_file_bytes"))
        ):
            self._capabilities["packed_upload"] = {
                "max_files": min(pack["max_files"], PACK_MAX_FILES),
                "max_bytes": min(pack["max_bytes"], MAX_BATCH_BYTES),
                "max_file_bytes": min(pack["max_file_bytes"], MAX_BATCH_BYTES),
            }
            binding = pack.get("actor_binding")
            if isinstance(binding, str) and re.fullmatch(r"[a-f0-9]{64}", binding):
                self._capabilities["packed_upload"]["actor_binding"] = binding
        self._max_items = (
            min(value["max_items"], MAX_BATCH_ITEMS)
            if value["version"] == BATCH_VERSION
            else 1
        )
        self._max_body_bytes = min(value["max_body_bytes"], MAX_BATCH_BYTES)

    def batch_body(self, files, action):
        if action == "status":
            return {"ids": [f["upload_id"] for f in files]}
        if action == "create":
            return {"files": [{"key": f["key"], **f["body"]} for f in files]}
        return {
            "files": [
                {"id": f["upload_id"], "transport": self._completed[f["upload_id"]]}
                for f in files
            ]
        }

    def groups(self, files, action):
        group: list[dict] = []
        overhead = len(encoded(self.batch_body([], action)))
        size, source_bytes = overhead, 0
        for f in files:
            row = next(iter(self.batch_body([f], action).values()))[0]
            item_bytes = len(encoded(row))
            if overhead + item_bytes > self._max_body_bytes:
                f["error"] = usage(
                    local_message(
                        "upload_metadata_exceeds_batch_limit", self._max_body_bytes
                    )
                ).error
                self.save()
                continue
            if group and (
                len(group) >= self._max_items
                or size + 1 + item_bytes > self._max_body_bytes
                or action == "complete"
                and source_bytes + f["body"]["size_bytes"] > COMPLETION_SOURCE_BYTES
            ):
                yield group
                group, size, source_bytes = [], overhead, 0
            size += item_bytes + bool(group)
            source_bytes += f["body"]["size_bytes"]
            group.append(f)
        if group:
            yield group

    def save(self):
        assert self.path
        with self._lock:
            private_write(self.path, self.record)

    def start(
        self,
        paths,
        *,
        recursive=False,
        dry=False,
        replacement=None,
        expected_revision=None,
        wait=False,
        plan=None,
        journal_path=None,
        resume_command=None,
    ):
        if replacement or expected_revision is not None:
            expected_revision = document_revision(expected_revision)
        if expected_revision is not None and not replacement:
            raise usage(local_message("expected_revision_requires_replace"))
        if replacement and (len(paths) != 1 or recursive):
            raise usage(
                local_message("replace_requires_exactly_one_file_and_no_recursive")
            )
        if not recursive and any(
            Path(p).is_dir() and not Path(p).is_symlink() for p in paths
        ):
            raise usage(local_message("directories_require_recursive"))
        maximum = file_limit(self.limits())
        plan = plan or self.prepare(paths, recursive)
        # Supplied split plans must satisfy this same command's served policy.
        for f in plan["files"]:
            if f["body"]["size_bytes"] > maximum:
                raise file_too_large(maximum)
        if replacement and plan["files"]:
            doc = self.api.request(
                "GET", f"/v1/drives/{self.drive}/documents/{ident(replacement)}"
            )[0]
            response_fields(doc, external_id=str, latest_revision=str)
            revision = doc["latest_revision"]
            if (
                not revision.isascii()
                or not revision.isdigit()
                or str(int(revision)) != revision
                or not 1 <= int(revision) <= 2**63 - 1
            ):
                raise CLIError(
                    "invalid_response",
                    local_message("server_response_is_missing_required_fields_or_has"),
                    kind="transport",
                )
            plan["files"][0]["body"].update(
                external_id=doc["external_id"],
                document_id=ident(replacement),
                expected_revision=expected_revision,
                metadata=replacement_metadata(
                    doc.get("metadata"), plan["files"][0]["body"]["format"]
                ),
                folder_id=self.parent if self.folder_explicit else doc.get("folder_id"),
            )
        check_drive_limits(self.api, plan, replacement, limits=self.limits())
        if dry:
            return {
                "dry_run": True,
                "drive_id": self.drive,
                "parent_folder_id": self.parent,
                **plan,
            }
        if not self._capabilities:
            self.discover_uploads()
        run = str(uuid.uuid4())
        self.path = journal_path or self.config.root / "runs" / (run + ".json")
        # Binding to origin, profile and identity prevents accidental recovery across accounts.
        actor = (
            self.api.context.get("user_id")
            if self.api.kind == "session"
            else self.workspace
        )
        self.record = {
            "schema": JOURNAL_SCHEMA,
            "run_id": run,
            "origin": self.api.base,
            "profile": self.config.profile,
            "actor": actor,
            "kind": self.api.kind,
            "workspace": self.workspace,
            "drive": self.drive,
            "parent": self.parent,
            "replacement": bool(replacement),
            "folder_ids": {},
            "folder_keys": {},
            "upload_capabilities": self._capabilities,
            **({"transport": DIRECTORY_UPLOADS}
               if journal_path or self._capabilities.get("directory_import") == DIRECTORY_UPLOADS else {}),
            **plan,
        }
        if replacement:
            for f in self.record["files"]:
                f["replacement_intent"] = self.replacement_intent(f)
        self.save()
        recovery = resume_command or f"flashdrive upload resume {run}"
        self.progress(f"Upload run {run}. Recover with: {recovery}")
        return self.execute(wait)

    def resume(self, run, wait=False):
        run = ident(run)
        return self.resume_from(self.config.root / "runs" / (run + ".json"), wait, run=run)

    def resume_from(self, path, wait, *, run=None):
        self.path = path
        self.record = Config.read(self.path, {})
        r = self.record
        actor = (
            self.api.context.get("user_id")
            if self.api.kind == "session"
            else self.workspace
        )
        if not r or any(
            (r.get(k) != v)
            for k, v in {
                "origin": self.api.base,
                "profile": self.config.profile,
                "actor": actor,
                "kind": self.api.kind,
                "workspace": self.workspace,
                "drive": self.drive,
            }.items()
        ):
            raise usage(
                local_message("recovery_record_does_not_match_this_profile_origin")
            )
        if run is None:
            if r.get("transport") != DIRECTORY_UPLOADS or not isinstance(r.get("run_id"), str):
                raise usage(local_message("import_record_invalid"))
            run = ident(r["run_id"])
        self.parent = r.get("parent")
        self.validate_record(run)
        reason = self.quarantine_reason()
        if reason:
            return self.reconcile_quarantined(reason, wait)
        # An unresolved reservation must replay its stable key even if the
        # limit fell. Only genuinely new reservations need this preflight.
        if any(not f.get("upload_id") and not f.get("reservation_started") for f in r["files"]):
            self.limits()
        self.discover_uploads()
        binding = self._capabilities.get("packed_upload", {}).get("actor_binding")
        if any(
            f.get("packed_actor_binding") and f["packed_actor_binding"] != binding
            and not f.get("upload_id")
            for f in r["files"]
        ):
            raise usage(local_message("packed_upload_resume_owner_changed"))
        self.record["upload_capabilities"] = self._capabilities
        self.save()
        self.progress(f"Resuming upload run {run}")
        return self.execute(wait)

    def replacement_intent(self, f):
        """Local workflow evidence, never authorization or a server precondition."""
        body = f["body"]
        request = {
            "scope": {k: self.record[k] for k in (
                "run_id", "origin", "profile", "actor", "kind", "workspace", "drive"
            )},
            "key": f["key"],
            "body": body,
        }
        canonical = json.dumps(
            request, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
        return {
            "schema": REPLACEMENT_INTENT_SCHEMA,
            "source": "caller_observed_revision",
            "document_id": body.get("document_id"),
            "expected_revision": body.get("expected_revision"),
            "request_sha256": hashlib.sha256(canonical).hexdigest(),
        }

    def quarantine_reason(self):
        r = self.record
        # Older creates need no edit base. Unknown future formats must not be
        # interpreted as either creates or replacements by this executable.
        if r.get("schema") not in (None, JOURNAL_SCHEMA):
            return "unsupported_journal_schema"
        for f in r["files"]:
            body = f["body"]
            replacement = r["replacement"] or any(
                body.get(k) is not None for k in ("document_id", "expected_revision")
            )
            if not replacement:
                if "replacement_intent" in f:
                    return "unsupported_replacement_intent"
                continue
            if r.get("schema") != JOURNAL_SCHEMA or not r["replacement"]:
                return "original_revision_unverified"
            try:
                document_revision(body.get("expected_revision"))
                ident(body.get("document_id"))
                expected = self.replacement_intent(f)
            except (CLIError, KeyError, TypeError, ValueError):
                return "original_revision_unverified"
            if f.get("replacement_intent") != expected:
                return "original_revision_unverified"
        return None

    def reconcile_quarantined(self, reason, wait):
        """Inspect historical receipts without rewriting or submitting the intent.

        The unchanged journal deterministically re-enters quarantine on every
        resume. It remains the original record, including ambiguous keys and
        source paths. A receipt is an observation, not a current-head claim.
        """
        self.record["recovery"] = {
            "state": "quarantined", "reason": reason, "read_only": True,
            "journal_preserved": True,
        }
        message = local_message("upload_recovery_quarantined")
        self.record["errors"].append({
            "error": CLIError("upload_recovery_quarantined", message).error,
        })
        self.progress(message)
        deadline = min(self.deadline, time.monotonic() + self.processing_timeout)
        checked = 0
        for f in self.record["files"]:
            recovery = {
                "state": "quarantined", "reason": reason,
                "source_path": f["path"], "receipt_is_historical": True,
            }
            f["recovery"] = recovery
            f["error"] = CLIError("upload_recovery_quarantined", message).error
            upload, operation = f.get("upload_id"), f.get("operation_id")
            if not upload and not operation:
                recovery["admission"] = (
                    "unknown" if f.get("reservation_started") else "not_submitted"
                )
                continue
            if checked >= MAX_OUTSTANDING or time.monotonic() >= deadline:
                recovery["status_not_checked"] = "reconciliation_budget_exhausted"
                continue
            checked += 1
            try:
                if upload:
                    status = self.api.request(
                        "GET", f"/v1/drives/{self.drive}/uploads/{ident(upload)}",
                        deadline=deadline,
                    )[0]
                    response_fields(status, state=str)
                    # Never retain transfer destinations or copy current state
                    # over the saved intent's identity or historical outcome.
                    recovery["upload_receipt"] = {
                        k: status[k] for k in (
                            "state", "processing_status", "document_id", "operation_id",
                            "index_snapshot_id", "error_code", "processing_error_code",
                        ) if k in status
                    }
                    operation = status.get("operation_id") or operation
                    if status["state"] == "awaiting_content":
                        recovery["admission"] = "reserved_without_completion"
                    elif wait and status["state"] not in {
                        "failed", "expired"
                    } and not stored(status):
                        # Wait until the upload is stored (its accepted state
                        # or its stored operation), as an upload wait does.
                        value = poll(
                            self.api, self.workspace, drive=self.drive,
                            upload=upload, deadline=deadline,
                        )
                        recovery["upload_receipt"] = {
                            k: value[k] for k in (
                                "state", "processing_status", "document_id", "operation_id",
                                "index_snapshot_id", "error_code", "processing_error_code",
                            ) if k in value
                        }
                        operation = value.get("operation_id") or operation
                        if isinstance(value.get("operation"), dict):
                            # The wait already read the stored operation.
                            recovery["operation_receipt"] = {
                                k: value["operation"][k]
                                for k in ("id", "status", "index_snapshot_id")
                                if k in value["operation"]
                            }
                            operation = None
                if operation:
                    # With an upload, its own read decides storage: the
                    # operation is read once and reported, never waited on.
                    value = (
                        poll(
                            self.api, self.workspace, drive=self.drive,
                            operation=operation, deadline=deadline,
                        ) if wait and not upload else self.api.request(
                            "GET", f"/v1/workspaces/{self.workspace}/operations/{ident(operation)}",
                            params={"drive_id": self.drive}, deadline=deadline,
                        )[0]
                    )
                    response_fields(value, status=str)
                    recovery["operation_receipt"] = {
                        k: value[k] for k in ("id", "status", "index_snapshot_id")
                        if k in value
                    }
            except CLIError as error:
                recovery["status_error"] = error.error
        return self.record

    def validate_record(self, run):
        r = self.record

        def strings(value):
            return isinstance(value, list) and all(
                isinstance(v, str) and v for v in value
            )

        try:
            valid = (
                r.get("run_id") == run
                and isinstance(r["replacement"], bool)
                and (r.get("parent") is None or isinstance(r["parent"], str))
                and all(
                    isinstance(r[k], dict)
                    and all(
                        isinstance(a, str) and isinstance(b, str)
                        for a, b in r[k].items()
                    )
                    for k in ["folder_ids", "folder_keys"]
                )
                and isinstance(r["folders"], list)
                and all(strings(v) and v for v in r["folders"])
                and all(
                    isinstance(r[k], list) and all(isinstance(v, dict) for v in r[k])
                    for k in ["files", "errors", "skipped"]
                )
            )
            known = {"", *r["folder_ids"]}
            for parts in r["folders"]:
                valid = valid and "/".join(parts[:-1]) in known
                known.add("/".join(parts))
            for f in r["files"]:
                body = f["body"]
                valid = valid and (
                    isinstance(f["path"], str)
                    and bool(f["path"])
                    and isinstance(f["key"], str)
                    and bool(f["key"])
                    and (
                        "reservation_started" not in f
                        or isinstance(f["reservation_started"], bool)
                    )
                    and ("packed_actor_binding" not in f or (
                        isinstance(f["packed_actor_binding"], str)
                        and re.fullmatch(r"[a-f0-9]{64}", f["packed_actor_binding"])
                    ))
                    and strings(f["parents"])
                    and "/".join(f["parents"]) in known
                    and isinstance(body, dict)
                    and all(
                        isinstance(body[k], str) and body[k]
                        for k in ["filename", "format", "sha256", "external_id"]
                    )
                    and isinstance(body["size_bytes"], int)
                    and not isinstance(body["size_bytes"], bool)
                    and 0 <= body["size_bytes"] <= MAX_RECORDED_FILE_BYTES
                    and isinstance(body["metadata"], dict)
                    and (not f.get("upload_id") or isinstance(f["upload_id"], str))
                )
        except (KeyError, TypeError, AttributeError):
            valid = False
        if not valid:
            raise usage(
                local_message(
                    "invalid_upload_recovery_record_restore_the_original_record"
                )
            )

    def folders(self):
        known = {"": self.parent, **self.record["folder_ids"]}
        failed = set()
        all_parents = {
            parent for f in self.record["files"] for parent in ancestors(f["parents"])
        }
        needed = {
            parent for f in self.record["files"] if not f.get("error")
            for parent in ancestors(f["parents"])
        }
        # Preserve deliberately empty directories, including their ancestors.
        for parts in self.record["folders"]:
            if tuple(parts) not in all_parents:
                needed.update(ancestors(parts))
        self.record["folder_errors"] = []
        todo = []
        for parts in self.record["folders"]:
            name = "/".join(parts)
            if tuple(parts) in needed and name not in known:
                todo.append(tuple(parts))
        # Folders are created one depth at a time, so every parent exists
        # before its children; folders at one depth run concurrently. One
        # listing per parent (fetched under listing_lock) serves all its children.
        listings: dict = {}
        listing_lock = RLock()
        state_lock = self._lock

        def create(parts):
            name = "/".join(parts)
            parent = "/".join(parts[:-1])
            if parent in failed:
                with state_lock:
                    failed.add(name)
                return
            try:
                parent_id = known[parent]
                params = {"parent_folder_id": parent_id} if parent_id else {}
                with listing_lock:
                    if (parent_id or "") not in listings:
                        listings[parent_id or ""] = self.api.pages(
                            f"/v1/drives/{self.drive}/folders", params, all_pages=True
                        )["data"]
                    values = listings[parent_id or ""]
                matches = [v for v in values if v.get("name") == parts[-1]]
                if len(matches) > 1:
                    raise usage(local_message("ambiguous_destination_folder") + name)
                with state_lock:
                    key = self.record["folder_keys"].setdefault(name, str(uuid.uuid4()))
                    self.save()
                value = (
                    matches[0]
                    if matches
                    else self.api.request(
                        "POST",
                        f"/v1/drives/{self.drive}/folders",
                        {"name": parts[-1], "parent_folder_id": parent_id},
                        key=key,
                        deadline=self.deadline,
                    )[0]
                )
                response_fields(value, id=str)
                with state_lock:
                    known[name] = value["id"]
                    self.record["folder_ids"][name] = value["id"]
                    self.save()
            except CLIError as e:
                with state_lock:
                    failed.add(name)
                    self.record["folder_errors"].append({"path": name, "error": e.error})

        for depth in sorted({len(parts) for parts in todo}):
            level = [parts for parts in todo if len(parts) == depth]
            with ThreadPoolExecutor(max_workers=FOLDER_CONCURRENCY) as pool:
                list(pool.map(create, level))
        for f in self.record["files"]:
            if f.get("error"):
                continue
            name = "/".join(f["parents"])
            if name in failed:
                f["error"] = usage(
                    local_message("destination_folder_could_not_be_created_or_resolved")
                ).error
            elif not self.record["replacement"]:
                f["body"]["folder_id"] = known[name]
        self.save()

    def reserve(self, group):
        if not group:
            return
        body = self.batch_body(group, "create")
        if len(group) > self._max_items or len(encoded(body)) > self._max_body_bytes:
            for chunk in self.groups(group, "create"):
                self.reserve(chunk)
            return
        for f in group:
            f["reservation_started"] = True
        self.save()
        if len(group) == 1 or self.record["replacement"] or not self._batch:
            for f in group:
                try:
                    value = self.api.request(
                        "POST",
                        f"/v1/drives/{self.drive}/uploads",
                        f["body"],
                        key=f["key"],
                        deadline=self.deadline,
                    )[0]
                    response_fields(value, id=str)
                    f["upload_id"] = value["id"]
                    self.save()
                except CLIError as e:
                    f["error"] = e.error
            return
        try:
            value = self.api.request(
                "POST",
                f"/v1/drives/{self.drive}/uploads/batch",
                body,
                key=batch_key("create", body),
                deadline=self.deadline,
            )[0]
            response_fields(value, files=list)
            by_key = {response_fields(v, key=str)["key"]: v for v in value["files"]}
            if len(by_key) != len(value["files"]) or set(by_key) != {
                f["key"] for f in group
            }:
                raise CLIError(
                    "invalid_response",
                    local_message("server_response_is_missing_required_fields_or_has"),
                    kind="transport",
                )
            for f in group:
                row = by_key.get(f["key"], {})
                if row.get("id"):
                    f["upload_id"] = row["id"]
                    # Signed destinations are memory-only and never enter recovery files.
                    self._reserved[row["id"]] = (row, time.monotonic())
                else:
                    f["error"] = processing(row).error
            self.save()
        except CLIError as e:
            for f in group:
                f["error"] = e.error

    def transfer(self, f):
        if self._capabilities.get("server_finalization") == "server-v1":
            f["server_finalization"] = "server-v1"
        base = f"/v1/drives/{self.drive}/uploads/{ident(f['upload_id'])}"
        cached = self._reserved.get(f["upload_id"])
        status = (
            cached[0]
            if cached
            else self.api.request("GET", base, deadline=self.deadline)[0]
        )
        response_fields(status, state=str)
        if status["state"] == "paused" and f.get("packed_actor_binding"):
            status = self.api.request(
                "POST",
                base + "/complete",
                {},
                key=f["key"] + "-complete",
                deadline=self.deadline,
            )[0]
            response_fields(status, state=str)
        if status["state"] in {"failed", "expired"}:
            raise processing(status)
        if status["state"] == "awaiting_content":
            path = Path(f["path"])
            if (
                path.is_symlink()
                or any(p.is_symlink() for p in path.parents)
                or not path.is_file()
                or path.stat().st_size != f["body"]["size_bytes"]
                or digest(path, self.deadline) != f["body"]["sha256"]
            ):
                raise usage(
                    local_message(
                        "source_changed_since_reservation_cannot_resume_this_upload"
                    )
                )
            target = (
                {"transport": "multipart"}
                if f["body"]["size_bytes"] > MULTIPART_THRESHOLD
                else status.get("transfer") if cached else None
            )
            if target and cached:
                response_fields(target, transport=str)
                expiry = target.get("expires_in", UNSTATED_LINK_SECONDS)
                if target["transport"] != "multipart" and (
                    not isinstance(expiry, (int, float)) or time.monotonic() - cached[1] >= max(0, expiry - 30)
                ):
                    target = None
            target = (
                target
                or self.api.request(
                    "POST",
                    base + "/transfer",
                    {},
                    key=f["key"] + "-transfer",
                    deadline=self.deadline,
                )[0]
            )
            response_fields(target, transport=str)
            self.progress("Transferring " + f["body"]["filename"])
            if target["transport"] == "direct":
                response_fields(target, url=str, headers=dict)
                if any(
                    not isinstance(k, str) or not isinstance(v, str)
                    for k, v in target["headers"].items()
                ):
                    raise CLIError(
                        "invalid_response",
                        local_message("transfer_headers_must_be_strings"),
                        kind="transport",
                    )
                self.api.request(
                    "PUT",
                    target["url"],
                    headers={
                        **target["headers"],
                        "Content-Length": str(f["body"]["size_bytes"]),
                    },
                    file=path,
                    external=True,
                    deadline=self.deadline,
                )
                complete = {"transport": "direct"}
            elif target["transport"] == "multipart":
                complete = transfer_multipart(
                    self.api, path, base, f["key"],
                    f["body"]["size_bytes"], self.deadline,
                )
            elif target["transport"] == "proxy":
                self.api.request(
                    "PUT",
                    base + "/content",
                    file=path,
                    key=f["key"] + "-content",
                    headers={
                        "Content-Type": "application/octet-stream",
                        "Content-Length": str(f["body"]["size_bytes"]),
                    },
                    deadline=self.deadline,
                )
                complete = {}
            else:
                raise CLIError(
                    "invalid_transfer", local_message("unknown_transfer_transport")
                )
            if self._batch:
                with self._lock:
                    self._completed[f["upload_id"]] = complete.get("transport", "proxy")
            else:
                status = self.api.request(
                    "POST",
                    base + "/complete",
                    complete,
                    key=f["key"] + "-complete",
                    deadline=self.deadline,
                )[0]
        response_fields(status, state=str)
        with self._lock:
            self.apply_status(f, status)
            if not self._batch:
                self.save()

    @staticmethod
    def apply_status(f, status):
        response_fields(status)
        if f.get("server_finalization") == "server-v1":
            if status.get("state") == "awaiting_content":
                f["state"] = "awaiting_content"
                return
            body = f["body"]
            expected = Submitted(body["sha256"], body["size_bytes"], body.get("expected_revision"),
                                 body.get("base_content_revision", body.get("expected_revision")), body.get("document_id"))
            try:
                final = parse_finalization(status, expected, upload_id=f["upload_id"])
            except FinalizationInvalid:
                raise CLIError("invalid_response", "The server upload result could not be verified") from None
            f["state"] = final.state
            f["finalization"] = status["finalization"]
            if status.get("operation_id") is not None:
                response_fields(status, operation_id=str)
                f["operation_id"] = ident(status["operation_id"])
            if final.state in {"failed", "paused"}:
                raise processing(status)
            if final.stored:
                saved = final.original if final.outcome in {"committed", "merged"} else final.recovery
                f.update(document_id=saved.id, outcome=final.outcome, reason=final.reason,
                         result={"revision": saved.revision, "content_revision": saved.content_revision,
                                 "sha256": saved.sha256, "size_bytes": saved.size_bytes})
            return
        if (
            (status.get("error_code") or status.get("processing_error_code"))
            and status.get("state") not in ("queued", "running", "accepted", "searchable")
            or status.get("state") in ("failed", "expired")
            or status.get("processing_status") == "failed"
        ):
            # A per-file request error need not include a new upload state.
            # Keep its reservation unresolved unless the response proves a terminal state.
            if isinstance(status.get("state"), str):
                f["state"] = status["state"]
            if "processing_status" in status:
                f["processing_status"] = status["processing_status"]
            raise processing(status)
        response_fields(status, state=str)
        f["state"] = status["state"]
        f["processing_status"] = status.get("processing_status")
        f["document_id"] = status.get("document_id")
        f["operation_id"] = status.get("operation_id")
        if stored(status) and status.get("processing_status") == "searchable":
            # Reported, not waited on: a wait already ends on accepted.
            response_fields(status, document_id=str)
            f["document_id"] = ident(status["document_id"])
            f["state"] = "searchable"
            f["index_snapshot_id"] = status.get("index_snapshot_id")

    def batch_request(self, group, action, body, deadline, *, route="batch"):
        rows = {}
        pending = list(group)
        try:
            for attempt in range(3):
                value = self.api.request(
                    "POST",
                    f"/v1/drives/{self.drive}/uploads/{route}/{action}",
                    body,
                    deadline=deadline,
                    # Reconcile the original immutable request after an uncertain reply.
                    key=batch_key(action, body),
                )[0]
                response_fields(value, files=list)
                rows = {response_fields(row, id=str)["id"]: row for row in value["files"]}
                if len(rows) != len(value["files"]) or set(rows) != {
                    f["upload_id"] for f in group
                } or any(
                    row.get(field, scope) != scope
                    for row in rows.values()
                    for field, scope in (("drive_id", self.drive), ("workspace_id", self.workspace))
                ):
                    raise CLIError(
                        "invalid_response",
                        local_message("server_response_is_missing_required_fields_or_has"),
                    )
                deferred = []
                delay = 0.25 * 2**attempt
                for f in list(pending):
                    row = rows[f["upload_id"]]
                    if (
                        (action == "complete" or route == "pack")
                        and row.get("state") is None
                        and isinstance(row.get("error_code"), str)
                        and row.get("error_code") in {
                            "temporarily_unavailable", "request_in_progress"
                        }
                        and attempt < 2
                    ):
                        deferred.append(f)
                        retry_after = row.get("retry_after_seconds", 0)
                        if type(retry_after) not in (int, float) or not (
                            0 <= retry_after < float("inf")
                        ):
                            raise CLIError(
                                "invalid_response",
                                local_message("server_response_is_missing_required_fields_or_has"),
                            )
                        delay = max(delay, retry_after)
                        continue
                    try:
                        if route == "pack" and row.get("state") is None and row.get("error_code"):
                            raise processing(row)
                        self.apply_status(f, row)
                    except CLIError as e:
                        f["error"] = e.error
                    pending.remove(f)
                pending = deferred
                self.save()
                if not pending:
                    break
                time.sleep(min(delay, remaining(deadline)))
        except CLIError as e:
            for f in pending:
                f["error"] = e.error
        self.save()
        return rows

    def complete_batch(self, files):
        ready = [
            f
            for f in files
            if not f.get("error") and f.get("upload_id") in self._completed
        ]
        for group in self.groups(ready, "complete"):
            self.complete_group(group)

    def complete_group(self, group):
        self.batch_request(
            group,
            "complete",
            self.batch_body(group, "complete"),
            self.deadline,
        )

    def packed_groups(self, files, limits):
        group = []
        source_bytes = 0
        for f in files:
            manifest = encoded({"files": [{"key": item["key"], "upload": item["body"]}
                                          for item in [*group, f]]})
            count = f["body"]["size_bytes"]
            if group and (
                len(group) >= limits["max_files"]
                or len(manifest) > PACK_MANIFEST_BYTES
                or 4 + len(manifest) + source_bytes + count > limits["max_bytes"]
            ):
                yield group
                group = []
                source_bytes = 0
            group.append(f)
            source_bytes += count
        if group:
            yield group

    def send_pack(self, group):
        parts = []
        ready = []
        for f in group:
            path = Path(f["path"])
            size = f["body"]["size_bytes"]
            try:
                remaining(self.deadline)
                if (not path.is_file() or path.is_symlink()
                        or any(parent.is_symlink() for parent in path.parents)):
                    raise OSError
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                with os.fdopen(os.open(path, flags), "rb") as source:
                    if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                        raise OSError
                    data = source.read(size + 1)
                if len(data) != size or hashlib.sha256(data).hexdigest() != f["body"]["sha256"]:
                    raise OSError
            except OSError:
                with self._lock:
                    f["error"] = usage(local_message("cannot_read_source_file")).error
                continue
            ready.append(f)
            parts.append(data)
        if not ready:
            self.save()
            return
        binding = self._capabilities["packed_upload"].get("actor_binding")
        with self._lock:
            for f in ready:
                f["reservation_started"] = True
                f["server_finalization"] = "server-v1"
                if binding:
                    f["packed_actor_binding"] = binding
            self.save()
        pending = list(zip(ready, parts))
        for attempt in range(3):
            pending = self.submit_pack(pending, attempt)
            if not pending:
                break

    def submit_pack(self, pending, attempt):
        manifest = encoded({"files": [{"key": f["key"], "upload": f["body"]} for f, _ in pending]})
        delay = 0.25 * 2**attempt
        try:
            value = self.api.request(
                "POST", f"/v1/drives/{self.drive}/uploads/pack",
                content=b"".join([struct.pack(">I", len(manifest)), manifest, *(part for _, part in pending)]),
                headers={"Content-Type": PACK_CONTENT_TYPE},
                key=hashlib.sha256(manifest).hexdigest(),
                deadline=self.deadline,
            )[0]
            response_fields(value, files=list)
            rows = {response_fields(row, key=str)["key"]: row for row in value["files"]}
            if len(rows) != len(value["files"]) or set(rows) != {f["key"] for f, _ in pending}:
                raise CLIError(
                    "invalid_response",
                    local_message("server_response_is_missing_required_fields_or_has"),
                )
            deferred = []
            for f, data in pending:
                row = rows[f["key"]]
                try:
                    if row.get("id") is not None:
                        with self._lock:
                            f["upload_id"] = ident(row["id"])
                    error_code = row.get("error_code")
                    if not row.get("state") and error_code:
                        retry_after = row.get("retry_after_seconds", 0)
                        if (attempt < 2
                                and isinstance(error_code, str)
                                and error_code in {"temporarily_unavailable", "request_in_progress", "rate_limited"}
                                and type(retry_after) in (int, float)
                                and 0 <= retry_after < float("inf")):
                            deferred.append((f, data))
                            delay = max(delay, retry_after)
                            continue
                        raise processing(row)
                    response_fields(row, id=str, state=str)
                    with self._lock:
                        self.apply_status(f, row)
                except CLIError as error:
                    with self._lock:
                        f["error"] = error.error
            self.save()
            if deferred:
                pending = deferred
                time.sleep(min(delay, remaining(self.deadline)))
            return deferred
        except CLIError as error:
            with self._lock:
                for f, _ in pending:
                    f["error"] = error.error
                self.save()
            return []

    def pack_files(self, pending, limits):
        packed, fallback = [], []
        for f in pending:
            size = f["body"]["size_bytes"]
            manifest = encoded({"files": [{"key": f["key"], "upload": f["body"]}]})
            if (
                not f.get("upload_id")
                and size <= limits["max_file_bytes"]
                and len(manifest) <= PACK_MANIFEST_BYTES
                and 4 + len(manifest) + size <= limits["max_bytes"]
            ):
                packed.append(f)
            else:
                fallback.append(f)
        groups = iter(self.packed_groups(packed, limits))
        # A wave must fit within MAX_OUTSTANDING by itself, or its capacity
        # wait can never end (the outstanding count is already zero).
        width = max(1, min(PACK_CONCURRENCY, MAX_OUTSTANDING // limits["max_files"]))
        with ThreadPoolExecutor(max_workers=PACK_CONCURRENCY) as pool:
            while wave := list(islice(groups, width)):
                self.ensure_capacity([f for group in wave for f in group])
                for _ in pool.map(self.send_pack, wave):
                    pass
        return fallback

    def read_batch_status(self, files, deadline):
        if self._batch:
            for group in self.groups(files, "status"):
                self.batch_request(group, "status", self.batch_body(group, "status"), deadline)
            return
        width = self._capabilities["packed_upload"]["max_files"]
        for offset in range(0, len(files), width):
            group = files[offset:offset + width]
            self.batch_request(
                group, "status", self.batch_body(group, "status"), deadline,
                route="pack",
            )

    def wait_batch(self):
        deadline = time.monotonic() + self.processing_timeout
        pending = [
            f for f in self.record["files"] if not f.get("error") and f.get("upload_id")
        ]
        while pending:
            self.read_batch_status(pending, deadline)
            pending = [
                f
                for f in pending
                if not f.get("error") and f.get("state") not in {"accepted", "searchable"}
            ]
            if pending:
                # The next request records timeout errors on all remaining files.
                time.sleep(min(1, max(0, deadline - time.monotonic())))

    def observe_stored(self):
        """One bounded read, never a wait for indexing, for files a
        reservation, completion or single upload read showed accepted with
        an operation but no processing_status. Check the batch status or
        operation for a failure before reporting success. A wait reads every
        file anyway (wait_batch, poll), so this runs without one."""
        files = [
            f
            for f in self.record["files"]
            if not f.get("error")
            and f.get("upload_id")
            and f.get("operation_id")
            and f.get("state") == "accepted"
            and f.get("processing_status") is None
        ]
        if not files:
            return
        deadline = time.monotonic() + min(self.processing_timeout, OBSERVE_SECONDS)
        if self._batch:
            for group in self.groups(files, "status"):
                self.batch_request(
                    group, "status", {"ids": [f["upload_id"] for f in group]}, deadline
                )
            return
        for f in files:
            try:
                op = self.api.request(
                    "GET",
                    f"/v1/workspaces/{self.workspace}/operations/{ident(f['operation_id'])}",
                    params={"drive_id": self.drive},
                    deadline=deadline,
                )[0]
                response_fields(op, status=str)
                if op.get("status") == "failed" or (
                    settled_operation(op) and not stored_operation(op)
                ):
                    raise processing(op)
                if op.get("status") == "searchable":
                    f["state"] = "searchable"
                if "index_snapshot_id" in op:
                    f["index_snapshot_id"] = op["index_snapshot_id"]
            except CLIError as e:
                f["error"] = e.error
        self.save()

    def outstanding(self):
        return [
            f
            for f in self.record["files"]
            if (f.get("reservation_started") or f.get("upload_id"))
            and f.get("state") not in {"accepted", "searchable", "failed", "expired"}
            and f.get("processing_status") != "failed"
        ]

    def ensure_capacity(self, group):
        additional = sum(
            not f.get("reservation_started") and not f.get("upload_id") for f in group
        )
        if not additional:
            return
        if additional > MAX_OUTSTANDING:
            # Waiting cannot help: these files alone exceed the limit.
            raise CLIError(
                "upload_limit_reached",
                local_message("upload_capacity_pending_resume"),
            )
        while len(self.outstanding()) + additional > MAX_OUTSTANDING:
            remaining(self.deadline)
            active = self.outstanding()
            known = [f for f in active if f.get("upload_id")]
            if self._batch or "packed_upload" in self._capabilities:
                self.read_batch_status(known, self.deadline)
            else:
                for f in known:
                    value = self.api.request(
                        "GET",
                        f"/v1/drives/{self.drive}/uploads/{ident(f['upload_id'])}",
                        deadline=self.deadline,
                    )[0]
                    try:
                        self.apply_status(f, value)
                    except CLIError as error:
                        f["error"] = error.error
                self.save()
            if len(self.outstanding()) + additional <= MAX_OUTSTANDING:
                return
            if any(
                f.get("error") or not f.get("upload_id") for f in self.outstanding()
            ):
                raise CLIError(
                    "upload_limit_reached",
                    local_message("upload_capacity_pending_resume"),
                )
            time.sleep(min(1, remaining(self.deadline)))

    def execute(self, wait):
        reason = self.quarantine_reason()
        if reason:
            return self.reconcile_quarantined(reason, wait)
        self._reserved.clear()
        self._completed.clear()
        self._batch = (
            len(self.record["files"]) > 1
            and not self.record["replacement"]
            and self._capabilities.get("version") == BATCH_VERSION
        )
        for f in self.record["files"]:
            f.pop("error", None)
            if (
                self._limits is not None
                and not f.get("upload_id")
                and not f.get("reservation_started")
                and f["body"]["size_bytes"] > file_limit(self._limits)
            ):
                f["error"] = file_too_large(file_limit(self._limits)).error
        self.folders()
        pending = [f for f in self.record["files"] if not f.get("error")]
        pack = self._capabilities.get("packed_upload")
        if pack and not self.record["replacement"] and len(self.record["files"]) > 1:
            recovering = [f for f in pending if f.get("upload_id") or f.get("reservation_started")]
            self.transfer_files(recovering)
            pending = [f for f in pending if not f.get("upload_id") and not f.get("reservation_started")]
            pending = self.pack_files(pending, pack)
        self.transfer_files(pending)
        return self.finish(wait, pack)

    def transfer_files(self, pending):
        for group in self.groups(pending, "create"):
            self.ensure_capacity(group)
            existing = [f for f in group if f.get("upload_id")]
            if self._batch and existing:
                rows = self.batch_request(
                    existing,
                    "status",
                    {"ids": [f["upload_id"] for f in existing]},
                    self.deadline,
                )
                for uid, row in rows.items():
                    self._reserved[uid] = (row, time.monotonic())
            self.reserve([f for f in group if not f.get("upload_id")])
            pool = ThreadPoolExecutor(max_workers=TRANSFER_CONCURRENCY)
            try:
                futures = {
                    pool.submit(self.transfer, f): f
                    for f in group
                    if not f.get("error")
                }
                for completed, future in enumerate(as_completed(futures), 1):
                    try:
                        future.result()
                    except (CLIError, OSError) as e:
                        with self._lock:
                            futures[future]["error"] = (
                                e.error
                                if isinstance(e, CLIError)
                                else usage(
                                    local_message("cannot_read_source_file")
                                ).error
                            )
                    if not self._batch or completed % TRANSFER_CHECKPOINT_FILES == 0:
                        self.save()
            finally:
                # Interruptions must not start the rest of the queued transfers.
                pool.shutdown(wait=True, cancel_futures=True)
                self.save()
            if self._batch:
                self.complete_batch(group)
            for f in group:
                self._reserved.pop(f.get("upload_id"), None)
                self._completed.pop(f.get("upload_id"), None)

    def finish(self, wait, pack):
        if not wait:
            self.observe_stored()
        if wait:
            if self._batch or pack:
                self.wait_batch()
                return self.record
            deadline = time.monotonic() + self.processing_timeout
            for f in self.record["files"]:
                if f.get("error") or not f.get("upload_id"):
                    continue
                try:
                    value = poll(
                        self.api,
                        self.workspace,
                        drive=self.drive,
                        upload=f["upload_id"],
                        deadline=deadline,
                        expected=(Submitted(f["body"]["sha256"], f["body"]["size_bytes"],
                                            f["body"].get("expected_revision"),
                                            f["body"].get("base_content_revision", f["body"].get("expected_revision")),
                                            f["body"].get("document_id"))
                                  if f.get("server_finalization") == "server-v1" else None),
                    )
                    if f.get("server_finalization") == "server-v1":
                        self.apply_status(f, value)
                        self.save()
                        continue
                    # The wait ends once the file is stored durably; its
                    # readiness to search is reported, never waited on.
                    op = value.get("operation") or {}
                    response_fields(value, document_id=str)
                    f["document_id"] = ident(value["document_id"])
                    f["state"] = (
                        "searchable"
                        if "searchable" in (value.get("processing_status"), op.get("status"))
                        else "accepted"
                    )
                    f["operation_id"] = op.get("id") or value.get("operation_id") or f.get("operation_id")
                    f["index_snapshot_id"] = op.get("index_snapshot_id", value.get("index_snapshot_id"))
                except CLIError as e:
                    f["error"] = e.error
                self.save()
        return self.record
