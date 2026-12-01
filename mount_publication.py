"""Verify a mounted file against the authorized remote namespace."""

import time

from .errors import CLIError

MAX_FOLDER_DEPTH = 64
PROOF_BUDGET = 5.0


def verify(sup, path: str, source: str | None, expected: str | None, until: float) -> dict:
    from .mount import UUID
    from .mount_sync import parse_source, revision_token

    def unavailable(reason: str) -> dict:
        return {"verified": False, "reason": reason}

    bound = parse_source(source)
    if not bound or not UUID.fullmatch(bound[0]) or not revision_token(bound[1]):
        return unavailable("The mount has no committed file revision to verify.")
    document, revision = bound
    if expected is not None and expected != revision:
        return unavailable("The mounted file no longer shows the expected content revision.")
    folders = path[1:].split("/")
    name = folders.pop()
    if len(folders) > MAX_FOLDER_DEPTH:
        return unavailable("The file path is too deep to verify.")
    root = sup.record.get("root_folder")
    deadline = time.monotonic() + min(PROOF_BUDGET, max(0, until - time.time()))
    base = f"/v1/drives/{sup.drive}"

    def get(resource: str) -> dict:
        row = sup.api.read_current(base + resource, deadline=deadline)[0]
        if not isinstance(row, dict):
            raise ValueError
        return row

    def snapshot() -> tuple | None:
        row = get(f"/documents/{document}")
        if row.get("id") != document or "folder_id" not in row:
            return None
        remote_name = row.get("filename")
        if remote_name is None and isinstance(row.get("external_id"), str):
            remote_name = row["external_id"]
        metadata_revision = revision_token(row.get("latest_revision"))
        content_revision = revision_token(row.get("content_revision", metadata_revision))
        if remote_name != name or content_revision != revision or metadata_revision is None:
            return None
        parent = row["folder_id"]
        lineage = []
        for component in reversed(folders):
            if not isinstance(parent, str) or not UUID.fullmatch(parent) or parent == root:
                return None
            folder = get(f"/folders/{parent}")
            version = revision_token(folder.get("version"))
            if folder.get("id") != parent or folder.get("name") != component or version is None:
                return None
            lineage.append((parent, version))
            if "parent_folder_id" not in folder:
                return None
            parent = folder["parent_folder_id"]
        return (metadata_revision, tuple(lineage)) if parent == root else None

    try:
        before = snapshot()
        # Two matching reads of the file and its versioned ancestors give a
        # common point at which both the bytes revision and exact path held.
        if before is None or snapshot() != before:
            return unavailable("The intended path and content revision could not be confirmed on the drive.")
    except (CLIError, OSError, ValueError):
        return unavailable("The drive did not confirm the file's publication.")
    return {"verified": True, "document_id": document, "content_revision": revision, "path": path}
