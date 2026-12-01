"""Bounded multipart transfers using the service's durable upload session."""

import base64
import hashlib
import json
import time
from pathlib import Path

from ._messages import local_message
from .api import remaining
from .errors import CLIError, usage


MAX_PART_BYTES = 32 * 1024 * 1024
MULTIPART_THRESHOLD = 1_000_000_000
MAX_PARTS = 10_000
PART_BATCH = 16
MAX_BATCH_RENEWALS = 4
MAX_VERIFY_STEPS = 4096


def invalid_response():
    raise CLIError(
        "invalid_response",
        local_message("server_response_is_missing_required_fields_or_has"),
        kind="transport",
    )


def _integer(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


def _key(operation, body):
    serialized = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(f"{operation}:multipart:{serialized}".encode()).hexdigest()


def _manifest(value, size):
    if (
        not isinstance(value, dict)
        or value.get("transport") != "multipart"
        or not isinstance(value.get("state"), str)
        or value["state"] not in {"uploading", "verifying", "verified"}
        or not _integer(value.get("part_size"), 1, MAX_PART_BYTES)
        or not _integer(value.get("part_count"), 1, MAX_PARTS)
        or value["part_count"] != (size + value["part_size"] - 1) // value["part_size"]
    ):
        invalid_response()
    completed = value.get("completed", [])
    if not isinstance(completed, list) or len(completed) > value["part_count"]:
        invalid_response()
    seen = set()
    for part in completed:
        if not isinstance(part, dict):
            invalid_response()
        number = part.get("part_number")
        if not _integer(number, 1, value["part_count"]) or number in seen:
            invalid_response()
        expected = min(value["part_size"], size - (number - 1) * value["part_size"])
        if type(part.get("size_bytes")) is not int or part["size_bytes"] != expected:
            invalid_response()
        seen.add(number)
    progress = value.get("verified_bytes", 0)
    if not _integer(progress, 0, size):
        invalid_response()
    if value["state"] == "verified" and progress != size:
        invalid_response()
    return value, seen


def _read_part(path, size, number, part_size, deadline):
    remaining(deadline)
    if path.is_symlink() or any(p.is_symlink() for p in path.parents):
        raise usage(local_message("source_changed_since_reservation_cannot_resume_this_upload"))
    with path.open("rb") as source:
        if path.stat().st_size != size:
            raise usage(local_message("source_changed_since_reservation_cannot_resume_this_upload"))
        source.seek((number - 1) * part_size)
        expected = min(part_size, size - source.tell())
        data = source.read(expected)
    if len(data) != expected:
        raise usage(local_message("source_changed_since_reservation_cannot_resume_this_upload"))
    remaining(deadline)
    return data


def _md5(data):
    # Each part carries a transfer checksum; completion verifies the full SHA-256.
    return base64.b64encode(hashlib.md5(data, usedforsecurity=False).digest()).decode()


def transfer(api, path: Path, base: str, operation: str, size: int, deadline: float):
    """Resume only this upload, then finish its bounded server verification.

    The server owns part completion and object identity. Signed destinations
    stay in this call and are never written into the CLI recovery journal.
    """
    if not _integer(size, 1, 10_000_000_000):
        raise usage(local_message("source_changed_since_reservation_cannot_resume_this_upload"))

    def action(name, **fields):
        body = {"action": name, **fields}
        value = api.request(
            "POST", base + "/multipart", body,
            key=_key(operation, body), deadline=deadline,
        )[0]
        return _manifest(value, size)

    state, completed = action("begin")
    geometry = (state["part_size"], state["part_count"])

    def same_geometry(value):
        if (value["part_size"], value["part_count"]) != geometry:
            invalid_response()

    def destinations(descriptors):
        signed, _ = action("parts", parts=descriptors)
        same_geometry(signed)
        if signed["state"] != "uploading":
            return signed, {}
        parts = signed.get("parts")
        if not isinstance(parts, list) or len(parts) != len(descriptors):
            invalid_response()
        by_number = {}
        for part in parts:
            if not isinstance(part, dict) or not _integer(part.get("part_number"), 1, geometry[1]):
                invalid_response()
            number = part["part_number"]
            if number in by_number:
                invalid_response()
            by_number[number] = part
        if set(by_number) != {part["part_number"] for part in descriptors}:
            invalid_response()
        return signed, by_number

    missing = [number for number in range(1, state["part_count"] + 1) if number not in completed]
    for start in range(0, len(missing), PART_BATCH):
        if state["state"] != "uploading":
            break
        descriptors = []
        for number in missing[start:start + PART_BATCH]:
            data = _read_part(path, size, number, state["part_size"], deadline)
            descriptors.append({"part_number": number, "md5": _md5(data)})
            del data
        state, by_number = destinations(descriptors)
        if state["state"] != "uploading":
            break
        renewals = 0
        now_completed = set()
        for descriptor in descriptors:
            if state["state"] != "uploading":
                break
            number = descriptor["part_number"]
            if number in now_completed:
                continue
            data = _read_part(path, size, number, state["part_size"], deadline)
            if _md5(data) != descriptor["md5"]:
                raise usage(local_message("source_changed_since_reservation_cannot_resume_this_upload"))
            try:
                while True:
                    part = by_number[number]
                    headers = part.get("headers")
                    if (
                        not isinstance(part.get("url"), str)
                        or not isinstance(headers, dict)
                        or any(not isinstance(k, str) or not isinstance(v, str) for k, v in headers.items())
                        or type(part.get("size_bytes")) is not int
                        or part["size_bytes"] != len(data)
                    ):
                        invalid_response()
                    lower = {k.lower(): v for k, v in headers.items()}
                    if len(lower) != len(headers) or lower.get("content-md5") != descriptor["md5"] or (
                        "content-length" in lower and lower["content-length"] != str(len(data))
                    ):
                        invalid_response()
                    try:
                        api.request(
                            "PUT", part["url"], content=data,
                            headers={
                                **{k: v for k, v in headers.items() if k.lower() != "content-length"},
                                "Content-Length": str(len(data)),
                            },
                            external=True, deadline=deadline, attempts=1,
                        )
                        break
                    except CLIError:
                        # Recover an unknown PUT before renewing the immutable
                        # batch. A renewal keeps every declared part checksum.
                        state, now_completed = action("begin")
                        same_geometry(state)
                        if number in now_completed or state["state"] != "uploading":
                            break
                        if renewals >= MAX_BATCH_RENEWALS:
                            raise
                        renewals += 1
                        state, by_number = destinations(descriptors)
                        if state["state"] != "uploading":
                            break
            finally:
                del data

    if state["state"] == "uploading":
        try:
            state, _ = action("complete")
        except CLIError:
            state, _ = action("begin")
            same_geometry(state)
            if state["state"] == "uploading":
                raise
        same_geometry(state)
    previous = state.get("verified_bytes", 0)
    for _ in range(MAX_VERIFY_STEPS):
        if state["state"] == "verified":
            return {"transport": "direct"}
        if state["state"] != "verifying":
            invalid_response()
        state, _ = action("verify")
        same_geometry(state)
        progress = state.get("verified_bytes", 0)
        if progress < previous:
            invalid_response()
        if progress == previous:
            time.sleep(min(0.25, remaining(deadline)))
        previous = progress
    raise CLIError(
        "upload_transfer_incomplete",
        local_message("network_request_failed"),
        kind="transport",
    )
