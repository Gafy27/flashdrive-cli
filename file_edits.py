"""Bounded continuation of one immutable source edit."""

import time
from dataclasses import asdict

from flashdrive.errors import FlashdriveError

from .errors import CLIError, TIMEOUT_EXIT


def patch(request, path, *, document_id, revision, params, body, key, deadline,
          timeout=60, stop=None):
    """Keep the original request identity and return only a final response.

    An uncertain response keeps its recovery context. Continuation requires
    the same credentials, bytes, query, revision and idempotency key.
    """
    from flashdrive._file_edits import parse_pending, parse_step

    previous = None
    body, params = bytes(body), dict(params)
    context = {
        "path": path, "document_id": document_id, "base_revision": revision,
        "idempotency_key": key, "params": params,
    }

    def check_deadline():
        if time.monotonic() >= deadline or (stop is not None and stop.is_set()):
            raise CLIError(
                "timeout", "The file edit has not been confirmed. Keep the same credentials, "
                "bytes, revision and idempotency key to continue it.", exit_code=TIMEOUT_EXIT,
            )

    try:
        while True:
            check_deadline()
            result = request(
                "PATCH", path, params=dict(params), key=key,
                headers={"If-Match": f'"{revision}"', "Content-Type": "application/octet-stream",
                         "Prefer": "respond-async"},
                content=body, deadline=min(deadline, time.monotonic() + timeout), timeout=timeout,
            )[0]
            if isinstance(result, dict) and result.get("state") == "pending":
                previous = parse_pending(result, document_id=document_id,
                                         base_revision=revision, previous=previous)
                context["pending"] = asdict(previous)
                check_deadline()
                delay = previous.retry_after_ms / 1000
                if delay:
                    delay = min(delay, max(0, deadline - time.monotonic()))
                    if stop is None:
                        time.sleep(delay)
                    else:
                        stop.wait(delay)
                continue
            parse_step(result, document_id=document_id, base_revision=revision, previous=previous)
            check_deadline()
            return result
    except FlashdriveError as exc:
        raise CLIError("invalid_response", str(exc), details={"file_edit": context}) from None
    except CLIError as exc:
        details = exc.error.get("details")
        exc.error["details"] = {"cause": details, "file_edit": context}
        raise
