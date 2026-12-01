"""Retire completed helper observations while retaining every recovery file."""

from __future__ import annotations

import copy

from .errors import CLIError

SCHEMA = "flashdrive-mount-namespace.v1"
PAGE_SIZE = 128


def _original(item):
    return {**item, "acknowledged": None}


def _settlement(saved):
    """The exact helper acknowledgement a finished ledger entry recorded.

    A rescue (`namespace_rescue`) and a definitive refusal
    (`namespace_not_applied`) are saved only after the helper accepted them,
    so they are as complete as a committed receipt. Each retires only as the
    outcome it was settled with.
    """
    if "rescued" in saved:
        receipt = saved["rescued"]
        return (receipt, "conflict_copy") if isinstance(receipt, str) and receipt else None
    if "not_applied" in saved:
        code = saved["not_applied"]
        # The receipt settle_not_applied sent for this code.
        return (f"not-applied:{code}", "not_applied") if isinstance(code, str) and code else None
    receipt = saved.get("receipt")
    return (receipt, "committed") if isinstance(receipt, str) and receipt else None


def _members(saved):
    if saved.get("chain"):
        return saved.get("items")
    if saved.get("replacement") is True:
        items = saved.get("items")
        # A rescue (or a not-applied settlement after the save became a
        # conflict copy) settles the renames that created the save's file
        # too; they have no ledger entry of their own.
        if ("rescued" in saved or "not_applied" in saved) and isinstance(items, list):
            prefix = saved.get("created_renames") or []
            return [*prefix, *items] if isinstance(prefix, list) else None
        return items
    return [saved.get("item")]


def nominations(drive, records, ledger):
    """Return exact ACKs backed by durably completed supervisor work.

    A replacement may ACK several actions before its final durable resolution.
    None of those members can retire while that group remains unfinished.
    """
    blocked, accepted = set(), {}
    for key, saved in ledger.items():
        if not isinstance(key, str) or not key.startswith("namespace:") or not isinstance(saved, dict):
            continue
        if saved.get("schema") != SCHEMA or saved.get("drive") != drive:
            continue
        members = _members(saved)
        if not isinstance(members, list) or not members or any(not isinstance(item, dict) for item in members):
            continue
        if saved.get("chain") and saved["chain"] != [item.get("action_id") for item in members]:
            continue
        settlement = _settlement(saved)
        for item in members:
            identity = (item.get("snapshot"), item.get("action_id"))
            if not isinstance(identity[0], str) or type(identity[1]) is not int:
                continue
            if saved.get("finished") is not True:
                blocked.add(identity)
            elif settlement is not None:
                accepted[identity] = (_original(item), *settlement)
    result = []
    for item in records:
        ack = item.get("acknowledged")
        if not isinstance(ack, dict):
            continue
        identity = (item["snapshot"], item["action_id"])
        if identity in blocked:
            continue
        if ack.get("outcome") != "local_only":
            if accepted.get(identity) != (_original(item), ack.get("receipt"), ack.get("outcome")):
                continue
        result.append({"snapshot": item["snapshot"], "action_id": item["action_id"],
                       "intent_hash": item["intent_hash"], "receipt": ack["receipt"], "outcome": ack["outcome"]})
    return sorted(result, key=lambda action: action["action_id"])


def retire_completed(sync, records):
    """Submit bounded exact candidates; native pending/draft fences decide."""
    if "namespace_prune_v1" not in sync.sup.helper_info.get("features", []):
        return set()
    with sync.intents.lock:
        ledger = copy.deepcopy(sync.intents.data)
    actions = nominations(sync.sup.drive, records, ledger)
    retired = set()
    for offset in range(0, len(actions), PAGE_SIZE):
        batch = actions[offset:offset + PAGE_SIZE]
        snapshot = batch[0]["snapshot"]
        if any(action["snapshot"] != snapshot for action in batch):
            raise CLIError("namespace_recovery_unavailable", "Namespace history changed; recovery files are kept")
        reply = sync.sup.helper_request("namespace_prune", {"retirement": {"snapshot": snapshot, "actions": batch}})
        if not isinstance(reply, dict) or reply.get("ok") is not True:
            raise CLIError("namespace_receipt_pending", "Completed history is waiting for the helper; recovery files are kept")
        pruned, blocked = reply.get("pruned"), reply.get("blocked")
        expected = {action["action_id"] for action in batch}
        if (not isinstance(pruned, list) or not isinstance(blocked, list)
                or any(type(value) is not int for value in pruned + blocked)
                or len(set(pruned + blocked)) != len(pruned + blocked)
                or set(pruned + blocked) != expected):
            raise CLIError("namespace_recovery_unavailable", "The history acknowledgement is invalid; recovery files are kept")
        retired.update(pruned)
    return retired
