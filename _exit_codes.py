# Generated file. Do not edit.
"""Process exit statuses by error type. 1 is any other failure and 2 a usage error; 130 is an interrupt."""

TYPE_EXITS: dict[str, int] = {
    "auth": 3,
    "permission": 4,
    "not_found": 5,
    "invalid": 2,
    "conflict": 6,
    "precondition": 6,
    "rate_limit": 7,
    "payment_required": 8,
    "quota": 9,
    "too_large": 2,
    "unavailable": 10,
    "upgrade": 11,
}
