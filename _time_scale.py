"""One factor for the mount's waits, read once when the process starts.

Test-only: FLASHDRIVE_TEST_TIME_SCALE (a float from 0.01 to 1) shortens the
waits that bound how long a queued change takes to end (retry backoff, the
limit, permission and held waits, the offline probe and the status journal
grace), so a real-mount test grid runs in minutes. Unset or invalid, SCALE is
exactly 1.0 and every wait is its production value. Never documented for
customers. HTTP timeouts and the mount lease are never scaled.
"""
from __future__ import annotations
import math
import os

VARIABLE = "FLASHDRIVE_TEST_TIME_SCALE"


def read_scale(value: str | None) -> float:
    try:
        scale = float(value) if value is not None else 1.0
    except ValueError:
        return 1.0
    return scale if math.isfinite(scale) and 0.01 <= scale <= 1.0 else 1.0


SCALE = read_scale(os.environ.get(VARIABLE))


def scaled(seconds: float) -> float:
    return seconds if SCALE == 1.0 else seconds * SCALE
