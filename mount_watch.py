"""Long-poll on a drive's change feed.

A held request answers as soon as the drive changes; the supervisor then reads
the feed (``continue``), which mints the next ticket. Without the server's
``changes.longpoll`` feature the mount polls the feed on a timer instead.
"""

from __future__ import annotations

import random
import threading
import time

from .errors import CLIError

# Seconds the server may hold a long-poll (its ``default_timeout_seconds``
# when it says), and the extra the client waits for the answer before calling
# the request lost.
LONGPOLL_TIMEOUT = 60
LONGPOLL_MARGIN = 15
# A ticket lives 10 minutes: a fresh one is read before a hold could outlive it.
TICKET_LIFE = 600.0
# Every tenth quiet answer reads the feed anyway: a cheap backstop against a
# missed notification.
CONTINUE_EVERY = 10
# The longest ``backoff`` honoured (the server's ``max_backoff_seconds``
# when it says): a busy drive spreads its clients' returns over the whole
# range, and counts them away meanwhile. Then the waits after a failed
# long-poll.
BACKOFF_CAP = 300.0
ERROR_BASE, ERROR_MAX = 5.0, 300.0
# Long-polls refused this many times in a row (404, 403) stop the watcher.
RETIRED_AFTER = 3


def capabilities(api) -> dict:
    """The server's capabilities document; empty from a server without one,
    which then gets plain polling."""
    try:
        doc = api.request("GET", "/v1/capabilities")[0]
    except CLIError as e:
        # 403: a caller (an older sandbox token) the route is not open to.
        if e.error.get("status") in {403, 404}:
            return {}
        raise
    return doc if isinstance(doc, dict) else {}


def features(caps: dict) -> dict[str, dict]:
    """The features the server offers, with their settings: a feature is
    there only while its key is (removing it is the server's kill switch)."""
    named = caps.get("features")
    if not isinstance(named, dict):
        return {}
    return {k: v if isinstance(v, dict) else {} for k, v in named.items()}


def poll_seconds(caps: dict) -> float | None:
    v = caps.get("poll_seconds")
    return float(v) if isinstance(v, (int, float)) and 1 <= v <= 3600 else None


def setting(conf: dict, key: str, default: int, most: int) -> int:
    v = conf.get(key)
    return int(v) if isinstance(v, int) and 1 <= v <= most else default


class Watch:
    """Holds a long-poll open while the supervisor has a ticket for it, and
    sets ``wake`` when the feed should be read: the drive changed, every tenth
    quiet answer, a ticket about to expire, or a failed long-poll. Each feed
    read hands the next ticket over with ``give``; until then the watcher
    waits, so it never asks about a cursor the supervisor has moved past."""

    def __init__(self, sup, conf: dict | None = None):
        conf = conf or {}
        self.sup = sup
        self.timeout = setting(conf, "default_timeout_seconds", LONGPOLL_TIMEOUT, 480)
        self.every = setting(conf, "continue_every_timeouts", CONTINUE_EVERY, 1000)
        most = conf.get("max_backoff_seconds")
        self.backoff_cap = float(most) if type(most) is int and 1 <= most <= 3600 else BACKOFF_CAP
        self.ticket: str | None = None
        self.ticket_at = 0.0
        self.wake = threading.Event()
        self.ticketed = threading.Event()
        self.quiet = self.errors = self.missing = 0
        self.ok = 0  # long-polls answered
        self.held = 0  # long-polls made, for status and tests

    def give(self, ticket) -> None:
        self.ticket = ticket if isinstance(ticket, str) and ticket else None
        self.ticket_at = time.monotonic()
        if self.ticket:
            self.ticketed.set()
        else:
            self.ticketed.clear()

    def read_feed(self) -> None:
        """Hands the turn to the supervisor: it reads the feed and gives the
        next ticket."""
        self.ticket = None
        self.ticketed.clear()
        self.wake.set()

    def run(self) -> None:
        stop = self.sup.stop
        while not stop.is_set():
            if not self.sup.listening():
                # Paused or idle: no long-poll, and no wakes.
                stop.wait(1)
                continue
            ticket = self.ticket
            if not ticket:
                # Waiting for the next feed read.
                self.ticketed.wait(1)
                continue
            if time.monotonic() - self.ticket_at + self.timeout + LONGPOLL_MARGIN > TICKET_LIFE:
                self.read_feed()
                continue
            began = time.monotonic()
            try:
                self.held += 1
                answer = self.sup.api.request(
                    "GET", f"/v1/drives/{self.sup.drive}/changes/longpoll",
                    params={"cursor": self.sup.cursor, "timeout": self.timeout, "ticket": ticket},
                    timeout=self.timeout + LONGPOLL_MARGIN, attempts=1,
                )[0]
            except Exception as e:  # noqa: BLE001
                if isinstance(e, CLIError) and e.error.get("kind") == "api" and e.error.get("status") in {403, 404}:
                    self.missing += 1
                    if self.missing >= RETIRED_AFTER:
                        # The route is gone (the server's kill switch) or
                        # closed to this caller: the supervisor polls on its
                        # timer and asks for capabilities again.
                        self.read_feed()
                        return
                else:
                    self.missing = 0
                # A stale ticket (a refreshed token needs a new one), a
                # retired route, the network, or a client being replaced: the
                # feed read re-checks access and mints a new ticket (or pauses
                # the mount). Again soon after: a growing wait.
                self.errors += 1
                self.read_feed()
                if self.errors > 1:
                    stop.wait(min(ERROR_MAX, ERROR_BASE * 2 ** (self.errors - 2)) * random.uniform(0.8, 1.2))
                continue
            self.errors = self.missing = 0
            self.ok += 1
            if self.ticket != ticket:
                continue
            if isinstance(answer, dict) and answer.get("changes"):
                self.quiet = 0
                backoff = answer.get("backoff")
                if isinstance(backoff, (int, float)) and backoff > 0:
                    stop.wait(min(float(backoff), self.backoff_cap))
                self.read_feed()
            else:
                self.quiet += 1
                if self.quiet % self.every == 0:
                    self.read_feed()
                elif (held := time.monotonic() - began) < ERROR_BASE:
                    # A quiet answer that did not wait: never spin on it.
                    stop.wait(ERROR_BASE - held)
