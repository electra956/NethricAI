"""Respect protective controls: back off from a host that rate-limits or blocks us.

The workspace never retries around a 429 / WAF block, never rotates identity, headers
or addresses, and never slows down to "stay under" a limit to continue. It simply
stops sending to that host until the backoff window passes, and records the blocked
attempts in the audit chain.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Mapping
from datetime import datetime, timedelta

from secassess.contracts.common import utcnow
from secassess.recon.modules import is_block_response

DEFAULT_BACKOFF = timedelta(seconds=60)
MAX_BACKOFF = timedelta(hours=1)


def _retry_after(headers: Mapping[str, str]) -> timedelta | None:
    raw = headers.get("retry-after", "").strip()
    if raw.isdigit():
        return timedelta(seconds=int(raw))
    return None  # HTTP-date form: fall back to the default window


class ProtectiveControlTracker:
    def __init__(self, clock: Callable[[], datetime] = utcnow) -> None:
        self._clock = clock
        self._until: dict[tuple[str, str], datetime] = {}
        self._lock = threading.Lock()

    def note(
        self, engagement_id: str, host: str, status: int, headers: Mapping[str, str]
    ) -> datetime | None:
        """Record a response; returns the backoff deadline when one was triggered."""
        if status != 429 and not is_block_response(status, dict(headers)):
            return None
        window = _retry_after(headers) or DEFAULT_BACKOFF
        window = min(max(window, DEFAULT_BACKOFF), MAX_BACKOFF)
        until = self._clock() + window
        with self._lock:
            key = (engagement_id, host)
            self._until[key] = max(until, self._until.get(key, until))
            return self._until[key]

    def blocked_until(self, engagement_id: str, host: str) -> datetime | None:
        with self._lock:
            until = self._until.get((engagement_id, host))
        return until if until is not None and self._clock() < until else None
