"""Per-client failed-login tracking, in memory, single node.

The state is bounded in both directions. Entries expire ``window + lockout``
after the client was last seen, and a hard cap evicts the least recently seen
entries so a spray from many source addresses cannot inflate memory without
limit. Both bounds are invisible on the wire: a client that keeps trying is
still locked out exactly as before.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

#: How much of the table to drop when the cap is reached.
_EVICT_FRACTION = 0.1


@dataclass
class _Entry:
    failures: list[float] = field(default_factory=list)
    locked_until: float = 0.0
    last_seen: float = 0.0


class RateLimiter:
    """``max_failures`` failures inside ``window`` lock a client out for ``lockout``."""

    def __init__(
        self,
        max_failures: int,
        window: int,
        lockout: int,
        *,
        max_tracked: int = 10000,
    ) -> None:
        self.max_failures = max_failures
        self.window = window
        self.lockout = lockout
        self.max_tracked = max_tracked
        self._state: dict[str, _Entry] = {}
        self._lock = threading.Lock()

    def size(self) -> int:
        """Number of clients currently tracked (exposed for logs and metrics)."""
        with self._lock:
            return len(self._state)

    def locked_for(self, ip: str) -> int:
        """Seconds of remaining lockout, or ``0`` when the client may try again."""
        now = time.time()
        with self._lock:
            entry = self._state.get(ip)
            if entry is None:
                return 0
            if entry.locked_until > now:
                entry.last_seen = now
                return int(entry.locked_until - now) + 1
            if entry.locked_until:
                self._state.pop(ip, None)
            return 0

    def record_failure(self, ip: str) -> int:
        """Register a failure; returns seconds of lockout if it tripped."""
        now = time.time()
        with self._lock:
            self._make_room(now)
            entry = self._state.get(ip)
            if entry is None:
                entry = _Entry(last_seen=now)
                self._state[ip] = entry
            entry.last_seen = now
            entry.failures = [stamp for stamp in entry.failures if now - stamp < self.window]
            entry.failures.append(now)
            if len(entry.failures) >= self.max_failures:
                entry.locked_until = now + self.lockout
                entry.failures = []
                return int(self.lockout)
            return 0

    def record_success(self, ip: str) -> None:
        with self._lock:
            self._state.pop(ip, None)

    def _make_room(self, now: float) -> None:
        """Drop expired entries, then evict the least recently seen if still full."""
        if len(self._state) < self.max_tracked:
            self._sweep(now)
            return
        self._sweep(now)
        if len(self._state) < self.max_tracked:
            return
        target = max(1, int(self.max_tracked * _EVICT_FRACTION))
        oldest = sorted(self._state.items(), key=lambda item: item[1].last_seen)
        for ip, _entry in oldest[:target]:
            del self._state[ip]

    def _sweep(self, now: float) -> None:
        ttl = self.window + self.lockout
        expired = [ip for ip, entry in self._state.items() if now - entry.last_seen > ttl]
        for ip in expired:
            del self._state[ip]
