"""Failed-login tracking, in memory, single node.

Two counters, because one address is not one person:

* **per username** — a handful of failures inside the window throttles that
  username for a short while. One person mistyping behind an office NAT does
  not lock out the household, and the throttle is short so it cannot be used to
  deny one account for long.
* **per client address** — a much higher number of failures *across all
  usernames* locks the address out for the full lockout. This is what makes a
  spray from one source expensive, and what an IPv6 attacker rotating through a
  /64 still hits per address.

Both tables are bounded: entries expire ``window + lockout`` after they were
last seen, and a hard cap evicts the least recently seen entry so a spray from
many addresses cannot inflate memory without limit. A locked entry is evicted
only when nothing else is left to evict, so the memory bound always wins.

The state is per process: see ``docs/DEPLOYMENT.md`` for what that means for a
replicated deployment.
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
    """Per-username throttling plus per-address lockout.

    Both counters share ``window``: ``max_failures`` failures for one username
    inside it throttle that username for ``user_lockout`` seconds, and
    ``max_ip_failures`` failures from one address across all usernames lock the
    address for ``lockout`` seconds.
    """

    def __init__(
        self,
        max_ip_failures: int,
        window: int,
        lockout: int,
        *,
        max_failures: int = 5,
        user_lockout: int = 60,
        max_tracked: int = 10000,
    ) -> None:
        self.max_ip_failures = max_ip_failures
        self.max_failures = max_failures
        self.window = window
        self.lockout = lockout
        self.user_lockout = user_lockout
        self.max_tracked = max_tracked
        #: ``("ip", address)`` and ``("user", username)`` share one bounded table.
        self._state: dict[tuple[str, str], _Entry] = {}
        self._lock = threading.Lock()

    def size(self) -> int:
        """Number of tracked buckets (exposed for logs and tests)."""
        with self._lock:
            return len(self._state)

    def locked_for(self, ip: str, user: str = "") -> int:
        """Seconds a request from ``ip`` for ``user`` must wait, or ``0``."""
        now = time.time()
        with self._lock:
            return max(
                self._remaining_locked(("ip", ip), now),
                self._remaining_locked(("user", user), now) if user else 0,
            )

    def record_failure(self, ip: str, user: str = "") -> int:
        """Register a failure; returns seconds of lockout if it tripped one."""
        now = time.time()
        with self._lock:
            locked = self._record(("ip", ip), self.max_ip_failures, self.lockout, now)
            if user:
                locked = max(
                    locked,
                    self._record(("user", user), self.max_failures, self.user_lockout, now),
                )
            return locked

    def record_success(self, ip: str, user: str = "") -> None:
        """A successful login clears both counters for that pair."""
        with self._lock:
            self._state.pop(("ip", ip), None)
            if user:
                self._state.pop(("user", user), None)

    # -- internals --------------------------------------------------------
    def _record(self, key: tuple[str, str], threshold: int, lockout: int, now: float) -> int:
        self._make_room(now)
        entry = self._state.get(key)
        if entry is None:
            entry = _Entry(last_seen=now)
            self._state[key] = entry
        entry.last_seen = now
        entry.failures = [stamp for stamp in entry.failures if now - stamp < self.window]
        entry.failures.append(now)
        if len(entry.failures) >= threshold:
            entry.locked_until = now + lockout
            entry.failures = []
            return int(lockout)
        return 0

    def _remaining_locked(self, key: tuple[str, str], now: float) -> int:
        entry = self._state.get(key)
        if entry is None:
            return 0
        if entry.locked_until > now:
            entry.last_seen = now
            return int(entry.locked_until - now) + 1
        if entry.locked_until:
            self._state.pop(key, None)
        return 0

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
        # Prefer entries that are not locked out; if every entry is locked, the
        # cap still wins, or a spray of distinct usernames would grow it forever.
        evictable = [key for key, entry in oldest if entry.locked_until <= now]
        for key in (evictable or [key for key, _entry in oldest])[:target]:
            del self._state[key]

    def _sweep(self, now: float) -> None:
        expired = [
            key for key, entry in self._state.items() if now - entry.last_seen > self._ttl(key[0])
        ]
        for key in expired:
            del self._state[key]

    def _ttl(self, kind: str) -> float:
        """How long a bucket of ``kind`` is kept after it was last seen."""
        return self.window + (self.lockout if kind == "ip" else self.user_lockout)
