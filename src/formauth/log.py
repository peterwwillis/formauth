"""The one log line format every event uses.

One line per event, ISO-8601 UTC, to stdout, where the container runtime
collects it::

    2026-11-23T03:57:10Z formauth login ok user=admin ip=203.0.113.7

Per-request access logging is deliberately absent; only login, logout and
lockout events are recorded.
"""

from __future__ import annotations

import time


def log(message: str) -> None:
    """Write ``formauth <message>`` prefixed with the current UTC timestamp."""
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    print(f"{stamp} formauth {message}", flush=True)
