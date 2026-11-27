"""Entry point: ``python -m formauth`` / the ``formauth`` console script.

Startup failures print exactly one line and exit non-zero — a container log
should never start with a traceback because ``FORMAUTH_LIFETIME=abc``.
"""

from __future__ import annotations

import signal
import sys
import threading

from .config import Config, ConfigError
from .http import FormAuthServer, build_server
from .log import log


def main() -> int:
    try:
        config = Config.from_env()
        server = build_server(config)
    except (ConfigError, OSError) as exc:
        print(f"formauth: {exc}", file=sys.stderr, flush=True)
        return 2

    _install_signal_handlers(server)
    log(
        f"listening on 0.0.0.0:{config.port} "
        f"domain={config.cookie_domain or '<host-only>'} "
        f"users={len(server.app.credentials.users())} "
        f"limit={config.max_failures}/{config.failure_window}s lockout={config.lockout}s"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def _install_signal_handlers(server: FormAuthServer) -> None:
    """Stop cleanly on SIGTERM (compose/k8s) as well as SIGINT.

    ``shutdown()`` blocks until ``serve_forever()`` returns, so it has to run on
    its own thread — calling it from the signal handler would deadlock.
    """

    def stop(_signum: int, _frame: object) -> None:
        log("shutting down")
        threading.Thread(target=server.shutdown, daemon=True).start()

    for name in ("SIGTERM", "SIGINT"):
        signum = getattr(signal, name, None)
        if signum is not None:
            signal.signal(signum, stop)


if __name__ == "__main__":
    sys.exit(main())
