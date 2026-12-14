"""Entry point: ``python -m formauth`` / the ``formauth`` console script.

Startup failures print exactly one line and exit non-zero — a container log
should never start with a traceback because ``FORMAUTH_LIFETIME=abc``.
"""

from __future__ import annotations

import argparse
import signal
import sys
import threading
import urllib.request
from collections.abc import Sequence

from . import __version__
from .config import Config, ConfigError
from .http import FormAuthServer, build_server
from .log import log


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="formauth",
        description=(
            "Authentication gate for a reverse proxy. Configure it with "
            "environment variables, a TOML file, or both."
        ),
    )
    parser.add_argument(
        "--config",
        metavar="PATH",
        help="TOML config file. Equivalent to setting FORMAUTH_CONFIG.",
    )
    parser.add_argument(
        "--healthcheck",
        action="store_true",
        help=(
            "Probe the configured port and health path once, and exit 0 or 1. "
            "This is what the image HEALTHCHECK runs, so it follows the "
            "configuration instead of assuming /healthz."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    try:
        config = Config.load(config_path=args.config)
        if args.healthcheck:
            return _probe_health(config)
        server = build_server(config)
    except (ConfigError, OSError) as exc:
        print(f"formauth: {exc}", file=sys.stderr, flush=True)
        return 2

    _install_signal_handlers(server)
    log(
        f"listening on 0.0.0.0:{config.port} "
        f"domain={config.cookie_domain or '<host-only>'} "
        f"users={len(server.app.credentials.users())} "
        f"tokens={len(server.app.tokens.tokens())} "
        f"limit={config.max_failures}/{config.failure_window}s lockout={config.lockout}s"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


#: Never route the loopback health probe through a proxy: urlopen's default
#: opener honours http_proxy/HTTP_PROXY, which turns a healthy container into a
#: permanently unhealthy one in any environment that injects proxy variables.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({})).open


def health_url(config: Config) -> str:
    """The URL the health check probes, derived from the configuration.

    Nothing is hard-coded: the port and the path come from the same config the
    server starts with, so a deployment that moves either one still gets a
    working health check.
    """
    return f"http://127.0.0.1:{config.port}{config.health_path}"


def _probe_health(config: Config) -> int:
    """One request to our own health path.

    The secret and credential files are deliberately not read: a misconfigured
    key should not also make the container look dead when the listener is fine.
    """
    url = health_url(config)
    try:
        # Loopback, never user input: the only URL this process ever calls, and
        # the opener has no proxies configured.
        with _OPENER(url, timeout=3) as response:
            return 0 if response.status == 200 else 1
    except (OSError, ValueError) as exc:
        print(f"formauth: health check failed ({url}): {exc}", file=sys.stderr, flush=True)
        return 1


def _install_signal_handlers(server: FormAuthServer) -> None:
    """Stop cleanly on SIGTERM (compose/k8s) as well as SIGINT.

    ``shutdown()`` blocks until ``serve_forever()`` returns, so it has to run on
    its own thread — calling it from the signal handler would deadlock.
    """
    if threading.current_thread() is not threading.main_thread():
        # signal.signal() raises ValueError off the main thread. Embedding (a
        # test, an in-process supervisor) has no signals to install; say so
        # once and serve.
        log("not the main thread: signal handlers not installed")
        return

    def stop(_signum: int, _frame: object) -> None:
        log("shutting down")
        threading.Thread(target=server.shutdown, daemon=True).start()

    for name in ("SIGTERM", "SIGINT"):
        signum = getattr(signal, name, None)
        if signum is not None:
            signal.signal(signum, stop)


if __name__ == "__main__":
    sys.exit(main())
