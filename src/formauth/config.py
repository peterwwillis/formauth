"""Environment configuration, parsed and validated once at startup.

Every value is read from the environment because that is the whole interface
the deployment has: the container image has no config file, and a bad value must
fail loudly at start rather than raise a traceback from inside a request.
"""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Mapping
from dataclasses import dataclass, field

#: Where a reverse proxy's forwarded headers are believed from.
#:
#: Loopback covers a proxy talking to us over the same network namespace. The
#: private ranges are *not* padding: a containerised proxy reaches a container
#: through the Docker bridge, so the peer address is the bridge gateway
#: (``172.17.0.1`` and friends), never ``127.0.0.1``. Trusting only loopback
#: would silently stop pinning ``X-Forwarded-For`` in the very deployment this
#: was extracted from and collapse every client into one rate-limit bucket.
#:
#: A public peer can never match these ranges, so a responder published on a
#: public address still refuses to believe its headers.
DEFAULT_TRUSTED_PROXIES = (
    "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7,fe80::/10"
)

#: Set ``FORMAUTH_TRUSTED_PROXIES=none`` to trust nothing but the socket peer.
TRUST_NOBODY = frozenset({"none", "off", "false", "0", "-"})

_Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class ConfigError(ValueError):
    """Invalid configuration. The message is a single printable line."""


@dataclass(frozen=True)
class Config:
    """Everything the gate needs to know, and nothing it does not.

    The field defaults *are* the documented defaults; ``docs/CONFIGURATION.md``
    is generated from them so the two cannot drift.
    """

    port: int = field(
        default=8080,
        metadata={
            "env": "FORMAUTH_PORT",
            "doc": "Container listen port. `0` asks the OS for a free port (tests only).",
        },
    )
    cookie_domain: str = field(
        default="",
        metadata={
            "env": "FORMAUTH_COOKIE_DOMAIN",
            "doc": (
                "Parent zone for the shared cookie. Empty means host-only, "
                "so one login per hostname."
            ),
        },
    )
    lifetime: int = field(
        default=604800,
        metadata={"env": "FORMAUTH_LIFETIME", "doc": "Cookie lifetime in seconds."},
    )
    htpasswd_path: str = field(
        default="/run/formauth/htpasswd",
        metadata={
            "env": "FORMAUTH_HTPASSWD",
            "doc": (
                "bcrypt htpasswd file: one `user:hash` per line, "
                "`#` comments and blank lines ignored."
            ),
        },
    )
    secret_path: str = field(
        default="/run/formauth/secret",
        metadata={
            "env": "FORMAUTH_SECRET",
            "doc": "HMAC key file. Fewer than 32 bytes and the process exits with one line.",
        },
    )
    max_failures: int = field(
        default=5,
        metadata={
            "env": "FORMAUTH_MAX_FAILURES",
            "doc": "Failed logins from one client inside the window before lockout.",
        },
    )
    failure_window: int = field(
        default=600,
        metadata={
            "env": "FORMAUTH_FAILURE_WINDOW",
            "doc": "Counting window for failed logins, in seconds.",
        },
    )
    lockout: int = field(
        default=900,
        metadata={"env": "FORMAUTH_LOCKOUT", "doc": "Lockout duration, in seconds."},
    )
    trusted_proxies: tuple[_Network, ...] = field(
        default_factory=lambda: parse_networks(DEFAULT_TRUSTED_PROXIES),
        metadata={
            "env": "FORMAUTH_TRUSTED_PROXIES",
            "doc": (
                "CIDRs whose `X-Forwarded-*` headers are believed. "
                "`none` trusts only the socket peer."
            ),
        },
    )
    socket_timeout: float = field(
        default=10.0,
        metadata={
            "env": "FORMAUTH_SOCKET_TIMEOUT",
            "doc": "Seconds a connection may stay silent before it is closed.",
        },
    )
    max_tracked_ips: int = field(
        default=10000,
        metadata={
            "env": "FORMAUTH_MAX_TRACKED_IPS",
            "doc": "Hard cap on rate-limiter entries, the memory bound against address spraying.",
        },
    )
    #: Not configurable: part of the wire contract.
    cookie_name: str = "formauth"
    #: Not configurable: a login form is never bigger than this.
    max_body: int = 8192

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Config:
        """Read and validate every variable, or raise :class:`ConfigError`."""
        source: Mapping[str, str] = os.environ if env is None else env
        default = cls()

        port = _int(source, "FORMAUTH_PORT", default.port, minimum=0, maximum=65535)
        lifetime = _int(source, "FORMAUTH_LIFETIME", default.lifetime, minimum=1)
        max_failures = _int(source, "FORMAUTH_MAX_FAILURES", default.max_failures, minimum=1)
        failure_window = _int(source, "FORMAUTH_FAILURE_WINDOW", default.failure_window, minimum=1)
        lockout = _int(source, "FORMAUTH_LOCKOUT", default.lockout, minimum=1)
        max_tracked = _int(source, "FORMAUTH_MAX_TRACKED_IPS", default.max_tracked_ips, minimum=1)
        timeout = _float(source, "FORMAUTH_SOCKET_TIMEOUT", default.socket_timeout)

        return cls(
            port=port,
            cookie_domain=source.get("FORMAUTH_COOKIE_DOMAIN", default.cookie_domain).strip(),
            lifetime=lifetime,
            htpasswd_path=source.get("FORMAUTH_HTPASSWD", default.htpasswd_path),
            secret_path=source.get("FORMAUTH_SECRET", default.secret_path),
            max_failures=max_failures,
            failure_window=failure_window,
            lockout=lockout,
            trusted_proxies=parse_networks(
                source.get("FORMAUTH_TRUSTED_PROXIES", DEFAULT_TRUSTED_PROXIES)
            ),
            socket_timeout=timeout,
            max_tracked_ips=max_tracked,
        )

    def is_trusted_proxy(self, address: str) -> bool:
        """True when ``address`` is one whose ``X-Forwarded-*`` headers we believe."""
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            return False
        return any(
            network.version == parsed.version and parsed in network
            for network in self.trusted_proxies
        )


def parse_networks(raw: str) -> tuple[_Network, ...]:
    """Parse a comma/space separated CIDR list; ``none`` means trust nobody."""
    text = raw.strip()
    if not text or text.lower() in TRUST_NOBODY:
        return ()
    networks: list[_Network] = []
    for token in text.replace(",", " ").split():
        try:
            networks.append(ipaddress.ip_network(token, strict=False))
        except ValueError as exc:
            raise ConfigError(f"FORMAUTH_TRUSTED_PROXIES: {token!r} is not a CIDR network") from exc
    return tuple(networks)


def read_secret(path: str) -> bytes:
    """Read the HMAC key, refusing anything short enough to be guessable."""
    try:
        with open(path, "rb") as handle:
            secret = handle.read()
    except OSError as exc:
        raise ConfigError(f"cannot read FORMAUTH_SECRET file {path}: {exc.strerror}") from exc
    if len(secret.strip()) < 32:
        raise ConfigError(f"{path} must hold at least 32 bytes of secret")
    return secret.strip()


def _int(
    env: Mapping[str, str],
    name: str,
    default: int,
    *,
    minimum: int,
    maximum: int | None = None,
) -> int:
    raw = env.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"{name}={raw!r} is not a whole number") from exc
    if value < minimum or (maximum is not None and value > maximum):
        bound = f"{minimum}..{maximum}" if maximum is not None else f">= {minimum}"
        raise ConfigError(f"{name}={value} is outside the allowed range ({bound})")
    return value


def _float(env: Mapping[str, str], name: str, default: float) -> float:
    raw = env.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"{name}={raw!r} is not a number") from exc
    if value <= 0:
        raise ConfigError(f"{name}={value} must be greater than zero")
    return value
