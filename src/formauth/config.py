"""Configuration: environment variables, or a TOML file, or both.

Precedence, lowest first::

    built-in defaults  <  config file  <  environment

The file is chosen with `--config PATH` or `FORMAUTH_CONFIG`, and its keys are
the field names of :class:`Config` (`htpasswd_path`, `trusted_proxies`, ...).
Environment variables override file values so a container can be nudged with
one `-e` without editing a mounted file. Unknown file keys are an error: a
typo in a config file that is silently ignored is worse than a refusal to
start.

Every value is validated at start and reported as one printable line, because
a container log should never begin with a traceback.
"""

from __future__ import annotations

import ipaddress
import os
import re
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, fields
from typing import Any

#: Keyword expansions for ``trusted_proxies``, usable in the file or the
#: environment.
PROXY_KEYWORDS: dict[str, tuple[str, ...]] = {
    "loopback": ("127.0.0.0/8", "::1/128"),
    # RFC1918, IPv6 unique-local and link-local: the addresses a containerised
    # reverse proxy actually appears from (a proxy in a sibling container
    # reaches you through the Docker bridge gateway, never from 127.0.0.1).
    "private": ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10"),
}

#: The default is loopback only: believing a forwarded header is a privilege,
#: and it is granted explicitly. Set ``FORMAUTH_TRUSTED_PROXIES=private`` (or a
#: CIDR such as ``172.18.0.0/16``) when the proxy is not on the same host.
DEFAULT_TRUSTED_PROXIES = "loopback"

#: Tokens that mean "trust nobody but the socket peer".
TRUST_NOBODY = frozenset({"none", "off", "false", "0", "-"})

_Network = ipaddress.IPv4Network | ipaddress.IPv6Network
_Address = ipaddress.IPv4Address | ipaddress.IPv6Address

#: One DNS label: alphanumeric at both ends, hyphens inside, at most 63 chars.
_DOMAIN_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")

#: RFC 6265 cookie-name token. A name a browser would reject turns every login
#: into a form that is posted and never remembered, with no diagnostic.
_COOKIE_TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")

_INT_RANGES: dict[str, tuple[int, int | None]] = {
    "port": (0, 65535),
    "lifetime": (1, None),
    "max_failures": (1, None),
    "max_ip_failures": (1, None),
    "failure_window": (1, None),
    "lockout": (1, None),
    "user_lockout": (1, None),
    "max_tracked_ips": (1, None),
    "max_connections": (1, None),
}
_FLOAT_FIELDS = {"socket_timeout"}
_IP_FIELDS = {"bind"}
_STR_FIELDS = {"cookie_domain", "cookie_name", "htpasswd_path", "secret_path", "tokens_path"}
_PATH_FIELDS = {"check_path", "login_path", "logout_path", "health_path"}
_ALIAS_FIELDS = {"login_aliases", "logout_aliases"}
_NETWORK_FIELDS = {"trusted_proxies"}


class ConfigError(ValueError):
    """Invalid configuration. The message is a single printable line."""


@dataclass(frozen=True)
class Config:
    """Everything the gate needs to know, and nothing it does not.

    Field defaults are the documented defaults. ``docs/CONFIGURATION.md`` is
    generated from this class, so the table cannot drift from the code.
    """

    port: int = field(
        default=8080,
        metadata={
            "env": "FORMAUTH_PORT",
            "doc": "Container listen port. `0` asks the OS for a free port (tests only).",
        },
    )
    bind: str = field(
        default="127.0.0.1",
        metadata={
            "env": "FORMAUTH_BIND",
            "doc": (
                "Address to listen on. Loopback by default, so the gate is only "
                "reachable through a proxy on the same host; a container sets "
                "`0.0.0.0` or `::` and relies on port publishing for isolation."
            ),
        },
    )
    cookie_domain: str = field(
        default="",
        metadata={
            "env": "FORMAUTH_COOKIE_DOMAIN",
            "doc": (
                "Parent zone for the shared cookie. Empty means host-only, "
                "so one login per hostname. Every host under it can read and "
                "overwrite the cookie, so the zone is assumed trusted."
            ),
        },
    )
    cookie_name: str = field(
        default="formauth",
        metadata={
            "env": "FORMAUTH_COOKIE_NAME",
            "doc": (
                "Name of the session cookie. Change it when another application "
                "under the same parent domain already uses the same name."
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
    tokens_path: str = field(
        default="/run/formauth/tokens",
        metadata={
            "env": "FORMAUTH_TOKENS",
            "doc": (
                "TOML file of scoped bearer tokens for programs: one `[[token]]` "
                "table per key, with `name`, `key` and the `hosts` / `paths` it may "
                "reach. Missing file means no tokens are accepted."
            ),
        },
    )
    max_failures: int = field(
        default=5,
        metadata={
            "env": "FORMAUTH_MAX_FAILURES",
            "doc": (
                "Failed logins for one username inside the window before that "
                "username is throttled. Other users on the same address are unaffected."
            ),
        },
    )
    user_lockout: int = field(
        default=60,
        metadata={
            "env": "FORMAUTH_USER_LOCKOUT",
            "doc": (
                "Throttle duration for one username, in seconds. Kept short: a "
                "long per-username lockout is a way to deny one account on purpose."
            ),
        },
    )
    max_ip_failures: int = field(
        default=50,
        metadata={
            "env": "FORMAUTH_MAX_IP_FAILURES",
            "doc": (
                "Failed logins from one client address, across all usernames, "
                "before that address is locked out. Higher than the per-username "
                "threshold because a shared address is not an attacker."
            ),
        },
    )
    failure_window: int = field(
        default=600,
        metadata={
            "env": "FORMAUTH_FAILURE_WINDOW",
            "doc": "Counting window for failed logins, for both counters, in seconds.",
        },
    )
    lockout: int = field(
        default=900,
        metadata={"env": "FORMAUTH_LOCKOUT", "doc": "Lockout duration for an address, in seconds."},
    )
    trusted_proxies: tuple[_Network, ...] = field(
        default_factory=lambda: parse_networks(DEFAULT_TRUSTED_PROXIES),
        metadata={
            "env": "FORMAUTH_TRUSTED_PROXIES",
            "doc": (
                "Peers whose `X-Forwarded-*` headers are believed: CIDRs or the "
                "keywords `loopback`, `private`, `none`. A public peer is never trusted."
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
            "doc": ("Hard cap on rate-limiter entries, the memory bound against address spraying."),
        },
    )
    check_path: str = field(
        default="/check",
        metadata={
            "env": "FORMAUTH_CHECK_PATH",
            "doc": (
                "Path the proxy clones every request to (`forward_auth` / "
                "`auth_request`). Must match the `uri` in the proxy snippet."
            ),
        },
    )
    login_path: str = field(
        default="/_auth/login",
        metadata={
            "env": "FORMAUTH_LOGIN_PATH",
            "doc": (
                "Path the login form posts to. Must match the route that "
                "reaches this service without the gate."
            ),
        },
    )
    logout_path: str = field(
        default="/_auth/logout",
        metadata={
            "env": "FORMAUTH_LOGOUT_PATH",
            "doc": "Path that clears the cookie and redirects.",
        },
    )
    health_path: str = field(
        default="/healthz",
        metadata={
            "env": "FORMAUTH_HEALTH_PATH",
            "doc": (
                "Unauthenticated health path. Keep it on loopback; if the proxy "
                "exposes it too, it is gated like everything else."
            ),
        },
    )
    login_aliases: tuple[str, ...] = field(
        default=("/login",),
        metadata={
            "env": "FORMAUTH_LOGIN_ALIASES",
            "doc": "Extra paths the login form is accepted on (comma separated).",
        },
    )
    logout_aliases: tuple[str, ...] = field(
        default=("/logout",),
        metadata={
            "env": "FORMAUTH_LOGOUT_ALIASES",
            "doc": "Extra paths that clear the cookie (comma separated).",
        },
    )
    max_connections: int = field(
        default=1024,
        metadata={
            "env": "FORMAUTH_MAX_CONNECTIONS",
            "doc": (
                "Concurrent requests served at once; beyond this the gate answers "
                "`503` with `Retry-After` instead of starting another thread."
            ),
        },
    )
    #: Not configurable: a login form is never bigger than this.
    max_body: int = 8192

    def __post_init__(self) -> None:
        # Every path is stored in its canonical spelling so the route table and
        # the request side compare the same string. Frozen, so this is the
        # documented normalisation rather than a mutation.
        for name in ("check_path", "login_path", "logout_path", "health_path"):
            object.__setattr__(self, name, canonical_path(getattr(self, name)))
        for name in ("login_aliases", "logout_aliases"):
            object.__setattr__(self, name, tuple(canonical_path(a) for a in getattr(self, name)))
        _validate_paths(self)
        _validate_host("bind", self.bind, where="bind")
        domain = _normalise_cookie_domain(self.cookie_domain)
        if domain != self.cookie_domain:
            # Frozen, but normalising a leading dot is the documented behaviour.
            object.__setattr__(self, "cookie_domain", domain)
        if not _COOKIE_TOKEN.match(self.cookie_name):
            raise ConfigError(
                f"cookie_name={self.cookie_name!r} is not a valid cookie name "
                f"(letters, digits and !#$%&'*+-.^_`|~ only)"
            )

    # -- derived views ----------------------------------------------------
    @property
    def login_paths(self) -> tuple[str, ...]:
        """Every path the login form is accepted on, primary first."""
        return (self.login_path, *self.login_aliases)

    @property
    def logout_paths(self) -> tuple[str, ...]:
        """Every path that clears the cookie, primary first."""
        return (self.logout_path, *self.logout_aliases)

    def is_trusted_proxy(self, address: str) -> bool:
        """True when ``address`` is a peer whose ``X-Forwarded-*`` headers we believe."""
        parsed = normalise_ip(address)
        if parsed is None:
            return False
        return any(
            network.version == parsed.version and parsed in network
            for network in self.trusted_proxies
        )

    # -- loading ----------------------------------------------------------
    @classmethod
    def load(
        cls,
        env: Mapping[str, str] | None = None,
        *,
        config_path: str | None = None,
    ) -> Config:
        """Defaults, then the config file, then the environment."""
        source: Mapping[str, str] = os.environ if env is None else env
        path = config_path or source.get("FORMAUTH_CONFIG") or None

        values: dict[str, Any] = {
            spec.name: getattr(cls(), spec.name) for spec in fields(cls) if spec.metadata.get("env")
        }
        if path:
            values.update(_from_file(path))
        values.update(_from_env(source))
        return cls(**values)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Config:
        """Environment only, ignoring ``FORMAUTH_CONFIG``. Used by tests and tools."""
        source: Mapping[str, str] = os.environ if env is None else env
        values: dict[str, Any] = {
            spec.name: getattr(cls(), spec.name) for spec in fields(cls) if spec.metadata.get("env")
        }
        values.update(_from_env(source))
        return cls(**values)


# --------------------------------------------------------------------------
# Sources
# --------------------------------------------------------------------------
def _configurable_fields() -> dict[str, Any]:
    return {spec.name: spec for spec in fields(Config) if spec.metadata.get("env")}


def _from_file(path: str) -> dict[str, Any]:
    try:
        with open(path, "rb") as handle:
            document = tomllib.load(handle)
    except FileNotFoundError as exc:
        raise ConfigError(f"config file {path} does not exist") from exc
    except OSError as exc:
        raise ConfigError(f"cannot read config file {path}: {exc.strerror}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path} is not valid TOML: {exc}") from exc

    known = _configurable_fields()
    values: dict[str, Any] = {}
    for key, raw in document.items():
        if key not in known:
            allowed = ", ".join(sorted(known))
            raise ConfigError(f"{path}: unknown setting {key!r} (allowed: {allowed})")
        values[key] = _convert(key, raw, where=path)
    return values


def _from_env(env: Mapping[str, str]) -> dict[str, Any]:
    """Environment values are text; parse the scalars, then validate."""
    values: dict[str, Any] = {}
    for name, spec in _configurable_fields().items():
        variable = spec.metadata["env"]
        raw = env.get(variable)
        if raw is None or not raw.strip():
            continue
        text = raw.strip()

        if name in _INT_RANGES:
            try:
                parsed: Any = int(text)
            except ValueError as exc:
                raise ConfigError(f"{variable}={raw!r} is not a whole number") from exc
        elif name in _FLOAT_FIELDS:
            try:
                parsed = float(text)
            except ValueError as exc:
                raise ConfigError(f"{variable}={raw!r} is not a number") from exc
        else:
            parsed = text

        values[name] = _convert(name, parsed, where=variable)
    return values


def _convert(name: str, raw: Any, *, where: str) -> Any:
    """Type-check and validate one value, whichever source it came from."""
    if name in _INT_RANGES:
        if isinstance(raw, bool) or not isinstance(raw, int):
            raise ConfigError(f"{where}: {name} must be a whole number, got {raw!r}")
        minimum, maximum = _INT_RANGES[name]
        if raw < minimum or (maximum is not None and raw > maximum):
            bound = f"{minimum}..{maximum}" if maximum is not None else f">= {minimum}"
            raise ConfigError(f"{where}: {name}={raw} is outside the allowed range ({bound})")
        return raw

    if name in _FLOAT_FIELDS:
        if isinstance(raw, bool) or not isinstance(raw, int | float):
            raise ConfigError(f"{where}: {name} must be a number, got {raw!r}")
        if float(raw) <= 0:
            raise ConfigError(f"{where}: {name} must be greater than zero")
        return float(raw)

    if name in _IP_FIELDS:
        if not isinstance(raw, str):
            raise ConfigError(f"{where}: {name} must be a string, got {raw!r}")
        return _validate_host(name, raw.strip(), where=where)

    if name in _STR_FIELDS:
        if not isinstance(raw, str):
            raise ConfigError(f"{where}: {name} must be a string, got {raw!r}")
        return raw.strip()

    if name in _PATH_FIELDS:
        if not isinstance(raw, str):
            raise ConfigError(f"{where}: {name} must be a string, got {raw!r}")
        return _validate_path(name, raw.strip(), where=where)

    if name in _ALIAS_FIELDS:
        for alias in _as_list(raw, where=where, name=name):
            _validate_path(name, alias, where=where)
        return tuple(_as_list(raw, where=where, name=name))

    if name in _NETWORK_FIELDS:
        return parse_networks(_as_list(raw, where=where, name=name))

    raise ConfigError(f"{where}: {name} has no declared type")  # pragma: no cover


def _as_list(raw: Any, *, where: str, name: str) -> list[str]:
    """Accept a TOML array of strings or a comma/space separated string."""
    if isinstance(raw, str):
        tokens = raw.replace(",", " ").split()
    elif isinstance(raw, Sequence) and not isinstance(raw, bytes):
        tokens = []
        for item in raw:
            if not isinstance(item, str):
                raise ConfigError(f"{where}: {name} must contain only strings, got {item!r}")
            tokens.extend(item.replace(",", " ").split())
    else:
        raise ConfigError(f"{where}: {name} must be a list or a comma separated string")
    return tokens


def _validate_host(name: str, value: str, *, where: str) -> str:
    """A listen address must be an IP literal, never a hostname we would resolve."""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise ConfigError(
            f"{where}: {name}={value!r} is not an IP address to listen on "
            f"(expected something like 127.0.0.1, 0.0.0.0, ::1 or ::)"
        ) from exc


def _normalise_cookie_domain(value: str) -> str:
    """Accept a domain, strip one leading dot, reject anything a browser drops.

    A cookie whose ``Domain`` attribute is invalid (a port, a path, spaces, an
    empty label) is silently discarded by the browser, which turns into a login
    loop with no diagnostic at either end. Better to refuse to start.
    """
    domain = value.strip()
    if domain.startswith("."):
        domain = domain[1:]
    if not domain:
        if value.strip():
            raise ConfigError(f"cookie_domain={value!r} is not a domain name")
        return ""
    if len(domain) > 253:
        raise ConfigError("cookie_domain is longer than 253 characters")
    for label in domain.split("."):
        if not _DOMAIN_LABEL.match(label):
            raise ConfigError(
                f"cookie_domain={value!r} is not a valid domain name "
                f"({label!r} is not a label: no port, scheme, path, whitespace "
                f"or empty labels)"
            )
    return domain


def normalise_ip(value: str) -> _Address | None:
    """Parse an address, folding IPv4-mapped IPv6 to IPv4.

    A dual-stack listener reports IPv4 peers as ``::ffff:127.0.0.1``; without
    this, no IPv4 trusted-proxy range would ever match and the forwarded
    headers would be ignored.
    """
    try:
        parsed = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        return parsed.ipv4_mapped
    return parsed


def canonical_path(value: str) -> str:
    """The one spelling of a path used for route matching.

    Duplicate slashes are collapsed and trailing slashes are dropped, so a
    visitor who adds a slash to the form action still reaches the login route.
    Case is deliberately *not* folded: the proxy's own route matching is
    case-sensitive, and a gate that disagrees with it about what a path is would
    be worse than a 404. ``/`` stays ``/``.
    """
    path = re.sub(r"/{2,}", "/", value.strip())
    if len(path) > 1:
        path = path.rstrip("/") or "/"
    return path or "/"


def _validate_path(name: str, value: str, *, where: str) -> str:
    if not value.startswith("/") or value.startswith("//"):
        raise ConfigError(f"{where}: {name}={value!r} must be an absolute path like /check")
    if any(char.isspace() or ord(char) < 32 for char in value):
        raise ConfigError(
            f"{where}: {name}={value!r} must not contain whitespace or control characters"
        )
    return value


def _validate_paths(config: Config) -> None:
    """Primary paths must be distinct; aliases may not shadow another primary."""
    primaries = [config.check_path, config.login_path, config.logout_path, config.health_path]
    duplicates = {path for path in primaries if primaries.count(path) > 1}
    if duplicates:
        raise ConfigError(f"paths must be distinct; repeated: {', '.join(sorted(duplicates))}")

    for label, aliases in (
        ("login_aliases", config.login_aliases),
        ("logout_aliases", config.logout_aliases),
    ):
        if len(set(aliases)) != len(aliases):
            raise ConfigError(f"{label} contains a duplicate path")
        for alias in aliases:
            if alias in primaries:
                raise ConfigError(f"{label}: {alias} collides with a primary path")


def parse_networks(tokens: str | Sequence[str]) -> tuple[_Network, ...]:
    """Parse CIDRs and keywords into networks.

    ``loopback`` and ``private`` expand to their ranges, ``none`` means trust
    nobody, and anything else must be a CIDR.
    """
    raw_tokens = [tokens] if isinstance(tokens, str) else list(tokens)
    items: list[str] = []
    for token in raw_tokens:
        items.extend(token.replace(",", " ").split())
    if not items:
        return ()

    lowered = [item.lower() for item in items]
    if any(item in TRUST_NOBODY for item in lowered):
        if len(items) > 1:
            joined = ", ".join(items)
            raise ConfigError(
                f"trusted_proxies={joined!r}: 'none' cannot be combined with other entries"
            )
        return ()

    networks: list[_Network] = []
    for item, needle in zip(items, lowered, strict=True):
        if needle in PROXY_KEYWORDS:
            networks.extend(ipaddress.ip_network(cidr) for cidr in PROXY_KEYWORDS[needle])
            continue
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError as exc:
            keywords = ", ".join(sorted(PROXY_KEYWORDS))
            raise ConfigError(
                f"trusted_proxies: {item!r} is not a CIDR network or one of {keywords}"
            ) from exc
    return tuple(dict.fromkeys(networks))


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
