"""Scoped bearer tokens: keys for programs, not people.

A cookie is the right shape for a browser — a person logs in, the gate issues a
dated, signed note, the browser hands it back. It is the wrong shape for a
program, for three reasons: nobody is there to type a password, the note expires
and cannot be renewed without one, and it is a session for the whole zone, so
revoking it means disturbing every browser.

A token is the other shape. The operator writes a key into a file, gives the
program a copy, and the program sends it in the ``Authorization`` header as
``Bearer <key>``. It does not expire, it belongs to one program, and it is
revoked by deleting its entry. Git, curl, build runners and any library can send
that header; a browser cannot reach it by accident, because browsers never send
``Authorization`` unless a program tells them to.

Scoping is what stops a token from being a cookie with a different name. The
gate sees the hostname and the path a request was for (the proxy sends both as
``X-Forwarded-Host`` and ``X-Forwarded-Uri``), so each entry can say which hosts
it may be used on and which paths it may reach. A key issued for cloning is then
useless against Portainer, and a key issued for one API path cannot be replayed
against the rest of the service.

The file is read on every request *only* as a stat, exactly like the htpasswd
store: a change in content is what triggers a re-parse, so adding or removing a
token needs no restart. Any error in the file is fail-closed — no tokens are
accepted, and the reason is logged once — because half a file is worse than
none: an operator who mistypes a scope should not be left believing a key works.
"""

from __future__ import annotations

import fnmatch
import hashlib
import hmac
import os
import re
import threading
import tomllib
from dataclasses import dataclass

from .log import log

#: The header a token arrives in.
AUTH_HEADER = "Authorization"

#: Shortest key we accept. A token is a password that never changes, so it has
#: to be long enough that guessing it is hopeless; 16 characters of anything
#: printable is the floor, and the generated examples are much longer.
MIN_KEY_LENGTH = 16

#: Why a presented token was not accepted. Logged, never returned to the client:
#: a client learns only "not accepted", which is what it can act on.
REASON_UNKNOWN = "unknown"
REASON_OUT_OF_SCOPE = "out-of-scope"
REASON_MALFORMED = "malformed"


class TokenFileError(ValueError):
    """One problem in the tokens file, phrased as a printable line."""


@dataclass(frozen=True)
class Token:
    """One program's key and the request it is allowed to make with it."""

    name: str
    key: str
    hosts: tuple[str, ...] = ()
    paths: tuple[re.Pattern[str], ...] = ()
    unrestricted: bool = False

    def allows(self, host: str, path: str) -> bool:
        """True when this token may be used for ``host`` and ``path``.

        An empty ``hosts`` means "any host" and an empty ``paths`` means "any
        path"; a file entry that restricts neither is refused at load time
        unless it says ``unrestricted = true``, so "any" is always deliberate.
        """
        if self.unrestricted:
            return True
        if self.hosts and not any(fnmatch.fnmatchcase(host, pattern) for pattern in self.hosts):
            return False
        return not (self.paths and not any(pattern.search(path) for pattern in self.paths))


def normalise_host(value: str) -> str:
    """The hostname without a port, lowercased.

    ``X-Forwarded-Host`` may carry a port (``git.example.com:8443``) or bracket
    an IPv6 literal; a scope written as ``git.example.com`` has to match both.
    Hostnames are case-insensitive, so the comparison is too.
    """
    host = value.strip().lower()
    if host.startswith("["):
        end = host.find("]")
        return host[1:end] if end != -1 else host
    if host.count(":") == 1:
        return host.split(":", 1)[0]
    return host


def path_of(uri: str) -> str:
    """The path part of a request URI, without the query or fragment."""
    path = uri.split("?", 1)[0].split("#", 1)[0].strip()
    return path or "/"


def _has_dot_segment(path: str) -> bool:
    """True when the path contains a `.` or `..` segment."""
    return any(segment in ("..", ".") for segment in path.split("/"))


def _bearer(header: str) -> str | None:
    """The key presented in an ``Authorization`` header, or ``None``.

    ``None`` means "this request offers no token" (no header, or some other
    scheme such as Basic, which is not this feature's business). An empty string
    means the scheme was right and the key was missing, which is a failure.
    """
    scheme, _, value = (header or "").strip().partition(" ")
    if scheme.lower() != "bearer":
        return None
    return value.strip()


class TokenStore:
    """Tokens read from a TOML file, reloaded when its content changes."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._tokens: tuple[Token, ...] = ()
        self._digest: bytes | None = None
        self._stamp: tuple[int, int, int] | None = None
        self._lock = threading.Lock()
        #: How many times the file was actually parsed (diagnostic and test hook).
        self.reloads = 0

    # -- reading ----------------------------------------------------------
    def tokens(self) -> tuple[Token, ...]:
        """The current tokens, re-reading the file if it changed."""
        if not self.path:
            return ()
        with self._lock:
            return self._load_locked()

    def names(self) -> tuple[str, ...]:
        return tuple(token.name for token in self.tokens())

    def _load_locked(self) -> tuple[Token, ...]:
        try:
            info = os.stat(self.path)
        except OSError:
            # No file is the normal state of a deployment that has no tokens, so
            # the first sight of that silence is kept. A file that had tokens and
            # then disappeared is a revocation of all of them, and says so.
            if self._tokens:
                log(f"tokens file {self.path} is gone; no tokens are accepted")
            self._tokens = ()
            self._stamp = None
            return self._tokens

        stamp = (info.st_mtime_ns, info.st_size, info.st_ino)
        if stamp == self._stamp:
            return self._tokens
        self._stamp = stamp
        try:
            with open(self.path, "rb") as handle:
                raw = handle.read()
        except OSError as exc:
            log(f"cannot read tokens file {self.path}: {exc.strerror}; no tokens are accepted")
            self._tokens = ()
            self._stamp = None
            return self._tokens

        digest = hashlib.sha256(raw).digest()
        if digest == self._digest:
            return self._tokens
        self._digest = digest
        try:
            self._tokens = _parse(raw)
        except TokenFileError as exc:
            self._tokens = ()
            log(f"tokens file {self.path}: {exc}; no tokens are accepted")
        else:
            self.reloads += 1
            if self._tokens:
                names = ", ".join(token.name for token in self._tokens)
                log(f"loaded {len(self._tokens)} token(s) from {self.path}: {names}")
        return self._tokens

    # -- decisions --------------------------------------------------------
    def authorise(self, header: str, *, host: str, path: str) -> tuple[str, str]:
        """Decide one request: ``(name, "")``, or ``("", reason)``, or ``("", "")``.

        The empty pair means the request offered no token at all, so the caller
        can fall back to whatever else it accepts. Every token is compared even
        after a match, so the work done is the same whichever one matched.
        """
        presented = _bearer(header)
        if presented is None:
            return "", ""
        if not presented:
            return "", REASON_MALFORMED

        # A path with `.` or `..` segments is refused before any scope is
        # consulted: the backend is free to resolve those into a different path,
        # and a scope written as `^/api/` must not become a way to reach
        # `/admin/users` by writing `/api/../admin/users`.
        if _has_dot_segment(path):
            return "", REASON_OUT_OF_SCOPE

        # Compared as bytes: compare_digest refuses non-ASCII text, and a header
        # is whatever bytes the client sent, which must be a refusal and not a
        # crash in the request thread.
        offered = presented.encode("utf-8", "surrogateescape")
        matched: Token | None = None
        for token in self.tokens():
            if hmac.compare_digest(offered, token.key.encode("utf-8")):
                matched = token
        if matched is None:
            return "", REASON_UNKNOWN
        if not matched.allows(normalise_host(host), path):
            return "", REASON_OUT_OF_SCOPE
        return matched.name, ""


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------
_ALLOWED_KEYS = ("name", "key", "hosts", "paths", "unrestricted")


def _parse(raw: bytes) -> tuple[Token, ...]:
    """Parse the whole file, or raise :class:`TokenFileError` for all of it."""
    try:
        document = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise TokenFileError(f"is not valid TOML ({exc})") from exc

    unknown = sorted(set(document) - {"token"})
    if unknown:
        raise TokenFileError(f"has unknown setting(s) {', '.join(unknown)} (allowed: token)")

    entries = document.get("token", [])
    if not isinstance(entries, list):
        raise TokenFileError("'token' must be a list of [[token]] tables")

    tokens: list[Token] = []
    seen: dict[str, int] = {}
    for index, entry in enumerate(entries, start=1):
        token = _parse_entry(entry, index)
        if token.name in seen:
            raise TokenFileError(
                f"entry {index}: name {token.name!r} is already used by entry {seen[token.name]}"
            )
        seen[token.name] = index
        tokens.append(token)
    return tuple(tokens)


def _parse_entry(entry: object, index: int) -> Token:
    where = f"entry {index}"
    if not isinstance(entry, dict):
        raise TokenFileError(f"{where}: must be a [[token]] table")
    unknown = sorted(set(entry) - set(_ALLOWED_KEYS))
    if unknown:
        raise TokenFileError(
            f"{where}: unknown key(s) {', '.join(unknown)} (allowed: {', '.join(_ALLOWED_KEYS)})"
        )

    name = entry.get("name")
    if not isinstance(name, str) or not name.strip():
        raise TokenFileError(f"{where}: needs a name")
    name = name.strip()
    if any(char.isspace() for char in name):
        raise TokenFileError(f"{where}: name {name!r} must not contain whitespace")
    where = f"entry {index} ({name})"

    key = entry.get("key")
    if not isinstance(key, str) or not key:
        raise TokenFileError(f"{where}: needs a key")
    if any(char.isspace() for char in key):
        raise TokenFileError(
            f"{where}: the key must not contain whitespace (a trailing space is invisible "
            f"in a config file and in a client's header)"
        )
    if len(key) < MIN_KEY_LENGTH:
        raise TokenFileError(
            f"{where}: the key is {len(key)} characters, shorter than the {MIN_KEY_LENGTH} "
            f"this store accepts"
        )

    hosts = tuple(normalise_host(pattern) for pattern in _string_list(entry, "hosts", where))
    paths = tuple(_compile(pattern, where) for pattern in _string_list(entry, "paths", where))

    unrestricted = entry.get("unrestricted", False)
    if not isinstance(unrestricted, bool):
        raise TokenFileError(f"{where}: unrestricted must be true or false")

    if not unrestricted and not hosts and not paths:
        raise TokenFileError(
            f"{where}: name at least one host or path this key may reach, "
            f"or set unrestricted = true to say it may reach everything"
        )

    return Token(
        name=name,
        key=key,
        hosts=hosts,
        paths=paths,
        unrestricted=unrestricted,
    )


def _string_list(entry: dict[str, object], key: str, where: str) -> list[str]:
    """A TOML array of strings, or one bare string for a single entry."""
    raw = entry.get(key)
    if raw is None:
        return []
    if isinstance(raw, str):
        items = [raw]
    elif isinstance(raw, list):
        items = []
        for item in raw:
            if not isinstance(item, str):
                raise TokenFileError(f"{where}: {key} must contain only strings, got {item!r}")
            items.append(item)
    else:
        raise TokenFileError(f"{where}: {key} must be a list of strings, got {raw!r}")

    cleaned = [item.strip() for item in items]
    if any(not item for item in cleaned):
        raise TokenFileError(f"{where}: {key} contains an empty entry")
    return cleaned


def _compile(pattern: str, where: str) -> re.Pattern[str]:
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise TokenFileError(
            f"{where}: paths entry {pattern!r} is not a valid regex ({exc})"
        ) from exc
