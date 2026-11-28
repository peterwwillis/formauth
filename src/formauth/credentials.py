"""The htpasswd credential store.

The file is re-read whenever its *content* changes, so an operator can add or
remove a user with an editor and no restart. The reload key is a hash of the
bytes rather than ``(mtime_ns, size)``: two edits inside one filesystem
timestamp tick would otherwise be invisible, and the file is tiny enough that
hashing it is free.
"""

from __future__ import annotations

import hashlib
import os
import re
import threading

import bcrypt

from .log import log

#: bcrypt only looks at the first 72 bytes of a password; hash the same prefix
#: so verification matches whatever produced the stored hash. A longer password
#: is silently truncated (documented in docs/DEPLOYMENT.md).
_BCRYPT_MAX = 72

#: bcrypt's own default cost, used only when no stored digest supplies one.
_BCRYPT_DEFAULT_ROUNDS = 12

#: A bcrypt digest: ``$2a$``/``$2b$``/``$2y$``, two cost digits, then 53
#: characters of salt and hash. Anything else (``$apr1$``, ``{SHA}``, crypt) is
#: not something bcrypt can check, and would otherwise look like a wrong
#: password forever with nothing in the log.
_BCRYPT_DIGEST = re.compile(r"^\$2[aby]\$(\d{2})\$[./A-Za-z0-9]{53}$")

#: Highest cost factor the store will accept. The cost comes from the file, so
#: an absurd value would block a request thread for minutes per attempt: a
#: mistyped hash becomes a denial of service. 14 is roughly a second per check.
MAX_BCRYPT_COST = 14

#: bcrypt itself refuses anything below this.
MIN_BCRYPT_COST = 4


def bcrypt_cost(digest: bytes) -> int | None:
    """The cost factor of a usable bcrypt digest, or ``None`` if it is not one.

    Used at load time so an unusable line is reported once, by user and line,
    instead of being indistinguishable from a wrong password on every attempt.
    """
    match = _BCRYPT_DIGEST.match(digest.decode("ascii", "replace"))
    if match is None:
        return None
    cost = int(match.group(1))
    return cost if MIN_BCRYPT_COST <= cost <= MAX_BCRYPT_COST else None


class CredentialStore:
    """Users and bcrypt digests, reloaded from a file on change."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._users: dict[str, bytes] = {}
        self._digest: bytes | None = None
        self._stamp: tuple[int, int, int] | None = None
        self._lock = threading.Lock()
        self._dummy: bytes | None = None
        #: How many times the file was actually parsed (diagnostic and test hook).
        self.reloads = 0

    @property
    def dummy_hash(self) -> bytes:
        """A valid hash used for unknown users, built on first use.

        The cost factor is copied from a stored digest: a dummy at bcrypt's
        default cost would make an unknown username measurably cheaper (or
        dearer) than a wrong password whenever the htpasswd file uses a
        different cost, which is exactly the signal this exists to remove.
        """
        if self._dummy is None:
            rounds = self._stored_cost()
            self._dummy = bcrypt.hashpw(b"formauth-dummy", bcrypt.gensalt(rounds=rounds))
        return self._dummy

    def _stored_cost(self) -> int:
        """bcrypt cost of the configured digests, or bcrypt's default."""
        for digest in self.users().values():
            cost = bcrypt_cost(digest)
            if cost is not None:
                return cost
        # bcrypt's own default, used only while the file has no usable digest.
        return _BCRYPT_DEFAULT_ROUNDS

    def users(self) -> dict[str, bytes]:
        """Current ``user -> digest`` mapping, reloading the file if it changed."""
        with self._lock:
            return dict(self._load_locked())

    def _load_locked(self) -> dict[str, bytes]:
        # This runs on every request (it is how a removed user's cookie is
        # revoked), so the steady state must not touch the file: one stat, and
        # the read + hash only when the file has visibly moved.
        try:
            info = os.stat(self.path)
        except OSError:
            return self._users
        stamp = (info.st_mtime_ns, info.st_size, info.st_ino)
        if stamp == self._stamp:
            return self._users
        try:
            with open(self.path, "rb") as handle:
                raw = handle.read()
        except OSError:
            return self._users
        self._stamp = stamp
        digest = hashlib.sha256(raw).digest()
        if digest == self._digest:
            return self._users
        users: dict[str, bytes] = {}
        for number, line in enumerate(raw.decode("utf-8", "replace").splitlines(), start=1):
            entry = line.strip()
            if not entry or entry.startswith("#") or ":" not in entry:
                continue
            user, _, hashed = entry.partition(":")
            if not user or not hashed:
                continue
            digest = hashed.encode()
            cost = bcrypt_cost(digest)
            if cost is None:
                # Name the user and the line, never the hash: one diagnostic for
                # a line bcrypt cannot check, instead of a permanent "wrong
                # password" that is impossible to tell from a real one.
                log(
                    f"ignoring {self.path} line {number} for user {user!r}: not a usable "
                    f"bcrypt digest (expected $2a$/$2b$/$2y$ with cost "
                    f"{MIN_BCRYPT_COST}-{MAX_BCRYPT_COST})"
                )
                continue
            users[user] = digest
        self._users = users
        self._digest = digest
        self.reloads += 1
        log(f"loaded {len(users)} user(s) from {self.path}")
        return self._users

    def verify(self, user: str, password: str) -> bool:
        """Constant-work check: unknown users cost the same as wrong passwords."""
        if not user or not password:
            # Still burn a hash so an empty username is not a free probe.
            bcrypt.checkpw(password.encode()[:_BCRYPT_MAX], self.dummy_hash)
            return False
        digest = self.users().get(user)
        if digest is None:
            bcrypt.checkpw(password.encode()[:_BCRYPT_MAX], self.dummy_hash)
            return False
        try:
            return bool(bcrypt.checkpw(password.encode()[:_BCRYPT_MAX], digest))
        except ValueError:
            # A malformed line in the htpasswd file is a wrong password, not a crash.
            return False
