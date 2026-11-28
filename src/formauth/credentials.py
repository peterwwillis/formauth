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
import threading

import bcrypt

from .log import log

#: bcrypt only looks at the first 72 bytes of a password; hash the same prefix
#: so verification matches whatever produced the stored hash.
_BCRYPT_MAX = 72

#: bcrypt's own default cost, used only when no stored digest supplies one.
_BCRYPT_DEFAULT_ROUNDS = 12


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
            # $2b$12$<salt+hash>
            fields = digest.split(b"$")
            if len(fields) > 2:
                try:
                    return int(fields[2])
                except ValueError:
                    continue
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
        for line in raw.decode("utf-8", "replace").splitlines():
            entry = line.strip()
            if not entry or entry.startswith("#") or ":" not in entry:
                continue
            user, _, hashed = entry.partition(":")
            if user and hashed:
                users[user] = hashed.encode()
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
