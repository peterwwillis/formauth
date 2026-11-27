"""Cookie sealing: issue, verify and clear the signed session cookie.

Wire format, which is part of the public contract::

    formauth=<user>.<unix-expiry>.<hmac-sha256-hex>

Attributes on the login cookie::

    Path=/; Domain=<FORMAUTH_COOKIE_DOMAIN>; Max-Age=<lifetime>;
    Secure; HttpOnly; SameSite=Lax

``Domain`` is omitted entirely when ``FORMAUTH_COOKIE_DOMAIN`` is empty, which
makes the cookie host-only.
"""

from __future__ import annotations

import hashlib
import hmac
import time
from collections.abc import Container

COOKIE_NAME = "formauth"


def sign(secret: bytes, payload: str) -> str:
    """Hex HMAC-SHA256 of ``payload`` under ``secret``."""
    return hmac.new(secret, payload.encode(), hashlib.sha256).hexdigest()


class SessionCodec:
    """Issues and validates session tokens for one HMAC key."""

    def __init__(self, secret: bytes, lifetime: int, *, cookie_name: str = COOKIE_NAME) -> None:
        self._secret = secret
        self.lifetime = lifetime
        self.cookie_name = cookie_name

    def issue(self, user: str) -> str:
        """A token for ``user`` that expires ``lifetime`` seconds from now."""
        payload = f"{user}.{int(time.time()) + self.lifetime}"
        return f"{payload}.{sign(self._secret, payload)}"

    def user_from_header(self, header: str, known_users: Container[str]) -> str:
        """The username behind a valid, unexpired cookie, or ``''``.

        A token is only honoured while the signature verifies, the expiry is in
        the future, and the user still exists in the credential store — removing
        a user revokes their cookie immediately.
        """
        for part in (header or "").split(";"):
            name, _, value = part.strip().partition("=")
            if name != self.cookie_name or not value:
                continue
            payload, _, signature = value.rpartition(".")
            if not payload or not signature:
                return ""
            if not hmac.compare_digest(sign(self._secret, payload), signature):
                return ""
            user, _, expiry = payload.rpartition(".")
            if not user:
                return ""
            try:
                if int(expiry) < time.time():
                    return ""
            except ValueError:
                return ""
            if user not in known_users:
                return ""
            return user
        return ""

    def login_cookie(self, token: str, domain: str) -> str:
        """``Set-Cookie`` value for a successful login."""
        cookie = f"{self.cookie_name}={token}; Path=/; "
        if domain:
            cookie += f"Domain={domain}; "
        return cookie + f"Max-Age={self.lifetime}; Secure; HttpOnly; SameSite=Lax"

    def logout_cookie(self, domain: str) -> str:
        """``Set-Cookie`` value that clears the cookie for the whole domain."""
        cookie = f"{self.cookie_name}=; Path=/; "
        if domain:
            cookie += f"Domain={domain}; "
        return cookie + "Max-Age=0; Secure; HttpOnly; SameSite=Lax"
