"""The login page.

Rendering uses :class:`string.Template` with every interpolated value escaped
*before* substitution, so "this slot is intentionally unescaped" is no longer a
property of a ``str.replace`` call that a later typo can invalidate.

The form's ``action`` is the configured login path, not a constant: a deployment
that mounts the gate under a different prefix must be able to say so in one
place and have the page, the route and the docs agree.
"""

from __future__ import annotations

import html
from functools import lru_cache
from importlib import resources
from string import Template

ERROR_BAD_CREDENTIALS = '<p class="err">Invalid username or password.</p>'
ERROR_LOCKED_OUT = '<p class="err">Too many failed attempts. Try again later.</p>'


@lru_cache(maxsize=1)
def _template() -> Template:
    text = resources.files("formauth").joinpath("templates/login.html").read_text(encoding="utf-8")
    return Template(text)


def render_form(action: str, next_uri: str, host: str, error: str = "") -> str:
    """The login form, with the requested path and hostname filled in.

    ``action`` is the configured login path, ``next_uri`` must already have
    passed through :func:`safe_next`, and ``error`` is a constant from this
    module — never caller-supplied text.
    """
    return _template().substitute(
        action=html.escape(action or "/_auth/login", quote=True),
        host=html.escape(host or "", quote=True),
        next=html.escape(next_uri, quote=True),
        error=error,
    )


def safe_next(candidate: str) -> str:
    """Only same-origin relative paths — which also blocks header injection."""
    if not candidate.startswith("/") or candidate.startswith("//"):
        return "/"
    if any(char in candidate for char in "\r\n\t\\"):
        return "/"
    return candidate
