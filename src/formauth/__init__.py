"""formauth — a single-login authentication gate for a reverse proxy.

Caddy's ``forward_auth`` (and nginx's ``auth_request`` / Traefik's
``ForwardAuth``) clones each request to ``GET /check``. A valid signed cookie
answers ``200`` and the proxy passes the request through to the service;
anything else answers ``401`` whose body is the login form, rendered at the URL
the visitor actually typed. There is no redirect, no separate auth hostname and
no extra DNS record. One login sets a parent-domain cookie so every subdomain
behind the gate is covered.

The services behind the gate keep their own application login: this is an outer
layer, never a replacement.

``build_server()`` assembles everything from a :class:`~formauth.config.Config`
so tests can drive a real server on an ephemeral port without touching the
environment or the module import order.
"""

from .config import Config, ConfigError
from .http import build_server

__version__ = "0.2.0"

__all__ = ["Config", "ConfigError", "__version__", "build_server"]
