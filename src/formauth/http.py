"""The HTTP surface: the check, login, logout and health paths.

The paths themselves are configurable (a deployment may mount the gate under
its own prefix), but the *behaviour* of each is the contract a reverse proxy
depends on: status codes, headers and bodies may not change without a major
version bump and a coordinated deployment change.
"""

from __future__ import annotations

import contextlib
import socket
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, cast
from urllib.parse import parse_qs, urlparse

from .config import Config, canonical_path, normalise_ip, read_secret
from .credentials import CredentialStore
from .log import log
from .rate_limit import RateLimiter
from .session import SessionCodec
from .tokens import AUTH_HEADER, TokenStore, path_of
from .views import ERROR_BAD_CREDENTIALS, ERROR_LOCKED_OUT, render_form, safe_next

#: Longest chunk-size line or trailer we will read (the grammar allows more,
#: nothing legitimate needs it).
_MAX_CHUNK_LINE = 1024


@dataclass
class App:
    """Everything a request handler needs, assembled once."""

    config: Config
    credentials: CredentialStore
    limiter: RateLimiter
    sessions: SessionCodec
    tokens: TokenStore


class FormAuthServer(ThreadingHTTPServer):
    """Threaded HTTP server carrying the :class:`App` it serves.

    ``daemon_threads`` plus ``block_on_close = False`` mean a client that is
    mid-request cannot keep the process alive after a shutdown is requested.
    """

    daemon_threads = True
    block_on_close = False
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], app: App) -> None:
        # The address family follows the configured listen address, so a
        # deployment can choose loopback, a wildcard, or IPv6.
        self.address_family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
        self.app = app
        # One slot per in-flight request. A silent or slow client holds its slot
        # only until the socket timeout, but without a cap a burst of them would
        # still mean an unbounded number of threads.
        self._slots = threading.BoundedSemaphore(app.config.max_connections)
        super().__init__(address, Handler)

    # typeshed types ``request`` as ``_socket.socket | tuple[bytes, _socket.socket]``
    # for unix-domain servers; this one is TCP only, so it is narrowed back.
    def process_request(self, request: Any, client_address: Any) -> None:
        connection = cast(socket.socket, request)
        if not self._slots.acquire(blocking=False):
            self._refuse_busy(connection)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            # The thread never started, so its slot would leak otherwise.
            self._slots.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def _refuse_busy(self, request: socket.socket) -> None:
        """Answer 503 immediately rather than queueing another thread."""
        body = b"busy\n"
        response = (
            b"HTTP/1.1 503 Service Unavailable\r\n"
            b"Retry-After: 1\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n"
            b"Connection: close\r\n\r\n" + body
        )
        with contextlib.suppress(OSError):
            request.sendall(response)
        self.shutdown_request(request)

    def server_bind(self) -> None:
        # A wildcard IPv6 listener also answers IPv4, arriving as
        # ::ffff:a.b.c.d — which is why peers are normalised before any trust
        # decision. Platform support varies, so a refusal is not fatal.
        if self.address_family == socket.AF_INET6:
            with contextlib.suppress(OSError):  # pragma: no cover - platform dependent
                self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


class Handler(BaseHTTPRequestHandler):
    """The request handler. All state lives on ``self.server.app``."""

    #: HTTP/1.1 keeps the proxy's connection open between gated requests instead
    #: of a new TCP connection per request. Every response is framed with a
    #: ``Content-Length``, and a request body this handler does not read forces
    #: its connection closed (``_drop_request_body``), or the next pipelined
    #: request on it would be parsed out of the leftover bytes.
    protocol_version = "HTTP/1.1"

    #: No Server header is sent. The base class advertises
    #: "formauth/1.0 Python/3.x", which tells a stranger the implementation
    #: language, the runtime version (so a scanner can match known CVEs against
    #: it) and the gate's own contract version, and helps no legitimate visitor.
    #: Date stays: it is protocol metadata, not implementation.
    sys_version = ""
    server_version = ""

    def send_response(self, code: int, message: str | None = None) -> None:
        """Write the status line and Date without a Server header."""
        self.log_request(code)
        self.send_response_only(code, message)
        self.send_header("Date", self.date_time_string())

    # -- plumbing ---------------------------------------------------------
    @property
    def app(self) -> App:
        return cast(FormAuthServer, self.server).app

    def setup(self) -> None:
        # A silent client must not pin a thread forever, and a body read must
        # not block indefinitely. Both are handled by this socket timeout.
        super().setup()
        self.connection.settimeout(self.app.config.socket_timeout)

    def log_message(self, fmt: str, *args: object) -> None:
        """Silence per-request access logs; only login events are recorded."""

    def _client_ip(self) -> str:
        """The visitor's address, believed only from a trusted proxy peer.

        ``X-Forwarded-For`` is walked from the **right**: every hop a trusted
        proxy appended is skipped, and the first address that is not a trusted
        proxy is the client. Taking the left-most entry instead trusts whatever
        the client sent whenever the proxy appends rather than replaces
        (nginx's ``$proxy_add_x_forwarded_for``, HAProxy's ``option
        forwardfor``), which is a rate-limit bypass and a forged log field.

        Poisoned or unparsable values fall back to the socket peer: the result
        is used as a rate-limit key and written to a log line, so it must never
        be arbitrary client text.
        """
        peer = str(normalise_ip(self.client_address[0]) or self.client_address[0])
        if not self.app.config.is_trusted_proxy(peer):
            return peer
        for part in reversed(self.headers.get("X-Forwarded-For", "").split(",")):
            address = normalise_ip(part)
            if address is None:
                continue
            candidate = str(address)
            if not self.app.config.is_trusted_proxy(candidate):
                return candidate
        return peer

    def _reply(self, status: int, body: str, headers: dict[str, str] | None = None) -> None:
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        if self.close_connection:
            # Say it instead of just hanging up: HTTP/1.1 implies keep-alive.
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def _route_path(self) -> str:
        """The request path in the spelling the route table stores."""
        return canonical_path(urlparse(self.path).path)

    def _drop_request_body(self) -> None:
        """Refuse to reuse a connection whose request body was not consumed."""
        self.close_connection = True

    def _body_is_pending(self) -> bool:
        """True when this request frames a body that we are not going to read."""
        if self.headers.get("Transfer-Encoding"):
            return True
        length = (self.headers.get("Content-Length") or "").strip()
        return bool(length) and length != "0"

    def _form(self, status: int, error: str = "", headers: dict[str, str] | None = None) -> None:
        next_uri = safe_next(self.headers.get("X-Forwarded-Uri", "/"))
        host = self.headers.get("X-Forwarded-Host", "")
        self._reply(
            status,
            render_form(self.app.config.login_path, next_uri, host, error),
            headers,
        )

    # -- GET / HEAD -------------------------------------------------------
    def do_GET(self) -> None:
        config = self.app.config
        if self._body_is_pending():
            self._drop_request_body()
        path = self._route_path()
        if path == config.check_path:
            if self._subject():
                self.send_response(200)
                self.send_header("Content-Length", "0")
                if self.close_connection:
                    self.send_header("Connection", "close")
                self.end_headers()
            else:
                self._form(401)
        elif path in config.logout_paths:
            self._logout("/")
        elif path == config.health_path:
            self._reply(200, "ok")
        else:
            self.send_error(404)

    def do_HEAD(self) -> None:
        # forward_auth only sends GET, but browsers and health checkers use
        # HEAD; answer it without a body instead of returning 501.
        config = self.app.config
        if self._body_is_pending():
            self._drop_request_body()
        path = self._route_path()
        if path == config.check_path:
            status = 200 if self._subject() else 401
        elif path == config.health_path:
            status = 200
        else:
            status = 404
        self.send_response(status)
        self.send_header("Content-Length", "0")
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()

    def _cookie_user(self) -> str:
        return self.app.sessions.user_from_header(
            self.headers.get("Cookie", ""), self.app.credentials.users()
        )

    def _subject(self) -> str:
        """Who this request is, for the check path: a user name or a token name.

        The cookie is tried first, so a logged-in browser never depends on the
        token file and never pays for a bad key in it. A token is the fallback
        for programs, which have no cookie and no way to obtain one.
        """
        return self._cookie_user() or self._token_name()

    def _token_name(self) -> str:
        """The name of the token this request presented and may use, or ``''``."""
        header = self.headers.get(AUTH_HEADER, "")
        if not header:
            return ""
        ip = self._client_ip()
        # A key is a password that never changes, so guessing one has to cost the
        # guesser: refusals count against the same per-address lockout as a
        # failed login, and a locked-out address is not even tried against the
        # file. The cookie path is deliberately not subject to this.
        remaining = self.app.limiter.locked_for(ip)
        if remaining:
            log(f"token check blocked (rate limit) ip={ip} retry_after={remaining}s")
            return ""
        host = str(self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or "")
        # Matched on the canonical spelling, the same one the route table uses:
        # `//api/x` and `/api/x/` must not be a way around a `^/api/` scope.
        path = canonical_path(path_of(str(self.headers.get("X-Forwarded-Uri") or "/")))
        name, reason = self.app.tokens.authorise(header, host=host, path=path)
        if name:
            log(f"token ok name={name} host={host or '-'} path={path} ip={ip}")
            return name
        if reason:
            self.app.limiter.record_failure(ip)
            log(f"token refused reason={reason} host={host or '-'} path={path} ip={ip}")
        return ""

    # -- POST -------------------------------------------------------------
    def do_POST(self) -> None:
        config = self.app.config
        path = self._route_path()
        if path in config.logout_paths:
            if self._body_is_pending():
                self._drop_request_body()
            self._logout("/")
            return
        if path not in config.login_paths:
            if self._body_is_pending():
                self._drop_request_body()
            self.send_error(404)
            return

        ip = self._client_ip()
        remaining = self.app.limiter.locked_for(ip)
        if remaining:
            # The body is not read, so this connection cannot be reused.
            self._drop_request_body()
            log(f"login blocked (rate limit) ip={ip} bucket=address retry_after={remaining}s")
            self._form(429, ERROR_LOCKED_OUT, {"Retry-After": str(remaining)})
            return

        body = self._read_body()
        if body is None:
            # Oversized, truncated, or framed in a way we do not parse: refuse
            # without reading any further and without counting a failure.
            self._drop_request_body()
            self._form(401, ERROR_BAD_CREDENTIALS)
            return

        try:
            form = parse_qs(body.decode("utf-8", "replace"))
        except ValueError:
            self._form(401, ERROR_BAD_CREDENTIALS)
            return

        user = form.get("user", [""])[0]
        submitted = form.get("password", [""])[0]
        next_uri = safe_next(form.get("next", [""])[0])

        if user:
            remaining = self.app.limiter.locked_for(ip, user)
            if remaining:
                log(
                    f"login blocked (rate limit) ip={ip} user={user} "
                    f"bucket=username retry_after={remaining}s"
                )
                self._form(429, ERROR_LOCKED_OUT, {"Retry-After": str(remaining)})
                return

        if self.app.credentials.verify(user, submitted):
            self.app.limiter.record_success(ip, user)
            cookie = self.app.sessions.login_cookie(
                self.app.sessions.issue(user), self.app.config.cookie_domain
            )
            log(f"login ok user={user} ip={ip}")
            self.send_response(302)
            self.send_header("Location", next_uri)
            self.send_header("Set-Cookie", cookie)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        locked = self.app.limiter.record_failure(ip, user)
        log(f"login failed user={user or '-'} ip={ip}")
        if locked:
            log(f"rate limit tripped ip={ip} user={user or '-'} lockout={locked}s")
            self._form(429, ERROR_LOCKED_OUT, {"Retry-After": str(locked)})
        else:
            self._form(401, ERROR_BAD_CREDENTIALS)

    def _read_body(self) -> bytes | None:
        """The request body, framed by ``Content-Length`` or by chunked encoding.

        ``None`` means refuse it. Either framing is bounded by ``max_body`` and an
        oversized body is never read into memory.
        """
        encoding = self.headers.get("Transfer-Encoding", "")
        if encoding:
            tokens = [token.strip().lower() for token in encoding.split(",") if token.strip()]
            # Anything else (gzip, or a chunked token that is not last) we cannot
            # frame, so we cannot parse the form.
            if tokens[-1:] != ["chunked"]:
                return None
            return self._read_chunked()

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if length <= 0 or length > self.app.config.max_body:
            return None
        data = self.rfile.read(length)
        return data if len(data) == length else None

    def _read_chunked(self) -> bytes | None:
        chunks: list[bytes] = []
        total = 0
        while True:
            line = self.rfile.readline(_MAX_CHUNK_LINE)
            if not line:
                return None
            try:
                size = int(line.split(b";", 1)[0].strip(), 16)
            except ValueError:
                return None
            if size == 0:
                # Trailers, then the blank line that ends the body.
                while True:
                    trailer = self.rfile.readline(_MAX_CHUNK_LINE)
                    if not trailer or not trailer.strip():
                        return b"".join(chunks)
            if size < 0 or total + size > self.app.config.max_body:
                return None
            data = self.rfile.read(size)
            if len(data) != size:
                return None
            chunks.append(data)
            total += size
            self.rfile.readline(_MAX_CHUNK_LINE)  # the CRLF that ends the chunk

    def _logout(self, next_uri: str) -> None:
        """Clear the cookie for the whole parent domain and send the visitor on."""
        ip = self._client_ip()
        user = self._cookie_user()
        cookie = self.app.sessions.logout_cookie(self.app.config.cookie_domain)
        log(f"logout user={user or '-'} ip={ip}")
        self.send_response(303)
        self.send_header("Location", safe_next(next_uri or "/"))
        self.send_header("Set-Cookie", cookie)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()


def build_server(
    config: Config,
    *,
    secret: bytes | None = None,
    credentials: CredentialStore | None = None,
    limiter: RateLimiter | None = None,
) -> FormAuthServer:
    """Assemble a running-ready server. Nothing is constructed at import time."""
    app = App(
        config=config,
        credentials=credentials or CredentialStore(config.htpasswd_path),
        limiter=limiter
        or RateLimiter(
            config.max_ip_failures,
            config.failure_window,
            config.lockout,
            max_failures=config.max_failures,
            user_lockout=config.user_lockout,
            max_tracked=config.max_tracked_ips,
        ),
        sessions=SessionCodec(
            read_secret(config.secret_path) if secret is None else secret,
            config.lifetime,
            cookie_name=config.cookie_name,
        ),
        tokens=TokenStore(config.tokens_path),
    )
    return FormAuthServer((config.bind, config.port), app)
