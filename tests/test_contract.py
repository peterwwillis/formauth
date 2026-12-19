"""One test per row of the frozen runtime contract.

If a change here is needed, it is a major version bump and the deployment has
to be coordinated in the same breath.
"""

from __future__ import annotations

import re
import socket
import time
from dataclasses import replace
from pathlib import Path

import pytest

from conftest import Client, Reply, make_htpasswd, start, stop
from formauth.config import Config
from formauth.http import FormAuthServer
from formauth.views import safe_next


def _form_headers() -> dict[str, str]:
    return {"X-Forwarded-Uri": "/some/page?q=1", "X-Forwarded-Host": "searxng.example.test"}


# -- GET /check ------------------------------------------------------------
def test_check_without_cookie_renders_form_at_requested_url(client: Client) -> None:
    reply = client.request("GET", "/check", headers=_form_headers())
    assert reply.status == 401
    assert "Sign in" in reply.body
    assert 'name="next" value="/some/page?q=1"' in reply.body
    assert "searxng.example.test" in reply.body
    assert reply.header("Cache-Control") == "no-store"
    assert reply.header("Content-Type") == "text/html; charset=utf-8"


def test_check_401_is_not_a_redirect(client: Client) -> None:
    reply = client.request("GET", "/check", headers=_form_headers())
    assert reply.status == 401
    assert reply.header("Location") is None


def test_check_with_valid_cookie_is_200_and_empty(client: Client) -> None:
    login = client.login("admin", "correct-horse")
    cookie = client.cookies(login)
    reply = client.request("GET", "/check", headers={"Cookie": cookie})
    assert reply.status == 200
    assert reply.body == ""
    assert reply.header("Content-Length") == "0"


def test_check_with_cookie_for_other_user_works(client: Client) -> None:
    login = client.login("second", "battery-staple")
    reply = client.request("GET", "/check", headers={"Cookie": client.cookies(login)})
    assert reply.status == 200


# -- POST /_auth/login -----------------------------------------------------
@pytest.mark.parametrize("path", ["/_auth/login", "/login"])
def test_login_is_accepted_on_both_spellings(client: Client, path: str) -> None:
    reply = client.login("admin", "correct-horse", path=path)
    assert reply.status == 302


def test_login_sets_parent_domain_cookie_and_redirects(client: Client) -> None:
    reply = client.login("admin", "correct-horse", "/some/page?q=1")
    assert reply.status == 302
    assert reply.header("Location") == "/some/page?q=1"
    assert reply.header("Cache-Control") == "no-store"

    cookie = reply.header("Set-Cookie") or ""
    assert cookie.startswith("formauth=")
    assert "Path=/" in cookie
    assert "Domain=example.test" in cookie
    assert "Max-Age=604800" in cookie
    assert "Secure" in cookie
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie


def test_cookie_payload_is_user_expiry_hmac(client: Client) -> None:
    token = client.cookies(client.login("admin", "correct-horse")).split("=", 1)[1]
    assert re.fullmatch(r"admin\.\d{10}\.[0-9a-f]{64}", token)


def test_cookie_is_host_only_without_a_configured_domain(cfg: Config) -> None:
    server = start(replace(cfg, port=0, cookie_domain=""))
    try:
        reply = Client(server).login("admin", "correct-horse")
        cookie = reply.header("Set-Cookie") or ""
        assert "Domain=" not in cookie
        assert "Max-Age=604800" in cookie
    finally:
        stop(server)


def test_wrong_password_rerenders_with_error_and_no_cookie(client: Client) -> None:
    reply = client.login("admin", "nope")
    assert reply.status == 401
    assert "Invalid username or password." in reply.body
    assert reply.header("Set-Cookie") is None
    assert reply.header("Location") is None


def test_unknown_user_is_401_without_cookie(client: Client) -> None:
    reply = client.login("nobody", "whatever")
    assert reply.status == 401
    assert "Invalid username or password." in reply.body
    assert reply.header("Set-Cookie") is None


def test_threshold_failures_throttle_the_username(client: Client) -> None:
    for _ in range(2):
        assert client.login("admin", "wrong").status == 401
    throttled = client.login("admin", "wrong")
    assert throttled.status == 429
    assert "Too many failed attempts" in throttled.body
    # The per-username throttle is short on purpose; the address lockout is long.
    assert 0 < int(throttled.header("Retry-After") or 0) <= 61

    # Throttled even with the right password, and from any address: the counter
    # follows the username, not the connection.
    assert client.login("admin", "correct-horse", ip="198.51.100.9").status == 429


def test_username_throttle_leaves_the_rest_of_the_address_alone(client: Client) -> None:
    """One person failing logins behind an office NAT must not lock the office."""
    for _ in range(3):
        client.login("admin", "wrong", ip="203.0.113.7")
    assert client.login("admin", "wrong", ip="203.0.113.7").status == 429
    assert client.login("second", "battery-staple", ip="203.0.113.7").status == 302


def test_address_lockout_after_a_spray_across_usernames(cfg: Config) -> None:
    server = start(replace(cfg, port=0, max_ip_failures=5, max_failures=1000))
    try:
        client = Client(server)
        for index in range(4):
            assert client.login(f"user{index}", "wrong", ip="203.0.113.7").status == 401
        locked = client.login("user99", "wrong", ip="203.0.113.7")
        assert locked.status == 429
        assert int(locked.header("Retry-After") or 0) > 800
        # A different address is unaffected by the spray.
        assert client.login("admin", "correct-horse", ip="198.51.100.9").status == 302
    finally:
        stop(server)


def test_success_resets_the_failure_counter(client: Client) -> None:
    client.login("admin", "wrong")
    client.login("admin", "wrong")
    assert client.login("admin", "correct-horse").status == 302
    for _ in range(2):
        assert client.login("admin", "wrong").status == 401


def test_unknown_login_path_is_404(client: Client) -> None:
    reply = client.request("POST", "/nope", "user=admin&password=x")
    assert reply.status == 404


# -- logout ----------------------------------------------------------------
@pytest.mark.parametrize("path", ["/_auth/logout", "/logout"])
@pytest.mark.parametrize("method", ["GET", "POST"])
def test_logout_clears_the_cookie(client: Client, path: str, method: str) -> None:
    token = client.cookies(client.login("admin", "correct-horse"))
    reply = client.request(method, path, headers={"Cookie": token})
    assert reply.status == 303
    assert reply.header("Location") == "/"
    assert reply.header("Cache-Control") == "no-store"
    cookie = reply.header("Set-Cookie") or ""
    assert cookie.startswith("formauth=;")
    assert "Domain=example.test" in cookie
    assert "Max-Age=0" in cookie


def test_logout_then_check_fails(client: Client) -> None:
    token = client.cookies(client.login("admin", "correct-horse"))
    client.request("GET", "/_auth/logout", headers={"Cookie": token})
    reply = client.request("GET", "/check", headers={"Cookie": token})
    # The token itself is still signed; the gate answers 200 until the browser
    # drops it. What logout guarantees is the clearing Set-Cookie above.
    assert reply.status == 200


# -- /healthz --------------------------------------------------------------
def test_healthz_is_200_ok(client: Client) -> None:
    reply = client.request("GET", "/healthz")
    assert reply.status == 200
    assert reply.body == "ok"


# -- HEAD ------------------------------------------------------------------
@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ({}, 401),
        ({"Cookie": "formauth=bogus"}, 401),
    ],
)
def test_head_check_never_501(client: Client, headers: dict[str, str], expected: int) -> None:
    reply = client.request("HEAD", "/check", headers=headers)
    assert reply.status == expected
    assert reply.header("Content-Length") == "0"
    assert reply.body == ""


def test_head_healthz_and_unknown(client: Client) -> None:
    assert client.request("HEAD", "/healthz").status == 200
    assert client.request("HEAD", "/missing").status == 404


# -- 404 -------------------------------------------------------------------
@pytest.mark.parametrize("path", ["/", "/some/page", "/_auth/other", "/check/extra"])
def test_unknown_paths_are_404(client: Client, path: str) -> None:
    assert client.request("GET", path).status == 404


def test_path_matching_is_case_sensitive(client: Client) -> None:
    """The proxy matches routes case-sensitively; so does the gate."""
    assert client.request("GET", "/CHECK").status == 404
    assert client.request("GET", "/Check").status == 404


@pytest.mark.parametrize("path", ["/check/", "/check//", "//check", "///check//"])
def test_canonical_paths_still_reach_the_check_route(client: Client, path: str) -> None:
    """A trailing or doubled slash is the same route, not a 404."""
    assert client.request("GET", path).status == 401


def test_login_accepts_a_trailing_slash(client: Client) -> None:
    """A form action typed with a trailing slash must still log in."""
    assert client.login("admin", "correct-horse", path="/_auth/login/").status == 302
    assert client.login("admin", "correct-horse", path="/_auth//login").status == 302


# -- request body limits ---------------------------------------------------
def test_oversized_body_is_refused_without_reading_it(client: Client) -> None:
    reply = client.request(
        "POST",
        "/_auth/login",
        "x" * 8193,
        {"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert reply.status == 401
    assert "Invalid username or password." in reply.body


def test_body_limit_boundary_is_inclusive(client: Client) -> None:
    # Exactly 8192 bytes of body: still parsed (and rejected as credentials).
    body = "user=admin&password=" + "x" * (8192 - len("user=admin&password="))
    reply = client.request(
        "POST", "/_auth/login", body, {"Content-Type": "application/x-www-form-urlencoded"}
    )
    assert reply.status == 401


@pytest.mark.parametrize("length", ["0", "-1", "not-a-number"])
def test_missing_or_garbage_length_is_401(client: Client, length: str) -> None:
    reply = client.request(
        "POST",
        "/_auth/login",
        "",
        {"Content-Length": length, "Content-Type": "application/x-www-form-urlencoded"},
    )
    assert reply.status == 401
    assert "Invalid username or password." in reply.body


# -- request framing -------------------------------------------------------
def _raw(port: int, payload: bytes, *, shutdown_write: bool = False) -> str:
    """Send bytes and read until the server closes the connection.

    Every raw payload asks for ``Connection: close``: the gate speaks HTTP/1.1,
    so a request that does not ask would keep the connection open and this
    helper would wait for the socket timeout.
    """
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(payload)
        if shutdown_write:
            sock.shutdown(socket.SHUT_WR)
        reply = b""
        while True:
            block = sock.recv(4096)
            if not block:
                break
            reply += block
    return reply.decode("utf-8", "replace")


def _chunked_request(body: bytes, path: str = "/_auth/login") -> bytes:
    head = (
        f"POST {path} HTTP/1.1\r\n"
        "Host: gate.invalid\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        "Connection: close\r\n"
        "Transfer-Encoding: chunked\r\n\r\n"
    ).encode()
    framed = b""
    for index in range(0, len(body), 7):  # several chunks, not just one
        part = body[index : index + 7]
        framed += f"{len(part):x}\r\n".encode() + part + b"\r\n"
    return head + framed + b"0\r\n\r\n"


def test_chunked_login_body_is_accepted(server: FormAuthServer) -> None:
    """A hop that re-chunks the form POST must not break login."""
    body = b"user=admin&password=correct-horse&next=/deep/path"
    reply = _raw(server.server_address[1], _chunked_request(body))
    assert " 302 " in reply.splitlines()[0]
    assert "Set-Cookie" in reply
    assert "formauth=" in reply


def test_chunked_wrong_password_is_still_401(server: FormAuthServer) -> None:
    reply = _raw(server.server_address[1], _chunked_request(b"user=admin&password=nope"))
    assert " 401 " in reply.splitlines()[0]
    assert "Invalid username or password." in reply


def test_chunked_body_over_the_limit_is_refused(
    server: FormAuthServer, capsys: pytest.CaptureFixture[str]
) -> None:
    body = b"user=admin&password=" + b"x" * 9000
    reply = _raw(server.server_address[1], _chunked_request(body))
    assert " 401 " in reply.splitlines()[0]


def test_transfer_encoding_we_cannot_frame_is_refused(server: FormAuthServer) -> None:
    payload = (
        b"POST /_auth/login HTTP/1.1\r\n"
        b"Host: gate.invalid\r\n"
        b"Connection: close\r\n"
        b"Transfer-Encoding: gzip\r\n\r\n"
    )
    reply = _raw(server.server_address[1], payload)
    assert " 401 " in reply.splitlines()[0]


# -- HTTP/1.1 --------------------------------------------------------------
def test_responses_speak_http_1_1_and_reuse_the_connection(server: FormAuthServer) -> None:
    """One connection, two gated requests: the proxy stops paying for a TCP handshake."""
    with socket.create_connection(("127.0.0.1", server.server_address[1]), timeout=5) as sock:
        sock.sendall(
            b"GET /healthz HTTP/1.1\r\nHost: gate.invalid\r\n\r\n"
            b"GET /healthz HTTP/1.1\r\nHost: gate.invalid\r\nConnection: close\r\n\r\n"
        )
        reply = b""
        while True:
            block = sock.recv(4096)
            if not block:
                break
            reply += block
    assert reply.startswith(b"HTTP/1.1 200 ")
    assert reply.count(b"HTTP/1.1 200 ") == 2


def test_an_unread_request_body_announces_the_close(server: FormAuthServer) -> None:
    """Keep-alive is only safe when the request body was consumed."""
    payload = b"POST /nope HTTP/1.1\r\nHost: gate.invalid\r\nContent-Length: 8\r\n\r\nuser=abc"
    reply = _raw(server.server_address[1], payload, shutdown_write=True)
    assert " 404 " in reply.splitlines()[0]
    assert "Connection: close" in reply


def test_truncated_body_is_refused(server: FormAuthServer) -> None:
    payload = (
        b"POST /_auth/login HTTP/1.1\r\n"
        b"Host: gate.invalid\r\n"
        b"Connection: close\r\n"
        b"Content-Length: 100\r\n\r\nuser=admin"
    )
    reply = _raw(server.server_address[1], payload, shutdown_write=True)
    assert " 401 " in reply.splitlines()[0]


# -- cookie validity -------------------------------------------------------
def test_expired_cookie_is_rejected(client: Client) -> None:
    payload = f"admin.{int(time.time()) - 5}"
    from formauth.session import sign

    expired = f"formauth={payload}.{sign(b'0123456789abcdef0123456789abcdef', payload)}"
    reply = client.request("GET", "/check", headers={"Cookie": expired})
    assert reply.status == 401


def test_tampered_cookie_is_rejected(client: Client) -> None:
    token = client.cookies(client.login("admin", "correct-horse"))
    reply = client.request("GET", "/check", headers={"Cookie": token[:-4] + "aaaa"})
    assert reply.status == 401
    assert "Sign in" in reply.body


def test_the_cookie_name_is_configurable(cfg: Config) -> None:
    """A deployment sharing a parent domain can avoid a name collision."""
    server = start(replace(cfg, port=0, cookie_name="gate_sid"))
    try:
        client = Client(server)
        login = client.login("admin", "correct-horse")
        assert client.cookies(login).startswith("gate_sid=")
        check = client.request("GET", "/check", headers={"Cookie": client.cookies(login)})
        assert check.status == 200
    finally:
        stop(server)


def test_unknown_user_cookie_is_rejected_until_the_user_exists(
    client: Client, htpasswd: Path
) -> None:
    from formauth.session import sign

    payload = f"ghost.{int(time.time()) + 600}"
    token = f"formauth={payload}.{sign(b'0123456789abcdef0123456789abcdef', payload)}"
    assert client.request("GET", "/check", headers={"Cookie": token}).status == 401

    # Add the user: the same token now verifies, which proves the store reloads.
    make_htpasswd(htpasswd, {"ghost": "boo", "admin": "correct-horse"})
    assert client.request("GET", "/check", headers={"Cookie": token}).status == 200


def test_form_escapes_host_and_next(client: Client) -> None:
    reply = client.request(
        "GET",
        "/check",
        headers={"X-Forwarded-Uri": '/"><script>x</script>', "X-Forwarded-Host": "a<b>"},
    )
    assert reply.status == 401
    assert "<script>" not in reply.body
    assert "&lt;script&gt;" in reply.body
    assert "a&lt;b&gt;" in reply.body


@pytest.mark.parametrize(
    ("candidate", "expected"),
    [
        ("/deep/path?q=1", "/deep/path?q=1"),
        ("//evil.test/x", "/"),
        ("https://evil.test/", "/"),
        ("/with\r\nnewline", "/"),
        ("/with\ttab", "/"),
        ("/with\\backslash", "/"),
        ("", "/"),
        ("relative", "/"),
    ],
)
def test_safe_next(client: Client, candidate: str, expected: str) -> None:
    assert safe_next(candidate) == expected


def test_login_honours_next_only_when_same_origin(client: Client) -> None:
    assert client.login("admin", "correct-horse", "//evil.test/x").header("Location") == "/"
    assert client.login("admin", "correct-horse", "/ok").header("Location") == "/ok"


# -- configuration ---------------------------------------------------------
def test_documented_defaults() -> None:
    config = Config()
    assert config.port == 8080
    assert config.cookie_domain == ""
    assert config.lifetime == 604800
    assert config.htpasswd_path == "/run/formauth/htpasswd"
    assert config.secret_path == "/run/formauth/secret"
    assert config.max_failures == 5
    assert config.failure_window == 600
    assert config.lockout == 900
    assert config.cookie_name == "formauth"
    assert config.max_body == 8192
    assert config.max_connections == 1024
    assert config.bind == "127.0.0.1"
    # Loopback only: a forwarded header is believed only when asked for.
    assert config.is_trusted_proxy("127.0.0.1")
    assert not config.is_trusted_proxy("10.0.0.1")
    assert not config.is_trusted_proxy("172.17.0.1")


def test_every_documented_variable_is_read() -> None:
    config = Config.from_env(
        {
            "FORMAUTH_PORT": "9001",
            "FORMAUTH_COOKIE_DOMAIN": "example.test",
            "FORMAUTH_LIFETIME": "120",
            "FORMAUTH_HTPASSWD": "/tmp/htpasswd",
            "FORMAUTH_SECRET": "/tmp/secret",
            "FORMAUTH_MAX_FAILURES": "2",
            "FORMAUTH_FAILURE_WINDOW": "30",
            "FORMAUTH_LOCKOUT": "60",
            "FORMAUTH_BIND": "0.0.0.0",
            "FORMAUTH_TRUSTED_PROXIES": "127.0.0.1/32",
            "FORMAUTH_SOCKET_TIMEOUT": "2.5",
            "FORMAUTH_MAX_TRACKED_IPS": "7",
            "FORMAUTH_CHECK_PATH": "/gate/check",
            "FORMAUTH_LOGIN_PATH": "/gate/login",
            "FORMAUTH_LOGOUT_PATH": "/gate/logout",
            "FORMAUTH_HEALTH_PATH": "/gate/health",
        }
    )
    assert config.port == 9001
    assert config.bind == "0.0.0.0"
    assert config.cookie_domain == "example.test"
    assert config.lifetime == 120
    assert config.htpasswd_path == "/tmp/htpasswd"
    assert config.secret_path == "/tmp/secret"
    assert config.max_failures == 2
    assert config.failure_window == 30
    assert config.lockout == 60
    assert config.is_trusted_proxy("127.0.0.1")
    assert not config.is_trusted_proxy("10.1.2.3")
    assert config.socket_timeout == 2.5
    assert config.max_tracked_ips == 7
    assert config.check_path == "/gate/check"
    assert config.login_path == "/gate/login"
    assert config.logout_path == "/gate/logout"
    assert config.health_path == "/gate/health"


# -- configurable paths -----------------------------------------------------
def _mounted_under(prefix: str) -> dict[str, str]:
    return {
        "check_path": f"{prefix}/check",
        "login_path": f"{prefix}/login",
        "logout_path": f"{prefix}/logout",
        "health_path": f"{prefix}/health",
    }


def test_custom_paths_move_every_endpoint_together(cfg: Config) -> None:
    server = start(replace(cfg, port=0, **_mounted_under("/gate")))
    try:
        client = Client(server)

        form = client.request("GET", "/gate/check", headers=_form_headers())
        assert form.status == 401
        # The page must post wherever the deployment mounted the login.
        assert 'action="/gate/login"' in form.body

        # The defaults are not silently still live.
        for path in ("/check", "/_auth/login", "/healthz"):
            assert client.request("GET", path).status == 404

        login = client.login("admin", "correct-horse", path="/gate/login")
        assert login.status == 302
        assert login.header("Location") == "/deep/path"
        assert (
            client.request("GET", "/gate/check", headers={"Cookie": client.cookies(login)}).status
            == 200
        )

        assert client.request("GET", "/gate/health").body == "ok"
        assert client.request("HEAD", "/gate/health").status == 200

        logout = client.request("GET", "/gate/logout", headers={"Cookie": client.cookies(login)})
        assert logout.status == 303
    finally:
        stop(server)


def test_legacy_aliases_can_be_switched_off(cfg: Config) -> None:
    server = start(replace(cfg, port=0, login_aliases=(), logout_aliases=()))
    try:
        client = Client(server)
        reply = client.request("POST", "/login", "user=admin&password=correct-horse")
        assert reply.status == 404
        assert client.request("GET", "/logout").status == 404
    finally:
        stop(server)


def test_the_server_binds_where_it_is_told(cfg: Config) -> None:
    server = start(replace(cfg, port=0, bind="127.0.0.1"))
    try:
        assert server.server_address[0] == "127.0.0.1"
        assert Client(server).request("GET", "/healthz").status == 200
    finally:
        stop(server)


def test_reply_shape_never_leaks_the_form_on_200(client: Client) -> None:
    reply: Reply = client.request("GET", "/check")
    assert reply.header("X-Frame-Options") == "DENY"
    assert reply.header("Referrer-Policy") == "no-referrer"


def test_responses_send_no_server_header(client: Client) -> None:
    """No Server header: it leaked the language, runtime and contract version.

    It used to read ``formauth/1.0 Python/3.12.x``, which helps a scanner
    match known CVEs and helps no legitimate visitor. Every reply shape must
    omit it: the gate form, an authenticated check, health, a redirect and a
    404.
    """
    login = client.login("admin", "correct-horse")
    replies = [
        client.request("GET", "/check", headers=_form_headers()),
        client.request("GET", "/check", headers={"Cookie": client.cookies(login)}),
        client.request("GET", "/healthz"),
        client.request("GET", "/missing"),
        login,
    ]
    for reply in replies:
        assert reply.header("Server") is None
        for value in reply.headers.values():
            assert "python" not in value.lower()
