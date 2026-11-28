"""Security behaviour: spoofed headers, resource bounds, reload, log hygiene."""

from __future__ import annotations

import socket
import threading
import time
from dataclasses import replace
from pathlib import Path

import bcrypt
import pytest

from conftest import Client, make_htpasswd, start, stop
from formauth.config import Config
from formauth.credentials import MAX_BCRYPT_COST, CredentialStore, bcrypt_cost
from formauth.http import FormAuthServer
from formauth.rate_limit import RateLimiter

REPO_ROOT = Path(__file__).resolve().parents[1]


# -- trusted proxies -------------------------------------------------------
def test_forwarded_for_is_ignored_from_an_untrusted_peer(cfg: Config) -> None:
    # Only the address bucket is under test; the per-username counter is quiet.
    server = start(replace(cfg, port=0, trusted_proxies=(), max_ip_failures=3, max_failures=1000))
    try:
        client = Client(server)
        statuses = [
            client.login("admin", "wrong", ip=spoof).status
            for spoof in ("203.0.113.1", "203.0.113.2", "203.0.113.3")
        ]
        # All three count against the socket peer, so the third trips the limit.
        assert statuses[:2] == [401, 401]
        assert statuses[2] == 429
    finally:
        stop(server)


def test_forwarded_for_is_used_from_a_trusted_peer(cfg: Config) -> None:
    server = start(replace(cfg, port=0, max_ip_failures=3, max_failures=1000))
    try:
        client = Client(server)
        statuses = [
            client.login("admin", "wrong", ip=address).status
            for address in ("203.0.113.1", "203.0.113.2", "203.0.113.3")
        ]
        assert statuses == [401, 401, 401]
        # ... and the bucket really is per forwarded address.
        for _ in range(2):
            assert client.login("admin", "wrong", ip="203.0.113.1").status in (401, 429)
        assert client.login("admin", "wrong", ip="203.0.113.1").status == 429
    finally:
        stop(server)


def test_forged_prefix_cannot_choose_its_own_bucket(cfg: Config) -> None:
    """Appending proxies (nginx $proxy_add_x_forwarded_for) put the client last.

    The left-most element is whatever the client sent, so keying on it would let
    an attacker pick a fresh rate-limit bucket for every attempt.
    """
    server = start(replace(cfg, port=0, max_ip_failures=3, max_failures=1000))
    try:
        client = Client(server)
        statuses = [
            client.login("admin", "wrong", ip=f"198.51.100.{index}, 203.0.113.9").status
            for index in (1, 2, 3)
        ]
        assert statuses[:2] == [401, 401]
        assert statuses[2] == 429
    finally:
        stop(server)


def test_forwarded_for_skips_the_proxy_appended_hop(cfg: Config) -> None:
    """With the proxy's own address appended, the real client is the hop before it."""
    server = start(replace(cfg, port=0))
    try:
        client = Client(server)
        statuses = [
            client.login("admin", "wrong", ip=f"198.51.100.{index}, 203.0.113.9, 127.0.0.1").status
            for index in (1, 2, 3)
        ]
        assert statuses[:2] == [401, 401]
        assert statuses[2] == 429
    finally:
        stop(server)


def test_malformed_forwarded_for_falls_back_to_the_peer(cfg: Config) -> None:
    server = start(replace(cfg, port=0))
    try:
        client = Client(server)
        for _ in range(2):
            assert client.login("admin", "wrong", ip="not-an-ip").status == 401
        assert client.login("admin", "wrong", ip="also-not-an-ip").status == 429
    finally:
        stop(server)


def test_forwarded_for_cannot_inject_log_lines(
    cfg: Config, capsys: pytest.CaptureFixture[str]
) -> None:
    server = start(replace(cfg, port=0))
    try:
        client = Client(server)
        client.login("admin", "wrong", ip="garbage;formauth login ok user=root")
        out = capsys.readouterr().out
        assert "formauth login ok user=root" not in out
        assert "ip=127.0.0.1" in out
    finally:
        stop(server)


# -- rate limiter bounds ---------------------------------------------------
def test_limiter_memory_is_bounded() -> None:
    limiter = RateLimiter(3, 600, 900, max_tracked=64)
    for index in range(2000):
        limiter.record_failure(f"10.0.{index // 256}.{index % 256}")
    assert limiter.size() <= 64


def test_limiter_bounds_usernames_too() -> None:
    """Usernames are request-controlled: a spray of distinct names must not grow it."""
    limiter = RateLimiter(50, 600, 900, max_tracked=64)
    for index in range(2000):
        limiter.record_failure("192.0.2.1", f"user{index}")
    assert limiter.size() <= 64


def test_username_and_address_counters_are_independent() -> None:
    limiter = RateLimiter(50, 600, 900, max_failures=2, user_lockout=30)
    assert limiter.record_failure("192.0.2.1", "alice") == 0
    assert limiter.record_failure("192.0.2.1", "alice") == 30
    # The address itself is nowhere near its own, much higher, threshold.
    assert limiter.locked_for("192.0.2.1") == 0
    remaining = limiter.locked_for("192.0.2.1", "alice")
    assert 0 < remaining <= 31
    # ... and a different username on the same address is still free to try.
    assert limiter.locked_for("192.0.2.1", "bob") == 0
    limiter.record_success("192.0.2.1", "alice")
    assert limiter.locked_for("192.0.2.1", "alice") == 0


def test_limiter_sweeps_expired_entries(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [1000.0]
    monkeypatch.setattr("formauth.rate_limit.time.time", lambda: now[0])
    limiter = RateLimiter(5, 10, 20, max_tracked=1000)

    limiter.record_failure("192.0.2.1")
    assert limiter.size() == 1

    now[0] += 31  # window + lockout has passed
    limiter.record_failure("192.0.2.2")
    assert limiter.size() == 1


def test_limiter_keeps_a_locked_client_locked(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [1000.0]
    monkeypatch.setattr("formauth.rate_limit.time.time", lambda: now[0])
    limiter = RateLimiter(2, 10, 60, max_tracked=100)

    assert limiter.record_failure("192.0.2.1") == 0
    assert limiter.record_failure("192.0.2.1") == 60
    now[0] += 30
    assert limiter.locked_for("192.0.2.1") == 31
    now[0] += 31
    assert limiter.locked_for("192.0.2.1") == 0
    assert limiter.size() == 0


# -- connection handling ---------------------------------------------------
def test_connection_cap_answers_503(cfg: Config) -> None:
    """Saturation must not mean an unbounded number of threads."""
    server = start(replace(cfg, port=0, max_connections=1, socket_timeout=2))
    port = server.server_address[1]
    holder = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        # A body that never arrives pins the single slot deterministically.
        holder.sendall(b"POST /_auth/login HTTP/1.0\r\nHost: gate\r\nContent-Length: 5\r\n\r\n")

        refused = ""
        for _ in range(20):
            with socket.create_connection(("127.0.0.1", port), timeout=5) as second:
                second.settimeout(5)
                second.sendall(b"GET /healthz HTTP/1.0\r\nHost: gate\r\n\r\n")
                data = second.recv(4096).decode("utf-8", "replace")
            refused = data.splitlines()[0] if data else ""
            if " 503 " in refused:
                break
            time.sleep(0.05)
        assert " 503 " in refused, refused
        assert "Retry-After" in data
    finally:
        holder.close()

    # The slot is released once that request finishes.
    client = Client(server)
    try:
        status = 0
        for _ in range(40):
            status = client.request("GET", "/healthz").status
            if status == 200:
                break
            time.sleep(0.05)
        assert status == 200
    finally:
        stop(server)


def test_silent_client_is_disconnected(cfg: Config) -> None:
    server = start(replace(cfg, port=0, socket_timeout=0.15))
    try:
        with socket.create_connection(("127.0.0.1", server.server_address[1]), timeout=3) as sock:
            sock.settimeout(3)
            assert sock.recv(1024) == b""
    finally:
        stop(server)


def test_oversized_body_is_refused_before_it_is_read(cfg: Config) -> None:
    server = start(replace(cfg, port=0))
    try:
        with socket.create_connection(("127.0.0.1", server.server_address[1]), timeout=3) as sock:
            sock.settimeout(3)
            sock.sendall(
                b"POST /_auth/login HTTP/1.1\r\n"
                b"Host: gate.invalid\r\n"
                b"Content-Type: application/x-www-form-urlencoded\r\n"
                b"Content-Length: 999999999\r\n\r\n"
            )
            # No body follows; the answer must not wait for one.
            status_line = sock.recv(1024).split(b"\r\n", 1)[0]
        assert b"401" in status_line
    finally:
        stop(server)


def test_non_utf8_body_is_rejected(client: Client) -> None:
    reply = client.request(
        "POST",
        "/_auth/login",
        b"user=admin&password=\xff\xfe\x00",
        {"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert reply.status == 401


def test_concurrent_failures_share_the_same_buckets(client: Client, server: FormAuthServer) -> None:
    statuses: list[int] = []
    lock = threading.Lock()

    def attempt() -> None:
        status = client.login("admin", "wrong", ip="203.0.113.7").status
        with lock:
            statuses.append(status)

    threads = [threading.Thread(target=attempt) for _ in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)

    assert set(statuses) <= {401, 429}
    assert 429 in statuses
    # One address bucket and one username bucket, not one per thread.
    assert server.app.limiter.size() == 2


# -- credential store ------------------------------------------------------
def test_unchanged_htpasswd_is_not_re_read_per_request(
    client: Client, server: FormAuthServer
) -> None:
    """The hot path must be a stat, not open+read+hash."""
    before = server.app.credentials.reloads
    for _ in range(5):
        assert client.request("GET", "/check").status == 401
    # The first request loads; the rest take the stat fast path.
    assert server.app.credentials.reloads == before + 1


def test_htpasswd_reload_picks_up_a_new_password(client: Client, htpasswd: Path) -> None:
    assert client.login("admin", "correct-horse").status == 302
    make_htpasswd(htpasswd, {"admin": "new-password"})
    assert client.login("admin", "correct-horse").status == 401
    assert client.login("admin", "new-password").status == 302


def test_reload_ignores_comments_and_blank_lines(client: Client, htpasswd: Path) -> None:
    original = htpasswd.read_text(encoding="utf-8")
    htpasswd.write_text("# managed by hand\n\n" + original, encoding="utf-8")
    assert client.login("admin", "correct-horse").status == 302


def test_bcrypt_cost_accepts_a_real_digest() -> None:
    digest = bcrypt.hashpw(b"x", bcrypt.gensalt(rounds=4))
    assert bcrypt_cost(digest) == 4


@pytest.mark.parametrize(
    "digest",
    [
        b"$apr1$abcdefgh$0123456789012345678901",
        b"{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=",
        b"plaintext",
        b"$2b$99$" + b"a" * 53,
        b"$2b$03$" + b"a" * 53,
    ],
)
def test_bcrypt_cost_rejects_what_bcrypt_cannot_check(digest: bytes) -> None:
    assert bcrypt_cost(digest) is None


def test_a_non_bcrypt_line_is_named_once_and_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    good = bcrypt.hashpw(b"battery-staple", bcrypt.gensalt(rounds=4)).decode()
    path = tmp_path / "htpasswd"
    path.write_text(f"alice:$apr1$abcdefgh$0123456789012345678901\nbob:{good}\n", encoding="utf-8")

    store = CredentialStore(str(path))
    assert set(store.users()) == {"bob"}
    assert store.verify("alice", "anything") is False

    out = capsys.readouterr().out
    assert "line 1" in out
    assert "'alice'" in out
    assert "$apr1$" not in out  # the hash itself is never logged


def test_a_pathological_cost_factor_is_refused_at_load(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A mistyped cost must not become minutes of blocked request threads."""
    good = bcrypt.hashpw(b"x", bcrypt.gensalt(rounds=4)).decode()
    expensive = f"$2b${MAX_BCRYPT_COST + 1:02d}$" + good.split("$", 3)[3]
    path = tmp_path / "htpasswd"
    path.write_text(f"alice:{expensive}\n", encoding="utf-8")

    store = CredentialStore(str(path))
    assert store.users() == {}
    assert "'alice'" in capsys.readouterr().out


def test_unknown_user_costs_about_the_same_as_a_wrong_password(client: Client) -> None:
    # Warm up: the unknown-user path builds its dummy hash once, on first use.
    client.login("warmup-user", "x")

    def elapsed(user: str) -> float:
        start_at = time.perf_counter()
        client.login(user, "definitely-wrong", ip="203.0.113.200")
        return time.perf_counter() - start_at

    unknown = elapsed("no-such-user")
    wrong = elapsed("admin")
    assert unknown > 0
    assert wrong > 0
    # A very loose bound: this catches "return False early" regressions, not jitter.
    assert 0.2 < unknown / wrong < 5.0


# -- IPv6 ------------------------------------------------------------------
def test_ipv6_listener_is_served_and_trusted(cfg: Config) -> None:
    server = start(replace(cfg, port=0, bind="::1"))
    try:
        client = Client(server, host="::1")
        reply = client.login("admin", "correct-horse", ip="203.0.113.7")
        assert reply.status == 302
        assert (
            client.request("GET", "/check", headers={"Cookie": client.cookies(reply)}).status == 200
        )
    finally:
        stop(server)


# -- public release hygiene -------------------------------------------------
PRIVATE_MARKERS = (
    "cowpun",
    "ding-",
    "/etc/caddy/auth",
    "/srv/formauth",
    "tinyauth",
    "the owner",
)
SKIP_DIRS = {
    ".git",
    ".venv",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    "__pycache__",
    "fixtures",
}
TEXT_SUFFIXES = {".py", ".md", ".toml", ".yml", ".yaml", ".html", ".sh", ".j2", ".txt"}


def test_repository_carries_no_private_identifiers() -> None:
    offenders: list[str] = []
    for path in REPO_ROOT.rglob("*"):
        if not path.is_file() or path.suffix not in TEXT_SUFFIXES:
            continue
        if SKIP_DIRS & set(path.relative_to(REPO_ROOT).parts):
            continue
        if path.name == Path(__file__).name:
            continue
        text = path.read_text(encoding="utf-8", errors="replace").lower()
        for marker in PRIVATE_MARKERS:
            if marker.lower() in text:
                offenders.append(f"{path.relative_to(REPO_ROOT)}: {marker}")
    assert offenders == []
