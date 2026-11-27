"""Fixtures: a real server on an ephemeral loopback port, and a tiny client.

Every test drives the real handler over a real socket. Nothing is mocked
except the clock, where a test needs to age the rate limiter.
"""

from __future__ import annotations

import http.client
import threading
from collections.abc import Iterator
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import bcrypt
import pytest

from formauth.config import Config
from formauth.http import FormAuthServer, build_server

SECRET = b"0123456789abcdef0123456789abcdef"
PASSWORDS = {"admin": "correct-horse", "second": "battery-staple"}

#: Low cost factor: the suite verifies hashes, never creates them in production
#: paths, and bcrypt's default cost would dominate the runtime.
ROUNDS = 4


@dataclass
class Reply:
    """One HTTP response, read to completion."""

    status: int
    headers: http.client.HTTPMessage
    body: str

    def header(self, name: str) -> str | None:
        value = self.headers.get(name)
        return None if value is None else str(value)


class Client:
    """Talks to one running server."""

    def __init__(self, server: FormAuthServer, host: str = "127.0.0.1") -> None:
        self.host = host
        self.port = server.server_address[1]

    def request(
        self,
        method: str,
        path: str,
        body: str | bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> Reply:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            response = conn.getresponse()
            reply = Reply(
                response.status, response.headers, response.read().decode("utf-8", "replace")
            )
        finally:
            conn.close()
        return reply

    def login(
        self,
        user: str,
        password: str,
        next_uri: str = "/deep/path",
        ip: str = "203.0.113.7",
        path: str = "/_auth/login",
    ) -> Reply:
        body = f"user={user}&password={password}&next={next_uri}"
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Forwarded-For": ip,
        }
        return self.request("POST", path, body, headers)

    def cookies(self, reply: Reply) -> str:
        """The ``name=value`` pair from a ``Set-Cookie`` header."""
        raw = reply.header("Set-Cookie") or ""
        return raw.split(";")[0]


def make_htpasswd(path: Path, passwords: dict[str, str] | None = None) -> Path:
    with open(path, "w", encoding="utf-8") as handle:
        for user, password in (passwords or PASSWORDS).items():
            hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=ROUNDS))
            handle.write(f"{user}:{hashed.decode()}\n")
    return path


@pytest.fixture
def htpasswd(tmp_path: Path) -> Path:
    return make_htpasswd(tmp_path / "htpasswd")


@pytest.fixture
def secret_file(tmp_path: Path) -> Path:
    path = tmp_path / "secret"
    path.write_bytes(SECRET)
    return path


@pytest.fixture
def cfg(htpasswd: Path, secret_file: Path) -> Config:
    return Config(
        port=0,
        cookie_domain="example.test",
        htpasswd_path=str(htpasswd),
        secret_path=str(secret_file),
        max_failures=3,
        failure_window=600,
        lockout=900,
        trusted_proxies=Config().trusted_proxies,
        socket_timeout=5.0,
    )


def start(config: Config, **kwargs: Any) -> FormAuthServer:
    """Build and start a server in a background thread."""
    server = build_server(config, secret=SECRET, **kwargs)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def stop(server: FormAuthServer) -> None:
    server.shutdown()
    server.server_close()


@pytest.fixture
def server(cfg: Config) -> Iterator[FormAuthServer]:
    running = start(replace(cfg, port=0))
    try:
        yield running
    finally:
        stop(running)


@pytest.fixture
def client(server: FormAuthServer) -> Client:
    return Client(server)
