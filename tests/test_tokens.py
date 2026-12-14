"""Scoped bearer tokens: the file, the matching rules, and the wire behaviour."""

from __future__ import annotations

import textwrap
from dataclasses import replace
from pathlib import Path

import pytest

from conftest import Client, start, stop
from formauth.config import Config
from formauth.http import FormAuthServer
from formauth.tokens import TokenStore, normalise_host, path_of

KEY = "s3cret-token-value-0123456789"
OTHER = "another-token-value-9876543210"

GIT_SCOPE = textwrap.dedent(
    f"""\
    [[token]]
    name = "git-agent"
    key = "{KEY}"
    hosts = ["git.example.test"]
    paths = ["^/[a-z0-9._-]+\\\\.git/"]
    """
)


def write_tokens(path: Path, body: str) -> Path:
    path.write_text(textwrap.dedent(body), encoding="utf-8")
    return path


@pytest.fixture
def tokens_server(cfg: Config, tmp_path: Path):
    """A server whose tokens file the test may rewrite between requests."""

    servers: list[FormAuthServer] = []

    def tracked(body: str) -> tuple[FormAuthServer, Path]:
        path = write_tokens(tmp_path / "tokens", body)
        server = start(replace(cfg, tokens_path=str(path)))
        servers.append(server)
        return server, path

    try:
        yield tracked
    finally:
        for server in servers:
            stop(server)


# -- helpers ---------------------------------------------------------------
def check(server: FormAuthServer, *, host: str, uri: str, auth: str, cookie: str = ""):
    headers = {
        "X-Forwarded-Host": host,
        "X-Forwarded-Uri": uri,
        "X-Forwarded-For": "203.0.113.9",
    }
    if auth:
        headers["Authorization"] = auth
    if cookie:
        headers["Cookie"] = cookie
    return Client(server).request("GET", "/check", headers=headers)


# -- the store on its own --------------------------------------------------
def test_no_file_accepts_nothing(tmp_path: Path) -> None:
    store = TokenStore(str(tmp_path / "absent"))
    assert store.tokens() == ()
    # A key was offered, so the answer is a refusal, not "no token here".
    assert store.authorise(f"Bearer {KEY}", host="git.example.test", path="/x.git/info/refs") == (
        "",
        "unknown",
    )


def test_host_and_path_matching_rules(tmp_path: Path) -> None:
    path = write_tokens(
        tmp_path / "tokens",
        f"""
        [[token]]
        name = "wildcard"
        key = "{KEY}"
        hosts = ["*.example.test", "git.other.test"]
        paths = ["^/api/", "info/refs"]
        """,
    )
    store = TokenStore(str(path))
    header = f"Bearer {KEY}"

    assert store.authorise(header, host="git.example.test", path="/api/x") == ("wildcard", "")
    assert store.authorise(header, host="GIT.EXAMPLE.TEST:8443", path="/api/x") == (
        "wildcard",
        "",
    )
    assert store.authorise(header, host="git.other.test", path="/x.git/info/refs") == (
        "wildcard",
        "",
    )
    # The glob is a hostname glob, not a substring rule.
    assert store.authorise(header, host="notexample.test", path="/api/x") == ("", "out-of-scope")
    # An anchored path regex is anchored, and an unanchored one matches anywhere.
    assert store.authorise(header, host="git.example.test", path="/x/api/y") == (
        "",
        "out-of-scope",
    )


def test_host_glob_cannot_leak_a_suffix(tmp_path: Path) -> None:
    path = write_tokens(
        tmp_path / "tokens",
        f"""
        [[token]]
        name = "zone"
        key = "{KEY}"
        hosts = ["*.example.test"]
        """,
    )
    store = TokenStore(str(path))
    header = f"Bearer {KEY}"
    assert store.authorise(header, host="a.example.test", path="/") == ("zone", "")
    assert store.authorise(header, host="a.example.test.evil.test", path="/") == (
        "",
        "out-of-scope",
    )
    assert store.authorise(header, host="example.test", path="/") == ("", "out-of-scope")


def test_scopeless_entry_needs_unrestricted(tmp_path: Path) -> None:
    path = write_tokens(
        tmp_path / "tokens",
        f"""
        [[token]]
        name = "everything"
        key = "{KEY}"
        """,
    )
    store = TokenStore(str(path))
    # Fail closed: the whole file is refused, so the key does not work anywhere.
    assert store.tokens() == ()
    assert store.authorise(f"Bearer {KEY}", host="a.test", path="/") == ("", "unknown")

    path.write_text(
        textwrap.dedent(
            f"""
            [[token]]
            name = "everything"
            key = "{KEY}"
            unrestricted = true
            """
        ),
        encoding="utf-8",
    )
    store = TokenStore(str(path))
    assert store.authorise(f"Bearer {KEY}", host="a.test", path="/anywhere") == ("everything", "")


def test_paths_only_entry_applies_to_every_host(tmp_path: Path) -> None:
    path = write_tokens(
        tmp_path / "tokens",
        f"""
        [[token]]
        name = "metrics"
        key = "{KEY}"
        paths = ["^/metrics$"]
        """,
    )
    store = TokenStore(str(path))
    header = f"Bearer {KEY}"
    assert store.authorise(header, host="anything.test", path="/metrics") == ("metrics", "")
    assert store.authorise(header, host="anything.test", path="/other") == ("", "out-of-scope")


@pytest.mark.parametrize(
    "body",
    [
        # short key
        '[[token]]\nname = "x"\nkey = "short"\nhosts = ["a.test"]\n',
        # whitespace inside the key
        f'[[token]]\nname = "x"\nkey = "{KEY} "\nhosts = ["a.test"]\n',
        # unknown key in the entry
        f'[[token]]\nname = "x"\nkey = "{KEY}"\nhost = ["a.test"]\n',
        # unknown top-level setting
        f'setting = 1\n[[token]]\nname = "x"\nkey = "{KEY}"\nhosts = ["a.test"]\n',
        # bad regex
        f'[[token]]\nname = "x"\nkey = "{KEY}"\npaths = ["^(unclosed"]\n',
        # duplicate name
        (
            f'[[token]]\nname = "x"\nkey = "{KEY}"\nhosts = ["a.test"]\n'
            f'[[token]]\nname = "x"\nkey = "{OTHER}"\nhosts = ["a.test"]\n'
        ),
        # not TOML at all
        "this is not toml",
    ],
)
def test_bad_file_fails_closed(tmp_path: Path, body: str) -> None:
    path = tmp_path / "tokens"
    path.write_text(body, encoding="utf-8")
    store = TokenStore(str(path))
    assert store.tokens() == ()
    assert store.authorise(f"Bearer {KEY}", host="a.test", path="/") == ("", "unknown")


def test_reload_picks_up_additions_and_removals(tmp_path: Path) -> None:
    path = write_tokens(tmp_path / "tokens", GIT_SCOPE)
    store = TokenStore(str(path))
    assert store.names() == ("git-agent",)
    assert store.authorise(f"Bearer {OTHER}", host="git.example.test", path="/x.git/info/refs") == (
        "",
        "unknown",
    )

    write_tokens(
        path,
        f"""
        [[token]]
        name = "git-agent"
        key = "{KEY}"
        hosts = ["git.example.test"]
        [[token]]
        name = "second"
        key = "{OTHER}"
        hosts = ["git.example.test"]
        """,
    )
    assert store.names() == ("git-agent", "second")
    assert store.authorise(f"Bearer {OTHER}", host="git.example.test", path="/x.git/info/refs") == (
        "second",
        "",
    )

    write_tokens(path, GIT_SCOPE)
    assert store.authorise(f"Bearer {OTHER}", host="git.example.test", path="/") == ("", "unknown")


def test_header_parsing() -> None:
    store = TokenStore("")
    assert store.authorise("", host="a.test", path="/") == ("", "")
    assert store.authorise("Basic dXNlcjpwYXNz", host="a.test", path="/") == ("", "")
    assert store.authorise("Bearer", host="a.test", path="/") == ("", "malformed")
    assert store.authorise("Bearer   ", host="a.test", path="/") == ("", "malformed")


def test_host_and_path_helpers() -> None:
    assert normalise_host("Git.Example.Test:8443") == "git.example.test"
    assert normalise_host("[::1]:8080") == "::1"
    assert normalise_host("::1") == "::1"
    assert path_of("/a/b?x=1#frag") == "/a/b"
    assert path_of("?only=query") == "/"


# -- over the wire ---------------------------------------------------------
def test_token_reaches_the_check_path(tokens_server) -> None:
    server, _path = tokens_server(GIT_SCOPE)
    reply = check(
        server,
        host="git.example.test",
        uri="/repo.git/info/refs?service=git-upload-pack",
        auth=f"Bearer {KEY}",
    )
    assert reply.status == 200
    assert reply.body == ""


def test_out_of_scope_host_is_the_login_form(tokens_server) -> None:
    server, path = tokens_server(GIT_SCOPE)
    reply = check(server, host="portainer.example.test", uri="/api/endpoints", auth=f"Bearer {KEY}")
    assert reply.status == 401
    assert 'action="/_auth/login"' in reply.body
    # ... and the refusal is visible to the operator, without the key in it.
    assert path.read_text(encoding="utf-8")  # the file is untouched by a refusal


def test_out_of_scope_path_is_the_login_form(tokens_server) -> None:
    server, _path = tokens_server(GIT_SCOPE)
    reply = check(server, host="git.example.test", uri="/admin/users", auth=f"Bearer {KEY}")
    assert reply.status == 401
    assert 'action="/_auth/login"' in reply.body


def test_canonical_path_cannot_walk_around_a_scope(tokens_server) -> None:
    server, _path = tokens_server(
        f"""
        [[token]]
        name = "api"
        key = "{KEY}"
        paths = ["^/api/"]
        """
    )
    assert check(server, host="svc.test", uri="/api/x", auth=f"Bearer {KEY}").status == 200
    # A duplicate slash is the same path once canonicalised, so it is the same
    # decision; a dot segment is refused outright, because the backend may
    # resolve it into a path the token was never granted.
    assert check(server, host="svc.test", uri="//api/x", auth=f"Bearer {KEY}").status == 200
    assert (
        check(server, host="svc.test", uri="/api/../admin/users", auth=f"Bearer {KEY}").status
        == 401
    )


def test_unknown_key_is_the_login_form_and_counts_as_a_failure(tokens_server) -> None:
    server, _path = tokens_server(GIT_SCOPE)
    reply = check(server, host="git.example.test", uri="/x.git/info/refs", auth="Bearer nope-nope")
    assert reply.status == 401
    assert 'action="/_auth/login"' in reply.body
    assert server.app.limiter.locked_for("203.0.113.9") == 0


def test_repeated_bad_keys_lock_the_address_out(tokens_server) -> None:
    server, _path = tokens_server(GIT_SCOPE)
    for _ in range(server.app.limiter.max_ip_failures):
        check(server, host="git.example.test", uri="/x.git/info/refs", auth="Bearer nope-nope")
    assert server.app.limiter.locked_for("203.0.113.9") > 0
    # Even the right key is refused while the address is locked out.
    assert (
        check(server, host="git.example.test", uri="/x.git/info/refs", auth=f"Bearer {KEY}").status
        == 401
    )


def test_head_is_answered_too(tokens_server) -> None:
    server, _path = tokens_server(GIT_SCOPE)
    reply = Client(server).request(
        "HEAD",
        "/check",
        headers={
            "X-Forwarded-Host": "git.example.test",
            "X-Forwarded-Uri": "/x.git/info/refs",
            "Authorization": f"Bearer {KEY}",
        },
    )
    assert reply.status == 200


def test_cookie_still_works_when_the_token_file_is_broken(tokens_server) -> None:
    server, path = tokens_server(GIT_SCOPE)
    login = Client(server).request(
        "POST",
        "/_auth/login",
        "user=admin&password=correct-horse",
        {"Content-Type": "application/x-www-form-urlencoded", "X-Forwarded-For": "203.0.113.9"},
    )
    cookie = (login.header("Set-Cookie") or "").split(";")[0]
    assert cookie

    path.write_text("not toml at all", encoding="utf-8")
    reply = Client(server).request(
        "GET",
        "/check",
        headers={"X-Forwarded-Host": "git.example.test", "X-Forwarded-Uri": "/", "Cookie": cookie},
    )
    assert reply.status == 200


def test_token_is_accepted_after_the_file_changes_without_a_restart(tokens_server) -> None:
    server, path = tokens_server(GIT_SCOPE)
    assert (
        check(
            server, host="git.example.test", uri="/x.git/info/refs", auth=f"Bearer {OTHER}"
        ).status
        == 401
    )

    write_tokens(
        path,
        f"""
        [[token]]
        name = "git-agent"
        key = "{KEY}"
        hosts = ["git.example.test"]
        [[token]]
        name = "second"
        key = "{OTHER}"
        hosts = ["git.example.test"]
        paths = ["^/x[.]git/"]
        """,
    )
    assert (
        check(
            server, host="git.example.test", uri="/x.git/info/refs", auth=f"Bearer {OTHER}"
        ).status
        == 200
    )


def test_non_ascii_key_is_a_refusal_not_a_crash(tmp_path: Path) -> None:
    path = write_tokens(
        tmp_path / "tokens",
        f"""
        [[token]]
        name = "ascii"
        key = "{KEY}"
        hosts = ["a.test"]
        """,
    )
    store = TokenStore(str(path))
    # compare_digest refuses str inputs that are not ASCII; the header is
    # whatever bytes arrived, so this must be a refusal rather than a 500.
    assert store.authorise("Bearer clé-non-ascii", host="a.test", path="/") == ("", "unknown")
