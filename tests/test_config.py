"""Configuration: defaults, keywords, the TOML file, and precedence."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest

from formauth import __version__
from formauth.config import Config, ConfigError, parse_networks

REPO_ROOT = Path(__file__).resolve().parents[1]


# -- defaults --------------------------------------------------------------
def test_trusted_proxies_default_to_loopback_only() -> None:
    config = Config()
    assert config.is_trusted_proxy("127.0.0.1")
    assert config.is_trusted_proxy("127.9.8.7")
    assert config.is_trusted_proxy("::1")
    # Private ranges are *not* trusted unless asked for: believing a forwarded
    # header is a privilege, not a default.
    assert not config.is_trusted_proxy("10.1.2.3")
    assert not config.is_trusted_proxy("172.17.0.1")
    assert not config.is_trusted_proxy("192.168.1.1")
    assert not config.is_trusted_proxy("203.0.113.7")
    assert not config.is_trusted_proxy("not-an-ip")


def test_bind_defaults_to_loopback() -> None:
    """The gate is not on the network unless a deployment says so."""
    assert Config().bind == "127.0.0.1"


@pytest.mark.parametrize("value", ["0.0.0.0", "::", "127.0.0.1", "::1", "10.0.0.5"])
def test_bind_accepts_ip_literals_from_the_environment(value: str) -> None:
    assert Config.load({"FORMAUTH_BIND": value}).bind == value


def test_bind_accepts_an_ip_from_the_file(tmp_path: Path) -> None:
    path = _write(tmp_path, 'bind = "::1"\n')
    assert Config.load(env={}, config_path=str(path)).bind == "::1"


@pytest.mark.parametrize("value", ["localhost", "gate.example.test", "0.0.0.0:8080", "127.0.0.1/8"])
def test_bind_rejects_a_hostname(value: str) -> None:
    # Resolving a name at startup would depend on DNS at exactly the wrong time.
    with pytest.raises(ConfigError, match="not an IP address to listen on"):
        Config.load({"FORMAUTH_BIND": value})


def test_bind_is_validated_on_direct_construction() -> None:
    with pytest.raises(ConfigError, match="not an IP address to listen on"):
        Config(bind="localhost")


def test_ipv4_mapped_peers_are_trusted() -> None:
    """A dual-stack listener reports IPv4 peers as ::ffff:a.b.c.d."""
    loopback = Config()
    assert loopback.is_trusted_proxy("::ffff:127.0.0.1")
    assert not loopback.is_trusted_proxy("::ffff:203.0.113.7")

    private = Config(trusted_proxies=parse_networks("private"))
    assert private.is_trusted_proxy("::ffff:10.1.2.3")
    assert private.is_trusted_proxy("::ffff:172.17.0.1")


@pytest.mark.parametrize(
    "value",
    ["example.com", "a.example.com", "example.test", "corp", "my-sub.example.co.uk"],
)
def test_cookie_domain_accepts_domains(value: str) -> None:
    assert Config(cookie_domain=value).cookie_domain == value


def test_cookie_domain_strips_one_leading_dot() -> None:
    assert Config(cookie_domain=".example.com").cookie_domain == "example.com"


def test_empty_cookie_domain_is_allowed() -> None:
    assert Config(cookie_domain="").cookie_domain == ""


@pytest.mark.parametrize(
    "value",
    [
        "example.com:8443",
        "example.com/path",
        "exa mple.com",
        "example..com",
        "-example.com",
        "example.com.",
        "https://example.com",
        ".",
    ],
)
def test_cookie_domain_rejects_values_a_browser_would_discard(value: str) -> None:
    # An ignored Domain attribute is a login loop with no diagnostic anywhere.
    with pytest.raises(ConfigError, match="cookie_domain"):
        Config(cookie_domain=value)


def test_cookie_domain_is_validated_from_env_and_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="cookie_domain"):
        Config.load({"FORMAUTH_COOKIE_DOMAIN": "example.com:8443"})

    path = _write(tmp_path, 'cookie_domain = "example.com:8443"\n')
    with pytest.raises(ConfigError, match="cookie_domain"):
        Config.load(env={}, config_path=str(path))


def test_path_defaults_are_the_documented_contract() -> None:
    config = Config()
    assert config.check_path == "/check"
    assert config.login_path == "/_auth/login"
    assert config.logout_path == "/_auth/logout"
    assert config.health_path == "/healthz"
    assert config.login_paths == ("/_auth/login", "/login")
    assert config.logout_paths == ("/_auth/logout", "/logout")


def test_version_matches_pyproject() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == __version__


# -- keywords --------------------------------------------------------------
def test_private_keyword_expands_to_the_private_ranges() -> None:
    config = Config(trusted_proxies=parse_networks("private"))
    assert config.is_trusted_proxy("10.1.2.3")
    assert config.is_trusted_proxy("172.17.0.1")
    assert config.is_trusted_proxy("192.168.1.1")
    assert config.is_trusted_proxy("fd00::1")
    assert not config.is_trusted_proxy("203.0.113.7")


def test_keywords_compose_with_cidrs() -> None:
    networks = parse_networks(["loopback", "private", "203.0.113.0/24"])
    config = Config(trusted_proxies=networks)
    assert config.is_trusted_proxy("127.0.0.1")
    assert config.is_trusted_proxy("10.0.0.5")
    assert config.is_trusted_proxy("203.0.113.9")
    assert not config.is_trusted_proxy("198.51.100.9")


def test_none_trusts_nobody() -> None:
    assert parse_networks("none") == ()
    assert parse_networks("") == ()


def test_none_cannot_be_combined() -> None:
    with pytest.raises(ConfigError, match="cannot be combined"):
        parse_networks("none,loopback")


def test_garbage_network_is_rejected() -> None:
    with pytest.raises(ConfigError, match="not a CIDR network"):
        parse_networks("definitely-not-a-network")


# -- the config file -------------------------------------------------------
def _write(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "formauth.toml"
    path.write_text(body, encoding="utf-8")
    return path


def test_file_supplies_every_setting(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
        port = 9001
        cookie_domain = "example.test"
        cookie_name = "gate_sid"
        lifetime = 120
        htpasswd_path = "/creds/htpasswd"
        secret_path = "/creds/secret"
        max_failures = 2
        user_lockout = 15
        max_ip_failures = 40
        failure_window = 30
        lockout = 60
        trusted_proxies = ["loopback", "private"]
        socket_timeout = 2.5
        max_tracked_ips = 7
        check_path = "/gate/check"
        login_path = "/gate/login"
        logout_path = "/gate/logout"
        health_path = "/gate/health"
        login_aliases = ["/gate/signin"]
        logout_aliases = ["/gate/signout"]
        """,
    )
    config = Config.load(env={}, config_path=str(path))
    assert config.port == 9001
    assert config.cookie_domain == "example.test"
    assert config.cookie_name == "gate_sid"
    assert config.lifetime == 120
    assert config.htpasswd_path == "/creds/htpasswd"
    assert config.secret_path == "/creds/secret"
    assert config.max_failures == 2
    assert config.user_lockout == 15
    assert config.max_ip_failures == 40
    assert config.failure_window == 30
    assert config.lockout == 60
    assert config.is_trusted_proxy("10.0.0.1")
    assert config.socket_timeout == 2.5
    assert config.max_tracked_ips == 7
    assert config.check_path == "/gate/check"
    assert config.login_paths == ("/gate/login", "/gate/signin")
    assert config.logout_paths == ("/gate/logout", "/gate/signout")


def test_environment_overrides_the_file(tmp_path: Path) -> None:
    path = _write(tmp_path, 'lifetime = 120\ncookie_domain = "from-file.test"\n')
    config = Config.load({"FORMAUTH_LIFETIME": "999"}, config_path=str(path))
    assert config.lifetime == 999
    assert config.cookie_domain == "from-file.test"


def test_forauth_config_environment_selects_the_file(tmp_path: Path) -> None:
    path = _write(tmp_path, "lockout = 42\n")
    config = Config.load({"FORMAUTH_CONFIG": str(path)})
    assert config.lockout == 42


def test_missing_file_is_a_clear_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="does not exist"):
        Config.load(env={}, config_path=str(tmp_path / "absent.toml"))


def test_invalid_toml_is_a_clear_error(tmp_path: Path) -> None:
    path = _write(tmp_path, "lifetime = = 1\n")
    with pytest.raises(ConfigError, match="not valid TOML"):
        Config.load(env={}, config_path=str(path))


def test_unknown_key_is_refused(tmp_path: Path) -> None:
    # A typo that is silently ignored is worse than a refusal to start.
    path = _write(tmp_path, "lifetme = 120\n")
    with pytest.raises(ConfigError, match="unknown setting 'lifetme'"):
        Config.load(env={}, config_path=str(path))


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ("lifetime = true\n", "must be a whole number"),
        ("lifetime = 0\n", "outside the allowed range"),
        ('socket_timeout = "soon"\n', "must be a number"),
        ("cookie_domain = 7\n", "must be a string"),
        ('check_path = "check"\n', "must be an absolute path"),
        ('trusted_proxies = "nope"\n', "not a CIDR network"),
    ],
)
def test_file_values_are_type_checked(tmp_path: Path, body: str, message: str) -> None:
    path = _write(tmp_path, body)
    with pytest.raises(ConfigError, match=message):
        Config.load(env={}, config_path=str(path))


# -- path validation -------------------------------------------------------
@pytest.mark.parametrize("raw", ["/_auth/login/", "/_auth//login", "/_auth/login///"])
def test_paths_are_stored_in_one_canonical_spelling(raw: str) -> None:
    config = Config(login_path=raw)
    assert config.login_path == "/_auth/login"
    assert config.login_paths == ("/_auth/login", "/login")


def test_the_root_path_stays_the_root_path() -> None:
    assert Config(health_path="/").health_path == "/"


def test_aliases_are_canonicalised_too() -> None:
    assert Config(login_aliases=("/login/",)).login_aliases == ("/login",)


def test_paths_that_canonicalise_to_the_same_value_are_refused() -> None:
    # Checked after normalisation, so a trailing slash cannot smuggle in a
    # duplicate route that the proxy would resolve to the same handler.
    with pytest.raises(ConfigError, match="collides with a primary path"):
        Config(login_path="/_auth/login/", login_aliases=("/_auth/login",))


def test_paths_must_be_distinct() -> None:
    with pytest.raises(ConfigError, match="must be distinct"):
        Config(check_path="/same", login_path="/same")


def test_aliases_may_not_shadow_a_primary_path() -> None:
    with pytest.raises(ConfigError, match="collides with a primary path"):
        Config(login_aliases=("/check",))


def test_alias_duplicates_are_refused() -> None:
    with pytest.raises(ConfigError, match="duplicate path"):
        Config(login_aliases=("/a", "/a"))


# -- environment shorthand -------------------------------------------------
def test_alias_environment_variable_accepts_a_comma_list() -> None:
    config = Config.load({"FORMAUTH_LOGIN_ALIASES": "/one, /two"})
    assert config.login_paths == ("/_auth/login", "/one", "/two")


@pytest.mark.parametrize("value", ["formauth", "gate_sid", "a.b-c", "x"])
def test_cookie_name_accepts_cookie_tokens(value: str) -> None:
    assert Config(cookie_name=value).cookie_name == value


@pytest.mark.parametrize("value", ["", "form auth", "a;b", "a,b", "caf\u00e9", "a=b"])
def test_cookie_name_rejects_what_a_browser_would_drop(value: str) -> None:
    with pytest.raises(ConfigError, match="not a valid cookie name"):
        Config(cookie_name=value)


def test_cookie_name_comes_from_the_environment() -> None:
    config = Config.load({"FORMAUTH_COOKIE_NAME": "gate_sid"})
    assert config.cookie_name == "gate_sid"


def test_config_reexport_is_importable_from_the_package() -> None:
    import formauth

    assert formauth.Config is Config
    assert formauth.ConfigError is ConfigError


def test_no_documented_setting_is_missing_from_the_generator() -> None:
    # The generator reads metadata off the dataclass; a field without an env
    # name and a doc string would silently drop out of the documentation.
    from dataclasses import fields

    for spec in fields(Config):
        if spec.name == "max_body":
            continue
        assert spec.metadata.get("env"), spec.name
        assert spec.metadata.get("doc"), spec.name
        assert re.fullmatch(r"FORMAUTH_[A-Z_]+", spec.metadata["env"]), spec.name
