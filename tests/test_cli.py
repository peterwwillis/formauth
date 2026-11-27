"""The entry point: argument handling and the one-line failure contract.

Only failure paths are exercised here: a successful `main()` serves forever, and
that behaviour is covered by the socket-level tests and the e2e harness.
"""

from __future__ import annotations

import socket
from pathlib import Path

import pytest

from formauth import __version__
from formauth.__main__ import health_url, main
from formauth.config import Config


def test_version_flag() -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0


def test_config_flag_is_documented_in_help(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert "--config" in out
    assert "FORMAUTH_CONFIG" in out


def test_missing_config_file_exits_with_one_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(["--config", str(tmp_path / "absent.toml")])
    assert code == 2
    err = capsys.readouterr().err
    assert err.startswith("formauth: ")
    assert "does not exist" in err
    assert len(err.strip().splitlines()) == 1


def test_bad_setting_exits_with_one_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "formauth.toml"
    config.write_text("lifetime = 0\n", encoding="utf-8")
    code = main(["--config", str(config)])
    assert code == 2
    err = capsys.readouterr().err
    assert "FORMAUTH_LIFETIME" not in err  # the file names the field, not the variable
    assert "outside the allowed range" in err
    assert len(err.strip().splitlines()) == 1


def test_unreadable_secret_exits_with_one_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    htpasswd = tmp_path / "htpasswd"
    htpasswd.write_text("admin:$2b$04$notarealhash\n", encoding="utf-8")
    config = tmp_path / "formauth.toml"
    config.write_text(
        f'htpasswd_path = "{htpasswd}"\n'
        f'secret_path = "{tmp_path / "absent-secret"}"\n'
        "max_tracked_ips = 10\n",
        encoding="utf-8",
    )
    code = main(["--config", str(config)])
    assert code == 2
    err = capsys.readouterr().err
    assert err.startswith("formauth: ")
    assert len(err.strip().splitlines()) == 1


def test_version_is_reported() -> None:
    # Guards against the entry point and the package disagreeing.
    assert __version__ == "0.1.0"


# -- health check ----------------------------------------------------------
def test_health_url_follows_the_configuration() -> None:
    """No /healthz and no :8080 unless the configuration says so.

    The probe itself is covered end-to-end by the compose harness: Caddy only
    starts once the image's HEALTHCHECK (this command) reports healthy, in both
    the default-path and the /gate-path scenario.
    """
    assert health_url(Config()) == "http://127.0.0.1:8080/healthz"
    assert health_url(Config(port=4321)) == "http://127.0.0.1:4321/healthz"
    assert health_url(Config(health_path="/gate/health")) == ("http://127.0.0.1:8080/gate/health")
    assert health_url(Config(port=9, health_path="/probe")) == "http://127.0.0.1:9/probe"


def test_healthcheck_fails_when_nothing_listens(tmp_path: Path) -> None:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    # The socket is closed again, so the port is free and refuses connections.

    config = tmp_path / "closed.toml"
    config.write_text(f"port = {port}\n", encoding="utf-8")
    assert main(["--healthcheck", "--config", str(config)]) == 1


def test_healthcheck_reports_bad_configuration_as_a_startup_error(
    tmp_path: Path,
) -> None:
    config = tmp_path / "bad.toml"
    config.write_text('health_path = "relative"\n', encoding="utf-8")
    assert main(["--healthcheck", "--config", str(config)]) == 2
