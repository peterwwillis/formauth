"""The health probe must not depend on the environment it runs in."""

from __future__ import annotations

import socket
from pathlib import Path

import pytest

from formauth.__main__ import health_url, main
from formauth.config import Config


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


def _closed_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def test_health_probe_never_uses_an_http_proxy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A container with HTTP_PROXY set must still report healthy.

    The probe is pointed at a closed port while http_proxy points at a socket we
    are listening on: if the proxy is consulted, it receives the request; if the
    probe is proxy-free, the connection is refused and the socket stays silent.
    """
    proxy = socket.socket()
    try:
        proxy.bind(("127.0.0.1", 0))
        proxy.listen(1)
        proxy.settimeout(0.5)
        proxy_port = proxy.getsockname()[1]
        monkeypatch.setenv("http_proxy", f"http://127.0.0.1:{proxy_port}")
        monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{proxy_port}")

        config = tmp_path / "closed.toml"
        config.write_text(f"port = {_closed_port()}\n", encoding="utf-8")
        assert main(["--healthcheck", "--config", str(config)]) == 1

        with pytest.raises(TimeoutError):
            proxy.accept()
    finally:
        proxy.close()


def test_healthcheck_fails_when_nothing_listens(tmp_path: Path) -> None:
    config = tmp_path / "closed.toml"
    config.write_text(f"port = {_closed_port()}\n", encoding="utf-8")
    assert main(["--healthcheck", "--config", str(config)]) == 1


def test_healthcheck_reports_bad_configuration_as_a_startup_error(tmp_path: Path) -> None:
    config = tmp_path / "bad.toml"
    config.write_text('health_path = "relative"\n', encoding="utf-8")
    assert main(["--healthcheck", "--config", str(config)]) == 2
