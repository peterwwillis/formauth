"""The entry point: argument handling and the one-line failure contract.

Only failure paths are exercised here: a successful `main()` serves forever, and
that behaviour is covered by the socket-level tests and the e2e harness. The
health probe lives in test_health.py.
"""

from __future__ import annotations

import signal
import threading
import tomllib
from pathlib import Path

import pytest

from formauth import __version__
from formauth.__main__ import _install_signal_handlers, main


def test_signal_handlers_are_skipped_off_the_main_thread(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """signal.signal() raises ValueError off the main thread; embedding must work."""
    before = signal.getsignal(signal.SIGTERM)
    failures: list[BaseException] = []

    def embed() -> None:
        try:
            _install_signal_handlers(None)  # type: ignore[arg-type]
        except BaseException as exc:  # pragma: no cover - the bug this guards
            failures.append(exc)

    thread = threading.Thread(target=embed)
    thread.start()
    thread.join(timeout=5)

    assert failures == []
    assert signal.getsignal(signal.SIGTERM) is before
    assert "signal handlers not installed" in capsys.readouterr().out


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
    assert "--healthcheck" in out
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
    # Guards against the entry point, the package and pyproject disagreeing.
    # Read from pyproject rather than repeating a literal: a version bump must
    # not need a test edit, and the Makefile checks the same pair.
    project = tomllib.loads((Path(__file__).resolve().parents[1] / "pyproject.toml").read_text())
    assert __version__ == project["project"]["version"]
