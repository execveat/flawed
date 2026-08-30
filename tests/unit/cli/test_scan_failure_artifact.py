"""Machine-readable stdout on scan failure in --json mode (FLAW-382).

A redirected ``flawed scan … --json > out.json`` must never leave a 0-byte
artifact when the pipeline errors — downstream tooling needs to distinguish
"crashed" from "zero findings".
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest
from click.testing import CliRunner

import flawed._cli.app as cli_app
from flawed._cli._observability import OverallTimeoutError
from flawed._cli.pipeline import EXIT_INTERNAL, EXIT_TIMEOUT, PipelineError
from flawed._config.lock import LockHeldError
from flawed._config.paths import RepoIdentity

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


class _NoopLock:
    def __init__(self, *_args: object, **_kwargs: object) -> None:
        pass

    def __enter__(self) -> _NoopLock:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None


@pytest.fixture
def stub_scan_lock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli_app, "RepoLock", _NoopLock)


@pytest.mark.parametrize(
    ("exc_factory", "expected_exit"),
    [
        (
            lambda repo: PipelineError("rules: import failed: No module named '_lib'"),
            EXIT_INTERNAL,
        ),
        (lambda repo: LockHeldError(RepoIdentity.from_path(repo)), EXIT_INTERNAL),
        (lambda _repo: OverallTimeoutError(60), EXIT_TIMEOUT),
    ],
)
def test_scan_failure_emits_error_document_in_json_mode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    stub_scan_lock: None,
    exc_factory: Callable[[Path], BaseException],
    expected_exit: int,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")

    exc = exc_factory(repo)

    def fake_run_scan(**_kwargs: object) -> int:
        raise exc

    monkeypatch.setattr(cli_app, "run_scan", fake_run_scan)

    result = CliRunner().invoke(cli_app.cli, ["scan", str(repo), "--json"])
    assert result.exit_code == expected_exit
    assert result.stdout.strip(), "machine mode must emit a non-empty stdout document"
    payload = json.loads(result.stdout)
    assert payload["schema"] == "flawed/error/v1"
    assert payload["error"]["type"] == type(exc).__name__
    assert payload["exit_code"] == expected_exit


def test_scan_failure_human_mode_has_no_error_document(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    stub_scan_lock: None,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")

    def fake_run_scan(**_kwargs: object) -> int:
        raise PipelineError("rules: import failed: No module named '_lib'")

    monkeypatch.setattr(cli_app, "run_scan", fake_run_scan)

    result = CliRunner().invoke(cli_app.cli, ["scan", str(repo)])
    assert result.exit_code == EXIT_INTERNAL
    assert "flawed/error/v1" not in result.stdout
