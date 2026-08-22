"""FLAW-329: the basedpyright probe pins its analysis interpreter.

The oracle must pass ``--pythonpath`` (engine interpreter by default) on every
invocation so import resolution cannot vary with the launcher's
``PATH``/``VIRTUAL_ENV``. These tests capture the assembled argv by monkeypatching
the managed-process runner — no subprocess is ever spawned.
"""

from __future__ import annotations

import subprocess
import sys
from typing import TYPE_CHECKING

from flawed import _process
from flawed._index._type_enrichment import BasedPyrightOracle, TypeQuery
from flawed._index._types import SourceSpan

if TYPE_CHECKING:
    from pathlib import Path

    import pytest


def _query() -> TypeQuery:
    return TypeQuery(
        expression="value",
        location=SourceSpan(file="app.py", line=1, column=0, end_line=1, end_column=5),
        reveal_after_line=1,
        containing_function_fqn=None,
    )


def _capture_managed_process_run(
    monkeypatch: pytest.MonkeyPatch,
) -> list[tuple[str, ...]]:
    captured: list[tuple[str, ...]] = []

    def fake_run(
        command: tuple[str, ...],
        **kwargs: object,
    ) -> subprocess.CompletedProcess[str]:
        captured.append(command)
        return subprocess.CompletedProcess(args=list(command), returncode=0, stdout="", stderr="")

    # flawed._index._type_enrichment imports flawed._process as `managed_process`;
    # both names bind the same module object, so patching the canonical module is
    # seen by the oracle (and keeps mypy's no_implicit_reexport happy).
    monkeypatch.setattr(_process, "run", fake_run)
    return captured


def _pythonpath_value(argv: tuple[str, ...]) -> str:
    index = argv.index("--pythonpath")
    return argv[index + 1]


def _write_one_line_workspace_file(tmp_path: Path) -> Path:
    app_path = tmp_path / "app.py"
    app_path.write_text("value = 1\n", encoding="utf-8")
    return app_path


def test_probe_command_pins_engine_interpreter(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    captured = _capture_managed_process_run(monkeypatch)
    _write_one_line_workspace_file(tmp_path)

    oracle = BasedPyrightOracle()
    oracle.run(tmp_path, (_query(),))

    assert captured
    argv = captured[0]
    assert _pythonpath_value(argv) == sys.executable
    app_path_index = next(index for index, arg in enumerate(argv) if arg.endswith("app.py"))
    assert argv.index("--pythonpath") < app_path_index


def test_probe_command_respects_python_path_override(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    captured = _capture_managed_process_run(monkeypatch)
    _write_one_line_workspace_file(tmp_path)

    oracle = BasedPyrightOracle(python_path="/opt/custom/python")
    oracle.run(tmp_path, (_query(),))

    argv = captured[0]
    assert _pythonpath_value(argv) == "/opt/custom/python"


def test_custom_command_still_pinned(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    captured = _capture_managed_process_run(monkeypatch)
    _write_one_line_workspace_file(tmp_path)

    oracle = BasedPyrightOracle(command=("fake-basedpyright",))
    oracle.run(tmp_path, (_query(),))

    argv = captured[0]
    assert argv[0] == "fake-basedpyright"
    assert argv[1:3] == ("--pythonpath", sys.executable)
