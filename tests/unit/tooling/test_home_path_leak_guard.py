"""Tests for the home-path leak guard in the quality gate."""

from __future__ import annotations

from typing import TYPE_CHECKING

from tools import quality

if TYPE_CHECKING:
    from pathlib import Path

    import pytest


def _run_guard(
    monkeypatch: pytest.MonkeyPatch,
    *,
    root: Path,
    targets: tuple[str, ...],
    tracked_files: tuple[Path, ...],
) -> quality.CheckResult:
    monkeypatch.setattr(quality, "ROOT", root)
    monkeypatch.setattr(quality, "_tracked_text_files", lambda _scope: tracked_files)
    scope = quality.build_scope(list(targets), root=root)
    return quality._run_home_path_leak(scope)


def test_flags_real_home_path_leak(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "app.py"
    # Build the leak literal in parts so THIS test file does not itself trip the
    # guard it exercises (the guard scans tracked source, including this file).
    leak = "/Users/" + "alice/project/x.py"
    target.write_text(f"path = '{leak}'\n", encoding="utf-8")

    result = _run_guard(
        monkeypatch,
        root=tmp_path,
        targets=(str(target),),
        tracked_files=(target,),
    )

    assert result.name == "home-path-leak"
    assert not result.ok
    assert f"app.py:1: path = '{leak}'" in result.detail


def test_does_not_flag_placeholder_or_regex_pattern_lines(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = tmp_path / "docs.md"
    target.write_text(
        'docs: /Users/<name>/\npattern = r"/Users/[^/]+/"\n',
        encoding="utf-8",
    )

    result = _run_guard(
        monkeypatch,
        root=tmp_path,
        targets=(str(target),),
        tracked_files=(target,),
    )

    assert result.name == "home-path-leak"
    assert result.ok
    assert result.detail == ""


def test_passes_clean_directory_without_home_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clean_a = tmp_path / "clean" / "app.py"
    clean_b = tmp_path / "docs" / "notes.txt"
    clean_a.parent.mkdir(parents=True)
    clean_b.parent.mkdir(parents=True)
    clean_a.write_text("print('hello')\n", encoding="utf-8")
    clean_b.write_text("No home paths here.\n", encoding="utf-8")

    result = _run_guard(
        monkeypatch,
        root=tmp_path,
        targets=(str(tmp_path),),
        tracked_files=(clean_a, clean_b),
    )

    assert result.name == "home-path-leak"
    assert result.ok
    assert result.detail == ""
