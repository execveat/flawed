"""Source-context rendering + severity/path filters in ``flawed explore`` (FLAW-386).

Covers the reusable :meth:`FindingRecord.source` (used by both ``explore`` and
``shell``), the ``format_listing`` source rendering, the filter composition in
``explore_results``, and the ``flawed explore`` CLI flags. Findings are built as
self-contained results documents on disk (no scan), mirroring
``test_findings_exploration.py``.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from click.testing import CliRunner

from flawed._cli.app import cli
from flawed._cli.explore import explore_results, format_listing, make_show
from flawed.findings import FindingRecord, load_findings
from flawed.severity import Severity

if TYPE_CHECKING:
    from pathlib import Path

    import pytest

_SOURCE = """\
from flask import Flask, request

app = Flask(__name__)


@app.route("/login", methods=["POST"])
def login():
    pw = request.form["password"]
    return check(pw)
"""


def _finding(
    rule_id: str,
    *,
    severity: str,
    fingerprint: str,
    file: str,
    line: int,
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "rule_path": f"/rules/{rule_id}.py",
        "fingerprint": fingerprint,
        "severity": severity,
        "route_endpoint": "views.login",
        "summary": "summary text",
        "location": {"file": file, "line": line},
        "evidence": [],
        "gaps": [],
        "suppressed": False,
    }


def _doc(path: Path, findings: list[dict[str, Any]]) -> Path:
    path.write_text(json.dumps({"findings": findings}), encoding="utf-8")
    return path


def _repo(tmp_path: Path) -> Path:
    """A tiny repo with one source file at ``app/views.py``."""
    src = tmp_path / "app" / "views.py"
    src.parent.mkdir(parents=True, exist_ok=True)
    src.write_text(_SOURCE, encoding="utf-8")
    return tmp_path


# ── FindingRecord.source ──────────────────────────────────────────


def test_source_renders_window_with_marker(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    rec = load_findings(
        _doc(
            tmp_path / "s.json",
            [_finding("r", severity="high", fingerprint="a", file="app/views.py", line=7)],
        )
    ).one()
    snippet = rec.source(root, context=2)
    assert snippet is not None
    lines = snippet.splitlines()
    # 2 lines of context either side of line 7 → lines 5..9 (full window).
    assert len(lines) == 5
    marked = [ln for ln in lines if ln.lstrip().startswith(">")]
    assert len(marked) == 1
    assert "def login" in marked[0]  # the finding line (7)
    assert "7 |" in marked[0]


def test_source_none_without_location(tmp_path: Path) -> None:
    rec = FindingRecord(
        rule_id="r",
        fingerprint="a",
        severity=Severity.HIGH,
        route_endpoint="e",
        summary="s",
        location=None,
    )
    assert rec.source(tmp_path) is None


def test_source_none_when_file_missing(tmp_path: Path) -> None:
    rec = load_findings(
        _doc(
            tmp_path / "s.json",
            [_finding("r", severity="high", fingerprint="a", file="does/not/exist.py", line=3)],
        )
    ).one()
    assert rec.source(tmp_path, context=2) is None


# ── format_listing source rendering ───────────────────────────────


def test_format_listing_includes_source(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    coll = load_findings(
        _doc(
            tmp_path / "s.json",
            [_finding("r", severity="high", fingerprint="a", file="app/views.py", line=8)],
        )
    )
    out = format_listing(coll, top=10, source_root=root, context=1)
    assert "pw = request.form" in out
    assert "> " in out  # marker present


def test_format_listing_notes_unavailable_source(tmp_path: Path) -> None:
    coll = load_findings(
        _doc(
            tmp_path / "s.json",
            [_finding("r", severity="high", fingerprint="a", file="gone.py", line=3)],
        )
    )
    out = format_listing(coll, top=10, source_root=tmp_path, context=1)
    assert "source unavailable" in out
    assert "gone.py" in out


def test_format_listing_no_context_is_plain(tmp_path: Path) -> None:
    coll = load_findings(
        _doc(
            tmp_path / "s.json",
            [_finding("r", severity="high", fingerprint="a", file="app/views.py", line=8)],
        )
    )
    out = format_listing(coll, top=10)
    assert "pw = request.form" not in out  # no source without context


# ── explore_results filters ───────────────────────────────────────


def _mixed(tmp_path: Path) -> Path:
    return _doc(
        tmp_path / "m.json",
        [
            _finding("r1", severity="high", fingerprint="a", file="app/views.py", line=8),
            _finding("r2", severity="low", fingerprint="b", file="api/routes.py", line=3),
            _finding("r3", severity="critical", fingerprint="c", file="api/admin.py", line=5),
        ],
    )


def test_explore_results_severity_filter(tmp_path: Path) -> None:
    out = explore_results(
        _mixed(tmp_path),
        group_by=None,
        rule=None,
        severity="high",
        diff=None,
        top=10,
        interactive=False,
    )
    assert out is not None
    assert "r1" in out
    assert "r2" not in out and "r3" not in out


def test_explore_results_min_severity_filter(tmp_path: Path) -> None:
    out = explore_results(
        _mixed(tmp_path),
        group_by=None,
        rule=None,
        min_severity="high",
        diff=None,
        top=10,
        interactive=False,
    )
    assert out is not None
    assert "r1" in out and "r3" in out  # high + critical
    assert "r2" not in out  # low excluded


def test_explore_results_path_filter(tmp_path: Path) -> None:
    out = explore_results(
        _mixed(tmp_path),
        group_by=None,
        rule=None,
        path="api/",
        diff=None,
        top=10,
        interactive=False,
    )
    assert out is not None
    assert "r2" in out and "r3" in out
    assert "r1" not in out  # app/views.py excluded


# ── CLI end-to-end ────────────────────────────────────────────────


def test_cli_min_severity_and_context(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    doc = _doc(
        tmp_path / "scan.json",
        [
            _finding("r1", severity="high", fingerprint="a", file="app/views.py", line=8),
            _finding("r2", severity="low", fingerprint="b", file="app/views.py", line=3),
        ],
    )
    result = CliRunner().invoke(
        cli,
        [
            "explore",
            str(doc),
            "--min-severity",
            "high",
            "--context",
            "2",
            "--source-root",
            str(root),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "r1" in result.output
    assert "r2" not in result.output  # low filtered out
    assert "pw = request.form" in result.output  # source context shown


def test_cli_path_filter(tmp_path: Path) -> None:
    doc = _mixed(tmp_path)
    result = CliRunner().invoke(cli, ["explore", str(doc), "--path", "api/"])
    assert result.exit_code == 0, result.output
    assert "r2" in result.output and "r3" in result.output
    assert "r1" not in result.output


# ── make_show REPL helper (shared by explore's REPL and `flawed shell`) ──


def test_make_show_prints_source_context(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _repo(tmp_path)
    coll = load_findings(
        _doc(
            tmp_path / "s.json",
            [_finding("r", severity="high", fingerprint="a", file="app/views.py", line=8)],
        )
    )
    make_show(root)(coll, context=1)
    out = capsys.readouterr().out
    assert "pw = request.form" in out  # source rendered
    assert ">" in out  # finding-line marker


def test_make_show_composes_with_filters(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # The whole point of a REPL listing: filter, then show. context=0 keeps this
    # independent of which source files exist on disk.
    coll = load_findings(_mixed(tmp_path))
    make_show(_repo(tmp_path))(coll.min_severity("high"), context=0)
    out = capsys.readouterr().out
    assert "r1" in out and "r3" in out  # high + critical
    assert "r2" not in out  # low excluded


def test_make_show_none_root_is_honest(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # No source_root (e.g. an explore REPL before --source-root): never crash,
    # never silently omit — an honest "source unavailable" note.
    coll = load_findings(
        _doc(
            tmp_path / "s.json",
            [_finding("r", severity="high", fingerprint="a", file="app/views.py", line=8)],
        )
    )
    make_show(None)(coll, context=1)
    out = capsys.readouterr().out
    assert "source unavailable" in out
