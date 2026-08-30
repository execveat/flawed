from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from flawed.findings import load_findings

if TYPE_CHECKING:
    from pathlib import Path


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


def _doc(path: Path, findings: list[dict[str, Any]], *, gap_summary: Any = None) -> Path:
    doc = {"findings": findings}
    if gap_summary is not None:
        doc["gap_summary"] = gap_summary
    path.write_text(json.dumps(doc))
    return path


def test_gap_summary_is_loaded_from_native_document(tmp_path: Path) -> None:
    collection = load_findings(
        _doc(
            tmp_path / "scan.json",
            [_finding("value-flow", severity="high", fingerprint="a", file="app/a.py", line=10)],
            gap_summary={
                "distinct": 2,
                "relocated": 5,
                "gaps": [
                    {
                        "kind": "inference_failure",
                        "affected_file": "app/a.py",
                        "affected_function": "f",
                        "message": "x",
                        "finding_count": 3,
                    },
                    {
                        "kind": "inference_failure",
                        "affected_file": "app/a.py",
                        "affected_function": "g",
                        "message": "y",
                        "finding_count": 1,
                    },
                    {
                        "kind": "inference_failure",
                        "affected_file": "app/b.py",
                        "affected_function": None,
                        "message": "z",
                        "finding_count": 1,
                    },
                ],
            },
        )
    )
    assert collection.gap_summary
    assert collection.gap_summary.distinct == 3
    assert collection.gap_summary.relocated == 5
    assert collection.gap_summary.by_file() == {"app/a.py": 2, "app/b.py": 1}
    assert collection.gap_summary.top_files(1) == [("app/a.py", 2)]


def test_gap_summary_survives_filtering(tmp_path: Path) -> None:
    collection = load_findings(
        _doc(
            tmp_path / "scan.json",
            [
                _finding("value-flow", severity="high", fingerprint="a", file="app/a.py", line=10),
                _finding("value-flow", severity="low", fingerprint="b", file="app/a.py", line=11),
            ],
            gap_summary={
                "distinct": 2,
                "relocated": 5,
                "gaps": [
                    {
                        "kind": "inference_failure",
                        "affected_file": "app/a.py",
                        "affected_function": "f",
                        "message": "x",
                        "finding_count": 3,
                    }
                ],
            },
        )
    )
    filtered = collection.min_severity("low")
    assert filtered.gap_summary
    assert filtered.gap_summary.distinct == collection.gap_summary.distinct


def test_gap_summary_absent_defaults_to_empty(tmp_path: Path) -> None:
    collection = load_findings(
        _doc(
            tmp_path / "scan.json",
            [_finding("value-flow", severity="high", fingerprint="a", file="app/a.py", line=10)],
        )
    )
    assert not collection.gap_summary
    assert collection.gap_summary.distinct == 0
    assert collection.gap_summary.by_file() == {}


def test_gap_summary_malformed_block_is_ignored(tmp_path: Path) -> None:
    collection = load_findings(
        _doc(
            tmp_path / "scan.json",
            [_finding("value-flow", severity="high", fingerprint="a", file="app/a.py", line=10)],
            gap_summary=5,
        )
    )
    assert not collection.gap_summary
    assert collection.gap_summary.distinct == 0
