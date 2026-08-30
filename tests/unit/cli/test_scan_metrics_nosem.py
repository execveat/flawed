"""FLAW-397: the scan summary must say WHY rules were 0-loaded under --no-semantic.

A ``scan --rules-dir X --no-semantic`` loads no rules (L3 rule execution needs the
L2 model, which ``--no-semantic`` skips). Before this, the summary read
"Rules: 0 loaded ... COMPLETE" with no hint the flag was the cause — indistinguishable
from "your rules matched nothing". The metric ``rules_skipped_no_semantic`` drives an
explicit note; these tests pin its presence/absence in the rendered summary.
"""

from __future__ import annotations

import io

from flawed._cli._observability import ScanMetrics
from flawed._cli.output import Console


def _summary(metrics: ScanMetrics) -> str:
    err = io.StringIO()
    Console(json_mode=False, stdout=io.StringIO(), stderr=err).show_scan_metrics(metrics)
    return err.getvalue()


def test_note_present_when_rules_skipped_by_no_semantic() -> None:
    out = _summary(ScanMetrics(target="repo", rules_skipped_no_semantic=True))
    assert "--semantic" in out
    assert "skipped under --no-semantic" in out


def test_note_absent_on_a_normal_semantic_run() -> None:
    out = _summary(ScanMetrics(target="repo", rules_loaded=5, rules_executed=5))
    assert "skipped under --no-semantic" not in out


def test_note_absent_when_no_rules_requested_even_without_semantic() -> None:
    # Plain index-only run (no --rules-dir): 0 loaded is expected, no note needed.
    out = _summary(ScanMetrics(target="repo", rules_skipped_no_semantic=False))
    assert "skipped under --no-semantic" not in out
