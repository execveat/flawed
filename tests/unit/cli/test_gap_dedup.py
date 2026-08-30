"""Gap payload dedup (FLAW-383).

A finding's ``gaps`` come from ``Route.gaps``, which unions the handler with
every transitively-reachable function — so on a real repo each finding drags in
the whole reachable set's ambient inference failures (measured 101x duplication;
a single finding carrying 344 gaps; ~79k entries).  Serialization now keeps only
a finding's *own* gaps inline — a gap attributed to a function that sits in a
file the finding directly cites — and relocates the rest (the file-level
inference flood and gaps on reachable functions in other files) once into a
run-level ``gap_summary``.  Placement changes; no gap is dropped.

The partition keys on ``Location`` data only, never on the evidence *fact* (the
results cache slims ``.fact`` away — ``result_cache._slim_finding`` — so a
fact-based key would silently relocate every gap on a warm/cached rerun).  These
tests pin both halves, the cache-robust criterion, and the fidelity invariant,
constructing findings directly (no ``open_repo``/``build_index``).
"""

from __future__ import annotations

from pathlib import Path
from typing import cast

from flawed._cli.output import (
    _build_gap_summary,
    _finding_to_dict,
    _partition_finding_gaps,
)
from flawed._cli.rules import RuleFinding
from flawed.core import AnalysisGap, GapKind, Location
from flawed.evidence import Evidence, EvidenceFact, Finding


class _Fact:
    """Opaque EvidenceFact stand-in — intentionally exposes no ``.function``.

    Mirrors a cache-slimmed fact: the partition must not depend on it.
    """


def _loc(file: str, line: int = 1) -> Location:
    return Location(file=file, line=line, column=0)


def _gap(
    file: str | None,
    func: str | None,
    msg: str = "unknown",
) -> AnalysisGap:
    return AnalysisGap(
        kind=GapKind.INFERENCE_FAILURE,
        message=msg,
        affected_file=file,
        affected_function=func,
    )


def _finding(
    *,
    endpoint: str,
    own_file: str,
    evidence_files: tuple[str, ...] = (),
    gaps: tuple[AnalysisGap, ...] = (),
) -> Finding:
    evidence = tuple(
        Evidence(
            fact=cast("EvidenceFact", _Fact()),
            description=f"ev {f}",
            location=_loc(f),
        )
        for f in evidence_files
    )
    return Finding(
        route_endpoint=endpoint,
        summary=f"finding on {endpoint}",
        evidence_items=evidence,
        location=_loc(own_file),
        gaps=gaps,
    )


def _rule_finding(finding: Finding, rule_id: str = "r01") -> RuleFinding:
    return RuleFinding(rule_id=rule_id, rule_path=Path("r01.py"), finding=finding)


def _keys(gaps: object) -> set[tuple[str | None, ...]]:
    assert isinstance(gaps, list)
    return {(g["kind"], g["affected_file"], g["affected_function"], g["message"]) for g in gaps}


def test_own_is_function_attributed_gap_in_a_cited_file() -> None:
    own = _gap("app/handler.py", "app.handler.h", "on cited handler file")
    flood = _gap("app/handler.py", None, "file-level inference flood")  # no function
    reachable = _gap("app/models.py", "app.models.q", "reachable, other file")
    finding = _finding(
        endpoint="api.h",
        own_file="app/handler.py",
        gaps=(own, flood, reachable),
    )
    kept, ambient = _partition_finding_gaps(finding)
    assert kept == [own]
    assert ambient == [flood, reachable]


def test_evidence_file_counts_as_cited() -> None:
    # A function gap in a file cited only through the evidence chain is own.
    ev_gap = _gap("app/auth.py", "app.auth.login", "cited via evidence")
    reachable = _gap("app/models.py", "app.models.q", "reachable only")
    finding = _finding(
        endpoint="api.thing",
        own_file="app/thing.py",
        evidence_files=("app/auth.py",),
        gaps=(ev_gap, reachable),
    )
    kept, ambient = _partition_finding_gaps(finding)
    assert kept == [ev_gap]
    assert ambient == [reachable]


def test_partition_ignores_the_evidence_fact() -> None:
    # The fact exposes nothing; correctness must come from locations alone
    # (cache-slimmed findings have no .fact).
    own = _gap("app/h.py", "app.h.fn", "own")
    f = _finding(endpoint="a", own_file="app/h.py", gaps=(own,))
    assert [g.message for g in _partition_finding_gaps(f)[0]] == ["own"]


def test_finding_dict_emits_only_own_gaps() -> None:
    own = _gap("app/h.py", "app.h.fn", "own")
    flood = _gap("app/h.py", None, "flood")
    payload = _finding_to_dict(
        _rule_finding(_finding(endpoint="api.h", own_file="app/h.py", gaps=(own, flood)))
    )
    assert _keys(payload["gaps"]) == {("inference_failure", "app/h.py", "app.h.fn", "own")}


def test_gap_summary_dedups_ambient_with_counts() -> None:
    # The SAME reachable gap lands on two findings -> one summary entry, count 2.
    shared = _gap("app/models.py", "app.models.User.q", "shared reachable")
    f1 = _finding(endpoint="a", own_file="app/a.py", gaps=(shared,))
    f2 = _finding(endpoint="b", own_file="app/b.py", gaps=(shared,))
    summary = _build_gap_summary([_rule_finding(f1), _rule_finding(f2)])
    assert summary is not None
    assert summary["distinct"] == 1
    assert summary["relocated"] == 2
    gaps = summary["gaps"]
    assert isinstance(gaps, list)
    assert gaps[0]["finding_count"] == 2
    assert gaps[0]["affected_function"] == "app.models.User.q"


def test_clean_scan_has_no_summary() -> None:
    own = _gap("app/a.py", "app.a.h", "own only")
    f = _finding(endpoint="a", own_file="app/a.py", gaps=(own,))
    assert _build_gap_summary([_rule_finding(f)]) is None


def test_fidelity_no_gap_information_lost() -> None:
    # union(every finding's inline own gaps, the summary's distinct gaps) must
    # equal the original distinct gap set: relocated, never dropped.
    g_own_a = _gap("app/a.py", "app.a.h", "own a")
    g_flood = _gap("app/a.py", None, "flood")
    g_reach = _gap("app/models.py", "app.models.q", "reachable")
    g_own_b = _gap("app/b.py", "app.b.h", "own b")
    fa = _finding(endpoint="a", own_file="app/a.py", gaps=(g_own_a, g_flood, g_reach))
    fb = _finding(endpoint="b", own_file="app/b.py", gaps=(g_own_b, g_reach))
    rfs = [_rule_finding(fa), _rule_finding(fb)]

    original = {
        (g.kind.value, g.affected_file, g.affected_function, g.message)
        for f in (fa, fb)
        for g in f.gaps
    }

    inline: set[tuple[str | None, ...]] = set()
    for rf in rfs:
        inline |= _keys(_finding_to_dict(rf)["gaps"])

    summary = _build_gap_summary(rfs)
    assert summary is not None
    summary_gaps = summary["gaps"]
    assert isinstance(summary_gaps, list)
    summarized = {
        (g["kind"], g["affected_file"], g["affected_function"], g["message"]) for g in summary_gaps
    }

    assert inline | summarized == original
