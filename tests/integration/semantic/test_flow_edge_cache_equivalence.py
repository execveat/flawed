"""Specs: the stitched-edge-set memo changes no flow answer on real fixtures.

``IntraFunctionFlowTracer`` memoizes the interprocedural edge set (and its flow
index) per function pair.  Here a rule-style sweep -- every input read against
every decision operand, effect value and call argument in each route's
``full_stack``, via ``trace_flow_to`` and ``preserves_whole_value_to`` -- runs
over committed fixtures with the memo on and with it off, and the two must agree
on everything a rule can read: reachability, the path, the gaps and
``ruled_out_by``.  The fixtures were chosen for what the sweep must exercise:

- ``flask_flag_soundness``, ``flask_csrf_token_header_check``: constant-flag
  pruning, so ``ruled_out_by`` proofs and pruned edge sets (FLAW-433);
- ``flask_decision_provenance``, ``flask_indirect``, ``oauth_claim_interproc``,
  ``flask_real_world_gaps``: multi-hop provenance and honest gaps;
- ``flask_csrf_lifecycle``, ``flask_csrf_relaxes``: lifecycle hooks shared by
  several routes -- the shape the memo exists for.

The memo is switched off per view by building it with a zero budget, so the "off"
view runs the original build-per-query path.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from flawed._semantic import _flow_index, _flow_tracer
from tests.helpers.artifact_fixtures import load_fixture
from tests.helpers.flow_queries import collect_observations

if TYPE_CHECKING:
    from flawed._index._types import ValueFlowEdge
    from flawed.repo import RepoView

# fixture -> what its sweep must demonstrably contain, so the comparison is not vacuous.
FIXTURES: dict[str, frozenset[str]] = {
    "flask_flag_soundness": frozenset({"reachable", "gaps", "ruled_out_by"}),
    "flask_csrf_token_header_check": frozenset({"reachable", "gaps", "ruled_out_by"}),
    "flask_decision_provenance": frozenset({"reachable", "gaps"}),
    "flask_indirect": frozenset({"reachable", "gaps"}),
    "flask_real_world_gaps": frozenset({"reachable", "gaps"}),
    "oauth_claim_interproc": frozenset({"reachable", "gaps"}),
    "flask_csrf_lifecycle": frozenset({"reachable", "gaps"}),
    "flask_csrf_relaxes": frozenset({"reachable", "gaps"}),
}


def _open(name: str, *, memo: bool, monkeypatch: pytest.MonkeyPatch) -> RepoView:
    with monkeypatch.context() as patch:
        if not memo:
            patch.setattr(_flow_tracer, "_EDGE_SET_CACHE_BUDGET", 0)
        return load_fixture(f"semantic/{name}")


def _engine(repo: RepoView):
    return repo._flow_engine  # type: ignore[attr-defined]


@pytest.mark.parametrize("name", sorted(FIXTURES))
def test_flow_answers_are_identical_with_and_without_the_memo(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    memo_on = _open(name, memo=True, monkeypatch=monkeypatch)
    memo_off = _open(name, memo=False, monkeypatch=monkeypatch)
    assert memo_on is not memo_off  # artifact loads are never shared, so two engines

    # Count every FunctionFlowIndex construction during each view's own sweep: an
    # independent cross-check of the memo's own ``index_builds`` counter.
    constructions = {"on": 0, "off": 0, "again": 0}
    phase = "off"
    original = _flow_index.FunctionFlowIndex.__init__

    def counting(self: _flow_index.FunctionFlowIndex, edges: tuple[ValueFlowEdge, ...]) -> None:
        constructions[phase] += 1
        original(self, edges)

    monkeypatch.setattr(_flow_index.FunctionFlowIndex, "__init__", counting)
    expected = collect_observations(memo_off)
    phase = "on"
    actual = collect_observations(memo_on)
    on_stats = _engine(memo_on).flow_edge_set_stats
    phase = "again"

    assert actual == expected
    # Ask everything again with the engine's own per-handle-pair caches emptied, so
    # the tracer is queried again and now answers from its warm memo: same answers.
    engine = _engine(memo_on)
    engine._trace_cache.clear()
    engine._derived_from_trace_cache.clear()
    assert collect_observations(memo_on) == expected
    assert engine.flow_edge_set_stats[1] > on_stats[1]  # the second sweep hit the memo
    assert engine.flow_edge_set_stats[0] == on_stats[0]  # ... and stitched nothing new

    # The sweep covers what this fixture was chosen for.
    traces = [observation[2] for observation in expected]
    seen = {
        label
        for label, present in (
            ("reachable", any(t[0] for t in traces)),  # type: ignore[index]
            ("gaps", any(t[2] for t in traces)),  # type: ignore[index]
            ("ruled_out_by", any(t[3] for t in traces)),  # type: ignore[index]
        )
        if present
    }
    assert FIXTURES[name] <= seen
    assert len(expected) > 5

    # Same stitched sets requested either way; the memo builds each distinct one once.
    off_builds, off_hits, off_indexes = _engine(memo_off).flow_edge_set_stats
    on_builds, on_hits, on_indexes = on_stats
    assert off_hits == 0
    assert on_builds + on_hits == off_builds
    assert on_hits > 0
    assert on_builds < off_builds
    assert on_indexes < off_indexes
    assert constructions["off"] - constructions["on"] == off_indexes - on_indexes
    assert constructions["on"] > 0
