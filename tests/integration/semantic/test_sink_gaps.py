"""Specs: ``scope.sinks()`` never turns "could not tell" into "no sink".

``scope.sinks()`` keeps only the declared sinks an input read is proven to reach.
A declared sink whose reachability the flow engine could not decide (every read's
trace to it stopped short, at least one at an analysis gap) is not returned, but
its trace gaps are: ``scope.sinks().gaps``.  Iteration, ``len`` and truthiness are
unchanged, so existing rules keep working.

Fixture: tests/fixtures/apps/semantic/flask_sink_gaps/.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from flawed.core import GapKind
from tests.helpers.artifact_fixtures import load_fixture

if TYPE_CHECKING:
    from flawed.repo import RepoView
    from flawed.route import Route


@pytest.fixture(scope="module")
def sink_gaps() -> RepoView:
    return load_fixture("semantic/flask_sink_gaps")


def _route(repo: RepoView, endpoint: str) -> Route:
    return repo.routes.where(lambda route: route.endpoint == endpoint).one()


class TestSinkGaps:
    """``scope.sinks().gaps`` carries what kept an undecided sink out."""

    def test_undecided_sink_surfaces_its_gap(self, sink_gaps: RepoView) -> None:
        sinks = _route(sink_gaps, "preview").full_stack.sinks()

        # The lambda call stops the trace: the sink is not proven reached...
        assert list(sinks) == []
        assert not sinks
        # ... but the collection says it could not tell, instead of a silent "no",
        # naming the opaque renderer the trace could not follow.
        assert sinks.gaps
        assert {gap.kind for gap in sinks.gaps} == {GapKind.VALUE_FLOW_INCOMPLETE}
        assert any("renderer" in (gap.affected_function or "") for gap in sinks.gaps)

    def test_gaps_follow_kind_filter(self, sink_gaps: RepoView) -> None:
        scope = _route(sink_gaps, "preview").full_stack

        assert scope.sinks(kind="XSS").gaps
        assert scope.sinks(kind="SQL_INJECTION").gaps == ()

    def test_gaps_shown_in_repr(self, sink_gaps: RepoView) -> None:
        sinks = _route(sink_gaps, "preview").full_stack.sinks()

        assert f"gaps={len(sinks.gaps)}" in repr(sinks)

    def test_reached_sink_unchanged(self, sink_gaps: RepoView) -> None:
        sinks = _route(sink_gaps, "direct").full_stack.sinks()

        assert [sink.kind for sink in sinks] == ["XSS"]
        assert bool(sinks)
        # Only candidates left out contribute gaps; a proven sink carries none.
        assert sinks.gaps == ()

    def test_union_keeps_both_operands_gaps(self, sink_gaps: RepoView) -> None:
        undecided = _route(sink_gaps, "preview").full_stack.sinks()
        reached = _route(sink_gaps, "direct").full_stack.sinks()

        union = reached | undecided

        assert [sink.kind for sink in union] == ["XSS"]
        assert set(union.gaps) == set(undecided.gaps)
