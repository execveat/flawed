"""Honest gaps for route-shaped decorators nothing could type (FLAW-409).

The ``imported_receiver`` fixture's ``views_unresolved.py`` leg carries
``@mystery.route("/ghost")`` where ``mystery`` is imported from a module that
does not exist in the repo: no oracle fact, no LEGB resolution, no alias-layer
route.  Previously this decorator vanished without a trace — the charter-worst
silent miss.  It must now surface as a ``SYMBOL_UNRESOLVED`` gap while still
producing no route (gap only — never a fabricated URL).
"""

from __future__ import annotations

from flawed.core import AnalysisGap, GapKind
from tests.helpers.artifact_fixtures import load_fixture

_ORIGIN = "route_decorator_matching"


def _route_decorator_gaps() -> list[AnalysisGap]:
    rv = load_fixture("imported_receiver")
    return [
        gap
        for gap in rv.gaps
        if gap.source_error is not None and gap.source_error.startswith(_ORIGIN)
    ]


def test_unresolvable_route_decorator_emits_gap() -> None:
    """``@mystery.route("/ghost")`` with an untypeable receiver gaps honestly."""
    gaps = _route_decorator_gaps()
    assert len(gaps) == 1
    (gap,) = gaps
    assert gap.kind is GapKind.SYMBOL_UNRESOLVED
    assert gap.affected_file is not None
    assert gap.affected_file.endswith("views_unresolved.py")
    assert "'mystery'" in gap.message
    assert "1 route-shaped" in gap.message


def test_dynamic_rule_site_not_counted() -> None:
    """The non-literal ``@mystery.route(compute_rule())`` site stays out of scope."""
    (gap,) = _route_decorator_gaps()
    # Exactly one literal site (line of the /ghost decorator) is recorded.
    assert gap.source_error is not None
    assert gap.source_error.count("line") == 1


def test_no_route_fabricated_for_unresolvable_receiver() -> None:
    """Gap only: the route set is exactly the three modelled legs, no /ghost."""
    rv = load_fixture("imported_receiver")
    assert {r.url_rule for r in rv.routes} == {
        "/imported",
        "/local-module-form",
        "/ambiguous",
    }


def test_alias_resolved_decorator_not_double_reported() -> None:
    """``/ambiguous`` is modelled via the alias layer: no gap for its receiver."""
    for gap in _route_decorator_gaps():
        assert gap.affected_file is not None
        assert not gap.affected_file.endswith("views_amb.py")
