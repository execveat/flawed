"""Internal robustness of the semantic build.

- Constant-flag pruning parses project files for rebinding only when some
  function actually branches on a flag parameter, and then only once.
- A route without attached registration state reports no registered check
  instead of raising.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flawed._semantic import _flag_branches
from flawed._semantic._enriched import EnrichedRoute
from flawed._semantic._flag_branches import ConstantArgumentPruning
from flawed.core import Location, Provenance
from flawed.function import Function, FunctionKind
from flawed.route import HttpMethod
from tests.helpers.artifact_fixtures import load_index

if TYPE_CHECKING:
    import pytest

    from flawed._index import CodeIndex


def _counting_rebound(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    calls: list[int] = []
    real = _flag_branches._rebound_names

    def spy(idx: CodeIndex) -> frozenset[str]:
        calls.append(1)
        return real(idx)

    monkeypatch.setattr(_flag_branches, "_rebound_names", spy)
    return calls


class TestReboundNamesAreLazy:
    def test_not_computed_without_flag_tests(self, monkeypatch: pytest.MonkeyPatch) -> None:
        calls = _counting_rebound(monkeypatch)
        pruning = ConstantArgumentPruning.from_index(
            load_index("semantic/flask_entity_write_bounds")
        )
        assert calls == []
        assert not pruning

    def test_computed_once_when_flag_tests_exist(self, monkeypatch: pytest.MonkeyPatch) -> None:
        idx = load_index("semantic/flask_flag_soundness")
        eager = ConstantArgumentPruning.from_index(idx)
        calls = _counting_rebound(monkeypatch)
        lazy = ConstantArgumentPruning.from_index(idx)
        assert calls == [1]
        assert lazy
        # Same decisions as before the spy: laziness changes cost, not results.
        assert {call: lazy.dead_lines(call) for call in idx.call_graph.edges} == {
            call: eager.dead_lines(call) for call in idx.call_graph.edges
        }


def test_route_without_registration_state_is_unprotected() -> None:
    provenance = Provenance(source_layer="L2", origin_phase="test", confidence=1.0)
    location = Location(file="app.py", line=1, column=0)
    handler = Function(
        fqn="app.index",
        name="index",
        params=(),
        kind=FunctionKind.TOP_LEVEL,
        parent_class=None,
        parent_function=None,
        location=location,
        provenance=provenance,
    )
    route = EnrichedRoute(
        endpoint="index",
        url_rule="/",
        methods=frozenset({HttpMethod.GET}),
        handler=handler,
        group=None,
        location=location,
        provenance=provenance,
    )
    assert route.protected_by("CSRF") is None
