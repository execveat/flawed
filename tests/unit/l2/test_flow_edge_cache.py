"""Specs: the stitched-edge-set memo behind interprocedural flow queries.

A one-hop or multi-hop trace stitches the edges of the functions on the call
path plus argument->parameter / return->result bridges, indexes the set and runs
a BFS.  The stitched set is a pure function of the function pair (and the hop
limit), so ``IntraFunctionFlowTracer`` memoizes it -- and its index -- per pair
in a bounded cache it owns (``flawed._semantic._flow_edge_cache``).

These specs pin that the memo is invisible to answers (reachability, path,
gaps, ``ruled_out_by`` identical with the memo on, off and when hit), that it
removes the redundant builds a many-routes-share-a-hook scan used to pay, and
that it never stores what it must not (timed-out traversals), never outgrows its
budget, and never crosses tracers.
"""

from __future__ import annotations

import itertools
from typing import TYPE_CHECKING, Any

import pytest

from flawed._index._graphs import CallGraph, ValueFlowGraph
from flawed._index._types import (
    CallArgument,
    CallEdge,
    EdgeSource,
    ExtractionProvenance,
    FlowKind,
    FunctionKind,
    FunctionRecord,
    Parameter,
    ParameterKind,
    ResolutionStatus,
    SourceSpan,
    ValueFlowEdge,
)
from flawed._semantic import _flow_index
from flawed._semantic._flag_branches import ConstantArgumentPruning, _call_key
from flawed._semantic._flow_edge_cache import EdgeSetCache, StitchedEdgeSet
from flawed._semantic._flow_tracer import IntraFunctionFlowTracer

if TYPE_CHECKING:
    from flawed.flow import FlowTrace

_Query = dict[str, Any]
"""Keyword arguments of one tracer query (source/sink location, expression, function)."""


def _prov() -> ExtractionProvenance:
    return ExtractionProvenance(producer="test", producer_version="0.0.0", artifact="test")


def _span(line: int) -> SourceSpan:
    return SourceSpan(file="app.py", line=line, column=0, end_line=line, end_column=5)


def _edge(
    src: str,
    src_line: int,
    tgt: str,
    tgt_line: int,
    fn: str,
    kind: FlowKind = FlowKind.ASSIGN,
) -> ValueFlowEdge:
    return ValueFlowEdge(
        source_expr=src,
        source_location=_span(src_line),
        target_expr=tgt,
        target_location=_span(tgt_line),
        kind=kind,
        containing_function_fqn=fn,
        provenance=_prov(),
    )


def _function(fqn: str, params: tuple[Parameter, ...] = ()) -> FunctionRecord:
    return FunctionRecord(
        fqn=fqn,
        name=fqn.rsplit(".", 1)[-1],
        file="app.py",
        line=1,
        params=params,
        decorator_names=(),
        decorator_fqns=(),
        kind=FunctionKind.TOP_LEVEL,
        is_method=False,
        is_nested=False,
        is_async=False,
        parent_class=None,
        location=_span(1),
        provenance=_prov(),
    )


def _param(name: str, line: int) -> Parameter:
    return Parameter(
        name=name,
        annotation=None,
        default=None,
        kind=ParameterKind.POSITIONAL_OR_KEYWORD,
        position=0,
        location=_span(line),
    )


def _call(caller: str, callee: str | None, line: int, expr: str, *args: str) -> CallEdge:
    return CallEdge(
        caller_fqn=caller,
        callee_fqn=callee,
        arguments=tuple(
            CallArgument(position=i, keyword=None, expression=a, location=_span(line))
            for i, a in enumerate(args)
        ),
        resolution=ResolutionStatus.RESOLVED if callee else ResolutionStatus.UNRESOLVED,
        source=EdgeSource.AST,
        unresolved_reason=None if callee else "dynamic dispatch",
        location=_span(line),
        provenance=_prov(),
        call_expression=expr,
    )


_ROUTES = 12
_LEAF = "mod.leaf"
_EXTRACT = "mod.extract"
_HOOK = "mod.before_request"
_DEAD_LINE = 23


class _World:
    """A hook ``before_request -> extract -> leaf`` plus many routes sharing ``extract``.

    ``leaf`` reads the request; ``extract`` returns what ``leaf`` returns and
    carries a ``strict`` branch whose line 23 is dead under the hook's
    ``extract(strict=True)`` (constant-flag pruning); ``before_request`` decides
    on what ``extract`` returned and also makes one call L1 could not resolve (a
    gap on the path).  Every ``route_i`` calls ``extract`` unpruned and decides
    on its result.  So many routes reach the same helper functions, as routes
    sharing lifecycle hooks do in a real app.
    """

    def __init__(self) -> None:
        edges = [
            # leaf: request -> token -> return
            _edge("request.args['t']", 11, "token", 11, _LEAF),
            _edge("token", 12, "return", 13, _LEAF, FlowKind.RETURN),
            # extract: leaf() -> raw -> return, plus the strict-only branch
            _edge("leaf()", 21, "raw", 21, _EXTRACT),
            _edge("raw", 22, "return", 22, _EXTRACT, FlowKind.RETURN),
            _edge(
                "request.args['u']", _DEAD_LINE, "return", _DEAD_LINE, _EXTRACT, FlowKind.RETURN
            ),
            # hook: extract(...) -> user -> branch
            _edge("extract(strict=True)", 31, "user", 31, _HOOK),
            _edge("user", 32, "if", 32, _HOOK),
        ]
        calls = [
            _call(_EXTRACT, _LEAF, 21, "leaf"),
            _call(_HOOK, _EXTRACT, 31, "extract", "True"),
            _call(_HOOK, None, 33, "handlers[name]()"),
        ]
        functions = [
            _function(_LEAF),
            _function(_EXTRACT, (_param("strict", 20),)),
            _function(_HOOK),
        ]
        self.routes = [f"mod.route_{i}" for i in range(_ROUTES)]
        for i, route in enumerate(self.routes):
            line = 100 + 10 * i
            edges += [
                _edge("extract()", line, "who", line, route),
                _edge("who", line + 1, "if", line + 1, route),
            ]
            calls.append(_call(route, _EXTRACT, line, "extract"))
            functions.append(_function(route))
        self.edges = tuple(edges)
        self.calls = tuple(calls)
        self.functions = tuple(functions)
        self.fqns = (_LEAF, _EXTRACT, _HOOK, *self.routes)
        # ``extract(strict=True)`` can never run the ``strict``-only line.
        self.pruning_map = {_call_key(calls[1]): frozenset({_DEAD_LINE})}

    def tracer(self, *, budget: int | None, pruned: bool = True) -> IntraFunctionFlowTracer:
        return IntraFunctionFlowTracer(
            ValueFlowGraph(self.edges),
            call_graph=CallGraph(self.calls),
            functions=self.functions,
            pruning=ConstantArgumentPruning(self.pruning_map if pruned else {}),
            edge_set_budget=budget,
        )

    def endpoints(
        self, fn: str
    ) -> tuple[list[tuple[SourceSpan, str]], list[tuple[SourceSpan, str]]]:
        """(source endpoints, sink endpoints) of *fn*'s own edges."""
        own = [e for e in self.edges if e.containing_function_fqn == fn]
        sources = list(dict.fromkeys((e.source_location, e.source_expr) for e in own))
        sinks = list(dict.fromkeys((e.target_location, e.target_expr) for e in own))
        return sources, sinks


def _observed(trace: FlowTrace) -> tuple[object, ...]:
    """Everything a rule can read off a trace, in comparable form."""
    return (
        trace.reachable,
        tuple((s.location, s.expression, s.description, s.kind) for s in trace.steps),
        trace.gaps,
        trace.ruled_out_by,
    )


def _all_queries(world: _World) -> list[_Query]:
    """Every (source endpoint, sink endpoint) for every ordered function pair."""
    queries: list[_Query] = []
    for source_fn, sink_fn in itertools.permutations(world.fqns, 2):
        sources, _ = world.endpoints(source_fn)
        _, sinks = world.endpoints(sink_fn)
        queries.extend(
            {
                "source_location": src_loc,
                "source_expr": src_expr,
                "sink_location": sink_loc,
                "sink_expr": sink_expr,
                "source_fn_fqn": source_fn,
                "sink_fn_fqn": sink_fn,
            }
            for (src_loc, src_expr), (sink_loc, sink_expr) in itertools.product(sources, sinks)
        )
    return queries


@pytest.fixture(scope="module")
def world() -> _World:
    return _World()


class TestAnswersAreIdentical:
    """The memo changes no answer: on, off, cold and hit all agree, field by field."""

    @pytest.mark.parametrize("pruned", [True, False], ids=["pruned", "unpruned"])
    @pytest.mark.parametrize("exact_source", [False, True])
    @pytest.mark.parametrize("reverse", [False, True], ids=["forward", "reversed"])
    def test_memo_on_equals_memo_off_equals_second_ask(
        self, world: _World, *, pruned: bool, exact_source: bool, reverse: bool
    ) -> None:
        # Forward and reversed, because which set a function pair warms first decides
        # which wrongly keyed set a later pair would inherit.
        cached = world.tracer(budget=None, pruned=pruned)
        uncached = world.tracer(budget=0, pruned=pruned)
        queries = _all_queries(world)
        assert len(queries) > 800  # not a vacuous sweep
        if reverse:
            queries.reverse()

        outcomes: set[tuple[bool, bool, bool]] = set()
        for query in queries:
            for method in ("trace_one_hop", "trace_multi_hop"):
                want = _observed(getattr(uncached, method)(**query, exact_source=exact_source))
                cold = _observed(getattr(cached, method)(**query, exact_source=exact_source))
                warm = _observed(getattr(cached, method)(**query, exact_source=exact_source))
                assert cold == want, (method, query)
                assert warm == want, (method, query)
                outcomes.add((bool(want[0]), bool(want[2]), bool(want[3])))

        # The sweep reaches every outcome that matters: a proven flow, an honest gap,
        # a pruning proof (``ruled_out_by``), and a plain negative.
        assert (True, True, False) in outcomes or (True, False, False) in outcomes
        assert any(gaps for _reach, gaps, _ruled in outcomes)
        if pruned:
            assert any(ruled for _reach, _gaps, ruled in outcomes)
        assert (False, False, False) in outcomes

    def test_pruning_changes_answers_and_the_memo_keeps_that_difference(
        self, world: _World
    ) -> None:
        """The memo is per tracer, so pruned and unpruned tracers never share an answer."""
        dead: _Query = {
            "source_location": _span(_DEAD_LINE),
            "source_expr": "request.args['u']",
            "sink_location": _span(32),
            "sink_expr": "if",
            "source_fn_fqn": _EXTRACT,
            "sink_fn_fqn": _HOOK,
        }
        pruned = world.tracer(budget=None, pruned=True)
        plain = world.tracer(budget=None, pruned=False)
        pruned_trace = pruned.trace_multi_hop(**dead)
        plain_trace = plain.trace_multi_hop(**dead)
        assert pruned_trace.reachable is False
        assert pruned_trace.ruled_out_by  # proven: the hook's call never runs line 23
        assert plain_trace.reachable is True
        # Asking again is a hit and still the same answers.
        assert _observed(pruned.trace_multi_hop(**dead)) == _observed(pruned_trace)
        assert _observed(plain.trace_multi_hop(**dead)) == _observed(plain_trace)

    def test_gaps_stay_attached_to_every_result_they_affect(self, world: _World) -> None:
        """The hook's unresolved call is a gap on every trace through it, hit or miss."""
        tracer = world.tracer(budget=None)
        query: _Query = {
            "source_location": _span(11),
            "source_expr": "request.args['t']",
            "sink_location": _span(32),
            "sink_expr": "if",
            "source_fn_fqn": _LEAF,
            "sink_fn_fqn": _HOOK,
        }
        first = tracer.trace_multi_hop(**query)
        second = tracer.trace_multi_hop(**query)
        assert first.reachable is True
        assert any("unresolved call target" in gap.message for gap in first.gaps)
        assert second.gaps == first.gaps
        # A *different* expression pair over the same functions is a hit too, and
        # carries the same gaps: they belong to the edge set, not to the query.
        other = tracer.trace_multi_hop(**{**query, "source_expr": "token"})
        assert tracer.edge_set_stats[1] >= 2
        assert other.gaps == first.gaps


class TestRedundantBuildsAreGone:
    """Routes sharing a hook no longer rebuild its edge set and index per query."""

    def _scan(self, world: _World, tracer: IntraFunctionFlowTracer) -> None:
        """What a rule does: for each route, every expression pair over the hook's functions."""
        hook_sources, _ = world.endpoints(_LEAF)
        _, hook_sinks = world.endpoints(_HOOK)
        for route in world.routes:
            _, route_sinks = world.endpoints(route)
            for (src_loc, src_expr), (sink_loc, sink_expr) in itertools.product(
                hook_sources, hook_sinks
            ):
                tracer.trace_multi_hop(
                    source_location=src_loc,
                    source_expr=src_expr,
                    sink_location=sink_loc,
                    sink_expr=sink_expr,
                    source_fn_fqn=_LEAF,
                    sink_fn_fqn=_HOOK,
                )
            for (src_loc, src_expr), (sink_loc, sink_expr) in itertools.product(
                hook_sources, route_sinks
            ):
                tracer.trace_multi_hop(
                    source_location=src_loc,
                    source_expr=src_expr,
                    sink_location=sink_loc,
                    sink_expr=sink_expr,
                    source_fn_fqn=_LEAF,
                    sink_fn_fqn=route,
                )

    def _count_index_constructions(
        self, monkeypatch: pytest.MonkeyPatch, world: _World, budget: int | None
    ) -> tuple[int, tuple[int, int, int]]:
        constructions = 0
        original = _flow_index.FunctionFlowIndex.__init__

        def counting(
            self: _flow_index.FunctionFlowIndex, edges: tuple[ValueFlowEdge, ...]
        ) -> None:
            nonlocal constructions
            constructions += 1
            original(self, edges)

        tracer = world.tracer(budget=budget)
        monkeypatch.setattr(_flow_index.FunctionFlowIndex, "__init__", counting)
        self._scan(world, tracer)
        return constructions, tracer.edge_set_stats

    def test_edge_sets_and_indexes_are_built_once_per_function_pair(
        self, world: _World, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        sources, _ = world.endpoints(_LEAF)
        _, hook_sinks = world.endpoints(_HOOK)
        _, route_sinks = world.endpoints(world.routes[0])
        pairs_per_route = len(sources) * (len(hook_sinks) + len(route_sinks))
        total_queries = _ROUTES * pairs_per_route
        assert pairs_per_route > 4

        off_indexes, off_stats = self._count_index_constructions(monkeypatch, world, budget=0)
        on_indexes, on_stats = self._count_index_constructions(monkeypatch, world, budget=None)

        # Memo off: every query stitches its own edge set and index (the old cost).
        assert off_stats == (total_queries, 0, total_queries)
        assert off_indexes == total_queries
        # Memo on: one set + index for (leaf, hook) shared by all routes, and one
        # per (leaf, route_i) -- a build per distinct function pair.
        distinct_pairs = 1 + _ROUTES
        assert on_stats == (distinct_pairs, total_queries - distinct_pairs, distinct_pairs)
        assert on_indexes == distinct_pairs
        assert on_indexes * 5 < off_indexes

    def test_one_hop_pairs_are_shared_too(self, world: _World) -> None:
        tracer = world.tracer(budget=None)
        sources, _ = world.endpoints(_EXTRACT)
        _, sinks = world.endpoints(_HOOK)
        count = 0
        for _route in world.routes:
            for (src_loc, src_expr), (sink_loc, sink_expr) in itertools.product(sources, sinks):
                tracer.trace_one_hop(
                    source_location=src_loc,
                    source_expr=src_expr,
                    sink_location=sink_loc,
                    sink_expr=sink_expr,
                    source_fn_fqn=_EXTRACT,
                    sink_fn_fqn=_HOOK,
                )
                count += 1
        builds, hits, indexes = tracer.edge_set_stats
        assert (builds, hits) == (1, count - 1)
        assert indexes == 1


class TestWhatTheMemoMustNotKeep:
    def test_a_timed_out_traversal_is_never_stored(self, world: _World) -> None:
        """A clock-truncated set is incomplete and nondeterministic: report, don't keep."""
        tracer = world.tracer(budget=None)
        query: _Query = {
            "source_location": _span(11),
            "source_expr": "request.args['t']",
            "sink_location": _span(32),
            "sink_expr": "if",
            "source_fn_fqn": _LEAF,
            "sink_fn_fqn": _HOOK,
        }
        timed_out = tracer.trace_multi_hop(**query, timeout=0.0)
        assert any("timed out" in gap.message for gap in timed_out.gaps)
        assert timed_out.reachable is False
        assert tracer.edge_set_stats[:2] == (1, 0)

        # Nothing was kept, so a later (default-timeout) query computes the full set.
        complete = tracer.trace_multi_hop(**query)
        assert complete.reachable is True
        assert not any("timed out" in gap.message for gap in complete.gaps)
        assert tracer.edge_set_stats[:2] == (2, 0)

        # And the complete set never answers a query that asked for another time budget.
        again = tracer.trace_multi_hop(**query, timeout=0.0)
        assert any("timed out" in gap.message for gap in again.gaps)
        assert _observed(tracer.trace_multi_hop(**query)) == _observed(complete)

    def test_the_timeout_gap_names_the_querys_own_file(self, world: _World) -> None:
        """The one place a query's location enters an edge set is a timeout gap's file."""
        tracer = world.tracer(budget=None)
        uncached = world.tracer(budget=0)
        query: _Query = {
            "source_location": _span(11),
            "source_expr": "request.args['t']",
            "sink_location": _span(32),
            "sink_expr": "if",
            "source_fn_fqn": _LEAF,
            "sink_fn_fqn": _HOOK,
            "timeout": 0.0,
        }
        elsewhere: _Query = {
            **query,
            "source_location": SourceSpan(
                file="other.py", line=11, column=0, end_line=11, end_column=5
            ),
        }
        for asked in (query, elsewhere, query):
            ours = tracer.trace_multi_hop(**asked)
            assert _observed(ours) == _observed(uncached.trace_multi_hop(**asked))
            files = {gap.affected_file for gap in ours.gaps if "timed out" in gap.message}
            assert files == {asked["source_location"].file}

    def test_the_hop_limit_is_part_of_the_key(self) -> None:
        """A set stitched under a smaller hop limit stops short; the memo must not reuse it."""
        calls = (
            _call("mod.a", "mod.b", 5, "b"),
            _call("mod.a", "mod.c", 6, "c"),
            _call("mod.c", "mod.d", 15, "d"),
        )
        edges = (
            _edge("data", 20, "return", 21, "mod.b", FlowKind.RETURN),
            _edge("b()", 5, "res", 5, "mod.a"),
            _edge("d()", 15, "r", 15, "mod.c"),
            _edge("secret", 30, "return", 31, "mod.d", FlowKind.RETURN),
        )
        functions = tuple(_function(f"mod.{name}") for name in "abcd")

        def tracer(budget: int | None) -> IntraFunctionFlowTracer:
            return IntraFunctionFlowTracer(
                ValueFlowGraph(edges),
                call_graph=CallGraph(calls),
                functions=functions,
                edge_set_budget=budget,
            )

        cached, uncached = tracer(None), tracer(0)
        query: _Query = {
            "source_location": _span(20),
            "source_expr": "data",
            "sink_location": _span(5),
            "sink_expr": "res",
            "source_fn_fqn": "mod.b",
            "sink_fn_fqn": "mod.a",
        }
        shallow = cached._multi_hop_edge_set(
            source_fn_fqn="mod.a",
            sink_fn_fqn="mod.b",
            source_location=_span(20),
            max_hops=1,
            timeout=2.0,
        )
        deep = cached._multi_hop_edge_set(
            source_fn_fqn="mod.a",
            sink_fn_fqn="mod.b",
            source_location=_span(20),
            max_hops=2,
            timeout=2.0,
        )
        assert shallow is not deep
        assert len(deep.edges) > len(shallow.edges)  # hop 2 reaches mod.d's edges
        for hops in (1, 2, 1, 2):
            assert _observed(cached.trace_multi_hop(**query, max_hops=hops)) == _observed(
                uncached.trace_multi_hop(**query, max_hops=hops)
            )

    def test_a_tracer_never_sees_another_tracers_sets(self, world: _World) -> None:
        """The memo lives on the tracer, so graphs that differ never share answers."""
        query: _Query = {
            "source_location": _span(11),
            "source_expr": "request.args['t']",
            "sink_location": _span(32),
            "sink_expr": "if",
            "source_fn_fqn": _LEAF,
            "sink_fn_fqn": _HOOK,
        }
        whole = world.tracer(budget=None)
        assert whole.trace_multi_hop(**query).reachable is True

        severed_edges = tuple(e for e in world.edges if e.target_expr != "user")
        severed = IntraFunctionFlowTracer(
            ValueFlowGraph(severed_edges),
            call_graph=CallGraph(world.calls),
            functions=world.functions,
            pruning=ConstantArgumentPruning(world.pruning_map),
        )
        assert severed.trace_multi_hop(**query).reachable is False
        assert whole.trace_multi_hop(**query).reachable is True  # and not the other way round

    def test_default_budget_is_on_and_zero_disables(self, world: _World) -> None:
        assert len(world.tracer(budget=None)._edge_sets._entries) == 0
        off = world.tracer(budget=0)
        _, sinks = world.endpoints(_HOOK)
        sources, _ = world.endpoints(_LEAF)
        for (src_loc, src_expr), (sink_loc, sink_expr) in itertools.product(sources, sinks):
            off.trace_multi_hop(
                source_location=src_loc,
                source_expr=src_expr,
                sink_location=sink_loc,
                sink_expr=sink_expr,
                source_fn_fqn=_LEAF,
                sink_fn_fqn=_HOOK,
            )
        assert len(off._edge_sets) == 0
        assert off.edge_set_stats[1] == 0


class TestBoundedMemory:
    def _set(self, edge_count: int) -> StitchedEdgeSet:
        edges = tuple(_edge(f"a{i}", i + 1, f"b{i}", i + 1, "mod.f") for i in range(edge_count))
        return StitchedEdgeSet(edges, ())

    def test_least_recently_used_entry_is_evicted_within_the_budget(self) -> None:
        cache = EdgeSetCache(budget=3 * self._set(10).weight)
        for key in ("a", "b", "c"):
            cache.fetch(key, lambda: (self._set(10), True))
        cache.fetch("a", lambda: pytest.fail("a must still be cached"))  # touch a: b is now LRU
        cache.fetch("d", lambda: (self._set(10), True))
        assert len(cache) == 3
        cache.fetch("a", lambda: pytest.fail("a was most recently used"))
        cache.fetch("c", lambda: pytest.fail("c was more recent than b"))
        builds_before = cache.builds
        cache.fetch("b", lambda: (self._set(10), True))
        assert cache.builds == builds_before + 1  # b was the one evicted

    def test_an_entry_larger_than_the_budget_is_returned_but_not_kept(self) -> None:
        cache = EdgeSetCache(budget=50)
        big = self._set(100)
        assert cache.fetch("big", lambda: (big, True)) is big
        assert len(cache) == 0
        assert cache.builds == 1
        assert cache.fetch("big", lambda: (big, True)) is big
        assert cache.builds == 2

    def test_uncacheable_entries_are_not_kept(self) -> None:
        cache = EdgeSetCache(budget=10_000)
        cache.fetch("partial", lambda: (self._set(3), False))
        assert len(cache) == 0

    def test_results_stay_correct_when_the_budget_forces_constant_eviction(
        self, world: _World
    ) -> None:
        tiny = world.tracer(budget=60)  # holds a couple of sets at a time
        uncached = world.tracer(budget=0)
        for query in _all_queries(world)[::3]:
            for method in ("trace_one_hop", "trace_multi_hop"):
                assert _observed(getattr(tiny, method)(**query)) == _observed(
                    getattr(uncached, method)(**query)
                ), (method, query)
        assert 0 < len(tiny._edge_sets) <= 3
        assert tiny.edge_set_stats[0] > len(tiny._edge_sets)  # evictions did happen
