"""Per-edge-set value-flow lookup index (FLAW-106).

The flow tracer answers thousands of source→sink reachability queries per
scan; on large repos this is the dominant Layer 3 cost.  Every query used to
(1) rebuild a ``source_expr → edges`` adjacency map and (2) linearly rescan the
full edge list twice to check that the requested endpoints are present in the
graph.  For a route handler with a large value-flow graph that work was
repeated on *every one* of the (reads x effects) and (calls x args x reads)
queries a rule sweep issues — including the tens of thousands of
inference-gap queries that never even reach the BFS.

``FunctionFlowIndex`` precomputes those structures **once** for a fixed edge
set.  The tracer caches one index per function for the lifetime of a scan
(:class:`~flawed._semantic._flow_tracer.IntraFunctionFlowTracer`), so the
per-query rebuild/rescan collapses to O(1) dictionary/set lookups.

The index is a precompute over the edge set.  The interprocedural paths index
their stitched edge set (which includes synthetic bridge edges); that set is a
pure function of the function pair, so it and its index are memoized per pair in
:mod:`flawed._semantic._flow_edge_cache`.  An edge's source counts as on every
line its span covers (L1 starts the edges of a multi-line statement at its first
line), and a trace seeds only where its source's value goes, not at the line's
other expressions.
"""

from __future__ import annotations

from collections import deque
from typing import TYPE_CHECKING

from flawed._index._types import FlowKind, ValueFlowEdge

if TYPE_CHECKING:
    from flawed._index._types import SourceSpan

_MAX_TRACE_DEPTH = 50
"""Maximum BFS depth to prevent unbounded traversal."""

PROPAGATOR_PRODUCER = "semantic_flow_propagator"
"""Producer of the edges a provider propagator adds (a proxy attribute from its resolved type)."""


class FunctionFlowIndex:
    """Precomputed source/target lookup structures over a fixed edge set.

    Built once per function (or once per transient interprocedural edge set)
    and reused across the many trace queries a single scan issues.  All
    queries are pure functions of the edge set, so the index is safe to share
    for the lifetime of a scan.
    """

    __slots__ = (
        "_by_source_expr",
        "_edges",
        "_source_expr_lines",
        "_source_lines",
        "_target_expr_lines",
        "_target_lines",
    )

    def __init__(self, edges: tuple[ValueFlowEdge, ...]) -> None:
        self._edges = edges
        by_source_expr: dict[str, list[ValueFlowEdge]] = {}
        source_lines: set[tuple[str, int]] = set()
        source_expr_lines: set[tuple[str, int, str]] = set()
        target_lines: set[tuple[str, int]] = set()
        target_expr_lines: set[tuple[str, int, str]] = set()
        for edge in edges:
            by_source_expr.setdefault(edge.source_expr, []).append(edge)
            for src in _source_lines_of(edge):
                source_lines.add(src)
                source_expr_lines.add((src[0], src[1], edge.source_expr))
            tgt = (edge.target_location.file, edge.target_location.line)
            target_lines.add(tgt)
            target_expr_lines.add((tgt[0], tgt[1], edge.target_expr))
        self._by_source_expr = by_source_expr
        self._source_lines = source_lines
        self._source_expr_lines = source_expr_lines
        self._target_lines = target_lines
        self._target_expr_lines = target_expr_lines

    @property
    def is_empty(self) -> bool:
        """Return whether the index holds no edges."""
        return not self._edges

    def has_source_node(
        self,
        source_location: SourceSpan,
        source_expr: str,
        *,
        exact: bool = False,
    ) -> bool:
        """Return whether the requested source can seed tracing.

        Mirrors the previous linear scan: an *exact* match requires an edge on
        the same line whose source expression matches (or an empty requested
        expression); a relaxed match additionally accepts any edge originating
        on the same line.
        """
        key = (source_location.file, source_location.line)
        if source_expr:
            exact_match = (key[0], key[1], source_expr) in self._source_expr_lines
        else:
            exact_match = key in self._source_lines
        if exact:
            return exact_match
        return exact_match or key in self._source_lines

    def has_sink_node(self, sink_location: SourceSpan, sink_expr: str) -> bool:
        """Return whether the requested sink is represented in the graph.

        A sink is present when it appears as some edge's target *or* as some
        edge's source (a variable use), on the same line, with a matching (or
        empty) expression.
        """
        key = (sink_location.file, sink_location.line)
        if sink_expr:
            target_hit = (key[0], key[1], sink_expr) in self._target_expr_lines
            source_hit = (key[0], key[1], sink_expr) in self._source_expr_lines
        else:
            target_hit = key in self._target_lines
            source_hit = key in self._source_lines
        return target_hit or source_hit

    def bfs_path(
        self,
        *,
        source_location: SourceSpan,
        source_expr: str,
        sink_location: SourceSpan,
        sink_expr: str,
        exact_source: bool = False,
    ) -> list[ValueFlowEdge] | None:
        """BFS over the indexed edges to find a path from source to sink.

        The graph connects edges by *expression name*: if edge A targets
        expression ``x`` and edge B sources expression ``x``, B is reachable
        from A.  This handles multi-line variable chains where L1 does not emit
        explicit def→use edges.

        Returns the ordered list of edges forming the path, or ``None`` if no
        path exists.
        """
        by_source_expr = self._by_source_expr
        sink_key = (sink_location.file, sink_location.line)

        def _visited_key(expr: str, loc: SourceSpan) -> tuple[str, str, int]:
            return (expr, loc.file, loc.line)

        def _is_sink(edge: ValueFlowEdge) -> bool:
            tgt_key = (edge.target_location.file, edge.target_location.line)
            return tgt_key == sink_key and edge.target_expr == sink_expr

        def _is_sink_use(edge: ValueFlowEdge) -> bool:
            src_key = (edge.source_location.file, edge.source_location.line)
            return src_key == sink_key and edge.source_expr == sink_expr

        def _sink_use_edge(
            use_expr: str,
            use_location: SourceSpan,
            prototype: ValueFlowEdge,
        ) -> ValueFlowEdge:
            """Represent reaching a variable use that is the source of another edge."""
            return ValueFlowEdge(
                source_expr=use_expr,
                source_location=use_location,
                target_expr=sink_expr,
                target_location=sink_location,
                kind=FlowKind.ALIAS,
                containing_function_fqn=prototype.containing_function_fqn,
                provenance=prototype.provenance,
            )

        # Seed: edges whose source_expr matches the requested source, further
        # filtered to the source location.
        start_edges = [
            edge
            for edge in by_source_expr.get(source_expr, ())
            if _covers(edge.source_location, source_location)
        ]

        if not start_edges and not exact_source:
            start_edges, whole_path = self._unmatched_source_start(
                source_location, source_expr, sink_key, sink_expr
            )
            if whole_path is not None:
                return whole_path

        visited: set[tuple[str, str, int]] = {
            _visited_key(source_expr, source_location),
        }

        queue: deque[tuple[str, SourceSpan, list[ValueFlowEdge]]] = deque()

        for edge in start_edges:
            if _is_sink_use(edge):
                return [_sink_use_edge(source_expr, source_location, edge)]
            if _is_sink(edge):
                return [edge]
            vk = _visited_key(edge.target_expr, edge.target_location)
            if vk not in visited:
                visited.add(vk)
                queue.append((edge.target_expr, edge.target_location, [edge]))

        depth = 0
        while queue and depth < _MAX_TRACE_DEPTH:
            level_size = len(queue)
            for _ in range(level_size):
                current_expr, current_loc, path = queue.popleft()

                # Follow edges whose source_expr matches the current target_expr
                for edge in by_source_expr.get(current_expr, ()):
                    if _is_sink_use(edge):
                        return [
                            *path,
                            _sink_use_edge(current_expr, current_loc, edge),
                        ]
                    new_path = [*path, edge]

                    if _is_sink(edge):
                        return new_path

                    vk = _visited_key(edge.target_expr, edge.target_location)
                    if vk not in visited:
                        visited.add(vk)
                        queue.append((edge.target_expr, edge.target_location, new_path))
            depth += 1

        return None

    def _unmatched_source_start(
        self,
        source_location: SourceSpan,
        source_expr: str,
        sink_key: tuple[str, int],
        sink_expr: str,
    ) -> tuple[list[ValueFlowEdge], list[ValueFlowEdge] | None]:
        """Start edges for a source that no edge leaves on its own line.

        Returns ``(start_edges, None)``, or ``([], path)`` when the source already is
        the sink.  A source that is a node on its line only as a target (fed by its
        operands, or by a proxy's type) starts wherever that node's value goes, never
        at its line's other expressions; the reached-sink path is an edge into it, as
        the relaxed seed would have found.  A source unknown on its line falls back to
        every edge leaving the line except a provider proxy's (``flask.wrappers.Request ->
        request.cookies``): that edge feeds the receiver, which the graph joins by name
        to its every use, so it would credit the source with all of them.
        """
        line = (source_location.file, source_location.line)
        if (*line, source_expr) not in self._target_expr_lines:
            relaxed = [
                edge
                for edge in self._edges
                if _covers(edge.source_location, source_location)
                and edge.provenance.producer != PROPAGATOR_PRODUCER
            ]
            return relaxed, None
        if line == sink_key and source_expr == sink_expr:
            into = next(
                edge
                for edge in self._edges
                if edge.target_expr == source_expr
                and (edge.target_location.file, edge.target_location.line) == line
            )
            return [], [into]
        return list(self._by_source_expr.get(source_expr, ())), None


def _source_lines_of(edge: ValueFlowEdge) -> list[tuple[str, int]]:
    """Every ``(file, line)`` the edge's source span covers."""
    span = edge.source_location
    return [(span.file, line) for line in range(span.line, max(span.line, span.end_line or 0) + 1)]


def _covers(span: SourceSpan, location: SourceSpan) -> bool:
    """Whether *span* covers *location*'s line (same file)."""
    return span.file == location.file and span.line <= location.line <= max(
        span.line, span.end_line or span.line
    )
