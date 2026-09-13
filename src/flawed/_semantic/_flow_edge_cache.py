"""Memo of the stitched edge sets behind interprocedural flow queries.

A one-hop or multi-hop trace first *stitches* the edges of the functions on the
call path plus the synthetic argument->parameter and return->call-result bridges
between them (``_one_hop_edges`` / ``_multi_hop_edges`` in
:mod:`flawed._semantic._flow_tracer`), then indexes the set
(:class:`~flawed._semantic._flow_index.FunctionFlowIndex`) and runs a BFS.

The stitched set is a pure function of the *function pair* (plus the hop limit
for multi-hop) and the tracer's immutable inputs -- never of the queried
expressions or locations.  A rule that asks many questions between the same two
functions (every read x every sink expression of a hook, repeated for each
route that runs the hook) therefore used to rebuild identical edge sets and
identical indexes, once per ``(source expression, sink expression)`` pair.  This
module lets the tracer build each one once.

Lifetime: the cache is owned by one tracer, which is owned by one repo view's
flow engine, so entries never outlive or cross the call graph, value-flow graph,
pruning and scoping they were stitched from.  Memory is bounded: the cache
holds at most ``budget`` edges in total and evicts least-recently-used entries.
An entry that does not fit is returned to its caller but not stored, which is
exactly the uncached behaviour.
"""

from __future__ import annotations

from collections import OrderedDict
from typing import TYPE_CHECKING

from flawed._semantic._flow_index import FunctionFlowIndex

if TYPE_CHECKING:
    from collections.abc import Callable, Hashable

    from flawed._index._types import ValueFlowEdge
    from flawed.core import AnalysisGap

_ENTRY_OVERHEAD = 16
"""Weight charged per entry on top of its edges, so empty sets cannot pile up."""


class StitchedEdgeSet:
    """One stitched edge set with its (already deduplicated) gaps and lazy index.

    Immutable once built, except that :attr:`index` is built on first use: the
    index is a pure function of :attr:`edges`.
    """

    __slots__ = ("_index", "edges", "gaps", "has_direct_call", "other_dead")

    def __init__(
        self,
        edges: tuple[ValueFlowEdge, ...],
        gaps: tuple[AnalysisGap, ...],
        *,
        has_direct_call: bool = True,
        other_dead: frozenset[int] = frozenset(),
    ) -> None:
        self.edges = edges
        self.gaps = gaps
        self.has_direct_call = has_direct_call
        self.other_dead = other_dead
        self._index: FunctionFlowIndex | None = None

    @property
    def indexed(self) -> bool:
        """Whether :attr:`index` has been built yet."""
        return self._index is not None

    @property
    def index(self) -> FunctionFlowIndex:
        """The flow index over :attr:`edges`, built once."""
        index = self._index
        if index is None:
            index = self._index = FunctionFlowIndex(self.edges)
        return index

    @property
    def weight(self) -> int:
        """Cost charged against the cache budget."""
        return len(self.edges) + _ENTRY_OVERHEAD


class EdgeSetCache:
    """Bounded LRU of :class:`StitchedEdgeSet` keyed by what the set depends on.

    Counters are pure observation: ``builds`` counts edge sets stitched,
    ``hits`` counts queries served from the memo, ``index_builds`` counts
    :class:`FunctionFlowIndex` constructions over stitched sets.
    """

    __slots__ = ("_budget", "_entries", "_weight", "builds", "hits", "index_builds")

    def __init__(self, budget: int) -> None:
        self._budget = budget
        self._entries: OrderedDict[Hashable, StitchedEdgeSet] = OrderedDict()
        self._weight = 0
        self.builds = 0
        self.hits = 0
        self.index_builds = 0

    def fetch(
        self,
        key: Hashable,
        build: Callable[[], tuple[StitchedEdgeSet, bool]],
    ) -> StitchedEdgeSet:
        """The set for *key*, stitching it with *build* on a miss.

        *build* returns ``(entry, cacheable)``; an entry that is not complete
        (a timed-out traversal) must report ``cacheable=False`` so a later
        query computes its own.
        """
        entry = self._entries.get(key)
        if entry is not None:
            self._entries.move_to_end(key)
            self.hits += 1
            return entry
        self.builds += 1
        entry, cacheable = build()
        if cacheable:
            self._store(key, entry)
        return entry

    def index_of(self, entry: StitchedEdgeSet) -> FunctionFlowIndex:
        """``entry.index``, counting the construction when it is the first."""
        if not entry.indexed:
            self.index_builds += 1
        return entry.index

    def _store(self, key: Hashable, entry: StitchedEdgeSet) -> None:
        weight = entry.weight
        if weight > self._budget:
            return
        self._entries[key] = entry
        self._weight += weight
        while self._weight > self._budget:
            _evicted_key, evicted = self._entries.popitem(last=False)
            self._weight -= evicted.weight

    def __len__(self) -> int:
        return len(self._entries)
