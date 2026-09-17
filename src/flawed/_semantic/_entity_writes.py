"""Attribute writes on session-tracked ORM entities are database writes.

An ORM unit of work (SQLAlchemy ``Session``) tracks the objects it loads; an
attribute write on one is a pending UPDATE that the next commit persists::

    current_user.display_name = request.form.get("display_name")
    db.session.commit()  # UPDATE users SET display_name = ...

The commit has no operand, so before this pass the write was invisible as a
persistent effect.  Provider knowledge drives it:

* ``EffectCallPattern.loads_entity`` -- calls returning a tracked entity
  (``Session.get``, ``Query.first``, ``db.get_or_404`` ...);
* ``EffectCallPattern.persists_entities`` -- calls that write the tracked
  entities' pending changes (``Session.commit`` / ``flush``);
* ``StateProxyPattern.loaded_by`` -- a proxy whose object a registered callback
  returns (a login manager's ``current_user`` is what its user loader returns).

A write ``obj.attr = value`` followed in the same function by a persisting call
becomes a ``DB_WRITE`` effect on ``obj.attr`` when ``obj`` is provably a tracked
entity: a local bound from an entity-loading call in that function, or a proxy
whose loader returns one.  When ``obj`` cannot be shown to be tracked, the write
yields an analysis gap instead of an effect -- never a silent guess either way.
An object the function itself hands to a database-writing call (a new row's
``db.session.add(obj)``) is tracked from then on, so its attribute writes are
``DB_WRITE`` effects too -- the add alone would record the row but not which
values reach it.  A commit reached only through a helper chain deeper than
:data:`_MAX_COMMIT_HOPS` is not followed: the write yields a gap naming the bound.
Writing ``proxy.attr`` also reads the proxy, so that read is emitted too
(the store context hides it from the ordinary proxy-read conversion).
"""

from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING

from flawed._index._types import AccessKind, CallEdge, DecoratorFact
from flawed._semantic._conversion_utils import call_expression as _call_expression
from flawed._semantic._conversion_utils import location as _location
from flawed._semantic._matching import _resolve_attribute_receiver
from flawed._semantic.providers import DispatchPattern, EffectCallPattern, StateProxyPattern
from flawed.core import AnalysisGap, GapKind, Provenance
from flawed.effects import Effect, EffectCategory, StateScope

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping, Sequence

    from flawed._index import CodeIndex
    from flawed._index._types import AttributeAccess, ValueFlowEdge
    from flawed._semantic._provider_engine import ProviderMatch
    from flawed.function import Function

_PROVENANCE = Provenance(
    source_layer="L2",
    origin_phase="entity_attribute_writes",
    confidence=0.85,
    supporting_facts=(
        "attribute write on a session-tracked entity followed by a persisting call",
    ),
)
_WRITE_KINDS = frozenset({AccessKind.ATTR, AccessKind.AUGMENTED})
_MAX_FLOW_STEPS = 64
_MAX_COMMIT_HOPS = 3


def convert_entity_attribute_writes(
    idx: CodeIndex,
    functions_by_fqn: Mapping[str, Function],
    matches: Sequence[ProviderMatch],
) -> tuple[list[Effect], list[AnalysisGap]]:
    """``DB_WRITE`` effects (and proxy reads) for committed writes on tracked entities."""
    loads, persists = _unit_of_work_calls(matches)
    if not persists:
        return [], []

    edges_by_fn: dict[str | None, list[ValueFlowEdge]] = defaultdict(list)
    for edge in idx.value_flow.edges:
        edges_by_fn[edge.containing_function_fqn].append(edge)
    proxies = _entity_proxies(matches, loads, edges_by_fn)

    staged = _staged_objects(matches)
    effects: list[Effect] = []
    gaps: list[AnalysisGap] = []
    for fact, within_bound in _committed_writes(idx, persists):
        function = functions_by_fqn.get(fact.containing_function_fqn or "")
        if function is None:
            continue
        if not within_bound:
            gaps.append(_hop_bound_gap(fact))
            continue
        proxy = proxies.get(_resolve_attribute_receiver(fact, idx))
        if proxy is None:
            tracked = _loaded_local(fact, loads, edges_by_fn)
        else:
            tracked, proxy_key = proxy
            if tracked:
                # Writing ``proxy.attr`` loads the proxy: the principal is read here.
                effects.append(_proxy_read(fact, function, proxy_key))
        # An object this function passes to a database write (a new row added to
        # the session) is tracked by that call, whatever it was bound from.
        if tracked or (fact.containing_function_fqn, fact.target_expr) in staged:
            effects.append(_entity_write(fact, function))
        else:
            gaps.append(_untracked_gap(fact))
    return effects, gaps


def _unit_of_work_calls(
    matches: Sequence[ProviderMatch],
) -> tuple[dict[str, list[CallEdge]], dict[str, list[int]]]:
    """Per function: its entity-loading calls, and the lines of its persisting calls."""
    loads: dict[str, list[CallEdge]] = defaultdict(list)
    persists: dict[str, list[int]] = defaultdict(list)
    for match in matches:
        descriptor, fact = match.descriptor, match.source_fact
        if isinstance(descriptor, EffectCallPattern) and isinstance(fact, CallEdge):
            if descriptor.loads_entity:
                loads[fact.caller_fqn].append(fact)
            if descriptor.persists_entities:
                persists[fact.caller_fqn].append(fact.location.line)
    return loads, persists


def _staged_objects(matches: Sequence[ProviderMatch]) -> frozenset[tuple[str, str]]:
    """``(function, expression)`` for each object passed to a database-writing call.

    Read from provider data alone: a ``DB_WRITE`` call pattern matched in the
    function with the expression as an argument (``session.add(obj)``).
    """
    return frozenset(
        (fact.caller_fqn, argument.expression)
        for match in matches
        if isinstance(match.descriptor, EffectCallPattern)
        and match.descriptor.category == EffectCategory.DB_WRITE.name
        and isinstance(fact := match.source_fact, CallEdge)
        for argument in fact.arguments
    )


def _loaded_local(
    fact: AttributeAccess,
    loads: Mapping[str, list[CallEdge]],
    edges_by_fn: Mapping[str | None, list[ValueFlowEdge]],
) -> bool:
    """Whether the written object is a local bound from an entity-loading call."""
    fn_fqn = fact.containing_function_fqn
    return fact.target_expr.isidentifier() and any(
        _flows(edges_by_fn.get(fn_fqn, ()), _call_expression(load), fact.target_expr)
        for load in loads.get(fn_fqn or "", ())
    )


def _committed_writes(
    idx: CodeIndex, persists: Mapping[str, list[int]]
) -> Iterable[tuple[AttributeAccess, bool]]:
    """Attribute writes that a later persisting call commits, and whether it is in bounds.

    The persisting call is in the same function after the write, or inside a
    callee (within :data:`_MAX_COMMIT_HOPS`) of a call after the write -- a
    ``save()`` helper that commits.  A write whose only later commit lies deeper
    than the bound is yielded with ``False``: it may well be persisted, so the
    caller reports it rather than dropping it.
    """
    persisting = frozenset(persists)
    may_persist = _callers_reaching(idx, persisting)
    later_calls: dict[str, list[tuple[int, str]]] = defaultdict(list)
    for call in idx.call_graph.edges:
        if call.callee_fqn is not None:
            later_calls[call.caller_fqn].append((call.location.line, call.callee_fqn))
    reaches: dict[str, bool] = {}

    def commits(callee: str) -> bool:
        if callee not in reaches:
            reaches[callee] = callee in persisting or bool(
                persisting & idx.call_graph.reachable_from(callee, max_depth=_MAX_COMMIT_HOPS)
            )
        return reaches[callee]

    for fact in idx.attributes:
        fn_fqn = fact.containing_function_fqn
        if not fact.is_write or fn_fqn is None or fact.access_kind not in _WRITE_KINDS:
            continue
        if fact.attr_name.startswith("__"):
            continue
        line = fact.location.line
        callees = [callee for later, callee in later_calls.get(fn_fqn, ()) if later > line]
        if any(later > line for later in persists.get(fn_fqn, ())) or any(
            commits(callee) for callee in callees
        ):
            yield fact, True
        elif any(callee in may_persist for callee in callees):
            yield fact, False


def _callers_reaching(idx: CodeIndex, targets: frozenset[str]) -> frozenset[str]:
    """*targets* plus every function that reaches one of them at any call depth."""
    callers: dict[str, set[str]] = defaultdict(set)
    for call in idx.call_graph.edges:
        if call.callee_fqn is not None:
            callers[call.callee_fqn].add(call.caller_fqn)
    seen = set(targets)
    frontier = list(targets)
    while frontier:
        frontier = [caller for fqn in frontier for caller in callers[fqn] if caller not in seen]
        seen.update(frontier)
    return frozenset(seen)


def _entity_proxies(
    matches: Sequence[ProviderMatch],
    loads: Mapping[str, list[CallEdge]],
    edges_by_fn: Mapping[str | None, list[ValueFlowEdge]],
) -> dict[str, tuple[bool, str | None]]:
    """Proxy FQN -> (its loader returns a tracked entity, its state key)."""
    loaders_by_registration: dict[str, set[str]] = defaultdict(set)
    for match in matches:
        if isinstance(match.descriptor, DispatchPattern) and isinstance(
            match.source_fact, DecoratorFact
        ):
            loaders_by_registration[match.canonical_fqn].add(match.source_fact.target_fqn)
    proxies: dict[str, tuple[bool, str | None]] = {}
    for match in matches:
        descriptor = match.descriptor
        if not isinstance(descriptor, StateProxyPattern) or not descriptor.loaded_by:
            continue
        loaders = {
            loader
            for registration in descriptor.loaded_by
            for loader in loaders_by_registration.get(registration, ())
        }
        tracked = any(_returns_entity(loader, loads, edges_by_fn) for loader in loaders)
        # Keyed by every spelling the matcher saw, so a write's receiver resolves.
        for fqn in (match.canonical_fqn, match.observed_fqn):
            proxies[fqn] = (tracked, _proxy_key(descriptor.resolves_to))
    return proxies


def _returns_entity(
    loader: str,
    loads: Mapping[str, list[CallEdge]],
    edges_by_fn: Mapping[str | None, list[ValueFlowEdge]],
) -> bool:
    return any(
        _flows(edges_by_fn.get(loader, ()), _call_expression(load), "return")
        for load in loads.get(loader, ())
    )


def _flows(edges: Iterable[ValueFlowEdge], start: str, goal: str) -> bool:
    """Whether *start* reaches *goal* through whole-value edges of one function."""
    successors: dict[str, set[str]] = defaultdict(set)
    for edge in edges:
        if edge.source_expr != edge.target_expr:
            successors[edge.source_expr].add(edge.target_expr)
    seen = {start}
    frontier = [start]
    for _ in range(_MAX_FLOW_STEPS):
        if not frontier:
            return False
        if goal in frontier:
            return True
        frontier = [n for node in frontier for n in successors[node] if n not in seen]
        seen.update(frontier)
    return False


def _entity_write(fact: AttributeAccess, function: Function) -> Effect:
    return Effect(
        category=EffectCategory.DB_WRITE,
        function=function,
        location=_location(fact.location),
        expression=f"{fact.target_expr}.{fact.attr_name}",
        provenance=_PROVENANCE,
        key=fact.attr_name,
    )


def _proxy_read(fact: AttributeAccess, function: Function, key: str | None) -> Effect:
    return Effect(
        category=EffectCategory.STATE_READ,
        function=function,
        location=_location(fact.location),
        expression=fact.target_expr,
        provenance=_PROVENANCE,
        scope=StateScope.REQUEST,
        key=key,
    )


def _untracked_gap(fact: AttributeAccess) -> AnalysisGap:
    message = (
        f"attribute write {fact.target_expr}.{fact.attr_name} precedes a commit, but "
        f"{fact.target_expr} is not known to be a session-tracked entity: "
        "not modelled as a database write"
    )
    return AnalysisGap(
        kind=GapKind.INFERENCE_FAILURE,
        message=message,
        affected_file=fact.location.file,
        affected_function=fact.containing_function_fqn,
        source_error=f"entity_attribute_writes: {message}",
        origin_phase="entity_attribute_writes",
    )


def _hop_bound_gap(fact: AttributeAccess) -> AnalysisGap:
    message = (
        f"attribute write {fact.target_expr}.{fact.attr_name} is followed by a call that "
        f"reaches a commit only through more than {_MAX_COMMIT_HOPS + 1} nested calls: "
        "not modelled as a database write"
    )
    return AnalysisGap(
        kind=GapKind.INFERENCE_FAILURE,
        message=message,
        affected_file=fact.location.file,
        affected_function=fact.containing_function_fqn,
        source_error=f"entity_attribute_writes: {message}",
        origin_phase="entity_attribute_writes",
    )


def _proxy_key(resolves_to: str | tuple[str, ...]) -> str | None:
    values = (resolves_to,) if isinstance(resolves_to, str) else resolves_to
    keys = {value.rpartition(".")[2] for value in values if value.rpartition(".")[1]}
    return keys.pop() if len(keys) == 1 else None
