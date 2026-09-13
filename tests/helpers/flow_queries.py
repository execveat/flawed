"""Enumerate the flow queries a rule sweep issues over a ``RepoView``.

Used by the specs that compare the flow engine's answers with and without its
stitched-edge-set memo: the same enumeration runs against two views of the same
fixture, and the observations are compared field by field.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from flawed.flow import FlowTrace, ValueHandle
    from flawed.repo import RepoView
    from flawed.scopes import CodeScope

MAX_PAIRS_PER_ROUTE = 600
"""Cap on source x sink pairs per route scope, keeping the sweep fast."""


def _scope_handles(scope: CodeScope) -> tuple[list[ValueHandle], list[ValueHandle]]:
    """(sources, sinks): input-read values; decision operands, effect and call values."""
    sources = [read.value for read in scope.reads()]
    sinks: list[ValueHandle] = []
    for condition in scope.conditions():
        sinks.extend(h for h in (condition.left, condition.right) if h is not None)
    for effect in scope.effects():
        sinks.extend(h for h in (effect.target, effect.value) if h is not None)
    for call in scope.calls():
        sinks.extend(argument.value for argument in call.arguments)
    return sources, sinks


def observe(trace: FlowTrace) -> tuple[object, ...]:
    """Everything a rule can read off a trace, in comparable form."""
    return (
        trace.reachable,
        tuple((s.location, s.expression, s.description, s.kind) for s in trace.steps),
        trace.gaps,
        trace.ruled_out_by,
    )


def collect_observations(repo: RepoView) -> list[tuple[object, ...]]:
    """One observation per (source, sink) pair per route scope, in deterministic order.

    Each observation is ``(source location/expression, sink location/expression,
    trace_flow_to observation, preserves_whole_value_to result)``.  Scopes are
    ``route.full_stack`` (handler, hooks and everything they reach), so a hook
    shared by many routes is queried once per route -- the pattern the memo serves.
    """
    observations: list[tuple[object, ...]] = []
    for route in repo.routes:
        sources, sinks = _scope_handles(route.full_stack)
        pairs = [(source, sink) for source in sources for sink in sinks]
        for source, sink in pairs[:MAX_PAIRS_PER_ROUTE]:
            preserved = source.preserves_whole_value_to(sink)
            observations.append(
                (
                    (source.location, source.expression),
                    (sink.location, sink.expression),
                    observe(source.trace_flow_to(sink)),
                    (preserved.preserved, preserved.gaps),
                )
            )
    return observations
