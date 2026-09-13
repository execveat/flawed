"""Gaps from stitched (interprocedural) traces are honest and readable.

Two properties of :class:`IntraFunctionFlowTracer`'s stitched traces:

* a gap never shows a researcher the tracer's internal function-scoped node
  names (``x`` qualified by its function), only the source spelling; and
* when the source cannot decide which names are a function's locals, the
  lexical fallback is reported as a gap rather than silently trusted.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flawed._index._bindings import NameScopes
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
from flawed._semantic._flow_tracer import IntraFunctionFlowTracer

if TYPE_CHECKING:
    from pathlib import Path

    from flawed.flow import FlowTrace

_FILE = "app.py"
_SOURCE = (
    "def helper(email):\n"  # 1
    "    x = email\n"  # 2
    "    return x\n"  # 3
    "\n"  # 4
    "def view(other):\n"  # 5
    "    r = helper(other)\n"  # 6
    "    return r\n"  # 7
)
_SCOPE_MARKERS = ("\x1f", "\\x1f")


def _prov() -> ExtractionProvenance:
    return ExtractionProvenance(producer="test", producer_version="0.0.0", artifact="test")


def _span(line: int, end_line: int | None = None) -> SourceSpan:
    return SourceSpan(file=_FILE, line=line, column=0, end_line=end_line or line, end_column=5)


def _edge(
    src: str, src_line: int, tgt: str, tgt_line: int, fn: str, *, kind: FlowKind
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


def _function(fqn: str, param: str, line: int, end_line: int) -> FunctionRecord:
    return FunctionRecord(
        fqn=fqn,
        name=fqn.rsplit(".", 1)[-1],
        file=_FILE,
        line=line,
        params=(
            Parameter(
                name=param,
                annotation=None,
                default=None,
                kind=ParameterKind.POSITIONAL_OR_KEYWORD,
                position=0,
                location=_span(line),
            ),
        ),
        decorator_names=(),
        decorator_fqns=(),
        kind=FunctionKind.TOP_LEVEL,
        is_method=False,
        is_nested=False,
        is_async=False,
        parent_class=None,
        location=_span(line, end_line),
        provenance=_prov(),
    )


_FUNCTIONS = (_function("m.helper", "email", 1, 3), _function("m.view", "other", 5, 7))
_EDGES = (
    _edge("email", 2, "x", 2, "m.helper", kind=FlowKind.ASSIGN),
    _edge("x", 3, "return", 3, "m.helper", kind=FlowKind.RETURN),
    _edge("helper(other)", 6, "r", 6, "m.view", kind=FlowKind.ASSIGN),
    _edge("r", 7, "return", 7, "m.view", kind=FlowKind.RETURN),
)
_CALL = CallEdge(
    caller_fqn="m.view",
    callee_fqn="m.helper",
    arguments=(CallArgument(position=0, keyword=None, expression="other", location=_span(6)),),
    resolution=ResolutionStatus.RESOLVED,
    source=EdgeSource.AST,
    unresolved_reason=None,
    location=_span(6),
    call_expression="helper",
    provenance=_prov(),
)


def _tracer(scopes: NameScopes | None = None) -> IntraFunctionFlowTracer:
    return IntraFunctionFlowTracer(
        ValueFlowGraph(_EDGES),
        call_graph=CallGraph((_CALL,)),
        functions=_FUNCTIONS,
        scopes=scopes,
    )


def _one_hop_missing_source(tracer: IntraFunctionFlowTracer) -> FlowTrace:
    # ``x`` exists in ``helper``, but not on line 1: the source node is missing.
    return tracer.trace_one_hop(
        source_location=_span(1),
        source_expr="x",
        sink_location=_span(6),
        sink_expr="r",
        source_fn_fqn="m.helper",
        sink_fn_fqn="m.view",
        exact_source=True,
    )


def _assert_no_scoped_names(trace: FlowTrace) -> None:
    for gap in trace.gaps:
        for text in (gap.message, gap.affected_function or "", gap.source_error or ""):
            assert not any(marker in text for marker in _SCOPE_MARKERS), text
    for step in trace.steps:
        assert not any(marker in step.expression for marker in _SCOPE_MARKERS), step


class TestGapsNeverShowScopedNames:
    def test_missing_source_gap_names_the_source_spelling(self) -> None:
        trace = _one_hop_missing_source(_tracer())

        assert not trace.reachable
        messages = [gap.message for gap in trace.gaps]
        assert any("source node 'x' is missing" in message for message in messages), messages
        _assert_no_scoped_names(trace)

    def test_missing_sink_gap_names_the_sink_spelling(self) -> None:
        trace = _tracer().trace_one_hop(
            source_location=_span(2),
            source_expr="x",
            sink_location=_span(1),
            sink_expr="r",
            source_fn_fqn="m.helper",
            sink_fn_fqn="m.view",
        )

        assert any("sink node 'r' is missing" in gap.message for gap in trace.gaps)
        _assert_no_scoped_names(trace)

    def test_reachable_and_multi_hop_traces_show_no_scoped_names(self) -> None:
        tracer = _tracer()
        for trace in (
            tracer.trace_one_hop(
                source_location=_span(2),
                source_expr="x",
                sink_location=_span(6),
                sink_expr="r",
                source_fn_fqn="m.helper",
                sink_fn_fqn="m.view",
            ),
            tracer.trace_multi_hop(
                source_location=_span(1),
                source_expr="x",
                sink_location=_span(6),
                sink_expr="r",
                source_fn_fqn="m.helper",
                sink_fn_fqn="m.view",
                exact_source=True,
            ),
            tracer.trace_one_hop(
                source_location=_span(6),
                source_expr="other",
                sink_location=_span(1),
                sink_expr="missing",
                source_fn_fqn="m.view",
                sink_fn_fqn="m.view",
            ),
        ):
            _assert_no_scoped_names(trace)


def _scope_gaps(trace: FlowTrace) -> list[str]:
    return [gap.message for gap in trace.gaps if "approximated" in gap.message]


class TestApproximatedScopingIsAGap:
    def test_unreadable_source_reports_the_fallback(self, tmp_path: Path) -> None:
        # No ``app.py`` under tmp_path: neither function's scoping can be read.
        tracer = _tracer(NameScopes(_FUNCTIONS, tmp_path))

        first = _one_hop_missing_source(tracer)
        again = _one_hop_missing_source(tracer)  # served from the edge-set memo

        for trace in (first, again):
            gaps = _scope_gaps(trace)
            assert any(message.startswith("m.helper:") for message in gaps), trace.gaps
            assert any(message.startswith("m.view:") for message in gaps), trace.gaps

    def test_unreadable_source_reports_the_fallback_on_multi_hop(self, tmp_path: Path) -> None:
        tracer = _tracer(NameScopes(_FUNCTIONS, tmp_path))

        trace = tracer.trace_multi_hop(
            source_location=_span(1),
            source_expr="x",
            sink_location=_span(6),
            sink_expr="r",
            source_fn_fqn="m.helper",
            sink_fn_fqn="m.view",
            exact_source=True,
        )

        assert _scope_gaps(trace), trace.gaps

    def test_found_one_hop_path_keeps_the_fallback_gap(self, tmp_path: Path) -> None:
        # A path found through approximated scoping may be an invented link.
        tracer = _tracer(NameScopes(_FUNCTIONS, tmp_path))

        trace = tracer.trace_one_hop(
            source_location=_span(2),
            source_expr="x",
            sink_location=_span(6),
            sink_expr="r",
            source_fn_fqn="m.helper",
            sink_fn_fqn="m.view",
        )

        assert trace.reachable
        assert _scope_gaps(trace), trace.gaps

    def test_readable_source_has_no_fallback_gap(self, tmp_path: Path) -> None:
        (tmp_path / _FILE).write_text(_SOURCE)
        tracer = _tracer(NameScopes(_FUNCTIONS, tmp_path))

        trace = _one_hop_missing_source(tracer)

        assert not _scope_gaps(trace), trace.gaps
        assert trace.gaps  # the missing source node itself is still reported
