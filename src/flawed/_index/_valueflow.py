"""Step 6: Intra-function value-flow extraction.

Builds structural value-flow edges from assignments, aliases, parameter
defaults, call-site arguments, return expressions, comprehension bindings,
attribute writes, and yield expressions.  This is **intra-function only** —
interprocedural stitching (argument→parameter, return→caller) is deferred
to Layer 2's flow tracer which builds those links on-demand.

Edge creation is conservative: only edges derivable from syntactic
structure are emitted.  No inference, no type-based reasoning, no
cross-function tracking.
"""

from __future__ import annotations

import ast
import contextlib
from dataclasses import dataclass
from typing import TYPE_CHECKING

import libcst as cst

from flawed._index._types import (
    ErrorKind,
    ExtractionError,
    ExtractionProvenance,
    FlowKind,
    ValueFlowEdge,
)

if TYPE_CHECKING:
    from collections.abc import Mapping

    from flawed._index._types import (
        AliasFact,
        AssignmentFact,
        AttributeAccess,
        CallEdge,
        CFGBlock,
        ComprehensionBindingFact,
        FunctionRecord,
        ReturnFact,
        SourceSpan,
        YieldFact,
    )

_PASS_NAME = "value_flow"
_PASS_VERSION = "0.1.0"


@dataclass(frozen=True)
class BranchTest:
    """A CFG block's condition expression (see :func:`branch_tests_from_cfgs`).

    The CFG pass records one for every ``if``/``elif`` and ``while`` test, a
    ``for`` loop's iterable, a ``match`` subject and each ``case`` pattern.
    Conditional *expressions* (``a if t else b``) are not CFG branches; their
    test is a component of the enclosing value (see
    :func:`_expression_component_sources`).
    """

    expression: str
    """Source text of the test expression."""

    location: SourceSpan
    """Source location of the test expression."""

    containing_function_fqn: str
    """FQN of the function containing the test."""


class _Parser:
    """Parses fact expressions for decomposition and reports every failure.

    Fact expressions are source text rendered from an already-parsed module, so
    a failure here means the edges derived from that expression are missing.
    That is recorded as a non-fatal ``VALUE_FLOW`` :class:`ExtractionError`
    (an ``AnalysisGap`` in Layer 2) -- never answered with a quiet empty result.
    The fact's whole-value edge needs no parse and is still emitted.
    """

    def __init__(self) -> None:
        self.errors: list[ExtractionError] = []

    def expression(self, text: str, location: SourceSpan, role: str) -> cst.BaseExpression | None:
        """*text* parsed as an expression, or ``None`` after reporting the failure."""
        try:
            return _parse_expression(text)
        except cst.ParserSyntaxError:
            self.report(text, location, role)
            return None

    def report(self, text: str, location: SourceSpan, role: str) -> None:
        shown = text if len(text) <= 120 else f"{text[:117]}..."
        self.errors.append(
            ExtractionError(
                file=location.file,
                pass_name=_PASS_NAME,
                error_kind=ErrorKind.VALUE_FLOW,
                message=(
                    f"Cannot parse {role} {shown!r}; the value-flow edges derived "
                    "from its parts are missing"
                ),
                is_fatal=False,
                location=location,
            )
        )


def _parse_expression(text: str) -> cst.BaseExpression:
    """Parse *text* as an expression, accepting forms that are valid only in place.

    A lone generator argument (``any(x for x in xs)``), an assigned ``yield``
    and an ``if`` test walrus are expressions Python allows unparenthesized
    where they occur but ``parse_expression`` rejects standalone; the
    parenthesized text is their standalone spelling.  Raises
    :class:`libcst.ParserSyntaxError` when neither form parses.
    """
    try:
        return cst.parse_expression(text)
    except cst.ParserSyntaxError:
        return cst.parse_expression(f"({text})")


def _provenance() -> ExtractionProvenance:
    return ExtractionProvenance(
        producer=_PASS_NAME,
        producer_version=_PASS_VERSION,
        artifact="value_flow_edges",
    )


def extract_value_flow(
    *,
    assignments: tuple[AssignmentFact, ...],
    aliases: tuple[AliasFact, ...],
    functions: tuple[FunctionRecord, ...],
    call_edges: tuple[CallEdge, ...] = (),
    returns: tuple[ReturnFact, ...] = (),
    comprehension_bindings: tuple[ComprehensionBindingFact, ...] = (),
    attribute_writes: tuple[AttributeAccess, ...] = (),
    yields: tuple[YieldFact, ...] = (),
    branch_tests: tuple[BranchTest, ...] = (),
) -> tuple[tuple[ValueFlowEdge, ...], tuple[ExtractionError, ...]]:
    """Build intra-function value-flow edges from structural facts.

    Parameters
    ----------
    assignments:
        All assignment facts from the structural entity pass.
    aliases:
        All alias facts (import aliases, assignment aliases).
    functions:
        All function records (for parameter default flow edges).
    call_edges:
        AST call-site records whose arguments become argument-to-call-site
        structural flow edges.
    returns:
        Return statement facts whose expressions become expression-to-return
        structural flow edges.
    comprehension_bindings:
        Comprehension ``for`` bindings whose iterable expressions become
        binding-to-target structural flow edges.
    attribute_writes:
        Attribute access records with ``is_write=True`` whose value
        expressions become attribute-write structural flow edges.
    yields:
        Yield expression facts whose yielded values become yield
        structural flow edges.
    branch_tests:
        Branch-test expressions from the CFG pass whose operands become
        branch-test nodes fed by their derived operands.

    Returns
    -------
    tuple:
        ``(edges, errors)`` — the edges and any extraction errors.
    """
    prov = _provenance()
    parser = _Parser()
    edges: list[ValueFlowEdge] = []

    # 1. Assignment edges: value flows from the value expression to the target.
    #
    # Chained assignments (``x = y = val``) produce inter-target chain
    # edges in addition to the val→target edges.  Per-element unpacking
    # (``a, b = x, y``) decomposes into element-level edges when arity
    # matches structurally.

    chained_groups = _detect_chained_groups(assignments)
    chained_set: set[int] = set()
    for group in chained_groups.values():
        for a in group:
            chained_set.add(id(a))

    for a in assignments:
        kind = _assignment_kind_to_flow(a.kind)

        if kind == FlowKind.UNPACK:
            edges.extend(_unpack_edges(a, parser, prov))
            continue
        edges.extend(_store_selector_edges(a, parser, prov))

        edges.append(
            ValueFlowEdge(
                source_expr=a.value_expression,
                source_location=a.value_location,
                target_expr=a.target,
                target_location=a.target_location,
                kind=kind,
                containing_function_fqn=a.containing_function_fqn,
                provenance=prov,
            )
        )
        if kind in (FlowKind.ASSIGN, FlowKind.ANNOTATED_ASSIGN):
            value = parser.expression(a.value_expression, a.value_location, "assigned value")
            if value is None:
                continue
            edges.extend(
                ValueFlowEdge(
                    source_expr=element_expr,
                    source_location=a.value_location,
                    target_expr=a.target,
                    target_location=a.target_location,
                    kind=kind,
                    containing_function_fqn=a.containing_function_fqn,
                    provenance=prov,
                )
                for element_expr in _expression_component_sources(value)
            )
            # Transform operands: ``y = x.lower()`` / ``y = f(x)`` derive ``y``
            # from ``x``.  Emitted as TRANSFORM_INPUT (provenance-carrying but
            # NOT whole-value-preserving) so derived_from/flows_to follow the
            # value through the transform while preserves_whole_value rejects it.
            edges.extend(
                ValueFlowEdge(
                    source_expr=operand_expr,
                    source_location=a.value_location,
                    target_expr=a.target,
                    target_location=a.target_location,
                    kind=FlowKind.TRANSFORM_INPUT,
                    containing_function_fqn=a.containing_function_fqn,
                    provenance=prov,
                )
                for operand_expr in _derived_operands(value)
            )

    # Chained assignment inter-target edges (rightmost → next left).
    for group in chained_groups.values():
        for i in range(len(group) - 1):
            right = group[i]
            left = group[i + 1]
            edges.append(
                ValueFlowEdge(
                    source_expr=right.target,
                    source_location=right.target_location,
                    target_expr=left.target,
                    target_location=left.target_location,
                    kind=FlowKind.CHAIN,
                    containing_function_fqn=right.containing_function_fqn,
                    provenance=prov,
                )
            )

    # 2. Alias edges: value flows from the original name to the alias.
    edges.extend(
        ValueFlowEdge(
            source_expr=alias.original_fqn,
            source_location=alias.location,
            target_expr=alias.alias_name,
            target_location=alias.location,
            kind=FlowKind.ALIAS,
            containing_function_fqn=None,
            provenance=prov,
        )
        for alias in aliases
    )

    # 3. Parameter default edges: if a parameter has a default value,
    #    the default flows to the parameter name at the function definition.
    edges.extend(
        ValueFlowEdge(
            source_expr=param.default,
            source_location=param.location,
            target_expr=param.name,
            target_location=param.location,
            kind=FlowKind.ASSIGN,
            containing_function_fqn=fn.fqn,
            provenance=prov,
        )
        for fn in functions
        for param in fn.params
        if param.default is not None
    )

    # 4. Call argument edges: arguments flow to the call site.  L2 owns the
    #    later argument-to-parameter stitching through the call graph.
    for call_edge in call_edges:
        target_expr = call_edge.call_expression or call_edge.callee_fqn or "<call>"
        containing_function_fqn = (
            None if call_edge.caller_fqn == "<module>" else call_edge.caller_fqn
        )
        edges.extend(
            ValueFlowEdge(
                source_expr=argument.expression,
                source_location=argument.location,
                target_expr=target_expr,
                target_location=call_edge.location,
                kind=FlowKind.ARGUMENT,
                containing_function_fqn=containing_function_fqn,
                provenance=prov,
                callsite_callee_fqn=call_edge.callee_fqn,
                callsite_expr=call_edge.call_expression,
                argument_position=argument.position,
                argument_keyword=argument.keyword,
            )
            for argument in call_edge.arguments
        )
        for argument in call_edge.arguments:
            argument_value = parser.expression(
                argument.expression, argument.location, "call argument"
            )
            if argument_value is None:
                continue
            components = _expression_component_sources(argument_value)
            edges.extend(
                ValueFlowEdge(
                    source_expr=element_expr,
                    source_location=argument.location,
                    target_expr=argument.expression,
                    target_location=argument.location,
                    kind=FlowKind.ASSIGN,
                    containing_function_fqn=containing_function_fqn,
                    provenance=prov,
                )
                for element_expr in components
            )
            edges.extend(
                ValueFlowEdge(
                    source_expr=element_expr,
                    source_location=argument.location,
                    target_expr=target_expr,
                    target_location=call_edge.location,
                    kind=FlowKind.ARGUMENT,
                    containing_function_fqn=containing_function_fqn,
                    provenance=prov,
                    callsite_callee_fqn=call_edge.callee_fqn,
                    callsite_expr=call_edge.call_expression,
                    argument_position=argument.position,
                    argument_keyword=argument.keyword,
                )
                for element_expr in components
            )

    # 5. Return expression edges: expression values flow to the return
    #    statement.  L2 owns return-to-caller stitching.  A returned compound
    #    value is decomposed exactly like an assigned one (``return token is not
    #    None`` / ``return row.user`` / ``return header[7:]`` derive the result
    #    from ``token`` / ``row`` / ``header``): components keep the RETURN kind,
    #    derived operands are TRANSFORM_INPUT (provenance, not whole value).
    edges.extend(
        edge
        for return_fact in returns
        for edge in _value_edges(
            return_fact.expression,
            return_fact.expression_location,
            target_expr="return",
            target_location=return_fact.statement_location,
            kind=FlowKind.RETURN,
            containing_function_fqn=return_fact.containing_function_fqn,
            provenance=prov,
            parser=parser,
        )
    )

    # 6. Comprehension binding edges: the iterable feeding a ``for`` clause
    #    flows structurally into the bound target name/expression.
    edges.extend(
        ValueFlowEdge(
            source_expr=binding.iterable_expression,
            source_location=binding.iterable_location,
            target_expr=binding.target,
            target_location=binding.target_location,
            kind=FlowKind.COMPREHENSION_BINDING,
            containing_function_fqn=binding.containing_function_fqn,
            provenance=prov,
        )
        for binding in comprehension_bindings
    )

    # 7. Attribute write edges: value flows from the written expression to
    #    the ``target.attr`` composite name.
    edges.extend(
        ValueFlowEdge(
            source_expr=attr.value_expr,
            source_location=attr.location,
            target_expr=f"{attr.target_expr}.{attr.attr_name}",
            target_location=attr.location,
            kind=FlowKind.ATTRIBUTE_WRITE,
            containing_function_fqn=attr.containing_function_fqn,
            provenance=prov,
        )
        for attr in attribute_writes
        if attr.value_expr is not None
    )

    # 8. Yield expression edges: value flows from the yielded expression
    #    to the yield point.  Bare ``yield`` (no expression) produces no
    #    value edge, matching the return-edge convention.  Decomposed like a
    #    returned value.
    edges.extend(
        edge
        for yld in yields
        for edge in _value_edges(
            yld.expression,
            yld.expression_location,
            target_expr="yield",
            target_location=yld.statement_location,
            kind=FlowKind.YIELD,
            containing_function_fqn=yld.containing_function_fqn,
            provenance=prov,
            parser=parser,
        )
    )

    # 9. Branch-test edges: the operands of an ``if``/``while``/ternary test
    #    are values like any other.  Each operand (``f()`` / ``x.startswith(p)``
    #    / ``x`` / the sides of a comparison) is a node at the test location, fed
    #    by its derived operands, so a decision's test can be traced back to the
    #    request values it is computed from -- and a call whose result *is* the
    #    test has a caller-side node for L2's return stitching.
    edges.extend(edge for test in branch_tests for edge in _branch_test_edges(test, prov, parser))

    # The only errors are decompositions whose expression could not be parsed.
    return tuple(edges), tuple(parser.errors)


def _assignment_kind_to_flow(kind: object) -> FlowKind:
    """Map AssignmentKind to FlowKind."""
    from flawed._index._types import AssignmentKind

    if kind == AssignmentKind.AUGMENTED:
        return FlowKind.AUGMENTED_ASSIGN
    if kind == AssignmentKind.UNPACKING:
        return FlowKind.UNPACK
    if kind == AssignmentKind.ANNOTATED:
        return FlowKind.ANNOTATED_ASSIGN
    return FlowKind.ASSIGN


def _unpack_edges(
    a: AssignmentFact, parser: _Parser, prov: ExtractionProvenance
) -> list[ValueFlowEdge]:
    """Edges of an unpacking assignment.

    A matching-shape unpack decomposes into per-element edges; otherwise the
    aggregate edge stands and every target leaf is a node fed by the value.
    """
    target_node = parser.expression(a.target, a.target_location, "unpacking target")
    leaves = _unpack_target_leaves(target_node) if target_node is not None else []
    # A subscript leaf (``d[k], x = ...``) is a slot selected by its key.
    edges = [
        edge
        for leaf in leaves
        if isinstance(leaf, cst.Subscript | cst.Attribute)
        for edge in _selector_edges(leaf, _render_bare(leaf), a, prov)
    ]
    value_node = (
        parser.expression(a.value_expression, a.value_location, "unpacked value")
        if target_node is not None
        else None
    )
    pairs = (
        _decompose_unpack(target_node, value_node)
        if target_node is not None and value_node is not None
        else None
    )
    if pairs is not None:
        edges.extend(
            ValueFlowEdge(
                source_expr=val_elem,
                source_location=a.value_location,
                target_expr=tgt_elem,
                target_location=a.target_location,
                kind=pair_kind,
                containing_function_fqn=a.containing_function_fqn,
                provenance=prov,
            )
            for val_elem, tgt_elem, pair_kind in pairs
        )
        return edges
    # ``a, b = f()`` / ``a, = f()``: each target is an element of the
    # value -- part of it, not all of it (TRANSFORM_INPUT), so the
    # names are nodes too.
    edges.extend(
        ValueFlowEdge(
            source_expr=a.value_expression,
            source_location=a.value_location,
            target_expr=_render_bare(leaf),
            target_location=a.target_location,
            kind=FlowKind.TRANSFORM_INPUT,
            containing_function_fqn=a.containing_function_fqn,
            provenance=prov,
        )
        for leaf in leaves
    )
    edges.append(
        ValueFlowEdge(
            source_expr=a.value_expression,
            source_location=a.value_location,
            target_expr=a.target,
            target_location=a.target_location,
            kind=FlowKind.UNPACK,
            containing_function_fqn=a.containing_function_fqn,
            provenance=prov,
        )
    )
    return edges


def _store_selector_edges(
    a: AssignmentFact, parser: _Parser, prov: ExtractionProvenance
) -> list[ValueFlowEdge]:
    """``d[k] = v``: the key selects the slot written, so it flows into the target.

    The slot's *value* is ``v`` (the assignment edge); the key's provenance
    makes "which request value chose the object written" answerable on the
    target node, symmetric with a subscript load.
    """
    if "[" not in a.target:
        return []
    target_node = parser.expression(a.target, a.target_location, "assignment target")
    if not isinstance(target_node, cst.Subscript | cst.Attribute):
        return []
    return _selector_edges(target_node, a.target, a, prov)


def _decompose_unpack(
    target: cst.BaseExpression,
    value: cst.BaseExpression,
) -> list[tuple[str, str, FlowKind]] | None:
    """Per-element ``(source, target, kind)`` triples for a matching-shape unpack.

    ``a, b = x, y`` pairs ``x -> a`` and ``y -> b`` (UNPACK); nested sequences of
    equal arity recurse (``(a, b), c = (x, y), z``).  A nested target whose
    value element is not a literal sequence keeps the element edge and names
    its leaves as parts of it (TRANSFORM_INPUT), like a top-level ``a, b = f()``.
    Returns ``None`` -- the caller keeps the aggregate edge -- unless both
    sides are literal sequences of equal arity with no starred element on
    either side.  Shape comes from the parsed trees, never from splitting text
    on commas (``a, b = f(x, y)`` is one call, not two elements).
    """
    if not isinstance(target, cst.Tuple | cst.List) or not isinstance(value, cst.Tuple | cst.List):
        return None
    if len(target.elements) != len(value.elements):
        return None
    if any(isinstance(e, cst.StarredElement) for e in (*target.elements, *value.elements)):
        return None
    triples: list[tuple[str, str, FlowKind]] = []
    for target_element, value_element in zip(target.elements, value.elements, strict=True):
        nested = _decompose_unpack(target_element.value, value_element.value)
        if nested is not None:
            triples.extend(nested)
            continue
        source = _render_bare(value_element.value)
        triples.append((source, _render_bare(target_element.value), FlowKind.UNPACK))
        if isinstance(target_element.value, cst.Tuple | cst.List):
            triples.extend(
                (source, _render_bare(leaf), FlowKind.TRANSFORM_INPUT)
                for leaf in _unpack_target_leaves(target_element.value)
            )
    return triples


def _unpack_target_leaves(
    target: cst.BaseExpression | cst.BaseElement,
) -> list[cst.BaseExpression]:
    """The leaf targets of an unpacking target (``a, (b, *c)`` -> a, b, c; ``a,`` -> a)."""
    if isinstance(target, cst.Tuple | cst.List):
        return [leaf for element in target.elements for leaf in _unpack_target_leaves(element)]
    if isinstance(target, cst.BaseElement):
        return _unpack_target_leaves(target.value)
    return [target]


def _render_bare(expression: cst.BaseExpression) -> str:
    """*expression*'s source without its own enclosing parentheses.

    A node that cannot exist unparenthesized (the empty tuple ``()``) keeps them.
    """
    if getattr(expression, "lpar", None):
        with contextlib.suppress(cst.CSTValidationError):
            expression = expression.with_changes(lpar=(), rpar=())
    return _render_expression(expression)


def _selector_edges(
    slot: cst.Subscript | cst.Attribute,
    slot_expr: str,
    assignment: AssignmentFact,
    provenance: ExtractionProvenance,
) -> list[ValueFlowEdge]:
    """TRANSFORM_INPUT edges into a stored slot from every key on its path.

    ``d[a][b].c = v`` is selected by ``a`` and ``b``: the projection chain is
    walked down to its root and each subscript's key operands are collected.
    """
    operands: list[str] = []
    node: cst.BaseExpression = slot
    while isinstance(node, cst.Subscript | cst.Attribute):
        if isinstance(node, cst.Subscript):
            _collect_subscript_key_operands(node, operands)
        node = node.value
    return [
        ValueFlowEdge(
            source_expr=operand,
            source_location=assignment.target_location,
            target_expr=slot_expr,
            target_location=assignment.target_location,
            kind=FlowKind.TRANSFORM_INPUT,
            containing_function_fqn=assignment.containing_function_fqn,
            provenance=provenance,
        )
        for operand in dict.fromkeys(operands)
    ]


def _expression_component_sources(expression: cst.BaseExpression) -> tuple[str, ...]:
    """Return meaningful source components nested inside compound expressions.

    Starred list/tuple/set elements are deliberately skipped because they
    require sequence expansion semantics.  Dict spreads are retained as
    container sources: ``{**request_data, "safe": value}`` still carries the
    request-derived mapping into the resulting dict, even though exact key
    precedence is modeled by higher layers.  Conditional expressions contribute
    their test and both arms so ``request.json if request.is_json else
    request.form`` preserves flow from both possible request containers.
    """
    elements: list[str] = []
    _collect_expression_sources(expression, elements)
    return tuple(elements)


def _collect_expression_sources(
    expression: cst.BaseExpression,
    elements: list[str],
) -> None:
    if isinstance(expression, (cst.List, cst.Tuple, cst.Set)):
        for element in expression.elements:
            if isinstance(element, cst.StarredElement):
                continue
            _append_container_source(element.value, elements)
        return

    if isinstance(expression, cst.Dict):
        for dict_element in expression.elements:
            if isinstance(dict_element, cst.StarredDictElement):
                _append_container_source(dict_element.value, elements)
                continue
            _append_container_source(dict_element.value, elements)
        return

    if isinstance(expression, cst.IfExp):
        _append_container_source(expression.test, elements)
        _append_container_source(expression.body, elements)
        _append_container_source(expression.orelse, elements)


def _append_container_source(
    expression: cst.BaseExpression,
    elements: list[str],
) -> None:
    if isinstance(expression, (cst.List, cst.Tuple, cst.Set, cst.Dict)):
        _collect_expression_sources(expression, elements)
        return
    if isinstance(expression, cst.IfExp):
        _collect_expression_sources(expression, elements)
        return
    if isinstance(expression, (cst.ListComp, cst.SetComp, cst.DictComp, cst.GeneratorExp)):
        return
    elements.append(_render_expression(expression))


def _derived_operands(expression: cst.BaseExpression) -> tuple[str, ...]:
    """Return the operands a computed value is *derived* from (provenance, not identity).

    Besides call receivers and arguments it peels the operands of comparisons
    (``token is not None``), boolean and arithmetic operators (``a or b``,
    ``a + b``), negation (``not a``), f-string interpolations, the base of an
    attribute projection (``row.user`` -> ``row``), and both the base and the
    key of a subscript (``USERS[uid]`` -> ``USERS``, ``uid``; slice bounds
    alike, ``token[:n]`` -> ``token``, ``n``) -- the key *selects* the result,
    so "which request value chose this object" is answered by it.  Every
    operand that is itself a value reference (name, attribute, subscript,
    call) is emitted *and* peeled recursively, so ``a.b.c`` reaches ``a.b`` and
    ``a``.  Literals contribute nothing.  Callers emit these as
    :attr:`~flawed._index._types.FlowKind.TRANSFORM_INPUT` edges: the value
    carries the operand's provenance but is not the operand unchanged.
    """
    operands: list[str] = []
    _collect_derived_operands(expression, operands)
    return tuple(dict.fromkeys(operands))


def _collect_derived_operands(expression: cst.BaseExpression, operands: list[str]) -> None:
    """Collect the derived operands of *expression* (not *expression* itself)."""
    if isinstance(expression, cst.Call):
        _collect_call_operands(expression, operands)
    elif isinstance(expression, cst.Comparison):
        _append_derived_operand(expression.left, operands)
        for target in expression.comparisons:
            _append_derived_operand(target.comparator, operands)
    elif isinstance(expression, (cst.BooleanOperation, cst.BinaryOperation)):
        _append_derived_operand(expression.left, operands)
        _append_derived_operand(expression.right, operands)
    elif isinstance(expression, cst.UnaryOperation):
        _append_derived_operand(expression.expression, operands)
    elif isinstance(expression, (cst.Attribute, cst.NamedExpr)):
        _append_derived_operand(expression.value, operands)
    elif isinstance(expression, cst.Subscript):
        _append_derived_operand(expression.value, operands)
        _collect_subscript_key_operands(expression, operands)
    elif isinstance(expression, cst.FormattedString):
        for part in expression.parts:
            if isinstance(part, cst.FormattedStringExpression):
                _append_derived_operand(part.expression, operands)


def _collect_call_operands(call: cst.Call, operands: list[str]) -> None:
    """A call's receiver (``x`` in ``x.lower()``) and non-starred arguments."""
    if isinstance(call.func, cst.Attribute):
        _append_derived_operand(call.func.value, operands)
    for argument in call.args:
        if not argument.star:
            _append_derived_operand(argument.value, operands)


def _collect_subscript_key_operands(subscript: cst.Subscript, operands: list[str]) -> None:
    """The derived operands of a subscript's key: index values and slice bounds."""
    for element in subscript.slice:
        index = element.slice
        if isinstance(index, cst.Index):
            _append_derived_operand(index.value, operands)
        elif isinstance(index, cst.Slice):
            for bound in (index.lower, index.upper, index.step):
                if bound is not None:
                    _append_derived_operand(bound, operands)


_LITERAL_NAMES = frozenset({"None", "True", "False"})


def _append_derived_operand(expression: cst.BaseExpression, operands: list[str]) -> None:
    if isinstance(expression, cst.Name) and expression.value in _LITERAL_NAMES:
        return
    if isinstance(expression, (cst.Name, cst.Attribute, cst.Subscript, cst.Call)):
        operands.append(_render_expression(expression))
        _collect_derived_operands(expression, operands)
        return
    if isinstance(
        expression,
        (
            cst.Comparison,
            cst.BooleanOperation,
            cst.BinaryOperation,
            cst.UnaryOperation,
            cst.FormattedString,
            cst.NamedExpr,
        ),
    ):
        _collect_derived_operands(expression, operands)


def _value_edges(
    expression: str | None,
    expression_location: SourceSpan | None,
    *,
    target_expr: str,
    target_location: SourceSpan,
    kind: FlowKind,
    containing_function_fqn: str | None,
    provenance: ExtractionProvenance,
    parser: _Parser,
) -> list[ValueFlowEdge]:
    """The whole-value edge of a returned/yielded value plus its decomposition."""
    if expression is None or expression_location is None:
        return []
    whole = ValueFlowEdge(
        source_expr=expression,
        source_location=expression_location,
        target_expr=target_expr,
        target_location=target_location,
        kind=kind,
        containing_function_fqn=containing_function_fqn,
        provenance=provenance,
    )
    parsed = parser.expression(expression, expression_location, f"{target_expr} value")
    if parsed is None:
        return [whole]
    return [
        whole,
        *_decomposed_value_edges(
            parsed,
            source_location=expression_location,
            target_expr=target_expr,
            target_location=target_location,
            component_kind=kind,
            containing_function_fqn=containing_function_fqn,
            provenance=provenance,
        ),
    ]


def _decomposed_value_edges(
    value: cst.BaseExpression,
    *,
    source_location: SourceSpan,
    target_expr: str,
    target_location: SourceSpan,
    component_kind: FlowKind,
    containing_function_fqn: str | None,
    provenance: ExtractionProvenance,
) -> list[ValueFlowEdge]:
    """Component (*component_kind*) and derived-operand (TRANSFORM_INPUT) edges."""
    edges = [
        ValueFlowEdge(
            source_expr=element_expr,
            source_location=source_location,
            target_expr=target_expr,
            target_location=target_location,
            kind=component_kind,
            containing_function_fqn=containing_function_fqn,
            provenance=provenance,
        )
        for element_expr in _expression_component_sources(value)
    ]
    edges.extend(
        ValueFlowEdge(
            source_expr=operand_expr,
            source_location=source_location,
            target_expr=target_expr,
            target_location=target_location,
            kind=FlowKind.TRANSFORM_INPUT,
            containing_function_fqn=containing_function_fqn,
            provenance=provenance,
        )
        for operand_expr in _derived_operands(value)
    )
    return edges


def _branch_test_edges(
    test: BranchTest, provenance: ExtractionProvenance, parser: _Parser
) -> list[ValueFlowEdge]:
    """Edges feeding each operand node of a branch test (see step 9).

    An operand node is spelled exactly as Layer 2 spells a condition operand
    (``ast.unparse`` of the operand), so a condition's ``left``/``right``
    handle *is* this node.  Each operand is fed by its derived operands, and a
    value-producing operand also flows into the test, which gives a call whose
    result is the whole test (``if helper():``) a caller-side node that L2
    return stitching can target.

    The test node is spelled ``"if"`` for every kind of CFG test (``while``,
    a ``for`` iterable and ``match``/``case`` included), not only ``if``: it
    names "the branch decision of this function", and as a Python keyword it
    can never collide with a value node -- the same convention as the
    ``"return"``/``"yield"`` nodes.  Layer 2 lists all three as per-function
    synthetic nodes (``_SYNTHETIC_NODES`` in ``_semantic/_flow_tracer.py``),
    so renaming it means changing both sides together.
    """
    expression = parser.expression(test.expression, test.location, "branch test")
    if expression is None:
        return []

    edges: list[ValueFlowEdge] = []
    for operand in _branch_test_operands(expression):
        rendered = _render_expression(operand)
        spelled = _python_spelling(rendered)
        if spelled is None:
            parser.report(rendered, test.location, "branch-test operand")
            continue
        edges.extend(
            ValueFlowEdge(
                source_expr=source_expr,
                source_location=test.location,
                target_expr=spelled,
                target_location=test.location,
                kind=FlowKind.TRANSFORM_INPUT,
                containing_function_fqn=test.containing_function_fqn,
                provenance=provenance,
            )
            for source_expr in _derived_operands(operand)
        )
        if isinstance(operand, cst.Call):
            edges.append(
                ValueFlowEdge(
                    source_expr=spelled,
                    source_location=test.location,
                    target_expr="if",
                    target_location=test.location,
                    kind=FlowKind.TRANSFORM_INPUT,
                    containing_function_fqn=test.containing_function_fqn,
                    provenance=provenance,
                )
            )
    return edges


def _branch_test_operands(expression: cst.BaseExpression) -> list[cst.BaseExpression]:
    """The value operands of a branch test.

    Splits ``and``/``or`` and ``not``, takes every side of a comparison, looks
    through a walrus to its value (``if user := load(token):``), and keeps a
    bare value reference or call.  This selection is this pass's own; only the
    operand *spelling* is shared with L2 (see :func:`_python_spelling`).
    """
    if isinstance(expression, cst.NamedExpr):
        expression = expression.value
    if isinstance(expression, cst.BooleanOperation):
        return [
            *_branch_test_operands(expression.left),
            *_branch_test_operands(expression.right),
        ]
    if isinstance(expression, cst.UnaryOperation) and isinstance(expression.operator, cst.Not):
        return _branch_test_operands(expression.expression)
    if isinstance(expression, cst.Comparison):
        return [expression.left, *(target.comparator for target in expression.comparisons)]
    if isinstance(expression, (cst.Name, cst.Attribute, cst.Subscript, cst.Call)):
        if isinstance(expression, cst.Name) and expression.value in _LITERAL_NAMES:
            return []
        return [expression]
    return []


def _python_spelling(expression: str) -> str | None:
    """Canonical ``ast.unparse`` spelling, the form L2 condition operands use."""
    try:
        return ast.unparse(ast.parse(expression.strip(), mode="eval").body)
    except SyntaxError:
        return None


def branch_tests_from_cfgs(
    cfgs: Mapping[str, tuple[tuple[CFGBlock, ...], object, object]],
) -> tuple[BranchTest, ...]:
    """Collect the branch-test expressions of every function CFG."""
    return tuple(
        BranchTest(
            expression=block.condition_expr,
            location=block.condition_location,
            containing_function_fqn=fqn,
        )
        for fqn, (blocks, _edges, _regions) in sorted(cfgs.items())
        for block in blocks
        if block.condition_expr is not None and block.condition_location is not None
    )


def _render_expression(expression: cst.CSTNode) -> str:
    return cst.Module(body=()).code_for_node(expression).strip()


def _detect_chained_groups(
    assignments: tuple[AssignmentFact, ...],
) -> dict[tuple[str, str, str | None], list[AssignmentFact]]:
    """Group assignments that form a chain (``x = y = val``).

    Chained assignments share the same value expression, the same value
    location, and the same containing function. The structural pass emits
    one ``AssignmentFact`` per target in source order (rightmost target first).

    Returns a mapping from ``(value_expression, value_location_key,
    containing_function_fqn)`` to the list of assignments in that chain,
    but only when the chain has 2+ targets.
    """
    from collections import defaultdict

    groups: dict[tuple[str, str, str | None], list[AssignmentFact]] = defaultdict(list)
    for a in assignments:
        loc_key = f"{a.value_location.file}:{a.value_location.line}:{a.value_location.column}"
        groups[(a.value_expression, loc_key, a.containing_function_fqn)].append(a)
    return {k: v for k, v in groups.items() if len(v) >= 2}
