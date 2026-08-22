"""FLAW-328: constructor-based receiver-FQN resolution for local variables.

A locally-constructed library instance -- ``s = URLSafeTimedSerializer(secret);
s.loads(token)`` -- has its method call resolved by L1 to a structural pseudo-FQN
(``module.fn.<locals>.s.loads``), not the library type. Before FLAW-328 the L2
alias bridge only recovered the library FQN for module-level constructors
(FLAW-279) or annotated locals; a bare local constructor without a type
annotation fell through, so provider check/propagator FQN patterns never matched
and the engine saw no ``TOKEN_VERIFY`` check.

These tests assert the primitive: a local constructor of a provider-declared
receiver class canonicalizes its method calls to the library FQN, while an
unresolved / non-descriptor constructor stays fail-closed (no bogus alias).
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from flawed._index import CodeIndex
from flawed._index._types import (
    CallEdge,
    ClassRecord,
    EdgeSource,
    ExtractionProvenance,
    FlowKind,
    FunctionKind,
    FunctionRecord,
    ImportFact,
    ResolutionStatus,
    SourceSpan,
    SymbolRef,
    ValueFlowEdge,
)

if TYPE_CHECKING:
    from flawed.conditions import Condition
    from flawed.repo import RepoView


_PROV = ExtractionProvenance("test", "0", "")


def _span(line: int, *, file: str = "views.py", column: int = 0) -> SourceSpan:
    return SourceSpan(file=file, line=line, column=column, end_line=line, end_column=column + 1)


def _import(module: str) -> ImportFact:
    return ImportFact(
        module=module,
        names=(),
        aliases=(),
        is_from_import=False,
        location=_span(1),
        provenance=_PROV,
    )


def _symbol(name: str, fqn: str, line: int = 1) -> SymbolRef:
    return SymbolRef(
        name=name,
        fqn=fqn,
        resolution=ResolutionStatus.RESOLVED,
        location=_span(line),
        provenance=_PROV,
    )


def _function(fqn: str, name: str, line: int) -> FunctionRecord:
    return FunctionRecord(
        fqn=fqn,
        name=name,
        file="views.py",
        line=line,
        params=(),
        decorator_names=(),
        decorator_fqns=(),
        kind=FunctionKind.TOP_LEVEL,
        is_method=False,
        is_nested=False,
        is_async=False,
        parent_class=None,
        location=_span(line),
        provenance=_PROV,
    )


def _index(
    *,
    imports: tuple[ImportFact, ...],
    functions: tuple[FunctionRecord, ...],
    classes: tuple[ClassRecord, ...] = (),
    call_edges: tuple[CallEdge, ...] = (),
    value_flow_edges: tuple[ValueFlowEdge, ...] = (),
    symbol_refs: tuple[SymbolRef, ...] = (),
) -> CodeIndex:
    return CodeIndex(
        repo_root=Path(),
        functions=functions,
        classes=classes,
        decorators=(),
        imports=imports,
        attributes=(),
        call_edges=call_edges,
        cfgs={},
        value_flow_edges=value_flow_edges,
        symbol_refs=symbol_refs,
        errors=(),
        provenance=_PROV,
    )


def _function_conditions(repo: RepoView, function_name: str) -> tuple[Condition, ...]:
    for function in repo.functions:
        if function.name == function_name:
            return tuple(function.body.conditions())
    raise AssertionError(f"function {function_name!r} was not discovered")


def _verify_call_edge(caller_fqn: str) -> CallEdge:
    return CallEdge(
        caller_fqn=caller_fqn,
        callee_fqn=f"{caller_fqn}.<locals>.s.loads",
        arguments=(),
        resolution=ResolutionStatus.RESOLVED,
        source=EdgeSource.AST,
        unresolved_reason=None,
        location=_span(4),
        provenance=_PROV,
        call_expression="s.loads",
    )


def _constructor_edge(caller_fqn: str, source_expr: str) -> ValueFlowEdge:
    return ValueFlowEdge(
        source_expr=source_expr,
        source_location=_span(3),
        target_expr="s",
        target_location=_span(3),
        kind=FlowKind.ASSIGN,
        containing_function_fqn=caller_fqn,
        provenance=_PROV,
    )


def test_local_constructor_receiver_resolves_to_library_fqn() -> None:
    """``s = URLSafeTimedSerializer(secret); s.loads(token)`` -> TOKEN_VERIFY.

    The whole FLAW-328 primitive: a bare local constructor (no annotation) of a
    provider-declared class bridges its method calls to the library FQN, so the
    itsdangerous provider's ``URLSafeTimedSerializer.loads`` TOKEN_VERIFY check
    fires. Before the fix the call kept its ``<locals>.s.loads`` pseudo-FQN and
    no check was seen.
    """
    from flawed._semantic import WebApp

    verify = _function("app.views.verify", "verify", 2)
    idx = _index(
        imports=(_import("itsdangerous"),),
        functions=(verify,),
        call_edges=(_verify_call_edge(verify.fqn),),
        value_flow_edges=(_constructor_edge(verify.fqn, "URLSafeTimedSerializer(secret)"),),
        # Faithful to real L1: ``from itsdangerous import URLSafeTimedSerializer``
        # resolves the constructor to the package-ROOT re-export, not the
        # canonical submodule FQN the provider declares its checks on. The match
        # therefore depends on the provider's root re-export ``fqn_aliases``.
        symbol_refs=(
            _symbol(
                "URLSafeTimedSerializer",
                "itsdangerous.URLSafeTimedSerializer",
                3,
            ),
        ),
    )

    repo = WebApp.from_index(idx).repo_view()

    conditions = _function_conditions(repo, "verify")
    assert any(getattr(c, "category", None) == "TOKEN_VERIFY" for c in conditions), (
        "local-constructor receiver should resolve to itsdangerous "
        f"URLSafeTimedSerializer.loads (TOKEN_VERIFY); saw "
        f"{[(c.expression, getattr(c, 'category', None)) for c in conditions]}"
    )


def test_local_constructor_unresolved_symbol_stays_fail_closed() -> None:
    """A local constructor whose class is NOT a provider descriptor must not
    fabricate a check (fail-closed; no bogus alias / no FP).
    """
    from flawed._semantic import WebApp

    verify = _function("app.views.verify", "verify", 2)
    idx = _index(
        imports=(_import("myapp.helpers"),),
        functions=(verify,),
        call_edges=(_verify_call_edge(verify.fqn),),
        value_flow_edges=(_constructor_edge(verify.fqn, "PlainHelper(secret)"),),
        symbol_refs=(_symbol("PlainHelper", "myapp.helpers.PlainHelper", 3),),
    )

    repo = WebApp.from_index(idx).repo_view()

    conditions = _function_conditions(repo, "verify")
    assert not any(getattr(c, "category", None) == "TOKEN_VERIFY" for c in conditions), (
        "a non-descriptor local constructor must not be credited as a check; "
        f"saw {[(c.expression, getattr(c, 'category', None)) for c in conditions]}"
    )
