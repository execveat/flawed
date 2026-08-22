"""Provider root re-export ``fqn_aliases`` (systemic FLAW-328 follow-up).

Several providers declare their checks/effects on a library's canonical SUBMODULE
FQN, but real code constructs the type from the package ROOT re-export
(``from requests import Session`` / ``requests.Session()``, ``pyotp.TOTP(secret)``).
L1 resolves the constructor to the root FQN, so without a ``fqn_aliases``
root->submodule entry the constructor-bound receiver-type resolution (FLAW-328)
recovers the root form and never matches -- a silent false negative.

These are guard tests: each asserts the descriptor fires for a root-imported local
constructor. Delete the corresponding provider alias and the test goes red, which is
exactly the silent-FN regression the alias prevents. They mirror
``test_receiver_fqn_resolution.py`` (the itsdangerous case that proved the primitive).
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from flawed._index import CodeIndex
from flawed._index._types import (
    CallEdge,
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
    from flawed.effects import Effect
    from flawed.repo import RepoView

_PROV = ExtractionProvenance("test", "0", "")


def _span(line: int) -> SourceSpan:
    return SourceSpan(file="views.py", line=line, column=0, end_line=line, end_column=1)


def _import(module: str) -> ImportFact:
    return ImportFact(
        module=module,
        names=(),
        aliases=(),
        is_from_import=False,
        location=_span(1),
        provenance=_PROV,
    )


def _symbol(name: str, fqn: str) -> SymbolRef:
    return SymbolRef(
        name=name,
        fqn=fqn,
        resolution=ResolutionStatus.RESOLVED,
        location=_span(3),
        provenance=_PROV,
    )


def _function(fqn: str, name: str) -> FunctionRecord:
    return FunctionRecord(
        fqn=fqn,
        name=name,
        file="views.py",
        line=2,
        params=(),
        decorator_names=(),
        decorator_fqns=(),
        kind=FunctionKind.TOP_LEVEL,
        is_method=False,
        is_nested=False,
        is_async=False,
        parent_class=None,
        location=_span(2),
        provenance=_PROV,
    )


def _call_edge(caller_fqn: str, var: str, method: str) -> CallEdge:
    """``var.method(...)`` -- L1 gives the receiver a structural ``<locals>`` FQN."""
    return CallEdge(
        caller_fqn=caller_fqn,
        callee_fqn=f"{caller_fqn}.<locals>.{var}.{method}",
        arguments=(),
        resolution=ResolutionStatus.RESOLVED,
        source=EdgeSource.AST,
        unresolved_reason=None,
        location=_span(4),
        provenance=_PROV,
        call_expression=f"{var}.{method}",
    )


def _ctor_edge(caller_fqn: str, var: str, source_expr: str) -> ValueFlowEdge:
    """``var = Constructor(...)`` -- the ASSIGN that binds the receiver type."""
    return ValueFlowEdge(
        source_expr=source_expr,
        source_location=_span(3),
        target_expr=var,
        target_location=_span(3),
        kind=FlowKind.ASSIGN,
        containing_function_fqn=caller_fqn,
        provenance=_PROV,
    )


def _index(
    *,
    imports: tuple[ImportFact, ...],
    functions: tuple[FunctionRecord, ...],
    call_edges: tuple[CallEdge, ...],
    value_flow_edges: tuple[ValueFlowEdge, ...],
    symbol_refs: tuple[SymbolRef, ...],
) -> CodeIndex:
    return CodeIndex(
        repo_root=Path(),
        functions=functions,
        classes=(),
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


def _conditions(repo: RepoView, name: str) -> tuple[Condition, ...]:
    for function in repo.functions:
        if function.name == name:
            return tuple(function.body.conditions())
    raise AssertionError(f"function {name!r} was not discovered")


def _effects(repo: RepoView, name: str) -> tuple[Effect, ...]:
    for function in repo.functions:
        if function.name == name:
            return tuple(function.body.effects())
    raise AssertionError(f"function {name!r} was not discovered")


def test_pyotp_totp_root_constructor_fires_two_factor_verify() -> None:
    """``t = pyotp.TOTP(secret); t.verify(code)`` -> TWO_FACTOR_VERIFY.

    ``from pyotp import TOTP`` (root re-export) resolves the constructor to
    ``pyotp.TOTP``; the check is declared on ``pyotp.totp.TOTP.verify``. The
    ``pyotp.TOTP -> pyotp.totp.TOTP`` alias bridges the two.
    """
    from flawed._semantic import WebApp

    fn = _function("app.views.check_otp", "check_otp")
    idx = _index(
        imports=(_import("pyotp"),),
        functions=(fn,),
        call_edges=(_call_edge(fn.fqn, "t", "verify"),),
        value_flow_edges=(_ctor_edge(fn.fqn, "t", "TOTP(secret)"),),
        symbol_refs=(_symbol("TOTP", "pyotp.TOTP"),),
    )

    repo = WebApp.from_index(idx).repo_view()
    conditions = _conditions(repo, "check_otp")
    assert any(getattr(c, "category", None) == "TWO_FACTOR_VERIFY" for c in conditions), (
        "root-imported pyotp.TOTP.verify should resolve to a TWO_FACTOR_VERIFY check; "
        f"saw {[(c.expression, getattr(c, 'category', None)) for c in conditions]}"
    )


def test_requests_session_root_constructor_fires_outbound_request() -> None:
    """``s = requests.Session(); s.get(url)`` -> OUTBOUND_REQUEST effect.

    ``from requests import Session`` (root re-export) resolves the constructor to
    ``requests.Session``; the effect is declared on ``requests.sessions.Session.get``.
    The ``requests.Session -> requests.sessions.Session`` alias bridges the two.
    """
    from flawed._semantic import WebApp

    fn = _function("app.views.fetch", "fetch")
    idx = _index(
        imports=(_import("requests"),),
        functions=(fn,),
        call_edges=(_call_edge(fn.fqn, "s", "get"),),
        value_flow_edges=(_ctor_edge(fn.fqn, "s", "Session()"),),
        symbol_refs=(_symbol("Session", "requests.Session"),),
    )

    repo = WebApp.from_index(idx).repo_view()
    effects = _effects(repo, "fetch")
    assert any(e.category.name == "OUTBOUND_REQUEST" for e in effects), (
        "root-imported requests.Session.get should resolve to an OUTBOUND_REQUEST effect; "
        f"saw {[e.category.name for e in effects]}"
    )
