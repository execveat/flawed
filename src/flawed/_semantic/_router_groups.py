"""Router group extraction for the provider engine.

This module scans Layer 1 value-flow and call-graph edges to extract
router-group metadata (group name, URL prefix) from constructor
assignments and mount calls declared by providers.
"""

from __future__ import annotations

import ast
from typing import TYPE_CHECKING

from flawed._index._types import FlowKind
from flawed._semantic._conversion_utils import simple_name as _simple_name
from flawed._semantic._expr_cache import parse_expression as _parse_expression
from flawed._semantic._matching import _as_tuple, _module_fqns_by_file
from flawed._semantic._predicate_eval import _find_argument
from flawed._semantic._provider_engine import (
    RouterGroupInfo,
    canonicalize_fqn,
)
from flawed.core import AnalysisGap, GapKind

if TYPE_CHECKING:
    from collections.abc import Mapping

    from flawed._index import CodeIndex
    from flawed._semantic.providers import Provider, RouterGroupMountPattern, RouterGroupPattern


def _collect_group_constructor_fqns(
    providers: tuple[Provider, ...],
) -> dict[str, RouterGroupPattern]:
    """Collect router-group constructor FQNs from active providers.

    Returns a mapping from canonical constructor FQN to the pattern
    that declared it, so the engine knows which name_arg and prefix_kwarg
    to use when parsing the constructor call.
    """
    result: dict[str, RouterGroupPattern] = {}
    for provider in providers:
        for pattern in provider.router_groups:
            for fqn in _as_tuple(pattern.constructor_fqn):
                result[fqn] = pattern
    return result


def _collect_mount_patterns(
    providers: tuple[Provider, ...],
) -> tuple[RouterGroupMountPattern, ...]:
    """Collect router-group mount patterns from active providers."""
    return tuple(pattern for provider in providers for pattern in provider.router_group_mounts)


def _collect_app_prefix_kwargs(
    mount_patterns: tuple[RouterGroupMountPattern, ...],
) -> dict[str, str]:
    """Collect constructor-prefix kwargs from mount patterns."""
    result: dict[str, str] = {}
    for pattern in mount_patterns:
        if pattern.app_prefix_kwarg is None:
            continue
        for fqn in _as_tuple(pattern.app_fqn):
            result[fqn] = pattern.app_prefix_kwarg
    return result


def _record_app_prefix(
    call_node: ast.Call,
    variable_fqn: str,
    app_prefix_kwarg: str | None,
    app_prefixes: dict[str, str],
    app_prefix_gaps: dict[str, tuple[AnalysisGap, ...]],
) -> None:
    """Record a parent constructor's stacking prefix (or its gap), if declared."""
    if app_prefix_kwarg is None:
        return
    prefix, gaps = _extract_group_prefix(call_node, variable_fqn, app_prefix_kwarg)
    if prefix is not None:
        app_prefixes[variable_fqn] = prefix
    if gaps:
        app_prefix_gaps[variable_fqn] = gaps


def _extract_router_group_info(
    idx: CodeIndex,
    aliases: dict[str, str],
    providers: tuple[Provider, ...],
) -> tuple[RouterGroupInfo, ...]:
    """Extract router-group metadata from module-level constructor assignments.

    Scans the same value-flow ASSIGN edges as ``_instance_method_aliases``
    but extracts the constructor's name argument and prefix keyword.
    Then scans call edges and value-flow for mount calls that may
    override the prefix.
    """
    group_patterns = _collect_group_constructor_fqns(providers)
    if not group_patterns:
        return ()

    mount_patterns = _collect_mount_patterns(providers)
    app_prefix_kwargs = _collect_app_prefix_kwargs(mount_patterns)

    module_by_file = _module_fqns_by_file(idx)
    infos: dict[str, RouterGroupInfo] = {}
    # Pattern per group variable, so mount-time composition can consult
    # declarative flags (e.g. prefix_defaults_to_name).
    patterns_by_var: dict[str, RouterGroupPattern] = {}
    # Track variable FQN → canonical class FQN for all constructor
    # assignments so mount-call resolution can identify app instances.
    instance_classes: dict[str, str] = {}
    # Track app constructor prefixes that should stack onto mounted groups.
    app_prefixes: dict[str, str] = {}
    app_prefix_gaps: dict[str, tuple[AnalysisGap, ...]] = {}

    for edge in idx.value_flow.edges:
        if edge.kind is not FlowKind.ASSIGN:
            continue

        target_name = _simple_name(edge.target_expr)
        if target_name is None:
            continue

        # Compute the assigned variable's FQN. A module-level constructor
        # (``bp = Blueprint(...)`` at top level) keys by module. A constructor
        # inside a factory / ``init_app`` function (the
        # ``load_blueprints(app)`` factory pattern, where the Blueprint is a
        # function-local) keys by the enclosing function's ``<locals>`` scope,
        # so the FQN matches the receiver L1 records for in-function route
        # registrations — e.g. ``app.load_blueprints.<locals>.auth`` for an
        # ``auth.add_url_rule(...)`` call site. Without this, factory-pattern
        # blueprints are never found and every route gets group=None.
        if edge.containing_function_fqn is None:
            module_fqn = module_by_file.get(edge.target_location.file)
            if module_fqn is None:
                continue
            variable_fqn = f"{module_fqn}.{target_name}"
        else:
            variable_fqn = f"{edge.containing_function_fqn}.<locals>.{target_name}"

        call_node = _parse_call_node(edge.source_expr)
        if call_node is None:
            continue

        constructor_expr_str = ast.unparse(call_node.func)
        constructor_fqn = idx.symbols.resolve(constructor_expr_str, edge.source_location.file)
        if constructor_fqn is None:
            constructor_fqn = constructor_expr_str
        constructor_fqn = canonicalize_fqn(constructor_fqn, aliases)

        instance_classes[variable_fqn] = constructor_fqn

        _record_app_prefix(
            call_node,
            variable_fqn,
            app_prefix_kwargs.get(constructor_fqn),
            app_prefixes,
            app_prefix_gaps,
        )

        pattern = group_patterns.get(constructor_fqn)
        if pattern is None:
            continue
        patterns_by_var[variable_fqn] = pattern

        group, group_gaps = _extract_group_name(call_node, variable_fqn, pattern.name_arg)
        prefix, prefix_gaps = _extract_group_prefix(call_node, variable_fqn, pattern.prefix_kwarg)

        infos[variable_fqn] = RouterGroupInfo(
            variable_fqn=variable_fqn,
            constructor_fqn=constructor_fqn,
            group=group,
            url_prefix=prefix,
            group_gaps=group_gaps,
            prefix_gaps=prefix_gaps,
        )

    # Scan call edges and value-flow for mount-call prefix overrides.
    _apply_mount_overrides(
        infos,
        instance_classes,
        idx,
        aliases,
        mount_patterns,
        app_prefixes,
        app_prefix_gaps,
        patterns_by_var,
    )

    return tuple(infos.values())


def _extract_group_name(
    call_node: ast.Call,
    variable_fqn: str,
    name_arg: int,
) -> tuple[str | None, tuple[AnalysisGap, ...]]:
    """Extract the router-group name from a positional constructor arg."""
    if name_arg >= len(call_node.args):
        return None, (
            AnalysisGap(
                kind=GapKind.INFERENCE_FAILURE,
                message=f"Router group {variable_fqn}: missing name argument",
                source_error="router_group_extraction: no positional args",
                origin_phase="router_group_extraction",
            ),
        )
    arg_node = call_node.args[name_arg]
    literal = _try_ast_literal_string(arg_node)
    if literal is not None:
        return literal, ()
    return None, (
        AnalysisGap(
            kind=GapKind.INFERENCE_FAILURE,
            message=f"Router group {variable_fqn}: dynamic name ({ast.unparse(arg_node)})",
            source_error="router_group_extraction: non-literal name",
            origin_phase="router_group_extraction",
        ),
    )


def _extract_group_prefix(
    call_node: ast.Call,
    variable_fqn: str,
    prefix_kwarg: str,
) -> tuple[str | None, tuple[AnalysisGap, ...]]:
    """Extract URL prefix from the constructor keyword args."""
    for kw in call_node.keywords:
        if kw.arg == prefix_kwarg:
            literal = _try_ast_literal_string(kw.value)
            if literal is not None:
                return literal, ()
            return None, (
                AnalysisGap(
                    kind=GapKind.INFERENCE_FAILURE,
                    message=(
                        f"Router group {variable_fqn}: "
                        f"dynamic {prefix_kwarg} ({ast.unparse(kw.value)})"
                    ),
                    source_error="router_group_extraction: non-literal prefix",
                    origin_phase="router_group_extraction",
                ),
            )
    return None, ()


def _apply_mount_overrides(
    infos: dict[str, RouterGroupInfo],
    instance_classes: dict[str, str],
    idx: CodeIndex,
    aliases: dict[str, str],
    mount_patterns: tuple[RouterGroupMountPattern, ...],
    app_prefixes: dict[str, str],
    app_prefix_gaps: dict[str, tuple[AnalysisGap, ...]],
    patterns_by_var: Mapping[str, RouterGroupPattern],
) -> None:
    """Override URL prefix from mount calls declared by providers.

    Checks both call graph edges and module-level value-flow argument
    edges.  A module-level mount call can appear in BOTH sources (the
    AST call graph includes module-level calls), so the call-edges pass
    reports the sites it applied and the value-flow pass skips them --
    each mount site applies exactly once, keeping composition (e.g.
    constructor-prefix stacking) order-independent.
    """
    if not mount_patterns:
        return
    applied_sites = _apply_mount_from_call_edges(
        infos,
        instance_classes,
        idx,
        aliases,
        mount_patterns,
        app_prefixes,
        app_prefix_gaps,
        patterns_by_var,
    )
    _apply_mount_from_value_flow(
        infos,
        idx,
        aliases,
        mount_patterns,
        app_prefixes,
        app_prefix_gaps,
        patterns_by_var,
        applied_sites,
    )


def _apply_mount_from_call_edges(
    infos: dict[str, RouterGroupInfo],
    instance_classes: dict[str, str],
    idx: CodeIndex,
    aliases: dict[str, str],
    mount_patterns: tuple[RouterGroupMountPattern, ...],
    app_prefixes: dict[str, str],
    app_prefix_gaps: dict[str, tuple[AnalysisGap, ...]],
    patterns_by_var: Mapping[str, RouterGroupPattern],
) -> set[tuple[str, int]]:
    """Extract mount calls from call edges; return the applied call sites."""
    applied_sites: set[tuple[str, int]] = set()
    for mount_pattern in mount_patterns:
        app_fqns = frozenset(_as_tuple(mount_pattern.app_fqn))
        mount_method = mount_pattern.mount_method

        for edge in idx.call_graph.edges:
            if edge.callee_fqn is None:
                continue

            receiver, sep, method = edge.callee_fqn.rpartition(".")
            if not sep or method != mount_method:
                continue
            receiver_class = instance_classes.get(receiver)
            if receiver_class is None:
                canonical_receiver = canonicalize_fqn(receiver, aliases)
                receiver_class = instance_classes.get(canonical_receiver)
            if receiver_class not in app_fqns:
                continue

            group_arg = _find_argument(
                edge.arguments, position=mount_pattern.group_arg, keyword=None
            )
            if group_arg is None:
                continue
            group_name = _simple_name(group_arg.expression)
            if group_name is None:
                continue

            stack, stack_gaps = _stack_for_receiver(
                receiver, aliases, app_prefixes, app_prefix_gaps
            )

            prefix_arg = _find_argument(
                edge.arguments, position=None, keyword=mount_pattern.prefix_kwarg
            )
            # A bare mount (no path=, no stack) still composes: name-derived
            # defaults (prefix_defaults_to_name) apply only at resolved mount
            # sites, and a no-op composition is harmless for everyone else.

            _update_group_prefix(
                infos,
                group_name,
                prefix_arg.expression if prefix_arg is not None else None,
                stack_prefix=stack,
                stack_gaps=stack_gaps,
                patterns_by_var=patterns_by_var,
            )
            applied_sites.add((edge.location.file, edge.location.line))

    return applied_sites


def _stack_for_receiver(
    receiver_fqn: str | None,
    aliases: dict[str, str],
    app_prefixes: dict[str, str],
    app_prefix_gaps: dict[str, tuple[AnalysisGap, ...]],
) -> tuple[str | None, tuple[AnalysisGap, ...]]:
    """Resolve a mount receiver's constructor stacking prefix (raw, then canonical)."""
    if receiver_fqn is None:
        return None, ()
    stack = app_prefixes.get(receiver_fqn)
    stack_gaps = app_prefix_gaps.get(receiver_fqn, ())
    if stack is None or not stack_gaps:
        canonical = canonicalize_fqn(receiver_fqn, aliases)
        if stack is None:
            stack = app_prefixes.get(canonical)
        if not stack_gaps:
            stack_gaps = app_prefix_gaps.get(canonical, ())
    return stack, stack_gaps


def _collect_module_mount_sites(
    idx: CodeIndex,
    mount_suffixes: tuple[str, ...],
) -> dict[tuple[str, int], tuple[list[str], str | None]]:
    """Group module-level mount-call ARGUMENT edges by ``(file, line)`` call site.

    Returns ``(args, receiver_fqn)`` per site; the receiver comes from the
    first edge whose ``callsite_callee_fqn`` carries the mount suffix.
    """
    sites: dict[tuple[str, int], tuple[list[str], str | None]] = {}
    for edge in idx.value_flow.edges:
        if edge.kind is not FlowKind.ARGUMENT or edge.containing_function_fqn is not None:
            continue
        matched = next((s for s in mount_suffixes if edge.target_expr.endswith(s)), None)
        if matched is None:
            continue
        receiver_fqn: str | None = None
        callee = edge.callsite_callee_fqn
        if callee is not None and callee.endswith(matched):
            receiver_fqn = callee[: -len(matched)]
        key = (edge.target_location.file, edge.target_location.line)
        args, stored = sites.get(key, ([], None))
        args.append(edge.source_expr)
        sites[key] = (args, stored if stored is not None else receiver_fqn)
    return sites


def _group_and_prefix_args(args: list[str]) -> tuple[str | None, str | None]:
    """Pick the group variable and prefix literal from call-site args.

    The first simple name is the group variable; the first string literal is
    the prefix expression.
    """
    group_name: str | None = None
    prefix_expr: str | None = None
    for a in args:
        name = _simple_name(a)
        if name is not None and group_name is None:
            group_name = name
        elif _try_literal_string_from_expression(a) is not None and prefix_expr is None:
            prefix_expr = a
    return group_name, prefix_expr


def _apply_mount_from_value_flow(
    infos: dict[str, RouterGroupInfo],
    idx: CodeIndex,
    aliases: dict[str, str],
    mount_patterns: tuple[RouterGroupMountPattern, ...],
    app_prefixes: dict[str, str],
    app_prefix_gaps: dict[str, tuple[AnalysisGap, ...]],
    patterns_by_var: Mapping[str, RouterGroupPattern],
    applied_sites: set[tuple[str, int]],
) -> None:
    """Extract mount calls from module-level argument flow edges.

    L1 records module-level call arguments as ``FlowKind.ARGUMENT``
    value-flow edges with ``target_expr`` ending in the mount method
    name; we group by (file, line) to reconstruct individual call
    sites.  Sites the call-edges pass already applied are skipped --
    a module-level mount can appear in both sources, and applying a
    stacking composition twice would double the constructor prefix.
    """
    mount_suffixes = tuple(f".{p.mount_method}" for p in mount_patterns)
    if not mount_suffixes:
        return

    for site, (args, receiver_fqn) in _collect_module_mount_sites(idx, mount_suffixes).items():
        if site in applied_sites:
            continue
        group_name, prefix_expr = _group_and_prefix_args(args)
        if group_name is None:
            continue
        stack, stack_gaps = _stack_for_receiver(
            receiver_fqn, aliases, app_prefixes, app_prefix_gaps
        )
        _update_group_prefix(
            infos,
            group_name,
            prefix_expr,
            stack_prefix=stack,
            stack_gaps=stack_gaps,
            patterns_by_var=patterns_by_var,
        )


def _update_group_prefix(
    infos: dict[str, RouterGroupInfo],
    group_var_name: str,
    prefix_expression: str | None,
    *,
    stack_prefix: str | None = None,
    stack_gaps: tuple[AnalysisGap, ...] = (),
    patterns_by_var: Mapping[str, RouterGroupPattern] | None = None,
) -> None:
    """Apply the mount-prefix override, then stack the constructor-level prefix."""
    for var_fqn, info in infos.items():
        if not var_fqn.endswith(f".{group_var_name}"):
            continue
        new_prefix, new_gaps = _composed_prefix(
            var_fqn,
            info,
            prefix_expression,
            stack_prefix,
            stack_gaps,
            (patterns_by_var or {}).get(var_fqn),
        )
        infos[var_fqn] = RouterGroupInfo(
            variable_fqn=info.variable_fqn,
            constructor_fqn=info.constructor_fqn,
            group=info.group,
            url_prefix=new_prefix,
            group_gaps=info.group_gaps,
            prefix_gaps=new_gaps,
        )
        break


def _composed_prefix(
    var_fqn: str,
    info: RouterGroupInfo,
    prefix_expression: str | None,
    stack_prefix: str | None,
    stack_gaps: tuple[AnalysisGap, ...],
    pattern: RouterGroupPattern | None = None,
) -> tuple[str | None, tuple[AnalysisGap, ...]]:
    """Resolve override-then-stack composition to ``(url_prefix, prefix_gaps)``.

    The mount ``path=`` literal overrides the group's own prefix; the parent
    constructor prefix then stacks in front of whichever base won.  Every
    unresolvable part fails closed: the composed prefix becomes ``None`` with
    the gaps carried, never a partially-asserted URL.
    When the pattern declares ``prefix_defaults_to_name`` and no non-empty literal
    base won, the group name supplies the base (``"/" + name``).
    """
    base: str | None
    base_gaps: tuple[AnalysisGap, ...]
    if prefix_expression is not None:
        literal = _try_literal_string_from_expression(prefix_expression)
        if literal is None:
            return None, (_dynamic_mount_prefix_gap(var_fqn), *stack_gaps)
        base, base_gaps = literal, ()
    else:
        base, base_gaps = info.url_prefix, info.prefix_gaps
    if (
        pattern is not None
        and pattern.prefix_defaults_to_name
        and info.group is not None
        and ((base is None and not base_gaps) or base == "")
    ):
        # Framework name-default (flask-restx ``path or "/" + name``): fires
        # only at a resolved mount site — an unmounted group never reaches
        # composition, so its routes keep the honest pending gap (the
        # FLAW-406 revert lesson). An explicit empty-string path is falsy
        # upstream and falls back to the name as well. Dynamic constructor
        # paths (base_gaps) and dynamic names (group None) stay honest gaps.
        base, base_gaps = f"/{info.group}", ()
    if stack_gaps:
        return None, (*base_gaps, *stack_gaps)
    if stack_prefix is not None and base is not None:
        return _stack_url_prefixes(stack_prefix, base), ()
    # Remaining: no stack (keep base), or stack onto an unknown base (stays
    # unknown -- the stack alone is never asserted).  Both reduce to ``base``.
    return base, base_gaps


def _dynamic_mount_prefix_gap(var_fqn: str) -> AnalysisGap:
    """Gap for a mount call whose prefix argument is not a literal."""
    return AnalysisGap(
        kind=GapKind.INFERENCE_FAILURE,
        message=(f"Router group {var_fqn}: dynamic prefix in mount call"),
        source_error="router_group_extraction: non-literal mount prefix",
        origin_phase="router_group_extraction",
    )


def _stack_url_prefixes(app_prefix: str, group_prefix: str) -> str:
    """Join constructor and group prefixes with a single slash.

    ``app_prefix`` normalization is a one-way trim of trailing ``/``; an
    empty or ``"/"`` ``app_prefix`` is a no-op.
    """
    app_prefix = app_prefix.rstrip("/")
    if not app_prefix:
        return group_prefix
    if group_prefix.startswith("/"):
        return f"{app_prefix}{group_prefix}"
    return f"{app_prefix}/{group_prefix}"


def _parse_call_node(expression: str) -> ast.Call | None:
    """Parse a source expression and return its Call AST node, or None."""
    tree = _parse_expression(expression)
    if tree is None:
        return None
    node = tree.body
    if isinstance(node, ast.Call):
        return node
    return None


def _try_ast_literal_string(node: ast.expr) -> str | None:
    """Extract a literal string from an AST expression node."""
    try:
        value = ast.literal_eval(node)
    except (SyntaxError, ValueError):
        return None
    return value if isinstance(value, str) else None


def _try_literal_string_from_expression(expression: str) -> str | None:
    """Extract a literal string value from a source expression string."""
    try:
        value = ast.literal_eval(expression)
    except (SyntaxError, ValueError):
        return None
    return value if isinstance(value, str) else None
