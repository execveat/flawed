"""Constant flag arguments: callee code a call site provably cannot reach (FLAW-433).

Value flow is context-insensitive: a callee's edges are shared by every caller.
That over-attributes provenance when a caller *configures* the callee with a
literal flag that switches part of its body off::

    def extract_token(headers_only=False):
        token = request.headers.get("X-API-Token")
        if token:
            return token
        if headers_only:
            return None
        return request.args.get("token")  # dead when headers_only=True


    extract_token(headers_only=True)  # this call never reads ?token=

This pass decides, per call edge, which callee lines are dead under the call's
literal arguments, so the flow tracer can leave those lines' edges out when it
stitches that call.  It is deliberately narrow and sound:

* only a branch whose test is exactly a bare parameter or ``not <param>`` is
  decided, and only when the callee body never rebinds that parameter (any
  Store, ``del`` or nested ``nonlocal`` disqualifies it);
* a method's positional arguments decide nothing (a bound and an unbound call
  map them differently); only its keyword arguments and defaults do;
* the parameter's value must be a literal at the call (``True``/``False``/
  ``None``/number/string) or, when the call does not pass it, a literal
  default -- and an omitted parameter is decided only when the call has no
  ``*args``/``**kwargs`` expansion that could supply it;
* a line is dead only when no live CFG block also contains it;
* the callee's CFG must be exact: a callee with ``try``/``with`` decides nothing,
  because the L1 CFG does not model exceptional control flow (a handler, a
  ``finally`` or a suppressing context manager can run code the normal-flow
  graph calls dead);
* the call must reach the callee's own body: a callee wrapped by a decorator
  (its own, or its class's) that is not a known pass-through, or whose name the
  module or class body rebinds (``f = wrap(f)``), decides nothing -- the
  wrapper can rewrite the arguments.

Anything else leaves the callee untouched (no pruning), so the pass can only
remove flows that the call provably cannot produce.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from typing import TYPE_CHECKING

from flawed._index._bindings import function_bindings, has_exceptional_flow

if TYPE_CHECKING:
    from collections.abc import Mapping

    from flawed._index import CodeIndex
    from flawed._index._graphs import ControlFlowGraph
    from flawed._index._types import CallArgument, CallEdge, FunctionRecord, Parameter

_CallKey = tuple[str, str, str, int, int]

PASS_THROUGH_DECORATORS = frozenset(
    {
        "builtins.staticmethod",
        "builtins.classmethod",
        "functools.cache",
        "functools.lru_cache",
        "functools.wraps",
        "abc.abstractmethod",
        "typing.final",
        "typing.override",
        "typing_extensions.final",
        "typing_extensions.override",
        "dataclasses.dataclass",
    }
)
"""Decorators (resolved FQNs) that call the decorated function with the caller's
own arguments, or do not wrap it at all.  Any other decorator -- or one L1 could
not resolve -- may rewrite the arguments, so its function's flags stay undecided."""


@dataclass(frozen=True)
class _FlagTest:
    """A branch block whose test is ``param`` (or ``not param``)."""

    param: str
    negated: bool
    dead_if_truthy: frozenset[int]
    dead_if_falsy: frozenset[int]


class ConstantArgumentPruning:
    """Per-call-edge callee lines that are dead under the call's literal arguments."""

    __slots__ = ("_dead_by_call",)

    def __init__(self, dead_by_call: Mapping[_CallKey, frozenset[int]] | None = None) -> None:
        self._dead_by_call = dict(dead_by_call or {})

    @classmethod
    def from_index(cls, idx: CodeIndex) -> ConstantArgumentPruning:
        """Decide every call into a function that branches on a bare parameter."""
        records = {fn.fqn: fn for fn in idx.functions}
        wrapped = _wrapped_targets(idx)
        # Parsing every project file for rebinding is the expensive part, and
        # only a function that actually branches on a flag needs the answer:
        # computed on first need, once per build.
        rebound: frozenset[str] | None = None
        tests_by_fqn: dict[str, tuple[_FlagTest, ...]] = {}
        for fqn, record in records.items():
            if not record.params:
                continue
            if fqn in wrapped or (record.parent_class or "") in wrapped:
                continue  # a wrapper may rewrite the arguments before the body runs
            cfg = idx.cfg(fqn)
            if cfg is None:
                continue
            tests = _flag_tests(cfg, record, idx)
            if not tests:
                continue
            if rebound is None:
                rebound = _rebound_names(idx)
            if record.name in rebound:
                continue  # ``f = wrap(f)``: the call may not reach this body
            tests_by_fqn[fqn] = tests

        dead_by_call: dict[_CallKey, frozenset[int]] = {}
        for call in idx.call_graph.edges:
            if call.callee_fqn is None:
                continue
            callee_tests = tests_by_fqn.get(call.callee_fqn)
            if not callee_tests:
                continue
            dead = _dead_lines_for_call(call, records[call.callee_fqn], callee_tests, idx)
            if dead:
                dead_by_call[_call_key(call)] = dead
        return cls(dead_by_call)

    def dead_lines(self, call: CallEdge) -> frozenset[int]:
        """Callee lines *call* provably cannot execute (empty when undecided)."""
        return self._dead_by_call.get(_call_key(call), frozenset())

    def __bool__(self) -> bool:
        return bool(self._dead_by_call)


def _call_key(call: CallEdge) -> _CallKey:
    return (
        call.caller_fqn,
        call.callee_fqn or "",
        call.location.file,
        call.location.line,
        call.location.column,
    )


def _wrapped_targets(idx: CodeIndex) -> frozenset[str]:
    """Functions and classes carrying a decorator that is not a known pass-through."""
    return frozenset(
        fact.target_fqn for fact in idx.decorators if fact.fqn not in PASS_THROUGH_DECORATORS
    )


def _rebound_names(idx: CodeIndex) -> frozenset[str]:
    """Names a function may be replaced under, so its callers may not reach its body.

    Read from every project file's AST: any store of the name outside its own
    ``def`` -- in a module or class body (assignment, unpacking, ``for``/``with``
    targets, walrus, ``del``, ``import ... as name``), an attribute store ending
    in it (``Cls.m = wrap(Cls.m)``, ``mod.f = ...``), a store under a ``global``
    declaration inside a function, or ``setattr(obj, "name", ...)``.  A store
    through ``globals()``/``vars()``/``locals()``/``__dict__`` subscripts, or a
    ``setattr`` with a computed name, could replace anything: then every name is
    rebound.  Matching by name alone over-approximates (it only disables pruning).
    """
    function_names = frozenset(record.name for record in idx.functions)
    names: set[str] = set()
    files = {record.file for record in idx.functions} | {
        edge.target_location.file for edge in idx.value_flow.edges
    }
    for file in sorted(files):
        try:
            tree = ast.parse((idx.repo_root / file).read_text())
        except (OSError, UnicodeDecodeError, SyntaxError, ValueError):
            return function_names  # an unreadable module could rebind anything
        stores = _StoreScan()
        stores.visit(tree)
        if stores.computed:
            return function_names
        names |= stores.names
    set_names = _setattr_names(idx)
    if set_names is None:
        return function_names  # setattr with a computed name: anything
    return frozenset(names | set_names)


class _StoreScan(ast.NodeVisitor):
    """Names stored outside function bodies, plus ``global`` stores inside them."""

    def __init__(self) -> None:
        self.names: set[str] = set()
        self.computed = False
        self._globals: list[set[str]] = []

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Store | ast.Del) and (
            not self._globals or node.id in self._globals[-1]
        ):
            self.names.add(node.id)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if isinstance(node.ctx, ast.Store | ast.Del):
            self.names.add(node.attr)
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if isinstance(node.ctx, ast.Store | ast.Del) and _namespace_mapping(node.value):
            self.computed = True
        self.generic_visit(node)

    def visit_alias(self, node: ast.alias) -> None:
        # ``from m import f`` re-exports the same object; ``from m import g as f``
        # binds ``f`` to another one.
        renamed = node.asname is not None and node.asname != node.name.rpartition(".")[2]
        if renamed and (not self._globals or node.asname in self._globals[-1]):
            self.names.add(node.asname or "")

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._function(node)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self._evaluated(*node.args.defaults, *node.args.kw_defaults)

    def _function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self._evaluated(*node.decorator_list, *node.args.defaults, *node.args.kw_defaults)
        declared = {
            name
            for inner in ast.walk(node)
            if isinstance(inner, ast.Global)
            for name in inner.names
        }
        self._globals.append(declared)
        for statement in node.body:
            self.visit(statement)
        self._globals.pop()

    def _evaluated(self, *parts: ast.expr | None) -> None:
        for part in parts:
            if part is not None:
                self.visit(part)


def _namespace_mapping(node: ast.expr) -> bool:
    """``globals()``, ``locals()``, ``vars(...)`` or ``X.__dict__``."""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        return node.func.id in {"globals", "locals", "vars"}
    return isinstance(node, ast.Attribute) and node.attr == "__dict__"


def _setattr_names(idx: CodeIndex) -> set[str] | None:
    """Names ``setattr(obj, "name", ...)`` stores; ``None`` if one name is computed."""
    names: set[str] = set()
    for call in idx.call_graph.edges:
        if call.callee_fqn != "builtins.setattr":
            continue
        for argument in call.arguments:
            if argument.keyword is None and argument.position == 1:
                literal = _literal_string(argument.expression)
                if literal is None:
                    return None
                names.add(literal)
    return names


def _literal_string(expression: str) -> str | None:
    try:
        value = ast.literal_eval(expression.strip())
    except (ValueError, SyntaxError, TypeError, MemoryError, RecursionError):
        return None
    return value if isinstance(value, str) else None


def _flag_tests(
    cfg: ControlFlowGraph, record: FunctionRecord, idx: CodeIndex
) -> tuple[_FlagTest, ...]:
    params = {param.name for param in record.params}
    flags = [
        (block, flag)
        for block in cfg.blocks
        if block.condition_expr is not None
        and (flag := _bare_flag(block.condition_expr)) is not None
        and flag[0] in params
    ]
    if not flags:
        return ()
    # Every way the body could rebind the parameter (for/with/except/walrus
    # targets, del, a nested ``nonlocal``, ...) disqualifies it; an unparsable
    # body decides nothing.
    source = idx.source(record.location)
    bindings = function_bindings(source)
    if bindings is None or has_exceptional_flow(source) is not False:
        return ()
    tests: list[_FlagTest] = []
    for block, (name, negated) in flags:
        if not bindings.never_rebound(name):
            continue
        tests.append(
            _FlagTest(
                param=name,
                negated=negated,
                dead_if_truthy=_dead_lines(cfg, block.id, taken="false" if negated else "true"),
                dead_if_falsy=_dead_lines(cfg, block.id, taken="true" if negated else "false"),
            )
        )
    return tuple(tests)


def _bare_flag(expression: str) -> tuple[str, bool] | None:
    """``("p", False)`` for ``p``, ``("p", True)`` for ``not p``, else ``None``."""
    try:
        node = ast.parse(expression.strip(), mode="eval").body
    except SyntaxError:
        return None
    negated = False
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        negated, node = True, node.operand
    if isinstance(node, ast.Name):
        return node.id, negated
    return None


def _dead_lines(cfg: ControlFlowGraph, block_id: int, *, taken: str) -> frozenset[int]:
    """Lines only reachable through the branch edge that is *not* taken."""
    entry = cfg.entry
    if entry is None:
        return frozenset()
    blocked = {
        (edge.source_id, edge.target_id)
        for edge in cfg.edges
        if edge.source_id == block_id and edge.label in {"true", "false"} and edge.label != taken
    }
    if not blocked:
        return frozenset()
    live: set[int] = set()
    pending = [entry.id]
    while pending:
        current = pending.pop()
        if current in live:
            continue
        live.add(current)
        pending.extend(
            edge.target_id
            for edge in cfg.edges
            if edge.source_id == current and (edge.source_id, edge.target_id) not in blocked
        )
    live_lines: set[int] = set()
    dead_lines: set[int] = set()
    for block in cfg.blocks:
        lines = live_lines if block.id in live else dead_lines
        for span in block.statements:
            lines.update(range(span.line, (span.end_line or span.line) + 1))
        if block.condition_location is not None:
            lines.add(block.condition_location.line)
    return frozenset(dead_lines - live_lines)


def _dead_lines_for_call(
    call: CallEdge,
    callee: FunctionRecord,
    tests: tuple[_FlagTest, ...],
    idx: CodeIndex,
) -> frozenset[int]:
    dead: set[int] = set()
    has_expansion = any(_is_expansion(argument, idx) for argument in call.arguments)
    for test in tests:
        truthy = _bound_truthiness(call, callee, test.param, has_expansion=has_expansion)
        if truthy is None:
            continue
        dead.update(test.dead_if_truthy if truthy else test.dead_if_falsy)
    return frozenset(dead)


def _bound_truthiness(
    call: CallEdge, callee: FunctionRecord, name: str, *, has_expansion: bool
) -> bool | None:
    """Truthiness of parameter *name* at *call*, or ``None`` when not a literal."""
    param = next((p for p in callee.params if p.name == name), None)
    if param is None or has_expansion:
        return None  # an expansion can bind any parameter, positionally or by name
    for argument in call.arguments:
        binds = _binds(argument, param, callee)
        if binds is None:
            return None
        if binds:
            return _literal_truthiness(argument.expression)
    if param.default is None:
        return None
    return _literal_truthiness(param.default)


def _binds(argument: CallArgument, param: Parameter, callee: FunctionRecord) -> bool | None:
    """Whether *argument* binds *param*; ``None`` when that cannot be told."""
    if argument.keyword is not None:
        return argument.keyword == param.name
    if argument.position is None:
        return False
    if callee.parent_class is not None:
        # A method's positional arguments shift by one for a bound call
        # (``obj.m(x)``) but not for an unbound one (``Cls.m(obj, x)``), and the
        # call edge does not say which: stay undecided.
        return None
    positional = [
        p for p in callee.params if p.kind.value in {"positional_only", "positional_or_keyword"}
    ]
    return argument.position < len(positional) and positional[argument.position].name == param.name


def _is_expansion(argument: CallArgument, idx: CodeIndex) -> bool:
    """True for a ``*args`` / ``**kwargs`` argument (L1 records it unstarred)."""
    if argument.keyword is not None:
        return False
    text = idx.source(argument.location)
    if not text:
        return True  # cannot prove it is not an expansion: stay undecided
    first_line = text.splitlines()[0]
    return first_line[argument.location.column :].lstrip().startswith("*")


def _literal_truthiness(expression: str) -> bool | None:
    try:
        value = ast.literal_eval(expression.strip())
    except (ValueError, SyntaxError, TypeError, MemoryError, RecursionError):
        return None
    return bool(value)
