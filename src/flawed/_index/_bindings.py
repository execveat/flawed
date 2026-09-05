"""How a function binds its names (FLAW-433/434 soundness).

L1's assignment facts cover ``x = ...`` / ``x: T = ...`` / ``x += ...`` /
unpacking, but a name is also bound by ``for``/``with``/``except``/walrus
targets, imports, ``del``, ``match`` captures, and -- from a nested function --
``nonlocal``.  A pass that reasons about "the only bindings of this name"
(constant-flag pruning, local-instance receiver typing) must see all of them,
or it decides from an incomplete picture and fails open.

:func:`function_bindings` parses one function's source and reports, per name,
whether every binding is a plain or annotated assignment, and which names are
the function's own locals under Python's static scoping (``global`` and
``nonlocal`` declarations excluded).  A function whose source cannot be parsed
yields ``None`` so callers stay undecided.

:func:`has_exceptional_flow` tells whether a function's own body contains a
``try`` or ``with`` statement -- control flow the L1 CFG does not model.
"""

from __future__ import annotations

import ast
import textwrap
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

    from flawed._index._types import FunctionRecord, SourceSpan


@dataclass(frozen=True)
class FunctionBindings:
    """The names a function binds, split by how."""

    params: frozenset[str]
    """The function's own parameters."""

    assigned: frozenset[str]
    """Names bound by a plain ``name = ...`` or ``name: T = ...`` statement."""

    other: frozenset[str]
    """Names bound any other way, or shared with an outer scope.

    ``for``/``with``/``except``/walrus/``match`` targets, augmented and
    unpacking assignments, imports, ``del``, names a nested function rebinds via
    ``nonlocal``, and names this function declares ``global``/``nonlocal``.
    """

    declared_global: frozenset[str] = frozenset()
    """Names this function declares ``global``: module globals, wherever assigned."""

    declared_nonlocal: frozenset[str] = frozenset()
    """Names this function declares ``nonlocal``: an enclosing function's locals."""

    own: frozenset[str] = frozenset()
    """This function's locals: every name its own scope binds (parameters
    included), minus its ``global`` / ``nonlocal`` declarations."""

    def only_assigned(self, name: str) -> bool:
        """True when *name* is bound solely by plain/annotated assignments here."""
        return name in self.assigned and name not in self.other and name not in self.params

    def never_rebound(self, name: str) -> bool:
        """True when parameter *name* is bound only by the ``def`` itself."""
        return name in self.params and name not in self.assigned and name not in self.other


def function_bindings_at(lines: Sequence[str], span: SourceSpan) -> FunctionBindings | None:
    """Bindings of the function at *span* in a file's *lines*, or ``None`` if unparsable."""
    return function_bindings("\n".join(lines[span.line - 1 : span.end_line]))


def function_bindings(source: str) -> FunctionBindings | None:
    """Bindings of the function whose (possibly indented) *source* is given."""
    function = _parse_function(source)
    if function is None:
        return None
    collector = _Collector()
    for statement in function.body:
        collector.visit(statement)
    params = frozenset(_param_names(function.args))
    declared = collector.declared_global | collector.declared_nonlocal
    return FunctionBindings(
        params=params,
        assigned=frozenset(collector.assigned),
        other=frozenset(collector.other),
        declared_global=frozenset(collector.declared_global),
        declared_nonlocal=frozenset(collector.declared_nonlocal),
        own=frozenset((params | collector.bound) - declared),
    )


def has_exceptional_flow(source: str) -> bool | None:
    """Whether the function's own body has a ``try``/``with``; ``None`` if unparsable.

    Nested function and class bodies are not part of this function's CFG and do
    not count.
    """
    function = _parse_function(source)
    if function is None:
        return None
    pending: list[ast.AST] = list(function.body)
    while pending:
        node = pending.pop()
        if isinstance(node, ast.Try | ast.TryStar | ast.With | ast.AsyncWith):
            return True
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | ast.Lambda):
            continue
        pending.extend(ast.iter_child_nodes(node))
    return False


def _parse_function(source: str) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    try:
        module = ast.parse(textwrap.dedent(source))
    except SyntaxError:
        return None
    return next(
        (n for n in module.body if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)), None
    )


def _param_names(args: ast.arguments) -> list[str]:
    names = [a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)]
    names.extend(a.arg for a in (args.vararg, args.kwarg) if a is not None)
    return names


class _Collector(ast.NodeVisitor):
    """Walk one function body; nested scopes contribute only their ``nonlocal``s."""

    def __init__(self) -> None:
        self.assigned: set[str] = set()
        self.other: set[str] = set()
        self.bound: set[str] = set()
        """Every name this scope itself binds, however."""
        self.declared_global: set[str] = set()
        self.declared_nonlocal: set[str] = set()

    def _bind_other(self, name: str) -> None:
        self.other.add(name)
        self.bound.add(name)

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.assigned.add(target.id)
                self.bound.add(target.id)
            else:
                self._other_targets(target)
        self.visit(node.value)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if isinstance(node.target, ast.Name) and node.value is not None:
            self.assigned.add(node.target.id)
            self.bound.add(node.target.id)
        else:
            self._other_targets(node.target)
        if node.value is not None:
            self.visit(node.value)

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Store | ast.Del):
            self._bind_other(node.id)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.name:
            self._bind_other(node.name)
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self._bind_other((alias.asname or alias.name).split(".")[0])

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            self._bind_other(alias.asname or alias.name)

    def visit_Global(self, node: ast.Global) -> None:
        self.other.update(node.names)
        self.declared_global.update(node.names)

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        self.other.update(node.names)
        self.declared_nonlocal.update(node.names)

    def visit_MatchAs(self, node: ast.MatchAs) -> None:
        if node.name:
            self._bind_other(node.name)
        self.generic_visit(node)

    def visit_MatchStar(self, node: ast.MatchStar) -> None:
        if node.name:
            self._bind_other(node.name)

    def visit_MatchMapping(self, node: ast.MatchMapping) -> None:
        if node.rest:
            self._bind_other(node.rest)
        self.generic_visit(node)

    def visit_TypeAlias(self, node: ast.TypeAlias) -> None:
        self._bind_other(node.name.id)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._bind_other(node.name)
        self._evaluated_here(*node.decorator_list, *_defaults(node.args), node.returns)
        self._nested_scope(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._bind_other(node.name)
        self._evaluated_here(*node.decorator_list, *_defaults(node.args), node.returns)
        self._nested_scope(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._bind_other(node.name)
        self._evaluated_here(
            *node.decorator_list, *node.bases, *(keyword.value for keyword in node.keywords)
        )
        self._nested_scope(node)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self._evaluated_here(*_defaults(node.args))
        self._nested_scope(node)

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._comprehension(node, node.elt)

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self._comprehension(node, node.elt)

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self._comprehension(node, node.elt)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._comprehension(node, node.key, node.value)

    def _comprehension(
        self, node: ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp, *elts: ast.expr
    ) -> None:
        # A comprehension is its own scope: its ``for`` targets bind there.  Only
        # the first iterable runs here, and a walrus anywhere inside binds here.
        first, *rest = node.generators
        self.visit(first.iter)
        inner: list[ast.AST] = [*elts, *first.ifs]
        for generator in rest:
            inner.extend((generator.iter, *generator.ifs))
        for part in inner:
            for sub in ast.walk(part):
                if isinstance(sub, ast.NamedExpr) and isinstance(sub.target, ast.Name):
                    self._bind_other(sub.target.id)

    def _evaluated_here(self, *parts: ast.expr | None) -> None:
        # Decorators, defaults, annotations and class bases run in *this*
        # scope: a walrus there binds here.
        for part in parts:
            if part is not None:
                self.visit(part)

    def _nested_scope(self, node: ast.AST) -> None:
        # A nested scope binds its own names; only ``nonlocal`` reaches out.
        for inner in ast.walk(node):
            if isinstance(inner, ast.Nonlocal):
                self.other.update(inner.names)

    def _other_targets(self, target: ast.expr) -> None:
        for node in ast.walk(target):
            if isinstance(node, ast.Name):
                self._bind_other(node.id)


def _defaults(args: ast.arguments) -> list[ast.expr | None]:
    return [*args.defaults, *args.kw_defaults]


class UnknownScope:
    """Sentinel: a function's scoping cannot be read (no parsable source)."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "UNKNOWN"


UNKNOWN = UnknownScope()
"""Returned by :meth:`NameScopes.owner` when a function's source is unavailable."""


class NameScopes:
    """Which function's local a name used in a function denotes (FLAW-437).

    Python scoping is static: a name a function binds is its local unless it is
    declared ``global`` (a module global) or ``nonlocal`` (an enclosing
    function's local); a name it only reads is the nearest enclosing function's
    local that binds it, else a module global or builtin.  Functions are parsed
    lazily from the repository source and memoized.
    """

    __slots__ = ("_bindings", "_lines", "_owners", "_records", "_repo_root")

    def __init__(self, functions: Iterable[FunctionRecord], repo_root: Path | str) -> None:
        self._records = {record.fqn: record for record in functions}
        self._repo_root = Path(repo_root)
        self._lines: dict[str, list[str] | None] = {}
        self._bindings: dict[str, FunctionBindings | None] = {}
        self._owners: dict[tuple[str, str], str | None | UnknownScope] = {}

    def owner(self, fqn: str, name: str) -> str | None | UnknownScope:
        """The FQN of the function whose local *name* (used in *fqn*) is.

        ``None`` for a module global or builtin; :data:`UNKNOWN` when a function
        on the lookup chain has no readable source.
        """
        key = (fqn, name)
        if key not in self._owners:
            self._owners[key] = self._lookup(fqn, name)
        return self._owners[key]

    def _lookup(self, fqn: str, name: str) -> str | None | UnknownScope:
        bindings = self.bindings(fqn)
        if bindings is None:
            return UNKNOWN
        if name in bindings.declared_global or name in bindings.own:
            return fqn if name in bindings.own else None
        # Free or ``nonlocal``: the nearest enclosing function that binds it.
        scope: str | None = self._parent(fqn)
        while scope is not None:
            enclosing = self.bindings(scope)
            if enclosing is None:
                return UNKNOWN
            if name in enclosing.own or name in enclosing.declared_global:
                return scope if name in enclosing.own else None
            scope = self._parent(scope)
        return None

    def bindings(self, fqn: str) -> FunctionBindings | None:
        """The parsed bindings of *fqn*, or ``None`` without readable source."""
        if fqn not in self._bindings:
            record = self._records.get(fqn)
            lines = self._file_lines(record.location.file) if record is not None else None
            self._bindings[fqn] = (
                function_bindings_at(lines, record.location)
                if record is not None and lines is not None
                else None
            )
        return self._bindings[fqn]

    def _parent(self, fqn: str) -> str | None:
        record = self._records.get(fqn)
        if record is not None and record.parent_function:
            return record.parent_function
        return fqn.rpartition(".<locals>.")[0] or None

    def _file_lines(self, file: str) -> list[str] | None:
        if file not in self._lines:
            try:
                self._lines[file] = (self._repo_root / file).read_text().splitlines()
            except (OSError, UnicodeDecodeError):
                self._lines[file] = None
        return self._lines[file]
