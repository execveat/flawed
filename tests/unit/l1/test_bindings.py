"""Specs: how a function binds its names (FLAW-433/434 soundness)."""

from __future__ import annotations

from types import SimpleNamespace
from typing import TYPE_CHECKING, cast

import pytest

from flawed._index._bindings import UNKNOWN, NameScopes, function_bindings, has_exceptional_flow
from flawed._index._types import SourceSpan

if TYPE_CHECKING:
    from pathlib import Path

    from flawed._index._types import FunctionRecord


def _bindings(source: str):
    bindings = function_bindings(source)
    assert bindings is not None
    return bindings


def test_plain_and_annotated_assignments_only() -> None:
    bindings = _bindings(
        """
        def f(flag=False):
            a = Cls()
            b: Cls = Cls()
            c = d = Cls()
            return a, b, c, d
        """
    )
    assert all(bindings.only_assigned(name) for name in "abcd")
    assert bindings.never_rebound("flag")


@pytest.mark.parametrize(
    "statement",
    [
        "for flag in items: pass",
        "with ctx() as flag: pass",
        "try:\n        pass\n    except Exception as flag:\n        pass",
        "if (flag := compute()): pass",
        "flag += 1",
        "flag, other = pair",
        "del flag",
        "import flag",
        "from mod import flag",
        "global flag",
        "def inner():\n        nonlocal flag\n        flag = 1",
        "flag = 1",
    ],
)
def test_any_other_binding_disqualifies_a_parameter(statement: str) -> None:
    bindings = _bindings(f"def f(flag=False):\n    {statement}\n")
    assert not bindings.never_rebound("flag")


def test_a_local_also_bound_another_way_is_not_only_assigned() -> None:
    bindings = _bindings("def f():\n    a = Cls()\n    for a in others():\n        pass\n")
    assert not bindings.only_assigned("a")


def test_a_parameter_is_never_only_assigned() -> None:
    assert not _bindings("def f(a):\n    a = Cls()\n").only_assigned("a")


def test_nested_scope_bindings_stay_in_their_scope() -> None:
    bindings = _bindings(
        "def f(flag=False):\n    g = lambda flag: flag\n    return [flag for _ in g]\n"
    )
    assert bindings.never_rebound("flag")


def test_unparsable_source_decides_nothing() -> None:
    assert function_bindings("def f(:\n    pass\n") is None


@pytest.mark.parametrize(
    "statement",
    [
        "def g(x=(flag := True)): pass",
        "@deco(flag := True)\n    def g(): pass",
        "h = lambda x=(flag := True): x",
        "class C(base(flag := True)): pass",
    ],
)
def test_walrus_in_parts_evaluated_in_this_scope_rebinds(statement: str) -> None:
    # Decorators, defaults and class bases run in the enclosing scope.
    assert not _bindings(f"def f(flag=False):\n    {statement}\n").never_rebound("flag")


def test_static_scoping_declarations() -> None:
    bindings = _bindings(
        """
        def f(a):
            global G
            nonlocal_holder = 1
            G = a
            x = 1

            def inner():
                nonlocal x
                x = 2
        """
    )
    assert bindings.declared_global == {"G"}
    assert "G" not in bindings.own
    assert {"a", "x", "nonlocal_holder", "inner"} <= bindings.own
    nested = _bindings("def inner():\n    nonlocal x\n    x = 2\n")
    assert nested.declared_nonlocal == {"x"}
    assert "x" not in nested.own


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("try:\n        pass\n    finally:\n        pass", True),
        ("with ctx():\n        pass", True),
        (
            "def nested():\n        try:\n            pass\n"
            "        except Exception:\n            pass",
            False,
        ),
        ("return 1", False),
    ],
)
def test_exceptional_flow_counts_only_the_own_body(body: str, expected: bool) -> None:
    assert has_exceptional_flow(f"def f():\n    {body}\n") is expected


def test_name_scopes_resolve_globals_closures_and_nonlocals(tmp_path: Path) -> None:
    source = (
        "def outer():\n"
        "    t = None\n"
        "    def load():\n"
        "        nonlocal t\n"
        "        t = 1\n"
        "    def read():\n"
        "        return t\n"
        "def writer():\n"
        "    global TOK\n"
        "    TOK = 1\n"
    )
    (tmp_path / "m.py").write_text(source)
    spans = {"m.outer": (1, 7), "m.outer.<locals>.load": (3, 5), "m.outer.<locals>.read": (6, 7)}
    spans["m.writer"] = (8, 10)
    records = [_record(fqn, start, end) for fqn, (start, end) in spans.items()]
    scopes = NameScopes(records, tmp_path)
    assert scopes.owner("m.outer.<locals>.load", "t") == "m.outer"
    assert scopes.owner("m.outer.<locals>.read", "t") == "m.outer"
    assert scopes.owner("m.writer", "TOK") is None
    assert scopes.owner("m.outer", "t") == "m.outer"
    assert scopes.owner("m.missing", "t") is UNKNOWN


def _record(fqn: str, line: int, end_line: int) -> FunctionRecord:
    parent = fqn.rpartition(".<locals>.")[0] or None
    return cast(
        "FunctionRecord",
        SimpleNamespace(
            fqn=fqn,
            parent_function=parent,
            location=SourceSpan(file="m.py", line=line, column=0, end_line=end_line, end_column=0),
        ),
    )
