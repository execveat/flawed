"""Receiver typing across LEGB rungs the scope-local lookup cannot see (FLAW-411).

The ``imported_receiver`` fixture exercises the three shapes:

- ``form`` — constructed in ``pkg.defs``, *imported* into ``pkg.views``, read
  inside a handler.  Before the import-following fallback this was a silent
  miss (no input read, no gap) — the charter-worst class.
- ``search_form`` — module-level in ``pkg.views`` itself, read from *function*
  scope.  The function-scoped lookup never consulted the same file's module
  scope; the module rung fixes it (line order irrelevant: function bodies run
  after module top-level).
- ``amb`` — assigned two DIFFERENT constructor classes in its defining module;
  the never-fabricate guardrail must leave it unresolved.
"""

from __future__ import annotations

from flawed._semantic import _matching
from tests.helpers.artifact_fixtures import load_fixture, load_index


def _reads(url: str) -> list[str]:
    rv = load_fixture("imported_receiver")
    routes = {r.url_rule: r for r in rv.routes}
    return [read.expression for read in routes[url].body.reads()]


def test_imported_form_field_read_detected() -> None:
    """``from pkg.defs import form`` + ``form.username.data`` is an input read."""
    assert "form.username.data" in _reads("/imported")


def test_module_level_form_read_from_function_scope_detected() -> None:
    """Same-file module-level form read inside a handler is an input read."""
    assert "search_form.q.data" in _reads("/local-module-form")


def test_route_surface_unchanged_by_fallback() -> None:
    """The fallback is additive: it may add reads, never change the route set."""
    rv = load_fixture("imported_receiver")
    assert {r.url_rule for r in rv.routes} == {
        "/imported",
        "/local-module-form",
        "/ambiguous",
    }


def test_ambiguous_ctor_stays_unresolved() -> None:
    """Two different constructor classes for one name: never fabricate a type."""
    idx = load_index("imported_receiver")
    fact = next(d for d in idx.decorators if "views_amb" in d.location.file)
    resolved = _matching._resolve_nonlocal_variable_class(
        "amb", None, fact.location, fact.location.file, idx
    )
    assert resolved is None


def test_imported_receiver_resolves_to_defining_module_class() -> None:
    """The import rung types ``form`` from pkg.defs' own value flow."""
    idx = load_index("imported_receiver")
    fact = next(
        a for a in idx.attributes if a.attr_name == "data" and a.target_expr.startswith("form.")
    )
    resolved = _matching._resolve_nonlocal_variable_class(
        "form", fact.containing_function_fqn, fact.location, fact.location.file, idx
    )
    assert resolved == "pkg.defs.LoginForm"
