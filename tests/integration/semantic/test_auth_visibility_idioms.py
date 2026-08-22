"""FLAW-315: the auth model recognizes enforcement idioms beyond decorators and
principal-testing branch conditions.

Two idioms are covered this slice, each fidelity-gated on a *proven* auth denial
(abort 401/403, login redirect, Forbidden/Unauthorized) — never a bare abort of
an unknown/non-auth code:

  (c) first-line helper guard — a function-entry call to an auth-named helper that
      transitively performs a strict auth denial (``require_agent_token()``).
  (e') decorator FACTORY whose ``abort`` lives in a nested closure
      (``factory -> deco -> wrapped``) and whose name is NOT auth-suggestive, so
      only call-graph tracing through the whole closure subtree recognizes it.

The negative control has no auth guard at all and MUST stay UNPROTECTED — the
fidelity anchor: recognizing these idioms must not over-credit an open route
(that would hide a real missing-authz finding, the worst failure class).

A module-scoped fixture loads committed ``auth_visibility_idioms`` L1 artifacts
(zero external tools).
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from tests.helpers.artifact_fixtures import load_fixture

if TYPE_CHECKING:
    from flawed.repo import RepoView
    from flawed.route import Route

_AUTH_CATEGORIES = {"AUTHENTICATION", "AUTHORIZATION"}


@pytest.fixture(scope="module")
def auth_visibility() -> RepoView:
    return load_fixture("detection/auth_visibility_idioms.py")


def _route(repo: RepoView, handler_suffix: str) -> Route:
    matches = tuple(r for r in repo.routes if r.handler.fqn.endswith(handler_suffix))
    assert matches, f"route handler ending with {handler_suffix!r} was not discovered"
    return matches[0]


def _auth_checks(route: Route) -> list[object]:
    return [c for c in route.body.conditions() if getattr(c, "category", None) in _AUTH_CATEGORIES]


def test_first_line_helper_guard_is_protected(auth_visibility: RepoView) -> None:
    """(c) An entry call to require_agent_token() (which aborts 401) → PROTECTED."""
    route = _route(auth_visibility, "agent_report")
    checks = _auth_checks(route)
    assert checks, (
        "require_agent_token() entry guard should mark the route PROTECTED; "
        f"got conditions: {[getattr(c, 'category', None) for c in route.body.conditions()]}"
    )


def test_nested_closure_decorator_is_protected(auth_visibility: RepoView) -> None:
    """(e') @scoped factory whose nested closure aborts 403 (non-auth name) → PROTECTED."""
    route = _route(auth_visibility, "ops_deploy")
    checks = _auth_checks(route)
    assert checks, (
        "@scoped (nested-closure abort(403), non-auth name) should mark the route "
        "PROTECTED via call-graph tracing; "
        f"got conditions: {[getattr(c, 'category', None) for c in route.body.conditions()]}"
    )


def test_unguarded_control_stays_unprotected(auth_visibility: RepoView) -> None:
    """The fidelity anchor: a route with no auth guard must NOT be over-credited."""
    route = _route(auth_visibility, "public_echo")
    assert not _auth_checks(route), (
        "a route with no auth guard must NOT be credited as protected (silent "
        "missing-authz FN); got: "
        f"{[getattr(c, 'category', None) for c in _auth_checks(route)]}"
    )
