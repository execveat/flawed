"""Specs: soundness edge cases across pruning, flow scoping, exemptions and entity writes.

- FLAW-433: constant-flag pruning decides nothing where the L1 CFG is not exact
  (``try``/``with``) or the call may not reach the body (a non-pass-through
  decorator, a module-level rebinding); pass-through decorators still prune.
- FLAW-437: stitched flow follows Python's static scoping -- a callee's
  ``global`` reaches the caller even when the module never assigns the name.
- FLAW-436: ``relaxes`` counts a skipped check only when the request runs on
  past the arm, and counts different exemptions in the two arms.
- Route.protected_by: Flask-WTF's global check, minus import-time exemptions.
- Entity writes: ``obj.attr = v`` + ``db.session.commit()`` on a session-tracked
  entity (a loaded local, or Flask-Login's ``current_user``) is a DB write.

Fixtures: tests/fixtures/apps/semantic/flask_flag_soundness/,
flask_csrf_relaxes/, flask_csrf_registration/, flask_entity_writes/.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from flawed.conditions import Check
from flawed.core import Key
from flawed.effects import Effect, Mutation, State
from flawed.inputs import Form, Query
from tests.helpers.artifact_fixtures import load_fixture

if TYPE_CHECKING:
    from flawed.conditions import Condition
    from flawed.repo import RepoView
    from flawed.route import Route


@pytest.fixture(scope="module")
def flags() -> RepoView:
    return load_fixture("semantic/flask_flag_soundness")


@pytest.fixture(scope="module")
def relaxes() -> RepoView:
    return load_fixture("semantic/flask_csrf_relaxes")


@pytest.fixture(scope="module")
def registration() -> RepoView:
    return load_fixture("semantic/flask_csrf_registration")


@pytest.fixture(scope="module")
def entities() -> RepoView:
    return load_fixture("semantic/flask_entity_writes")


def _route(repo: RepoView, endpoint: str) -> Route:
    return repo.routes.where(lambda route: route.endpoint == endpoint).one()


def _decision(route: Route, expression: str) -> Condition:
    return next(c for c in route.full_stack.conditions() if c.expression == expression)


class TestPruningSoundness:
    """FLAW-433: no pruning where exceptions or wrappers can reach the read."""

    @pytest.mark.parametrize(
        "callee",
        ["decorated", "rebound", "via_handler", "via_raise", "via_finally", "via_suppress"],
    )
    def test_query_read_still_reaches_the_decision(self, flags: RepoView, callee: str) -> None:
        decision = _decision(_route(flags, "flags"), f"{callee}(skip_query=True) is not None")
        assert decision.left is not None
        assert decision.left.derived_from(Query(key=Key("api_key")))

    @pytest.mark.parametrize("callee", ["unpacked", "looped", "walrused"])
    def test_other_rebinding_shapes_are_not_pruned(self, flags: RepoView, callee: str) -> None:
        decision = _decision(_route(flags, "shapes"), f"{callee}(skip_query=True) is not None")
        assert decision.left is not None
        assert decision.left.derived_from(Query(key=Key("api_key")))

    def test_method_replaced_by_attribute_store_is_not_pruned(self, flags: RepoView) -> None:
        decision = _decision(_route(flags, "svc"), "Svc().get(skip_query=True) is not None")
        assert decision.left is not None
        assert decision.left.derived_from(Query(key=Key("api_key")))

    @pytest.mark.parametrize("callee", ["plain", "cached"])
    def test_exact_callees_are_still_pruned(self, flags: RepoView, callee: str) -> None:
        decision = _decision(_route(flags, "flags"), f"{callee}(skip_query=True) is not None")
        assert decision.left is not None
        assert not decision.left.derived_from(Query(key=Key("api_key")))


class TestStaticScoping:
    """FLAW-437: one variable across frames exactly when Python says so."""

    def test_global_declared_in_a_callee_reaches_the_caller(self, flags: RepoView) -> None:
        decision = _decision(_route(flags, "scoping"), "t")
        assert decision.left is not None
        assert decision.left.derived_from(Query(key=Key("t")))

    def test_comprehension_variable_does_not_shadow_a_closure_read(self, flags: RepoView) -> None:
        decision = _decision(_route(flags, "comp"), 'inner() == "admin"')
        assert decision.left is not None
        assert decision.left.derived_from(Query(key=Key("t")))

    def test_callee_local_shadowing_a_module_name_stays_local(self, flags: RepoView) -> None:
        decision = _decision(_route(flags, "scoping"), 'email == "fixed@example.com"')
        assert decision.left is not None
        assert not decision.left.derived_from(Query(key=Key("email")))


class TestRelaxesContinuation:
    """FLAW-436: skipping a check relaxes it only if the request runs on."""

    def test_hook_returning_none_relaxes(self, relaxes: RepoView) -> None:
        decision = _decision(_route(relaxes, "notes"), 'request.headers.get("X-Api-Key")')
        assert decision.continues_after(True)
        witness = decision.relaxes("CSRF")
        assert isinstance(witness, Check)
        assert witness.expression == "csrf.protect()"

    def test_hook_returning_a_helpers_result_relaxes(self, relaxes: RepoView) -> None:
        # ``return api_auth()`` is None whenever the helper lets the request through.
        decision = _decision(_route(relaxes, "notes"), 'request.path.startswith("/api")')
        assert decision.continues_after(True)
        assert decision.relaxes("CSRF") is not None

    def test_hook_returning_a_call_wrapping_a_response_relaxes(self, relaxes: RepoView) -> None:
        decision = _decision(_route(relaxes, "notes"), 'request.path.startswith("/v2")')
        assert decision.continues_after(True)

    def test_hook_returning_a_modelled_response_ends_the_request(self, relaxes: RepoView) -> None:
        decision = _decision(_route(relaxes, "notes"), 'request.path.startswith("/gone")')
        assert not decision.continues_after(True)

    def test_hook_returning_a_response_does_not_relax(self, relaxes: RepoView) -> None:
        decision = _decision(_route(relaxes, "notes"), 'request.headers.get("X-Blocked")')
        assert not decision.continues_after(True)
        assert decision.relaxes("CSRF") is None

    def test_view_returning_its_response_does_not_relax(self, relaxes: RepoView) -> None:
        decision = _decision(_route(relaxes, "login"), "current_user.is_authenticated")
        assert not decision.continues_after(True)
        assert decision.relaxes("CSRF") is None

    def test_view_arm_that_changes_state_relaxes(self, relaxes: RepoView) -> None:
        decision = _decision(_route(relaxes, "save"), 'request.args.get("quick")')
        assert decision.continues_after(True)
        assert decision.relaxes("CSRF") is not None

    def test_different_exemptions_in_both_arms_relax(self, relaxes: RepoView) -> None:
        decision = _decision(_route(relaxes, "notes"), 'request.headers.get("X-Choose")')
        witness = decision.relaxes("CSRF")
        assert isinstance(witness, Effect)
        assert witness.expression == "csrf.exempt(view_func)"


class TestProtectedBy:
    """Route.protected_by: registered checks minus import-time exemptions."""

    @pytest.mark.parametrize("endpoint", ["create_tag", "decorated", "called", "from_factory"])
    def test_import_time_exemptions_remove_protection(
        self, registration: RepoView, endpoint: str
    ) -> None:
        assert _route(registration, endpoint).protected_by("CSRF") is None

    def test_other_routes_keep_the_global_check(self, registration: RepoView) -> None:
        check = _route(registration, "protected").protected_by("CSRF")
        assert check is not None
        assert check.provider_id == "flask-wtf"

    def test_request_time_exemption_does_not_unprotect(self, registration: RepoView) -> None:
        # The before_request hook's csrf.exempt(...) is a decision, not registration.
        assert _route(registration, "protected").protected_by("CSRF") is not None


class TestEntityWrites:
    """Committed attribute writes on session-tracked entities are DB writes."""

    def test_current_user_write_is_a_persistent_write_on_the_principal(
        self, entities: RepoView
    ) -> None:
        route = _route(entities, "account")
        write = next(
            e
            for e in route.full_stack.effects(Mutation.persistent())
            if e.expression == "current_user.name"
        )
        principal = route.full_stack.effects(State.read(key="_login_user")).one()
        target, value = write.target, write.value
        assert principal.value is not None
        assert target is not None
        assert value is not None
        assert principal.value.flows_to(target)
        assert any(r.value.flows_to(value) for r in route.full_stack.reads(Form()))

    def test_commit_in_a_helper_persists_the_write(self, entities: RepoView) -> None:
        route = _route(entities, "account_helper")
        assert any(
            e.expression == "current_user.name"
            for e in route.full_stack.effects(Mutation.persistent())
        )

    def test_loaded_local_write_is_a_persistent_write(self, entities: RepoView) -> None:
        route = _route(entities, "edit_note")
        assert any(
            e.expression == "note.text" for e in route.full_stack.effects(Mutation.persistent())
        )

    def test_unknown_object_write_is_a_gap_not_an_effect(self, entities: RepoView) -> None:
        route = _route(entities, "unknown")
        assert not any(
            e.expression == "thing.text" for e in route.full_stack.effects(Mutation.persistent())
        )
        untracked = "thing is not known to be a session-tracked entity"
        assert any(untracked in gap.message for gap in route.gaps)
