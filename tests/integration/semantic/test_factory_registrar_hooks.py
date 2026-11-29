"""Lifecycle hooks registered on a factory-built app through registrar helpers.

The app object exists only inside ``create_app()``, which hands it to helper
functions as an argument; those helpers attach ``before_request`` /
``teardown_request`` hooks as decorators and ``after_request`` /
``register_error_handler`` hooks as plain calls.  Every such hook runs for
every route, so its handler -- and the request inputs it reads -- must be part
of each route's ``full_stack``.  A registrar whose receiver cannot be typed
must surface an ``AnalysisGap`` instead of dropping its hook silently.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from flawed.repo import RepoView
    from flawed.route import Route

_PROCESSORS = "hookapp.processors.init_request_processors.<locals>"


def _update_route(repo: RepoView) -> Route:
    routes = [route for route in repo.routes if route.endpoint == "update"]
    assert len(routes) == 1, [route.endpoint for route in repo.routes]
    return routes[0]


def _hook_fqns(repo: RepoView) -> set[str]:
    return {hook.fqn for hook in _update_route(repo).lifecycle_hooks}


class TestFactoryRegistrarHooks:
    def test_decorator_hook_in_registrar_attaches(
        self, flask_factory_registrar_hooks: RepoView
    ) -> None:
        assert f"{_PROCESSORS}.csrf_nonce_check" in _hook_fqns(flask_factory_registrar_hooks)

    def test_decorator_hook_two_registrars_deep_attaches(
        self, flask_factory_registrar_hooks: RepoView
    ) -> None:
        # ``init_teardown(application)`` is called from the first registrar
        # with its own ``app`` parameter: typing follows both call hops.
        assert "hookapp.teardown.init_teardown.<locals>.release_lock" in _hook_fqns(
            flask_factory_registrar_hooks
        )

    def test_call_form_after_request_attaches(
        self, flask_factory_registrar_hooks: RepoView
    ) -> None:
        assert f"{_PROCESSORS}.stamp_response" in _hook_fqns(flask_factory_registrar_hooks)

    def test_call_form_register_error_handler_attaches(
        self, flask_factory_registrar_hooks: RepoView
    ) -> None:
        assert f"{_PROCESSORS}.handle_not_found" in _hook_fqns(flask_factory_registrar_hooks)

    def test_hook_input_reads_reach_route_full_stack(
        self, flask_factory_registrar_hooks: RepoView
    ) -> None:
        reads = {
            (read.location.file, read.expression)
            for read in _update_route(flask_factory_registrar_hooks).full_stack.reads()
        }
        assert ("hookapp/processors.py", 'request.form.get("nonce")') in reads
        assert ("hookapp/teardown.py", 'request.cookies.get("lock_id")') in reads

    def test_untypeable_registrar_receiver_is_a_gap_not_a_silent_drop(
        self, flask_factory_registrar_hooks: RepoView
    ) -> None:
        assert "hookapp.untyped.init_orphan_hooks.<locals>.orphan_guard" not in _hook_fqns(
            flask_factory_registrar_hooks
        )
        gaps = [
            gap
            for gap in flask_factory_registrar_hooks.gaps
            if gap.affected_file == "hookapp/untyped.py"
            and "target" in gap.message
            and "before_request" in gap.message
        ]
        assert gaps, [gap.message for gap in flask_factory_registrar_hooks.gaps]

    def test_group_hook_on_parameter_is_not_bound_by_name(
        self, flask_factory_registrar_hooks: RepoView
    ) -> None:
        # ``init_group_hooks(bp)`` is called with the ``admin`` blueprint; the
        # parameter's name must not attach the guard to the module-level
        # ``bp`` blueprint's routes.  Unresolved, it must be a gap.
        public = [r for r in flask_factory_registrar_hooks.routes if r.endpoint == "public_page"]
        assert len(public) == 1
        assert "hookapp.admin.admin_guard" not in {h.fqn for h in public[0].lifecycle_hooks}
        gaps = [
            gap
            for gap in flask_factory_registrar_hooks.gaps
            if gap.affected_function == "hookapp.admin.admin_guard"
        ]
        assert gaps, [gap.message for gap in flask_factory_registrar_hooks.gaps]
