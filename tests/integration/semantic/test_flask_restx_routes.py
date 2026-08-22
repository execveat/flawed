"""Flask-RESTX route detection via the package-root import idiom.

Apps that do ``from flask_restx import Namespace, Resource`` (the dominant
real-world idiom — a whole ``api/v1`` surface) produced ZERO routes.
Two independent causes were pinned:

1. The provider declared only the *submodule* FQNs
   (``flask_restx.resource.Resource``, ``flask_restx.namespace.Namespace.route``),
   not the package-root spellings the engine resolves root imports to
   (``flask_restx.Resource`` etc.). FIXED here by declaring both as FQN-alias
   tuples (mirroring ``flask_core``'s ``flask.Flask.route`` /
   ``flask.Blueprint.route``). The Resource *base class* now resolves and matches.

2. The route *registration* (``@ns.route`` / ``ns.add_resource``) is an attribute
   call on a ``Namespace`` **instance**. The engine cannot resolve the ``ns``
   instance to ``flask_restx.Namespace`` (that is FLAW-266/328), so the decorator
   FQN stays module-local (``<module>.ns.route``). It was long believed this
   blocked route detection entirely. It does not: the engine still emits a
   ``RouteDecorator`` match (target = the class) *and* a ``ClassViewPattern`` match
   for the ``Resource`` — the miss was purely that the two were never correlated.
   FLAW-286 slice 1 correlates them (``@ns.route`` on a Resource → per-method
   routes), so the ``@ns.route`` assertions below now pass without receiver typing.
   FLAW-394 slice 2 adds the imperative ``ns.add_resource(Cls, "/path")`` form
   (Form A): the resource class is passed positionally, so it is routed to the same
   class-view converter and expands per-method too.
   URL prefix composition (``Api``/``Namespace`` prefixes) is slice 3 (FLAW-272);
   until then a Form-A/B route carries its call-local URL plus a prefix gap.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flawed.route import HttpMethod

if TYPE_CHECKING:
    from flawed.repo import RepoView
    from flawed.route import Route


def _routes_for_handler_suffix(repo: RepoView, suffix: str) -> list[Route]:
    return [r for r in repo.routes if r.handler.fqn.endswith(suffix)]


class TestFlaskRestxRootReexportRoutes:
    """`@ns.route` on a `Resource` imported from the root (Form B, FLAW-286 slice 1).

    Previously xfail on the premise that ``@ns.route`` could not match without
    receiver-type inference (FLAW-266). That premise was refuted empirically: the
    engine *does* produce both a ``RouteDecorator`` match (targeting the class) and
    a ``ClassViewPattern`` match for the decorated Resource — it just never
    correlated the two. FLAW-286 slice 1 adds that correlation (Form B): a
    ``RouteDecorator`` whose target is a class-view class synthesizes a class-view
    registration and expands to per-method routes. The URL modelled is the
    decorator-local path; namespace/Api prefix composition is deferred (FLAW-272).
    """

    def test_resource_get_route_detected(self, flask_restx_api: RepoView) -> None:
        """The Resource's get() surfaces as a GET route (was invisible: 0 routes)."""
        matches = _routes_for_handler_suffix(flask_restx_api, "UserResource.get")
        seen = [
            (r.url_rule, sorted(m.value for m in r.methods), r.handler.fqn)
            for r in flask_restx_api.routes
        ]
        assert matches, f"flask-restx Resource.get route not detected. Routes seen: {seen}"
        get_route = next(r for r in matches if HttpMethod.GET in r.methods)
        assert get_route.url_rule == "/users/<int:user_id>"
        assert get_route.methods == frozenset({HttpMethod.GET})

    def test_resource_delete_route_scoped_to_delete(self, flask_restx_api: RepoView) -> None:
        """DELETE is dispatched to delete(), not get() (class-view method split)."""
        matches = _routes_for_handler_suffix(flask_restx_api, "UserResource.delete")
        assert matches, "flask-restx Resource.delete route not detected"
        delete_route = next(r for r in matches if HttpMethod.DELETE in r.methods)
        assert delete_route.url_rule == "/users/<int:user_id>"
        assert delete_route.methods == frozenset({HttpMethod.DELETE})

    def test_decorated_resource_false_gaps_cleared(self, flask_restx_api: RepoView) -> None:
        """The two false gaps on the decorated class are gone once Form B correlates it.

        Before slice 1 the decorated ``UserResource`` carried BOTH a mode-1
        "Route handler function not found" gap (the ``@ns.route`` RouteDecorator
        match resolved its class target as a function handler) AND a class-view
        "has no route-call registration" gap. Correlating the two removes both.
        """
        messages = [g.message for g in flask_restx_api.gaps]
        assert not [
            m for m in messages if "handler function not found" in m and "UserResource" in m
        ], f"mode-1 false handler gap still present for UserResource: {messages}"
        assert not [m for m in messages if "UserResource has no route-call registration" in m], (
            f"class-view no-registration gap still present for UserResource: {messages}"
        )

    def test_decorated_resource_emits_prefix_composition_gap(
        self, flask_restx_api: RepoView
    ) -> None:
        """Form B models the decorator-local URL and flags deferred prefix composition.

        The modelled URL is namespace-relative; composing the ``Namespace`` /
        ``Api`` prefix is FLAW-272 (slice 3). Emitting an honest gap keeps the
        route from silently claiming a complete URL it has not verified.
        """
        prefix_gaps = [
            g
            for g in flask_restx_api.gaps
            if "UserResource" in g.message and "prefix" in g.message.lower()
        ]
        assert prefix_gaps, (
            "expected a namespace-prefix-composition gap for the Form-B route; "
            f"gaps: {[g.message for g in flask_restx_api.gaps]}"
        )

    def test_add_resource_form_modelled(self, flask_restx_api: RepoView) -> None:
        """Form A (FLAW-394): ``ns.add_resource(ItemResource, "/items/...")`` now models the
        Resource's methods per-verb instead of dropping them behind a no-registration gap.

        ``add_resource`` passes the Resource *class* positionally (arg 0), so the plain
        function-handler path saw no handler and emitted an uninformative gap while the
        class-view path found no registration. Slice 2 synthesizes a class-view registration
        from the call (mirroring Form B), so ``ItemResource.get`` surfaces as a GET route.
        """
        item_routes = _routes_for_handler_suffix(flask_restx_api, "ItemResource.get")
        seen = [
            (r.url_rule, sorted(m.value for m in r.methods), r.handler.fqn)
            for r in flask_restx_api.routes
        ]
        assert item_routes, f"ItemResource.get (Form A add_resource) not modelled. Routes: {seen}"
        get_route = next(r for r in item_routes if HttpMethod.GET in r.methods)
        assert get_route.url_rule == "/items/<int:item_id>"
        assert get_route.methods == frozenset({HttpMethod.GET})

    def test_add_resource_no_registration_gap_cleared(self, flask_restx_api: RepoView) -> None:
        """The mode-3 false gap on the ``add_resource`` class is gone once Form A correlates it.

        Before slice 2, ``ItemResource`` carried a "has no route-call registration" gap (the
        class-view path required the ``.as_view()`` shape) AND an uninformative
        "handler function not found" gap from the call path. Both must be cleared."""
        messages = [g.message for g in flask_restx_api.gaps]
        assert not [m for m in messages if "ItemResource has no route-call registration" in m], (
            f"no-registration gap still present for ItemResource (Form A): {messages}"
        )
        assert not [
            m for m in messages if "handler function not found" in m and "ItemResource" in m
        ], f"uninformative handler gap still present for ItemResource: {messages}"

    def test_add_resource_emits_prefix_composition_gap(self, flask_restx_api: RepoView) -> None:
        """Form A models the call-local URL and, like Form B, flags deferred prefix
        composition (``Namespace``/``Api`` prefix is FLAW-272 / slice 3)."""
        prefix_gaps = [
            g
            for g in flask_restx_api.gaps
            if "ItemResource" in g.message and "prefix" in g.message.lower()
        ]
        assert prefix_gaps, (
            "expected a namespace-prefix-composition gap for the Form-A route; "
            f"gaps: {[g.message for g in flask_restx_api.gaps]}"
        )


def _all_fqns(value: str | tuple[str, ...]) -> frozenset[str]:
    return frozenset((value,) if isinstance(value, str) else value)


class TestFlaskRestxRootReexportAliasesDeclared:
    """Regression guard: every public flask-restx name re-exported at the package
    root must be declared alongside its submodule FQN, or root-import apps go
    invisible. Pins the exact aliases this fix added."""

    def test_resource_base_and_route_aliases(self) -> None:
        from flawed._semantic.providers.flask_restx import FlaskRestxProvider

        route_fqns: set[str] = set()
        class_view_bases: set[str] = set()
        for pattern in FlaskRestxProvider.routes:
            if hasattr(pattern, "base_class_fqn"):
                class_view_bases |= _all_fqns(pattern.base_class_fqn)
            if hasattr(pattern, "fqn"):
                route_fqns |= _all_fqns(pattern.fqn)

        # Resource base class — root re-export AND submodule spelling.
        assert {"flask_restx.Resource", "flask_restx.resource.Resource"} <= class_view_bases
        # @ns.route / ns.add_resource — root spellings present.
        assert "flask_restx.Namespace.route" in route_fqns
        assert "flask_restx.Namespace.add_resource" in route_fqns
