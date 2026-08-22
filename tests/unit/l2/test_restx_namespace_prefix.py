"""Flask-RESTX Namespace prefix composition -- FLAW-272 slice 3a.

A ``Namespace`` is a router group whose prefix comes from its ``path`` kwarg, and
``Api.add_namespace(ns, path=...)`` mounts it with an OVERRIDE (not a concatenation).
Verified live against flask-restx 1.3.2's ``app.url_map``:

    Namespace("things", path="/things") + api.add_namespace(ns, path="/v1")
      -> /v1/list            (GET, POST)   @ns.route (Form B)
      -> /v1/item/<int:thing_id> (GET)     ns.add_resource (Form A)

i.e. the mount path ``/v1`` OVERRIDES the namespace path ``/things`` -- routes are
NOT at ``/v1/things/...`` (concatenation) and NOT at ``/things/...``
(namespace-relative). The fixture pins that composition end to end (both the
decorator and imperative registration forms).
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from flawed.route import HttpMethod
from tests.helpers.artifact_fixtures import load_fixture

if TYPE_CHECKING:
    from flawed.repo import RepoView


@pytest.fixture(scope="session")
def restx_namespace_routes() -> RepoView:
    return load_fixture("semantic/flask_restx_namespace")


def _methods_by_url(repo: RepoView) -> dict[str, set[HttpMethod]]:
    by_url: dict[str, set[HttpMethod]] = {}
    for route in repo.routes:
        by_url.setdefault(route.url_rule, set()).update(route.methods)
    return by_url


def test_add_namespace_override_composes_v1_prefix(restx_namespace_routes: RepoView) -> None:
    """add_namespace(path="/v1") OVERRIDES Namespace(path="/things"): routes mount at /v1.

    Covers both registration forms -- ``@ns.route`` (Form B) and ``ns.add_resource``
    (Form A) -- and per-method expansion (GET + POST on the same URL).
    """
    by_url = _methods_by_url(restx_namespace_routes)
    assert set(by_url) == {"/v1/list", "/v1/item/<int:thing_id>"}
    assert by_url["/v1/list"] == {HttpMethod.GET, HttpMethod.POST}
    assert by_url["/v1/item/<int:thing_id>"] == {HttpMethod.GET}


def test_override_leaks_no_relative_or_concatenated_urls(
    restx_namespace_routes: RepoView,
) -> None:
    """Fidelity guard: the override yields neither namespace-relative ``/things/...``
    nor wrongly-concatenated ``/v1/things/...`` URLs."""
    urls = {route.url_rule for route in restx_namespace_routes.routes}
    assert not any(u.startswith("/things") for u in urls), urls
    assert not any(u.startswith("/v1/things") for u in urls), urls


def test_composed_routes_attributed_to_namespace_group(
    restx_namespace_routes: RepoView,
) -> None:
    """Each composed route is attributed to its namespace group (``things``)."""
    routes = list(restx_namespace_routes.routes)
    assert routes, "expected composed namespace routes"
    for route in routes:
        assert route.group == "things", (
            f"route {route.url_rule!r} not attributed to the namespace group"
        )
