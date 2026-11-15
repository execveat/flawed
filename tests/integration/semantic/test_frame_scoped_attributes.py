"""Specs: stitched flow keeps an attribute read of a local in its own frame.

Two functions' locals named ``account`` are different values, and so are their
``account.role`` reads.  Sharing the attribute node across frames let a value read
late in a handler flow into a helper's return -- and from there into a test of that
helper's result that runs before the value even exists.  A path rooted at a global
(``g.user``) or at the ``self``/``cls`` receiver stays shared, as before.  An
attribute does cross frames through the object passed as an argument: the callee's
``param.attr`` reads the caller's ``arg.attr``, and a callee store to it is the
caller's after the call; a callee that only reads it writes nothing back.

Fixture: tests/fixtures/apps/semantic/flask_frame_attributes/.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from flawed._semantic._flow_tracer import _attribute_path_root
from tests.helpers.artifact_fixtures import load_fixture

if TYPE_CHECKING:
    from flawed.conditions import Condition
    from flawed.inputs import InputRead
    from flawed.repo import RepoView
    from flawed.route import Route


@pytest.fixture(scope="module")
def frames() -> RepoView:
    return load_fixture("semantic/flask_frame_attributes")


def _route(repo: RepoView, endpoint: str) -> Route:
    return repo.routes.where(lambda route: route.endpoint == endpoint).one()


def _token_read(route: Route) -> InputRead:
    return next(read for read in route.full_stack.reads() if "token" in read.expression)


def _condition(route: Route, expression: str) -> Condition:
    return next(c for c in route.full_stack.conditions() if c.expression == expression)


class TestFrameScopedAttributes:
    """An attribute of a local is that function's value, not a name shared by every frame."""

    def test_later_read_does_not_reach_earlier_helper_result(self, frames: RepoView) -> None:
        route = _route(frames, "download")
        token = _token_read(route)
        staff_check = _condition(route, "viewer_is_staff() is False")

        assert staff_check.left is not None
        trace = token.value.trace_flow_to(staff_check.left)

        assert not trace.reachable
        assert not token.value.flows_to(staff_check.left)

    def test_real_flows_kept(self, frames: RepoView) -> None:
        route = _route(frames, "download")
        token = _token_read(route)
        role_check = _condition(route, 'account.role != "staff"')

        assert role_check.left is not None
        trace = token.value.trace_flow_to(role_check.left)

        assert trace.reachable
        assert [step.expression for step in trace.steps][-2:] == ["account", "account.role"]


class TestAttributesOfPassedObjects:
    """An attribute crosses frames through the object passed, whatever each frame calls it."""

    @pytest.mark.parametrize(
        ("endpoint", "sink"),
        [
            ("filled", "Markup(profile.name)"),  # callee sets the caller's attribute
            ("rendered", "Markup(profile.name)"),  # callee renders the caller's attribute
            ("displayed", "Markup(shown)"),  # callee returns the attribute
            ("renamed", "Markup(item.name)"),  # parameter named differently
        ],
    )
    def test_request_value_reaches_sink(self, frames: RepoView, endpoint: str, sink: str) -> None:
        sinks = _route(frames, endpoint).full_stack.sinks(kind="XSS")

        assert [s.expression for s in sinks] == [sink]

    def test_read_only_helper_writes_nothing_back(self, frames: RepoView) -> None:
        """A helper reading ``item.name`` of a tainted and a clean object taints neither."""
        sinks = _route(frames, "compared").full_stack.sinks(kind="XSS")

        assert list(sinks) == []


@pytest.mark.parametrize(
    ("expression", "root"),
    [
        ("user.type", "user"),
        ("user.profile.name", "user"),
        ("g.user", "g"),  # a global: the scope lookup leaves it shared
        ("self.form", None),
        ("cls.registry", None),
        ("user", None),
        ("user.get()", None),
        ('data["id"]', None),
        ("user.type\x1fapp.view", None),  # already scoped
    ],
)
def test_attribute_path_root(expression: str, root: str | None) -> None:
    assert _attribute_path_root(expression) == root
