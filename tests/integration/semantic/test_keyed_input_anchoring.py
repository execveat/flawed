"""Specs: a request-container read is keyed by its own parent expression.

A provider matches the container attribute (``request.form``) and the
converter then decides which read it is: the subscript or ``.get`` applied to
*that* access, a keyed access through a local alias bound from it, or a
whole-container read.  The lookup used to take the first access of the same
container text at or after the attribute anywhere in the function, so:

* ``.get`` reads before a later ``request.form["k"]`` all became copies of that
  subscript read -- their own keys silently vanished;
* a whole-container use (``request.form.to_dict()``) became a copy of a later
  ``.get`` read;
* ``.get("a", {}).get("b")`` was keyed ``b`` rather than ``a``;
* only the first of several keyed reads through one alias was modelled.

Each access now resolves from its own span.  When the parent ``.get(...)`` call
has no call fact at that span, the read stays a wildcard and carries an
``AnalysisGap`` instead of passing as a plain whole-container read.

Fixture: tests/fixtures/apps/semantic/flask_keyed_input_anchoring/.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from flawed.core import GapKind, JsonPath, Key
from flawed.inputs import AccessPattern, Form, InputSource, Json, Query

if TYPE_CHECKING:
    from flawed.inputs import InputRead
    from flawed.repo import RepoView
    from flawed.route import Route

from tests.helpers.artifact_fixtures import load_fixture


@pytest.fixture(scope="module")
def repo() -> RepoView:
    return load_fixture("semantic/flask_keyed_input_anchoring")


def _route(repo: RepoView, endpoint: str) -> Route:
    return repo.routes.where(lambda route: route.endpoint == endpoint).one()


def _container_reads(route: Route) -> list[InputRead]:
    """Every read of the route's own body except ``request.method``."""
    return [read for read in route.body.reads() if read.expression != "request.method"]


def _facts(route: Route) -> list[tuple[InputSource, int, str]]:
    return sorted(
        ((read.source, read.location.line, read.expression) for read in _container_reads(route)),
        key=lambda fact: (fact[1], fact[2]),
    )


class TestKeyedReadsBeforeALaterSubscript:
    """``.get`` reads keep their own key and line despite a later subscript."""

    def test_method_guarded_get_reads_with_later_subscript(self, repo: RepoView) -> None:
        assert _facts(_route(repo, "signup")) == [
            (Form(key=Key("name")), 34, 'request.form.get("name", "")'),
            (Form(key=Key("email")), 35, 'request.form.get("email", "")'),
            (Form(key=Key("website")), 36, 'request.form.get("website")'),
            (Form(key=Key("invite_code")), 37, 'request.form.get("invite_code", "")'),
            (Form(key=Key("display_name")), 38, 'request.form["display_name"]'),
        ]

    def test_nested_guard_get_read_with_later_subscript(self, repo: RepoView) -> None:
        assert _facts(_route(repo, "install")) == [
            (Form(key=Key("site_title")), 50, 'request.form.get("site_title")'),
            (Form(key=Key("admin_name")), 51, 'request.form["admin_name"]'),
        ]


class TestWholeContainerUses:
    """A whole-container use stays a wildcard read at its own line."""

    def test_whole_use_before_keyed_read(self, repo: RepoView) -> None:
        assert _facts(_route(repo, "whole_then_keyed")) == [
            (Form(), 60, "request.form"),
            (Form(key=Key("flag")), 61, 'request.form.get("flag")'),
        ]

    def test_whole_use_before_alias_of_same_container(self, repo: RepoView) -> None:
        assert _facts(_route(repo, "bare_before_alias")) == [
            (Query(), 85, "request.args"),
            (Query(key=Key("page")), 87, 'params.get("page")'),
        ]


class TestKeyedReadShapes:
    def test_chained_get_is_keyed_by_the_inner_call(self, repo: RepoView) -> None:
        assert _facts(_route(repo, "nested_json")) == [
            (Json(path=JsonPath("$.account")), 68, 'request.json.get("account", {})'),
        ]

    def test_every_keyed_read_through_one_alias(self, repo: RepoView) -> None:
        route = _route(repo, "alias_many")
        assert _facts(route) == [
            (Form(key=Key("first")), 76, 'form["first"]'),
            (Form(key=Key("second")), 77, 'form["second"]'),
            (Form(key=Key("third")), 78, 'form.get("third")'),
        ]
        assert {read.access_pattern for read in _container_reads(route)} == {
            AccessPattern.SUBSCRIPT,
            AccessPattern.GET,
        }


class TestAliasWholeUse:
    def test_alias_used_whole_and_keyed_keeps_both_reads(self, repo: RepoView) -> None:
        assert _facts(_route(repo, "alias_mixed")) == [
            (Form(), 101, "request.form"),
            (Form(key=Key("first")), 102, 'form["first"]'),
        ]


class TestReceiverShapes:
    def test_multiline_receiver_is_keyed_without_gap(self, repo: RepoView) -> None:
        route = _route(repo, "multiline_get")
        assert [(source, line) for source, line, _ in _facts(route)] == [
            (Form(key=Key("spread")), 114),
        ]
        # The shape under test must survive in the analyzed source: a formatter
        # joining the call onto one line would make this test vacuous.
        (read,) = _container_reads(route)
        assert read.location.end_line is not None
        assert read.location.end_line > read.location.line
        assert not [
            gap
            for gap in repo.gaps
            if gap.kind is GapKind.CALL_GRAPH_INCOMPLETE
            and (gap.affected_function or "").endswith("multiline_get")
        ]

    def test_annotated_alias_is_keyed(self, repo: RepoView) -> None:
        assert _facts(_route(repo, "annotated_alias")) == [
            (Form(key=Key("typed")), 125, 'form["typed"]'),
        ]


class TestUnanchoredGetCall:
    """A ``.get`` parent with no call fact at its span is an honest gap."""

    def test_nested_same_line_get_is_wildcard_with_gap(self, repo: RepoView) -> None:
        route = _route(repo, "same_line_nested")
        facts = _facts(route)
        assert (
            Form(key=Key("primary")),
            94,
            'request.form.get("primary", request.form.get("fallback"))',
        ) in facts
        assert len(facts) == 2, facts
        inner = [fact for fact in facts if fact[0] != Form(key=Key("primary"))]
        assert inner == [(Form(), 94, "request.form")]
        gaps = [
            gap
            for gap in repo.gaps
            if gap.kind is GapKind.CALL_GRAPH_INCOMPLETE
            and gap.affected_function is not None
            and gap.affected_function.endswith("same_line_nested")
        ]
        assert len(gaps) == 1, [gap.message for gap in repo.gaps]
        assert "request.form.get" in gaps[0].message
