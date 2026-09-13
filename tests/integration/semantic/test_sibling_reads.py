"""Specs: a read's value reaches only its own uses, not those of a sibling read.

Two reads of one request container (``request.cookies.get("uuid")`` and
``request.cookies.get("agent_version")``) share their receiver.  The receiver
feeds both reads' derived values, so a trace that started from it -- or from
the proxy type it resolves to -- credited each read with the other's uses:
``uuid`` reached the ``agent_version`` decision.  A trace now starts only at
the read's own value and the expressions computed from it.

``/operand`` reads a key as a branch-test operand beside ``request.method``.
``/shared`` is the control: one read whose value reaches both decisions.

Fixture: tests/fixtures/apps/semantic/flask_sibling_reads/.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from flawed.core import Key
from flawed.inputs import Cookie, Form, Header, InputSource, Query
from tests.helpers.artifact_fixtures import load_fixture

if TYPE_CHECKING:
    from flawed.conditions import Condition
    from flawed.repo import RepoView
    from flawed.route import Route


@pytest.fixture(scope="module")
def repo() -> RepoView:
    return load_fixture("semantic/flask_sibling_reads")


def _route(repo: RepoView, endpoint: str) -> Route:
    return repo.routes.where(lambda route: route.endpoint == endpoint).one()


def _decision(route: Route, fragment: str) -> Condition:
    hits = [c for c in route.body.conditions() if fragment in c.expression]
    assert len(hits) == 1, [c.expression for c in route.body.conditions()]
    return hits[0]


def _reaches(route: Route, source: InputSource, decision: Condition) -> bool:
    assert decision.left is not None
    return decision.left.derived_from(source)


# endpoint, read consulted by the check, read used by the later decision, later decision
SIBLINGS = [
    ("cookies", Cookie(name=Key("agent_version")), Cookie(name=Key("uuid")), "not agent"),
    (
        "headers",
        Header(name=Key("X-Agent-Version")),
        Header(name=Key("X-Agent-Id")),
        "lookup(",
    ),
    ("args", Query(key=Key("v")), Query(key=Key("q")), "lookup("),
]


@pytest.mark.parametrize(("endpoint", "checked", "stored", "later"), SIBLINGS)
class TestSiblingReads:
    def test_checked_read_reaches_its_check(
        self, repo: RepoView, endpoint: str, checked: InputSource, stored: InputSource, later: str
    ) -> None:
        route = _route(repo, endpoint)
        assert _reaches(route, checked, _decision(route, "check("))

    def test_stored_read_does_not_reach_the_check(
        self, repo: RepoView, endpoint: str, checked: InputSource, stored: InputSource, later: str
    ) -> None:
        route = _route(repo, endpoint)
        assert not _reaches(route, stored, _decision(route, "check("))

    def test_stored_read_reaches_its_own_use(
        self, repo: RepoView, endpoint: str, checked: InputSource, stored: InputSource, later: str
    ) -> None:
        route = _route(repo, endpoint)
        assert _reaches(route, stored, _decision(route, later))

    def test_checked_read_does_not_reach_the_sibling_use(
        self, repo: RepoView, endpoint: str, checked: InputSource, stored: InputSource, later: str
    ) -> None:
        route = _route(repo, endpoint)
        assert not _reaches(route, checked, _decision(route, later))


def test_flows_to_names_only_the_read_that_reaches(repo: RepoView) -> None:
    route = _route(repo, "cookies")
    decision = _decision(route, "check(")
    assert decision.left is not None
    reads = {read.source.identifier: read for read in route.body.reads(Cookie())}
    assert reads["agent_version"].value.flows_to(decision.left)
    assert not reads["uuid"].value.flows_to(decision.left)


def test_branch_operand_read_does_not_reach_a_sibling_check(repo: RepoView) -> None:
    # ``request.form["mode"]`` is a node on its line only as a target (a branch-test
    # operand fed by ``request.form``), beside ``request.method``: its value goes where
    # the operand goes, not where its receiver or the sibling attribute go.
    route = _route(repo, "operand")
    decision = _decision(route, "check(")
    assert _reaches(route, Form(key=Key("token")), decision)
    assert not _reaches(route, Form(key=Key("mode")), decision)
    assert not _reaches(route, Form(key=Key("name")), decision)


def test_one_read_used_twice_reaches_both_decisions(repo: RepoView) -> None:
    route = _route(repo, "shared")
    token = Cookie(name=Key("token"))
    assert _reaches(route, token, _decision(route, "check("))
    assert _reaches(route, token, _decision(route, "lookup("))


# A read inside a multi-line statement: L1 starts the statement's edges at its first
# line (``x = f(`` ...), so the read's value is found on every line the edge covers.
MULTILINE = [
    ("ml_lib", "check(x)", Query(key=Key("a"))),
    ("ml_fmt", "check(msg)", Query(key=Key("a"))),
    ("ml_if_lib", "os.path.exists", Query(key=Key("a"))),
    ("ml_dict", "check(rec)", Cookie(name=Key("uuid"))),
]


@pytest.mark.parametrize(("endpoint", "fragment", "source"), MULTILINE)
def test_read_inside_a_multiline_statement_reaches_its_use(
    repo: RepoView, endpoint: str, fragment: str, source: InputSource
) -> None:
    route = _route(repo, endpoint)
    decision = _decision(route, fragment)
    assert _reaches(route, source, decision)
    assert _reaches(route, type(source)(), decision)


@pytest.mark.parametrize("endpoint", ["ml_cookies", "ml_cookies_lib"])
def test_multiline_check_names_only_its_own_read(repo: RepoView, endpoint: str) -> None:
    route = _route(repo, endpoint)
    decision = _decision(route, "agent_version")
    assert _reaches(route, Cookie(name=Key("agent_version")), decision)
    assert not _reaches(route, Cookie(name=Key("uuid")), decision)


# A read inside a comprehension or lambda has no node of its own on its line; the
# fallback start must not take the proxy edge into its receiver (``request.cookies``),
# which the graph joins by name to the sibling read's use.
@pytest.mark.parametrize("endpoint", ["genexp", "lambda_sl", "listcomp"])
def test_read_in_a_nested_scope_does_not_reach_a_sibling_use(
    repo: RepoView, endpoint: str
) -> None:
    route = _route(repo, endpoint)
    sibling_use = _decision(route, "check(uid)")
    assert not _reaches(route, Cookie(name=Key("role")), sibling_use)
    assert _reaches(route, Cookie(name=Key("uid")), sibling_use)


def test_read_in_a_generator_reaches_its_own_check(repo: RepoView) -> None:
    route = _route(repo, "genexp")
    assert _reaches(route, Cookie(name=Key("role")), _decision(route, "any("))
