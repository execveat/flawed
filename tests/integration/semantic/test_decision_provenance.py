"""Specs: a security decision's test traced to the request values it consults.

Covers engine gaps found while writing rules for token-based CSRF exemptions:

- FLAW-437: ``derived_from`` on a decision's test follows a helper's returned
  value back to the request, whatever the helper shape: the call result *is*
  the test (``if helper():``), the helper returns a comparison
  (``return token is not None``), or the value returns up two frames.
- FLAW-433: a helper called with a literal flag that switches part of its body
  off (``extract(skip_query=True)``) does not contribute the reads in that
  part -- but the same helper called with its default still does.
- FLAW-434: ``a = Cls(); a.m()`` resolves ``a.m`` to the project method.
- FLAW-435: ``request.authorization`` is the ``Authorization`` header.
- FLAW-436: ``Condition.relaxes("CSRF")`` names the exemption or skipped check.

Fixtures: tests/fixtures/apps/semantic/flask_decision_provenance/,
flask_csrf_token_exemption/, flask_csrf_token_header_check/.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from flawed.calls import Fn
from flawed.conditions import Check
from flawed.core import Key
from flawed.effects import Effect
from flawed.inputs import Header, Json, Query, SessionValue
from tests.helpers.artifact_fixtures import load_fixture

if TYPE_CHECKING:
    from flawed.conditions import Condition
    from flawed.repo import RepoView
    from flawed.route import Route


@pytest.fixture(scope="module")
def provenance() -> RepoView:
    return load_fixture("semantic/flask_decision_provenance")


@pytest.fixture(scope="module")
def exemption() -> RepoView:
    return load_fixture("semantic/flask_csrf_token_exemption")


@pytest.fixture(scope="module")
def header_check() -> RepoView:
    return load_fixture("semantic/flask_csrf_token_header_check")


def _route(repo: RepoView, endpoint: str) -> Route:
    return repo.routes.where(lambda route: route.endpoint == endpoint).one()


def _decision(route: Route, expression: str) -> Condition:
    return next(c for c in route.full_stack.conditions() if c.expression == expression)


def _call_line(repo: RepoView, caller: str) -> int:
    """Line of *caller*'s ``read_api_key(skip_query=True)`` call."""
    function = repo.functions.where(lambda fn: fn.name == caller).one()
    call = next(c for c in function.body.calls() if c.expression == "read_api_key")
    return call.location.line


class TestHelperShapes:
    """FLAW-437: every helper shape keeps the decision's header provenance."""

    @pytest.mark.parametrize(
        "test",
        [
            "t1",  # one hop, result assigned first (worked before)
            "one_hop()",  # the call result is the test itself
            "t3",  # the callee returns `token is not None`
            "t4",  # two call hops back up
            'read_key_header().startswith("Bearer ")',  # a method on a returned value
        ],
    )
    def test_decision_derives_from_the_header(self, provenance: RepoView, test: str) -> None:
        decision = _decision(_route(provenance, "decisions"), test)
        assert decision.left is not None
        assert decision.left.derived_from(Header(name=Key("X-Api-Key")))
        assert not decision.left.derived_from(Query())


class TestFrameScopedLocals:
    """FLAW-437: same-named locals in two frames are different values."""

    def test_callee_local_does_not_leak_into_the_caller(self, provenance: RepoView) -> None:
        route = _route(provenance, "login")
        write = next(
            e for e in route.body.effects() if e.expression.startswith('session["email"]')
        )
        session_read = route.full_stack.reads(SessionValue(key=Key("email"))).one()
        assert write.value is not None
        assert write.value.derived_from(Json())
        assert not session_read.value.flows_to(write.value)


class TestSharedNames:
    """FLAW-437: a ``global`` written in a callee still reaches the caller."""

    def test_module_global_links_across_frames(self, provenance: RepoView) -> None:
        decision = _decision(_route(provenance, "global_token"), "t")
        assert decision.left is not None
        assert decision.left.derived_from(Query(key=Key("t")))


class TestConstantFlagPruning:
    """FLAW-433: literal flag arguments switch callee reads off per call."""

    def test_exemption_decision_consults_headers_and_query(self, exemption: RepoView) -> None:
        decision = _decision(_route(exemption, "notes"), "has_api_key()")
        assert decision.left is not None
        assert decision.left.derived_from(Header(name=Key("Authorization")))
        assert decision.left.derived_from(Header(name=Key("X-Api-Key")))
        assert decision.left.derived_from(Query(key=Key("api_key")))

    def test_skip_query_call_never_consults_the_query(self, header_check: RepoView) -> None:
        decision = _decision(
            _route(header_check, "tokens"), "load_account_from_header_key() is not None"
        )
        assert decision.left is not None
        assert decision.left.derived_from(Header(name=Key("Authorization")))
        assert decision.left.derived_from(Header(name=Key("X-Api-Key")))
        assert not decision.left.derived_from(Query())

    def test_default_call_still_consults_the_query(self, header_check: RepoView) -> None:
        decision = _decision(_route(header_check, "tokens"), "read_api_key() is not None")
        assert decision.left is not None
        assert decision.left.derived_from(Query(key=Key("api_key")))

    def test_expanded_arguments_leave_the_call_undecided(self, header_check: RepoView) -> None:
        decision = _decision(_route(header_check, "spread"), "read_api_key(*flags) is not None")
        assert decision.left is not None
        assert decision.left.derived_from(Query(key=Key("api_key")))

    @pytest.mark.parametrize(
        "test",
        [
            "read_rebinding(skip_query=True) is not None",  # `for skip_query in ...`
            "Extractor.get(Extractor(), True) is not None",  # method: positional is ambiguous
        ],
    )
    def test_rebound_or_ambiguous_flags_stay_undecided(
        self, header_check: RepoView, test: str
    ) -> None:
        decision = _decision(_route(header_check, "undecided"), test)
        assert decision.left is not None
        assert decision.left.derived_from(Query(key=Key("api_key")))

    def test_dead_read_is_proven_unreachable_not_a_missing_node(
        self, header_check: RepoView
    ) -> None:
        route = _route(header_check, "tokens")
        read = next(
            r
            for r in route.full_stack.reads(Query(key=Key("api_key")))
            if r.function.name == "read_api_key"
        )
        token_test = _decision(route, "not token")
        assert token_test.left is not None
        trace = read.value.trace_flow_to(token_test.left)
        assert not trace.reachable
        assert not any("is missing from value-flow graph" in g.message for g in trace.gaps)
        # A proven negative names the call that rules the read out.
        assert [(loc.file, loc.line) for loc in trace.ruled_out_by] == [
            ("app.py", _call_line(header_check, "load_account_from_header_key"))
        ]


class TestLocalReceivers:
    """FLAW-434: a local bound to a project class resolves its method calls."""

    @pytest.mark.parametrize(
        ("endpoint", "target"),
        [
            ("with_init", "WithInit.authenticate"),
            ("no_init", "NoInit.authenticate"),
            ("annotated", "NoInit.authenticate"),
            ("factory", "NoInit.authenticate"),
        ],
    )
    def test_method_on_constructed_local_resolves(
        self, provenance: RepoView, endpoint: str, target: str
    ) -> None:
        route = _route(provenance, endpoint)
        call = route.body.calls(Fn.named("authenticate")).one()
        assert call.target is not None
        assert call.target.fqn.endswith(target)
        assert len(route.full_stack.reads(SessionValue(key=Key("email")))) == 1

    @pytest.mark.parametrize("endpoint", ["rebound", "loop_rebound"])
    def test_rebound_local_stays_unresolved(self, provenance: RepoView, endpoint: str) -> None:
        call = _route(provenance, endpoint).body.calls(Fn.named("authenticate")).one()
        assert call.target is None


class TestFixedKeyAttributes:
    """FLAW-435: request.authorization is the Authorization header."""

    def test_authorization_and_content_type_are_named_headers(self, provenance: RepoView) -> None:
        reads = _route(provenance, "basic_auth").body.reads(Header())
        names = {(read.expression, read.source.identifier) for read in reads}
        assert names == {
            ("request.authorization", "Authorization"),
            ("request.content_type", "Content-Type"),
        }


class TestRelaxes:
    """FLAW-436: the protection a decision switches off, with its witness."""

    def test_request_time_exemption_relaxes_csrf(self, exemption: RepoView) -> None:
        decision = _decision(_route(exemption, "notes"), "has_api_key()")
        witness = decision.relaxes("CSRF")
        assert isinstance(witness, Effect)
        assert witness.expression == "csrf.exempt(view_func)"
        assert witness.exempts == "CSRF"

    def test_return_before_protect_relaxes_csrf(self, header_check: RepoView) -> None:
        decision = _decision(
            _route(header_check, "tokens"), "load_account_from_header_key() is not None"
        )
        witness = decision.relaxes("CSRF")
        assert isinstance(witness, Check)
        assert witness.expression == "csrf.protect()"

    def test_exemption_before_the_branch_is_not_the_decisions(self, exemption: RepoView) -> None:
        decision = _decision(_route(exemption, "debug"), 'request.headers.get("X-Debug") == "1"')
        assert decision.relaxes("CSRF") is None

    def test_unrelated_decisions_relax_nothing(self, header_check: RepoView) -> None:
        route = _route(header_check, "tokens")
        assert _decision(route, "not token").relaxes("CSRF") is None
        assert _decision(route, "read_api_key() is not None").relaxes("CSRF") is None
