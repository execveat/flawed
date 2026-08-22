"""Fixture: auth-enforcement idioms the engine was blind to (FLAW-315 / PREC-AUTH-VIS).

Each PROTECTED route is guarded by an idiom that uses NEITHER a function-level
provider decorator (``@login_required``) NOR a principal-testing branch condition
(``if not current_user.is_admin: abort``), so the pre-FLAW-315 auth model read it
as UNPROTECTED and the coverage cluster (c04a/c04b/u008/r02b/c02a) sprayed FPs.

This slice covers the two idioms whose auth denial is *provable* from committed
L1 call-graph facts without receiver-type resolution:

  (c) first-line helper guard — a function-entry call to an auth-named helper that
      transitively performs a strict auth denial (``require_agent_token()``).
  (e') decorator FACTORY whose ``abort`` lives in a nested closure
      (``factory -> deco -> wrapped``) AND whose name is NOT auth-suggestive, so
      the name heuristic cannot fire — only call-graph tracing through the whole
      closure subtree recognizes it.

The UNPROTECTED control has no auth guard of any kind and MUST stay UNPROTECTED:
recognizing the idioms must never over-credit a genuinely open route (that would
be a silent missing-authz false negative — the worst failure class).

Idioms (a) context-manager guard, (b) abort-after-positive-branch, and
(d) action-layer indirection need receiver-type resolution or CFG branch analysis
and are tracked as a follow-up; see FLAW-315 notes. Note: a factory decorator
with an auth-suggestive *name* (``@permission_required``) is already recognized by
the pre-existing name heuristic, so it is intentionally NOT re-tested here.
"""

from __future__ import annotations

from typing import Any

from flask import Flask, abort, request

app = Flask(__name__)


# -- enforcement helpers ------------------------------------------------------


def require_agent_token() -> None:
    """First-line helper guard: aborts 401 when the caller is unauthenticated."""
    if not request.headers.get("X-Agent-Token"):
        abort(401)


def scoped(role: str) -> Any:  # noqa: ANN401 — decorator factory (non-auth name)
    """Decorator FACTORY with a NON-auth-suggestive name; abort in the 3rd-level closure.

    The name heuristic cannot fire (``scoped`` matches no auth pattern), so only
    call-graph tracing through the whole closure subtree (``scoped -> deco ->
    wrapped``) can prove this is a guard.
    """

    def deco(view: Any) -> Any:  # noqa: ANN401
        def wrapped(*args: Any, **kwargs: Any) -> Any:  # noqa: ANN401
            if request.headers.get("X-Role") != role:
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return deco


# -- (c) first-line helper guard ----------------------------------------------


@app.route("/agent/report", methods=["POST"])
def agent_report() -> Any:  # noqa: ANN401
    """EXPECT PROTECTED — require_agent_token() enforces auth at function entry."""
    require_agent_token()
    return _store(request.json)


# -- (e') non-auth-named decorator factory (abort in a nested closure) --------


@app.route("/ops/deploy", methods=["POST"])
@scoped("ops")
def ops_deploy() -> Any:  # noqa: ANN401
    """EXPECT PROTECTED — @scoped guards via a nested-closure abort(403); name not auth-ish."""
    return _store(request.json)


# -- negative control (fidelity anchor) ---------------------------------------


@app.route("/public/echo", methods=["POST"])
def public_echo() -> Any:  # noqa: ANN401
    """EXPECT UNPROTECTED — no auth guard of any kind; must NOT be over-credited."""
    return _echo(request.json)


# -- opaque sinks -------------------------------------------------------------


def _store(payload: Any) -> Any:  # noqa: ANN401
    return payload


def _echo(payload: Any) -> Any:  # noqa: ANN401
    return payload
