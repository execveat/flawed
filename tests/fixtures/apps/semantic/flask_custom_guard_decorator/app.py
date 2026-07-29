"""Routes guarded by custom decorators imported cross-module, plus an
unguarded control route.

Models the common shape: ``@require_admin`` (abort 403 + login redirect -> AUTHORIZATION
*and* AUTHENTICATION) and ``@require_login`` (login redirect only ->
AUTHENTICATION).  ``scope.checks()`` on the guarded routes must expose the
inferred guard so authorization-coverage rules stop firing on them,
while the unguarded route must still be flagged (no false negative).
"""

from flask import Flask, session

from .decorators import require_admin, require_login

app = Flask(__name__)


@app.route("/admin/config", methods=["POST"])
@require_admin
def admin_set_config():
    # SESSION write -> a principal-write authorization rule needs AUTHENTICATION coverage. @require_admin both
    # aborts(403) (authz) AND redirects to login (authn); it must expose BOTH
    # categories.  Under the mono-category bug it exposed only AUTHORIZATION,
    # so a principal-write authorization rule false-flagged this route for "missing AUTHENTICATION".
    session["last_admin_action"] = "config"
    return "ok"


@app.route("/me/settings", methods=["POST"])
@require_login
def update_settings():
    # @require_login only redirects to login -> AUTHENTICATION only (correct).
    # The fix must NOT over-broaden it to AUTHORIZATION.
    session["pref"] = "changed"
    return "ok"


@app.route("/admin/danger", methods=["POST"])
def admin_unguarded():
    # No guard decorator -> genuine coverage gap; coverage rules MUST still
    # fire (false-negative guard).
    session["danger"] = "changed"
    return "ok"
