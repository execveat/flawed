"""Two module-level blueprints and a registrar whose parameter is named like
one of them but is called with the other."""

from flask import Blueprint, request

bp = Blueprint("public", __name__)
admin = Blueprint("admin", __name__)


@bp.route("/public")
def public_page():
    return "public"


@admin.route("/admin")
def admin_page():
    return "admin"


def admin_guard():
    request.headers.get("X-Admin-Token")


def init_group_hooks(bp):
    bp.before_request(admin_guard)
