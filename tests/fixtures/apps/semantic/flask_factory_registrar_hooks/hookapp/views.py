from flask import Blueprint, request

views = Blueprint("views", __name__)


@views.route("/update", methods=["POST"])
def update():
    return request.form.get("value", "")
