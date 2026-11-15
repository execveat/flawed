"""Attribute reads of a local stay in their own function's frame.

``download`` and ``viewer_is_staff`` each have a local named ``account`` and
both read ``account.role``. The two locals are different objects, so the
handler's token-derived ``account.role`` must not flow into the helper's
return -- and from there into the ``viewer_is_staff()`` test that runs before
the token is even read. The token's real flows (the account lookup and the
later ``account.role`` test) stay.

The ``Profile`` routes are the flows an attribute *does* carry between frames:
through the object passed as an argument, whatever the parameter is called --
a callee that sets ``profile.name``, a callee that renders or returns the
caller's ``profile.name``, and the same with the parameter renamed ``item``.
``/compared`` passes a tainted and a clean object to a helper that only reads
``item.name``: the read must not carry one caller's value to the other object.
"""

from flask import Flask, abort, request, session
from markupsafe import Markup

app = Flask(__name__)


class Account:
    role = "member"

    @classmethod
    def find(cls, account_id):
        return cls()


def decode(token):
    return {"account_id": token}


def viewer_is_staff():
    account = Account.find(session.get("account_id"))
    return account.role == "staff"


@app.get("/download")
def download():
    if viewer_is_staff() is False:
        abort(403)
    token = request.args.get("token", "")
    data = decode(token)
    account_id = data.get("account_id")
    account = Account.find(account_id)
    if account.role != "staff":
        abort(403)
    return "ok"


class Profile:
    name = ""


def fill(profile):
    profile.name = request.args["name"]


@app.get("/filled")
def filled():
    profile = Profile()
    fill(profile)
    return Markup(profile.name)


def render(profile):
    return Markup(profile.name)


@app.get("/rendered")
def rendered():
    profile = Profile()
    profile.name = request.args["name"]
    return render(profile)


def display_name(item):
    return item.name


@app.get("/displayed")
def displayed():
    profile = Profile()
    profile.name = request.args["name"]
    shown = display_name(profile)
    return Markup(shown)


def render_item(item):
    return Markup(item.name)


@app.get("/renamed")
def renamed():
    profile = Profile()
    profile.name = request.args["name"]
    return render_item(profile)


def is_reserved(item):
    if item.name == "admin":
        return True
    return len(item.name) > 64


@app.get("/compared")
def compared():
    visitor = Profile()
    visitor.name = request.args["name"]
    owner = Profile()
    is_reserved(visitor)
    is_reserved(owner)
    return Markup(owner.name)
