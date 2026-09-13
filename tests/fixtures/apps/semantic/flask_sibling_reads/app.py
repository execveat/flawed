"""Sibling reads of one request container: each read reaches only its own uses.

Every route reads two keys from the same receiver (``request.cookies``,
``request.headers``, ``request.args``) on separate lines; the first read's value
is stored and used in a later decision, the second is consulted by the first
decision.  ``/shared`` is the control: one read whose value reaches both
decisions.  The ``ml_*`` routes put the read inside a multi-line statement,
whose edges L1 starts at the statement's first line.
"""

import os.path

from flask import Flask, redirect, request

app = Flask(__name__)


def check(value):
    return value is not None


def lookup(key):
    return {"key": key} if key else None


@app.post("/cookies")
def cookies():
    uid = request.cookies.get("uuid")
    if not check(request.cookies.get("agent_version")):
        return redirect("/upgrade")
    agent = lookup(uid)
    if not agent:
        return "unknown"
    return "ok"


@app.post("/headers")
def headers():
    agent_id = request.headers.get("X-Agent-Id")
    if not check(request.headers.get("X-Agent-Version")):
        return redirect("/upgrade")
    if not lookup(agent_id):
        return "unknown"
    return "ok"


@app.post("/args")
def args():
    q = request.args.get("q")
    if not check(request.args.get("v")):
        return "bad"
    if not lookup(q):
        return "unknown"
    return "ok"


@app.post("/shared")
def shared():
    token = request.cookies.get("token")
    if not check(token):
        return "bad"
    if not lookup(token):
        return "unknown"
    return "ok"


@app.post("/operand")
def operand():
    name = request.form.get("name")
    if request.method == "POST" and request.form["mode"]:
        return "mode"
    if not check(request.form.get("token")):
        return "bad"
    return name


@app.post("/ml_lib")
def ml_lib():
    x = os.path.join(
        "lit",
        request.args.get("a"),
    )
    if check(x):
        return "ok"
    return "no"


@app.post("/ml_fmt")
def ml_fmt():
    msg = "{}-{}".format(
        "x",
        request.args.get("a"),
    )
    if check(msg):
        return "ok"
    return "no"


@app.post("/ml_if_lib")
def ml_if_lib():
    if os.path.exists(
        "lit",
        request.args.get("a"),
    ):
        return "ok"
    return "no"


@app.post("/ml_dict")
def ml_dict():
    rec = {
        "uuid": request.cookies.get("uuid"),
    }
    if check(rec):
        return "ok"
    return "no"


@app.post("/ml_cookies")
def ml_cookies():
    uid = request.cookies.get("uuid")
    if not check(
        request.cookies.get("agent_version"),
    ):
        return redirect("/upgrade")
    return uid


@app.post("/ml_cookies_lib")
def ml_cookies_lib():
    uid = request.cookies.get("uuid")
    if not os.path.exists(
        request.cookies.get("agent_version"),
    ):
        return redirect("/upgrade")
    return uid


ROLES = ("admin", "staff")


@app.post("/genexp")
def genexp():
    if any(r == request.cookies.get("role") for r in ROLES):
        return "staff"
    uid = request.cookies.get("uid")
    if check(uid):
        return "ok"
    return "no"


@app.post("/lambda_sl")
def lambda_sl():
    f = lambda: request.cookies.get("role")  # noqa: E731
    uid = request.cookies.get("uid")
    if check(uid):
        return "ok"
    return f()


@app.post("/listcomp")
def listcomp():
    picked = [r for r in ROLES if r == request.cookies.get("role")]
    uid = request.cookies.get("uid")
    if check(uid):
        return "ok"
    return str(picked)
