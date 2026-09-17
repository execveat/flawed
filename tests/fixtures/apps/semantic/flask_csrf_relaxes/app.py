"""What a decision's arm does to the rest of the request (FLAW-436 review)."""

from flask import Flask, jsonify, redirect, request, session
from flask_login import current_user
from flask_wtf import FlaskForm
from flask_wtf.csrf import CSRFProtect

app = Flask(__name__)
csrf = CSRFProtect(app)


class LoginForm(FlaskForm):
    pass


@app.before_request
def hook():
    # Returning None continues to the view: skipping csrf.protect() relaxes CSRF.
    if request.headers.get("X-Api-Key"):
        return None
    # Returning a response ends the request: nothing runs unprotected.
    if request.headers.get("X-Blocked"):
        return "blocked", 403
    csrf.protect()
    return None


def api_auth():
    if request.headers.get("X-Key") != "k":
        return "denied", 403
    return None


@app.before_request
def delegated():
    # A helper's result may be None (the helper let the request through).
    if request.path.startswith("/api"):
        return api_auth()
    # ... even when a response is built among its arguments.
    if request.path.startswith("/v2"):
        return wrap_auth(jsonify(error="denied"))
    # A response the providers model (redirect) ends the request.
    if request.path.startswith("/gone"):
        return redirect("/")
    csrf.protect()


def wrap_auth(denial):
    return denial if request.headers.get("X-Key") != "k" else None


@app.before_request
def choose_exemption():
    view_func = app.view_functions.get(request.endpoint)
    if request.headers.get("X-Choose"):
        csrf.exempt(view_func)
    else:
        csrf.exempt(notes)


@app.route("/login", methods=["GET", "POST"])
def login():
    # A view arm that returns its response ends the request: not a relaxation.
    if current_user.is_authenticated:
        return redirect("/")
    form = LoginForm()
    if form.validate_on_submit():
        session["uid"] = 1
        return redirect("/")
    return "form"


@app.route("/save", methods=["POST"])
def save():
    # This arm changes state itself, without the check the other arm runs.
    if request.args.get("quick"):
        session["draft"] = request.args.get("quick")
        return redirect("/")
    form = LoginForm()
    if form.validate_on_submit():
        return redirect("/")
    return "form"


@app.post("/notes")
def notes():
    return "ok"
