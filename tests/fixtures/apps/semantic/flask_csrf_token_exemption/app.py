"""A request-time CSRF exemption keyed on an API key sent by internal clients.

``has_api_key()`` reports a key from the ``Authorization`` or ``X-Api-Key``
header or ``?api_key=``; the hook then exempts the view from Flask-WTF CSRF
protection.
"""

from flask import Flask, request
from flask_wtf.csrf import CSRFProtect

app = Flask(__name__)
csrf = CSRFProtect(app)


def read_api_key():
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[7:]
    token = request.headers.get("X-Api-Key")
    if token:
        return token
    token = request.args.get("api_key")
    if token:
        return token
    return None


def has_api_key():
    token = read_api_key()
    return token is not None


@app.before_request
def csrf_exempt_for_api_keys():
    if has_api_key():
        view_func = app.view_functions.get(request.endpoint)
        if view_func:
            csrf.exempt(view_func)


@app.post("/notes")
def notes():
    return "ok"


@app.post("/debug")
def debug():
    csrf.exempt(notes)
    if request.headers.get("X-Debug") == "1":
        return "debug"
    return "ok"
