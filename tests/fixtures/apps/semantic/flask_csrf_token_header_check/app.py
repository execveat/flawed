"""A per-request CSRF skip for header-only API keys on an internal API.

``read_api_key(skip_query=True)`` never reaches the ``?api_key=``
read; the hook returns before ``csrf.protect()`` only for a header token.  The
``/tokens`` route calls the same helper with the default (query included) and
``/spread`` with an ``*args`` expansion (undecidable: query included).
"""

import hashlib

from flask import Flask, request
from flask_wtf.csrf import CSRFProtect

app = Flask(__name__)
csrf = CSRFProtect(app)


class ApiKeyRecord:
    query = None


def read_api_key(skip_query=False):
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[7:]
    token = request.headers.get("X-Api-Key")
    if token:
        return token
    if skip_query:
        return None
    token = request.args.get("api_key")
    if token:
        return token
    return None


def hash_key(token):
    return hashlib.sha256(token.encode()).hexdigest()


def load_account_from_header_key():
    token = read_api_key(skip_query=True)
    if not token:
        return None
    key_hash = hash_key(token)
    api_token = ApiKeyRecord.query.filter_by(key_hash=key_hash).first()
    if not api_token or not api_token.is_valid():
        return None
    return api_token.user


@app.before_request
def csrf_key_aware_check():
    if load_account_from_header_key() is not None:
        return
    csrf.protect()


@app.post("/tokens")
def tokens():
    if read_api_key() is not None:
        return "api"
    return "browser"


def read_rebinding(skip_query=False):
    for skip_query in (False,):
        pass
    if skip_query:
        return None
    return request.args.get("api_key")


class Extractor:
    def get(self, skip_query=False):
        if skip_query:
            return None
        return request.args.get("api_key")


@app.post("/undecided")
def undecided():
    if read_rebinding(skip_query=True) is not None:
        return "rebound"
    if Extractor.get(Extractor(), True) is not None:
        return "unbound"
    return "browser"


@app.post("/spread")
def spread():
    flags = request.args.getlist("flag")
    if read_api_key(*flags) is not None:
        return "api"
    return "browser"
