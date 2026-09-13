"""Constant-flag pruning must not trust what the CFG does not model (FLAW-433 review).

Every ``*(skip_query=True)`` call below can still return the ``?api_key=`` read:
through an exception handler, a ``finally``, a suppressing context manager, or a
wrapper that rewrites the flag.  The ``plain`` control is the one call pruning
may decide.
"""

import functools
from contextlib import suppress

from flask import Flask, request

app = Flask(__name__)


def force_full(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        kwargs["skip_query"] = False
        return fn(*args, **kwargs)

    return wrapper


def plain(skip_query=False):
    if skip_query:
        return None
    return request.args.get("api_key")


@functools.lru_cache(maxsize=None)
def cached(skip_query=False):
    if skip_query:
        return None
    return request.args.get("api_key")


@force_full
def decorated(skip_query=False):
    if skip_query:
        return None
    return request.args.get("api_key")


def rebound(skip_query=False):
    if skip_query:
        return None
    return request.args.get("api_key")


rebound = force_full(rebound)


def via_handler(skip_query=False):
    try:
        if skip_query:
            return request.headers["X-Token"]
        return None
    except KeyError:
        return request.args.get("api_key")


def via_raise(skip_query=False):
    try:
        if skip_query:
            raise LookupError
        return None
    except LookupError:
        return request.args.get("api_key")


def via_finally(skip_query=False):
    token = None
    try:
        if skip_query:
            return request.headers.get("X-Token")
    finally:
        token = request.args.get("api_key")
    return token


def via_suppress(skip_query=False):
    with suppress(KeyError):
        if skip_query:
            return request.headers["X-Token"]
        return None
    return request.args.get("api_key")


@app.post("/flags")
def flags():
    if plain(skip_query=True) is not None:
        return "plain"
    if cached(skip_query=True) is not None:
        return "cached"
    if decorated(skip_query=True) is not None:
        return "decorated"
    if rebound(skip_query=True) is not None:
        return "rebound"
    if via_handler(skip_query=True) is not None:
        return "handler"
    if via_raise(skip_query=True) is not None:
        return "raise"
    if via_finally(skip_query=True) is not None:
        return "finally"
    if via_suppress(skip_query=True) is not None:
        return "suppress"
    return "none"


# Static scoping: a callee's ``global`` reaches the caller even when the module
# never assigns the name; a module-level name colliding with callee locals does not.
email = "admin@example.com"


def load_global():
    global TOKEN
    TOKEN = request.args.get("t")


def stash_email():
    email = request.args.get("email")
    return email is not None


@app.get("/scoping")
def scoping():
    load_global()
    stash_email()
    t = TOKEN
    email = "fixed@example.com"
    if t:
        return "t"
    if email == "fixed@example.com":
        return "e"
    return "none"


# A method replaced by an attribute store (``Cls.m = wrap(Cls.m)``) may not run
# its own body either.
class Svc:
    def get(self, skip_query=False):
        if skip_query:
            return None
        return request.args.get("api_key")


Svc.get = force_full(Svc.get)


@app.post("/svc")
def svc():
    if Svc().get(skip_query=True) is not None:
        return "svc"
    return "none"


# A comprehension's loop variable is the comprehension's own: the closure below
# still reads the parent's ``t``.
@app.post("/comp")
def comp():
    t = request.args.get("t")

    def inner():
        _ = [t for t in range(3)]
        return t

    if inner() == "admin":
        return "a"
    return "b"


# Rebinding shapes that are not plain assignments.
def pair(fn):
    return force_full(fn), None


def unpacked(skip_query=False):
    if skip_query:
        return None
    return request.args.get("api_key")


unpacked, _unused = pair(unpacked)


def looped(skip_query=False):
    if skip_query:
        return None
    return request.args.get("api_key")


for looped in [force_full(looped)]:
    pass


def walrused(skip_query=False):
    if skip_query:
        return None
    return request.args.get("api_key")


(walrused := force_full(walrused))


@app.post("/shapes")
def shapes():
    if unpacked(skip_query=True) is not None:
        return "unpacked"
    if looped(skip_query=True) is not None:
        return "looped"
    if walrused(skip_query=True) is not None:
        return "walrused"
    return "none"
