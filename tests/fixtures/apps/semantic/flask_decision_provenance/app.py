"""Decision provenance, local receivers and fixed-key inputs (FLAW-434/435/437).

Each ``if`` in ``decisions`` tests a value computed from the ``X-Api-Key``
header through a different helper shape; the receiver routes bind a local to a
project class before calling its method; ``login`` keeps a same-named local in
the handler and in the method it calls; ``basic_auth`` reads the parsed
``Authorization`` header.
"""

from flask import Flask, request, session

app = Flask(__name__)


def read_key_header():
    return request.headers.get("X-Api-Key")


def one_hop():
    token = request.headers.get("X-Api-Key")
    return token


def returns_comparison():
    token = request.headers.get("X-Api-Key")
    return token is not None


def two_hops():
    return read_key_header()


@app.get("/decisions")
def decisions():
    t1 = one_hop()
    if t1:  # one hop, result assigned first
        pass
    if one_hop():  # the call result is the test itself
        pass
    t3 = returns_comparison()
    if t3:  # the callee returns a comparison
        pass
    t4 = two_hops()
    if t4:  # two call hops back up
        pass
    if read_key_header().startswith("Bearer "):  # a method on a returned value
        pass
    return "ok"


class Base:
    def __init__(self):
        pass


class WithInit(Base):
    def __init__(self):
        pass

    def authenticate(self):
        return bool(session.get("email"))


class NoInit(Base):
    def authenticate(self):
        return bool(session.get("email"))


def make():
    return NoInit()


@app.post("/with_init")
def with_init():
    a = WithInit()
    if not a.authenticate():
        return "no", 401
    return "ok"


@app.post("/no_init")
def no_init():
    a = NoInit()
    if not a.authenticate():
        return "no", 401
    return "ok"


@app.post("/annotated")
def annotated():
    a: NoInit = NoInit()
    if not a.authenticate():
        return "no", 401
    return "ok"


@app.post("/factory")
def factory():
    a = make()
    if not a.authenticate():
        return "no", 401
    return "ok"


@app.post("/loop_rebound")
def loop_rebound():
    a = NoInit()
    for a in [WithInit()]:
        pass
    a.authenticate()
    return "ok"


TOKEN = None


def load_token():
    global TOKEN
    TOKEN = request.args.get("t")


@app.get("/global_token")
def global_token():
    load_token()
    t = TOKEN
    if t:
        return "t"
    return "none"


@app.post("/rebound")
def rebound():
    a = NoInit()
    a = request.args.get("x")
    a.authenticate()
    return "ok"


class SessionChecker:
    def check(self):
        email = session.get("email")
        return bool(email)


@app.post("/login")
def login():
    email = request.json.get("email")
    checker = SessionChecker()
    if not checker.check():
        return "no", 401
    session["email"] = email
    return "ok"


@app.get("/basic_auth")
def basic_auth():
    auth = request.authorization
    if auth is None:
        return "no", 401
    name = request.authorization.get("username")
    return name or request.content_type
