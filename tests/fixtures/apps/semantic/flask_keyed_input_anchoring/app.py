"""Fixture: each request-container access is keyed by its own parent expression.

Every route reads one request container (``request.form``/``args``/``json``)
more than once.  A read is the subscript or ``.get`` applied to *that*
attribute access -- never a later access of the same container elsewhere in
the function.
"""

from flask import Flask, abort, request, session

app = Flask(__name__)


def consume(data):
    return data


def user_limit() -> int:
    return 0


def is_installed() -> bool:
    return False


@app.route("/signup", methods=["GET", "POST"])
def signup():
    # Method-guarded ``.get()`` reads (some chained) followed by a later
    # subscript of the same container.
    limit = user_limit()
    if limit:
        abort(403)
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        website = request.form.get("website")
        invite = str(request.form.get("invite_code", ""))
        display = request.form["display_name"]
        return f"{name}{email}{website}{invite}{display}"
    return "form"


@app.route("/install", methods=["GET", "POST"])
def install():
    # The same shape under a nested guard.
    if not is_installed():
        if not session.get("nonce"):
            session["nonce"] = "n"
        if request.method == "POST":
            title = request.form.get("site_title")
            admin = request.form["admin_name"]
            return f"{title}{admin}"
        return "install"
    return "done"


@app.route("/whole-then-keyed", methods=["POST"])
def whole_then_keyed():
    # A whole-container use followed by a keyed read.
    fields = request.form.to_dict()
    flag = request.form.get("flag")
    return f"{fields}{flag}"


@app.route("/nested-json", methods=["POST"])
def nested_json():
    # A ``.get`` chained on the result of a ``.get``: the key is the inner one.
    account = request.json.get("account", {}).get("id")
    return str(account)


@app.route("/alias-many", methods=["POST"])
def alias_many():
    # Several keyed reads through one local alias.
    form = request.form
    first = form["first"]
    second = form["second"]
    third = form.get("third")
    return f"{first}{second}{third}"


@app.route("/bare-before-alias")
def bare_before_alias():
    # A whole-container use before a later alias of the same container.
    count = len(request.args)
    params = request.args
    page = params.get("page")
    return f"{count}{page}"


@app.route("/same-line-nested", methods=["POST"])
def same_line_nested():
    # Two ``.get`` reads on one line, one nested in the other's argument.
    value = request.form.get("primary", request.form.get("fallback"))
    return str(value)


@app.route("/alias-mixed", methods=["POST"])
def alias_mixed():
    # A keyed read and whole-container uses through one alias.
    form = request.form
    first = form["first"]
    everything = form.to_dict()
    consume(form)
    return f"{first}{everything}"


@app.route("/multiline-get", methods=["POST"])
def multiline_get():
    # The ``.get`` receiver split across lines.  Kept out of the formatter,
    # which would otherwise join it back onto one line and erase the shape.
    # fmt: off
    value = (
        request.form
        .get("spread")
    )
    # fmt: on
    return str(value)


@app.route("/annotated-alias", methods=["POST"])
def annotated_alias():
    # An annotated local alias.
    form: dict = request.form
    typed = form["typed"]
    return str(typed)
