"""Flask-RESTX name-derived default prefix fixture (FLAW-406).

``Namespace("widgets")`` with NO ``path=`` defaults to ``/widgets`` in
flask-restx (``path or "/" + name``), and an explicit ``path=""`` falls back
the same way (empty string is falsy). Both namespaces are mounted DIRECTLY
with a bare ``add_namespace`` — no mount ``path=`` override, no
``Api(prefix=)`` stack — so the name-derived base is the whole prefix:

    /widgets/list    (GET)
    /blank/ping      (GET)
"""

from flask import Flask
from flask_restx import Api, Namespace, Resource

app = Flask(__name__)
api = Api(app)

widgets = Namespace("widgets")
blank = Namespace("blank", path="")


@widgets.route("/list")
class WidgetList(Resource):
    def get(self):
        return {"widgets": []}


@blank.route("/ping")
class BlankPing(Resource):
    def get(self):
        return {"ok": True}


api.add_namespace(widgets)
api.add_namespace(blank)
