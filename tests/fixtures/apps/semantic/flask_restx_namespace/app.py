"""Flask-RESTX namespace prefix composition fixture (FLAW-272 slice 3a).

Exercises ``Namespace`` prefix composition with the ``Api.add_namespace(path=...)``
OVERRIDE: flask-restx mounts the namespace at the ``add_namespace`` path, OVERRIDING
the ``Namespace``'s own ``path`` -- routes land at ``/v1/...``, NOT ``/v1/things/...``
(concatenation) and NOT ``/things/...``. Verified against a live flask-restx
``app.url_map`` (flask-restx 1.3.2):
    /v1/list             (GET, POST)  -- @ns.route Form B
    /v1/item/<int:id>    (GET)        -- ns.add_resource Form A

The top-level ``Api(app)`` carries no prefix here (an ``Api(prefix=...)`` stacks ON
TOP of the namespace path -- that is slice 3b, deferred).
"""

from flask import Flask
from flask_restx import Api, Namespace, Resource

app = Flask(__name__)
api = Api(app)

ns = Namespace("things", path="/things")


@ns.route("/list")
class ThingList(Resource):
    def get(self):
        return {"things": []}

    def post(self):
        return {"created": True}


class ThingItem(Resource):
    def get(self, thing_id):
        return {"id": thing_id}


ns.add_resource(ThingItem, "/item/<int:thing_id>")

# add_namespace(path=...) OVERRIDES the Namespace path: routes mount at /v1, not
# /v1/things and not /things.
api.add_namespace(ns, path="/v1")
