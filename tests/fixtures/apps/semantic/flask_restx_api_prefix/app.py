"""Flask-RESTX ``Api(prefix=...)`` stacking fixture (FLAW-405, slice 3b).

flask-restx 1.3.2 (verified against a live ``app.url_map``): the ``Api``
constructor prefix STACKS in front of the namespace's effective mount path --
it does NOT replace it:

    /api/v1/list       -- Api(prefix="/api") + add_namespace(path="/v1") override
    /api/misc/status   -- Api(prefix="/api") + the Namespace's own path="/misc"
"""

from flask import Flask
from flask_restx import Api, Namespace, Resource

app = Flask(__name__)
api = Api(app, prefix="/api")

ns = Namespace("things", path="/things")


@ns.route("/list")
class ThingList(Resource):
    def get(self):
        return {"things": []}


misc = Namespace("misc", path="/misc")


@misc.route("/status")
class MiscStatus(Resource):
    def get(self):
        return {"ok": True}


# path= OVERRIDES the namespace's own path; Api(prefix=) stacks in front.
api.add_namespace(ns, path="/v1")
# No path= here: the namespace mounts at its own path; Api(prefix=) still stacks.
api.add_namespace(misc)
