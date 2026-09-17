from flask import Blueprint, Flask, request
from flask_login import current_user
from flask_wtf.csrf import CSRFProtect

from models import db

app = Flask(__name__)
csrf = CSRFProtect(app)
api = Blueprint("api", __name__)
factory_bp = Blueprint("factory_bp", __name__)


@factory_bp.post("/factory")
def from_factory():
    db.session.add(current_user.id)
    return "ok"


@api.post("/api/tag")
def create_tag():
    db.session.add(current_user.id)
    return "ok"


@app.post("/decorated")
@csrf.exempt
def decorated():
    db.session.add(current_user.id)
    return "ok"


@app.post("/called")
def called():
    db.session.add(current_user.id)
    return "ok"


@app.post("/protected")
def protected():
    db.session.add(current_user.id)
    return "ok"


@csrf.exempt
@app.before_request
def hook():
    if request.args.get("token"):
        csrf.exempt(app.view_functions.get(request.endpoint))


app.register_blueprint(api)
csrf.exempt(api)
csrf.exempt(called)


def register(target):
    # Registration-time, though inside a function: an app factory.
    target.register_blueprint(factory_bp)
    csrf.exempt(factory_bp)
