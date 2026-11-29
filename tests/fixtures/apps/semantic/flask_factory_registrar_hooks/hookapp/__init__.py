"""App factory that wires lifecycle hooks through helper registrar functions.

The app object -- an instance of a project subclass of ``Flask`` -- exists only
inside ``create_app``; hooks are attached by helpers that receive it as a
parameter, one and two calls deep, as both the decorator form and the call form.
"""

from flask import Flask

from hookapp.admin import admin, init_group_hooks
from hookapp.admin import bp as public_bp
from hookapp.processors import init_request_processors
from hookapp.views import views


class HookApp(Flask):
    """Project subclass: hook methods are inherited from ``Flask``."""


def create_app():
    app = HookApp(__name__)
    with app.app_context():
        app.register_blueprint(views)
        app.register_blueprint(public_bp)
        app.register_blueprint(admin)
        init_group_hooks(admin)
        init_request_processors(app)
    return app
