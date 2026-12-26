"""SSH Sentinel server: collects failed SSH logins and scores the risk."""

import logging

from flask import Flask, request
from werkzeug.middleware.proxy_fix import ProxyFix

from .cli import register_commands
from .config import load_config
from .extensions import csrf, db, login_manager


def create_app(overrides=None):
    app = Flask(__name__)
    app.config.update(load_config(overrides))
    logging.basicConfig(level=logging.INFO)
    if app.config["TRUST_PROXY"]:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    db.init_app(app)
    csrf.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "web.login"

    from . import api, models, web

    app.register_blueprint(api.bp)
    app.register_blueprint(web.bp)
    csrf.exempt(api.bp)
    register_commands(app)

    @login_manager.user_loader
    def load_user(user_id):
        return db.session.get(models.User, int(user_id))

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        # Pages hold private data, so no proxy in front may keep a copy.
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        return response

    with app.app_context():
        db.create_all()

    return app
