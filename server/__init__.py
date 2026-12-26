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

    from . import api, demo, models, monitor, web

    app.register_blueprint(api.bp)
    app.register_blueprint(web.bp)
    csrf.exempt(api.bp)
    register_commands(app)
    if not app.testing:
        monitor.start_with_first_request(app)
    for code in web.ERRORS:
        app.register_error_handler(code, web.error_page)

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
        models.add_missing_columns()
        _lock_tables()
        _create_first_admin(app.config)
        if not app.config["DEMO_MODE"] and db.session.scalar(
            db.select(models.User).where(models.User.role == "viewer")
        ):
            demo.remove_all()

    return app


def _create_first_admin(config):
    """For hosts without a command line. Never changes an existing login."""
    from werkzeug.security import generate_password_hash

    from .models import User

    name, password = config["ADMIN_USERNAME"], config["ADMIN_PASSWORD"]
    if not (name and password):
        return
    if len(password) < 12:
        raise RuntimeError("ADMIN_PASSWORD needs at least 12 characters.")
    if db.session.scalar(db.select(User).where(User.username == name)) is None:
        db.session.add(
            User(username=name, password_hash=generate_password_hash(password))
        )
        db.session.commit()


def _lock_tables():
    """Supabase can publish tables through its own API. With row security on and
    no policies, only the owner, which is this app, can read them."""
    if db.engine.dialect.name != "postgresql":
        return
    for table in db.metadata.sorted_tables:
        db.session.execute(
            db.text(f'ALTER TABLE "{table.name}" ENABLE ROW LEVEL SECURITY')
        )
    db.session.commit()
