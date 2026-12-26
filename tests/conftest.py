import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from werkzeug.security import generate_password_hash

from server import create_app, notify, web
from server.api import hash_key
from server.extensions import db
from server.models import Server, User

PASSWORD = "correct horse battery"


@pytest.fixture
def app(tmp_path):
    app = create_app(
        {
            "SECRET_KEY": "t" * 32,
            "TESTING": True,
            "WTF_CSRF_ENABLED": False,
            "SESSION_COOKIE_SECURE": False,
            "SQLALCHEMY_DATABASE_URI": os.environ.get(
                "TEST_DATABASE_URL", f"sqlite:///{tmp_path}/test.db"
            ),
        }
    )
    with app.app_context():
        db.drop_all()
        db.create_all()
        for name in ("web-01", "web-02"):
            db.session.add(Server(name=name, key_hash=hash_key(f"key-{name}")))
        db.session.add(
            User(username="mukesh", password_hash=generate_password_hash(PASSWORD))
        )
        db.session.commit()
        web._login_failures.clear()
        yield app
        db.session.remove()
        db.engine.dispose()


@pytest.fixture
def alerts(monkeypatch):
    sent = []
    monkeypatch.setattr(notify, "send", lambda app, alert: sent.append(alert))
    return sent


@pytest.fixture
def messages(monkeypatch):
    sent = []
    monkeypatch.setattr(
        notify, "send_text", lambda app, subject, text: sent.append(subject)
    )
    return sent


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def admin(client):
    response = client.post("/login", data={"username": "mukesh", "password": PASSWORD})
    assert response.status_code == 302
    return client


@pytest.fixture
def report(client):
    """Send login attempts as an agent would."""

    def send(*usernames, ip="203.0.113.5", kind="failed", server="web-01", minutes_ago=0):
        when = datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)
        events = [
            {
                "event_id": str(uuid.uuid4()),
                "kind": kind,
                "ip": ip,
                "username": name,
                "time": when.isoformat(),
            }
            for name in usernames
        ]
        response = client.post(
            "/api/v1/events",
            json={"events": events},
            headers={"Authorization": f"Bearer key-{server}"},
        )
        assert response.status_code == 200
        return events, response.json

    return send
