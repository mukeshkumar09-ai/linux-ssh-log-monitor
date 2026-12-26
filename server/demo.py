"""Made-up attacks for the public demo. Addresses are reserved for documentation."""

import random
import secrets
import uuid
from datetime import timedelta

from werkzeug.security import generate_password_hash

from .api import issue_key
from .extensions import db
from .models import Event, Incident, Server, User, utcnow
from .service import record_events

NAMES = ["root", "admin", "test", "ubuntu", "oracle", "postgres"]


def viewer():
    user = db.session.scalar(db.select(User).where(User.username == "demo"))
    if user is None:
        # Nobody knows this password: the demo button is the only way in.
        password = generate_password_hash(secrets.token_urlsafe(32))
        user = User(username="demo", password_hash=password, role="viewer")
        db.session.add(user)
        db.session.commit()
    return user


def _event(kind, ip, username, when):
    return {
        "event_id": str(uuid.uuid4()),
        "kind": kind,
        "ip": ip,
        "username": username,
        "invalid_user": username not in ("root", "deploy", "ubuntu"),
        "time": when,
    }


def simulate():
    """One new made-up attack, happening now. Returns its incident."""
    ip = f"203.0.113.{random.randint(60, 250)}"
    now = utcnow()
    breaks_in = random.random() < 0.4
    names = ["deploy"] * 6 if breaks_in else random.sample(NAMES, 6)
    events = [
        _event("failed", ip, name, now - timedelta(seconds=30 - 4 * i))
        for i, name in enumerate(names)
    ]
    if breaks_in:
        events.append(_event("accepted", ip, "deploy", now))
    record_events(random.choice(_servers()), events, alert=False)
    return db.session.scalar(
        db.select(Incident).where(Incident.ip == ip).order_by(Incident.id.desc()).limit(1)
    )


def _servers():
    servers = []
    for name in ("web-01", "db-01"):
        server = db.session.scalar(db.select(Server).where(Server.name == name))
        if server is None:
            issue_key(name)
            server = db.session.scalar(db.select(Server).where(Server.name == name))
        servers.append(server)
    return servers


def _forget_old_data(now):
    cutoff = now - timedelta(days=2)
    db.session.execute(db.delete(Event).where(Event.time < cutoff))
    db.session.execute(db.delete(Incident).where(Incident.last_seen < cutoff))
    db.session.commit()


def remove_all():
    """Clear everything the demo made. Real servers and attacks are kept."""
    made_up = db.or_(
        *[Event.ip.like(f"{net}.%") for net in ("192.0.2", "198.51.100", "203.0.113")]
    )
    demo_servers = set(
        db.session.scalars(db.select(Event.server_id).where(made_up).distinct())
    )
    incident_ids = set(
        db.session.scalars(
            db.select(Event.incident_id)
            .where(made_up, Event.incident_id.is_not(None))
            .distinct()
        )
    )
    db.session.execute(db.delete(Event).where(made_up))
    db.session.execute(db.delete(Incident).where(Incident.id.in_(incident_ids)))
    still_used = set(db.session.scalars(db.select(Event.server_id).distinct()))
    db.session.execute(
        db.delete(Server).where(
            Server.id.in_(demo_servers - still_used),
            Server.name.in_(["web-01", "db-01"]),
        )
    )
    db.session.execute(
        db.delete(User).where(User.username == "demo", User.role == "viewer")
    )
    db.session.commit()


def top_up():
    """Fill in the last 24 hours, or just add a fresh attack to recent data."""
    now = utcnow()
    latest = db.session.scalar(db.select(db.func.max(Event.time)))
    if latest and now - latest < timedelta(minutes=15):
        return
    _forget_old_data(now)
    servers = _servers()

    missing = 24 if latest is None else int((now - latest) / timedelta(hours=1))
    batches = ([], [])
    for hour in range(min(missing, 23), 0, -1):
        ip = f"198.51.100.{random.randint(2, 250)}"
        start = now - timedelta(hours=hour)
        random.choice(batches).extend(
            _event("failed", ip, random.choice(NAMES), start + timedelta(seconds=9 * i))
            for i in range(random.choice([1, 1, 2, 3, 6, 9]))
        )

    guesses = [
        _event("failed", "203.0.113.50", name, now - timedelta(minutes=6, seconds=-9 * i))
        for i, name in enumerate(NAMES)
    ]
    break_in = [
        _event("failed", "192.0.2.99", "deploy", now - timedelta(minutes=2, seconds=-8 * i))
        for i in range(6)
    ]
    break_in.append(_event("accepted", "192.0.2.99", "deploy", now - timedelta(minutes=1)))
    record_events(servers[1], batches[1] + guesses, alert=False)
    record_events(servers[0], batches[0] + break_in, alert=False)
