"""API used by the agents. Every request needs the server's own key."""

import hashlib
import ipaddress
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from flask import Blueprint, Response, abort, jsonify, request

from .extensions import db
from .models import IpRule, Server, utcnow
from .service import record_events

bp = Blueprint("api", __name__, url_prefix="/api/v1")
MAX_BATCH = 500


def hash_key(key):
    # Keys are long and random, so a fast hash is enough here.
    return hashlib.sha256(key.encode()).hexdigest()


def issue_key(name):
    """Create the server, or replace its key. The key is only shown once."""
    key = secrets.token_urlsafe(32)
    server = db.session.scalar(db.select(Server).where(Server.name == name))
    if server is None:
        server = Server(name=name)
        db.session.add(server)
    server.key_hash = hash_key(key)
    db.session.commit()
    return key


def require_server():
    scheme, _, key = request.headers.get("Authorization", "").partition(" ")
    server = None
    if scheme == "Bearer" and key:
        server = db.session.scalar(
            db.select(Server).where(Server.key_hash == hash_key(key))
        )
    if server is None:
        abort(401)
    return server


def parse_event(raw):
    """Check one event. Raises ValueError, KeyError or TypeError if it is bad."""
    if raw["kind"] not in ("failed", "accepted"):
        raise ValueError("unknown kind")
    time = datetime.fromisoformat(raw["time"])
    if time.tzinfo is None:
        raise ValueError("time needs a time zone")
    time = time.astimezone(timezone.utc).replace(tzinfo=None)
    now = utcnow()
    if not now - timedelta(days=7) <= time <= now + timedelta(minutes=5):
        raise ValueError("time out of range")
    username = str(raw["username"])
    username = "".join(c for c in username if c.isprintable())[:64]
    return {
        "event_id": str(uuid.UUID(raw["event_id"])),
        "kind": raw["kind"],
        "ip": str(ipaddress.ip_address(raw["ip"])),
        "username": username or "(empty)",
        "invalid_user": raw.get("invalid_user") is True,
        "time": time,
    }


@bp.post("/events")
def ingest():
    server = require_server()
    payload = request.get_json(silent=True)
    events = payload.get("events") if isinstance(payload, dict) else None
    if not isinstance(events, list) or len(events) > MAX_BATCH:
        return jsonify(error=f"Send a list of up to {MAX_BATCH} events"), 400
    parsed, rejected = [], 0
    for raw in events:
        try:
            parsed.append(parse_event(raw))
        except (ValueError, KeyError, TypeError, AttributeError):
            rejected += 1
    return jsonify(stored=record_events(server, parsed), rejected=rejected)


@bp.get("/blocklist")
def blocklist():
    require_server()
    rules = db.session.scalars(
        db.select(IpRule.ip).where(IpRule.action == "block").order_by(IpRule.ip)
    )
    return Response("".join(f"{ip}\n" for ip in rules), mimetype="text/plain")


@bp.get("/health")
def health():
    db.session.execute(db.text("SELECT 1"))
    return jsonify(status="ok")
