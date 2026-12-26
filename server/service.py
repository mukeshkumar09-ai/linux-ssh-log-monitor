"""Turns login events into incidents and decides when to send an alert."""

import threading
from datetime import timedelta

from flask import current_app

from . import notify
from .extensions import db
from .geo import locate
from .models import Event, Incident, IpRule, utcnow
from .risk import HIGH_FAILURES, LEVELS, WINDOW_MINUTES, Activity, assess

QUIET_PERIOD = timedelta(hours=1)

# The server runs as one process, so this keeps two agents reporting the same
# IP at once from opening two incidents.
_lock = threading.Lock()


def record_events(server, events, alert=True):
    """Store new events and return how many were new."""
    with _lock:
        ids = [e["event_id"] for e in events]
        known = set(
            db.session.scalars(
                db.select(Event.event_id).where(Event.event_id.in_(ids))
            )
        )
        allowed = set(
            db.session.scalars(db.select(IpRule.ip).where(IpRule.action == "allow"))
        )
        touched = {}
        stored = 0
        for data in sorted(events, key=lambda e: e["time"]):
            if data["event_id"] in known:
                continue
            known.add(data["event_id"])
            event = Event(server_id=server.id, **data)
            db.session.add(event)
            db.session.flush()
            stored += 1
            if event.ip not in allowed:
                incident = _update_incident(event)
                if incident:
                    touched[incident.id] = incident
        server.last_seen = utcnow()
        alerts = [_claim_alert(i) for i in touched.values()]
        db.session.commit()

    if alert:
        for details in filter(None, alerts):
            notify.send(current_app._get_current_object(), details)
    return stored


def _failures(ip, since, until):
    return (
        db.select(Event)
        .where(
            Event.ip == ip,
            Event.kind == "failed",
            Event.time > since,
            Event.time <= until,
        )
    )


def _update_incident(event):
    now = event.time
    incident = db.session.scalar(
        db.select(Incident)
        .where(Incident.ip == event.ip, Incident.last_seen >= now - QUIET_PERIOD)
        .order_by(Incident.last_seen.desc())
        .limit(1)
    )

    day = db.session.scalars(
        _failures(event.ip, now - timedelta(hours=24), now)
    ).all()
    recent = [e for e in day if e.time > now - timedelta(minutes=WINDOW_MINUTES)]

    if event.kind == "accepted":
        # A normal login, or one typo first, is not an incident.
        if len(recent) < HIGH_FAILURES or incident is None:
            return None

    if incident is None:
        incident = Incident(
            ip=event.ip,
            location=locate(event.ip),
            first_seen=now,
            last_seen=now,
            failures=0,
            score=0,
            level="LOW",
            reasons=[],
            status="open",
            alerted_level="",
        )
        db.session.add(incident)
        db.session.flush()

    event.incident_id = incident.id
    if event.kind == "failed":
        incident.failures += 1
    incident.last_seen = max(incident.last_seen, now)

    past = db.session.scalar(
        db.select(db.func.count(Incident.id)).where(
            Incident.ip == event.ip,
            Incident.id != incident.id,
            Incident.level.in_(["HIGH", "CRITICAL"]),
            Incident.last_seen >= now - timedelta(days=30),
        )
    )
    score, level, reasons = assess(
        Activity(
            recent_failures=len(recent),
            day_failures=len(day),
            usernames=frozenset(e.username for e in day),
            servers=len({e.server_id for e in day}),
            past_incidents=past,
            login_after_failures=event.kind == "accepted",
        )
    )
    # An incident keeps the highest risk it reached.
    if score >= incident.score:
        incident.score, incident.level, incident.reasons = score, level, reasons
        if LEVELS.index(level) >= LEVELS.index("HIGH"):
            if LEVELS.index(level) > _rank(incident.alerted_level):
                incident.status = "open"
    return incident


def _rank(level):
    return LEVELS.index(level) if level else -1


def _claim_alert(incident):
    """Alert once at HIGH and once more if it becomes CRITICAL."""
    if incident.level not in ("HIGH", "CRITICAL"):
        return None
    if _rank(incident.level) <= _rank(incident.alerted_level):
        return None
    incident.alerted_level = incident.level
    return alert_details(incident)


def alert_details(incident):
    events = db.session.scalars(
        db.select(Event).where(Event.incident_id == incident.id).order_by(Event.time)
    ).all()
    return {
        "id": incident.id,
        "ip": incident.ip,
        "location": incident.location or "Unknown",
        "level": incident.level,
        "score": incident.score,
        "reasons": list(incident.reasons),
        "failures": incident.failures,
        "usernames": sorted({e.username for e in events}),
        "servers": sorted({e.server.name for e in events}),
        "first_seen": incident.first_seen,
        "last_seen": incident.last_seen,
    }
