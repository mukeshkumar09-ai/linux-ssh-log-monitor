"""Turns login events into incidents and decides when to send an alert."""

import threading
from collections import defaultdict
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
    """Store new events and return how many were new.

    Reads everything it needs in a few queries, then works in memory. The
    database can be far from the server, so one query per event would be slow.
    """
    if not events:
        with _lock:
            server.last_seen = utcnow()
            db.session.commit()
        return 0

    with _lock:
        known = set(
            db.session.scalars(
                db.select(Event.event_id).where(
                    Event.event_id.in_([e["event_id"] for e in events])
                )
            )
        )
        allowed = set(
            db.session.scalars(db.select(IpRule.ip).where(IpRule.action == "allow"))
        )
        ips = {e["ip"] for e in events}
        start = min(e["time"] for e in events)
        failures, incidents = defaultdict(list), defaultdict(list)
        for past in db.session.scalars(
            db.select(Event).where(
                Event.ip.in_(ips),
                Event.kind == "failed",
                Event.time > start - timedelta(hours=24),
            )
        ):
            failures[past.ip].append(past)
        for past in db.session.scalars(
            db.select(Incident).where(
                Incident.ip.in_(ips), Incident.last_seen >= start - timedelta(days=30)
            )
        ):
            incidents[past.ip].append(past)

        touched = []
        stored = 0
        for data in sorted(events, key=lambda e: e["time"]):
            if data["event_id"] in known:
                continue
            known.add(data["event_id"])
            event = Event(server_id=server.id, **data)
            db.session.add(event)
            stored += 1
            if event.kind == "failed":
                failures[event.ip].append(event)
            if event.ip not in allowed:
                incident = _update_incident(
                    event, failures[event.ip], incidents[event.ip]
                )
                if incident and incident not in touched:
                    touched.append(incident)
        server.last_seen = utcnow()
        db.session.flush()
        claimed = [i for i in touched if _claim_alert(i)]
        alerts = [alert_details(i) for i in claimed] if alert else []
        db.session.commit()

    for details in alerts:
        notify.send(current_app._get_current_object(), details)
    return stored


def _update_incident(event, failures, incidents):
    """failures and incidents are the earlier ones from the same address."""
    now = event.time
    active = [i for i in incidents if i.last_seen >= now - QUIET_PERIOD]
    incident = max(active, key=lambda i: i.last_seen, default=None)
    day = [e for e in failures if now - timedelta(hours=24) < e.time <= now]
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
        incidents.append(incident)

    event.incident = incident
    if event.kind == "failed":
        incident.failures += 1
    incident.last_seen = max(incident.last_seen, now)

    past = [
        i
        for i in incidents
        if i is not incident
        and i.level in ("HIGH", "CRITICAL")
        and i.last_seen >= now - timedelta(days=30)
    ]
    score, level, reasons = assess(
        Activity(
            recent_failures=len(recent),
            day_failures=len(day),
            usernames=frozenset(e.username for e in day),
            servers=len({e.server_id for e in day}),
            past_incidents=len(past),
            login_after_failures=event.kind == "accepted",
        )
    )
    # An incident keeps the highest risk it reached.
    if score >= incident.score:
        incident.score, incident.level, incident.reasons = score, level, reasons
        if level in ("HIGH", "CRITICAL") and _rank(level) > _rank(incident.alerted_level):
            incident.status = "open"
    return incident


def _rank(level):
    return LEVELS.index(level) if level else -1


def _claim_alert(incident):
    """True once at HIGH and once more if it becomes CRITICAL."""
    if incident.level not in ("HIGH", "CRITICAL"):
        return False
    if _rank(incident.level) <= _rank(incident.alerted_level):
        return False
    incident.alerted_level = incident.level
    return True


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
