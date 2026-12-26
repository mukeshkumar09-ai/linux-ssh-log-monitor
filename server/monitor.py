"""Warns when a server stops reporting. An attacker may have stopped its agent."""

import logging
import threading
import time
from datetime import timedelta

from . import notify
from .extensions import db
from .models import Server, utcnow

log = logging.getLogger(__name__)

SILENT_AFTER = timedelta(minutes=5)
CHECK_SECONDS = 60


def start_with_first_request(app):
    """Not at import, so setup commands never start a second copy."""
    lock = threading.Lock()
    started = []

    @app.before_request
    def start():
        with lock:
            if not started:
                started.append(True)
                threading.Thread(target=_loop, args=(app,), daemon=True).start()


def _loop(app):
    # After a restart, give every agent time to report before judging it.
    time.sleep(SILENT_AFTER.total_seconds())
    while True:
        try:
            with app.app_context():
                check(app)
        except Exception:
            log.exception("Checking for silent servers failed")
        time.sleep(CHECK_SECONDS)


def check(app):
    """Send one alert for each server that has just gone silent."""
    silent = db.session.scalars(
        db.select(Server).where(
            Server.last_seen < utcnow() - SILENT_AFTER, Server.silent_since.is_(None)
        )
    ).all()
    for server in silent:
        server.silent_since = server.last_seen
    db.session.commit()
    for server in silent:
        notify.send_text(
            app,
            f"[WARNING] {server.name} stopped reporting",
            f"{server.name} last reported at {server.last_seen:%d %b %Y %H:%M:%S} UTC.\n\n"
            "It may be switched off or offline. If it should be running, check it now:\n"
            "someone who breaks in may stop the agent to hide.\n\n"
            "On the server: sudo systemctl status sentinel-agent",
        )
