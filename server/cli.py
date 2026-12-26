"""Setup commands, run with: flask --app server <command>"""

import click
from werkzeug.security import generate_password_hash

from .extensions import db


def register_commands(app):
    @app.cli.command("create-admin")
    @click.argument("username")
    @click.password_option(help="At least 12 characters.")
    def create_admin(username, password):
        """Create a dashboard login, or change its password."""
        from .models import User

        if len(password) < 12:
            raise click.ClickException("Use a password of at least 12 characters.")
        user = db.session.scalar(db.select(User).where(User.username == username))
        if user is None:
            user = User(username=username)
            db.session.add(user)
        user.role = "admin"
        user.password_hash = generate_password_hash(password)
        db.session.commit()
        click.echo(f"Login ready for {username}")

    @app.cli.command("add-server")
    @click.argument("name")
    def add_server(name):
        """Register a server and print its key. Running it again replaces the key."""
        from .api import issue_key

        click.echo(issue_key(name))

    @app.cli.command("purge")
    @click.option("--days", default=90, type=click.IntRange(min=1))
    def purge(days):
        """Delete login events and incidents older than this many days."""
        from datetime import timedelta

        from .models import Event, Incident, utcnow

        cutoff = utcnow() - timedelta(days=days)
        old = db.select(Incident.id).where(Incident.last_seen < cutoff)
        db.session.execute(db.delete(Event).where(Event.incident_id.in_(old)))
        db.session.execute(
            db.delete(Event).where(Event.incident_id.is_(None), Event.time < cutoff)
        )
        removed = db.session.execute(
            db.delete(Incident).where(Incident.last_seen < cutoff)
        ).rowcount
        db.session.commit()
        click.echo(f"Removed {removed} old incidents")
