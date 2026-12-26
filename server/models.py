from datetime import datetime, timezone

from flask_login import UserMixin

from .extensions import db


def utcnow():
    """Current UTC time without tzinfo, so SQLite and PostgreSQL behave alike."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(UserMixin, db.Model):
    __tablename__ = "sentinel_users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(10), default="admin", nullable=False)  # or viewer

    @property
    def is_admin(self):
        return self.role == "admin"


class Server(db.Model):
    """A monitored machine. Its API key is stored only as a hash."""

    __tablename__ = "sentinel_servers"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80), unique=True, nullable=False)
    key_hash = db.Column(db.String(64), unique=True, nullable=False)
    last_seen = db.Column(db.DateTime)
    silent_since = db.Column(db.DateTime)  # set once its silence was reported


class Incident(db.Model):
    """One attack: all the activity from one IP until it goes quiet."""

    __tablename__ = "sentinel_incidents"

    id = db.Column(db.Integer, primary_key=True)
    ip = db.Column(db.String(45), index=True, nullable=False)
    location = db.Column(db.String(160), default="", nullable=False)
    first_seen = db.Column(db.DateTime, nullable=False)
    last_seen = db.Column(db.DateTime, index=True, nullable=False)
    failures = db.Column(db.Integer, default=0, nullable=False)
    score = db.Column(db.Integer, default=0, nullable=False)
    level = db.Column(db.String(10), default="LOW", nullable=False)
    reasons = db.Column(db.JSON, default=list, nullable=False)
    status = db.Column(db.String(10), default="open", nullable=False)
    alerted_level = db.Column(db.String(10), default="", nullable=False)


class Event(db.Model):
    """One login attempt."""

    __tablename__ = "sentinel_events"

    id = db.Column(db.Integer, primary_key=True)
    event_id = db.Column(db.String(36), unique=True, nullable=False)
    server_id = db.Column(
        db.Integer, db.ForeignKey("sentinel_servers.id"), nullable=False
    )
    incident_id = db.Column(
        db.Integer, db.ForeignKey("sentinel_incidents.id"), index=True
    )
    kind = db.Column(db.String(10), nullable=False)  # failed or accepted
    ip = db.Column(db.String(45), index=True, nullable=False)
    username = db.Column(db.String(64), index=True, nullable=False)
    invalid_user = db.Column(db.Boolean, default=False, nullable=False)
    time = db.Column(db.DateTime, index=True, nullable=False)

    server = db.relationship(Server)
    incident = db.relationship(Incident)


class IpRule(db.Model):
    """An address that an admin has allowed or blocked."""

    __tablename__ = "sentinel_ip_rules"

    id = db.Column(db.Integer, primary_key=True)
    ip = db.Column(db.String(45), unique=True, nullable=False)
    action = db.Column(db.String(10), nullable=False)  # allow or block
    created = db.Column(db.DateTime, default=utcnow, nullable=False)
    expires = db.Column(db.DateTime)  # empty means until an admin removes it


def active_rules(action=None):
    """Rules that still apply."""
    query = db.select(IpRule).where(
        IpRule.expires.is_(None) | (IpRule.expires > utcnow())
    )
    if action:
        query = query.where(IpRule.action == action)
    return db.session.scalars(query.order_by(IpRule.ip)).all()


def add_missing_columns():
    """Bring tables made by an earlier version up to date."""
    inspector = db.inspect(db.engine)
    for table in db.metadata.sorted_tables:
        existing = {column["name"] for column in inspector.get_columns(table.name)}
        for column in table.columns:
            if column.name not in existing:
                kind = column.type.compile(db.engine.dialect)
                db.session.execute(
                    db.text(f'ALTER TABLE "{table.name}" ADD COLUMN {column.name} {kind}')
                )
    db.session.commit()
