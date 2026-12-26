"""Dashboard pages. Everything except the login page needs a login."""

import csv
import io
import time
from collections import defaultdict
from datetime import timedelta
from functools import wraps
from pathlib import Path

from flask import (
    Blueprint, Response, abort, current_app, flash, jsonify, redirect, render_template,
    request, send_from_directory, url_for,
)
from flask_login import current_user, login_required, login_user, logout_user
from werkzeug.security import check_password_hash, generate_password_hash

from . import demo, notify
from .api import issue_key
from .extensions import db
from .models import Event, Incident, IpRule, Server, User, active_rules, utcnow
from .service import alert_details

bp = Blueprint("web", __name__)
SITE = Path(__file__).resolve().parent.parent / "site"

def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if not current_user.is_admin:
            abort(403)
        return view(*args, **kwargs)

    return wrapped


LOGIN_LIMIT, LOGIN_WINDOW = 5, 300
_login_failures = defaultdict(list)
_simulations = []
_DUMMY_HASH = generate_password_hash("not a real password")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("web.index"))
    if request.method == "POST":
        username = request.form.get("username", "")[:80]
        # Behind a proxy many people share an address, so limit per account too.
        now, address = time.monotonic(), (request.remote_addr, username)
        recent = [t for t in _login_failures[address] if now - t < LOGIN_WINDOW]
        _login_failures[address] = recent
        if len(recent) >= LOGIN_LIMIT:
            flash("Too many attempts. Wait 5 minutes and try again.")
            return render_template("login.html"), 429
        user = db.session.scalar(
            db.select(User).where(User.username == username)
        )
        # Check a hash either way, so timing does not reveal which users exist.
        stored = user.password_hash if user else _DUMMY_HASH
        if check_password_hash(stored, request.form.get("password", "")) and user:
            _login_failures.pop(address, None)
            login_user(user)
            return redirect(url_for("web.index"))
        recent.append(now)
        flash("Wrong username or password.")
        return render_template("login.html"), 401
    return render_template("login.html")


@bp.post("/demo")
def start_demo():
    if not current_app.config["DEMO_MODE"]:
        abort(404)
    demo.top_up()
    login_user(demo.viewer())
    return redirect(url_for("web.index"))


@bp.post("/demo/attack")
@login_required
def simulate_attack():
    if not current_app.config["DEMO_MODE"]:
        abort(404)
    now = time.monotonic()
    _simulations[:] = [t for t in _simulations if now - t < 600]
    if len(_simulations) >= 30:
        abort(429)
    _simulations.append(now)
    return redirect(url_for("web.incident", incident_id=demo.simulate().id))


@bp.post("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("web.login"))


@bp.get("/")
def home():
    return send_from_directory(SITE, "index.html")


@bp.get("/<any('site.css', 'dashboard.png'):name>")
def site_file(name):
    return send_from_directory(SITE, name)


@bp.get("/dashboard")
@login_required
def index():
    return render_template("index.html")


@bp.get("/settings")
@admin_required
def settings():
    servers = db.session.scalars(db.select(Server).order_by(Server.name)).all()
    return render_template(
        "settings.html",
        servers=servers,
        email_ready=notify.email_ready(current_app.config),
    )


@bp.post("/settings/password")
@admin_required
def change_password():
    new = request.form.get("new", "")
    if not check_password_hash(
        current_user.password_hash, request.form.get("current", "")
    ):
        flash("The current password is wrong. Nothing changed.")
    elif len(new) < 12:
        flash("Use a new password of at least 12 characters.")
    else:
        current_user.password_hash = generate_password_hash(new)
        db.session.commit()
        flash("Password changed.")
    return redirect(url_for("web.settings"))


@bp.post("/settings/servers")
@admin_required
def add_server():
    name = request.form.get("name", "").strip()
    if not name or len(name) > 80 or not name.isprintable():
        flash("Enter a server name of up to 80 characters.")
        return redirect(url_for("web.settings"))
    # Shown in this response only, never stored or put in the session.
    key = issue_key(name)
    servers = db.session.scalars(db.select(Server).order_by(Server.name)).all()
    return render_template(
        "settings.html",
        servers=servers,
        email_ready=notify.email_ready(current_app.config),
        new_key=key,
        new_name=name,
    )


@bp.post("/settings/test-email")
@admin_required
def test_email():
    config = current_app.config
    if not notify.email_ready(config):
        flash("Email is not set up. Add ALERT_TO, and RESEND_API_KEY or SMTP_HOST.")
        return redirect(url_for("web.settings"))
    try:
        notify.send_test(config)
        flash(f"Test email sent to {config['ALERT_TO']}.")
    except Exception:
        current_app.logger.exception("Test email failed")
        flash("The test email failed. The server log has the reason.")
    return redirect(url_for("web.settings"))


def incident_query():
    query = db.select(Incident)
    level, status = request.args.get("level"), request.args.get("status")
    if level:
        query = query.where(Incident.level == level)
    if status:
        query = query.where(Incident.status == status)
    search = request.args.get("q", "").strip()
    if search:
        by_name = db.select(Event.incident_id).where(
            Event.username.contains(search, autoescape=True),
            Event.incident_id.is_not(None),
        )
        query = query.where(
            Incident.ip.contains(search, autoescape=True) | Incident.id.in_(by_name)
        )
    return query.order_by(Incident.last_seen.desc())


@bp.get("/data")
@login_required
def data():
    """Everything the dashboard shows. The page asks for it every 5 seconds."""
    now = utcnow()
    since = now - timedelta(hours=24)
    failed = (Event.kind == "failed") & (Event.time >= since)

    hours = [0] * 24
    for (event_time,) in db.session.execute(db.select(Event.time).where(failed)):
        age = int((now - event_time).total_seconds() // 3600)
        hours[23 - min(max(age, 0), 23)] += 1

    accounts = db.session.execute(
        db.select(
            Event.username,
            db.func.count().label("attempts"),
            db.func.count(db.distinct(Event.ip)).label("ips"),
        )
        .where(failed)
        .group_by(Event.username)
        .order_by(db.desc("attempts"))
        .limit(6)
    )
    incidents = db.session.scalars(incident_query().limit(50)).all()
    names = defaultdict(set)
    if incidents:
        for incident_id, username in db.session.execute(
            db.select(Event.incident_id, Event.username)
            .where(Event.incident_id.in_([i.id for i in incidents]))
            .distinct()
        ):
            names[incident_id].add(username)
    rules = {rule.ip: rule.action for rule in active_rules()}

    def count(*conditions):
        return db.session.scalar(
            db.select(db.func.count(Incident.id)).where(*conditions)
        )

    return jsonify(
        failed=sum(hours),
        attackers=db.session.scalar(
            db.select(db.func.count(db.distinct(Event.ip))).where(failed)
        ),
        high=count(Incident.level.in_(["HIGH", "CRITICAL"]), Incident.status == "open"),
        hours=hours,
        accounts=[
            {"username": a.username, "attempts": a.attempts, "ips": a.ips}
            for a in accounts
        ],
        servers=[
            {
                "name": s.name,
                "last_seen": s.last_seen.isoformat() + "Z" if s.last_seen else None,
                "online": bool(
                    s.last_seen and now - s.last_seen < timedelta(minutes=3)
                ),
            }
            for s in db.session.scalars(db.select(Server).order_by(Server.name))
        ],
        incidents=[
            {
                "id": i.id,
                "ip": i.ip,
                "location": i.location,
                "level": i.level,
                "score": i.score,
                "failures": i.failures,
                "usernames": sorted(names[i.id]),
                "last_seen": i.last_seen.isoformat() + "Z",
                "status": i.status,
                "rule": rules.get(i.ip),
            }
            for i in incidents
        ],
    )


@bp.get("/incidents/<int:incident_id>")
@login_required
def incident(incident_id):
    item = db.get_or_404(Incident, incident_id)
    events = db.session.scalars(
        db.select(Event)
        .where(Event.incident_id == item.id)
        .order_by(Event.time.desc(), Event.id.desc())
        .limit(200)
    ).all()
    rule = next((r for r in active_rules() if r.ip == item.ip), None)
    details = alert_details(item)
    email = None
    if item.level in ("HIGH", "CRITICAL"):
        email = notify.format_text(current_app.config, details)
    return render_template(
        "incident.html",
        incident=item,
        details=details,
        email=email,
        events=events,
        rule=rule.action if rule else None,
        rule_expires=rule.expires if rule else None,
    )


@bp.post("/incidents/<int:incident_id>/<action>")
@admin_required
def act(incident_id, action):
    item = db.get_or_404(Incident, incident_id)
    if action in ("resolve", "reopen"):
        item.status = "resolved" if action == "resolve" else "open"
    elif action in ("allow", "block", "clear"):
        rule = db.session.scalar(db.select(IpRule).where(IpRule.ip == item.ip))
        if action == "clear":
            if rule:
                db.session.delete(rule)
        elif rule:
            rule.action, rule.expires = action, None
        else:
            db.session.add(IpRule(ip=item.ip, action=action))
    else:
        abort(404)
    db.session.commit()
    return redirect(url_for("web.incident", incident_id=item.id))


def csv_safe(value):
    """Stop attacker-chosen usernames from running as spreadsheet formulas."""
    text = str(value)
    return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


@bp.get("/export.csv")
@login_required
def export():
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        ["id", "ip", "location", "level", "score", "failed_logins", "usernames",
         "servers", "first_seen_utc", "last_seen_utc", "status"]
    )
    for item in db.session.scalars(incident_query().limit(5000)):
        d = alert_details(item)
        writer.writerow(
            csv_safe(v)
            for v in [
                item.id, item.ip, item.location, item.level, item.score,
                item.failures, " ".join(d["usernames"]), " ".join(d["servers"]),
                item.first_seen, item.last_seen, item.status,
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=incidents.csv"},
    )


ERRORS = {
    400: ("That form has expired", "Go back, reload the page and try again."),
    403: ("You can't open this page", "Your account can look around but not change anything."),
    404: ("Page not found", "The address may be wrong, or the incident may have been removed."),
    429: ("Too many attempts", "Wait a few minutes and try again."),
    500: ("Something went wrong", "The problem has been logged. Try again in a moment."),
}


def error_page(error):
    code = getattr(error, "code", 500)
    if request.path.startswith("/api/"):
        return jsonify(error=ERRORS[code][0] if code != 401 else "Invalid key"), code
    title, text = ERRORS[code]
    return render_template("error.html", title=title, text=text), code
