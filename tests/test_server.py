from datetime import datetime, timedelta, timezone

import sqlite3

import pytest
from sqlalchemy import event

import server as server_module
from server import create_app, notify
from server import demo as demo_module
from server import monitor
from server.config import database_url
from server.extensions import db
from server.models import Event, Incident, IpRule, Server, User, utcnow


def incidents():
    return db.session.scalars(db.select(Incident).order_by(Incident.id)).all()


def test_one_alert_per_attack(report, alerts):
    report(*["deploy"] * 4)
    assert alerts == []
    report("deploy")
    assert [a["level"] for a in alerts] == ["HIGH"]
    report(*["deploy"] * 10)
    assert len(alerts) == 1


def test_second_alert_when_attacker_gets_in(report, alerts):
    report(*["deploy"] * 5)
    report("deploy", kind="accepted")
    assert [a["level"] for a in alerts] == ["HIGH", "CRITICAL"]


def test_normal_login_is_not_an_incident(report, alerts):
    report("deploy", kind="accepted")
    assert incidents() == []


def test_typo_then_login_stays_low(report, alerts):
    report("deploy")
    report("deploy", kind="accepted")
    assert incidents()[0].level == "LOW"
    assert alerts == []


def test_old_failures_do_not_count(report, alerts):
    report(*["deploy"] * 4, minutes_ago=30)
    report("deploy")
    assert alerts == []
    assert len(incidents()) == 1


def test_new_incident_after_a_quiet_hour(report, alerts):
    report(*["deploy"] * 5, minutes_ago=90)
    report("deploy")
    assert len(incidents()) == 2


def test_attack_across_servers_is_one_incident(report, alerts):
    report("a", "b", "c", server="web-01")
    report("a", "b", "c", server="web-02")
    assert len(incidents()) == 1
    assert alerts[-1]["servers"] == ["web-01", "web-02"]


def test_retried_events_are_stored_once(client, report, alerts):
    events, _ = report("deploy")
    response = client.post(
        "/api/v1/events",
        json={"events": events},
        headers={"Authorization": "Bearer key-web-01"},
    )
    assert response.json["stored"] == 0
    assert db.session.scalar(db.select(db.func.count(Event.id))) == 1


@pytest.mark.parametrize("header", [None, "Bearer wrong", "Basic key-web-01"])
def test_api_needs_a_valid_key(client, header):
    headers = {"Authorization": header} if header else {}
    assert client.post("/api/v1/events", json={}, headers=headers).status_code == 401
    assert client.get("/api/v1/blocklist", headers=headers).status_code == 401


def test_bad_events_are_rejected(client):
    bad = [None, {}, {"kind": "failed", "ip": "x"}, "text"]
    response = client.post(
        "/api/v1/events",
        json={"events": bad},
        headers={"Authorization": "Bearer key-web-01"},
    )
    assert response.json == {"stored": 0, "rejected": 4}


@pytest.mark.parametrize("path", ["/dashboard", "/data", "/incidents/1", "/export.csv", "/settings"])
def test_pages_need_a_login(client, path):
    response = client.get(path)
    assert response.status_code == 302
    assert "/login" in response.location


def test_login_is_rate_limited(client):
    wrong = {"username": "mukesh", "password": "wrong"}
    codes = [client.post("/login", data=wrong).status_code for _ in range(6)]
    assert codes == [401] * 5 + [429]


def test_forms_need_a_csrf_token(app, admin):
    app.config["WTF_CSRF_ENABLED"] = True
    assert admin.post("/logout").status_code == 400


def test_short_secret_key_is_refused():
    with pytest.raises(RuntimeError):
        create_app({"SECRET_KEY": "short"})


def test_dashboard_data_and_search(admin, report, alerts):
    report("root", "oracle", "test", "root", "root")
    data = admin.get("/data").json
    assert data["failed"] == 5
    assert data["attackers"] == 1
    assert data["high"] == 1
    assert data["hours"][-1] == 5
    assert data["accounts"][0] == {"username": "root", "attempts": 3, "ips": 1}
    assert len(admin.get("/data?q=oracle").json["incidents"]) == 1
    assert admin.get("/data?q=nobody").json["incidents"] == []


def test_block_and_trust(admin, report, alerts):
    report(*["deploy"] * 5)
    admin.post("/incidents/1/block")
    headers = {"Authorization": "Bearer key-web-01"}
    assert admin.get("/api/v1/blocklist", headers=headers).text == "203.0.113.5\n"
    admin.post("/incidents/1/allow")
    assert admin.get("/api/v1/blocklist", headers=headers).text == ""
    report("deploy", "deploy")
    assert incidents()[0].failures == 5


def test_hostile_usernames_are_harmless(admin, report, alerts):
    report("<script>alert(1)</script>", ip="203.0.113.5")
    report("=HYPERLINK(1)", ip="203.0.113.6")
    assert "<script>alert" not in admin.get("/incidents/1").text
    assert ",'=HYPERLINK(1)," in admin.get("/export.csv").text


def test_email_has_the_attacker_details(app):
    now = datetime.now(timezone.utc)
    text = notify.format_text(
        app.config,
        {
            "id": 7, "ip": "203.0.113.5", "location": "Unknown", "level": "HIGH",
            "score": 75, "reasons": ["5 failed logins in 10 minutes"], "failures": 5,
            "usernames": ["admin", "root"], "servers": ["web-01"],
            "first_seen": now, "last_seen": now,
            "blocked": False, "blocked_until": None,
        },
    )
    for expected in ("203.0.113.5", "admin, root", "web-01", "HIGH", "/incidents/7"):
        assert expected in text


def test_demo_visitors_can_look_but_not_change(app, client, alerts):
    assert client.post("/demo").status_code == 404
    app.config["DEMO_MODE"] = True
    assert client.post("/demo").status_code == 302
    assert client.get("/data").json["high"] >= 2
    assert client.get("/incidents/1").status_code == 200
    assert client.post("/incidents/1/block").status_code == 403
    assert client.get("/settings").status_code == 403
    assert client.post("/settings/servers", data={"name": "x"}).status_code == 403
    assert alerts == []


def test_add_server_from_settings(admin):
    page = admin.post("/settings/servers", data={"name": "web-03"}).text
    key = page.split('class="key">')[1].split("<")[0]
    headers = {"Authorization": f"Bearer {key}"}
    assert admin.get("/api/v1/blocklist", headers=headers).status_code == 200
    assert key not in admin.get("/settings").text


def test_change_password(admin):
    form = {"current": "wrong", "new": "a much longer password"}
    admin.post("/settings/password", data=form)
    admin.post("/logout")
    login = {"username": "mukesh", "password": form["new"]}
    assert admin.post("/login", data=login).status_code == 401


def test_pages_are_never_cached(client):
    assert client.get("/login").headers["Cache-Control"] == "no-store"


def test_new_password_works(admin):
    form = {"current": "correct horse battery", "new": "a much longer password"}
    admin.post("/settings/password", data=form)
    admin.post("/logout")
    login = {"username": "mukesh", "password": form["new"]}
    assert admin.post("/login", data=login).status_code == 302


def test_home_page_is_public(client):
    assert b"SSH Sentinel" in client.get("/").data
    assert client.get("/site.css").status_code == 200


def test_first_admin_comes_from_settings_once(tmp_path):
    settings = {
        "SECRET_KEY": "t" * 32,
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path}/first.db",
        "WTF_CSRF_ENABLED": False,
        "SESSION_COOKIE_SECURE": False,
        "ADMIN_USERNAME": "owner",
        "ADMIN_PASSWORD": "the first password",
    }
    create_app(settings)
    second = create_app({**settings, "ADMIN_PASSWORD": "a different password"})
    login = {"username": "owner", "password": "the first password"}
    assert second.test_client().post("/login", data=login).status_code == 302


def test_email_over_https(app, monkeypatch):
    posts = []
    monkeypatch.setattr(notify, "_post", lambda *args: posts.append(args))
    config = dict(app.config, RESEND_API_KEY="key", ALERT_TO="me@example.com")
    notify.send_test(config)
    url, body, headers = posts[0]
    assert url == "https://api.resend.com/emails"
    assert body["to"] == ["me@example.com"]
    assert headers == {"Authorization": "Bearer key"}


def test_demo_attack_shows_the_alert(app, client, alerts):
    app.config["DEMO_MODE"] = True
    client.post("/demo")
    response = client.post("/demo/attack")
    page = client.get(response.location).text
    assert "Risk level:" in page and "CRITICAL" in page
    assert alerts == []


def test_simulation_is_off_outside_the_demo(admin):
    assert admin.post("/demo/attack").status_code == 404


def test_error_pages(client, admin):
    assert "Page not found" in admin.get("/incidents/999").text
    assert client.get("/api/v1/nothing").status_code == 404


def test_other_database_users_see_nothing(app, report, alerts):
    if db.engine.dialect.name != "postgresql":
        pytest.skip("PostgreSQL only")
    server_module._lock_tables()
    report("root")
    db.session.execute(db.text("DROP ROLE IF EXISTS sentinel_outsider"))
    db.session.execute(db.text("CREATE ROLE sentinel_outsider"))
    db.session.execute(db.text("GRANT SELECT ON sentinel_events TO sentinel_outsider"))
    db.session.execute(db.text("SET LOCAL ROLE sentinel_outsider"))
    seen = db.session.execute(db.text("SELECT count(*) FROM sentinel_events")).scalar()
    db.session.rollback()
    assert seen == 0


def test_database_password_can_be_separate():
    url = "postgresql://postgres.ref:[YOUR-DATABASE-PASSWORD]@host:5432/postgres"
    assert database_url(url, "p@ss/word") == (
        "postgresql+psycopg://postgres.ref:p%40ss%2Fword@host:5432/postgres"
    )


def test_demo_needs_few_queries(app, client):
    if db.engine.dialect.name != "postgresql":
        pytest.skip("Only PostgreSQL inserts rows in batches")
    app.config["DEMO_MODE"] = True
    queries = []
    event.listen(db.engine, "before_cursor_execute", lambda *args: queries.append(1))
    client.post("/demo")
    assert len(queries) < 40


def test_leaving_demo_mode_removes_only_made_up_data(app, client, report, alerts):
    app.config["DEMO_MODE"] = True
    client.post("/demo")
    report("root", ip="8.8.8.8", server="web-02")
    demo_module.remove_all()
    assert [i.ip for i in incidents()] == ["8.8.8.8"]
    names = set(db.session.scalars(db.select(User.username)))
    assert names == {"mukesh"}
    assert "web-02" in set(db.session.scalars(db.select(Server.name)))


def blocklist(client):
    headers = {"Authorization": "Bearer key-web-01"}
    return client.get("/api/v1/blocklist", headers=headers).text.split()


def test_attackers_are_blocked_for_a_day(client, report, alerts):
    report(*["deploy"] * 4)
    assert blocklist(client) == []
    report("deploy")
    assert blocklist(client) == ["203.0.113.5"]
    assert alerts[0]["blocked"]
    rule = db.session.scalar(db.select(IpRule))
    assert timedelta(hours=23) < rule.expires - utcnow() <= timedelta(hours=24)
    rule.expires = utcnow() - timedelta(seconds=1)
    db.session.commit()
    assert blocklist(client) == []


def test_known_addresses_are_not_blocked_automatically(client, report, alerts):
    report("deploy", kind="accepted", minutes_ago=60)
    report(*["deploy"] * 6)
    assert len(alerts) == 1 and not alerts[0]["blocked"]
    assert blocklist(client) == []


def test_a_break_in_is_blocked(client, report, alerts):
    report(*["deploy"] * 6)
    report("deploy", kind="accepted")
    assert blocklist(client) == ["203.0.113.5"]


def test_automatic_blocking_can_be_turned_off(app, client, report, alerts):
    app.config["AUTO_BLOCK_HOURS"] = 0
    report(*["deploy"] * 6)
    assert blocklist(client) == []


def test_silent_server_is_reported_once(app, report, alerts, messages):
    report("deploy")
    monitor.check(app)
    assert messages == []
    server = db.session.scalar(db.select(Server).where(Server.name == "web-01"))
    server.last_seen = utcnow() - timedelta(minutes=6)
    db.session.commit()
    monitor.check(app)
    monitor.check(app)
    assert messages == ["[WARNING] web-01 stopped reporting"]
    report("deploy")
    assert messages[1:] == ["web-01 is reporting again"]


def test_old_tables_get_new_columns(tmp_path):
    path = tmp_path / "old.db"
    with sqlite3.connect(path) as old:
        old.execute(
            "CREATE TABLE sentinel_ip_rules (id INTEGER PRIMARY KEY, ip VARCHAR(45),"
            " action VARCHAR(10), created DATETIME)"
        )
        old.execute("INSERT INTO sentinel_ip_rules (ip, action) VALUES ('8.8.8.8', 'block')")
    upgraded = create_app(
        {"SECRET_KEY": "t" * 32, "TESTING": True,
         "SQLALCHEMY_DATABASE_URI": f"sqlite:///{path}"}
    )
    with upgraded.app_context():
        assert db.session.scalar(db.select(IpRule)).expires is None
