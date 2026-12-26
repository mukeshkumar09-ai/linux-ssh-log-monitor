"""Settings come from environment variables. Nothing secret lives in the code."""

import os
from urllib.parse import quote


def database_url(url, password=""):
    """Pick the psycopg 3 driver, whatever form the host's URL takes.

    Supabase shows its address with [YOUR-DATABASE-PASSWORD] in it. The real password can
    be set on its own, and any symbols in it are made safe here.
    """
    url = url.strip()
    for placeholder in ("[YOUR-DATABASE-PASSWORD]", "[YOUR-PASSWORD]"):
        url = url.replace(placeholder, quote(password, safe=""))
    for prefix in ("postgres://", "postgresql://"):
        if url.startswith(prefix):
            return "postgresql+psycopg://" + url[len(prefix):]
    return url


def load_config(overrides=None):
    env = os.environ
    config = {
        "SECRET_KEY": env.get("SECRET_KEY", ""),
        "SQLALCHEMY_DATABASE_URI": database_url(
            env.get("DATABASE_URL") or "sqlite:///sentinel.db",
            env.get("DATABASE_PASSWORD", ""),
        ),
        "SQLALCHEMY_ENGINE_OPTIONS": {"pool_pre_ping": True},
        "MAX_CONTENT_LENGTH": 1024 * 1024,
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
        "SESSION_COOKIE_SECURE": env.get("COOKIE_SECURE", "1") == "1",
        # Creates this login at startup if it does not exist yet
        "ADMIN_USERNAME": env.get("ADMIN_USERNAME", "").strip(),
        "ADMIN_PASSWORD": env.get("ADMIN_PASSWORD", "").strip(),
        # Email alerts over HTTPS, for hosts that block mail ports
        "RESEND_API_KEY": env.get("RESEND_API_KEY", ""),
        # Email alerts over SMTP
        "SMTP_HOST": env.get("SMTP_HOST", ""),
        "SMTP_PORT": int(env.get("SMTP_PORT", "587")),
        "SMTP_USER": env.get("SMTP_USER", ""),
        "SMTP_PASSWORD": env.get("SMTP_PASSWORD", ""),
        "SMTP_TLS": env.get("SMTP_TLS", "1") == "1",
        "ALERT_FROM": env.get("ALERT_FROM") or env.get("SMTP_USER", ""),
        "ALERT_TO": env.get("ALERT_TO", ""),
        # Attackers at HIGH or above join the blocklist for this long. 0 turns it off.
        "AUTO_BLOCK_HOURS": int(env.get("AUTO_BLOCK_HOURS") or "24"),
        # Slack-compatible webhook, optional
        "WEBHOOK_URL": env.get("WEBHOOK_URL", ""),
        # MaxMind GeoLite2 City database file, optional
        "GEOIP_DB": env.get("GEOIP_DB", ""),
        # 1 when a reverse proxy such as Nginx or Render sits in front
        "TRUST_PROXY": env.get("TRUST_PROXY", "0") == "1",
        # Shows a read-only demo with made-up data. Never set it on a real server.
        "DEMO_MODE": env.get("DEMO_MODE", "0") == "1",
        "PUBLIC_URL": (
            env.get("PUBLIC_URL")
            or env.get("RENDER_EXTERNAL_URL")
            or "http://localhost:8000"
        ).rstrip("/"),
    }
    config.update(overrides or {})
    if len(config["SECRET_KEY"]) < 32:
        raise RuntimeError(
            "Set SECRET_KEY to a random value of at least 32 characters. "
            'Create one with: python -c "import secrets; print(secrets.token_hex(32))"'
        )
    return config
