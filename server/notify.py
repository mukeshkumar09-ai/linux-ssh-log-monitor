"""Sends alerts by email and, if set, to a Slack-compatible webhook."""

import json
import logging
import smtplib
import threading
import urllib.request
from email.message import EmailMessage

log = logging.getLogger(__name__)


def send(app, alert):
    """Send in the background, so a slow mail server never delays the agents."""
    config = dict(app.config)
    thread = threading.Thread(target=deliver, args=(config, alert), daemon=True)
    thread.start()
    return thread


def send_text(app, subject, text):
    """Send a plain message to every channel, also in the background."""
    config = dict(app.config)

    def run():
        try:
            if email_ready(config):
                _mail(config, subject, text)
            if config["WEBHOOK_URL"]:
                _post(config["WEBHOOK_URL"], {"text": f"{subject}\n{text}"})
        except Exception:
            log.exception("Sending %r failed", subject)

    threading.Thread(target=run, daemon=True).start()


def deliver(config, alert):
    for channel in (send_email, send_webhook):
        try:
            channel(config, alert)
        except Exception:
            log.exception("%s failed for incident %s", channel.__name__, alert["id"])


def format_text(config, alert):
    lines = [
        f"Risk level:       {alert['level']} ({alert['score']}/100)",
        f"IP address:       {alert['ip']}",
        f"Location:         {alert['location']} (approximate)",
        f"Usernames tried:  {', '.join(alert['usernames'])}",
        f"Failed logins:    {alert['failures']}",
        f"Servers:          {', '.join(alert['servers'])}",
        f"First seen:       {alert['first_seen']:%d %b %Y %H:%M:%S} UTC",
        f"Last seen:        {alert['last_seen']:%d %b %Y %H:%M:%S} UTC",
        "",
        "Why it was flagged:",
        *[f"- {reason}" for reason in alert["reasons"]],
        "",
        "What to do:",
    ]
    if alert["level"] == "CRITICAL" and alert["reasons"][0].startswith("Logged in"):
        lines += [
            "- Treat the account as compromised. End its sessions and change its password.",
            "- Check the server for new users, SSH keys and scheduled jobs.",
        ]
    lines += [
        "- Check that this is not you or a colleague before blocking the address.",
        _block_advice(alert),
        "",
        f"Full details: {config['PUBLIC_URL']}/incidents/{alert['id']}",
    ]
    return "\n".join(lines)


def _block_advice(alert):
    if alert["blocked"]:
        until = alert["blocked_until"]
        end = f"until {until:%d %b %Y %H:%M} UTC" if until else "until you remove it"
        return f"- It is on the blocklist {end}. Servers with the blocker drop it."
    return f"- To block it on the server: sudo ufw insert 1 deny from {alert['ip']}"


def email_ready(config):
    return bool(
        config["ALERT_TO"] and (config["RESEND_API_KEY"] or config["SMTP_HOST"])
    )


def send_email(config, alert):
    if not email_ready(config):
        return
    subject = (
        f"[{alert['level']}] SSH attack from {alert['ip']} "
        f"on {', '.join(alert['servers'])}"
    )
    _mail(config, subject, format_text(config, alert))


def send_test(config):
    _mail(config, "SSH Sentinel test email", "Email alerts are working.")


def _mail(config, subject, text):
    if config["RESEND_API_KEY"]:
        _post(
            "https://api.resend.com/emails",
            {
                "from": config["ALERT_FROM"] or "SSH Sentinel <onboarding@resend.dev>",
                "to": [config["ALERT_TO"]],
                "subject": subject,
                "text": text,
            },
            {"Authorization": f"Bearer {config['RESEND_API_KEY']}"},
        )
        return
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = config["ALERT_FROM"]
    message["To"] = config["ALERT_TO"]
    message.set_content(text)
    with smtplib.SMTP(config["SMTP_HOST"], config["SMTP_PORT"], timeout=15) as smtp:
        if config["SMTP_TLS"]:
            smtp.starttls()
        if config["SMTP_USER"]:
            smtp.login(config["SMTP_USER"], config["SMTP_PASSWORD"])
        smtp.send_message(message)


def send_webhook(config, alert):
    if not config["WEBHOOK_URL"]:
        return
    text = "SSH attack detected\n" + format_text(config, alert)
    _post(config["WEBHOOK_URL"], {"text": text})


def _post(url, body, headers=None):
    request = urllib.request.Request(
        url,
        data=json.dumps(body).encode(),
        headers={
            "Content-Type": "application/json",
            "User-Agent": "ssh-sentinel/2",
            **(headers or {}),
        },
    )
    urllib.request.urlopen(request, timeout=15).close()
