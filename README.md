# SSH Sentinel

**Live demo: https://ssh-sentinel.onrender.com** (the first visit can take a minute while it wakes up)

[![CI](https://github.com/mukeshkumar09-ai/linux-ssh-log-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/mukeshkumar09-ai/linux-ssh-log-monitor/actions/workflows/ci.yml)

Watches SSH logins on all your Linux servers, works out which failures are attacks, and
emails you the attacker's address, the usernames tried and the reasons.

![Dashboard with incidents, failed logins by hour and targeted usernames](docs/dashboard.png)

*Screenshot with made-up attacks.*

## What it does

- **Risk scoring.** Each address gets a score from 0 to 100 with the reasons in plain words.
- **One alert per attack.** Email, and optionally Slack. A second one is sent only if the attack becomes critical.
- **Break-in detection.** A login that works after repeated failures is always critical.
- **Many servers.** The same attacker on several servers is one incident with a higher score.
- **Live dashboard.** Search, filters, attack timeline, blocklist, trusted addresses and CSV export.
- **Reliable agent.** Standard library only. It survives log rotation and keeps events while the network is down.
- **Live demo.** Visitors can look around and simulate an attack without an account.

## How it works

```mermaid
flowchart LR
    L1[web-01 SSH log] --> A1[Agent]
    L2[db-01 SSH log] --> A2[Agent]
    A1 -->|HTTPS and API key| S[Flask server]
    A2 -->|HTTPS and API key| S
    S --> R[Risk scoring]
    R --> D[(PostgreSQL)]
    R --> E[Email and Slack]
    D --> W[Dashboard]
```

## Risk score

| Sign | Points |
| --- | --- |
| Each failed login in the last 10 minutes | 10, up to 60 |
| Slow attack: 20 or more failures in 24 hours | 50 |
| 3 or more different usernames | 15 |
| Admin accounts such as `root` | 10 |
| 2 or more servers | 15 |
| Earlier high-risk attacks in 30 days | 15 |
| Successful login after 5 or more failures | Always 100 |

20 is MEDIUM, 50 is HIGH and 80 is CRITICAL. The rules are in [`server/risk.py`](server/risk.py).

## Try it

You need Docker and Python 3.

```bash
cp .env.example .env      # fill in SECRET_KEY and DB_PASSWORD
docker compose up -d --build
docker compose exec web flask create-admin mukesh
docker compose exec web flask add-server web-01    # prints a key
```

Start an agent on a test log, then simulate an attack in a second terminal. The simulator
only writes lines to a file and never connects to anything.

```bash
touch demo_auth.log
SENTINEL_URL=http://localhost:8000 SENTINEL_KEY=your-key \
  python3 agent/sentinel_agent.py --log demo_auth.log
```

```bash
python3 scripts/simulate_attack.py bruteforce    # or typo, or breakin
```

Open http://localhost:8000 to watch it arrive.

## Install the agent on a real server

```bash
sudo install -D agent/sentinel_agent.py /opt/sentinel/sentinel_agent.py
sudo install -m 644 agent/sentinel-agent.service /etc/systemd/system/
sudo install -m 600 /dev/null /etc/sentinel-agent.env
sudo nano /etc/sentinel-agent.env    # SENTINEL_URL and SENTINEL_KEY
sudo systemctl enable --now sentinel-agent
```

The agent reads `/var/log/auth.log`, as on Ubuntu and Debian. If your server logs only to
the journal, install `rsyslog` first.

## Host it

**On Render, for free:** [![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/mukeshkumar09-ai/linux-ssh-log-monitor)

`render.yaml` sets up the website and backend, with the read-only demo on. Render asks for:

| Setting | Value |
| --- | --- |
| `ADMIN_PASSWORD` | Your login password, at least 12 characters |
| `DATABASE_URL` | A PostgreSQL address, for example from Supabase (use the **Session pooler** address) or Neon. Leave it empty to use a temporary database that resets on restart, which is fine for the demo. |
| `DATABASE_PASSWORD` | Only if the address contains `[YOUR-DATABASE-PASSWORD]`, as Supabase shows it |
| `RESEND_API_KEY`, `ALERT_TO` | For email alerts. Without your own domain, Resend only delivers to the address you signed up with. |

The free plan sleeps after 15 quiet minutes, so the first visit then takes about a minute.

**On your own Linux server,** such as EC2: see [deploy/SERVER.md](deploy/SERVER.md).

## Security

- No default password, and the server will not start without a strong `SECRET_KEY`.
- Every server has its own API key. Only a hash is stored.
- Login attempts are limited, forms have CSRF protection, and sessions use secure cookies.
- Usernames come from attackers, so they are treated as untrusted in pages, emails and CSV files.

## Tests

```bash
pip install -r requirements.txt pytest
python -m pytest
```

GitHub Actions runs them on SQLite and PostgreSQL, and builds the Docker image.

## Limits

- It reports attacks but does not block them. The blocklist is for your firewall to use.
- An IP address shows where a connection came from, not who the person is.
- Locations are approximate and need a free
  [GeoLite2 City](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data) file, set with `GEOIP_DB`.
- The server runs as a single process, which suits small fleets.

## Author

Mukesh Kumar Allari
