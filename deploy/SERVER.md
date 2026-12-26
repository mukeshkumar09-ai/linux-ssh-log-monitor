# Hosting on your own server

Runs the website, backend, database and HTTPS on one Linux server. These steps use AWS EC2,
but any server with Docker works.

An EC2 server, its disk and its public address can cost money, depending on your account.
Check the price in the console and set a budget alert under **Billing > Budgets** first.

## 1. Start a server

1. In EC2, launch an Ubuntu 24.04 instance. 2 GB of memory is comfortable.
2. In its security group, allow ports 80 and 443 from anywhere, and port 22 **only from your own IP**.
3. Give it an Elastic IP, so its address does not change.
4. Point a host name at that IP. A free one from duckdns.org works, for example
   `my-sentinel.duckdns.org`. Caddy needs it to get an HTTPS certificate.

## 2. Start SSH Sentinel

On the server, [install Docker](https://docs.docker.com/engine/install/ubuntu/), then:

```bash
git clone https://github.com/mukeshkumar09-ai/linux-ssh-log-monitor.git
cd linux-ssh-log-monitor
cp .env.example .env
nano .env
```

Set these in `.env`:

| Setting | Value |
| --- | --- |
| `SECRET_KEY`, `DB_PASSWORD` | Two different random values. The file has the command. |
| `COOKIE_SECURE` | `1` |
| `TRUST_PROXY` | `1` |
| `SITE_ADDRESS` | Your host name, without `https://` |
| `PUBLIC_URL` | Your host name, with `https://` |
| `DEMO_MODE` | `1` for a public demo, `0` for real servers |

```bash
sudo docker compose --profile https up -d --build
sudo docker compose exec web flask create-admin mukesh
```

Open `https://YOUR-HOST` to check that it works.

## Good to know

- Use a separate server for the public demo. Never turn on `DEMO_MODE` where real servers report.
- EC2 limits outgoing mail on port 25. The default here is port 587.
- Back up the database with
  `sudo docker compose exec db pg_dump -U sentinel sentinel > backup.sql`.
