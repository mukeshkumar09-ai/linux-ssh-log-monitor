# Hosting on AWS

```mermaid
flowchart LR
    V[Visitor] --> A[Amplify: public site]
    A -->|HTTPS| E[EC2: Caddy and Flask]
    S[Your Linux servers: agent] -->|HTTPS| E
    E --> D[(PostgreSQL)]
    E --> M[Email]
```

Amplify's servers run Node.js, not Python. So Amplify hosts the public site and passes
`/login`, `/dashboard` and the other app pages to the backend on EC2.

An EC2 server, its disk and its public address can cost money, depending on your account.
Check the price in the console and set a budget alert under **Billing > Budgets** first.

## 1. Start a server

1. In EC2, launch an Ubuntu 24.04 instance. 2 GB of memory is comfortable.
2. In its security group, allow ports 80 and 443 from anywhere, and port 22 **only from your own IP**.
3. Give it an Elastic IP, so its address does not change.
4. Point a host name at that IP. A free one from duckdns.org works, for example
   `my-sentinel.duckdns.org`. Caddy needs it to get an HTTPS certificate.

## 2. Start the backend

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
| `PUBLIC_URL` | Your Amplify address, once you have it |
| `DEMO_MODE` | `1` for a public demo, `0` for real servers |

```bash
sudo docker compose --profile https up -d --build
sudo docker compose exec web flask create-admin mukesh
```

Open `https://YOUR-HOST/login` to check that it works.

## 3. Host the site on Amplify

1. In Amplify, choose **Create new app**, then GitHub, then this repository and branch.
   It reads `amplify.yml` by itself.
2. When it has deployed, open **Hosting > Rewrites and redirects > Manage redirects**.
3. Paste in `amplify-rewrites.json`, with `YOUR-BACKEND-HOST` replaced by your host name.
4. Put the Amplify address in `PUBLIC_URL` in `.env`, then run
   `sudo docker compose --profile https up -d` again.

Agents should use the backend address directly, not the Amplify one.

## Good to know

- Use a separate server for the public demo. Never turn on `DEMO_MODE` where real servers report.
- EC2 limits outgoing mail on port 25. The default here is port 587.
- Back up the database with
  `sudo docker compose exec db pg_dump -U sentinel sentinel > backup.sql`.
