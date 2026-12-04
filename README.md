# Juice WAF Lab

A **local, Docker-based web security laboratory** with one OWASP Juice Shop,
two traffic routes (with and without a WAF), and an OpenObserve log viewer.
Use it for authorized testing and learning how WAF detection and false positives work.

This repository is **infrastructure and monitoring only**. Pentest findings,
reports, client data, and evidence belong in a separate reporting project.

## Architecture

```text
Browser / Burp / curl
        |
        v
Nginx router (localhost:80)
        |
        +-- juicyshop.test ---------> Juice Shop
        |
        +-- securejuicyshop.test ---> ModSecurity + CRS ---> Juice Shop
        |
        +-- siem.test -------------> OpenObserve UI

Nginx access.jsonl ---------------> Vector ------> OpenObserve: http_traffic
ModSecurity audit.json ---> JSON normalizer ---> Vector ---> OpenObserve: waf_events
```

| Address | Function |
| --- | --- |
| `http://juicyshop.test` | Juice Shop without WAF |
| `http://securejuicyshop.test` | Same Juice Shop, behind ModSecurity + OWASP CRS |
| `http://siem.test` | OpenObserve web UI for HTTP and WAF logs |
| `http://127.0.0.1:5080` | Direct OpenObserve access for diagnostics |

All published ports bind to `127.0.0.1` by default. Do not expose the
vulnerable application or dashboard to the public internet.

## Requirements

- Linux with Docker Engine and Docker Compose (`docker compose`).
- Python 3, Bash, and `curl` installed on the host.
- Free ports **80** and **5080** on localhost.
- Enough disk space for images and logs.

If another project uses port 80, stop that project manually or set
`LAB_HTTP_PORT=8080` in `.env`. Do not run destructive Docker cleanup commands.

## Quick start

1. Clone the repo or extract this archive, then enter its directory:

   ```bash
   cd juice-waf-lab
   ```

2. Add these hostnames to `/etc/hosts` (you can use `sudo nano /etc/hosts`):

   ```text
   127.0.0.1 juicyshop.test securejuicyshop.test siem.test
   ```

3. Start the lab:

   ```bash
   bash scripts/start.sh
   ```

On the first run, this script creates a private `.env` with a random strong
OpenObserve password, starts Docker Compose, and runs **an end-to-end smoke
test**. On later runs, it keeps the password and Docker volumes. If you want
to start containers without running the smoke test, use:

```bash
bash scripts/start.sh --no-check
```

If Docker requires elevated permissions, the startup script uses `sudo`.
Do not add your user to the Docker group just to run this project.

The dashboard username and password are stored in `.env`:
`ZO_ROOT_USER_EMAIL` and `ZO_ROOT_USER_PASSWORD`. Never commit that file.
OpenObserve stores the root account in a persistent volume; **changing `.env`
later does not reset its saved password**.

## Tests

The smoke test runs automatically after `start.sh` and can be repeated:

```bash
bash scripts/check.sh
```

It checks:

| Check | Expected result |
| --- | --- |
| Normal request, direct site | HTTP `200` |
| Normal request, protected site | HTTP `200` |
| `siem.test/healthz` | HTTP `200` |
| Safe local detection probe on direct site | HTTP `200` |
| The same probe through the WAF | HTTP `403` |
| Nginx and normalized WAF JSONL logs | Unique test ID is present |
| OpenObserve `http_traffic` and `waf_events` | Matching records are searchable |

The probe is sent **only to the two local lab routes**. It includes a unique
`labcheck-*` marker so test events are easy to find. It does not represent a
real exploitation attempt.

Extra checks are available:

```bash
python3 scripts/check_socketio.py       # Normal Engine.IO polling GET/POST
python3 scripts/verify_monitoring.py    # Dashboard API login and stream list
python3 -m unittest discover -s tests -v  # Offline unit tests
```

`check_socketio.py` checks HTTP polling, **not the WebSocket upgrade**.
If the browser reports a WebSocket error, investigate it separately. The WAF
exception only fixes the identified polling false positive.

CI runs Python unit tests, checks Bash syntax, and checks Compose syntax.
**CI does not launch the real Docker lab**. Final integration checks must be
run locally on Linux.

## WAF configuration and false positives

The WAF uses ModSecurity with the OWASP Core Rule Set (CRS):

- `MODSEC_RULE_ENGINE=On`
- Blocking paranoia level `1`
- Inbound anomaly threshold `5`

These values are configured in `compose.yaml`. The local exception file is:

```text
waf/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf
```

The included exception targets **CRS 920420 only**, for `POST /socket.io/`
on `securejuicyshop.test` with `EIO=4&transport=polling`.
It is based on repeated blocked normal application requests. The original
export did not include the exact `Content-Type`, so the rule is limited by
host, method, exact path, and protocol arguments instead. All other CRS rules,
including the final anomaly decision rule `949110`, remain active.

Read [WAF tuning and rollback](docs/waf-tuning.md) before changing it.
The exception does not automatically prove that WebSocket upgrades work.

## Logs and monitoring

| Component | Local file or destination |
| --- | --- |
| Nginx access log | `runtime/nginx/access.jsonl` |
| ModSecurity audit | `runtime/waf/audit.json` |
| Normalized WAF events | `runtime/normalized/events.jsonl` |
| OpenObserve HTTP stream | `http_traffic` |
| OpenObserve WAF stream | `waf_events` |

OpenObserve uses the `default` organization. Open **Logs**, select a stream,
and use [sample SQL queries](monitoring/queries.md). No dashboard panels are
installed automatically. OpenObserve is a **log analysis tool in this lab**,
not a full SIEM or intrusion prevention system.

Only Juice Shop traffic is written to the Nginx access JSONL log. SIEM UI
traffic is excluded to prevent recursive log ingestion. Raw WAF audit records
may contain sensitive request information. The `runtime/` directory and `.env`
are Git-ignored; review every file before committing it.

## Troubleshooting

```bash
sudo docker compose ps
sudo docker compose logs --tail=80 nginx waf waf-log-normalizer vector openobserve
python3 scripts/verify_monitoring.py
```

| Symptom | What to check |
| --- | --- |
| Hostname does not open | `/etc/hosts`, port 80, browser proxy settings |
| Protected site returns 502 | WAF and Juice Shop logs, WAF health |
| API returns 401 or Vector says `Unauthorized` | Saved OpenObserve account vs `.env` credentials; Vector environment interpolation |
| One OpenObserve stream is missing | Create new test events using `bash scripts/check.sh` |
| WAF JSONL log is empty | WAF audit file and `waf-log-normalizer` logs |
| Browser Socket.IO polling gets 403 | Inspect CRS rule ID and the scoped exception |
| WebSocket fails | Check the HTTP 101 handshake and both reverse proxies |

Vector 0.61 needs the environment interpolation setting in Compose to load
its Basic Auth credentials. This is enabled only in the Vector container and
only for this local trusted configuration. If credentials stop matching after
a manual password change, fix the saved OpenObserve account instead of
deleting its data volume.

Stop containers without deleting data:

```bash
sudo docker compose down
```

Never use `docker compose down -v` unless you intentionally want to remove
OpenObserve's stored data and Vector's checkpoints.

## Publishing to GitHub

Before a public push:

```bash
python3 -m unittest discover -s tests -v
bash -n scripts/*.sh
git status --short
git add .
git diff --cached --name-only
```

Review the staged files. **Never commit** `.env`, `runtime/`, raw request logs,
browser cookies, passwords, or tokens. This repository includes no reporting
files, pentest results, or private evidence. No Docker socket is mounted in
the application containers.

The image tags for Juice Shop and OpenObserve are currently `latest`. Future
pulls may change behavior; pin tested image digests when you need repeatable
releases.

## Project files

```text
juice-waf-lab/
├── .env.example
├── .gitignore
├── .github/workflows/validate.yml
├── README.md
├── compose.yaml
├── nginx/default.conf
├── waf/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf
├── monitoring/
│   ├── collector/normalize.py
│   ├── vector/vector.yaml
│   └── queries.md
├── scripts/
│   ├── start.sh
│   ├── check.sh
│   ├── check_monitoring.py
│   ├── check_socketio.py
│   └── verify_monitoring.py
├── docs/waf-tuning.md
└── tests/
    ├── test_config.py
    ├── test_normalize.py
    ├── test_monitoring.py
    └── test_socketio.py
```

## Further reading

- [OWASP CRS Docker](https://github.com/coreruleset/modsecurity-crs-docker)
- [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/)
- [Vector documentation](https://vector.dev/docs/)
- [OpenObserve documentation](https://openobserve.ai/docs/)
