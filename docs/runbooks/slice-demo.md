# Slice demo runbook (M1 vertical slice)

This runbook walks the M1 slice end to end on a development machine:
bring the stack up, create a VIP and an alert rule, replay the slice
fixture items, watch the incident, its captured evidence and its alerts
arrive, acknowledge the alert, export the evidence and verify the ZIP,
then submit a URL from the dashboard. Every command below is checked
against the current Compose profiles, Makefile targets, `aegis-admin`
subcommands and API routes.

## Prerequisites

- Docker with Compose v2, `uv`, and Node 22 (for the dashboard dev server
  if you do not use the `frontend` container).
- The repository checked out with dependencies installed: `uv sync`.

## 1. Configure and bring the stack up

The demo uses the `aegis_slice` database throughout, so the plain stack,
the full-capture test overlay (§4), and the host-side tools all agree.
Export both variables in the shell you run the demo from (keep using
that shell, or re-export in each new shell):

```bash
cp -n .env.example .env   # local defaults; keep the change-me secrets local-only
export POSTGRES_DB=aegis_slice
export AEGIS_DATABASE_URL=postgresql+psycopg://aegis:aegis123@localhost:5432/aegis_slice
docker compose --profile capture --profile alerting up -d --build
```

Why both exports: `POSTGRES_DB` drives Compose interpolation — the
Postgres service creates that database on a fresh volume, and the base
`x-app-base` environment (including the test overlay's `capture`
override) builds every container `AEGIS_DATABASE_URL` from it
(container-internal `postgres:5432`). Host-side tools do not read
`POSTGRES_DB`: `make migrate` is just `uv run alembic upgrade head`,
Alembic takes its URL from `Settings().database_url`, and
pydantic-settings gives shell environment variables precedence over
`.env`. The exported `AEGIS_DATABASE_URL` therefore overrides the
`.env` host URL (which names the default `aegis` database) for
`make migrate`, `aegis-admin`, and replay. If you moved Postgres to
another host port, use that port in the exported host URL instead of
5432 (see below).

Profiles used: `capture` starts the `capture` service and the
`egress-proxy` Squid; `alerting` starts Mailpit (SMTP sink on
`localhost:1025`, UI on `localhost:8025`). The default services
(Postgres, RabbitMQ, MinIO, API, workers, frontend on
`localhost:5173`) start either way. If host port 5432 is taken, set
`POSTGRES_PORT=5433` in `.env` and point the exported
`AEGIS_DATABASE_URL` at the same port before starting.

Apply migrations (the host `uv` environment uses the exported
`AEGIS_DATABASE_URL`):

```bash
# Fresh volumes already created aegis_slice via POSTGRES_DB; the guard
# covers a reused volume created earlier with the default aegis database.
docker compose exec postgres createdb -U aegis aegis_slice || true
make migrate
```

## 2. Bootstrap users

```bash
uv run aegis-admin create-admin --email admin@example.test --password change-this-password
uv run aegis-admin create-user --email analyst@example.test --password change-this-password --role analyst --display-name "Demo Analyst"
uv run aegis-admin list-users
```

## 3. Create the VIP and the alert rule

Log in and keep the access token:

```bash
TOKEN=$(curl -s -X POST http://localhost:8000/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"admin@example.test","password":"change-this-password"}' \
  | python -c "import sys,json; print(json.load(sys.stdin)['access_token'])")
```

Create a VIP whose name appears in the fixture text, add its name as an
alias, then create a VIP-scoped alert rule (email via Mailpit, Slack
optional). `escalation_after` is in minutes; the demo value `1` makes
the escalation behaviour visible within a minute when an alert is left
unacknowledged.

```bash
VIP_ID=$(curl -s -X POST http://localhost:8000/vips \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"Slice VIP","sensitivity":"normal","monitoring_active":true}' \
  | python -c "import sys,json; print(json.load(sys.stdin)['id'])")

curl -s -X POST http://localhost:8000/vips/$VIP_ID/aliases \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"alias":"Slice VIP","kind":"name"}'

curl -s -X POST http://localhost:8000/alerts/rules \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{
    \"name\": \"Slice VIP alerts\",
    \"scope\": \"vip\",
    \"scope_id\": \"$VIP_ID\",
    \"min_severity\": \"medium\",
    \"channels\": [\"email\", \"slack\"],
    \"recipients\": [
      {\"channel\": \"email\", \"address\": \"analyst@example.test\"},
      {\"channel\": \"slack\", \"address\": \"C0DEMO001\"}
    ],
    \"escalation_after\": 1,
    \"secondary_recipient\": \"email:analyst@example.test\"
  }"
```

For a live Slack channel, set a real bot token and channel ID in
`.env` (`AEGIS_SLACK_BOT_TOKEN`, recipient `address` starting with
`C`); without a token the Slack deliveries will retry and fail, while
the email path still demonstrates delivery and acknowledgement.

## 4. Replay the slice fixture

The fixture holds three items with identical `collected_at`, so replay
publishes them immediately: a specific violent threat against Slice VIP
with its URL and media pointing at the test fixture host, a medium
harassment item, and a benign mention.

```bash
uv run python -m aegis.collectors.replay \
  --file tests/fixtures/slice/items.jsonl --speed 100
```

(The fixture URLs resolve only under the test Compose overlay in
`docker-compose.test.yml`; under the plain stack above the capture of
that page will be `partial` and the incident page artifacts will be
missing, while the raw, media-fetch failure and account snapshot are
still recorded. For a fully successful capture in a demo, run the
slice stack instead, in the same shell as §1 (re-export
`POSTGRES_DB=aegis_slice` and the `AEGIS_DATABASE_URL` from §1 if you
opened a new shell, so the database `make migrate` migrated and the
overlay capture container query the same, migrated `aegis_slice`
database):

```bash
docker compose -f docker-compose.yml -f docker-compose.test.yml --profile capture --profile test up -d --build
```

Test-overlay only: the egress proxy publishes Squid on loopback
(`127.0.0.1:3128`) — test-only proxy on loopback; do not expose it
beyond this machine. The overlay's `fixture_net` is internal: the
proxy resolves `fixture-web` by name over Docker DNS on that network,
while capture reaches Postgres, RabbitMQ and MinIO over
`capture_net` and egress only through the proxy.)

## 5. Watch the slice happen

- Dashboard: open `http://localhost:5173`, sign in as the analyst, and
  open the critical incident. The evidence panel lists the capture
  artifacts and manifest v1 once the capture service finishes.
- Alerts: open the Alerts page, confirm the email delivery state, and
  click **Acknowledge** (or call
  `POST /alerts/{alert_id}/acknowledge`). Acknowledging before the
  escalation deadline stops the escalation delivery to the secondary
  recipient.
- Email: open Mailpit at `http://localhost:8025` and find the alert
  email for the critical incident.

## 6. Export and verify the evidence

```bash
curl -s -X POST http://localhost:8000/incidents/<incident_id>/evidence/export \
  -H "Authorization: Bearer $TOKEN" -o evidence.zip

uv run python -m aegis.evidence.verify evidence.zip
```

Expect an `OK: ... verified` line. To see tamper detection, flip one
byte inside an artifact entry and verify again; verification must fail
with a `tampered:` line:

```bash
python - <<'PY'
import zipfile
with zipfile.ZipFile("evidence.zip") as src, zipfile.ZipFile("tampered.zip", "w") as dst:
    for name in src.namelist():
        data = bytearray(src.read(name))
        if name.startswith("artifacts/") and data:
            data[0] ^= 0xFF
        dst.writestr(name, bytes(data))
PY
uv run python -m aegis.evidence.verify tampered.zip   # exits non-zero
```

## 7. Submit a URL from the dashboard

Open `http://localhost:5173/submit`, enter a public post URL (and the
VIP), and submit. The submission is fetched through the SSRF-safe
fetcher, published at high priority, and — when it scores — becomes an
incident through the same pipeline. The API equivalent is
`POST /submissions` with an analyst-or-above token.

## 8. LLM configuration notes

- WSL Ollama: build the pinned model first
  (`ollama create aegis-intent -f deploy/ollama/Modelfile.aegis-intent`),
  then set `AEGIS_LLM_PROVIDER=ollama`,
  `AEGIS_LLM_MODEL=aegis-intent` and
  `AEGIS_LLM_BASE_URL=http://localhost:11434/v1` in `.env` and restart
  the worker/analysis services. Leave `AEGIS_LLM_API_KEY` empty.
- No LLM: Stage 1 lexicon detections still score and create incidents,
  but the `violent_threat` critical override needs Stage 2, so a
  lexicon-only threat caps below critical.
- Tests: the slice acceptance test uses an in-process
  OpenAI-compatible fake at `POST /v1/chat/completions` (the test sets
  `AEGIS_LLM_PROVIDER`, `AEGIS_LLM_MODEL`, `AEGIS_LLM_API_KEY` and
  `AEGIS_LLM_BASE_URL` for the analysis subprocess unless
  `AEGIS_LLM_PROVIDER` is already set) and needs no Ollama.
- Chromium sandbox proof gap: the production default is ON (the
  `capture_chromium_sandbox` setting defaults to `true`,
  `.env.example` sets `AEGIS_CAPTURE_CHROMIUM_SANDBOX=true`, and
  production capture startup refuses to run with it disabled). No CI
  run has executed Chromium with the sandbox on: the container test
  overlay and the nightly slice job both set it to `false`, because
  GitHub-hosted runners cannot create unprivileged user namespaces
  (AppArmor) and sandboxed Chromium dies there ("No usable sandbox").
  The WP-08 host-Chromium sandbox-on test passed on a Windows host,
  but that is unit/host-level proof, not container proof. A container
  sandbox-on launch on Docker Desktop/WSL2 therefore remains UNPROVEN
  and is a follow-up for the owner/dev machine — try exactly:

  ```bash
  # Base Compose only (no docker-compose.test.yml overlay), with
  # AEGIS_CAPTURE_CHROMIUM_SANDBOX unset or true in the shell and .env:
  docker compose --profile capture up -d capture
  docker compose logs -f capture   # watch for zygote / "No usable sandbox" errors
  ```

  If that fails on your Docker Desktop/WSL2 setup, the fallback is the
  existing setting (`AEGIS_CAPTURE_CHROMIUM_SANDBOX=false`, as the test
  overlay and nightly job already use for CI); production startup
  still refuses it in production.

## 9. Tear down

```bash
docker compose --profile capture --profile alerting down
# add -v to also drop the Postgres/RabbitMQ/MinIO volumes
```
