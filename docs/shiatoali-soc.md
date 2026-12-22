# ShiatoAli SOC service (first vertical slice)

ShiatoAli is being added as an additive SOC operations layer inside Shadow313
NEXUS. This first service provides durable local event ingestion, a small
defensive detection pack, and queryable alerts.

## API

All endpoints require the existing Shadow313 API authentication dependency.

- `GET /api/shiatoali/health` — service and record counts
- `POST /api/shiatoali/events` — validate, persist, and evaluate one event
- `GET /api/shiatoali/events?limit=100&offset=0` — newest events
- `GET /api/shiatoali/alerts?limit=100&offset=0` — newest alerts by default
- `GET /api/shiatoali/alerts?since=2026-11-13T00:00:00Z&order=asc&limit=500&offset=0` — chronological alert pages from a UTC time cursor (used by the Telegram integration)

Example event:

```json
{
  "source": "windows",
  "host": "workstation-01",
  "event_type": "process_creation",
  "message": "powershell.exe -EncodedCommand <redacted>",
  "severity": "medium",
  "username": "analyst",
  "event_id": "source-generated-unique-id"
}
```

A source-generated `event_id` is recommended. Replays with the same ID are
idempotent. Five authentication failures for the same host in a rolling
10-minute window produce a brute-force alert. Other starter rules detect
encoded/suspicious PowerShell, possible web-shell indicators, and network
discovery utilities. These are triage signals, not proof of compromise.

## Storage and deployment

The service uses SQLite by default. Set `SHIAATOALI_DB_PATH` to choose a
persistent path. The default is `~/.shadow313/shiatoali.sqlite3`. Mount that
directory as a persistent volume when running in a container.

For a shared PostgreSQL deployment, install `.[postgres]`, set
`SHIAATOALI_DATABASE_URL` to a `postgresql+psycopg://` URL, and apply the
schema first with `alembic -c alembic-shiatoali.ini upgrade head`. At startup,
the service selects PostgreSQL when this variable is set and fails clearly if
the schema is missing. Otherwise it continues using SQLite. The two settings
are mutually exclusive in practice: an explicitly supplied SQLite path takes
precedence for direct store construction.

The PostgreSQL adapter provides transactional database access. CI now applies
the migration to a real PostgreSQL 16 service and tests event/alert/case flows
plus concurrent idempotent ingestion. Production readiness still requires
distributed rate limits, retention policies, managed backups, monitoring,
restore drills, and deployment health checks.

## Current limitations

- No endpoint agent or automatic host isolation is included.
- No external reputation enrichment is performed.
- Detection rules are starter rules, not a full Sigma implementation.
- This service does not claim to provide a complete SIEM or production SOC.
- Keep the API behind authentication and TLS; do not expose the database file.

## Analyst case management

ShiatoAli also provides a basic analyst workflow. Cases can be created
independently or linked to an existing alert. Case detail responses include
linked alerts and an activity timeline.

- `POST /api/shiatoali/cases` — create a case; optionally supply `alert_id`
- `GET /api/shiatoali/cases` — list cases with alert counts
- `GET /api/shiatoali/cases/{case_id}` — retrieve the case, linked alerts, and activity
- `PATCH /api/shiatoali/cases/{case_id}` — update status/assignee and append a note

Supported case statuses are `open`, `investigating`, `contained`, `resolved`,
and `closed`. Priorities are `low`, `medium`, `high`, and `critical`.
Status changes, assignment changes, notes, and case creation are recorded in
the case activity table. The API assigns the actor server-side (api-key when
a shared API key is configured, or local-anonymous for localhost-only
development); client-supplied created_by and actor values are rejected.
A shared API key does not identify an individual human analyst, so this is not
per-user attribution or role-based authorization. This is an application-level
activity history, not a tamper-proof audit ledger; multi-analyst production use
still requires per-user identity, role-based authorization, and immutable
external audit storage.

## Analyst console

A static browser console is available at `/docs/shiatoali-console.html` when
served from the project website. It reads live health, events, alerts, and cases
from the API and supports basic case creation and open/close transitions. The static website
does not host the Python SOC API. Enter the base URL of a separately running Shadow313 FastAPI service and its API key; the key is held in page memory only
and is not written to browser storage. Serve the console over HTTPS and keep
the API behind TLS and authentication. If the website and API use different
origins, configure the API's CORS allowlist for the exact console origin before
connecting. Never embed a production API key in the HTML or source repository.
The local SQLite database is opened through a no-follow file descriptor, must be a regular single-link file, and is forced to mode 0600 on POSIX. Its parent directory must be owner-only (0700); symlinked paths and shared writable parents are rejected. Windows effective ACL validation remains an operating-system deployment prerequisite.


Event ingestion validates source IPs, bounds identifiers and fields, rejects non-JSON/non-finite raw values, and caps the raw JSON payload at 64 KiB. Common credential fields, bearer tokens, authorization/cookie values, and PEM private-key blocks are redacted before persistence. This is defense-in-depth, not a substitute for source-side redaction or encrypted evidence storage.
