# Platform event bus persistence and API security

The canonical `shadow313_platform.event_bus` publisher is backed by SQLite
with WAL journaling and bounded retention. The default database is
`~/.shadow313/platform-events.sqlite3`; override it with
`SHADOW313_EVENT_STORE_PATH`. The database file is created with owner-only
permissions. Configure persistent storage on a durable local volume before
relying on events for incident evidence.

The event REST API exposes a public, non-sensitive `/api/health` endpoint.
All event query, statistics, and publish endpoints require the
`x-api-key` header. If `SHADOW313_EVENT_BUS_API_KEY` is not configured,
data routes return HTTP 503 and remain unavailable. Invalid keys return 401.
Event payloads are capped at 64 KiB and metadata fields are validated.

Example request:

```bash
curl -H "x-api-key: $SHADOW313_EVENT_BUS_API_KEY" \
  -H "content-type: application/json" \
  -d '{"event_type":"detection.alert","source":"sensor-01","severity":"HIGH","payload":{"technique_id":"T1059"}}' \
  http://127.0.0.1:8000/api/events/publish
```

The service binds to loopback by default. If it must be exposed remotely, use
TLS termination, network access controls, key rotation, and a managed durable
volume. SQLite persistence is a local durable store, not a distributed event
stream or a replacement for a replicated message broker.

## Main API integration

The main FastAPI application now reads and writes the same SQLite event store:

- `GET /api/events` lists persisted events with optional type, severity, and limit filters.
- `POST /api/events` ingests a validated event.
- `GET /api/events/stats` returns persistent counts by severity and event type.

These main API routes use the main API's existing API-key authorization dependency.
The standalone event-bus service uses `SHADOW313_EVENT_BUS_API_KEY` for its own
HTTP routes. Both paths share `SHADOW313_EVENT_STORE_PATH`.
SQLite storage additionally rejects symlinked database paths, hard-linked database files, and shared writable parent directories. On POSIX, the database file is forced to mode 0600 and the database directory must be owner-only (0700). Windows ACL enforcement is not yet equivalent; use a dedicated user-only data directory and validate its ACLs before production use.

The persistent publisher redacts common credential keys, bearer tokens, authorization/cookie values, and PEM private-key blocks from event payloads before storage and subscriber delivery. Direct publisher calls are subject to the same 64 KiB, JSON-finiteness, metadata, and redaction checks as API calls. Treat redaction as defense-in-depth; do not ingest unredacted secrets as incident evidence.

The legacy `shadow313.v4.core.event_bus` remains an in-process best-effort queue. It is not durable, does not replay after restart, and must not be treated as the audit ledger. Use `shadow313_platform.event_bus.EventPublisher` for persistent evidence and audit events.

Do not call `SQLiteEventStore.append` with untrusted event payloads outside the validated publisher path. The store repeats payload redaction and size/JSON checks as a final persistence-boundary safeguard.
