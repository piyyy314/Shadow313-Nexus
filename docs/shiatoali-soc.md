# ShiatoAli SOC

ShiatoAli is a SOC-oriented component of Shadow313 NEXUS for reviewing security events, triaging alerts, and tracking investigation cases.

## Capabilities

- Receive structured security events from supported sources.
- Apply starter detection rules and create triage alerts.
- Review event and alert records.
- Create investigation cases and associate alerts.
- Track case status, priority, assignment, and analyst notes.
- Use the browser console to explore the API from an authorized environment.

## API overview

All endpoints require the Shadow313 API authentication mechanism.

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/shiatoali/health` | Service health and summary information |
| POST | `/api/shiatoali/events` | Submit an event for validation and evaluation |
| GET | `/api/shiatoali/events` | Review recent events |
| GET | `/api/shiatoali/alerts` | Review generated alerts |
| POST | `/api/shiatoali/cases` | Create an investigation case |
| GET | `/api/shiatoali/cases` | List cases |
| GET | `/api/shiatoali/cases/{case_id}` | Review a case and its activity |
| PATCH | `/api/shiatoali/cases/{case_id}` | Update supported case fields |

## Example event

```json
{
  "source": "windows",
  "host": "lab-workstation",
  "event_type": "process_creation",
  "message": "suspicious process activity (example)",
  "severity": "medium",
  "username": "analyst",
  "event_id": "source-generated-unique-id"
}
```

Use a stable source-generated event identifier when available so repeated submissions can be recognized. Detection results are triage signals, not proof of compromise. Starter rules do not replace endpoint telemetry, a full SIEM, or analyst review.

## Analyst workflow

Cases support the statuses `open`, `investigating`, `contained`, `resolved`, and `closed`, with priorities `low`, `medium`, `high`, and `critical`. Case activity helps explain status, assignment, and note changes.

## Browser console

The static console is available at `/docs/shiatoali-console.html`. It connects to a separately running, authenticated API; the static website itself is not the SOC service. Enter the API address and credentials only in a trusted environment. The console is a convenience interface, not an identity provider or a replacement for access control.

## Limitations

- The component does not include a universal endpoint agent or automatic host isolation.
- Starter detections are not a complete Sigma rule engine.
- A shared API credential does not provide per-person analyst identity.
- Case activity is not a tamper-proof audit ledger.
- Production deployments require independent review of identity, authorization, data protection, retention, backups, monitoring, and recovery.

Use synthetic data for demonstrations and follow the project's acceptable-use policy.
