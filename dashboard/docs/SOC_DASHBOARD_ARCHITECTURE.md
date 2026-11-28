# SOC Dashboard Architecture

**Audience:** engineers extending the dashboard or integrating external systems.

## 1. System architecture

```
          DNS DETECTION PIPELINE (OFF-LIMITS: src/dns_detect/)
                        │
                        ▼
         data/processed/week4_unified_alerts.json
         data/processed/monitoring_report.json
         models/training_metadata.json
                        │
                        ▼
                 dashboard/server.py
        ┌───────────────┴────────────────┐
        ▼                                ▼
  In-memory STATE                  Persistent STORE
  (alerts, history, pipeline)      (dashboard/data/*.json)
        │                                │
        └────────────┬───────────────────┘
                     ▼
              /api/state  +  /api/*  +  /static/*
                     │
    ┌────────────────┼─────────────────────────┐
    ▼                ▼                         ▼
  Pages        Shared static            Management APIs
  /, /admin    /static/css/soc.css      POST /api/alerts/*
  /classic     /static/js/chrome.js     POST /api/usecases/*
  /soc,        /static/css/workspace.css POST /api/incidents/*
  /usecases,
  /alerts,
  /events,
  /devices,
  /health,
  /incidents
```

`/` and `/admin` serve the Admin Console. Its SOC Control menu switches
between the existing SOC feature pages within the Admin Console; those
pages remain available at their direct routes. `/classic` serves the
Classic Dashboard directly and is intentionally not linked from SOC
navigation.

## 2. Shared state

The in-memory `STATE` holds:
- `alerts_data` — the parsed `week4_unified_alerts.json` (or demo alerts).
- `first_seen` — fingerprint → epoch, drives the `is_new` flag.
- `history` — up to 120 run points.
- `pipeline` — status/step/error/last_run_at/last_duration/runs.

The persistent live `STORE` holds:
- `alert_management` — one record per alert fingerprint (`fp`).
- `usecase_preferences` — one record per rule name.
- `incident_records` — created incidents + their actions.
- `audit_log` — append-only list.
- `analysts` — seeded roster.
- `response_integrations` — SOAR integration configuration flags.

Demo mode uses an isolated store under `dashboard/data/demo/`. `STATE`
and each store are protected by a `threading.Lock`. When both are needed,
the lock order is `STATE.lock` → selected store lock.

## 3. Data flow

**Read path (every page):**

1. A direct page loads inline HTML via its route; the Admin Console loads
   SOC pages in its same-origin feature frame.
2. Page polls `GET /api/state` every 3 s (every 5 s for Events).
3. `build_state()` merges in-memory alert data with persisted
   management records by `fp`.
4. Page re-renders only when `state.version` changes.
5. `state.version` increments on pipeline-state changes **and** on
   management writes so pages reflect analyst actions.

**Write path (management action):**

1. Page POSTs JSON body to `/api/alerts/{fp}/<action>`.
2. `Handler._alert_action` validates body, looks up the live alert by
   `fp`, calls `STORE.apply_alert_action()`.
3. `apply_alert_action` validates the state transition against
   `ALLOWED_TRANSITIONS` (409 Conflict on invalid), mutates the
   record, appends an audit entry, and writes both files atomically.
4. `STATE.bump()` triggers a version change so the next `/api/state`
   poll re-renders the row.

## 4. Management APIs

See [API_REFERENCE.md](./API_REFERENCE.md) for the full contract,
request bodies, and response shapes.

**State-transition rules** (enforced server-side):

| From | Allowed next |
|------|-------------|
| Open | Acknowledged, Investigating, Escalated, Closed |
| Acknowledged | Investigating, Escalated, Resolved, Closed |
| Investigating | Escalated, Resolved, Closed |
| Escalated | Investigating, Resolved, Closed |
| Resolved | Closed, Open (reopen) |
| Closed | Open (reopen) |

## 5. Pipeline state vs SOC management state

| Pipeline state (read-only) | SOC management state (read/write) |
|---|---|
| alert rule, severity, timestamp, client_ip, domain | status, assigned_to, escalated |
| MITRE tactics/techniques, ML/z-score details | acknowledged_at, resolved_at, notes |
| alerts_by_rule, alerts_by_severity | updated_at, last_seen_alert_id |
| rules_used, statistical/ml/ti config | incident records, audit log |
| drift report, score_health | use-case preferences |

The dashboard never writes to `data/processed/` or `models/`.
Management writes land only in `dashboard/data/`.

## 6. Demo vs real mode

The Admin, Customer, and Classic dashboards control one server-wide mode
through `POST /api/mode`; switching does not require another service or port.
The live watcher pauses in Demo and resumes when Live is selected. A switch
is rejected while a pipeline run is active.

- `--demo` optionally selects Demo on startup; the GUI can switch modes later.
- Demo uses synthetic alerts with `details = {}`; ML/z-score fields are
  legitimately empty.
- Live uses the configured local watch folder and pipeline output.
- Demo management records use `dashboard/data/demo/`; they cannot overwrite
  live alert management, cases, audit history, or use-case preferences.

Both modes use the same APIs and frontend behavior, with separate management
stores so a demo does not contaminate live analyst records.

## 7. Future SOAR integration

`dashboard/data/response_integrations.json` is seeded with four keys
(`fortigate`, `fortiedr`, `fortisoar`, `servicenow`), each with
`{"configured": false, "endpoint": null}`. A future integration would:

1. Set `configured: true` + `endpoint: "https://…"`.
2. Add an outbound HTTP client in `Store.record_incident_action`
   guarded by an environment-variable API key.
3. Flip the returned status from `SIMULATED` to `PENDING`, then on
   confirmed success `EXECUTED` (or `FAILED` on error).

Credentials must stay in environment variables; never commit them.
