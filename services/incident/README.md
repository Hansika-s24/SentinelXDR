# Incident Service

Turns high-scoring correlated Signals into managed **Incidents** with a timeline,
backed by Postgres, and keeps an **asset inventory** whose criticality feeds the
correlation risk score.

## What it does

- Consumes the `signals` stream. A signal tagged `incident-candidate` (score ≥
  threshold, decided upstream) either **opens a new incident** or **merges** into
  an open one for the same asset (within a window) — recomputing severity, risk,
  observables, and the timeline.
- **Timeline generator** — ordered, de-duplicated history an analyst reads top to
  bottom.
- **Asset inventory** (Postgres) with per-host criticality; the correlation
  service queries `/assets/{hostname}` so a crown-jewel host scores higher.
- **TheHive/Cortex sync** behind a `CaseManager` Protocol — off by default
  (`NullCaseManager`), enable with `SENTINEL_THEHIVE_SYNC_ENABLED=true`.

## Persistence

SQLAlchemy async. Incidents are stored as a queryable row (status, asset, risk)
plus the full `Incident` model as a JSON `payload` (the source of truth). Schema
is managed by **Alembic** (`alembic upgrade head`, run automatically by the
container). Tests run against in-process SQLite — no Postgres needed.

## Endpoints

```
GET  /api/v1/health
GET  /api/v1/incidents                 -> Incident[]
GET  /api/v1/incidents/{id}            -> Incident
POST /api/v1/incidents/from-signal     (Signal) -> Incident | null   # harness/replay
GET  /api/v1/assets                     -> assets
GET  /api/v1/assets/{hostname}          -> asset (criticality feeds scoring)
PUT  /api/v1/assets/{hostname}          (upsert)
```

## Configuration (env, `SENTINEL_` prefix)

`SENTINEL_POSTGRES_DSN` (inherited), `SENTINEL_INCIDENT_MERGE_WINDOW_SECONDS`,
`SENTINEL_THEHIVE_URL`, `SENTINEL_THEHIVE_API_KEY`, `SENTINEL_THEHIVE_SYNC_ENABLED`.

## Validate

```bash
pip install -e libs/sentinel_core -e "services/incident[dev]"
cd services/incident && pytest -q      # SQLite, offline
ruff check src tests
# migrations against Postgres:
alembic upgrade head
```
