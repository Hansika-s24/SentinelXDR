# SentinelXDR

An autonomous Security Operations Center (SOC) platform: a modular, event-driven
XDR/SOAR system that ingests telemetry from common security sensors, normalizes
it into a single schema, enriches it with threat intelligence, correlates and
scores it, drives automated (safe-by-default) response, and surfaces everything
in a live React dashboard.

Built to demonstrate skills across **Detection Engineering**, **Incident
Response**, **Security Automation**, and **Product Security**.

> **Status:** Phases 1–6 complete. Nine services + a React dashboard + a
> detection-as-code CI harness. Runs end-to-end on Docker with **no API keys and
> no VMs** — see [Run it](#run-it-no-vms-no-keys).

## Why it's built this way

The platform is a **pipeline of independently deployable services** that all
speak one internal language — the `UnifiedEvent`. No downstream service knows
about a raw sensor format; that isolation keeps every stage source-agnostic and
independently testable.

```
ingest → normalize → enrich → correlate → incident → respond → present
```

Each service follows **clean architecture** (domain / application / api /
infrastructure) with dependencies pointing inward and external systems behind
Protocols — so the whole suite passes with **no live API keys and no network**.

## Services

| Port | Service | Phase | What it does |
|---|---|---|---|
| 8001 | `normalization` | 1 | Suricata/Sysmon/Zeek/Wazuh → `UnifiedEvent` |
| 8002 | `intel` | 2 | Unified threat-intel over 7 providers, cached, graceful |
| 8003 | `enrichment` | 2 | Observables + intel verdicts + GeoIP onto events |
| 8004 | `correlation` | 3 | Dedup, YAML rules, transparent risk score, MITRE map |
| 8005 | `incident` | 3 | Incidents, timeline, asset inventory (Postgres) |
| 8006 | `soar` | 4 | Playbook engine, **safe-by-default** actions, audit |
| 8007 | `ai-analyst` | 4 | Ollama/Llama 3 summaries, templated fallback |
| 8008 | `reporting` | 5 | Deterministic executive PDF (WeasyPrint) |
| 8000 | `api-gateway` | 5 | Aggregating BFF, JWT auth, CORS, WebSocket feed |
| 5173 | `frontend` | 5 | React + TS + Mantine dashboard, ATT&CK matrix |

Services communicate over **Redis Streams**; structured state lives in
**PostgreSQL**.

## Repository layout

```
sentinelxdr/
├── libs/sentinel_core/     # shared models (UnifiedEvent, Verdict, Signal, Incident) + streaming
├── services/               # the 9 services above (each: src / tests / Dockerfile / README)
├── tests/detections/       # detection-as-code harness (offline, recorded telemetry)
├── scripts/replay.py       # replay telemetry into a running stack (live demo, no VMs)
├── .github/workflows/ci.yml# lint + tests + detections + frontend + docker build
├── docs/                   # architecture + roadmap
├── docker-compose.yml
└── Makefile
```

## Run it (no VMs, no keys)

```bash
# Python suites (offline): normalization, intel, enrichment, correlation,
# incident, soar, ai-analyst, reporting, api-gateway
make install && make test

# Full stack
docker compose up --build

# Watch the whole pipeline work — replays recorded attack telemetry so incidents
# appear live in the dashboard (http://localhost:5173, login admin / sentinel):
python scripts/replay.py            # --loop for a continuous demo
```

**On Windows** (no `make` needed) use the bundled helper — see
[`WINDOWS-SETUP.md`](WINDOWS-SETUP.md):

```powershell
.\dev.ps1 up        # docker compose up --build
.\dev.ps1 replay    # feed demo telemetry into the running stack
.\dev.ps1 test      # run all Python suites + the detection harness
```

Optional live upgrades: add free provider keys to `.env` for real intel verdicts;
run Ollama for real AI summaries; both degrade gracefully when absent.

## Real detections with a live IDS sensor (no VM)

Beyond replayed telemetry, [`lab/`](lab/README.md) runs a **real Suricata IDS**
as Docker containers with a simulated attacker, so genuine network-intrusion
alerts flow through the full pipeline into scored incidents — all on a 16 GB
laptop, no VMs:

```powershell
.\dev.ps1 up            # main stack
.\dev.ps1 sensors       # start Suricata + target + attacker
.\dev.ps1 ship          # forward real IDS alerts into the pipeline
```

Simulated attacks are detected for real (a fire-drill: staged attack, real
detector), mapped to ATT&CK **T1071**, and turned into incidents.

## Detection-as-code

`tests/detections/` proves the pipeline **detects** ATT&CK techniques end-to-end
using recorded Sysmon/Suricata/Wazuh telemetry — offline, in CI, referencing
Atomic Red Team / Caldera tests **by ID only** (no exploit code). It emits a
`technique → detected? → rule` coverage report. See
[`tests/detections/README.md`](tests/detections/README.md).

## Tech stack

Python 3.11+ · FastAPI · Pydantic v2 · SQLAlchemy async · Alembic · Redis Streams
· PostgreSQL · React + TypeScript + Vite + Mantine · Docker Compose · pytest ·
Vitest · GitHub Actions.
