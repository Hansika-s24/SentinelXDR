# SentinelXDR — Roadmap

Incremental build. Each phase is independently demoable and adds one coherent
vertical slice, so the repo always tells a clean story.

## Phase 1 — Foundation ✅ (this drop)
- `UnifiedEvent` schema + controlled vocabularies (`sentinel_core`).
- Log normalization engine with Suricata, Sysmon, Zeek, Wazuh normalizers.
- Registry/strategy pattern, batch isolation, Redis Streams publisher.
- FastAPI service, Dockerfile, docker-compose (Postgres + Redis), 17 tests.

## Phase 2 — Intelligence & enrichment ✅
- `intel` service: unified client layer over VirusTotal, AbuseIPDB, AlienVault
  OTX, ThreatFox, GreyNoise, CISA KEV, and NVD, with Redis-backed response
  caching and rate-limit handling. Each provider behind a `ThreatIntelSource`
  Protocol; graceful degradation when a key is missing or a provider is down.
- `enrichment` service: consumes normalized events, extracts observables,
  enriches with intel + GeoIP, annotates `observables`/`tags`/`geo_country`,
  republishes onto the `enriched` stream.
- Contract tests with mocked upstreams; no live keys required to run the suite
  (intel: 19 tests, enrichment: 11 tests, all offline).

## Phase 3 — Correlation, scoring, incidents ✅
- `correlation` service: detection deduplication (via `dedup_key`), a declarative
  **YAML rule engine**, a transparent **risk scoring engine** (severity seed +
  intel + asset criticality + frequency, with the full breakdown returned), and
  the **MITRE ATT&CK mapper** (vendored STIX subset, offline). 9 tests.
- `incident` service: automated incident creation + merge, **timeline
  generator**, **asset inventory** (Postgres, SQLAlchemy async + Alembic) feeding
  criticality back into scoring, and TheHive/Cortex sync behind a Protocol. 12
  tests (SQLite in CI).

## Phase 4 — Response & AI ✅
- `soar` service: YAML playbook engine; actions behind Protocols; **safe by
  default** — every action dry-run unless enabled, destructive ones double-gated;
  full Postgres audit trail. 9 tests.
- `ai-analyst` service: Ollama + Llama 3 with a strict Pydantic-validated schema
  and a deterministic **templated fallback** for any failure. 7 tests.

## Phase 5 — Delivery ✅
- `reporting` service: **deterministic** executive PDF (WeasyPrint; HTML fallback
  keeps CI offline). 4 tests.
- `api-gateway`: aggregating backend-for-frontend with JWT auth, CORS, and a
  live incident **WebSocket** feed. 7 tests.
- `frontend`: React + TS + Vite + Mantine dashboard — live feed, incident detail
  with timeline + AI summary, interactive **ATT&CK matrix**, risk charts, asset
  inventory. Vitest + RTL. nginx build stage.

## Phase 6 — Validation harness ✅
- `tests/detections/`: **detection-as-code** — recorded Sysmon/Suricata/Wazuh
  telemetry driven through the real pipeline, asserting the expected
  `UnifiedEvent → signal → incident` with the right ATT&CK mapping. References
  Atomic Red Team / Caldera tests **by ID only** (no exploit code). Emits a
  technique→detected→rule coverage report (currently 4/4, 100%).
- `scripts/replay.py`: replays that telemetry into a running stack so incidents
  appear live in the dashboard — the "see it work with no VMs" path.
- **CI** (`.github/workflows/ci.yml`): ruff + per-service pytest + the detection
  harness + frontend build/test + `docker compose build`.

## Cross-cutting (added continuously)
- CI (GitHub Actions): lint + type-check + tests + docker build.
- Structured logging, OpenTelemetry traces, per-service healthchecks.
- Architecture Decision Records in `docs/adr/`.
