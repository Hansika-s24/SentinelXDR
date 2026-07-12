# SentinelXDR — Architecture

## The core idea: one internal language

Sensors disagree about everything — field names, timestamp formats, severity
scales. If every downstream component had to understand every sensor, the system
would be unmaintainable. SentinelXDR solves this with a single internal model,
the **`UnifiedEvent`** (`libs/sentinel_core`), that every sensor is normalized
into. Everything past ingestion depends only on this contract.

The `UnifiedEvent` is ECS-inspired: typed sub-entities for host, user, process,
network endpoints, file, and network flow, plus analytics fields (`mitre`,
`observables`, `risk_score`, `tags`) that later stages populate. It always
retains the original record in `raw`, so nothing is ever lost and events can be
re-processed as detections improve.

## Pipeline

```
        ┌───────────┐   ┌────────────┐   ┌───────────┐   ┌────────────┐
sensors │ ingestion │──▶│ normalize  │──▶│  enrich   │──▶│ correlate  │──▶ ...
        └───────────┘   └────────────┘   └───────────┘   └────────────┘
                              │ Redis Stream: sentinel:events:normalized
                              ▼
          UnifiedEvent flows through every downstream service unchanged
```

Services communicate over **Redis Streams**, whose consumer groups let
enrichment and correlation scale horizontally and replay on failure. Structured
state (incidents, assets, cases) lives in **PostgreSQL**.

## Service map

| Service | Responsibility | Phase |
|---|---|---|
| `sentinel_core` (lib) | UnifiedEvent schema, shared config | 1 ✅ |
| `normalization` | Sensor formats → UnifiedEvent | 1 ✅ |
| `intel` | VT / AbuseIPDB / OTX / ThreatFox / GreyNoise / KEV / NVD aggregation + cache | 2 |
| `enrichment` | IOC + GeoIP + intel enrichment of events | 2 |
| `correlation` | Dedup, rule-based correlation, risk scoring, ATT&CK mapping | 3 |
| `incident` | Incident creation, timeline generation, TheHive/Cortex sync | 3 |
| `soar` | Playbooks, firewall blocking, Discord/Slack/email, Shuffle | 4 |
| `ai-analyst` | Ollama + Llama 3 incident summaries | 4 |
| `reporting` | Executive PDF reports | 5 |
| `api-gateway` | Aggregating BFF for the dashboard | 5 |
| `frontend` | React + TypeScript live dashboards, ATT&CK matrix | 5 |

## Clean architecture per service

Each service is layered so business rules never depend on frameworks or I/O:

- **domain** — pure rules (e.g. normalizers). No FastAPI, no Redis, no DB.
- **application** — use-case orchestration (`NormalizationService`).
- **api** — inbound HTTP adapter (FastAPI routers/DTOs).
- **infrastructure** — outbound adapters (Redis publisher, DB repositories).

Dependencies point inward. The application layer depends on an
`EventPublisher` *Protocol*, not a concrete Redis class, so transports can be
swapped (or faked in tests) without touching use cases — dependency inversion.

## Extensibility: adding a log source

1. Create `domain/normalizers/<source>.py` with a `BaseNormalizer` subclass.
2. Add it to `build_default_registry()`.
3. Write a fixture + test.

No existing normalizer or the service changes — Open/Closed in practice.

## Security posture (product security)

- Containers run as a non-root user.
- Secrets come from the environment (12-factor), never committed.
- Malformed records are isolated per-record in batches, so a hostile or broken
  sensor can't sink a whole ingestion batch or crash the service.
- The wire DTOs are separate from the internal model, so the public contract and
  domain model can evolve independently and input is validated at the boundary.
