# Enrichment Service

Consumes normalized `UnifiedEvent`s, enriches them with threat intel + GeoIP,
and republishes onto the `enriched` stream for the correlation stage.

## Flow

```
normalized stream ──▶ extract observables ──▶ intel service (verdicts)
                                          └──▶ MaxMind GeoIP (country)
                                                     │
                                                     ▼
                          annotate observables / tags / geo_country / severity
                                                     │
                                                     ▼
                                             enriched stream
```

## What it adds to an event

- `observables`: every IP / domain / hash / CVE found (structured fields first,
  then a text sweep of message + raw).
- `tags`: `intel:malicious` / `intel:suspicious`, one `intel:<provider>` per
  flagging provider, and `geo:<CC>`.
- `destination_endpoint.geo_country`.
- Severity **escalation** (never downgrade) when intel says malicious.

## Design

- `domain/extract.py` and `domain/enricher.py` are **pure** — extraction and the
  fold of verdicts+geo into a new event, no I/O. That's where all the logic
  lives and where the tests aim.
- `infrastructure/intel_client.py` — `IntelClient` Protocol → `HttpIntelClient`
  (calls the intel service) or `StaticIntelClient` (tests). A failed intel call
  degrades to an UNKNOWN verdict.
- `infrastructure/geoip.py` — `GeoIpLookup` Protocol → MaxMind / Static / Null.
  Missing `.mmdb` ⇒ `NullGeoIp`, so geo is optional.
- `application/service.py` — `enrich_one` (reusable) + `run` (the consume/
  enrich/publish loop with at-least-once acks).

## Endpoints

```
GET  /api/v1/health
POST /api/v1/enrich   (body: UnifiedEvent) -> enriched UnifiedEvent
```

The POST endpoint enriches a single event synchronously — handy for the replay
demo and debugging without Redis.

## Configuration (env, `SENTINEL_` prefix)

`SENTINEL_INTEL_SERVICE_URL` (default `http://intel:8002`),
`SENTINEL_GEOIP_DB_PATH` (default `/data/GeoLite2-Country.mmdb`),
`SENTINEL_CONSUMER_GROUP`, `SENTINEL_MAX_OBSERVABLES_PER_EVENT`.

## GeoIP database (optional)

Get a free MaxMind licence key, download `GeoLite2-Country.mmdb`, and mount it
at `/data`. Without it the service runs fine; events just have no country.

## Validate

```bash
pip install -e libs/sentinel_core -e "services/enrichment[dev]"
cd services/enrichment && pytest -q      # offline, no Redis/intel needed
ruff check src tests
```
