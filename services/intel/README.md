# Intel Service

A unified threat-intelligence client layer. It fans a single observable out
across many providers, caches each answer, and returns one **explainable**
`Verdict` that lists exactly which provider said what.

## Providers

| Provider | Observables | Key | Notes |
|---|---|---|---|
| VirusTotal | ip, domain, hash | required | engine detection counts |
| AbuseIPDB | ip | required | abuse confidence score |
| AlienVault OTX | ip, domain, hash | required | community pulse count |
| ThreatFox (abuse.ch) | ip, domain, hash, url | required (Auth-Key) | known-IOC database |
| GreyNoise Community | ip | optional | scanner classification |
| CISA KEV | cve | none | actively-exploited feed |
| NVD | cve | optional | CVSS severity context |

**No key required to run.** Any provider without its key marks itself
`disabled` and is skipped; the rest still answer. The whole test suite runs with
no keys and no network.

## Design

Clean architecture, dependencies pointing inward:

- `domain/` — pure. `base.py` defines the `ThreatIntelSource` Protocol and a
  `BaseSource` template that turns any provider failure into a well-formed
  `UNKNOWN` report (graceful degradation). `aggregate.py` is the pure
  many-reports → one-verdict policy. `sources/` is one file per provider.
- `application/` — `IntelService` fans out with `asyncio.gather`, wrapping each
  provider call in the cache.
- `infrastructure/` — `http.py` (rate limiter + retry/backoff), `cache.py`
  (`IntelCache` Protocol → Redis or in-memory).
- `api/` — thin FastAPI adapter: `/enrich/{ip,hash,domain,cve}`.

## Endpoints

```
GET /api/v1/health                     -> {status, providers[]}
GET /api/v1/providers                  -> enabled providers
GET /api/v1/enrich/ip?ip=...           -> Verdict
GET /api/v1/enrich/hash?hash=...       -> Verdict
GET /api/v1/enrich/domain?domain=...   -> Verdict
GET /api/v1/enrich/cve?cve=...         -> Verdict
```

## Configuration (env, `SENTINEL_` prefix)

`SENTINEL_VIRUSTOTAL_API_KEY`, `SENTINEL_ABUSEIPDB_API_KEY`,
`SENTINEL_OTX_API_KEY`, `SENTINEL_THREATFOX_AUTH_KEY`,
`SENTINEL_GREYNOISE_API_KEY`, `SENTINEL_NVD_API_KEY`,
`SENTINEL_INTEL_CACHE_TTL`, `SENTINEL_INTEL_MIN_INTERVAL`.

## Validate

```bash
pip install -e libs/sentinel_core -e "services/intel[dev]"
cd services/intel && pytest -q          # 19 tests, offline
ruff check src tests

# live (needs Redis + optionally keys):
uvicorn intel.main:app --port 8002
curl "http://localhost:8002/api/v1/enrich/cve?cve=CVE-2021-44228"
```
