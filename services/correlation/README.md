# Correlation Service

Turns a stream of enriched events into **scored, MITRE-mapped Signals**.

## Pipeline (per enriched event)

```
dedup (dedup_key, sliding window)
   └─▶ add to correlation window
        └─▶ YAML rule engine ──▶ candidate Signals
             └─▶ MITRE ATT&CK mapper (technique -> name/tactic)
                  └─▶ TRANSPARENT risk score (breakdown attached)
                       └─▶ cooldown de-dup ──▶ signals stream
```

## The four pieces (all pure, all in `domain/`)

- **`dedup.py`** — collapses identical detections via `UnifiedEvent.dedup_key`
  over a time window, so a flapping sensor doesn't create a thousand incidents.
- **`rules.py`** — declarative YAML rules (`rules/detections.yaml`). A rule =
  `match` predicates + `group_by` + `threshold`. Add detections by editing YAML,
  never code.
- **`scoring.py`** — combines severity seed + intel verdicts + asset criticality
  + event frequency into a 0-100 score, and **returns the full `RiskBreakdown`**
  so every point is explainable.
- **`mitre.py`** — resolves technique IDs to names/tactics from a vendored ATT&CK
  subset (`data/attack_techniques.json`), so CI is offline. See
  `infrastructure/loaders.py` for the one-liner to regenerate the full map from
  `mitreattack-python`.

## Endpoints

```
GET  /api/v1/health                 -> {status, rules}
GET  /api/v1/rules                  -> loaded rules
POST /api/v1/correlate  (UnifiedEvent[]) -> Signal[]   # debug / harness
```

## Writing a rule

```yaml
- id: R010-my-detection
  title: "Human-readable name"
  severity: high
  mitre: ["T1059.001"]
  group_by: host          # host | dedup_key | dest_ip | actor
  threshold: 1
  match:
    category: ["process"]        # any-of
    tags_all: ["intel:malicious"]
    message_contains: "powershell"
    min_severity: medium
```

## Validate

```bash
pip install -e libs/sentinel_core -e "services/correlation[dev]"
cd services/correlation && pytest -q     # offline
ruff check src tests
```
