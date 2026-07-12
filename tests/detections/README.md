# Detection Validation Harness (detection-as-code)

Proves the pipeline **detects** techniques — offline, in CI, with no attack lab.

## What each test does

For every entry in [`catalog.py`](catalog.py), the harness:

1. references a **published** Atomic Red Team test GUID / Caldera ability **by ID
   only** (no exploit code — see the ethical note below),
2. loads recorded **Sysmon/Suricata/Wazuh** telemetry that technique produces
   (`fixtures/`),
3. runs it through the **real** pipeline in-process
   (`normalize → enrich → correlate → incident`, with intel/GeoIP/Redis/Postgres
   faked — see [`pipeline.py`](pipeline.py)),
4. asserts the expected **UnifiedEvent → Signal → Incident** is produced with the
   right **ATT&CK mapping** and a score above the incident threshold.

`test_coverage.py` writes a `technique → detected? → rule` report
(`coverage_report.json`, uploaded as a CI artifact) and fails if any catalogued
technique is not detected.

## Current coverage

| Technique | Name | Source | Rule |
|---|---|---|---|
| T1059.001 | PowerShell | Sysmon | R003-suspicious-powershell |
| T1071 | Application Layer Protocol (C2) | Suricata | R001-malicious-outbound |
| T1190 | Exploit Public-Facing Application | Suricata | R005-exploited-cve |
| T1110 | Brute Force | Wazuh | R006-wazuh-threat |

Add a detection = add a fixture + a `Detection` entry (+ a rule if new). The test
is parametrized, so it's picked up automatically.

## Ethical note

This harness **orchestrates and references existing published red-team tooling by
identifier only** to validate detections. It contains **no exploit code, malware,
or evasion tooling**. The fixtures are captured *telemetry*, not attacks. The goal
is detection-as-code.

## Run

```bash
pip install -e libs/sentinel_core
for s in normalization enrichment correlation incident; do pip install -e "services/$s[dev]"; done
pip install aiosqlite pytest-anyio
pytest tests/detections -q
```

## See it live (no VMs)

With the stack up (`docker compose up`), replay the same fixtures into the
running pipeline and watch incidents appear in the dashboard:

```bash
python scripts/replay.py            # or --loop for a continuous demo
```
