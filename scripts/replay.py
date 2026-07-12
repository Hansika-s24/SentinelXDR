"""Replay recorded telemetry into a running SentinelXDR stack.

This is how you *see the whole pipeline work with no VMs and no attack lab*: it
posts captured Sysmon/Suricata/Wazuh records to the normalization service, which
publishes them onto the Redis stream. Enrichment -> correlation -> incident then
process them, and incidents appear live in the dashboard.

Usage:
    python scripts/replay.py                      # replay the bundled scenario
    python scripts/replay.py --url http://localhost:8001
    python scripts/replay.py --loop --interval 5  # keep replaying for a live demo

Requires only `httpx` and a running stack (`docker compose up`).
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import httpx

# The bundled scenario reuses the detection-harness fixtures — the same telemetry
# the CI detection tests assert on, so a live replay mirrors what CI proves.
_FIXTURES = Path(__file__).resolve().parents[1] / "tests" / "detections" / "fixtures"

SCENARIO: list[tuple[str, str]] = [
    ("sysmon", "sysmon_powershell_t1059_001.json"),
    ("suricata", "suricata_c2_t1071.json"),
    ("suricata", "suricata_exploit_t1190.json"),
    ("wazuh", "wazuh_bruteforce_t1110.json"),
]


def _load(name: str) -> dict:
    return json.loads((_FIXTURES / name).read_text())


def replay_once(base_url: str) -> None:
    with httpx.Client(timeout=10.0) as client:
        for source, fixture in SCENARIO:
            resp = client.post(
                f"{base_url}/api/v1/normalize",
                json={"source": source, "raw": _load(fixture)},
            )
            status = "ok" if resp.status_code == 200 else f"HTTP {resp.status_code}"
            print(f"  -> {source:<9} {fixture:<40} {status}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Replay telemetry into SentinelXDR")
    parser.add_argument(
        "--url", default="http://localhost:8001", help="normalization base URL"
    )
    parser.add_argument("--loop", action="store_true", help="replay repeatedly")
    parser.add_argument(
        "--interval", type=float, default=5.0, help="seconds between loops"
    )
    args = parser.parse_args()

    print(f"Replaying {len(SCENARIO)} records to {args.url} ...")
    while True:
        replay_once(args.url)
        if not args.loop:
            break
        time.sleep(args.interval)
    print("Done. Open the dashboard (http://localhost:5173) to see the incidents.")


if __name__ == "__main__":
    main()
