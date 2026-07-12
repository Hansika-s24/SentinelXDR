#!/usr/bin/env python3
"""Ship Suricata EVE JSON alerts into SentinelXDR (the Linux victim path).

Tails Suricata's ``eve.json`` and POSTs each ``event_type == "alert"`` record to
the normalization service, so real IDS detections flow through the whole pipeline
into your dashboard. This is the Linux counterpart of ``scripts/ship_sysmon.ps1``.

Standard library only — runs on a stock Ubuntu with no pip installs.

Run this ON the Ubuntu victim VM:
    python3 ship_eve.py --url http://192.168.56.1:8001
    python3 ship_eve.py --url http://192.168.56.1:8001 --backfill   # also send existing alerts
"""

from __future__ import annotations

import argparse
import json
import time
import urllib.error
import urllib.request
from pathlib import Path


def post(endpoint: str, source: str, raw: dict) -> bool:
    body = json.dumps({"source": source, "raw": raw}).encode()
    req = urllib.request.Request(
        endpoint,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return 200 <= resp.status < 300
    except (urllib.error.URLError, OSError) as exc:
        print(f"  FAILED to reach {endpoint}: {exc}")
        return False


def tail(path: str, from_start: bool):
    """Yield lines as they are appended to a growing file (like ``tail -f``)."""
    with open(path) as handle:
        if not from_start:
            handle.seek(0, 2)  # jump to end; only new alerts from now on
        while True:
            line = handle.readline()
            if not line:
                time.sleep(0.5)
                continue
            yield line


def main() -> None:
    parser = argparse.ArgumentParser(description="Ship Suricata alerts to SentinelXDR")
    parser.add_argument("--url", default="http://192.168.56.1:8001", help="normalization base URL")
    parser.add_argument("--file", default="/var/log/suricata/eve.json", help="eve.json path")
    parser.add_argument("--backfill", action="store_true", help="also ship alerts already in the file")
    args = parser.parse_args()

    endpoint = args.url.rstrip("/") + "/api/v1/normalize"
    path = Path(args.file)
    # Suricata may still be starting; wait for eve.json rather than erroring out.
    waited = 0
    while not path.exists():
        if waited == 0:
            print(f"Waiting for {path} to appear (is the sensor stack up?)...")
        time.sleep(2)
        waited += 2
        if waited >= 120:
            print("Gave up waiting for eve.json. Run '.\\dev.ps1 sensors' first.")
            raise SystemExit(1)

    print(f"Shipping Suricata alerts from {path}  ->  {endpoint}")
    print("(Ctrl+C to stop)\n")

    count = 0
    for line in tail(str(path), from_start=args.backfill):
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if record.get("event_type") != "alert":
            continue
        if post(endpoint, "suricata", record):
            count += 1
            signature = record.get("alert", {}).get("signature", "alert")
            print(f"  shipped [{count}]: {signature}")


if __name__ == "__main__":
    main()
