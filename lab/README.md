# SentinelXDR Lab — Dockerized Suricata sensor

Real network-intrusion detection with **no VM** — perfect for a 16 GB laptop.
Everything runs as Docker containers on the host (fast, via WSL2), producing
**real Suricata alerts** that flow through the full pipeline into your dashboard.

## What it is

`docker-compose.sensors.yml` runs three small containers:

| Container | Role |
|---|---|
| `sensor-target` | an nginx the attacker talks to (gives Suricata real HTTP to inspect, fully offline) |
| `suricata` | monitors its interface with `suricata/custom.rules`, writes `suricata/logs/eve.json` |
| `attacker` | shares Suricata's network namespace and generates malicious traffic every 15 s |

The attacker simulates: a **C2 beacon**, a **Log4Shell** exploit header, an
**EICAR** download, and a **known-bad DNS** lookup. Suricata alerts on each; the
host shipper (`scripts/ship_eve.py`) forwards those alerts to the normalization
service, and the pipeline turns HIGH-severity alerts into **incidents**
(correlation rule `R007-high-severity-ids`).

## Run it (3 commands)

```powershell
# 1. Main stack must be running (rebuild picks up the new R007 rule):
.\dev.ps1 up

# 2. In a second window: start the sensor stack
.\dev.ps1 sensors

# 3. In that window (or a third): forward alerts into the pipeline
.\dev.ps1 ship
```

Then open the dashboard at **http://localhost:5173** — within ~30 seconds you'll
see real IDS events, signals, incidents, and the MITRE ATT&CK matrix lighting up
on T1071 (C2). Leave `ship` running to keep feeding it.

Stop the sensors with:
```powershell
.\dev.ps1 sensors-down
```

## Tuning the attacks

Edit `suricata/custom.rules` to add detections, or edit the `attacker` command in
`docker-compose.sensors.yml` to change what traffic is generated. Rebuild with
`.\dev.ps1 sensors`.

## Notes

- Fully offline — no internet or API keys required.
- `priority:1` rules map to HIGH severity in the pipeline and create incidents;
  `priority:2` map to MEDIUM (visible as events/signals).
- This is the "Stage A" network-sensor piece of `docs/LAB-16GB-PATH.md`. The
  endpoint (Windows/Linux host) piece is deferred to Stage B.
