# Lab on 16 GB RAM — the container-first lightweight path

Hardware: Intel Core 7 150U, 16 GB RAM, no spare machine. The full 8-VM lab needs
32–48 GB, so we run a **smarter, lighter lab** that produces the same outcomes:
real telemetry, real detections, real attacks, real response.

## Core idea
Our platform is already the SIEM/XDR/SOAR brain + dashboard, so we do NOT run a
heavy Wazuh+Elastic stack. We feed our platform from lightweight sources.

```
1 Windows victim VM (Sysmon)  ─┐
Suricata + Zeek (Docker)       ├─► log shipper ─► our platform (Docker) = brain
Atomic Red Team / Caldera ─────┘                  + dashboard + SOAR
```

RAM at once: host ~5 + Docker ~4 + sensors ~1 + victim VM ~4 = ~14 GB. Fits.

## Stage A — the lightweight lab (fits 16 GB) — DO THIS
1. **Hypervisor**: install VirtualBox (free).
2. **Victim VM**: Windows 10/11 eval (free ISO) with **Sysmon** (SwiftOnSecurity
   config). Isolated VirtualBox internal/host-only network.
3. **Log shipper** (we write it): read Sysmon (and later Suricata/Zeek) JSON and
   POST to our `normalization` API — the same door `replay.py` uses.
4. **Network sensors**: run **Suricata** + **Zeek** as Docker containers.
5. **Attacks**: run **Atomic Red Team** / **Caldera** ON the victim VM (published
   tools only — no custom malware) → real telemetry → real incidents in our
   dashboard.
6. **Live integrations** (cheap wins): free intel API keys, Discord webhook,
   Ollama for real AI summaries.

## Stage B — heavy pieces (LATER: more RAM / spare PC / short cloud burst)
- Wazuh manager (single-node) for the "Wazuh SIEM" angle.
- OPNsense firewall + network segmentation.
- Active Directory domain controller + extra clients for AD-attack scenarios.
- Elastic/Kibana if wanted separately.

## How to frame it (portfolio)
"Containerized network sensors + a custom XDR brain instead of an off-the-shelf
SIEM" is a deliberate, modern architecture — not a compromise. Stage B items are
a documented roadmap, which itself shows planning maturity.

## Small code tasks along the way
- Log shipper (Sysmon/Suricata/Zeek → normalization API).
- Shodan intel source; User-Disable + IOC-Blacklist SOAR actions.

## First actions
1. Install VirtualBox.
2. Download a Windows 10/11 eval ISO.
3. Build the victim VM (2 vCPU, 4 GB RAM, isolated network).
Then we install Sysmon and wire the log shipper.
