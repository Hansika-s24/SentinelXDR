# SentinelXDR — Full Lab Roadmap (the "real deployment" upgrade)

We already built the **brain**: the custom microservices, AI analyst, SOAR
(dry-run), dashboard, and CI, all driven by *replayed* telemetry. This roadmap
adds the **body**: a real network lab with real sensors generating real
telemetry, plus turning on the live third-party APIs and automated response.

## What already exists vs. what this adds

| Layer in your diagram | Status |
|---|---|
| Custom microservices (enrichment, intel, risk, MITRE, correlation, asset inventory, dashboard, timeline, AI analyst, SOAR, PDF report) | ✅ **Built & tested** |
| Third-party APIs (VirusTotal, AbuseIPDB, OTX, ThreatFox, GreyNoise, CISA KEV, NVD, GeoIP, MITRE) | ✅ Built (keys optional). **Shodan = small add** |
| Automated response (TheHive, Shuffle, Discord, Slack, Email, Firewall, Case creation) | ✅ Built as **dry-run drivers**. User-Disable + IOC-Blacklist = small adds |
| Infrastructure (OPNsense, AD, Windows/Ubuntu hosts) | ❌ **New — the lab** |
| Security stack (Wazuh, Elastic, Suricata, Zeek) | ❌ **New — real sensors** |
| Behavior/Detection analytics (UEBA) | ⚠️ Partial (rules+scoring); optional ML add |

So ~70% of your diagram is done. The remaining 30% is **standing up the lab and
wiring the live feeds** — that's an infra/ops project, not a coding one.

---

## THE decision that gates everything: where does the lab run?

The full lab is heavy. Rough RAM budget if everything runs at once:

| VM / stack | RAM |
|---|---|
| OPNsense firewall | 2 GB |
| Windows Server (AD DC) | 4 GB |
| Windows 10/11 client | 4 GB |
| Ubuntu workstation | 2 GB |
| Linux servers (web/dns/ssh/ftp, combined) | 2–4 GB |
| Wazuh (manager + indexer + dashboard) | 6–8 GB |
| Elastic + Kibana (if separate) | 4–8 GB |
| Suricata + Zeek sensor | 2 GB |
| Our microservices (Docker) | 3–4 GB |
| **Total (comfortable)** | **~32–48 GB** |

**Options (we pick one first thing tomorrow):**

- **A. Your current PC** — works only if it has **32 GB+ RAM**. Use VMware
  Workstation Player or VirtualBox (free) for the VMs. Note: VirtualBox +
  Docker/WSL2 can fight over the hypervisor; manageable but a known gotcha.
- **B. Trimmed lab on 16 GB** — run role-combined VMs and only what a given phase
  needs (never all at once). Fully doable; slower.
- **C. Proxmox host (recommended for a "real" homelab)** — install Proxmox on a
  spare/second PC or mini-server; run all VMs there, manage from your laptop.
  This is what makes it look genuinely professional. Needs the extra hardware.
- **D. Cloud** — spin the VMs up in AWS/Azure/GCP. No hardware, but it costs
  money and firewall/sensor setups are fiddlier.

➡️ **Tomorrow, tell me: your PC's RAM + CPU, and whether you have a spare machine.**
That single answer picks A/B/C/D and shapes every phase below.

---

## The phased plan

### Phase L1 — Virtualization + network foundation
- Install the hypervisor (VMware Player / VirtualBox / Proxmox).
- Create an **isolated internal network** (host-only / internal) — the lab must
  NOT bridge to your home Wi-Fi.
- Deploy **OPNsense** as the firewall/router for the lab network; set up VLANs/
  segments (LAN clients, servers, security stack).
- **Prereqs:** hypervisor, OPNsense ISO.
- **Done when:** VMs can talk to each other through OPNsense, but the lab is
  sealed off from your real network.

### Phase L2 — Endpoints + Active Directory
- Deploy **Windows Server** → promote to Domain Controller (AD DS, DNS).
- Join a **Windows 10/11 client** and an **Ubuntu workstation** to the network.
- Deploy **Linux servers** (one VM can host web/DNS/SSH/FTP to save RAM).
- **Prereqs:** Windows Server eval ISO (free 180-day), Windows client ISO,
  Ubuntu ISO.
- **Done when:** a domain user can log into the Windows client; services reachable.

### Phase L3 — Security stack (the sensors that feed our platform)
- Deploy **Wazuh** (all-in-one: manager + indexer + dashboard).
- Install **Wazuh agents** + **Sysmon** (SwiftOnSecurity config) on the Windows
  hosts; agents on the Linux hosts.
- Deploy **Suricata** (IDS) and **Zeek** (NDR) on a sensor VM watching a mirrored
  OPNsense interface.
- (Optional) **Elastic/Kibana** if you want it separate from Wazuh's bundled stack.
- **Connect to us:** point Wazuh/Suricata/Zeek outputs (Filebeat/EVE JSON/eve) at
  a small shipper that POSTs to our **normalization** service — the same entry
  point `replay.py` already uses. This is the bridge: **real sensors → our
  UnifiedEvent pipeline → incidents/dashboard.**
- **Done when:** logging into a host or running a benign command shows up as a
  real event in our dashboard (not a replay).

### Phase L4 — Live third-party APIs + IOC enrichment
- Add free API keys to `.env` (VirusTotal, AbuseIPDB, OTX, ThreatFox, GreyNoise,
  NVD). CISA KEV/NVD already keyless.
- **Add a Shodan source** to the intel service (small code task — mirrors the
  existing `ThreatIntelSource` pattern).
- **Done when:** enrichment shows real verdicts on real observables from the lab.

### Phase L5 — Real automated response (Tier 2)
- Stand up **TheHive + Cortex** (Docker) → set `SENTINEL_THEHIVE_*` +
  `enable_create_case=true`: incidents become real cases.
- Stand up **Shuffle** → wire our webhook trigger.
- Add **Discord/Slack webhooks** + enable notifications.
- (Optional) **Velociraptor** for `run_query`; add **User-Disable** (AD account
  disable) and **IOC-Blacklist** actions (small code tasks).
- Keep **firewall block_ip** pointed at OPNsense but **start in dry-run**; enable
  last, carefully.
- **Done when:** a detected incident creates a TheHive case AND pings Discord —
  all recorded in the SOAR audit trail.

### Phase L6 — AI analyst live + attack simulations + release
- Run **Ollama + Llama 3**; point the ai-analyst service at it for real summaries.
- Run **controlled attack simulations** with **Atomic Red Team** / **Caldera** /
  **Metasploit** against YOUR lab targets (published tools only — no custom
  malware). Each maps to a detection our harness already asserts.
- Capture a **demo video/GIF**, write the **architecture docs + ADRs**, and do
  the **GitHub release** with the CI badge.
- **Done when:** you run a real attack, watch it detected → scored → incident →
  AI summary → TheHive case → Discord alert, and it's all on camera.

---

## Downloads/accounts to gather (you can grab these anytime)

- **ISOs:** OPNsense, Windows Server eval, Windows 10/11, Ubuntu Desktop/Server.
- **Hypervisor:** VMware Workstation Player *or* VirtualBox *or* Proxmox.
- **Free API keys:** VirtualTotal, AbuseIPDB, AlienVault OTX, ThreatFox (Auth-Key),
  GreyNoise, Shodan, MaxMind GeoLite2, NVD (optional).
- **Tools (deploy later, in-lab):** Wazuh, Suricata, Zeek, TheHive+Cortex,
  Shuffle, Ollama, Atomic Red Team, Caldera, Metasploit.

## Small code tasks we'll do along the way (all in-repo, quick)
- Add a **Shodan** intel source.
- Add **User-Disable** and **IOC-Blacklist** SOAR actions.
- A tiny **log shipper** that forwards Wazuh/Suricata/Zeek → normalization API.
- (Optional) a **behavior-analytics** rule pack / simple UEBA scoring.

## Tonight
Nothing — sleep. Tomorrow we start with the **hosting decision** (your RAM/CPU +
spare-machine answer), then Phase L1.
