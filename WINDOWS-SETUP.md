# Windows Setup — from zero to running

New to this? Follow these steps in order. You do **not** need `make` or `choco`.

---

## What you need to download

| Tool | Required? | Why | Link |
|---|---|---|---|
| **Docker Desktop** | **Yes** (to run the app) | Runs all 10 services with one command | https://www.docker.com/products/docker-desktop/ |
| Python 3.11+ | Only for running tests locally | You already have 3.14 installed | https://www.python.org/downloads/ |
| Node.js LTS | Only for frontend dev | You already have v24 installed | https://nodejs.org/ |
| Git | Only to publish to GitHub | Version control + upload | https://git-scm.com/download/win |

**If you just want to run and demo the project: install Docker Desktop and stop there.**
Docker builds Python and Node inside containers for you.

---

## Step 0 — Install WSL 2 (required before Docker will start)

Docker Desktop on Windows runs on WSL 2. If it isn't installed, Docker shows
**"Docker Desktop is unable to start."** Install it once:

1. Open PowerShell **as Administrator** (Start → type PowerShell → right-click →
   Run as administrator).
2. Run:
   ```powershell
   wsl --install
   ```
3. **Restart your PC.**
4. If a WSL/Ubuntu window asks for a username/password, set one or just close it —
   Docker doesn't need it.

If `wsl --install` errors, run these (still as admin) and restart:
```powershell
dism.exe /online /enable-feature /featurename:Microsoft-Windows-Subsystem-Linux /all /norestart
dism.exe /online /enable-feature /featurename:VirtualMachinePlatform /all /norestart
wsl --set-default-version 2
```
Still failing after a restart usually means CPU virtualization is disabled in
BIOS — enable "Virtualization"/"SVM"/"VT-x" there.

## Step 1 — Install Docker Desktop

1. Download from the link above and run the installer.
2. Keep "Use WSL 2" ticked when asked.
3. Restart your PC if it asks.
4. Launch **Docker Desktop** and wait until it says **"Engine running"** (bottom-left is green).
5. Verify in PowerShell:
   ```powershell
   docker --version
   docker compose version
   ```
   Both should print a version. If `docker` isn't recognized, close and reopen PowerShell, and make sure Docker Desktop is running.

---

## Step 2 — Run the whole platform

Open PowerShell in this folder and run:

```powershell
cd C:\Users\hansi\Downloads\SentinelXDR\sentinelxdr-phase1\sentinelxdr
.\dev.ps1 up
```

(That's the same as `docker compose up --build`.) The **first run takes several
minutes** — it downloads base images and builds every service. You'll see a lot
of log output; that's normal. Leave this window open — it's the running app.

When it settles, open your browser to **http://localhost:5173** and log in:

- Username: `admin`
- Password: `sentinel`

The dashboard will be empty at first — nothing has attacked the system yet.

---

## Step 3 — Make incidents appear (the demo)

Open a **second** PowerShell window (leave the first running) and run:

```powershell
cd C:\Users\hansi\Downloads\SentinelXDR\sentinelxdr-phase1\sentinelxdr
.\dev.ps1 replay
```

This replays recorded attack telemetry (PowerShell abuse, C2 beacon, Log4Shell
exploit, SSH brute force) into the pipeline. Refresh the dashboard — incidents
appear, the **MITRE ATT&CK matrix lights up**, and clicking an incident shows its
timeline and AI summary.

For a continuous live demo: `.\dev.ps1 replay --loop`

To stop everything: go to the first window and press `Ctrl+C`, then run
`.\dev.ps1 down` to clean up.

---

## Step 4 (optional) — Run the tests without Docker

You already have a `.venv` set up. To run the automated tests:

```powershell
.\dev.ps1 test        # ~100 Python tests + the detection harness
.\dev.ps1 lint        # code-quality check
.\dev.ps1 frontend    # build + test the React app (needs Node)
```

If PowerShell complains about running scripts, use this form once:
```powershell
powershell -ExecutionPolicy Bypass -File .\dev.ps1 test
```

---

## Step 5 (optional) — Publish to GitHub

1. Install Git (link above), then in PowerShell:
   ```powershell
   git init
   git add .
   git commit -m "SentinelXDR: full XDR/SOAR platform"
   ```
2. Create an empty repo on github.com (no README), then:
   ```powershell
   git remote add origin https://github.com/<your-username>/SentinelXDR.git
   git branch -M main
   git push -u origin main
   ```
   GitHub Actions will automatically run all the tests on every push.

---

## Optional live upgrades (not required)

- **Real threat intel:** copy `.env.example` to `.env`, paste in any free API keys
  (VirusTotal, AbuseIPDB, etc.), and restart with `.\dev.ps1 up`. Without keys the
  system still works — those providers just stay disabled.
- **Real AI summaries:** install Ollama (https://ollama.com/), run
  `ollama pull llama3`. Without it, summaries use a built-in template.

---

## Troubleshooting

- **"docker not recognized"** → Docker Desktop isn't running, or reopen PowerShell.
- **Port already in use** → something else uses 5173/8000/5432. Stop it, or change
  the port on the left side of `"5173:80"` in `docker-compose.yml`.
- **First `up` is slow / looks stuck** → it's downloading and building. Give it
  5–10 minutes the first time; later runs are fast.
- **Frontend shows a login error** → make sure `.\dev.ps1 up` finished and the
  `api-gateway` container is running (`docker compose ps`).
