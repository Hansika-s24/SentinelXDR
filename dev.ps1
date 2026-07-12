<#
    SentinelXDR dev helper for Windows (replaces the Makefile — no `make` needed).

    Usage (from this folder, in PowerShell):
        .\dev.ps1 install     # create .venv and install every service for testing
        .\dev.ps1 test        # run all Python test suites + the detection harness
        .\dev.ps1 lint        # ruff check the whole repo
        .\dev.ps1 up          # docker compose up --build (the full stack)
        .\dev.ps1 down        # stop the stack and delete its data
        .\dev.ps1 replay      # feed demo telemetry into a running stack
        .\dev.ps1 frontend    # install + test + build the React app

    If PowerShell blocks the script, run it once as:
        powershell -ExecutionPolicy Bypass -File .\dev.ps1 test
#>

param(
    [Parameter(Position = 0)]
    [ValidateSet('install', 'test', 'lint', 'up', 'down', 'replay', 'frontend',
        'sensors', 'ship', 'sensors-down', 'help')]
    [string]$Command = 'help'
)

$ErrorActionPreference = 'Stop'
$Root = $PSScriptRoot
$Venv = Join-Path $Root '.venv'
$Py = Join-Path $Venv 'Scripts\python.exe'

# Every Python service, in pipeline order.
$Services = @(
    'normalization', 'intel', 'enrichment', 'correlation', 'incident',
    'soar', 'ai-analyst', 'reporting', 'api-gateway'
)

function Find-Python {
    foreach ($cmd in @('python', 'py')) {
        if (Get-Command $cmd -ErrorAction SilentlyContinue) { return $cmd }
    }
    throw "Python not found. Install Python 3.11+ from https://www.python.org/downloads/ (tick 'Add to PATH')."
}

function Invoke-Install {
    if (-not (Test-Path $Py)) {
        Write-Host "Creating virtual environment (.venv)..." -ForegroundColor Cyan
        & (Find-Python) -m venv $Venv
    }
    Write-Host "Installing shared library + all services (this can take a few minutes)..." -ForegroundColor Cyan
    & $Py -m pip install --upgrade pip | Out-Null
    & $Py -m pip install -e (Join-Path $Root 'libs\sentinel_core')
    foreach ($s in $Services) {
        Write-Host "  installing $s" -ForegroundColor DarkGray
        & $Py -m pip install -e "$(Join-Path $Root "services\$s")[dev]"
    }
    & $Py -m pip install aiosqlite pytest pytest-anyio anyio ruff | Out-Null
    Write-Host "Install complete." -ForegroundColor Green
}

function Invoke-Test {
    if (-not (Test-Path $Py)) { Invoke-Install }
    $failed = @()
    foreach ($s in $Services) {
        Write-Host "== $s ==" -ForegroundColor Cyan
        Push-Location (Join-Path $Root "services\$s")
        & $Py -m pytest -q
        if ($LASTEXITCODE -ne 0) { $failed += $s }
        Pop-Location
    }
    Write-Host "== detections ==" -ForegroundColor Cyan
    Push-Location $Root
    & $Py -m pytest tests\detections -q
    if ($LASTEXITCODE -ne 0) { $failed += 'detections' }
    Pop-Location

    if ($failed.Count -gt 0) {
        Write-Host "FAILED: $($failed -join ', ')" -ForegroundColor Red
        exit 1
    }
    Write-Host "All Python suites passed." -ForegroundColor Green
}

function Invoke-Lint {
    if (-not (Test-Path $Py)) { Invoke-Install }
    & $Py -m ruff check (Join-Path $Root 'libs') (Join-Path $Root 'services') `
        (Join-Path $Root 'tests') (Join-Path $Root 'scripts')
}

function Invoke-Frontend {
    if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
        throw "npm not found. Install Node.js LTS from https://nodejs.org/ ."
    }
    Push-Location (Join-Path $Root 'services\frontend')
    npm install
    npm run test
    npm run build
    Pop-Location
}

function Assert-Docker {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        throw "Docker not found. Install Docker Desktop from https://www.docker.com/products/docker-desktop/ and make sure it is running."
    }
}

$SensorsCompose = Join-Path $Root 'lab\docker-compose.sensors.yml'

function Invoke-Sensors {
    Assert-Docker
    New-Item -ItemType Directory -Force (Join-Path $Root 'lab\suricata\logs') | Out-Null
    Write-Host "Starting the Suricata sensor stack (target + suricata + attacker)..." -ForegroundColor Cyan
    docker compose -f $SensorsCompose up --build -d
    Write-Host "Sensors running. Now run '.\dev.ps1 ship' to forward alerts into the pipeline." -ForegroundColor Green
}

function Invoke-Ship {
    if (-not (Test-Path $Py)) { Invoke-Install }
    $eve = Join-Path $Root 'lab\suricata\logs\eve.json'
    Write-Host "Shipping Suricata alerts from $eve -> http://localhost:8001" -ForegroundColor Cyan
    Write-Host "(Ctrl+C to stop; leave it running to keep feeding the dashboard)`n" -ForegroundColor DarkGray
    & $Py (Join-Path $Root 'scripts\ship_eve.py') --url http://localhost:8001 --file $eve --backfill
}

function Invoke-SensorsDown {
    Assert-Docker
    docker compose -f $SensorsCompose down
    Write-Host "Sensor stack stopped." -ForegroundColor Green
}

switch ($Command) {
    'install'  { Invoke-Install }
    'test'     { Invoke-Test }
    'lint'     { Invoke-Lint }
    'frontend' { Invoke-Frontend }
    'up'       { Assert-Docker; Push-Location $Root; docker compose up --build; Pop-Location }
    'down'     { Assert-Docker; Push-Location $Root; docker compose down -v; Pop-Location }
    'sensors'      { Invoke-Sensors }
    'ship'         { Invoke-Ship }
    'sensors-down' { Invoke-SensorsDown }
    'replay'   {
        if (-not (Test-Path $Py)) { Invoke-Install }
        & $Py (Join-Path $Root 'scripts\replay.py') @($args)
    }
    default {
        Write-Host "SentinelXDR dev helper. Commands:" -ForegroundColor Cyan
        Write-Host "  .\dev.ps1 install   install everything for local testing"
        Write-Host "  .\dev.ps1 test      run all Python tests + detection harness"
        Write-Host "  .\dev.ps1 lint      ruff check the repo"
        Write-Host "  .\dev.ps1 frontend  install + test + build the React app"
        Write-Host "  .\dev.ps1 up        docker compose up --build (full stack)"
        Write-Host "  .\dev.ps1 down      stop the stack + delete data"
        Write-Host "  .\dev.ps1 replay    feed demo telemetry into a running stack"
        Write-Host "  .\dev.ps1 sensors      start the Dockerized Suricata sensor (real IDS)"
        Write-Host "  .\dev.ps1 ship         forward Suricata alerts into the pipeline"
        Write-Host "  .\dev.ps1 sensors-down stop the sensor stack"
    }
}
