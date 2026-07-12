<#
    ship_sysmon.ps1 — forward real Windows Sysmon telemetry into SentinelXDR.

    Run this ON the Windows victim VM (Sysmon must be installed). It reads Sysmon
    process-creation events (Event ID 1) from the Windows event log, converts each
    to the flat JSON the normalization service expects, and POSTs it to the
    pipeline running in Docker on your host. This is the real-telemetry equivalent
    of scripts/replay.py.

    Usage (in an ADMIN PowerShell on the victim VM):
        powershell -ExecutionPolicy Bypass -File .\ship_sysmon.ps1
        powershell -ExecutionPolicy Bypass -File .\ship_sysmon.ps1 -Url http://192.168.56.1:8001
        powershell -ExecutionPolicy Bypass -File .\ship_sysmon.ps1 -Once   # ship recent, then exit

    -Url        Base URL of the normalization service (default = VirtualBox
                host-only host IP). Change if your host IP differs.
    -Once       Ship the recent backlog once and exit (good for a quick test).
    -Backfill   How many recent events to send on startup (default 20).
#>

param(
    [string]$Url = "http://192.168.56.1:8001",
    [int]$IntervalSeconds = 5,
    [switch]$Once,
    [int]$Backfill = 20
)

$ErrorActionPreference = 'Stop'
$LogName = 'Microsoft-Windows-Sysmon/Operational'
$Endpoint = "$($Url.TrimEnd('/'))/api/v1/normalize"

function Test-SysmonLog {
    try { Get-WinEvent -ListLog $LogName -ErrorAction Stop | Out-Null; return $true }
    catch { return $false }
}

function Convert-SysmonEvent {
    param($EventObj)
    [xml]$xml = $EventObj.ToXml()
    $data = @{}
    foreach ($d in $xml.Event.EventData.Data) { $data[$d.Name] = $d.'#text' }
    return [ordered]@{
        EventID         = 1
        UtcTime         = $data['UtcTime']
        Computer        = $EventObj.MachineName
        User            = $data['User']
        Image           = $data['Image']
        CommandLine     = $data['CommandLine']
        ProcessId       = $data['ProcessId']
        ParentImage     = $data['ParentImage']
        ParentProcessId = $data['ParentProcessId']
        Hashes          = $data['Hashes']
    }
}

function Send-SysmonEvent {
    param($Raw)
    $body = @{ source = 'sysmon'; raw = $Raw } | ConvertTo-Json -Depth 6
    try {
        Invoke-RestMethod -Uri $Endpoint -Method Post -ContentType 'application/json' `
            -Body $body -TimeoutSec 10 | Out-Null
        Write-Host ("  shipped: {0}" -f $Raw.Image) -ForegroundColor Green
    }
    catch {
        Write-Host ("  FAILED to reach {0}: {1}" -f $Endpoint, $_.Exception.Message) -ForegroundColor Red
    }
}

if (-not (Test-SysmonLog)) {
    Write-Host "Sysmon log '$LogName' not found." -ForegroundColor Yellow
    Write-Host "Install Sysmon first (see docs/LAB-16GB-PATH.md), then rerun." -ForegroundColor Yellow
    exit 1
}

Write-Host "Shipping Sysmon Event ID 1  ->  $Endpoint" -ForegroundColor Cyan
Write-Host "(Ctrl+C to stop)`n" -ForegroundColor DarkGray

# Backfill the most recent events so you see data immediately.
$last = $null
$recent = Get-WinEvent -FilterHashtable @{LogName = $LogName; Id = 1 } -MaxEvents $Backfill `
    -ErrorAction SilentlyContinue | Sort-Object RecordId
foreach ($e in $recent) { Send-SysmonEvent (Convert-SysmonEvent $e); $last = $e.RecordId }

if ($Once) { Write-Host "`nDone (-Once)." -ForegroundColor Cyan; exit 0 }

# Then poll for new events and forward them as they happen.
while ($true) {
    Start-Sleep -Seconds $IntervalSeconds
    $new = Get-WinEvent -FilterHashtable @{LogName = $LogName; Id = 1 } -MaxEvents 200 `
        -ErrorAction SilentlyContinue | Sort-Object RecordId
    foreach ($e in $new) {
        if ($null -eq $last -or $e.RecordId -gt $last) {
            Send-SysmonEvent (Convert-SysmonEvent $e)
            $last = $e.RecordId
        }
    }
}
