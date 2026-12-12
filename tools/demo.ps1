# Aegis: local progress demo (decision E5).
#
# Before running: Moto is running on 127.0.0.1:5000 and the lab has been
# applied to it (`tofu apply` in lab\envs\emulator, your own step, asked first).
#
# Usage, from the repo root:
#   .\tools\demo.ps1            # fresh run: discover -> paths -> plans -> ledger -> export -> dashboard
#   .\tools\demo.ps1 -NoServe   # same, but don't start the dashboard
#
# Every step is local and read-only towards the lab: discovery only reads,
# and proof plans are a dry run (OPA decides; nothing is executed).
# It never runs tofu apply or destroy.

param([switch]$NoServe)

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
$python = Join-Path $repo "backend\.venv\Scripts\python.exe"

function Write-Step([string]$text) { Write-Host "`n== $text" -ForegroundColor Cyan }

function Invoke-Aegis([string[]]$aegisArgs) {
    & $python -m aegis @aegisArgs
    if ($LASTEXITCODE -ne 0) { throw "aegis $($aegisArgs -join ' ') failed (exit $LASTEXITCODE)" }
}

Write-Step "Checking for fix switches left from a session (decision R7-8)"
$fixFiles = Get-ChildItem (Join-Path $repo "lab\envs") -Recurse -Filter "fixes.auto.tfvars.json" -ErrorAction SilentlyContinue
if ($fixFiles) {
    Write-Host "A fixes.auto.tfvars.json is present ($($fixFiles.Directory.Name -join ', ')): the lab may not be in its known state." -ForegroundColor Red
    Write-Host "Run: backend\.venv\Scripts\python -m aegis fix-reset --env lab  (and/or --env replica), then re-apply." -ForegroundColor Red
    exit 1
}
Write-Host "none"

Write-Step "Checking the lab endpoint (127.0.0.1:5000)"
$probe = New-Object Net.Sockets.TcpClient
try { $probe.Connect("127.0.0.1", 5000) } catch {
    Write-Host "Nothing is listening on 127.0.0.1:5000. Start Moto and apply the lab first (see the header of this script)." -ForegroundColor Red
    exit 1
} finally { $probe.Dispose() }
Write-Host "ok"

Push-Location (Join-Path $repo "backend")
try {
    Write-Step "1/5 Discover (read-only)"
    $out = & $python -m aegis discover --target emulator
    $out | ForEach-Object { Write-Host $_ }
    if ($LASTEXITCODE -ne 0) { throw "discovery did not complete (exit $LASTEXITCODE)" }
    $m = [regex]::Match(($out -join "`n"), "run (\d{8}T\d{6}Z): status")
    if (-not $m.Success) { throw "could not find the run ID in the discovery output" }
    $run = $m.Groups[1].Value

    $snap = Get-Content (Join-Path "runs\$run" "snapshot.json") -Raw | ConvertFrom-Json
    if ($snap.resources.iam.users.Count -eq 0) {
        throw "the snapshot has no IAM users: is the lab applied to this Moto server?"
    }

    Write-Step "2/5 Attack paths, scores and ranking"
    Invoke-Aegis @("paths", $run, "--limit", "11")

    Write-Step "3/5 Proof plans, decided by OPA (dry run)"
    Invoke-Aegis @("prove-plan", $run)

    Write-Step "4/5 Evidence ledger"
    Invoke-Aegis @("verify-ledger")
    Invoke-Aegis @("ledger-stats")

    Write-Step "5/5 Dashboard data"
    Invoke-Aegis @("export-dashboard", $run)
} finally {
    Pop-Location
}

if ($NoServe) {
    Write-Host "`nDone. Start the dashboard later with: cd dashboard; npm run dev" -ForegroundColor Green
    exit 0
}

Write-Step "Starting the dashboard at http://127.0.0.1:5173 (Ctrl+C to stop)"
Push-Location (Join-Path $repo "dashboard")
try {
    Start-Process "http://127.0.0.1:5173"
    npm run dev
} finally {
    Pop-Location
}
