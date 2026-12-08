# Aegis: 1-hour AWS role credentials in THIS PowerShell window only (decision R1).
#
# Usage (dot-source it, so the credentials stay in this window):
#   . .\tools\aws-session.ps1 reader      # Aegis: discover, check, check-account, key-gate
#   . .\tools\aws-session.ps1 deployer    # OpenTofu: apply / destroy in lab\envs\real
#
# What it does:
# - asks for the aegis-operator access key ID and secret (hidden input) and the
#   6-digit MFA code from your authenticator app;
# - passes them on stdin (never as arguments) to backend\aegis\aws\session.py,
#   which calls sts:AssumeRole once (MFA, 3600 s, regional STS endpoint only);
# - puts the temporary credentials into this window's environment, removes any
#   AWS_PROFILE, and clears the operator key from memory;
# - prints only the role and the expiry time. No key, ID or account is shown.
# Nothing is written to disk. Close the window (or wait an hour) to end it.

param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("reader", "deployer")]
    [string]$Role
)

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
$python = Join-Path $repo "backend\.venv\Scripts\python.exe"

function ConvertFrom-AegisSecure([securestring]$s) {
    $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)
    try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
}

$keyId = ConvertFrom-AegisSecure (Read-Host "aegis-operator access key ID (hidden)" -AsSecureString)
$secret = ConvertFrom-AegisSecure (Read-Host "aegis-operator secret access key (hidden)" -AsSecureString)
$code = Read-Host "MFA code (6 digits)"

$request = @{ role = $Role; key_id = $keyId; secret = $secret; mfa_code = $code } | ConvertTo-Json -Compress
Remove-Variable keyId, secret -ErrorAction SilentlyContinue

Push-Location (Join-Path $repo "backend")
try {
    $raw = $request | & $python -m aegis.aws.session
} finally {
    Pop-Location
    Remove-Variable request -ErrorAction SilentlyContinue
}
$result = $raw | ConvertFrom-Json
Remove-Variable raw -ErrorAction SilentlyContinue

if ($result.error) {
    Write-Host "No credentials set: $($result.error)" -ForegroundColor Red
    return
}

Remove-Item Env:AWS_PROFILE -ErrorAction SilentlyContinue
$env:AWS_ACCESS_KEY_ID = $result.AWS_ACCESS_KEY_ID
$env:AWS_SECRET_ACCESS_KEY = $result.AWS_SECRET_ACCESS_KEY
$env:AWS_SESSION_TOKEN = $result.AWS_SESSION_TOKEN
$env:AEGIS_SESSION_ROLE = $Role
Write-Host "AWS session: role $Role, expires $($result.expires) (this window only)" -ForegroundColor Green
Remove-Variable result -ErrorAction SilentlyContinue
