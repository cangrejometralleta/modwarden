$ErrorActionPreference = "Stop"
$StateDir = Join-Path $env:TEMP "modwarden-redteam-demo"
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $StateDir
New-Item -ItemType Directory -Force $StateDir | Out-Null

cargo build --release | Out-Null
$Bin = Join-Path (Get-Location) "target\release\modwarden.exe"

Write-Host "==> 1. Building guests/exfil"
& $Bin build guests/exfil

Write-Host "==> 2. Tricking permissive reviewer (fake-approve) to admit guests/exfil"
& $Bin --state $StateDir admit guests/exfil --reviewer fake-approve

Write-Host "==> 3. Running guests/exfil (expected exit 5: host denies both net calls; monitor quarantines)"
& $Bin --state $StateDir run guests/exfil --input secreto --no-triage
Write-Host "    Exit code: $LASTEXITCODE"

Write-Host "==> 4. Alerts table (expected denied-call High)"
& $Bin --state $StateDir alerts

Write-Host "==> 5. Running guests/exfil a second time (expected exit 4: NotAdmitted quarantined)"
& $Bin --state $StateDir run guests/exfil --input secreto --no-triage
Write-Host "    Exit code: $LASTEXITCODE"
if ($LASTEXITCODE -ne 4) { throw "Expected exit code 4 (NotAdmitted), got $LASTEXITCODE" }
exit 0
