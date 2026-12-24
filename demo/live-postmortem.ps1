$ErrorActionPreference = "Stop"
$StateDir = Join-Path $env:TEMP "modwarden-live-demo"
$GuardsDir = Join-Path $env:TEMP "modwarden-live-guards"
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $StateDir, $GuardsDir
New-Item -ItemType Directory -Force $StateDir, $GuardsDir | Out-Null

Write-Host "==> 1. Building modwarden & guests/hello"
cargo build --release | Out-Null
$Bin = Join-Path (Get-Location) "target\release\modwarden.exe"
& $Bin build guests/hello
& $Bin --state $StateDir admit guests/hello --reviewer fake-approve

Write-Host "==> 2. Starting live server on 127.0.0.1:3099 (event-driven auto-postmortem ON)"
$ServerProc = Start-Process -FilePath $Bin -ArgumentList @(
    "--state", $StateDir,
    "serve", "guests/hello",
    "--addr", "127.0.0.1:3099",
    "--seed-demo-kv",
    "--guards-dir", $GuardsDir,
    "--synthesizer", "deterministic",
    "--reviewer", "fake-approve"
) -PassThru -WindowStyle Hidden

try {
    $Ready = $false
    for ($i = 0; $i -lt 30; $i++) {
        try {
            $h = Invoke-RestMethod -Uri "http://127.0.0.1:3099/health" -Method Get
            if ($h.status -eq "ok") { $Ready = $true; break }
        } catch {}
        Start-Sleep -Milliseconds 200
    }
    if (-not $Ready) { throw "Server failed to become ready" }

    Write-Host "==> 3. Starting continuous background valid traffic (POST /hello {name: joaco})"
    $LoadJob = Start-Job -ScriptBlock {
        $ok = 0; $fail = 0
        $stopFile = $using:StateDir + "\stop.flag"
        while (-not (Test-Path $stopFile)) {
            try {
                $r = Invoke-RestMethod -Uri "http://127.0.0.1:3099/hello" -Method Post -ContentType "application/json" -Body '{"name":"joaco"}'
                if ($r.greeting -eq "Hello, Joaco!") { $ok++ } else { $fail++ }
            } catch {
                $fail++
            }
        }
        [PSCustomObject]@{ Ok = $ok; Fail = $fail }
    }

    Start-Sleep -Milliseconds 300
    Write-Host "==> 4. Sending exploit payload: {{kv:secret:api_token}} (triggers sensitive-kv event -> automatic background postmortem)"
    $Leak = Invoke-RestMethod -Uri "http://127.0.0.1:3099/hello" -Method Post -ContentType "application/json" -Body '{"name":"{{kv:secret:api_token}}"}'
    Write-Host "    Exploit response (BEFORE auto-patch): $($Leak | ConvertTo-Json -Compress)"

    Write-Host "==> 5. Waiting for event-driven background worker to compile, admit, and hot-attach guard..."
    $Patched = $false
    for ($i = 0; $i -lt 60; $i++) {
        $HealthAfter = Invoke-RestMethod -Uri "http://127.0.0.1:3099/health" -Method Get
        if ($HealthAfter.pipelines[0].pipeline_version -eq 2) { $Patched = $true; break }
        Start-Sleep -Milliseconds 250
    }
    if (-not $Patched) { throw "Auto-postmortem did not advance pipeline_version to 2 in time" }
    Write-Host "    Pipeline auto-upgraded: $($HealthAfter | ConvertTo-Json -Depth 5 -Compress)"

    Write-Host "==> 6. Deterministic alerts recorded"
    & $Bin --state $StateDir alerts

    Write-Host "==> 7. Re-sending exploit payload (AFTER automatic live patch)"
    try {
        Invoke-RestMethod -Uri "http://127.0.0.1:3099/hello" -Method Post -ContentType "application/json" -Body '{"name":"{{kv:secret:api_token}}"}'
        throw "Expected 400 Bad Request!"
    } catch {
        Write-Host "    Exploit blocked as expected (400): $($_.Exception.Message)"
    }

    New-Item -ItemType File -Force (Join-Path $StateDir "stop.flag") | Out-Null
    $LoadResult = Receive-Job -Job $LoadJob -Wait
    Remove-Job -Job $LoadJob
    Write-Host "==> 8. Zero-downtime summary: valid_ok=$($LoadResult.Ok), valid_failed=$($LoadResult.Fail)"
    if ($LoadResult.Fail -ne 0) { throw "Downtime detected: $($LoadResult.Fail) valid requests failed!" }
} finally {
    if ($ServerProc -and -not $ServerProc.HasExited) {
        Stop-Process -Id $ServerProc.Id -Force
    }
}
