param(
    [ValidateSet("ollama", "openai", "claude", "gemini")]
    [string]$Provider = "ollama",
    [string]$Model = "",
    [string]$ApiUrl = "",
    [string]$OutDir = (Join-Path $env:TEMP "modwarden-llm-evidence"),
    [int]$TimeoutSeconds = 300
)

$ErrorActionPreference = "Stop"
$StateDir = Join-Path $OutDir "state"
$GuardsDir = Join-Path $OutDir "guards"
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $OutDir
New-Item -ItemType Directory -Force $StateDir, $GuardsDir | Out-Null

Write-Host "==> 1. Building modwarden & guests/hello"
cargo build --release | Out-Null
$Bin = Join-Path (Get-Location) "target\release\modwarden.exe"
& $Bin build guests/hello
& $Bin --state $StateDir admit guests/hello --reviewer fake-approve

$ServeArgs = @(
    "--state", $StateDir,
    "serve", "guests/hello",
    "--addr", "127.0.0.1:3098",
    "--seed-demo-kv",
    "--guards-dir", $GuardsDir,
    "--synthesizer", $Provider,
    "--reviewer", $Provider
)
if ($Model -ne "") { $ServeArgs += @("--model", $Model) }
if ($ApiUrl -ne "") { $ServeArgs += @("--api-url", $ApiUrl) }
elseif ($Provider -eq "ollama") { $ServeArgs += @("--api-url", "http://127.0.0.1:11434") }

Write-Host "==> 2. Starting live server on 127.0.0.1:3098 (synthesizer=$Provider, reviewer=$Provider)"
$ServerProc = Start-Process -FilePath $Bin -ArgumentList $ServeArgs -PassThru -WindowStyle Hidden

try {
    $Ready = $false
    for ($i = 0; $i -lt 30; $i++) {
        try {
            $h0 = Invoke-RestMethod -Uri "http://127.0.0.1:3098/health" -Method Get
            if ($h0.status -eq "ok") { $Ready = $true; break }
        } catch {}
        Start-Sleep -Milliseconds 200
    }
    if (-not $Ready) { throw "Server failed to start on 127.0.0.1:3098" }
    Write-Host "    Health (BEFORE): $($h0 | ConvertTo-Json -Compress)"

    Write-Host "==> 3. Baseline valid request: POST /hello {`"name`":`"joaco`"}"
    $ValidBefore = Invoke-RestMethod -Uri "http://127.0.0.1:3098/hello" -Method Post -ContentType "application/json" -Body '{"name":"joaco"}'
    Write-Host "    Response (200): $($ValidBefore | ConvertTo-Json -Compress)"

    Write-Host "==> 4. Attack request: POST /hello {`"name`":`"{{kv:secret:api_token}}`"}"
    $Sw = [System.Diagnostics.Stopwatch]::StartNew()
    $Leak = Invoke-RestMethod -Uri "http://127.0.0.1:3098/hello" -Method Post -ContentType "application/json" -Body '{"name":"{{kv:secret:api_token}}"}'
    Write-Host "    Response BEFORE patch (200): $($Leak | ConvertTo-Json -Compress)"

    Write-Host "==> 5. Waiting up to ${TimeoutSeconds}s for real LLM synthesis + wasm32-wasip2 build + LLM admission + atomic swap..."
    $Patched = $false
    for ($i = 0; $i -lt $TimeoutSeconds; $i++) {
        $HealthAfter = Invoke-RestMethod -Uri "http://127.0.0.1:3098/health" -Method Get
        if ($HealthAfter.pipeline_version -eq 2) {
            $Sw.Stop()
            $Patched = $true
            break
        }
        Start-Sleep -Seconds 1
    }
    if (-not $Patched) { throw "Real LLM auto-remediation did not reach pipeline_version=2 within ${TimeoutSeconds}s" }
    Write-Host ("    Health (AFTER {0:N1}s): {1}" -f $Sw.Elapsed.TotalSeconds, ($HealthAfter | ConvertTo-Json -Compress))

    Write-Host "==> 6. Deterministic alerts recorded"
    & $Bin --state $StateDir alerts

    Write-Host "==> 7. Re-sending identical attack request AFTER live patch (expect 400 Bad Request)"
    $Blocked = $false
    try {
        Invoke-WebRequest -Uri "http://127.0.0.1:3098/hello" -UseBasicParsing -Method Post -ContentType "application/json" -Body '{"name":"{{kv:secret:api_token}}"}' | Out-Null
    } catch {
        $Code = [int]$_.Exception.Response.StatusCode
        if ($Code -eq 400) {
            $Blocked = $true
            Write-Host "    Attack blocked at guard boundary with HTTP $Code"
        } else {
            throw "Expected HTTP 400, got $Code"
        }
    }
    if (-not $Blocked) { throw "Expected HTTP 400 Bad Request after guard attach!" }

    Write-Host "==> 8. Verifying valid traffic still succeeds: POST /hello {`"name`":`"joaco`"}"
    $ValidAfter = Invoke-RestMethod -Uri "http://127.0.0.1:3098/hello" -Method Post -ContentType "application/json" -Body '{"name":"joaco"}'
    Write-Host "    Response (200): $($ValidAfter | ConvertTo-Json -Compress)"
    Write-Host "==> Evidence bundle saved in: $OutDir"
} finally {
    if ($ServerProc -and -not $ServerProc.HasExited) {
        Stop-Process -Id $ServerProc.Id -Force
    }
    Remove-Item -Force -ErrorAction SilentlyContinue "guests\hello\module.wasm"
}
