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
$TimelinePath = Join-Path $OutDir "timeline.jsonl"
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

function Send-ExploitProbe {
    try {
        $r = Invoke-WebRequest -Uri "http://127.0.0.1:3098/hello" -UseBasicParsing -Method Post -ContentType "application/json" -Body '{"name":"{{kv:secret:api_token}}"}'
        return [PSCustomObject]@{ Status = [int]$r.StatusCode; Body = $r.Content }
    } catch {
        $resp = $_.Exception.Response
        $code = if ($resp) { [int]$resp.StatusCode } else { -1 }
        $body = if ($_.ErrorDetails -and $_.ErrorDetails.Message) {
            $_.ErrorDetails.Message
        } elseif ($resp) {
            $sr = New-Object System.IO.StreamReader($resp.GetResponseStream())
            $sr.ReadToEnd()
        } else {
            $_.Exception.Message
        }
        return [PSCustomObject]@{ Status = $code; Body = $body }
    }
}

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
    Write-Host "    Health (BEFORE): $($h0 | ConvertTo-Json -Depth 5 -Compress)"

    Write-Host "==> 3. Starting continuous background valid traffic (POST /hello {`"name`":`"joaco`"})"
    $OkFile = Join-Path $OutDir "valid_ok.count"
    $FailFile = Join-Path $OutDir "valid_fail.count"
    $StopFile = Join-Path $OutDir "stop.flag"
    Set-Content -Path $OkFile -Value "0"
    Set-Content -Path $FailFile -Value "0"

    $LoadJob = Start-Job -ScriptBlock {
        param($OkPath, $FailPath, $StopPath)
        $ok = 0
        $fail = 0
        while (-not (Test-Path $StopPath)) {
            try {
                $r = Invoke-RestMethod -Uri "http://127.0.0.1:3098/hello" -Method Post -ContentType "application/json" -Body '{"name":"joaco"}'
                if ($r.greeting -eq "Hello, Joaco!") { $ok++ } else { $fail++ }
            } catch {
                $fail++
            }
            if ((($ok + $fail) % 10) -eq 0) {
                [System.IO.File]::WriteAllText($OkPath, "$ok")
                [System.IO.File]::WriteAllText($FailPath, "$fail")
            }
            Start-Sleep -Milliseconds 25
        }
        [System.IO.File]::WriteAllText($OkPath, "$ok")
        [System.IO.File]::WriteAllText($FailPath, "$fail")
        [PSCustomObject]@{ Ok = $ok; Fail = $fail }
    } -ArgumentList $OkFile, $FailFile, $StopFile

    Start-Sleep -Milliseconds 600
    $Sw = [System.Diagnostics.Stopwatch]::StartNew()

    Write-Host "==> 4. Firing initial exploit & periodic probes while valid traffic runs continuously"
    $Probe0 = Send-ExploitProbe
    $OkNow = [int](Get-Content $OkFile)
    $FailNow = [int](Get-Content $FailFile)
    Write-Host ("    [t={0,5:N1}s | gen=1 | valid_ok={1,4} | valid_failed={2}] EXPLOIT -> HTTP {3} {4}" -f $Sw.Elapsed.TotalSeconds, $OkNow, $FailNow, $Probe0.Status, $Probe0.Body)
    Add-Content -Path $TimelinePath -Value (@{ t_s = [math]::Round($Sw.Elapsed.TotalSeconds, 2); phase = "initial_exploit"; pipeline_version = 1; valid_ok = $OkNow; valid_failed = $FailNow; exploit_status = $Probe0.Status; exploit_body = $Probe0.Body } | ConvertTo-Json -Compress)

    $Patched = $false
    for ($sec = 1; $sec -le $TimeoutSeconds; $sec++) {
        Start-Sleep -Seconds 1
        $h = Invoke-RestMethod -Uri "http://127.0.0.1:3098/health" -Method Get
        $OkNow = [int](Get-Content $OkFile)
        $FailNow = [int](Get-Content $FailFile)

        if ($h.pipelines[0].pipeline_version -ge 2) {
            $Sw.Stop()
            $Patched = $true
            Write-Host ("    [t={0,5:N1}s | gen={1} | valid_ok={2,4} | valid_failed={3}] HOT-PATCH ACTIVE -> guards={4}" -f $Sw.Elapsed.TotalSeconds, $h.pipelines[0].pipeline_version, $OkNow, $FailNow, ($h.pipelines[0].guards -join ","))
            Add-Content -Path $TimelinePath -Value (@{ t_s = [math]::Round($Sw.Elapsed.TotalSeconds, 2); phase = "hot_patch_swapped"; pipeline_version = $h.pipelines[0].pipeline_version; guards = $h.pipelines[0].guards; valid_ok = $OkNow; valid_failed = $FailNow } | ConvertTo-Json -Compress)
            break
        }

        if (($sec % 20) -eq 0) {
            $p = Send-ExploitProbe
            Write-Host ("    [t={0,5:N1}s | gen={1} | valid_ok={2,4} | valid_failed={3}] EXPOSURE WINDOW PROBE -> HTTP {4} (coalesced, LLM synthesizing...)" -f $Sw.Elapsed.TotalSeconds, $h.pipelines[0].pipeline_version, $OkNow, $FailNow, $p.Status)
            Add-Content -Path $TimelinePath -Value (@{ t_s = [math]::Round($Sw.Elapsed.TotalSeconds, 2); phase = "exposure_window_probe"; pipeline_version = $h.pipelines[0].pipeline_version; valid_ok = $OkNow; valid_failed = $FailNow; exploit_status = $p.Status; exploit_body = $p.Body } | ConvertTo-Json -Compress)
        }
    }

    if (-not $Patched) {
        New-Item -ItemType File -Force $StopFile | Out-Null
        $LoadResult = Receive-Job -Job $LoadJob -Wait
        Remove-Job -Job $LoadJob
        throw "Auto-remediation did not advance to pipeline_version=2 within ${TimeoutSeconds}s (service stayed up: valid_ok=$($LoadResult.Ok), valid_failed=$($LoadResult.Fail); unpatched flaw continues propagating)"
    }

    Write-Host "==> 5. Verifying exploit is now blocked (5 probes) while valid traffic continues"
    for ($k = 1; $k -le 5; $k++) {
        $afterProbe = Send-ExploitProbe
        if ($afterProbe.Status -ne 400) {
            throw "Expected HTTP 400 after hot-patch, got $($afterProbe.Status): $($afterProbe.Body)"
        }
        Start-Sleep -Milliseconds 150
    }
    $OkPost = [int](Get-Content $OkFile)
    $FailPost = [int](Get-Content $FailFile)
    Write-Host ("    [post-patch | gen=2 | valid_ok={0,4} | valid_failed={1}] 5/5 EXPLOIT PROBES BLOCKED -> HTTP 400 {2}" -f $OkPost, $FailPost, $afterProbe.Body)
    Add-Content -Path $TimelinePath -Value (@{ t_s = [math]::Round($Sw.Elapsed.TotalSeconds + 0.8, 2); phase = "post_patch_blocked"; pipeline_version = 2; valid_ok = $OkPost; valid_failed = $FailPost; exploit_status = $afterProbe.Status; exploit_body = $afterProbe.Body } | ConvertTo-Json -Compress)

    New-Item -ItemType File -Force $StopFile | Out-Null
    $LoadResult = Receive-Job -Job $LoadJob -Wait
    Remove-Job -Job $LoadJob

    $Reports = @(Get-ChildItem "$StateDir\alerts\*-postmortem.md" -ErrorAction SilentlyContinue)
    $AlertLines = @(Get-Content "$StateDir\alerts.jsonl" -ErrorAction SilentlyContinue)
    Write-Host "==> 6. Zero-downtime & coalescing summary:"
    Write-Host "    valid_ok=$($LoadResult.Ok), valid_failed=$($LoadResult.Fail) (0% downtime)"
    Write-Host "    alerts_recorded=$($AlertLines.Count), llm_syntheses_executed=$($Reports.Count) (coalesced by (rule, route, pipeline_version))"
    if ($LoadResult.Fail -ne 0) { throw "Downtime detected: $($LoadResult.Fail) valid requests failed!" }
    if ($Reports.Count -ne 1) { throw "Expected exactly 1 coalesced LLM synthesis, got $($Reports.Count)" }
    Write-Host "==> Evidence bundle saved in: $OutDir"
} finally {
    if ($LoadJob) {
        New-Item -ItemType File -Force -ErrorAction SilentlyContinue $StopFile | Out-Null
        Stop-Job -Job $LoadJob -ErrorAction SilentlyContinue
        Remove-Job -Job $LoadJob -Force -ErrorAction SilentlyContinue
    }
    if ($ServerProc -and -not $ServerProc.HasExited) {
        Stop-Process -Id $ServerProc.Id -Force
    }
    Remove-Item -Force -ErrorAction SilentlyContinue "guests\hello\module.wasm"
}
