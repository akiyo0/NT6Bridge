param(
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$agentX64 = Join-Path $root "build\agent-x64\vb-agent.exe"
$keytool = Join-Path $root "build\keytool\vb-keytool.exe"
$console = Join-Path $root "server\console\src\index.mjs"
$consoleHost = Join-Path $root "build\console-ui\NT6Bridge Server.exe"
$mcpSmoke = Join-Path $root "server\mcp\test\mcp-smoke.mjs"
$badIdentity = Join-Path $PSScriptRoot "bad-identity.mjs"
$state = Join-Path $root "debug\test-console-state"
$resultPath = Join-Path $root "debug\test-console-result.json"
$consoleOut = Join-Path $root "debug\test-console-console.txt"
$consoleErr = Join-Path $root "debug\test-console-console-err.txt"
$port = 48622
$identity = Join-Path $env:LOCALAPPDATA "NT6Bridge\identity.dat"
$candidate = Join-Path $env:LOCALAPPDATA "NT6Bridge\candidate.json"

function Assert($condition, $message) {
    if (-not $condition) { throw $message }
}

function Start-Console([string]$hostAddress = "0.0.0.0") {
    Remove-Item $consoleOut, $consoleErr -ErrorAction SilentlyContinue
    $a = @($console, "serve", "--host", $hostAddress, "--port", "$port", "--state-dir", $state, "--keytool", $keytool,
           "--auto-approve", "--log", (Join-Path $root "debug\test-console-console.log"))
    $p = Start-Process -FilePath "node" -ArgumentList $a -PassThru -RedirectStandardOutput $consoleOut -RedirectStandardError $consoleErr -WindowStyle Hidden
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline) {
        if (Test-Path (Join-Path $state "runtime.json")) {
            $listening = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -eq $p.Id }
            if ($listening) { return $p }
        }
        if ($p.HasExited) { throw "console exited: $(Get-Content $consoleErr -Raw -ErrorAction SilentlyContinue)" }
        Start-Sleep -Milliseconds 150
    }
    throw "console did not start"
}

function Stop-Console($p) {
    if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 400
}

function Start-ConsoleHost {
    $p = Start-Process -FilePath $consoleHost -ArgumentList '--state-dir', $state, '--headless' -PassThru -WindowStyle Hidden
    Start-Sleep -Milliseconds 800
    if ($p.HasExited) { throw "console UI/pipe host exited during startup" }
    return $p
}

function Stop-ConsoleHost($p) {
    if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 300
}

function Ctl([string]$cmd, [string[]]$extra = @()) {
    $a = @($console, "ctl", "--state-dir", $state, "--cmd", $cmd)
    if ($extra) { $a += $extra }
    $out = & node @a 2>&1
    if ($LASTEXITCODE -ne 0) { throw "ctl $cmd failed: $out" }
    return ($out | Out-String).Trim() | ConvertFrom-Json
}

function Run-Agent([string[]]$arguments) {
    $report = Join-Path $root ("debug\test-console-agent-" + [guid]::NewGuid().ToString("N").Substring(0,6) + ".json")
    $a = @($arguments) + @("--report", $report)
    $p = Start-Process -FilePath $agentX64 -ArgumentList $a -PassThru -Wait -WindowStyle Hidden
    $json = if (Test-Path $report) { Get-Content $report -Raw -Encoding UTF8 | ConvertFrom-Json } else { $null }
    return [pscustomobject]@{ exit = $p.ExitCode; json = $json; path = $report }
}

function Start-AgentBg([string[]]$arguments) {
    return Start-Process -FilePath $agentX64 -ArgumentList $arguments -PassThru -WindowStyle Hidden
}

$results = @()
function Add-Result($name, $ok, $detail) {
    $script:results += [pscustomobject]@{ name = $name; ok = $ok; detail = $detail }
    if ($ok) { Write-Host "[PASS] $name - $detail" } else { Write-Host "[FAIL] $name - $detail" }
}

if (-not $SkipBuild) {
    & powershell -ExecutionPolicy Bypass -File (Join-Path $root "scripts\build-all.ps1")
    if ($LASTEXITCODE -ne 0) { throw "build failed" }
}
foreach ($f in @($agentX64, $keytool, $consoleHost)) { Assert (Test-Path $f) "missing $f" }

Remove-Item -Recurse -Force $state -ErrorAction SilentlyContinue
Remove-Item -Force $identity, $candidate -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path (Split-Path $resultPath) | Out-Null
& $keytool init --dir $state | Out-Null
$caFingerprint = (& $keytool ca-fingerprint --dir $state).Trim()

$consoleProc = $null
$consoleHostProc = $null
try {
    $consoleProc = Start-Console
    $consoleHostProc = Start-ConsoleHost
    $status = Ctl "status"
    Add-Result "console.default_business" ($status.mode -eq "business") "mode=$($status.mode) control_port=$($status.control_port)"

    # Strict mode: business mode rejects pairing offers.
    $offer = Run-Agent @("--pair-test", "--console", "127.0.0.1:$port", "--expect-sha256", $caFingerprint)
    Add-Result "mode.business_rejects_offer" (($offer.exit -ne 0) -and ($offer.json.code -eq "PAIRING_CLOSED")) "code=$($offer.json.code)"

    # Local UI starts pairing; network cannot.
    $pair = Ctl "pairing_start" @("--minutes","5")
    Add-Result "control.pairing_start" ($pair.mode -eq "pairing") "mode=$($pair.mode)"

    # Strict mode: pairing rejects business connections (no identity yet, so use a valid pairing first).
    $paired = Run-Agent @("--pair-test", "--console", "127.0.0.1:$port", "--expect-sha256", $caFingerprint)
    Add-Result "x64.pair_and_roundtrip" (($paired.exit -eq 0) -and ($paired.json.ok -eq $true)) "device=$($paired.json.identity.device_id) alpn=$($paired.json.business.alpn)"
    $deviceId = $paired.json.identity.device_id
    $devices = Ctl "device_list"
    Add-Result "control.device_list" (($devices.devices.Count -eq 1) -and ($devices.devices[0].device_id -eq $deviceId)) "devices=$($devices.devices.Count)"
    $statusAfter = Ctl "status"
    Add-Result "mode.pairing_closed_after_enroll" ($statusAfter.mode -eq "business") "mode=$($statusAfter.mode)"

    # Long session is visible, and local session_close terminates it.
    $held = Start-AgentBg @("--connect-only", "--console", "127.0.0.1:$port", "--hold-seconds", "30")
    Start-Sleep -Seconds 2
    $sessions = Ctl "session_status"
    $sessionCount = @($sessions.sessions).Count
    Add-Result "session.visible" ($sessionCount -eq 1) "sessions=$sessionCount"
    if ($sessionCount -eq 1) {
        Add-Result "session.tls13" ($sessions.sessions[0].tls -eq "TLSv1.3" -and $sessions.sessions[0].alpn -eq "vb/1") "tls=$($sessions.sessions[0].tls) alpn=$($sessions.sessions[0].alpn)"
        $mcpOut = & node $mcpSmoke 2>&1
        $mcpJson = ($mcpOut | Out-String).Trim() | ConvertFrom-Json
        Add-Result "mcp.pipe_tools" (($mcpJson.ok -eq $true) -and ($mcpJson.tools.Count -ge 4) -and ($mcpJson.devices -eq 1)) "tools=$($mcpJson.tools -join ',') devices=$($mcpJson.devices) sessions=$($mcpJson.sessions_before)"
        $held.WaitForExit(10000) | Out-Null
        Add-Result "mcp.session_close" (($held.HasExited) -and ($mcpJson.closed -eq $true) -and ($mcpJson.sessions_after -eq 0)) "exited=$($held.HasExited) after=$($mcpJson.sessions_after)"
        Start-Sleep -Milliseconds 500
        $after = Ctl "session_status"
        Add-Result "session.cleanup_after_close" (@($after.sessions).Count -eq 0) "sessions=$(@($after.sessions).Count)"
    } else {
        Add-Result "session.tls13" $false "no session"
        Add-Result "mcp.pipe_tools" $false "no session"
        Add-Result "mcp.session_close" $false "no session"
        Add-Result "session.cleanup_after_close" $false "no session"
        if (-not $held.HasExited) { Stop-Process -Id $held.Id -Force -ErrorAction SilentlyContinue }
    }

    # Abrupt disconnect cleanup.
    $dropped = Start-AgentBg @("--connect-only", "--console", "127.0.0.1:$port", "--hold-seconds", "30")
    Start-Sleep -Seconds 2
    Stop-Process -Id $dropped.Id -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
    $afterDrop = Ctl "session_status"
    Add-Result "session.cleanup_after_disconnect" (@($afterDrop.sessions).Count -eq 0) "sessions=$(@($afterDrop.sessions).Count)"

    # Pairing mode rejects business connections.
    Ctl "pairing_start" @("--minutes","2") | Out-Null
    $blocked = Run-Agent @("--connect-only", "--console", "127.0.0.1:$port", "--hold-seconds", "2")
    Add-Result "mode.pairing_rejects_business" (($blocked.exit -ne 0) -and ($blocked.json.code -eq "PAIRING_MODE")) "code=$($blocked.json.code)"
    Ctl "pairing_stop" | Out-Null

    # Unknown client certificate is rejected.
    $openssl = (Get-Command openssl.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
    if (-not $openssl) { $openssl = "C:\Program Files\Git\usr\bin\openssl.exe" }
    if (Test-Path $openssl) {
        $badKey = Join-Path $state "bad.key"
        $badCert = Join-Path $state "bad.crt"
        # Some OpenSSL builds have no default openssl.cnf.
        $badConf = Join-Path $state "bad.cnf"
        [IO.File]::WriteAllText($badConf, "[req]`ndistinguished_name=dn`n[dn]`n")
        $previousEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        & $openssl req -x509 -config $badConf -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout $badKey -out $badCert -days 1 -subj "/CN=not-a-nt6bridge-device" 2>&1 | Out-Null
        $ErrorActionPreference = $previousEap
        $bad = & node $badIdentity "127.0.0.1" "$port" (Join-Path $state "ca_cert.pem") $badCert $badKey
        $badJson = ($bad | Out-String).Trim() | ConvertFrom-Json
        Add-Result "identity.unknown_client_rejected" (($badJson.kind -eq "close") -and ($badJson.reason -eq "IDENTITY_MISMATCH")) "kind=$($badJson.kind) reason=$($badJson.reason)"
    } else {
        Add-Result "identity.unknown_client_rejected" $false "openssl not available for the test certificate"
    }

    # Restart persistence and address change (LAN IPv4).
    $lanIp = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike "127.*" -and $_.PrefixOrigin -ne "WellKnown" } | Select-Object -First 1).IPAddress
    Stop-Console $consoleProc
    $consoleProc = Start-Console "0.0.0.0"
    $devicesAfterRestart = Ctl "device_list"
    Add-Result "restart.device_persisted" (@($devicesAfterRestart.devices).Count -eq 1) "devices=$(@($devicesAfterRestart.devices).Count)"
    if ($lanIp) {
        $viaLan = Run-Agent @("--connect-only", "--console", "$lanIp`:$port", "--hold-seconds", "2")
        Add-Result "address.lan_ipv4" (($viaLan.exit -eq 0) -and ($viaLan.json.ok -eq $true)) "host=$lanIp tls=$($viaLan.json.business.tls_version)"
    } else {
        Add-Result "address.lan_ipv4" $false "no LAN IPv4"
    }

    # Revocation via local UI.
    Ctl "revoke_device" @("--device-id",$deviceId) | Out-Null
    $revoked = Run-Agent @("--connect-only", "--console", "127.0.0.1:$port", "--hold-seconds", "2")
    Add-Result "control.revoke_device" (($revoked.exit -ne 0) -and ($revoked.json.code -eq "REVOKED")) "code=$($revoked.json.code)"
    $deleted = Ctl "delete_device" @("--device-id",$deviceId)
    $remaining = (Ctl "device_list").devices
    Add-Result "control.delete_revoked_device" ($deleted.deleted -and @($remaining).Count -eq 0) "remaining=$(@($remaining).Count)"
} finally {
    Stop-ConsoleHost $consoleHostProc
    Stop-Console $consoleProc
}

$passed = @($results | Where-Object { $_.ok }).Count
$failed = @($results | Where-Object { -not $_.ok }).Count
$report = [ordered]@{
    timestamp = (Get-Date).ToUniversalTime().ToString("o")
    ca_sha256 = $caFingerprint
    summary = [ordered]@{ passed = $passed; failed = $failed; total = $results.Count }
    results = $results
}
[IO.File]::WriteAllText($resultPath, ($report | ConvertTo-Json -Depth 6) + "`n", (New-Object Text.UTF8Encoding($false)))
Write-Host "`nSummary: $passed passed, $failed failed -> $resultPath"
if ($failed -gt 0) { exit 1 }

