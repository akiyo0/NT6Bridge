param(
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$agentX64 = Join-Path $root "build\agent-x64\vb-agent.exe"
$agentX86 = Join-Path $root "build\agent-x86\vb-agent.exe"
$keytool = Join-Path $root "build\keytool\vb-keytool.exe"
$console = Join-Path $root "server\console\src\index.mjs"
$state = Join-Path $root "debug\test-pairing-state"
$resultPath = Join-Path $root "debug\test-pairing-result.json"
$consoleOut = Join-Path $root "debug\test-pairing-console.txt"
$consoleErr = Join-Path $root "debug\test-pairing-console-err.txt"
$port = 48622
$identity = Join-Path $env:LOCALAPPDATA "NT6Bridge\identity.dat"
$candidate = Join-Path $env:LOCALAPPDATA "NT6Bridge\candidate.json"

function Assert($condition, $message) {
    if (-not $condition) { throw $message }
}

function Start-Console([bool]$pairing) {
    $args = @($console, "serve", "--host", "127.0.0.1", "--port", "$port", "--state-dir", $state, "--keytool", $keytool,
              "--log", (Join-Path $root "debug\test-pairing-console.log"))
    if ($pairing) { $args += @("--pairing", "--auto-approve", "--pairing-window-min", "5") }
    Remove-Item $consoleOut, $consoleErr -ErrorAction SilentlyContinue
    $p = Start-Process -FilePath "node" -ArgumentList $args -PassThru -RedirectStandardOutput $consoleOut -RedirectStandardError $consoleErr -WindowStyle Hidden
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline) {
        $ready = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -eq $p.Id }
        if ($ready) { return $p }
        if ($p.HasExited) { throw "console exited during startup: $(Get-Content $consoleErr -Raw -ErrorAction SilentlyContinue)" }
        Start-Sleep -Milliseconds 150
    }
    throw "console did not start listening on port $port"
}

function Stop-Console($p) {
    if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 400
}

function Run-Agent($exe, [string[]]$arguments) {
    $report = Join-Path $root ("debug\test-pairing-" + [IO.Path]::GetFileNameWithoutExtension($exe) + "-" + [guid]::NewGuid().ToString("N").Substring(0,6) + ".json")
    $a = @($arguments) + @("--report", $report)
    $p = Start-Process -FilePath $exe -ArgumentList $a -PassThru -Wait -WindowStyle Hidden
    $json = if (Test-Path $report) { Get-Content $report -Raw -Encoding UTF8 | ConvertFrom-Json } else { $null }
    return [pscustomobject]@{ exit = $p.ExitCode; json = $json; path = $report }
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

foreach ($f in @($agentX64, $agentX86, $keytool)) { Assert (Test-Path $f) "missing $f" }

Remove-Item -Recurse -Force $state -ErrorAction SilentlyContinue
Remove-Item -Force $identity, $candidate -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path (Split-Path $resultPath) | Out-Null

$initJson = (& $keytool init --dir $state) | ConvertFrom-Json
Assert ($initJson.ok -eq $true) "keytool init failed"
$caFingerprint = (& $keytool ca-fingerprint --dir $state).Trim()
Assert ($caFingerprint -match '^[0-9a-f]{64}$') "unexpected CA fingerprint"

$consoleProc = $null
try {
    # --- negative: wrong CA fingerprint is rejected by the agent ---
    $consoleProc = Start-Console $true
    $wrong = Run-Agent $agentX64 @("--pair-test", "--console", "127.0.0.1:$port", "--expect-sha256", ("0" * 64))
    Add-Result "pair.wrong_fingerprint_rejected" (($wrong.exit -ne 0) -and ($wrong.json.code -eq "IDENTITY_MISMATCH")) "code=$($wrong.json.code)"
    Stop-Console $consoleProc

    # --- x64 pairing + business round-trip ---
    $consoleProc = Start-Console $true
    $pair64 = Run-Agent $agentX64 @("--pair-test", "--console", "127.0.0.1:$port", "--expect-sha256", $caFingerprint)
    $ok64 = ($pair64.exit -eq 0) -and ($pair64.json.ok -eq $true) -and ($pair64.json.business.tls_version -eq "TLSv1.3") -and ($pair64.json.business.alpn -eq "vb/1")
    Add-Result "x64.pair_and_roundtrip" $ok64 "tls=$($pair64.json.business.tls_version) alpn=$($pair64.json.business.alpn) cipher=$($pair64.json.business.cipher) device=$($pair64.json.identity.device_id)"
    Assert $ok64 "x64 pairing failed: $($pair64.json.error)"
    $device64 = $pair64.json.identity.device_id
    Stop-Console $consoleProc

    # --- reconnect with the stored identity, no pairing ---
    $consoleProc = Start-Console $false
    $conn64 = Run-Agent $agentX64 @("--connect-only", "--console", "127.0.0.1:$port")
    Add-Result "x64.reconnect_without_pairing" (($conn64.exit -eq 0) -and ($conn64.json.ok -eq $true)) "tls=$($conn64.json.business.tls_version)"

    # --- revocation is enforced for the next connection ---
    & node $console revoke --state-dir $state --device-id $device64 | Out-Null
    $revoked = Run-Agent $agentX64 @("--connect-only", "--console", "127.0.0.1:$port")
    Add-Result "x64.revoked_device_rejected" (($revoked.exit -ne 0) -and ($revoked.json.code -eq "REVOKED")) "code=$($revoked.json.code)"
    Stop-Console $consoleProc

    # --- x86 (WOW64) pairing + business round-trip ---
    Remove-Item -Force $identity, $candidate -ErrorAction SilentlyContinue
    $consoleProc = Start-Console $true
    $pair86 = Run-Agent $agentX86 @("--pair-test", "--console", "127.0.0.1:$port", "--expect-sha256", $caFingerprint)
    $ok86 = ($pair86.exit -eq 0) -and ($pair86.json.ok -eq $true) -and ($pair86.json.business.tls_version -eq "TLSv1.3")
    Add-Result "x86.pair_and_roundtrip" $ok86 "tls=$($pair86.json.business.tls_version) alpn=$($pair86.json.business.alpn) cipher=$($pair86.json.business.cipher) device=$($pair86.json.identity.device_id)"
    Stop-Console $consoleProc

    # --- pairing window closed: offer is rejected with a stable code ---
    $consoleProc = Start-Console $false
    $closed = Run-Agent $agentX86 @("--pair-test", "--console", "127.0.0.1:$port", "--expect-sha256", $caFingerprint)
    Add-Result "pair.closed_window_rejected" (($closed.exit -ne 0) -and ($closed.json.code -eq "PAIRING_CLOSED")) "code=$($closed.json.code)"
    Stop-Console $consoleProc
    $consoleProc = $null
} finally {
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