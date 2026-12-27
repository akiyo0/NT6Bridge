param(
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$agentX64 = Join-Path $root "build\agent-x64\vb-agent.exe"
$keytool = Join-Path $root "build\keytool\vb-keytool.exe"
$console = Join-Path $root "server\console\src\index.mjs"
$consoleHost = Join-Path $root "build\console-ui\NT6Bridge Server.exe"
$observation = Join-Path $root "server\mcp\test\mcp-observation.mjs"
$filesSmoke = Join-Path $root "server\mcp\test\mcp-files.mjs"
$inputSmoke = Join-Path $root "server\mcp\test\mcp-input.mjs"
$rootDir = Join-Path $root "debug\test-tools-root"
$downloadDir = Join-Path $root "debug\test-tools-downloads"
$filesReport = Join-Path $root "debug\test-tools-files-result.json"
$inputReport = Join-Path $root "debug\test-tools-input-result.json"
$state = Join-Path $root "debug\test-tools-e2e-state"
$resultPath = Join-Path $root "debug\test-tools-e2e-result.json"
$consoleOut = Join-Path $root "debug\test-tools-e2e-console.txt"
$consoleErr = Join-Path $root "debug\test-tools-e2e-console-err.txt"
$port = 48622
$identity = Join-Path $env:LOCALAPPDATA "NT6Bridge\identity.dat"
$candidate = Join-Path $env:LOCALAPPDATA "NT6Bridge\candidate.json"

function Assert($condition, $message) { if (-not $condition) { throw $message } }
function Ctl([string]$cmd, [string[]]$extra = @()) {
    $a = @($console, "ctl", "--state-dir", $state, "--cmd", $cmd)
    if ($extra) { $a += $extra }
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $out = & node @a 2>&1
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prev
    return [pscustomobject]@{ exit = $code; text = (($out | Out-String).Trim()) }
}
function Start-Console {
    Remove-Item $consoleOut, $consoleErr -ErrorAction SilentlyContinue
    $a = @($console, "serve", "--host", "127.0.0.1", "--port", "$port", "--state-dir", $state, "--keytool", $keytool,
           "--auto-approve", "--log", (Join-Path $root "debug\test-tools-e2e-console.log"))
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
function Stop-ProcessSafe($p) { if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }; Start-Sleep -Milliseconds 300 }

if (-not $SkipBuild) {
    & powershell -ExecutionPolicy Bypass -File (Join-Path $root "scripts\build-all.ps1")
    if ($LASTEXITCODE -ne 0) { throw "build failed" }
}
foreach ($f in @($agentX64, $keytool, $consoleHost, $observation, $filesSmoke, $inputSmoke)) { Assert (Test-Path $f) "missing $f" }

Remove-Item -Recurse -Force $state -ErrorAction SilentlyContinue
Remove-Item -Force $identity, $candidate -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path (Split-Path $resultPath) | Out-Null
& $keytool init --dir $state | Out-Null
$fp = (& $keytool ca-fingerprint --dir $state).Trim()

# Prepare an authorized read-only root for the file tests.
Remove-Item -Recurse -Force $rootDir, $downloadDir -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $rootDir | Out-Null
# Four three-byte UTF-8 stars exercise chunk boundaries.
[IO.File]::WriteAllBytes((Join-Path $rootDir "hello.txt"), [byte[]](0xE2,0x98,0x85,0xE2,0x98,0x85,0xE2,0x98,0x85,0xE2,0x98,0x85))
$blob = New-Object byte[] (600 * 1024 + 123)
(New-Object Random 42).NextBytes($blob)
[IO.File]::WriteAllBytes((Join-Path $rootDir "blob.bin"), $blob)
Remove-Item -Force (Join-Path $env:LOCALAPPDATA "NT6Bridge\roots.json") -ErrorAction SilentlyContinue
$addRootReport = Join-Path $root "debug\test-tools-add-root.json"
$addRoot = Start-Process -FilePath $agentX64 -ArgumentList '--add-root', $rootDir, '--report', $addRootReport -PassThru -Wait -WindowStyle Hidden
$addRootJson = Get-Content $addRootReport -Raw -Encoding UTF8 | ConvertFrom-Json
$rootId = $addRootJson.root_id

$results = @()
function Add-Result($name, $ok, $detail) {
    $script:results += [pscustomobject]@{ name = $name; ok = $ok; detail = $detail }
    if ($ok) { Write-Host "[PASS] $name - $detail" } else { Write-Host "[FAIL] $name - $detail" }
}

$cp = $null; $head = $null; $held = $null
try {
    $cp = Start-Console
    $head = Start-Process -FilePath $consoleHost -ArgumentList '--state-dir', $state, '--headless' -PassThru -WindowStyle Hidden
    Start-Sleep -Milliseconds 800
    Ctl "pairing_start" @("--minutes", "5") | Out-Null
    $pair = Start-Process -FilePath $agentX64 -ArgumentList '--pair-test', '--console', "127.0.0.1:$port", '--expect-sha256', $fp, '--report', (Join-Path $root 'debug\test-tools-pair.json') -PassThru -Wait -WindowStyle Hidden
    $pairJson = Get-Content (Join-Path $root 'debug\test-tools-pair.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    Add-Result "tools.pair" (($pair.ExitCode -eq 0) -and ($pairJson.ok -eq $true)) "device=$($pairJson.identity.device_id)"

    $held = Start-Process -FilePath $agentX64 -ArgumentList '--connect-only', '--console', "127.0.0.1:$port", '--hold-seconds', '60' -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds 2
    $sessions = (Ctl "session_status").text | ConvertFrom-Json
    $sid = @($sessions.sessions)[0].session_id
    Add-Result "tools.session" ($null -ne $sid) "session=$sid"

    $denied = Ctl "device_request" @("--session-id", $sid, "--dev-cmd", "sys.info")
    Add-Result "tools.permission_denied_before_grant" (($denied.exit -ne 0) -and ($denied.text -match "PERMISSION_DENIED")) "exit=$($denied.exit)"

    $grant = Ctl "grant" @("--session-id", $sid, "--caps", "metrics.read,desktop.view,desktop.control,files.read,files.export", "--minutes", "5")
    Add-Result "tools.grant_read_only" ($grant.exit -eq 0) "grant=$($grant.text)"
    Start-Sleep -Milliseconds 500

    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $obs = & node $observation $sid 2>&1
    $obsCode = $LASTEXITCODE
    $ErrorActionPreference = $prev
    $obsText = ($obs | Out-String).Trim()
    $obsJson = $null
    try { $obsJson = $obsText | ConvertFrom-Json } catch { }
    Add-Result "tools.observation_tools" (($obsCode -eq 0) -and ($obsJson.ok -eq $true)) "checks=$(@($obsJson.checks).Count) tools=$(@($obsJson.tools).Count)"
    if ($obsJson) {
        foreach ($c in $obsJson.checks) { Add-Result "tools.$($c.name)" ([bool]$c.ok) $c.detail }
    }

    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $filesOut = & node $filesSmoke $sid $rootId $downloadDir $filesReport 2>&1
    $filesCode = $LASTEXITCODE
    $ErrorActionPreference = $prev
    $filesJson = $null
    if (Test-Path $filesReport) { try { $filesJson = Get-Content $filesReport -Raw -Encoding UTF8 | ConvertFrom-Json } catch { } }
    Add-Result "tools.file_tools" (($filesCode -eq 0) -and ($filesJson.ok -eq $true)) "checks=$(@($filesJson.checks).Count) error=$($filesJson.error)"
    if ($filesJson) {
        foreach ($c in $filesJson.checks) { Add-Result "tools.$($c.name)" ([bool]$c.ok) $c.detail }
    }

    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $inputOut = & node $inputSmoke $sid $inputReport 2>&1
    $inputCode = $LASTEXITCODE
    $ErrorActionPreference = $prev
    $inputJson = $null
    if (Test-Path $inputReport) { try { $inputJson = Get-Content $inputReport -Raw -Encoding UTF8 | ConvertFrom-Json } catch { } }
    Add-Result "tools.input_tools" (($inputCode -eq 0) -and ($inputJson.ok -eq $true)) "checks=$(@($inputJson.checks).Count) error=$($inputJson.error)"
    if ($inputJson) {
        foreach ($c in $inputJson.checks) { Add-Result "tools.$($c.name)" ([bool]$c.ok) $c.detail }
    }

    $sessions = (Ctl "session_status").text | ConvertFrom-Json
    $live = @($sessions.sessions)[0]
    Add-Result "tools.grant_epoch" ($live.grant_epoch -eq 1 -and (@($live.granted) -contains "metrics.read")) "epoch=$($live.grant_epoch) granted=$($live.granted -join ',')"

    $viewArgs = @("--session-id", $sid, "--caps", "metrics.read,desktop.view", "--until-disconnect")
    $bridge = Ctl "grant" ($viewArgs + @("--role", "bridge"))
    Add-Result "tools.view_local_only" ($bridge.exit -ne 0 -and $bridge.text -match "PERMISSION_DENIED") "exit=$($bridge.exit)"
    foreach ($cap in "desktop.control", "files.read", "files.export") {
        $invalid = Ctl "grant" @("--session-id", $sid, "--caps", "desktop.view,$cap", "--until-disconnect")
        Add-Result "tools.view_reject_$cap" ($invalid.exit -ne 0 -and $invalid.text -match "INVALID_REQUEST") "exit=$($invalid.exit)"
    }
    $view = (Ctl "grant" $viewArgs).text | ConvertFrom-Json
    Add-Result "tools.view_until_disconnect" ($view.grant_epoch -eq 2 -and $null -eq $view.expires_at -and ($view.granted -join ',') -eq "metrics.read,desktop.view") "epoch=$($view.grant_epoch)"
    $stopView = Ctl "stop_viewing" @("--session-id", $sid)
    $afterStop = Ctl "device_request" @("--session-id", $sid, "--dev-cmd", "sys.info")
    Add-Result "tools.stop_viewing" ($stopView.exit -eq 0 -and $afterStop.text -match "PERMISSION_DENIED") "exit=$($afterStop.exit)"

    Ctl "session_close" @("--session-id", $sid) | Out-Null
    $held.WaitForExit(10000) | Out-Null
    Add-Result "tools.session_close" ($held.HasExited) "exited=$($held.HasExited)"
} finally {
    if ($held -and -not $held.HasExited) { Stop-Process -Id $held.Id -Force -ErrorAction SilentlyContinue }
    Stop-ProcessSafe $head
    Stop-ProcessSafe $cp
}

$passed = @($results | Where-Object { $_.ok }).Count
$failed = @($results | Where-Object { -not $_.ok }).Count
$report = [ordered]@{ timestamp = (Get-Date).ToUniversalTime().ToString("o"); summary = [ordered]@{ passed = $passed; failed = $failed; total = $results.Count }; results = $results }
[IO.File]::WriteAllText($resultPath, ($report | ConvertTo-Json -Depth 6) + "`n", (New-Object Text.UTF8Encoding($false)))
Write-Host "`nSummary: $passed passed, $failed failed -> $resultPath"
if ($failed -gt 0) { exit 1 }
