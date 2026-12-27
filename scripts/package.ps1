param(
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$version = "0.2.0"
$name = "nt6bridge-$version"
# Staged under build\package; the zip is written next to the other build outputs.
$stage = Join-Path $root "build\package\$name"
$zip = Join-Path $root "build\$name.zip"
New-Item -ItemType Directory -Force -Path (Split-Path $zip) | Out-Null

if (-not $SkipBuild) {
    & powershell -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "build-all.ps1")
    if ($LASTEXITCODE -ne 0) { throw "build failed" }
}

$agentX64 = Join-Path $root "build\agent-x64\vb-agent.exe"
$agentX86 = Join-Path $root "build\agent-x86\vb-agent.exe"
$keytool = Join-Path $root "build\keytool\vb-keytool.exe"
$consoleUi = Join-Path $root "build\console-ui\NT6Bridge Server.exe"
foreach ($f in @($agentX64, $agentX86, $keytool, $consoleUi)) { if (-not (Test-Path $f)) { throw "missing $f" } }

if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force -Path (Join-Path $stage "agent\x64"), (Join-Path $stage "agent\x86"), (Join-Path $stage "console"), (Join-Path $stage "mcp"), (Join-Path $stage "doc"), (Join-Path $stage "scripts") | Out-Null

Copy-Item $agentX64 (Join-Path $stage "agent\x64\vb-agent.exe") -Force
Copy-Item $agentX86 (Join-Path $stage "agent\x86\vb-agent.exe") -Force
Copy-Item $keytool (Join-Path $stage "vb-keytool.exe") -Force
Copy-Item $consoleUi (Join-Path $stage "NT6Bridge Server.exe") -Force
Copy-Item (Join-Path $root "server\console\src\index.mjs"), (Join-Path $root "server\console\src\access.mjs"), (Join-Path $root "server\console\package.json") (Join-Path $stage "console") -Force
Copy-Item (Join-Path $root "server\mcp\src\index.mjs"), (Join-Path $root "server\mcp\package.json"), (Join-Path $root "server\mcp\package-lock.json") (Join-Path $stage "mcp") -Force
Copy-Item (Join-Path $root "packaging\start-console.ps1") (Join-Path $stage "scripts") -Force
Copy-Item (Join-Path $root "README.md") (Join-Path $stage "doc\README.md") -Force

Push-Location (Join-Path $stage "mcp")
try {
    & npm ci --omit=dev --no-audit --no-fund | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "npm ci --omit=dev failed for the MCP bridge" }
} finally {
    Pop-Location
}

$note = @"
NT6Bridge VB/1 ($version)
===========================

This is the current NT6Bridge (VB/1) with 29 MCP tools for observation, files, windows and input.

Layout
------
  agent\x64\vb-agent.exe      Vista/Win7 x64 agent (single file)
  agent\x86\vb-agent.exe      Vista/Win7 x86 agent
  vb-keytool.exe              Win10: CA/server/client certificates (DPAPI keys)
  console\index.mjs           Win10: console service
  NT6Bridge Server.exe              Win10: GUI and local named-pipe host
  mcp\index.mjs               Win10: MCP bridge (29 tools)
  scripts\start-console.ps1   Start the console service and GUI
  state\                      Created on first run

Win10 console
-------------
  Requirements: Node.js >= 20, .NET Framework 4.x (built into Windows 10).
    powershell -ExecutionPolicy Bypass -File scripts\start-console.ps1
  Pair a device from the window: approve the device code shown on Vista, then select the device,
  choose its permission and click Apply:
    No access (default)    connection status only
    Read-only              screenshots, windows, processes, services and system info
    Full access            adds input and read/export access to shared folders
  Full access returns to Read-only after 30 minutes without a successful MCP device operation.
  To change the endpoint, stop the server in the Server menu, edit the IP and port, then start it.
  Enter the IP alone on the agent for the default port 48622. Use IP:port for other ports.
  Allow inbound TCP 48622 on the Private network:
    netsh advfirewall firewall add rule name="NT6Bridge Server" dir=in action=allow protocol=TCP localport=48622

Vista / Win7 agent
------------------
  Copy the matching agent\x64 or agent\x86 EXE and double-click it. No config or inbound ports.
  Enter the Win10 address, pair, and confirm the CA fingerprint on both screens.

MCP bridge
----------
    node "<this folder>\mcp\index.mjs"
  Through \\.\pipe\NT6BridgeConsole it exposes 29 tools:
    device_list, device_capabilities, session_status, session_close,
    system_info, system_stats, list_services, list_processes, get_process, process_metrics,
    list_monitors, capture_screen, list_windows, desktop_wait_change,
    get_cursor_position, focus_window, control_window, mouse_move, mouse_click, mouse_drag,
    mouse_scroll, key_type, key_press,
    list_roots, list_dir, stat_path, search_files, read_file, download_file
  Device tools need a granted permission; session_id may be omitted when one device is online.
  Pairing, grants and revocation are not MCP tools.

Scope
-----
  Implemented: 29 MCP tools, grant_epoch, req/res/chunk, SHA-256 screenshot chunks,
  authorized file roots/list/stat/search/read/download, frame-bound mouse/keyboard, window
  focus/control, desktop_wait_change, list_services.
  Not implemented: cancel/OUTCOME_UNKNOWN, 4 in-flight requests/backpressure, full MCP output schemas.

Security
--------
  Only use on machines you own or are authorized to control. TLS protects this connection only;
  Vista/Win7 no longer receive security updates. Do not expose port 48622 to the Internet.
  The local pipe grants access only to the current user SID and SYSTEM; runtime.json inherits
  the user-profile ACL.

Verification
------------
  Source workspace: tests\test-tools.ps1 (observation, files, input and frames).
  See doc\README.md.
  Real Windows Vista SP2 / Windows 7 SP1 machines are still pending.
"@
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[IO.File]::WriteAllText((Join-Path $stage "DEPLOY.txt"), $note + "`n", $utf8NoBom)

if (Test-Path $zip) { Remove-Item -Force $zip }
Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $zip -Force
$size = [math]::Round((Get-Item $zip).Length / 1MB, 2)
Write-Host "Packaged $stage"
Write-Host "Archive  $zip ($size MiB)"
