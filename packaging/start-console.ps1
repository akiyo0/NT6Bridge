param(
    [ipaddress]$ListenAddress = "10.0.0.1",
    [int]$Port = 48622,
    [switch]$Pairing,
    [int]$PairingMinutes = 5
)

$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$state = Join-Path $root "state"
$runtime = Join-Path $state "runtime.json"
$nodeConsole = Join-Path $root "console\index.mjs"
$keytool = Join-Path $root "vb-keytool.exe"
$ui = Join-Path $root "NT6Bridge Server.exe"
$mcp = Join-Path $root "mcp\index.mjs"
foreach ($f in @($nodeConsole, $keytool, $ui, $mcp)) { if (-not (Test-Path $f)) { throw "missing $f" } }
if (-not (Get-Command node -ErrorAction SilentlyContinue)) { throw "Node.js >= 20 is required on the Win10 console machine." }
New-Item -ItemType Directory -Force -Path $state | Out-Null

$started = $null
if (-not (Test-Path $runtime)) {
    Write-Host "Starting the NT6Bridge Server service..."
    $a = @("`"$nodeConsole`"", "serve", "--approval", "gui", "--state-dir", "`"$state`"", "--keytool", "`"$keytool`"",
           "--log", "`"$state\console.log`"")
    if ($PSBoundParameters.ContainsKey('ListenAddress')) { $a += @("--host", "$ListenAddress") }
    if ($PSBoundParameters.ContainsKey('Port')) { $a += @("--port", "$Port") }
    if ($Pairing) { $a += @("--pairing", "--pairing-window-min", "$PairingMinutes") }
    else { $a += "--pairing-inbox" }
    $started = Start-Process -FilePath "node" -ArgumentList $a -PassThru -WindowStyle Hidden
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline) {
        if (Test-Path $runtime) { break }
        if ($started.HasExited) { throw "console service exited during startup" }
        Start-Sleep -Milliseconds 150
    }
    if (-not (Test-Path $runtime)) { throw "console service did not create runtime.json" }
}
try {
    Write-Host "Opening the local console window..."
    Start-Process -FilePath $ui -ArgumentList @("--state-dir", "`"$state`"", "--mcp", "`"$mcp`"") -Wait | Out-Null
} finally {
    if ($started -and -not $started.HasExited) {
        Stop-Process -Id $started.Id -Force -ErrorAction SilentlyContinue
    }
}
