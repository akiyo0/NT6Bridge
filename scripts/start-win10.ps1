param(
    [ipaddress]$ListenAddress = '10.0.0.1',
    [ValidateRange(1,65535)][int]$Port = 48622,
    [switch]$Check,
    [switch]$Gui
)

$ErrorActionPreference = 'Stop'
trap {
    if (!$Gui -or $Check) { throw $_ }
    Add-Type -AssemblyName System.Windows.Forms
    [void][System.Windows.Forms.MessageBox]::Show($_.Exception.Message, 'NT6Bridge', 'OK', 'Error')
    # The launcher only reports failures that occur before this handler runs.
    exit 2
}
$root = Split-Path $PSScriptRoot -Parent
Set-Location -LiteralPath $root
$service = Join-Path $root 'server\console\src\index.mjs'
$keytool = Join-Path $root 'build\keytool\vb-keytool.exe'
$ui = Join-Path $root 'build\console-ui\NT6Bridge Server.exe'
$mcp = Join-Path $root 'server\mcp\run.cmd'
foreach ($file in $service, $keytool, $ui, $mcp) {
    if (!(Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing file: $file" }
}
$node = (Get-Command node.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
if (!$node) {
    $node = Join-Path $env:USERPROFILE '.cache\codex-runtimes\codex-primary-runtime\dependencies\node\bin\node.exe'
}
if (!(Test-Path -LiteralPath $node) -or [int](& $node -p "process.versions.node.split('.')[0]") -lt 20) {
    throw 'Node.js 20 or newer is required.'
}

# Paired devices and the console certificate live in state\ at the repository root (never commit or delete it).
$state = Join-Path $root 'state'
if ($Check) {
    $ListenAddress = '127.0.0.1'
    $state = Join-Path $root "debug\win10-check-$PID"
    $port = 48623
}
$runtime = Join-Path $state 'runtime.json'
$server = $null
$old = $null
if (!$Check -and (Test-Path -LiteralPath $runtime)) {
    $oldPid = [int](Get-Content -LiteralPath $runtime -Raw | ConvertFrom-Json).pid
    $old = Get-CimInstance Win32_Process -Filter "ProcessId=$oldPid" | Where-Object {
        $_.Name -eq 'node.exe' -and $_.CommandLine -and $_.CommandLine.Contains($service) -and $_.CommandLine.Contains($state) }
}
# The management process remains alive even when the device listener is stopped.
if ($old) {
    $open = Get-CimInstance Win32_Process -Filter "Name='NT6Bridge Server.exe'" |
        Where-Object { $_.CommandLine -and $_.CommandLine.Contains($state) } | Select-Object -First 1
    if ($open) {
        Add-Type -Namespace NT6Bridge -Name Window -MemberDefinition @'
[DllImport("user32.dll")] public static extern bool ShowWindow(System.IntPtr window, int command);
[DllImport("user32.dll")] public static extern bool IsIconic(System.IntPtr window);
[DllImport("user32.dll")] public static extern bool SetForegroundWindow(System.IntPtr window);
'@
        $window = (Get-Process -Id $open.ProcessId).MainWindowHandle
        if ([NT6Bridge.Window]::IsIconic($window)) { [void][NT6Bridge.Window]::ShowWindow($window, 9) }
        [void][NT6Bridge.Window]::SetForegroundWindow($window)
        Write-Host 'NT6Bridge Server is already open.'
        return
    }
    Write-Host 'NT6Bridge service is still running. Reopening its window.'
    $server = Get-Process -Id $old.ProcessId
}
New-Item -ItemType Directory -Force -Path $state | Out-Null
# The visible console window handles pairing and grants.
$arguments = @("`"$service`"",'serve',
               '--state-dir',"`"$state`"",'--keytool',"`"$keytool`"",'--approval','gui','--pairing-inbox')
if ($Check -or $PSBoundParameters.ContainsKey('ListenAddress')) { $arguments += @('--host', "$ListenAddress") }
if ($Check -or $PSBoundParameters.ContainsKey('Port')) { $arguments += @('--port', "$port") }
if (!$server) { $server = Start-Process -FilePath $node -ArgumentList $arguments -WindowStyle Hidden -PassThru }
try {
    $deadline = (Get-Date).AddSeconds(15)
    while ($true) {
        if ($server.HasExited) { throw "Console service exited with code $($server.ExitCode)." }
        if ((Get-Date) -gt $deadline) { throw 'Timed out waiting for NT6Bridge.' }
        Start-Sleep -Milliseconds 200
        if (!(Test-Path $runtime)) { continue }
        try { $info = Get-Content $runtime -Raw | ConvertFrom-Json } catch { continue }
        if ($info.pid -eq $server.Id -and $info.control_port) { break }
    }
    if ($Check) {
        if (!$info.listening -or !$info.inbox -or !$info.accepting -or $info.mode -ne 'business') { throw 'Pairing inbox unavailable.' }
        & $node $service ctl --state-dir $state --cmd device_list | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Local control request failed.' }
        Write-Host 'NT6Bridge local service check passed.'
    } else {
        $window = Start-Process -FilePath $ui -ArgumentList '--state-dir', "`"$state`"", '--mcp', "`"$mcp`"" -Wait -PassThru
        if ($window.ExitCode -ne 0) { throw "NT6Bridge Server window exited with code $($window.ExitCode)." }
    }
} finally {
    if (!$server.HasExited) { $server.Kill(); $server.WaitForExit() }
    if ((Test-Path $runtime) -and (Get-Content $runtime -Raw | ConvertFrom-Json).pid -eq $server.Id) {
        Remove-Item -LiteralPath $runtime
    }
}
