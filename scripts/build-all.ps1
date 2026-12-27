# Builds every program. Only writes to build\; never touches state\ (paired devices and identities).
param(
    [switch]$Clean,
    [string]$ConsoleAddress = "",
    [string]$CaCertificate = ""
)

$ErrorActionPreference = "Stop"
foreach ($tool in "cmake", "ninja") {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        throw "$tool is not on PATH. The agent and keytool need CMake >= 3.20 and Ninja."
    }
}
$common = @{}
if ($Clean) { $common.Clean = $true }
& (Join-Path $PSScriptRoot "build-agent.ps1") -ConsoleAddress $ConsoleAddress -CaCertificate $CaCertificate @common
& (Join-Path $PSScriptRoot "build-keytool.ps1") @common
& (Join-Path $PSScriptRoot "build-console-ui.ps1") @common
Write-Host "All programs built under build\*"
