param(
    [switch]$Force
)

$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$tools = Join-Path $root "tools"
$third = Join-Path $tools "third_party"
New-Item -ItemType Directory -Force -Path $tools, $third, (Join-Path $third "nlohmann") | Out-Null

# 1. llvm-mingw (msvcrt variant, includes i686 and x86_64 sysroots)
$tcDir = Join-Path $tools "llvm-mingw"
$tcZip = Join-Path $tools "llvm-mingw.zip"
$tcUrl = "https://github.com/mstorsjo/llvm-mingw/releases/download/20261215/llvm-mingw-20261215-msvcrt-x86_64.zip"
if ($Force -or -not (Test-Path (Join-Path $tcDir "bin\clang.exe"))) {
    Write-Host "Downloading llvm-mingw..."
    & curl.exe -L --fail --retry 3 -o $tcZip $tcUrl
    if ($LASTEXITCODE -ne 0) { throw "Failed to download llvm-mingw" }
    $extract = Join-Path $tools "_llvm_extract"
    if (Test-Path $extract) { Remove-Item -Recurse -Force $extract }
    Expand-Archive -Path $tcZip -DestinationPath $extract -Force
    $inner = Get-ChildItem $extract -Directory | Select-Object -First 1
    if (-not $inner) { throw "Unexpected llvm-mingw archive layout" }
    if (Test-Path $tcDir) { Remove-Item -Recurse -Force $tcDir }
    Move-Item $inner.FullName $tcDir
    Remove-Item -Recurse -Force $extract
    Remove-Item -Force $tcZip
}

# 2. nlohmann/json single header
$jsonHpp = Join-Path $third "nlohmann\json.hpp"
if ($Force -or -not (Test-Path $jsonHpp)) {
    Write-Host "Downloading nlohmann/json 3.11.3..."
    & curl.exe -L --fail --retry 3 -o $jsonHpp "https://github.com/nlohmann/json/releases/download/v3.11.3/json.hpp"
    if ($LASTEXITCODE -ne 0) { throw "Failed to download nlohmann/json" }
}

# Mbed TLS 4.1.2 is not downloaded here: unpack the official release into tools\third_party\mbedtls-4.1.2.
Write-Host "Dependencies are ready under tools\."
