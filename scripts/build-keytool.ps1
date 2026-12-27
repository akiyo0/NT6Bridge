param(
    [switch]$Clean
)

$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$tc = Join-Path $root "tools\llvm-mingw"
$ninja = (Get-Command ninja -ErrorAction Stop).Source
$env:Path = (Join-Path $tc "bin") + ";" + $env:Path
# Tool paths are passed to CMake with forward slashes: CMake writes some of them into .cmake files
# verbatim, where a backslash is an escape character (CMake 4.5 rejects "\W" in the resource-compiler path).
function Fwd([string]$p) { (Join-Path $tc $p).Replace('\', '/') }
$binDir = Join-Path $root "build\keytool"
if ($Clean -and (Test-Path $binDir)) { Remove-Item -Recurse -Force $binDir }
& cmake -S (Join-Path $root "server\keytool") -B $binDir -G Ninja `
    "-DCMAKE_BUILD_TYPE=Release" `
    "-DCMAKE_C_COMPILER=$(Fwd "bin\x86_64-w64-mingw32-clang.exe")" `
    "-DCMAKE_CXX_COMPILER=$(Fwd "bin\x86_64-w64-mingw32-clang++.exe")" `
    "-DCMAKE_AR=$(Fwd "bin\x86_64-w64-mingw32-ar.exe")" `
    "-DCMAKE_RANLIB=$(Fwd "bin\x86_64-w64-mingw32-ranlib.exe")" `
    "-DCMAKE_MAKE_PROGRAM=$ninja"
if ($LASTEXITCODE -ne 0) { throw "configure failed" }
& cmake --build $binDir --parallel
if ($LASTEXITCODE -ne 0) { throw "build failed" }
Write-Host "Built $(Join-Path $binDir 'vb-keytool.exe')"