param(
    [switch]$X64Only,
    [switch]$X86Only,
    [switch]$Clean,
    [ValidatePattern('^([a-zA-Z0-9.-]+(:[0-9]{1,5})?)?$')]
    [string]$ConsoleAddress = "",
    [string]$CaCertificate = ""
)

$ErrorActionPreference = "Stop"
$caPin = if ($CaCertificate) { (Get-FileHash -Algorithm SHA256 -LiteralPath $CaCertificate).Hash } else { "" }
$root = Split-Path $PSScriptRoot -Parent
$tc = Join-Path $root "tools\llvm-mingw"
if (-not (Test-Path (Join-Path $tc "bin"))) { throw "Toolchain not found at tools\llvm-mingw (run scripts\fetch-deps.ps1)" }
if (-not (Test-Path (Join-Path $root "tools\third_party\mbedtls-4.1.2\CMakeLists.txt"))) {
    throw "Mbed TLS 4.1.2 sources not found under tools\third_party\mbedtls-4.1.2"
}
$ninja = (Get-Command ninja -ErrorAction Stop).Source
$env:Path = (Join-Path $tc "bin") + ";" + $env:Path
# Tool paths are passed to CMake with forward slashes: CMake writes some of them into .cmake files
# verbatim, where a backslash is an escape character (CMake 4.5 rejects "\W" in the resource-compiler path).
function Fwd([string]$p) { (Join-Path $tc $p).Replace('\', '/') }

$targets = @()
if (-not $X86Only) { $targets += @{ Name = "x64"; Prefix = "x86_64-w64-mingw32" } }
if (-not $X64Only) { $targets += @{ Name = "x86"; Prefix = "i686-w64-mingw32" } }

foreach ($t in $targets) {
    $prefix = $t.Prefix
    $binDir = Join-Path $root "build\agent-$($t.Name)"
    if ($Clean -and (Test-Path $binDir)) { Remove-Item -Recurse -Force $binDir }
    Write-Host "=== Configuring VB/1 agent ($($t.Name)) ==="
    & cmake -S (Join-Path $root "client") -B $binDir -G Ninja `
        "-DCMAKE_BUILD_TYPE=Release" `
        "-DVB_TARGET_ADDRESS=$ConsoleAddress" `
        "-DVB_CA_PIN=$caPin" `
        "-DCMAKE_C_COMPILER=$(Fwd "bin\$prefix-clang.exe")" `
        "-DCMAKE_CXX_COMPILER=$(Fwd "bin\$prefix-clang++.exe")" `
        "-DCMAKE_RC_COMPILER=$(Fwd "bin\$prefix-windres.exe")" `
        "-DCMAKE_AR=$(Fwd "bin\$prefix-ar.exe")" `
        "-DCMAKE_RANLIB=$(Fwd "bin\$prefix-ranlib.exe")" `
        "-DCMAKE_MAKE_PROGRAM=$ninja"
    if ($LASTEXITCODE -ne 0) { throw "cmake configure failed for $($t.Name)" }
    Write-Host "=== Building VB/1 agent ($($t.Name)) ==="
    & cmake --build $binDir --parallel
    if ($LASTEXITCODE -ne 0) { throw "build failed for $($t.Name)" }
    $exe = Join-Path $binDir "vb-agent.exe"
    if (-not (Test-Path $exe)) { throw "missing $exe" }
    Write-Host "Built $exe ($([math]::Round((Get-Item $exe).Length/1KB,1)) KiB)"
    if ($ConsoleAddress -or $CaCertificate) {
        # Keep this pinned build (console address + CA fingerprint) as the copy that goes to Vista.
        $native = Join-Path $root "build\vista-native\$($t.Name)"
        New-Item -ItemType Directory -Force -Path $native | Out-Null
        Copy-Item $exe (Join-Path $native "vb-agent.exe") -Force
        Write-Host "Pinned Vista build: $(Join-Path $native 'vb-agent.exe')"
    }
}
