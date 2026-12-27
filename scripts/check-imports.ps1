# Release check for the Vista/7 agents: PE subsystem 6.0, imports only from DLLs shipped with Vista SP2, no K32* imports.
param(
    [string[]]$Arch = @("x64", "x86")
)

$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$readobj = Join-Path $root "tools\llvm-mingw\bin\llvm-readobj.exe"
if (-not (Test-Path $readobj)) { throw "llvm-readobj not found under tools\llvm-mingw (run scripts\fetch-deps.ps1)" }
# Every DLL here ships with Windows Vista SP2. A new import must be checked against Vista before it is added.
$allowed = @("advapi32.dll", "bcrypt.dll", "comctl32.dll", "crypt32.dll", "gdi32.dll", "gdiplus.dll",
             "kernel32.dll", "msvcrt.dll", "ole32.dll", "psapi.dll", "shell32.dll", "user32.dll", "ws2_32.dll")

$failed = $false
foreach ($a in $Arch) {
    $exe = Join-Path $root "build\agent-$a\vb-agent.exe"
    if (-not (Test-Path $exe)) { throw "missing $exe (run scripts\build-agent.ps1)" }
    $headers = (& $readobj --file-headers $exe) -join "`n"
    $imports = & $readobj --coff-imports $exe
    $sub = [regex]::Match($headers, 'MajorSubsystemVersion:\s*(\d+)\s*\n\s*MinorSubsystemVersion:\s*(\d+)')
    $dlls = @($imports | ForEach-Object { if ($_ -match '^\s*Name:\s*(\S+)') { $Matches[1].ToLowerInvariant() } })
    $symbols = @($imports | ForEach-Object { if ($_ -match '^\s*Symbol:\s*(\S+)') { $Matches[1] } })
    $problems = @()
    if (-not $sub.Success -or $sub.Groups[1].Value -ne "6" -or $sub.Groups[2].Value -ne "0") { $problems += "PE subsystem version is not 6.0" }
    $unknown = @($dlls | Where-Object { $allowed -notcontains $_ })
    if ($unknown.Count) { $problems += "imports from DLLs not on the Vista list: $($unknown -join ', ')" }
    $k32 = @($symbols | Where-Object { $_ -like "K32*" })
    if ($k32.Count) { $problems += "K32* imports need Windows 7: $($k32 -join ', ')" }
    if ($problems.Count) {
        $failed = $true
        Write-Host "[FAIL] $a : $($problems -join '; ')"
    } else {
        Write-Host "[PASS] $a : subsystem 6.0, $($dlls.Count) system DLLs, $($symbols.Count) imports, no K32*"
    }
}
if ($failed) { exit 1 }
