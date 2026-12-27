param(
    [switch]$Clean
)

$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$csc = Join-Path $env:WINDIR "Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (-not (Test-Path $csc)) { $csc = Join-Path $env:WINDIR "Microsoft.NET\Framework\v4.0.30319\csc.exe" }
if (-not (Test-Path $csc)) { throw "C# compiler not found (Windows .NET Framework 4.x required)" }

$outDir = Join-Path $root "build\console-ui"
if ($Clean -and (Test-Path $outDir)) { Remove-Item -Recurse -Force $outDir }
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$exe = Join-Path $outDir "NT6Bridge Server.exe"
$src = Join-Path $root "server\console-ui\src\Program.cs"
& $csc /nologo /target:winexe /optimize+ /out:$exe /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.Web.Extensions.dll /r:System.Security.dll $src
if ($LASTEXITCODE -ne 0) { throw "C# build failed" }
Write-Host "Built $exe ($([math]::Round((Get-Item $exe).Length/1KB,1)) KiB)"