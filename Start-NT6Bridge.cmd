@echo off
setlocal
cd /d "%~dp0" || exit /b 1
for %%A in (%*) do if /i "%%~A"=="-Check" goto check
start "" "%SystemRoot%\System32\wscript.exe" "%~dp0Start-NT6Bridge.vbs" %*
exit /b %errorlevel%

:check
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\scripts\start-win10.ps1" %*
exit /b %errorlevel%
