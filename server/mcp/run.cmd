@echo off
rem Starts the NT6Bridge MCP server over stdio. For MCP clients that support stdio.
setlocal
set "NODE=node.exe"
where node.exe >nul 2>nul || set "NODE=%USERPROFILE%\.cache\codex-runtimes\codex-primary-runtime\dependencies\node\bin\node.exe"
if not defined NT6BRIDGE_DOWNLOAD_DIR set "NT6BRIDGE_DOWNLOAD_DIR=%~dp0..\..\downloads"
"%NODE%" "%~dp0src\index.mjs"
