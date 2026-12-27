# Developing NT6Bridge

## Layout

The source tree follows the two deployment targets. The Vista or Windows 7 agent lives in `client/`. The Windows 10 side lives in `server/`. Each component has its own `src/` directory. Use English for documentation, diagnostics, visible text and identifiers.

| Component | Entry point | Responsibilities |
| --- | --- | --- |
| Agent | `client/src/main.cpp` | Self-check, pairing, native UI and session loop |
| Service | `server/console/src/index.mjs` | TLS listener, registry, grants and loopback control |
| Console | `server/console-ui/src/Program.cs` | Local approvals, session controls and named pipe |
| Certificate tool | `server/keytool/src/main.cpp` | Key generation, DPAPI and signing |
| MCP bridge | `server/mcp/src/index.mjs` | Stdio transport, schemas, tool dispatch and downloads |

The certificate tool also compiles `client/src/common.cpp`. Rebuild both native targets after changing shared utilities. Keep build and launch commands under `scripts/`. The launcher in `packaging/` assumes the release layout. Use `Start-NT6Bridge.cmd` in the source tree.

## Build and check

See the [setup instructions](../README.md#build) for dependencies. Run commands from the repository root.

```powershell
.\scripts\build-all.ps1
.\scripts\build-agent.ps1 -X64Only
.\scripts\build-agent.ps1 -X86Only
.\scripts\build-keytool.ps1
.\scripts\build-console-ui.ps1
.\scripts\check-imports.ps1
.\Start-NT6Bridge.cmd -Check
node server/mcp/test/mcp-startup.mjs
node --test tests/access.test.mjs
build\agent-x64\vb-agent.exe --selfcheck --report debug\selfcheck-x64.json
```

The access tests exercise renewal and timeout boundaries with explicit timestamps. The startup check binds to loopback port 48623 and uses a temporary state directory under `debug/`. The MCP startup test launches the command file, negotiates stdio and checks tool discovery. Device operations require the console pipe host. Run agent self-checks in an interactive Windows session. Session zero fails the desktop check.

## Integration tests

**Use a disposable Windows profile on an isolated network.** The following suites delete `identity.dat` and `candidate.json` from `%LOCALAPPDATA%\NT6Bridge`. The tools suite also deletes `roots.json`. They use port 48622, start test listeners and may approve test devices automatically. Stop other consoles first. Do not use a profile with real pairings. The input suite moves the pointer.

```powershell
.\tests\test-pairing.ps1 -SkipBuild
.\tests\test-console.ps1 -SkipBuild
.\tests\test-tools.ps1 -SkipBuild
```

Omit `-SkipBuild` to compile first. The scripts write reports under `debug/`. To check individual MCP operations, connect a disposable device, use the console to grant only the required access and supply its session ID.

```powershell
node server/mcp/test/mcp-observation.mjs <session_id>
node server/mcp/test/mcp-files.mjs <session_id> <root_id> <empty_download_dir> <report.json>
node server/mcp/test/mcp-input.mjs <session_id> <report.json>
node server/mcp/test/mcp-control.mjs denied
node server/mcp/test/mcp-control.mjs view
node server/mcp/test/mcp-control.mjs control <test_window_dir>
```

The file test deletes and recreates its download directory. Use the fixtures from `tests/test-tools.ps1`. For control tests, use the dedicated window from `tests/test-ui-app.ps1`. Confirm the window received exactly one click and the expected text. Keep other users off the test desktop.

## Adding a tool

1. Implement the device command in `commands.cpp`, `files.cpp` or `input.cpp`. Route it in `core.cpp` and assign its capability.
2. Mirror the capability in `capabilityFor` in the console service. An omitted mapping can deny a valid command.
3. Register the MCP schema and handler in the bridge. Return a useful error when access is missing. Keep approval, grants and revocation local to the console.
4. Add a readable activity label in `gui.cpp` for input or window actions. Do not log typed text or file contents.
5. Cover denied, allowed, expired and disconnected sessions. Update tool lists and release checks.

## Compatibility rules

Target NT 6.0. Use static linking, system DLLs, the MSVCRT toolchain and subsystem version 6.0. Check both architectures for accidental UCRT, third-party or `K32*` imports. Preserve the compatibility layer in `vista_compat.cpp`. Use binary mode on keytool stdin and stdout to avoid corrupting DER data. Keep PowerShell source ASCII-compatible for Windows PowerShell 5.1 and JavaScript UTF-8 without a BOM.

Keep `state/` private. The local service uses a random loopback control port and a token in `runtime.json`. The UI hosts `\\.\pipe\NT6BridgeConsole`. Test hosts can select a separate pipe using `--pipe` and `NT6BRIDGE_PIPE`. The bridge also supports `NT6BRIDGE_DOWNLOAD_DIR` and `NT6BRIDGE_DEBUG`. Keep diagnostics off MCP stdout.
