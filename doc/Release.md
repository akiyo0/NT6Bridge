# NT6Bridge 0.2.1

The agent adds an optional **Keep awake** checkbox. It prevents idle sleep without keeping the display on. The request ends when the checkbox is cleared or the agent exits. It is off by default.

The source release contains a single-file Windows Vista / Windows 7 agent for x86 and x64, a Windows console and keytool, a Node.js service and a stdio MCP server with 29 tools. VB/1 remains the device protocol.

## Prepare a distribution

1. Build from the repository root with `.\scripts\build-all.ps1`. Run `.\scripts\check-imports.ps1` for both architectures.
2. Run `.\Start-NT6Bridge.cmd -Check` and `node server/mcp/test/mcp-startup.mjs`. Follow [Development](Development.md) for isolated end-to-end tests.
3. Run `.\scripts\package.ps1` with npm available. Use `-SkipBuild` only for a verified build. The stage is `build\package\nt6bridge-0.2.1` and the archive is `build\nt6bridge-0.2.1.zip`.
4. Check the archive for `DEPLOY.txt`, the two agents, the UI, keytool, service, MCP production dependencies and release launcher. Exclude local keys, tokens, logs, downloads and registry data. Test the extracted package under a clean user account.

The release launcher is `scripts\start-console.ps1` inside the archive. The repository launcher is `Start-NT6Bridge.cmd`. Follow [the upgrade instructions](../README.md#upgrade-and-storage) before replacing an existing client.

## Verification record

| Check | Result for 0.2.1 |
| --- | --- |
| Build | Both agent architectures, keytool and console UI compiled |
| PE imports | Both agents use subsystem 6.0 and 13 system DLLs, with no K32 imports |
| Agent self-check | 11 of 11 passed on each architecture in a Windows desktop session |
| Startup | Isolated service check passed. MCP enumerated 29 tools |
| Release ZIP | Extracted and verified both agents, the server version, loopback listener and MCP discovery. Both access policy tests passed |

Previous integration runs used an x64 test build with a separate identity directory. They covered enrollment, TLS 1.3 reconnect and session close with new and previous-generation test CAs. Earlier builds passed 6/6 pairing and 17/17 console checks. The earlier 46-check tools suite had intermittent pointer failures. See [the development log](DevLog.md).

Full destructive test suites, real Vista and Windows 7 validation of this build, a long idle-sleep test and the 72-hour soak remain open.
