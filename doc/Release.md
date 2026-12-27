# NT6Bridge 0.2.0

The source release contains a single-file Windows Vista / Windows 7 agent for x86 and x64, a Windows console and keytool, a Node.js service and a stdio MCP server with 29 tools. VB/1 remains the device protocol.

## Prepare a distribution

1. Build from the repository root with `.\scripts\build-all.ps1`. Run `.\scripts\check-imports.ps1` for both architectures.
2. Run `.\Start-NT6Bridge.cmd -Check` and `node server/mcp/test/mcp-startup.mjs`. Follow [Development](Development.md) for isolated end-to-end tests.
3. Run `.\scripts\package.ps1` with npm available. Use `-SkipBuild` only for a verified build. The stage is `build\package\nt6bridge-0.2.0` and the archive is `build\nt6bridge-0.2.0.zip`.
4. Check the archive for `DEPLOY.txt`, the two agents, the UI, keytool, service, MCP production dependencies and release launcher. Exclude local keys, tokens, logs, downloads and registry data. Test the extracted package under a clean user account.

The release launcher is `scripts\start-console.ps1` inside the archive. The repository launcher is `Start-NT6Bridge.cmd`. Follow [the upgrade instructions](../README.md#upgrade-and-storage) before replacing an existing client.

## Verification record

| Check | Result for the English build |
| --- | --- |
| Build | Both agent architectures, keytool and console UI compiled |
| PE imports | Both agents use subsystem 6.0 and 13 system DLLs, with no K32 imports |
| Agent self-check | 11 of 11 passed on each architecture in a Windows desktop session |
| Startup | Isolated service check passed. MCP enumerated 29 tools |
| Local integration | Responsive UI, closed pairing refusal, enrollment, TLS 1.3 with vb/1, reconnect, device listing and session close passed with new and previous-generation test CAs |

Integration runs used an x64 test build with a separate identity directory. They did not modify a deployed device. Earlier builds passed 6/6 pairing and 17/17 console checks. The earlier 46-check tools suite had intermittent pointer failures. See [the development log](DevLog.md).

Full destructive test suites, a clean npm release installation, real Vista and Windows 7 validation of this build, and the 72-hour soak remain open. Local checks alone do not establish platform certification.
