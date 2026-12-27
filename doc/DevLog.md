# NT6Bridge development log

## 2026-12-22 | Initial implementation

Version 0.1.0 used a user-mode C++ agent, a Node.js bridge, TLS 1.2 with a pre-shared key and 37 tools. The MSVCRT variant of LLVM-MinGW avoided a dependency on the Universal CRT. An x86 unwind dependency introduced a Windows 7-only process API. The compatibility layer redirected it to PSAPI.

Both local loopback runs recorded 23 passes, zero failures and two skips. Foreground interference prevented a reliable click result. The earlier implementation was retired on December 27.

## 2026-12-22 | VB/1 implementation

The new protocol introduced TLS 1.3, two rounds of identity verification, DPAPI storage, a Windows console, a named pipe, timed grants and 29 tools. The agent links Mbed TLS 4.1.2 statically. Input requests reference a recent screenshot to reduce the risk of clicking a changed target.

The first Windows 10 integration runs passed 6 pairing checks, 17 console checks and 40 tool checks. The wire format and trust model are incompatible with 0.1.0.

## 2026-12-27 | Access controls and desktop integration

The native windows gained per-device access controls and activity logs. Mouse and keyboard access and shared file access expire after 30 minutes. The service mapping was corrected for `service.list`.

On a Vista SP2 x64 machine, early process enumeration returned memory data for only 7 of 36 processes. Switching to `NtQuerySystemInformation` returned data for all 253 processes on the Windows 10 test machine. Vista still needs a repeat of that measurement.

## 2026-12-27 | Test reliability and repository cleanup

PowerShell 5.1 could miscount a single failing result. The three suites now count arrays explicitly. The console test locates OpenSSL and supplies a minimal test configuration. Input tests record pointer positions before and after movement.

The expanded 46-check tool suite passed five of nine runs. All four failures involved pointer positioning. The final failed run also reported pointer restoration and keyboard issues. The pointer moved between readings and the display resolution changed. An independent OS pointer test succeeded 80 times. Concurrent desktop use is a possible cause. Repeat on an idle machine.

The console registry and protected keys moved to the ignored `state/` directory. Nine file hashes and the CA fingerprint matched after migration. Release staging moved under `build/`. Duplicate artifacts and the retired source tree were removed. Compiler diagnostics identified unused declarations missed by an earlier manual review.

## 2026-12-27 | Deployment layout and English interface

The repository now groups the agent under `client/` and the console, UI, keytool and MCP server under `server/`. Test imports use the SDK's public exports. A standalone MCP startup test checks discovery without an active device.

Before the English build, a Vista SP2 x64 device returned system information and an 800 by 600 screenshot. A pointer move from (711, 221) to (719, 221) and back was verified by reading coordinates.

NT6Bridge now uses English windows, diagnostics and documentation. The configuration works with stdio MCP clients. New certificates use the new product name. The keytool reads the issuer from the stored CA and the agent derives the expected console host from the pinned CA. Loopback tests covered both a fresh CA and one created by the earlier keytool. See [Release](Release.md) for the verification boundary.
