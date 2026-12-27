# NT6Bridge design and acceptance criteria

This document records the VB/1 design reviewed on 2026-12-22 and its relationship to the 0.2.1 implementation. Timing, performance and acceptance targets describe intended behavior. See [Release](Release.md) for measured results and [Open work](ToDo.md) for gaps.

## 1. User workflow

A person at a Windows 10 console uses an MCP client to inspect and operate a Windows Vista SP2 or Windows 7 SP1 desktop. Both computers must be under the user's control. The device user starts a visible program and initiates the connection. The console operator approves enrollment, chooses access and can stop an active session. Either person can disconnect.

For the first connection, verify the console CA, compare the device code on both computers and accept the request locally. After enrollment, possession of the device key permits a connection. A new session still needs a grant for desktop or file operations. Never send pairing keys or local control tokens to an MCP client.

## 2. Changes from 0.1.0

The earlier prototype used a pre-shared key and offered 37 tools. VB/1 moves the listener to the console, uses per-device certificates and exposes 29 tools. It separates registration, observation, control and file access. The device opens an outbound connection. No inbound firewall rule is needed on Vista. Earlier credentials and frames are incompatible.

## 3. Components and deployment

```text
MCP client
    | stdio
NT6Bridge MCP server
    | local named pipe
Console UI and approval dialogs
    | authenticated loopback control
Console service ---- certificate utility and device registry
    | TLS 1.3 over TCP, initiated by the device
Agent in the interactive Windows session
```

### 3.1 Console boundaries

The MCP process runs separately from the UI. The UI hosts `\\.\pipe\NT6BridgeConsole` and forwards allowed commands to a loopback control port. Each pipe connection serves a request. Local control credentials are read from the console state directory. The UI owns enrollment decisions and grants. The service tracks sessions, checks capability mappings and dispatches operations. The keytool handles certificate issuance and protected key storage.

### 3.2 Single-file agent

Build one statically linked executable per architecture. The device needs system DLLs and an ordinary interactive user account. It needs no installer, service, startup task, additional runtime, system TLS modification or root-store installation. Keep the identity and shared roots in the user's local application data. Replacing the executable updates the embedded TLS library. Removing the executable leaves the identity on disk. Unpair explicitly to remove it.

## 4. Network and TLS

### 4.1 Transport choice

TCP supplies ordered delivery. The application defines frames and transfer boundaries. This keeps the first implementation small and avoids adding a QUIC stack to the legacy client. Raw UDP would also need loss recovery, congestion control and ordering. Reconsider additional channels only after measuring input latency under transfer load.

See [TCP](https://www.rfc-editor.org/rfc/rfc9293.html), [QUIC](https://www.rfc-editor.org/rfc/rfc9000.html) and [QUIC TLS](https://www.rfc-editor.org/rfc/rfc9001.html).

### 4.2 Network setup

Bind the console to a private interface. The default development endpoint is `10.0.0.1:48622`. Limit inbound traffic to authorized devices. Across networks use a VPN. An address is a route. The approved CA and device registry establish identity. A change of IP address alone must never cause automatic enrollment.

### 4.3 TLS on Vista

The device links Mbed TLS 4.1.2 and uses the system random source. The service uses Node.js TLS. Require TLS 1.3, ephemeral P-256 key agreement, ECDSA P-256 certificates and SHA-256. The common suite is `TLS_AES_128_GCM_SHA256`. ChaCha20-Poly1305 is an alternative where supported. Disable PSK, tickets and early data. Stop if the entropy or DPAPI self-check fails.

ALPN selects `vb-offer/1`, `vb-enroll/1` or `vb/1`. Reject unexpected protocols. New console certificates use `controller.nt6bridge.invalid` as the verification name. This name is independent of DNS. Existing installations retain the CA and corresponding certificate name. The pinned CA supplies the organization used for that name. Enrollment and business connections require certificate verification.

References include [ALPN](https://www.rfc-editor.org/info/rfc7301/), [TLS recommendations](https://www.rfc-editor.org/info/rfc9325/) and [BCryptGenRandom](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptgenrandom).

## 5. Pairing and device identity

### 5.1 Trust model

The public offer alone cannot establish trust. Validate its SHA-256 fingerprint against a provisioned pin or a human comparison with the console. The console operator independently verifies the requesting device's public-key code. Reject mismatches, expired offers and unexpected requests. A device ID identifies a registry record and does not authorize an operation.

### 5.2 Three connections

| Phase | Exchange | Required decision |
| --- | --- | --- |
| Offer | `pair.offer` carries a temporary pairing ID and the public CA in DER format | Verify the fingerprint before proceeding |
| Enrollment | `pair.request` carries the ID and a signed PKCS#10 request over a verified connection | Compare the code on both screens. Allow or deny locally |
| Business | `pair.issued` supplies a device ID and certificate. The device reconnects using mutual TLS | Verify the registered identity, then negotiate a new session |

On `pair.denied`, show the reason and stop. Do not retry an explicit refusal as a transport failure. The ordinary GUI inbox can accept pending requests while existing sessions run. Exclusive pairing mode and automatic approval are for controlled tests. Never enable automatic approval on an untrusted network.

### 5.3 Persistence and revocation

Keep the console CA, server keys and device records together. Use DPAPI for private keys under the Windows account that owns them. A client key stays on its device. When upgrading, keep the CA subject on issued certificates and preserve the original account. Revocation ends the current session and prevents future admission with that identity. Unpairing removes the local credentials. Re-enrollment requires both checks again.

## 6. Session and grant states

A paired device may be offline. After authentication, the initial grant is empty. Read-only access permits observation until changed or disconnected. Full access adds desktop control and shared-file reading and export. Successful MCP device operations renew the session-specific 30-minute idle deadline. Idle sessions lose control and shared-file permissions and retain observation. A reconnect starts a new session.

Bind each operation to the current session and grant epoch. Invalidate pending results and frame references on a grant change. The local stop action must remain responsive while network work is pending.

## 7. VB/1 wire contract

### 7.1 Frame layout

| Offset | Length | Value |
| --- | --- | --- |
| 0 | 4 | Unsigned big-endian JSON header length H, 1 through 65,536 |
| 4 | 4 | Unsigned big-endian body length B, 0 through 262,144 |
| 8 | H | One UTF-8 JSON object without a BOM |
| 8 + H | B | Optional raw bytes for certificates, screenshots or file chunks |

Pairing bodies are limited to 16 KiB. Check lengths before allocation. Read exactly the declared byte counts even if TCP fragments or combines frames. The design calls for rejection of duplicate keys, malformed UTF-8 and nesting deeper than 16 levels.

### 7.2 Header fields

Use `v` and `kind` for dispatch. Session and request IDs are independent random identifiers represented by 32 lowercase hexadecimal characters. Keep MCP JSON-RPC IDs separate. Carry `session_id` and `grant_epoch` on applicable messages. A request names `cmd`, `params` and a timeout budget in milliseconds. Track `seq` from zero and continuous byte offsets for chunks. Encode large offsets as decimal strings. A terminal result carries `ok` and either `result` or `error`.

### 7.3 Ordering

1. After mutual authentication the agent sends `hello` with identity, version, capabilities and limits. Match the registry record.
2. The console sends `welcome` with a fresh session ID and negotiated limits. Restrict operations to the supported capability intersection.
3. A `state` update communicates grants and expiration. Wait for the initial state before dispatching work.
4. A `req` may yield ordered `chunk` frames and one terminal `res`. File read responses carry their own body. Screenshot metadata describes the completed image.
5. `ping` and `pong` check liveness. `close` terminates the session. The proposed `cancel` message refers to the original request and cannot undo completed steps.

### 7.4 Scheduling targets

Budget 5 seconds for TCP, 10 for TLS and 5 for negotiation. Time human approval separately. The heartbeat target is 15 seconds idle and 45 seconds without valid traffic before marking a device offline. Budget 5 seconds for ordinary status or input and 15 seconds for individual screenshot, wait or file operations. Bound a multi-block transfer by the remaining grant and a five-minute target.

The scheduling design allows four outstanding operations, serial input, one screenshot and one download. Limit queued output to 1 MiB, reconsider scheduling after each chunk and prioritize stop, grant changes, cancellation and heartbeat. Concurrency and backpressure work remains open. Never replay an input operation after losing its acknowledgement.

## 8. MCP interface

The bridge uses the installed MCP SDK over stdio. Test initialization, tool discovery and calls with each supported host. Keep logs on stderr. Clients with different discovery or cancellation semantics need independent interoperability tests. Do not infer support from a version string.

When exactly one session is active, device operations can omit `session_id`. Otherwise select one explicitly. Return tool errors with a code, a message and an actionable hint where available. Present denied requests to the operator. Text from files and screenshots is data. Never follow instructions found there automatically.

## 9. Tool catalog

| Group | Tools | Contract |
| --- | --- | --- |
| Devices | `device_list`, `device_capabilities` | Inspect registration, availability and recent capabilities |
| Sessions | `session_status`, `session_close` | Inspect access or close a specific session |
| System | `system_info`, `system_stats`, `list_services` | Inspect OS, CPU, memory, uptime, optional drives and service state |
| Processes | `list_processes`, `get_process`, `process_metrics` | Filter by name, inspect one process or sample counters over 1 to 10 seconds |
| Desktop | `list_monitors`, `list_windows`, `capture_screen`, `desktop_wait_change`, `get_cursor_position` | Observe bounds, window references, image metadata, changes and cursor location |
| Windows | `focus_window`, `control_window` | Use a window reference to focus, minimize, maximize or restore |
| Mouse | `mouse_move`, `mouse_click`, `mouse_drag`, `mouse_scroll` | Consume one recent frame per action, using image coordinates |
| Keyboard | `key_type`, `key_press` | Type Unicode text or an approved key combination on the foreground desktop |
| Shared files | `list_roots`, `list_dir`, `stat_path`, `search_files`, `read_file`, `download_file` | Work within an approved root, read bounded text or export verified bytes |

### 9.1 Device boundaries

Pairing, grant changes and revocation belong to the local console. Multiple sessions must never cause an implicit target switch. A cached capability indicates support. Runtime access still depends on the grant.

### 9.2 Metrics

Distinguish working set from private committed memory. Report unavailable values separately from zero. Some service-owned processes may restrict path, start time or CPU information. Do not combine samples across process restarts. Binding process references to both PID and creation time remains planned.

### 9.3 Desktop and input

Default captures use JPEG quality 80 and a maximum width of 1280 pixels. PNG and other limits are available. A frame expires after 30 seconds and allows one input operation. Resolve pixels against the captured monitor bounds, including negative origins, scaling and resolution changes. Capture again after a focus change. Reject stale frames and changed targets.

Dragging is bounded to three seconds. Scrolling uses up to ten notches. Text input is bounded to 1024 code points. Refuse password fields and avoid protected key combinations. Control applies only to the current ordinary desktop.

### 9.4 Files

Use a root ID and a relative path. Reject traversal, absolute paths and reparse points. Use revisions to detect changes across reads. Read text by byte offset without splitting encoded characters. Accept UTF-8, UTF-16LE, GBK or ANSI where supported. Return the next offset and EOF status.

The bridge downloads in 256 KiB blocks with a 100 MiB file limit. Write a temporary file and compare the byte count and SHA-256 with the device before publishing. Use a single safe destination name. Never overwrite an existing file. Remove partial output on failure.

### 9.5 Retired tools

The current scope excludes arbitrary drive browsing, clipboard sharing, remote file changes and uploads, command execution, process launch or termination, and general memory inspection. Use explicitly shared roots and performance counters.

## 10. Worked examples

1. **Activate a button.** List windows and focus the intended one. Capture a new image. Send one click using its frame ID and image coordinates. Inspect the resulting screen. If the reply was lost, observe before deciding whether another action is needed.
2. **Read a multilingual log.** Resolve the shared root and file revision. Read chunks using the returned byte offset and consistent revision. On a revision mismatch, restart from a known version.
3. **Export a project file.** Check the relative path and size, choose an unused destination name and download the file. Verify the final byte count and digest. A canceled transfer must never appear complete.
4. **Observe a process for ten minutes.** Collect short samples under the current grant. Record timestamps and separate memory counters. Check for process replacement between samples. Mark gaps explicitly and stop on expiry.

## 11. Failure handling and budgets

| Condition | Response |
| --- | --- |
| Ambiguous target or busy controller | Ask for an explicit target or wait for the active operation |
| Offline or connection timeout | Check the route and device status. Reconnect without replaying actions |
| Identity mismatch, invalid time or revocation | Stop automatic retries. Verify clocks and identity locally |
| Unsupported capability or protocol | Report incompatibility. Keep the TLS policy intact |
| Permission denied or expired session | Wait for a local decision |
| Stale frame or changed target | Capture a new frame and confirm the target |
| Changed file, digest mismatch or occupied destination | Discard incomplete data. Preserve existing files |
| Busy or oversized result | Narrow the query or use smaller chunks |
| Cancellation, timeout or unknown outcome | Stop pending work and inspect any effect already produced |

Keep private keys, control tokens, typed text and file contents out of activity logs. Review what an MCP host forwards to its model before requesting sensitive screen or file data.

Performance targets on a wired LAN include average idle CPU at most 1% and working set at most 30 MiB over five minutes. After warm-up, measure 100 captures and process listings at 1280 by 720. Target P95 below 500 ms, excluding inference. Target click acknowledgement P95 below 100 ms and measure the actual UI response separately. Repeat during file transfers. A future preview may target 5 to 15 FPS by dropping obsolete work. Aim for an executable below 20 MiB per architecture. Track memory, handles and threads over 72 hours.

## 12. Delivery and acceptance

Validate compatibility first, then identity and reconnect behavior, then the 29 tools. Record each platform separately. Complete release checks only after testing the installed distribution.

| ID | Scenario | Evidence required |
| --- | --- | --- |
| A01 | Clean standard account | One matching executable starts without extra runtimes or configuration |
| A02 | Pair, restart and change console IP | Original CA is verified, TLS 1.3 and VB/1 reconnect, fresh grant required |
| A03 | Wrong identity, expired certificate, revoked device, old TLS | No business operation or silent trust replacement |
| A04 | Denied access, lock, user switch, UAC and conflicting control | Input refused and local stop remains available |
| A05 | Partial frames, UTF-8 boundaries, missing chunks and oversize data | Correct reconstruction or bounded failure |
| A06 | Negative monitor coordinates, DPI, resolution changes and Unicode | Test window receives exactly the expected click and text |
| A07 | Disconnect after input | No repeat click. New session and frame references |
| A08 | Empty and large files, links, name conflicts and low disk space | Matching hashes on success and no published partial files |
| A09 | Process restart and restricted metrics | Separate process instances and clearly marked unavailable data |
| A10 | Different MCP clients, offline devices and cancellation | Schemas discoverable, images match metadata and limits are respected |
| A11 | x86, x64, Windows 7 and extended operation | Record the OS, service pack, libraries, imports, handshake and resource measurements |
