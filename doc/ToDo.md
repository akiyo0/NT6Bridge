# Open work

## Next checks

- [ ] Run the three full integration suites in a disposable profile. Repeat pointer tests on an idle desktop.
- [ ] Verify the final pointer position before clicking, dragging or scrolling in `client/src/input.cpp`. Abort if it differs from the target.
- [ ] On Vista SP2, check per-process memory, native controls, fonts, DPI scaling, screenshots and input with the English build.
- [x] Package with npm and verify the extracted ZIP on the development machine.
- [ ] Verify Keep awake across a full idle timeout on Vista and Windows 7.

## Protocol and usability

- [ ] Complete cancellation, unknown-outcome reporting, four-request concurrency and queue limits.
- [ ] Add MCP output schemas, consistent pagination and process references bound to PID and creation time.
- [ ] Add a UI action to remove a shared folder.

## Platform coverage

- [ ] Test Vista x86 and Windows 7 x86/x64. Exercise reconnects and collect 72-hour stability data.
- [ ] Confirm the four x64 unwind imports individually on Vista. Successful startup alone does not exercise every path.
- [ ] Check locked screens, user switching and secure UAC desktops.

The token in `runtime.json` relies on the Windows profile directory ACL. Review its protection before distributing the console to shared workstations.
