// Input/frame smoke. Uses only mouse movement and invalid operations to avoid typing into arbitrary windows.
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';

const [sessionId, reportPath] = process.argv.slice(2);
if (!sessionId) {
  console.error('usage: mcp-input.mjs <session_id> [report.json]');
  process.exit(2);
}
const root = fileURLToPath(new URL('../../../', import.meta.url));

const transport = new StdioClientTransport({ command: process.execPath, args: [fileURLToPath(new URL('../src/index.mjs', import.meta.url))], cwd: root, stderr: 'pipe' });
const client = new Client({ name: 'input-smoke', version: '0.2.1' });
const results = [];
const out = { ok: false, checks: results };
function record(name, ok, detail) { results.push({ name, ok, detail }); }
function parse(r, name) {
  if (r.isError) throw new Error(`${name}: ${r.content?.[0]?.text ?? 'tool error'}`);
  return JSON.parse(r.content[0].text);
}
async function raw(name, args) { return client.callTool({ name, arguments: args }); }
async function call(name, args) { return parse(await raw(name, args), name); }
async function capture() {
  const r = await raw('capture_screen', { session_id: sessionId, format: 'png', max_width: 320 });
  if (r.isError) throw new Error(r.content[0].text);
  const meta = JSON.parse(r.content.find((c) => c.type === 'text').text);
  return meta;
}

try {
  await client.connect(transport);
  const tools = (await client.listTools()).tools.map((t) => t.name);
  const needed = ['get_cursor_position', 'focus_window', 'control_window', 'mouse_move', 'mouse_click', 'mouse_drag', 'mouse_scroll', 'key_type', 'key_press', 'desktop_wait_change'];
  record('input.tools_present', needed.every((n) => tools.includes(n)), `tools=${tools.length}`);
  record('input.tool_count_29', tools.length === 29, `count=${tools.length}`);

  const p0 = await call('get_cursor_position', { session_id: sessionId });
  const f1 = await capture();
  const b = f1.monitor.bounds;
  const cx = Math.floor(f1.width / 2), cy = Math.floor(f1.height / 2);
  const moved = await call('mouse_move', { session_id: sessionId, frame_id: f1.frame_id, x: cx, y: cy });
  const p1 = await call('get_cursor_position', { session_id: sessionId });
  const expX = b.left + Math.round((cx * (f1.original_width - 1)) / Math.max(1, f1.width - 1));
  const expY = b.top + Math.round((cy * (f1.original_height - 1)) / Math.max(1, f1.height - 1));
  record('input.mouse_move_maps_frame', Math.abs(p1.x - expX) <= 2 && Math.abs(p1.y - expY) <= 2, `cursor=${p1.x},${p1.y} expected~${expX},${expY} after_move=${moved.x},${moved.y} before=${p0.x},${p0.y}`);
  record('input.frame_metadata', /^[0-9a-f]{32}$/.test(f1.frame_id ?? '') && /^[0-9a-f]{16}$/.test(f1.layout_version ?? ''), `frame=${f1.frame_id} layout=${f1.layout_version}`);

  const stale = await raw('mouse_move', { session_id: sessionId, frame_id: f1.frame_id, x: 10, y: 10 });
  record('input.stale_frame_rejected', stale.isError === true && /STALE_FRAME/.test(stale.content[0].text), stale.isError ? stale.content[0].text.slice(0, 80) : 'not rejected');

  // Restore the original cursor position using a fresh frame and image coordinates computed from its metadata.
  const f2 = await capture();
  const iw = Math.max(0, Math.min(f2.width - 1, Math.round(((p0.x - b.left) * (f2.width - 1)) / Math.max(1, f2.original_width - 1))));
  const ih = Math.max(0, Math.min(f2.height - 1, Math.round(((p0.y - b.top) * (f2.height - 1)) / Math.max(1, f2.original_height - 1))));
  await call('mouse_move', { session_id: sessionId, frame_id: f2.frame_id, x: iw, y: ih });
  const p2 = await call('get_cursor_position', { session_id: sessionId });
  record('input.cursor_restored', Math.abs(p2.x - p0.x) <= 10 && Math.abs(p2.y - p0.y) <= 10, `restored=${p2.x},${p2.y} original=${p0.x},${p0.y}`);

  const f3 = await capture();
  const wait = await call('desktop_wait_change', { session_id: sessionId, frame_id: f3.frame_id, timeout_ms: 300 });
  record('input.wait_change', typeof wait.changed === 'boolean' && typeof wait.waited_ms === 'number', `changed=${wait.changed} waited=${wait.waited_ms}`);

  const badKey = await raw('key_press', { session_id: sessionId, frame_id: f3.frame_id, key: 'win+r' });
  record('input.disallowed_key_rejected', badKey.isError === true && /KEY_NOT_ALLOWED/.test(badKey.content[0].text), badKey.isError ? badKey.content[0].text.slice(0, 80) : 'not rejected');

  const windows = await call('list_windows', { session_id: sessionId });
  const hasRef = (windows.windows ?? []).length > 0 && /^w1-[0-9a-f]{8}-[0-9a-f]+$/.test(windows.windows[0].window_ref ?? '');
  record('input.window_refs', hasRef, `windows=${windows.count} sample=${windows.windows?.[0]?.window_ref}`);
  const badFocus = await raw('focus_window', { session_id: sessionId, window_ref: 'w1-00000000-0' });
  record('input.invalid_window_ref_rejected', badFocus.isError === true && /TARGET_CHANGED/.test(badFocus.content[0].text), badFocus.isError ? badFocus.content[0].text.slice(0, 80) : 'not rejected');

  out.ok = results.every((r) => r.ok);
} catch (e) {
  out.error = e.message;
  out.ok = false;
} finally {
  await client.close().catch(() => undefined);
}
if (reportPath) fs.writeFileSync(reportPath, JSON.stringify(out) + '\n', 'utf8');
process.stdout.write(JSON.stringify(out) + '\n');
process.exit(out.ok ? 0 : 1);