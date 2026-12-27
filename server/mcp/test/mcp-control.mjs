// Drives the MCP server as an MCP client: started through run.cmd, without a session_id.
//   mcp-control.mjs denied           nothing granted: calls fail with a hint for the user
//   mcp-control.mjs view             view only: screenshots work, input is denied
//   mcp-control.mjs control <dir>    clicks and types into tests\test-ui-app.ps1, whose
//                                    state.json, text.txt and click.txt are in <dir>
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';

const [phase, dir] = process.argv.slice(2);
if (!['denied', 'view', 'control'].includes(phase) || (phase === 'control' && !dir)) {
  console.error('usage: mcp-control.mjs denied | view | control <test-window-dir>');
  process.exit(2);
}
const mcp = fileURLToPath(new URL('../', import.meta.url));
const client = new Client({ name: 'control-smoke', version: '0.2.0' });
const results = [];
const check = (name, ok, detail = '') => results.push({ name, ok: Boolean(ok), detail: String(detail) });
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function raw(name, args = {}) {
  const r = await client.callTool({ name, arguments: args });
  const text = JSON.parse(r.content.find((c) => c.type === 'text').text);
  return { error: r.isError === true, text, image: r.content.find((c) => c.type === 'image') };
}
async function call(name, args) {
  const r = await raw(name, args);
  if (r.error) throw new Error(`${name}: ${JSON.stringify(r.text)}`);
  return r.text;
}
// Screen pixels -> pixels of a fresh screenshot.
async function aim([sx, sy]) {
  const f = await call('capture_screen');
  const b = f.monitor.bounds;
  return {
    frame_id: f.frame_id,
    x: Math.round(((sx - b.left) * (f.width - 1)) / (f.original_width - 1)),
    y: Math.round(((sy - b.top) * (f.height - 1)) / (f.original_height - 1)),
  };
}

try {
  await client.connect(new StdioClientTransport({ command: 'cmd', args: ['/c', path.join(mcp, 'run.cmd')], stderr: 'pipe' }));
  check('instructions', /capture_screen/.test(client.getInstructions() ?? ''));
  if (phase === 'denied') {
    const r = await raw('capture_screen');
    check('capture_denied', r.error && r.text.code === 'PERMISSION_DENIED', r.text.message);
    check('hint_names_the_button', /Apply/.test(r.text.hint ?? ''), r.text.hint);
  } else if (phase === 'view') {
    const shot = await raw('capture_screen');
    check('capture_jpeg', !shot.error && shot.image?.mimeType === 'image/jpeg', `${shot.text.width}x${shot.text.height}, ${shot.image?.data.length} base64 chars`);
    check('list_services', (await call('list_services')).count !== 0);
    const move = await raw('mouse_move', { frame_id: shot.text.frame_id, x: 1, y: 1 });
    check('input_denied', move.error && move.text.code === 'PERMISSION_DENIED', move.text.message);
  } else {
    const target = JSON.parse(fs.readFileSync(path.join(dir, 'state.json'), 'utf8'));
    const { windows } = await call('list_windows', { title_contains: target.title });
    const win = windows.find((w) => w.window_ref.endsWith(`-${target.hwnd.slice(2)}`));
    check('focus_window', (await call('focus_window', { window_ref: win.window_ref })).focused);
    await call('mouse_click', await aim(target.textbox_center));
    const typed = 'MCP test \u2605 123';
    const { frame_id } = await call('capture_screen');
    await call('key_type', { frame_id, text: typed });
    await sleep(400);
    const got = fs.readFileSync(path.join(dir, 'text.txt'), 'utf8');
    check('typed_text', got === typed, got);
    await call('mouse_click', await aim(target.button_center));
    await sleep(400);
    const clicks = fs.readFileSync(path.join(dir, 'click.txt'), 'utf8').trim();
    check('button_clicked_once', clicks === 'CLICK', clicks);
  }
} catch (e) {
  check('completed', false, e.message);
} finally {
  await client.close().catch(() => undefined);
}
for (const r of results) console.log(`[${r.ok ? 'PASS' : 'FAIL'}] ${phase}.${r.name}${r.detail ? ` - ${r.detail}` : ''}`);
process.exit(results.every((r) => r.ok) ? 0 : 1);
