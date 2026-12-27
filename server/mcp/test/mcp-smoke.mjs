// MCP-over-pipe smoke test. Requires a running console and vb-console pipe host,
// plus one active VB/1 session (started by test-console.ps1).
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';

const root = fileURLToPath(new URL('../../../', import.meta.url));

const transport = new StdioClientTransport({
  command: process.execPath,
  args: [fileURLToPath(new URL('../src/index.mjs', import.meta.url))],
  cwd: root,
  env: process.env.NT6BRIDGE_PIPE ? { NT6BRIDGE_PIPE: process.env.NT6BRIDGE_PIPE } : {},
  stderr: 'pipe',
});
let stderr = '';
transport.stderr?.on('data', (d) => (stderr += d.toString()));

const client = new Client({ name: 'mcp-smoke', version: '0.2.1' });
const result = { ok: false, tools: [], devices: 0, sessions_before: 0, closed: false, sessions_after: null, error: null };
try {
  await client.connect(transport);
  const tools = await client.listTools();
  result.tools = tools.tools.map((t) => t.name).sort();
  for (const name of ['device_list', 'device_capabilities', 'session_status', 'session_close']) {
    if (!result.tools.includes(name)) throw new Error(`missing tool ${name}`);
  }
  const parse = (r, name) => {
    if (r.isError) throw new Error(`${name} returned an error: ${r.content?.[0]?.text}`);
    return JSON.parse(r.content[0].text);
  };
  const devices = parse(await client.callTool({ name: 'device_list', arguments: {} }), 'device_list');
  result.devices = devices.devices?.length ?? 0;
  const before = parse(await client.callTool({ name: 'session_status', arguments: {} }), 'session_status');
  result.sessions_before = before.sessions?.length ?? 0;
  if (result.sessions_before < 1) throw new Error('expected one active session before session_close');
  const sid = before.sessions[0].session_id;
  parse(await client.callTool({ name: 'session_close', arguments: { session_id: sid } }), 'session_close');
  result.closed = true;
  await new Promise((r) => setTimeout(r, 800));
  const after = parse(await client.callTool({ name: 'session_status', arguments: {} }), 'session_status');
  result.sessions_after = after.sessions?.length ?? 0;
  if (result.sessions_after !== 0) throw new Error('session still active after session_close');
  result.ok = true;
} catch (e) {
  result.error = e.message;
} finally {
  await client.close().catch(() => undefined);
}
result.stderrTail = stderr.slice(-400);
process.stdout.write(JSON.stringify(result) + '\n');
process.exit(result.ok ? 0 : 1);
