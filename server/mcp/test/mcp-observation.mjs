// Observation smoke: calls read-only device tools through the MCP bridge.
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';

const sessionId = process.argv[2];
if (!sessionId) {
  console.error('usage: mcp-observation.mjs <session_id>');
  process.exit(2);
}
const root = fileURLToPath(new URL('../../../', import.meta.url));

const transport = new StdioClientTransport({
  command: process.execPath,
  args: [fileURLToPath(new URL('../src/index.mjs', import.meta.url))],
  cwd: root,
  stderr: 'pipe',
});
const client = new Client({ name: 'observation-smoke', version: '0.2.0' });
const results = [];
const out = { ok: false, tools: [], checks: results };

function record(name, ok, detail) {
  results.push({ name, ok, detail });
}
function parse(r, name) {
  if (r.isError) throw new Error(`${name}: ${r.content?.[0]?.text ?? 'tool error'}`);
  return JSON.parse(r.content[0].text);
}

try {
  await client.connect(transport);
  const tools = await client.listTools();
  out.tools = tools.tools.map((t) => t.name).sort();
  for (const name of ['system_info', 'system_stats', 'list_processes', 'get_process', 'process_metrics', 'list_monitors', 'list_windows', 'capture_screen']) {
    if (!out.tools.includes(name)) throw new Error(`missing tool ${name}`);
  }
  record('tools.present', true, `${out.tools.length} tools`);

  const info = parse(await client.callTool({ name: 'system_info', arguments: { session_id: sessionId } }), 'system_info');
  record('system_info', Boolean(info.os?.version && info.agent_version), `${info.os?.name} ${info.os?.version} ${info.agent_arch} elevated=${info.elevated}`);

  const stats = parse(await client.callTool({ name: 'system_stats', arguments: { session_id: sessionId, include_disks: true } }), 'system_stats');
  record('system_stats', typeof stats.cpu?.usage_percent === 'number' && stats.memory?.total_bytes > 0, `cpu=${stats.cpu?.usage_percent?.toFixed?.(1)}% mem=${stats.memory?.total_bytes} procs=${stats.process_count}`);

  const procs = parse(await client.callTool({ name: 'list_processes', arguments: { session_id: sessionId, name: 'vb-agent', include_memory: true } }), 'list_processes');
  const agentProc = procs.processes?.find((p) => p.name.toLowerCase() === 'vb-agent.exe') ?? procs.processes?.[0];
  record('list_processes', Boolean(agentProc), `count=${procs.count} agent_pid=${agentProc?.pid}`);

  if (agentProc) {
    const detail = parse(await client.callTool({ name: 'get_process', arguments: { session_id: sessionId, pid: agentProc.pid } }), 'get_process');
    record('get_process', Boolean(detail.accessible && detail.path), `pid=${detail.pid} path=${detail.path}`);
    const metrics = parse(await client.callTool({ name: 'process_metrics', arguments: { session_id: sessionId, pid: agentProc.pid, window_s: 1 } }), 'process_metrics');
    record('process_metrics', typeof metrics.cpu_percent === 'number' && metrics.working_set_bytes > 0, `cpu=${metrics.cpu_percent?.toFixed?.(1)}% ws=${metrics.working_set_bytes}`);
  } else {
    record('get_process', false, 'agent process not found');
    record('process_metrics', false, 'agent process not found');
  }

  const monitors = parse(await client.callTool({ name: 'list_monitors', arguments: { session_id: sessionId } }), 'list_monitors');
  record('list_monitors', monitors.count >= 1 && monitors.monitors?.[0]?.width > 0, `count=${monitors.count} first=${monitors.monitors?.[0]?.width}x${monitors.monitors?.[0]?.height}`);

  const windows = parse(await client.callTool({ name: 'list_windows', arguments: { session_id: sessionId } }), 'list_windows');
  record('list_windows', Array.isArray(windows.windows), `count=${windows.count} foreground=${windows.foreground}`);

  const shot = await client.callTool({ name: 'capture_screen', arguments: { session_id: sessionId, format: 'png', max_width: 320 } });
  if (shot.isError) throw new Error(`capture_screen: ${shot.content?.[0]?.text}`);
  const meta = JSON.parse(shot.content.find((c) => c.type === 'text').text);
  const image = shot.content.find((c) => c.type === 'image');
  const bytes = image ? Buffer.from(image.data, 'base64') : Buffer.alloc(0);
  record('capture_screen', Boolean(image && bytes.length > 1000 && meta.width <= 320), `${meta.original_width}x${meta.original_height} -> ${meta.width}x${meta.height} bytes=${bytes.length} mime=${image?.mimeType}`);

  out.ok = results.every((r) => r.ok);
} catch (e) {
  out.error = e.message;
  out.ok = false;
} finally {
  await client.close().catch(() => undefined);
}
process.stdout.write(JSON.stringify(out) + '\n');
process.exit(out.ok ? 0 : 1);