// Verify the launcher and SDK without connecting to a device or changing pairing state.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';

const client = new Client({ name: 'startup-check', version: '1.0.0' });
const root = new URL('../../../', import.meta.url);
const config = JSON.parse(readFileSync(new URL('.mcp.json', root), 'utf8'));
const { command, args } = config.mcpServers.nt6bridge;
const transport = new StdioClientTransport({
  command,
  args,
  cwd: fileURLToPath(root),
  stderr: 'inherit',
});

try {
  await client.connect(transport);
  assert.equal(client.getServerVersion()?.name, 'nt6bridge');
  const { tools } = await client.listTools();
  assert.equal(tools.length, 29);
  assert.ok(tools.some(tool => tool.name === 'device_list'), 'Missing device_list');
  console.log(`MCP startup passed (${tools.length} tools).`);
} finally {
  await client.close();
}
