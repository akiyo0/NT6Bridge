// File smoke: list roots/dir, stat, search, chunked UTF-8 read, and chunked download.
import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';

const [sessionId, rootId, downloadDir, reportPath] = process.argv.slice(2);
if (!sessionId || !rootId || !downloadDir) {
  console.error('usage: mcp-files.mjs <session_id> <root_id> <download_dir> [report.json]');
  process.exit(2);
}
const root = fileURLToPath(new URL('../../../', import.meta.url));

const transport = new StdioClientTransport({
  command: process.execPath,
  args: [fileURLToPath(new URL('../src/index.mjs', import.meta.url))],
  cwd: root,
  env: { ...process.env, NT6BRIDGE_DOWNLOAD_DIR: downloadDir },
  stderr: 'pipe',
});
const client = new Client({ name: 'files-smoke', version: '0.2.1' });
const results = [];
const out = { ok: false, checks: results };
function record(name, ok, detail) { results.push({ name, ok, detail }); }
function parse(r, name) {
  if (r.isError) throw new Error(`${name}: ${r.content?.[0]?.text ?? 'tool error'}`);
  return JSON.parse(r.content[0].text);
}
async function call(name, args) {
  return parse(await client.callTool({ name, arguments: args }), name);
}

try {
  await client.connect(transport);
  const tools = (await client.listTools()).tools.map((t) => t.name);
  const needed = ['list_roots', 'list_dir', 'stat_path', 'search_files', 'read_file', 'download_file', 'list_services'];
  record('files.tools_present', needed.every((n) => tools.includes(n)), `tools=${tools.length}`);

  const roots = await call('list_roots', { session_id: sessionId });
  record('files.list_roots', roots.roots?.some((r) => r.root_id === rootId), `roots=${roots.roots?.length}`);

  const dir = await call('list_dir', { session_id: sessionId, root_id: rootId, path: '' });
  const names = (dir.entries ?? []).map((e) => e.name);
  record('files.list_dir', names.includes('hello.txt') && names.includes('blob.bin'), `entries=${dir.count}`);

  const st = await call('stat_path', { session_id: sessionId, root_id: rootId, path: 'hello.txt' });
  record('files.stat_path', st.exists === true && st.type === 'file' && /^v1-/.test(st.revision ?? ''), `revision=${st.revision}`);

  // 5-byte chunks across 3-byte UTF-8 characters: each chunk must stop on a character boundary.
  let offset = 0, text = '', chunks = 0, revision = st.revision;
  for (;;) {
    const r = await call('read_file', { session_id: sessionId, root_id: rootId, path: 'hello.txt', offset: String(offset), max_bytes: 5, encoding: 'auto', revision });
    if (chunks === 0) record('files.utf8_first_chunk', r.bytes_read === 3 && r.data === '\u2605', `bytes=${r.bytes_read} data=${r.data}`);
    text += r.data;
    offset = Number(r.next_offset);
    chunks++;
    if (r.eof) break;
    if (chunks > 20) throw new Error('too many read_file chunks');
  }
  record('files.read_text_chunks', text === '\u2605'.repeat(4), `chunks=${chunks} text=${text}`);

  const badRev = await call('read_file', { session_id: sessionId, root_id: rootId, path: 'hello.txt', revision: 'v1-0-0' }).catch((e) => ({ error: e.message }));
  record('files.revision_mismatch', /FILE_CHANGED/.test(badRev.error ?? ''), badRev.error ?? 'no error');

  const search = await call('search_files', { session_id: sessionId, root_id: rootId, path: '', pattern: '*.txt', max_depth: 3 });
  record('files.search_files', (search.results ?? []).some((x) => x.path === 'hello.txt'), `count=${search.count}`);

  const traversal = await call('read_file', { session_id: sessionId, root_id: rootId, path: '../outside.txt' }).catch((e) => ({ error: e.message }));
  record('files.traversal_rejected', /traversal|invalid/i.test(traversal.error ?? ''), (traversal.error ?? 'no error').slice(0, 80));
  const absolute = await call('read_file', { session_id: sessionId, root_id: rootId, path: 'C:\\Windows\\win.ini' }).catch((e) => ({ error: e.message }));
  record('files.absolute_rejected', /relative|invalid|':'/i.test(absolute.error ?? ''), (absolute.error ?? 'no error').slice(0, 80));

  await fsp.rm(downloadDir, { recursive: true, force: true });
  const expected = await fsp.readFile(path.join(root, 'debug', 'test-tools-root', 'blob.bin'));
  const expectedSha = crypto.createHash('sha256').update(expected).digest('hex');
  const dl = await call('download_file', { session_id: sessionId, root_id: rootId, remote_path: 'blob.bin', save_as: 'test-download.bin' });
  const local = await fsp.readFile(path.join(downloadDir, 'test-download.bin'));
  const localSha = crypto.createHash('sha256').update(local).digest('hex');
  record('files.download_chunks', dl.bytes === expected.length && local.length === expected.length && localSha === expectedSha, `bytes=${dl.bytes} sha=${localSha.slice(0, 12)}`);
  const again = await call('download_file', { session_id: sessionId, root_id: rootId, remote_path: 'blob.bin', save_as: 'test-download.bin' }).catch((e) => ({ error: e.message }));
  record('files.download_no_overwrite', /ALREADY_EXISTS/.test(again.error ?? ''), (again.error ?? 'no error').slice(0, 80));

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