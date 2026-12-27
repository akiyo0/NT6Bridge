#!/usr/bin/env node
// NT6Bridge Win10 console.
// Owns the device connection (TLS 1.3 mutual certificates), pairing window, device registry,
// sessions and a loopback control channel. The GUI and the local named-pipe bridge are
// separate local clients; the network cannot start or extend pairing.
//
// By default the modes are exclusive. --pairing-inbox allows the local GUI
// to receive a pending request alongside business, never to auto-approve it.
//   business: accepts only ALPN vb/1
//   pairing:  accepts only ALPN vb-offer/1 then vb-enroll/1
//
// Local control protocol (NDJSON over 127.0.0.1, token in runtime.json):
//   hello {token, role:"ui"|"bridge"} -> {ok, mode, ca_sha256}
//   status, device_list, device_capabilities, session_status, session_close
//   pairing_start, pairing_stop, revoke_device and delete_device require the UI role

import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import tls from 'node:tls';
import { spawn } from 'node:child_process';
import { FULL_ACCESS, IDLE_MS, afterTimeout, isFull, renewAccess } from './access.mjs';

const VERSION = '0.2.0';
const DEFAULT_PORT = 48622;
const MAX_HEADER = 65536;
const MAX_BODY = 262144;
const MAX_PAIRING_BODY = 16384;

const args = parseArgs(process.argv.slice(2));
const command = args._[0] ?? 'serve';
const inbox = Boolean(args['pairing-inbox']);
if (inbox && (args.approval !== 'gui' || args['auto-approve'] || args.pairing)) {
  fail('--pairing-inbox requires interactive GUI approval and business mode');
}
const stateDir = path.resolve(args['state-dir'] ?? path.join(process.env.LOCALAPPDATA ?? '.', 'NT6BridgeConsole'));
const keytool = path.resolve(args.keytool ?? path.join(process.cwd(), 'build', 'keytool', 'vb-keytool.exe'));
const logPath = args.log ? path.resolve(args.log) : path.join(stateDir, 'console.log');

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) {
      out._.push(a);
      continue;
    }
    const key = a.slice(2);
    if (key === 'pairing' || key === 'pairing-inbox' || key === 'auto-approve' || key === 'once' || key === 'until-disconnect') {
      out[key] = true;
      continue;
    }
    const value = argv[++i];
    if (value === undefined) fail(`--${key} requires a value`);
    out[key] = value;
  }
  return out;
}

function fail(message) {
  process.stderr.write(`nt6bridge-console: ${message}\n`);
  process.exit(2);
}

const runtime = {
  listener: null,
  mode: 'business',
  pairingExpiresAt: 0,
  pending: null,
  accepting: inbox,
  nextOfferAt: 0,
  sessions: new Map(),
  deviceCache: new Map(),
  controlClients: new Set(),
  startedAt: Date.now(),
  caSha256: '',
  controlPort: 0,
  token: crypto.randomBytes(32).toString('hex'),
};

function log(message) {
  const line = `${new Date().toISOString()} ${message}`;
  process.stdout.write(line + '\n');
  try {
    fs.appendFileSync(logPath, line + '\r\n');
  } catch {
    /* ignore log failures */
  }
  broadcast({ event: 'log', message: line });
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function groupFingerprint(hex) {
  return hex.toUpperCase().match(/.{1,8}/g)?.join(' ') ?? hex;
}

function randomHex(bytes) {
  return crypto.randomBytes(bytes).toString('hex');
}

async function ensureStateDir() {
  await fsp.mkdir(stateDir, { recursive: true });
}

function runKeytool(kargs, stdinData) {
  return new Promise((resolve, reject) => {
    const child = spawn(keytool, kargs, { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
    const out = [];
    const err = [];
    child.stdout.on('data', (d) => out.push(d));
    child.stderr.on('data', (d) => err.push(d));
    child.once('error', (e) => reject(new Error(`cannot run ${keytool}: ${e.message}`)));
    child.once('close', (code) => {
      const stdout = Buffer.concat(out);
      const stderr = Buffer.concat(err).toString('utf8');
      if (code !== 0) reject(new Error(`vb-keytool ${kargs[0]} failed (code ${code}): ${stderr.trim()}`));
      else resolve({ stdout, stderr });
    });
    if (stdinData) child.stdin.end(stdinData);
    else child.stdin.end();
  });
}

async function initState(force) {
  await ensureStateDir();
  const res = await runKeytool(['init', '--dir', stateDir, ...(force ? ['--force'] : [])]);
  return JSON.parse(res.stdout.toString('utf8').trim());
}

async function caFingerprint() {
  const res = await runKeytool(['ca-fingerprint', '--dir', stateDir]);
  return res.stdout.toString('utf8').trim();
}

function loadDevices() {
  const p = path.join(stateDir, 'devices.json');
  try {
    return JSON.parse(fs.readFileSync(p, 'utf8'));
  } catch {
    return { devices: [] };
  }
}

function saveDevices(store) {
  const target = path.join(stateDir, 'devices.json');
  const temp = target + '.' + process.pid + '.tmp';
  fs.writeFileSync(temp, JSON.stringify(store, null, 2) + '\n', 'utf8');
  fs.renameSync(temp, target);
}

function runtimePath() {
  return path.join(stateDir, 'runtime.json');
}

function writeRuntimeFile() {
  try {
    fs.writeFileSync(
      runtimePath(),
      JSON.stringify(
        {
          version: VERSION,
          pid: process.pid,
          ...listenerStatus(),
          control_port: runtime.controlPort,
          token: runtime.token,
          mode: runtime.mode,
          inbox,
          accepting: runtime.accepting,
          approval: runtime.pending?.approval ?? null,
          pairing_expires_at: runtime.mode === 'pairing' ? new Date(runtime.pairingExpiresAt).toISOString() : null,
          ca_sha256: runtime.caSha256,
          started_at: new Date(runtime.startedAt).toISOString(),
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
  } catch (e) {
    log(`failed to write runtime.json: ${e.message}`);
  }
}

function removeRuntimeFile() {
  try {
    fs.unlinkSync(runtimePath());
  } catch {
    /* ignore */
  }
}

// ---------------------------- framing ----------------------------

function writeFrame(socket, header, body = Buffer.alloc(0)) {
  const text = Buffer.from(JSON.stringify(header), 'utf8');
  if (text.length < 1 || text.length > MAX_HEADER) throw new Error('header size out of range');
  if (body.length > MAX_BODY) throw new Error('body size out of range');
  const prefix = Buffer.alloc(8);
  prefix.writeUInt32BE(text.length, 0);
  prefix.writeUInt32BE(body.length, 4);
  socket.write(Buffer.concat([prefix, text, body]));
}

function sendClose(socket, reason) {
  try {
    writeFrame(socket, { v: 1, kind: 'close', reason });
  } catch {
    /* ignore */
  }
  setTimeout(() => socket.destroy(), 100);
}

class FrameReader {
  constructor(socket) {
    this.socket = socket;
    this.buf = Buffer.alloc(0);
    this.waiter = null;
    this.closed = false;
    socket.on('data', (d) => {
      this.buf = Buffer.concat([this.buf, d]);
      this.pump();
    });
    socket.on('close', () => {
      this.closed = true;
      if (this.waiter) this.waiter.reject(new Error('connection closed'));
      this.waiter = null;
    });
    socket.on('error', (e) => {
      this.closed = true;
      if (this.waiter) this.waiter.reject(e);
      this.waiter = null;
    });
  }

  pump() {
    if (!this.waiter) return;
    if (this.buf.length < 8) return;
    const hlen = this.buf.readUInt32BE(0);
    const blen = this.buf.readUInt32BE(4);
    if (hlen < 1 || hlen > MAX_HEADER || blen > MAX_BODY) {
      const w = this.waiter;
      this.waiter = null;
      this.closed = true;
      this.socket.destroy();
      w.reject(new Error('invalid frame length'));
      return;
    }
    if (this.buf.length < 8 + hlen + blen) return;
    const text = this.buf.subarray(8, 8 + hlen).toString('utf8');
    const body = Buffer.from(this.buf.subarray(8 + hlen, 8 + hlen + blen));
    this.buf = this.buf.subarray(8 + hlen + blen);
    let header;
    try {
      header = JSON.parse(text);
    } catch {
      const w = this.waiter;
      this.waiter = null;
      this.closed = true;
      this.socket.destroy();
      w.reject(new Error('invalid JSON header'));
      return;
    }
    const w = this.waiter;
    this.waiter = null;
    w.resolve({ header, body });
  }

  read(timeoutMs = 15000) {
    return new Promise((resolve, reject) => {
      if (this.closed) {
        reject(new Error('connection closed'));
        return;
      }
      const timer = setTimeout(() => {
        if (this.waiter) {
          this.waiter = null;
          this.socket.destroy();
          reject(new Error('frame read timeout'));
        }
      }, timeoutMs);
      this.waiter = {
        resolve: (v) => {
          clearTimeout(timer);
          resolve(v);
        },
        reject: (e) => {
          clearTimeout(timer);
          reject(e);
        },
      };
      this.pump();
    });
  }
}

function kindOf(header) {
  if (!header || typeof header !== 'object') throw new Error('frame header is not an object');
  if (header.v !== 1) throw new Error('unsupported frame version');
  if (typeof header.kind !== 'string') throw new Error('frame header has no kind');
  return header.kind;
}

// ---------------------------- local control channel ----------------------------

function broadcast(message) {
  const line = JSON.stringify(message) + '\n';
  for (const client of runtime.controlClients) {
    try {
      client.socket.write(line);
    } catch {
      /* ignore */
    }
  }
}

function startControlServer() {
  return new Promise((resolve) => {
    const server = net.createServer((socket) => {
      const client = { socket, role: null, authed: false, buffer: '' };
      runtime.controlClients.add(client);
      socket.on('data', (d) => {
        client.buffer += d.toString('utf8');
        for (;;) {
          const nl = client.buffer.indexOf('\n');
          if (nl < 0) break;
          const line = client.buffer.slice(0, nl).trim();
          client.buffer = client.buffer.slice(nl + 1);
          if (!line) continue;
          handleControlLine(client, line);
        }
      });
      const cleanup = () => runtime.controlClients.delete(client);
      socket.on('close', cleanup);
      socket.on('error', cleanup);
    });
    server.listen(0, '127.0.0.1', () => {
      runtime.controlPort = server.address().port;
      log(`local control channel on 127.0.0.1:${runtime.controlPort} (token file runtime.json)`);
      resolve(server);
    });
  });
}

function controlReply(client, id, ok, result, error) {
  const message = { id, ok };
  if (ok) message.result = result;
  else message.error = error;
  try {
    client.socket.write(JSON.stringify(message) + '\n');
  } catch {
    /* ignore */
  }
}

function requireUi(client, id) {
  if (client.role !== 'ui') {
    controlReply(client, id, false, null, { code: 'PERMISSION_DENIED', message: 'this command is only available to the local UI' });
    return false;
  }
  return true;
}

function handleControlLine(client, line) {
  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    controlReply(client, null, false, null, { code: 'INVALID_REQUEST', message: 'invalid JSON' });
    return;
  }
  const id = msg.id ?? null;
  const cmd = msg.cmd;
  const params = msg.params ?? {};
  if (!client.authed) {
    if (cmd !== 'hello') {
      controlReply(client, id, false, null, { code: 'UNAUTHENTICATED', message: 'send hello with the runtime token first' });
      return;
    }
    if (msg.role !== 'ui' && msg.role !== 'bridge') {
      controlReply(client, id, false, null, { code: 'INVALID_REQUEST', message: 'role must be ui or bridge' });
      return;
    }
    const expected = Buffer.from(runtime.token, 'hex');
    const provided = Buffer.from(String(msg.token ?? ''), 'hex');
    if (provided.length !== expected.length || !crypto.timingSafeEqual(provided, expected)) {
      controlReply(client, id, false, null, { code: 'PERMISSION_DENIED', message: 'invalid local token' });
      client.socket.destroy();
      return;
    }
    client.authed = true;
    client.role = msg.role;
    if (client.role !== 'ui') log(`local ${client.role} client connected`);
    controlReply(client, id, true, { version: VERSION, mode: runtime.mode, ca_sha256: runtime.caSha256 });
    return;
  }
  void handleControlCommand(client, id, cmd, params);
}

async function handleControlCommand(client, id, cmd, params) {
  try {
    switch (cmd) {
      case 'server_start':
      case 'server_stop': {
        if (!requireUi(client, id)) return;
        const listener = runtime.listener;
        if (listener.busy) throw new Error('Listener change in progress');
        listener.busy = true;
        try {
          if (cmd === 'server_stop') await listener.stop();
          else await listener.start(params.host, params.port, true);
          controlReply(client, id, true, listenerStatus());
        } finally {
          listener.busy = false;
        }
        return;
      }
      case 'status':
        controlReply(client, id, true, statusObject());
        return;
      case 'device_list':
        controlReply(client, id, true, { devices: listDevices() });
        return;
      case 'device_capabilities': {
        const deviceId = String(params.device_id ?? '');
        const cached = runtime.deviceCache.get(deviceId);
        const store = loadDevices();
        const record = store.devices.find((d) => d.device_id === deviceId);
        if (!record && !cached) {
          controlReply(client, id, false, null, { code: 'UNKNOWN_DEVICE', message: 'unknown device' });
          return;
        }
        controlReply(client, id, true, {
          device_id: deviceId,
          alias: record?.alias ?? null,
          online: Boolean(cached?.online),
          last_seen: cached?.last_seen ?? null,
          agent_version: cached?.agent_version ?? null,
          minor_max: cached?.minor_max ?? null,
          supported: cached?.supported ?? [],
          recv_limit: cached?.recv_limit ?? null,
          revoked: Boolean(record?.revoked),
        });
        return;
      }
      case 'session_status':
        controlReply(client, id, true, { sessions: [...runtime.sessions.values()].map((s) => publicSession(s)) });
        return;
      case 'session_close': {
        const sessionId = String(params.session_id ?? '');
        const session = runtime.sessions.get(sessionId);
        if (!session) {
          controlReply(client, id, false, null, { code: 'UNKNOWN_SESSION', message: 'unknown session' });
          return;
        }
        sendClose(session.socket, 'SESSION_CLOSED_BY_USER');
        log(`session ${sessionId} closed from local control`);
        controlReply(client, id, true, { session_id: sessionId, closing: true });
        return;
      }
      case 'stop_viewing':
      case 'grant': {
        if (!requireUi(client, id)) return;
        const sessionId = String(params.session_id ?? '');
        const session = runtime.sessions.get(sessionId);
        if (!session) {
          controlReply(client, id, false, null, { code: 'UNKNOWN_SESSION', message: 'unknown session' });
          return;
        }
        const stop = cmd === 'stop_viewing';
        const untilDisconnect = params.until_disconnect === true;
        const requested = !stop && Array.isArray(params.capabilities) ? params.capabilities.map(String) : [];
        if (!stop && (requested.length === 0 || requested.some((c) => !FULL_ACCESS.includes(c)))) {
          controlReply(client, id, false, null, { code: 'INVALID_REQUEST', message: 'capabilities must be a non-empty subset of the known capabilities' });
          return;
        }
        let expiresAt = null;
        if (untilDisconnect) {
          if (params.minutes !== undefined || requested.some((c) => c !== 'metrics.read' && c !== 'desktop.view')) {
            controlReply(client, id, false, null, { code: 'INVALID_REQUEST', message: 'until_disconnect is for metrics and desktop viewing only, without minutes' });
            return;
          }
        } else if (!stop) {
          const minutes = Number(params.minutes ?? 30);
          if (!Number.isInteger(minutes) || minutes < 1 || minutes > 60) {
            controlReply(client, id, false, null, { code: 'INVALID_REQUEST', message: 'minutes must be 1..60' });
            return;
          }
          expiresAt = new Date(Date.now() + (isFull(requested) ? IDLE_MS : minutes * 60_000)).toISOString();
        }
        applyGrant(session, requested, expiresAt);
        log(stop ? `stopped viewing on session ${sessionId}`
                 : `granted ${requested.join(',')} on session ${sessionId} until ${expiresAt ?? 'disconnect'}, epoch ${session.grant_epoch}`);
        controlReply(client, id, true, { session_id: sessionId, grant_epoch: session.grant_epoch, granted: session.granted, expires_at: session.expires_at });
        return;
      }
      case 'device_request': {
        const sessionId = String(params.session_id ?? '');
        const session = runtime.sessions.get(sessionId);
        if (!session) {
          controlReply(client, id, false, null, { code: 'UNKNOWN_SESSION', message: 'unknown session' });
          return;
        }
        const devCmd = String(params.cmd ?? '');
        const cap = capabilityFor(devCmd);
        if (!cap) {
          controlReply(client, id, false, null, { code: 'UNSUPPORTED', message: `unsupported device command ${devCmd}` });
          return;
        }
        expireGrant(session);
        if (!session.granted.includes(cap)) {
          controlReply(client, id, false, null, { code: 'PERMISSION_DENIED', message: `capability ${cap} is not granted` });
          return;
        }
        const timeoutMs = Math.min(Math.max(Number(params.timeout_ms ?? 15000), 1000), 120000);
        try {
          const epoch = session.grant_epoch;
          const result = await deviceRequest(session, devCmd, params.params ?? {}, timeoutMs);
          expireGrant(session);
          if (session.grant_epoch !== epoch) throw Object.assign(new Error('Access changed'), { code: 'STALE_GRANT' });
          if (client.role === 'bridge') recordActivity(session);
          controlReply(client, id, true, result);
        } catch (e) {
          controlReply(client, id, false, null, { code: e.code ?? 'DEVICE_ERROR', message: e.message });
        }
        return;
      }
      case 'pairing_start': {
        if (!requireUi(client, id)) return;
        if (inbox) {
          runtime.accepting = true;
          writeRuntimeFile();
          controlReply(client, id, true, { accepting: true });
          return;
        }
        const minutes = Number(params.minutes ?? 5);
        if (!Number.isInteger(minutes) || minutes < 1 || minutes > 60) {
          controlReply(client, id, false, null, { code: 'INVALID_REQUEST', message: 'minutes must be 1..60' });
          return;
        }
        enterPairing(minutes);
        controlReply(client, id, true, { mode: runtime.mode, expires_at: new Date(runtime.pairingExpiresAt).toISOString() });
        return;
      }
      case 'pairing_decide': {
        if (!requireUi(client, id)) return;
        const p = runtime.pending;
        if (!pairingActive() || !p?.approval || p.socket.destroyed || p.socket.readableEnded ||
            p.approval.id !== params.id || p.approval.fingerprint !== params.fingerprint ||
            typeof params.approve !== 'boolean') {
          controlReply(client, id, false, null, { code: 'STALE_REQUEST', message: 'Pairing request expired or changed' });
          return;
        }
        p.decide(params.approve);
        controlReply(client, id, true, { accepted: params.approve });
        return;
      }
      case 'pairing_stop':
        if (!requireUi(client, id)) return;
        if (inbox) runtime.accepting = false;
        leavePairing('local_stop');
        controlReply(client, id, true, { mode: runtime.mode });
        return;
      case 'delete_device':
      case 'revoke_device': {
        if (!requireUi(client, id)) return;
        const deviceId = String(params.device_id ?? '');
        const store = loadDevices();
        const d = store.devices.find((x) => x.device_id === deviceId);
        if (!d) {
          controlReply(client, id, false, null, { code: 'UNKNOWN_DEVICE', message: 'unknown device' });
          return;
        }
        const deleting = cmd === 'delete_device';
        if (deleting) store.devices = store.devices.filter(record => record.device_id !== deviceId);
        else {
          d.revoked = true;
          d.revoked_at = new Date().toISOString();
        }
        saveDevices(store);
        if (deleting) runtime.deviceCache.delete(deviceId);
        for (const session of runtime.sessions.values()) {
          if (session.device_id === deviceId) session.revoke();
        }
        const action = deleting ? 'deleted' : 'revoked';
        broadcast({ event: 'device_' + action, device_id: deviceId });
        log(`device ${deviceId} ${action} from local control`);
        controlReply(client, id, true, { device_id: deviceId, [action]: true });
        return;
      }
      default:
        controlReply(client, id, false, null, { code: 'UNKNOWN_COMMAND', message: `unknown command ${cmd}` });
    }
  } catch (e) {
    controlReply(client, id, false, null, { code: 'INTERNAL_ERROR', message: e.message });
  }
}

// No grant is persisted in the paired device record. New sessions start empty.
function expireGrant(session) {
  const remaining = afterTimeout(session);
  if (remaining === null || session.socket.destroyed) return;
  applyGrant(session, remaining, null);
  log('Access expired on ' + session.session_id + ', now ' + session.state);
}

function rememberDevice(id, changes) {
  try {
    const store = loadDevices();
    const device = store.devices.find(d => d.device_id === id);
    if (device) {
      Object.assign(device, changes);
      saveDevices(store);
    }
  } catch (error) {
    log('Cannot save device details: ' + error.message);
  }
}

function recordActivity(session) {
  const now = Date.now();
  renewAccess(session, now);
  const cached = runtime.deviceCache.get(session.device_id);
  if (!cached) return;
  cached.last_mcp_at = new Date(now).toISOString();
  // A multi-chunk download may make many requests in the same second.
  if (!cached.savedAt || now - cached.savedAt >= 1000) {
    rememberDevice(session.device_id, { last_mcp_at: cached.last_mcp_at });
    cached.savedAt = now;
  }
}

function applyGrant(session, capabilities, expiresAt) {
  session.granted = capabilities;
  session.state = capabilities.length === 0 ? 'authenticated' : capabilities.includes('desktop.control') ? 'interactive' : 'read_only';
  session.grant_epoch += 1;
  session.expires_at = expiresAt;
  for (const [requestId, pending] of session.pending) {
    clearTimeout(pending.timer);
    session.pending.delete(requestId);
    pending.reject(Object.assign(new Error('grant changed'), { code: 'STALE_GRANT' }));
  }
  writeFrame(session.socket, {
    v: 1,
    kind: 'state',
    session_id: session.session_id,
    grant_epoch: session.grant_epoch,
    state: session.state,
    granted: session.granted,
    expires_at: session.expires_at,
  });
  broadcast({ event: 'grant', session: publicSession(session) });
}

function capabilityFor(cmd) {
  if (cmd.startsWith('sys.') || cmd.startsWith('proc.') || cmd === 'service.list') return 'metrics.read';
  if (cmd === 'desktop.monitors' || cmd === 'desktop.screenshot' || cmd === 'desktop.wait_change' || cmd === 'window.list' || cmd === 'input.cursor_pos') return 'desktop.view';
  if (cmd === 'desktop.control' || cmd === 'window.focus' || cmd === 'window.control' || cmd.startsWith('input.')) return 'desktop.control';
  if (cmd === 'file.list' || cmd === 'file.stat' || cmd === 'file.search' || cmd === 'file.read_text' || cmd === 'file.roots') return 'files.read';
  if (cmd === 'file.open_read' || cmd === 'file.read_chunk' || cmd === 'file.close_read') return 'files.export';
  return null;
}

function deviceRequest(session, cmd, params, timeoutMs) {
  return new Promise((resolve, reject) => {
    const requestId = randomHex(16);
    const pending = { chunks: [], size: 0, resolve, reject, timer: null };
    session.pending.set(requestId, pending);
    pending.timer = setTimeout(() => {
      session.pending.delete(requestId);
      reject(Object.assign(new Error(`device request '${cmd}' timed out`), { code: 'TIMEOUT' }));
    }, timeoutMs);
    try {
      writeFrame(session.socket, {
        v: 1,
        kind: 'req',
        session_id: session.session_id,
        id: requestId,
        cmd,
        params,
        grant_epoch: session.grant_epoch,
        timeout_ms: timeoutMs,
      });
    } catch (e) {
      clearTimeout(pending.timer);
      session.pending.delete(requestId);
      reject(e);
    }
  });
}

function listenerStatus() {
  const { host, port, server, error } = runtime.listener;
  return { listen: host + ':' + port, listening: server.listening, listen_error: error };
}

function statusObject() {
  return {
    ...listenerStatus(),
    version: VERSION,
    mode: runtime.mode,
    pairing_expires_at: runtime.mode === 'pairing' ? new Date(runtime.pairingExpiresAt).toISOString() : null,
    ca_sha256: runtime.caSha256,
    devices: loadDevices().devices.length,
    sessions: runtime.sessions.size,
    started_at: new Date(runtime.startedAt).toISOString(),
    control_port: runtime.controlPort,
  };
}

function listDevices() {
  const store = loadDevices();
  return store.devices.map((d) => {
    const cached = runtime.deviceCache.get(d.device_id);
    return {
      device_id: d.device_id,
      alias: d.alias,
      os: d.os ?? null,
      last_mcp_at: cached?.last_mcp_at ?? d.last_mcp_at ?? null,
      revoked: d.revoked === true,
      issued_at: d.issued_at,
      online: Boolean(cached?.online),
      last_seen: cached?.last_seen ?? null,
      agent_version: cached?.agent_version ?? d.agent_version ?? null,
      minor_max: cached?.minor_max ?? null,
      supported: cached?.supported ?? [],
    };
  });
}

function publicSession(s) {
  return {
    session_id: s.session_id,
    device_id: s.device_id,
    state: s.state,
    grant_epoch: s.grant_epoch,
    granted: s.granted,
    expires_at: s.expires_at,
    tls: s.tls,
    cipher: s.cipher,
    alpn: s.alpn,
    started_at: s.started_at,
    last_rx: s.last_rx,
    pings: s.pings,
    frames: s.frames,
  };
}

// ---------------------------- mode and pairing ----------------------------

function pairingActive() {
  if (inbox) return runtime.accepting && (!runtime.pending || Date.now() < runtime.pending.deadline);
  return runtime.mode === 'pairing' && Date.now() < runtime.pairingExpiresAt;
}

function enterPairing(minutes) {
  runtime.pending?.socket?.destroy();
  runtime.mode = 'pairing';
  runtime.pairingExpiresAt = Date.now() + minutes * 60_000;
  runtime.pending = null;
  writeRuntimeFile();
  log(`pairing window opened for ${minutes} minute(s); business connections are paused`);
  broadcast({ event: 'mode', mode: runtime.mode, expires_at: new Date(runtime.pairingExpiresAt).toISOString() });
}

function leavePairing(reason) {
  if (inbox) {
    const pending = runtime.pending;
    runtime.pending = null;
    pending?.socket?.destroy();
    writeRuntimeFile();
    log(`pairing request ended (${reason})`);
    return;
  }
  if (runtime.mode !== 'pairing') return;
  runtime.pending?.socket?.destroy();
  runtime.mode = 'business';
  runtime.pairingExpiresAt = 0;
  runtime.pending = null;
  writeRuntimeFile();
  log(`pairing window closed (${reason}); business mode resumed`);
  broadcast({ event: 'mode', mode: runtime.mode, reason });
}

setInterval(() => {
  if (inbox && runtime.pending && Date.now() >= runtime.pending.deadline) leavePairing('expired');
  if (runtime.mode === 'pairing' && Date.now() >= runtime.pairingExpiresAt) leavePairing('expired');
  for (const session of runtime.sessions.values()) expireGrant(session);
}, 1000).unref();

// ---------------------------- pairing handlers ----------------------------

async function handleOffer(socket) {
  const reader = new FrameReader(socket);
  if (!pairingActive()) {
    log('rejected vb-offer/1: pairing window is not open');
    sendClose(socket, 'PAIRING_CLOSED');
    return;
  }
  if (runtime.pending || (inbox && Date.now() < runtime.nextOfferAt)) {
    log('rejected vb-offer/1: pairing busy');
    sendClose(socket, 'PAIRING_BUSY');
    return;
  }
  const caDer = fs.readFileSync(path.join(stateDir, 'ca_cert.der'));
  const pairId = randomHex(16);
  const expiresIn = inbox ? 120 : Math.max(1, Math.floor((runtime.pairingExpiresAt - Date.now()) / 1000));
  runtime.pending = { pair_id: pairId, offeredAt: Date.now(), deadline: Date.now() + 30000, peer: socket.remoteAddress };
  runtime.nextOfferAt = Date.now() + 3000;
  log(`pair.offer ${pairId}: sent CA certificate (body ${caDer.length} bytes, ${expiresIn}s left)`);
  writeFrame(socket, { v: 1, kind: 'pair.offer', pair_id: pairId, expires_in_s: expiresIn }, caDer);
  try {
    await reader.read(5000);
  } catch {
    /* expected close */
  }
  socket.destroy();
}

async function handleEnroll(socket) {
  const reader = new FrameReader(socket);
  if (!pairingActive()) {
    log('rejected vb-enroll/1: pairing window is not open');
    sendClose(socket, 'PAIRING_CLOSED');
    return;
  }
  if (!runtime.pending) {
    log('rejected vb-enroll/1: no pending pair.offer');
    sendClose(socket, 'PAIRING_CLOSED');
    return;
  }
  let frame;
  try {
    frame = await reader.read(10000);
  } catch (e) {
    log(`vb-enroll/1 read failed: ${e.message}`);
    socket.destroy();
    return;
  }
  const kind = kindOf(frame.header);
  if (kind !== 'pair.request') {
    log(`vb-enroll/1 rejected unexpected frame ${kind}`);
    sendClose(socket, 'PROTOCOL_ERROR');
    return;
  }
  const pending = runtime.pending;
  if (!pairingActive() || !pending || pending.socket || frame.header.pair_id !== pending.pair_id ||
      (inbox && socket.remoteAddress !== pending.peer)) {
    log('vb-enroll/1 rejected: pair_id does not match the pending offer');
    sendClose(socket, 'PROTOCOL_ERROR');
    return;
  }
  if (frame.body.length === 0 || frame.body.length > MAX_PAIRING_BODY) {
    log('vb-enroll/1 rejected: CSR body size out of range');
    writeFrame(socket, { v: 1, kind: 'pair.denied', pair_id: frame.header.pair_id, reason: 'BAD_CSR' }, Buffer.alloc(0));
    socket.destroy();
    return;
  }

  // Keep the manual approval tied to this one live enrollment only.
  pending.socket = socket;
  pending.deadline = Date.now() + 120000;
  socket.setTimeout(125000);
  const stillPending = () => pairingActive() && runtime.pending === pending && !socket.destroyed && !socket.readableEnded;
  socket.once('close', () => {
    if (runtime.pending === pending) leavePairing('applicant disconnected');
  });
  const infoRes = await runKeytool(['csr-info'], frame.body).catch((e) => {
    try {
      fs.writeFileSync(path.join(stateDir, 'failed-csr.der'), frame.body);
      log(`wrote rejected CSR to ${path.join(stateDir, 'failed-csr.der')} (${frame.body.length} bytes)`);
    } catch {
      /* ignore dump failure */
    }
    throw e;
  });
  if (!stillPending()) return socket.destroy();
  const info = JSON.parse(infoRes.stdout.toString('utf8').trim());
  log(`vb-enroll/1 device public key sha256: ${groupFingerprint(info.spki_sha256)} (subject ${info.subject})`);
  const approved = await askApproval(info.spki_sha256, socket);
  if (!stillPending()) return socket.destroy();
  if (!approved) {
    writeFrame(socket, { v: 1, kind: 'pair.denied', pair_id: frame.header.pair_id, reason: 'REJECTED_BY_USER' }, Buffer.alloc(0));
    runtime.pending = null;
    socket.end();
    log('pair.request denied by local user');
    return;
  }

  const deviceId = randomHex(16);
  const issued = await runKeytool(['issue', '--dir', stateDir, '--device-id', deviceId], frame.body);
  if (!stillPending()) return socket.destroy();
  const certPem = issued.stdout.toString('utf8');
  const certDer = certPemToDer(certPem);
  const certFp = sha256Hex(certDer);
  writeFrame(socket, { v: 1, kind: 'pair.issued', pair_id: frame.header.pair_id, device_id: deviceId }, certDer);
  const store = loadDevices();
  store.devices = store.devices.filter((d) => d.device_id !== deviceId);
  store.devices.push({
    device_id: deviceId,
    alias: `Vista device ${deviceId.slice(0, 8)}`,
    spki_sha256: info.spki_sha256,
    cert_sha256: certFp,
    cert_pem: certPem,
    issued_at: new Date().toISOString(),
    revoked: false,
  });
  saveDevices(store);
  runtime.pending = null;
  leavePairing('enrolled');
  broadcast({ event: 'device_added', device_id: deviceId, alias: `Vista device ${deviceId.slice(0, 8)}` });
  log(`pair.issued device_id ${deviceId}, cert sha256 ${groupFingerprint(certFp)}`);
  try {
    await reader.read(3000);
  } catch {
    /* expected close */
  }
  socket.destroy();
}

function certPemToDer(pem) {
  const b64 = pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  return Buffer.from(b64, 'base64');
}

function askApproval(spkiHex, socket) {
  if (args['auto-approve']) {
    log('auto-approve enabled: approving enrollment without a local prompt');
    return true;
  }
  const gui = args.approval === 'gui';
  if (!gui && !process.stdin.isTTY) return false;
  const pending = runtime.pending;
  const rl = !inbox && process.stdin.isTTY ? readline.createInterface({ input: process.stdin, output: process.stdout }) : null;
  return new Promise((resolve) => {
    const cancel = () => decide(false);
    const decide = (approved) => {
      socket.off('close', cancel);
      rl?.off('close', cancel);
      rl?.close();
      if (gui) {
        delete pending.approval;
        delete pending.decide;
        if (runtime.pending === pending) writeRuntimeFile();
      }
      resolve(approved);
    };
    socket.once('close', cancel);
    if (gui) {
      pending.approval = { id: randomHex(16), fingerprint: spkiHex, peer: socket.remoteAddress,
        deadline: new Date(inbox ? pending.deadline : Math.min(pending.deadline, runtime.pairingExpiresAt)).toISOString() };
      pending.decide = decide;
      writeRuntimeFile();
      log('Waiting for device approval in the NT6Bridge Server window.');
    }
    rl?.once('close', cancel);
    rl?.question(
      `\nApprove this device? Compare the fingerprint on the Vista screen:\n  ${groupFingerprint(spkiHex)}\nType "approve" to issue a certificate: `,
      (answer) => decide(answer.trim().toLowerCase() === 'approve'),
    );
  });
}

// ---------------------------- business sessions ----------------------------

async function handleBusiness(socket) {
  const rejectBusiness = (reason, detail) => {
    log(`vb/1 rejected: ${detail} (${reason})`);
    sendClose(socket, reason);
  };
  if (runtime.mode !== 'business') {
    rejectBusiness('PAIRING_MODE', 'the console is in pairing mode; business connections are paused');
    return;
  }
  if (socket.authorized !== true) {
    const reason = socket.authorizationError?.message ?? String(socket.authorizationError ?? 'unknown');
    rejectBusiness('IDENTITY_MISMATCH', `client certificate not authorized (${reason})`);
    return;
  }
  const peer = socket.getPeerCertificate(true);
  if (!peer || !peer.raw) {
    rejectBusiness('IDENTITY_MISMATCH', 'no client certificate');
    return;
  }
  const certFingerprint = sha256Hex(peer.raw);
  const lookup = () => loadDevices().devices.find(d => d.cert_sha256 === certFingerprint);
  const record = lookup();
  if (!record || record.revoked) {
    rejectBusiness(record ? 'REVOKED' : 'IDENTITY_MISMATCH', 'device certificate is unknown or revoked');
    return;
  }

  const reader = new FrameReader(socket);
  const sessionId = randomHex(16);
  const hello = await reader.read(10000).catch((e) => {
    log(`vb/1 ${record.device_id} did not send hello: ${e.message}`);
    return null;
  });
  if (!hello) {
    socket.destroy();
    return;
  }
  const kind = kindOf(hello.header);
  if (kind !== 'hello') {
    rejectBusiness('PROTOCOL_ERROR', `expected hello, got ${kind}`);
    return;
  }
  // A local operator may have removed the pairing while we awaited hello.
  const current = lookup();
  if (!current || current.revoked) {
    rejectBusiness('REVOKED', 'pairing removed during connection');
    return;
  }
  if (hello.header.device_id !== record.device_id) {
    rejectBusiness('IDENTITY_MISMATCH', 'hello device_id does not match the registered certificate');
    return;
  }
  const minor = Math.min(Number(hello.header.minor_max ?? 0), 0);
  const session = {
    socket,
    session_id: sessionId,
    device_id: record.device_id,
    state: 'authenticated',
    grant_epoch: 0,
    granted: [],
    expires_at: null,
    tls: socket.getProtocol(),
    cipher: socket.getCipher()?.name ?? '?',
    alpn: socket.alpnProtocol,
    started_at: new Date().toISOString(),
    last_rx: new Date().toISOString(),
    pings: 0,
    frames: 0,
    reader,
    pending: new Map(),
  };
  if (socket.destroyed || !runtime.listener.server.listening) return;
  const details = {};
  for (const field of ['os', 'agent_version']) {
    const value = hello.header[field];
    if (typeof value === 'string' && value.length <= 80 && !/[\x00-\x1f]/.test(value)) details[field] = value;
  }
  rememberDevice(record.device_id, details);
  runtime.sessions.set(sessionId, session);
  runtime.deviceCache.set(record.device_id, {
    online: true,
    last_seen: new Date().toISOString(),
    agent_version: hello.header.agent_version ?? null,
    minor_max: hello.header.minor_max ?? null,
    supported: hello.header.supported ?? [],
    recv_limit: hello.header.recv_limit ?? null,
  });
  broadcast({ event: 'session_started', session: publicSession(session) });
  log(
    `vb/1 session ${sessionId}: device ${record.device_id} (${hello.header.agent_version ?? '?'}), ` +
      `TLS ${session.tls}, ${session.cipher}, ALPN ${session.alpn}, minor ${minor}`,
  );
  writeFrame(socket, {
    v: 1,
    kind: 'welcome',
    session_id: sessionId,
    minor,
    limits: { header: MAX_HEADER, body: MAX_BODY },
  });
  writeFrame(socket, {
    v: 1,
    kind: 'state',
    session_id: sessionId,
    grant_epoch: session.grant_epoch,
    state: session.state,
    granted: session.granted,
    expires_at: session.expires_at,
  });

  const cleanup = (reason, graceful = false) => {
    if (!runtime.sessions.delete(sessionId)) return;
    const cache = runtime.deviceCache.get(record.device_id);
    if (cache) {
      cache.online = false;
      if (cache.last_mcp_at) rememberDevice(record.device_id, { last_mcp_at: cache.last_mcp_at });
    }
    for (const [id, pending] of session.pending) {
      clearTimeout(pending.timer);
      pending.reject(new Error(`session ended: ${reason}`));
      session.pending.delete(id);
    }
    broadcast({ event: 'session_ended', session_id: sessionId, device_id: record.device_id, reason });
    log(`vb/1 session ${sessionId} ended: ${reason}`);
    if (graceful) sendClose(socket, reason);
    else socket.destroy();
  };
  session.revoke = () => cleanup('REVOKED', true);
  socket.on('close', () => cleanup('socket_closed'));
  socket.on('error', () => cleanup('socket_error'));

  for (;;) {
    let frame;
    try {
      frame = await reader.read(45000);
    } catch (e) {
      cleanup(e.message);
      return;
    }
    const k = kindOf(frame.header);
    session.frames++;
    session.last_rx = new Date().toISOString();
    if (k === 'ping') {
      session.pings++;
      writeFrame(socket, { v: 1, kind: 'pong', session_id: sessionId, seq: frame.header.seq });
      continue;
    }
    if (k === 'chunk') {
      const pending = session.pending.get(frame.header.id);
      if (pending) {
        pending.chunks.push(frame.body);
        pending.size += frame.body.length;
      }
      continue;
    }
    if (k === 'res') {
      const pending = session.pending.get(frame.header.id);
      if (!pending) continue;
      session.pending.delete(frame.header.id);
      clearTimeout(pending.timer);
      if (frame.header.ok !== true) {
        pending.reject(new Error(`${frame.header.error?.code ?? 'ERROR'}: ${frame.header.error?.message ?? 'device request failed'}`));
        continue;
      }
      const result = frame.header.result ?? {};
      if (frame.body && frame.body.length > 0 && result.data_base64 === undefined) {
        result.data_base64 = frame.body.toString('base64');
        result.body_bytes = frame.body.length;
      }
      if (pending.chunks.length > 0) {
        const bytes = Buffer.concat(pending.chunks);
        if (typeof result.sha256 === 'string' && sha256Hex(bytes) !== result.sha256) {
          pending.reject(new Error('HASH_MISMATCH: screenshot bytes do not match the device digest'));
          continue;
        }
        if (typeof result.total_bytes === 'number' && result.total_bytes !== bytes.length) {
          pending.reject(new Error('TOO_LARGE: screenshot byte count mismatch'));
          continue;
        }
        result.image_base64 = bytes.toString('base64');
        result.image_bytes = bytes.length;
        result.mime = result.mime ?? 'image/png';
      }
      pending.resolve(result);
      continue;
    }
    if (k === 'close') {
      cleanup(`device closed (${frame.header.reason ?? 'no reason'})`);
      return;
    }
    log(`vb/1 session ${sessionId}: unsupported frame kind ${k}`);
    sendClose(socket, 'UNSUPPORTED_FRAME');
    cleanup('unsupported_frame');
    return;
  }
}

// ---------------------------- server ----------------------------

async function serve() {
  if (!fs.existsSync(path.join(stateDir, 'ca_cert.der'))) {
    log('no console identity found; generating CA and server certificate');
    await initState(false);
  }
  runtime.caSha256 = await caFingerprint();
  const keyRes = await runKeytool(['server-key', '--dir', stateDir]);
  const serverKey = keyRes.stdout.toString('utf8');
  const serverCert = fs.readFileSync(path.join(stateDir, 'server_cert.pem'));
  const caPem = fs.readFileSync(path.join(stateDir, 'ca_cert.pem'));
  const settings = path.join(stateDir, 'listener.json');
  const saved = fs.existsSync(settings) ? JSON.parse(fs.readFileSync(settings, 'utf8')) : {};
  const host = args.host ?? saved.host ?? '10.0.0.1';
  const port = Number(args.port ?? saved.port ?? DEFAULT_PORT);
  const server = tls.createServer({
    key: serverKey,
    cert: serverCert,
    ca: [caPem],
    requestCert: true,
    rejectUnauthorized: false,
    minVersion: 'TLSv1.3',
    maxVersion: 'TLSv1.3',
    ciphers: 'TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256',
    ALPNProtocols: ['vb-offer/1', 'vb-enroll/1', 'vb/1'],
    sessionTimeout: 0,
    secureOptions: crypto.constants.SSL_OP_NO_TICKET,
    handshakeTimeout: 10000,
  });

  server.on('secureConnection', (socket) => {
    socket.setTimeout(60000, () => socket.destroy());
    const alpn = socket.alpnProtocol;
    log(`connection from ${socket.remoteAddress}:${socket.remotePort}, TLS ${socket.getProtocol()}, ALPN ${alpn || '(none)'}`);
    if (socket.getProtocol() !== 'TLSv1.3') {
      log('rejected: TLS 1.3 was not negotiated');
      socket.destroy();
      return;
    }
    const task =
      alpn === 'vb-offer/1'
        ? handleOffer(socket)
        : alpn === 'vb-enroll/1'
          ? handleEnroll(socket)
          : alpn === 'vb/1'
            ? handleBusiness(socket)
            : Promise.reject(new Error(`unsupported ALPN ${alpn}`));
    task.catch((e) => {
      log(`connection error (${alpn || 'no ALPN'}): ${e.message}`);
      socket.destroy();
    });
  });
  server.on('tlsClientError', (e, socket) => {
    log(`TLS error from ${socket?.remoteAddress ?? '?'}: ${e.message}`);
  });

  // Track raw connections too, so Stop also ends unfinished TLS handshakes.
  const sockets = new Set();
  server.on('connection', socket => {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
  });
  const listener = runtime.listener = {
    server, host, port, error: null, busy: false,
    async start(address, number, persist) {
      if (server.listening) throw new Error('Stop the server before changing the endpoint.');
      if (!net.isIPv4(address) || !Number.isInteger(number) || number < 1 || number > 65535)
        throw new Error('Enter an IPv4 address and a port from 1 to 65535.');
      this.host = address;
      this.port = number;
      try {
        await new Promise((resolve, reject) => {
          const failed = err => { server.off('listening', ready); reject(err); };
          const ready = () => { server.off('error', failed); resolve(); };
          server.once('error', failed);
          server.once('listening', ready);
          server.listen(number, address);
        });
        this.error = null;
        if (persist) fs.writeFileSync(settings, JSON.stringify({ host: address, port: number }) + '\n');
        log('Listening on ' + address + ':' + number);
      } catch (err) {
        this.error = err.message;
        if (server.listening) await this.stop();
        throw err;
      } finally {
        writeRuntimeFile();
      }
    },
    async stop() {
      if (!server.listening) return;
      const closed = new Promise(resolve => server.close(resolve));
      leavePairing('server stopped');
      for (const socket of sockets) socket.destroy();
      await closed;
      writeRuntimeFile();
      log('Device listener stopped');
    }
  };
  await startControlServer();
  if (args.pairing) enterPairing(Number(args['pairing-window-min'] ?? 5));
  try {
    await listener.start(host, port, false);
  } catch (error) {
    if (!inbox || !listener.error) throw error;
    log('Listener stopped: ' + error.message);
  }
  const shutdown = () => {
    log('shutting down');
    removeRuntimeFile();
    for (const s of runtime.sessions.values()) sendClose(s.socket, 'CONSOLE_SHUTDOWN');
    server.close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
  if (args.once) server.on('secureConnection', () => setTimeout(shutdown, 2000));
}

// ---------------------------- local CLI client and admin commands ----------------------------

async function controlRequest(payload) {
  const raw = fs.readFileSync(runtimePath(), 'utf8');
  const rt = JSON.parse(raw);
  return new Promise((resolve, reject) => {
    const socket = net.connect(rt.control_port, '127.0.0.1');
    let buf = '';
    let sent = false;
    socket.setTimeout(5000, () => {
      socket.destroy();
      reject(new Error('control request timed out (is the console running?)'));
    });
    socket.on('connect', () => {
      socket.write(JSON.stringify({ id: 1, cmd: 'hello', token: rt.token, role: payload.role ?? 'ui' }) + '\n');
    });
    socket.on('data', (d) => {
      buf += d.toString('utf8');
      for (;;) {
        const nl = buf.indexOf('\n');
        if (nl < 0) return;
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        const msg = JSON.parse(line);
        if (msg.event) continue;
        if (!sent) {
          if (!msg.ok) {
            socket.destroy();
            reject(new Error(msg.error?.message ?? 'local authentication failed'));
            return;
          }
          sent = true;
          socket.write(JSON.stringify({ id: 2, cmd: payload.cmd, params: payload.params ?? {} }) + '\n');
          continue;
        }
        socket.destroy();
        if (msg.ok) resolve(msg.result);
        else reject(new Error(`${msg.error?.code ?? 'ERROR'}: ${msg.error?.message ?? 'control command failed'}`));
        return;
      }
    });
    socket.on('error', reject);
  });
}

async function main() {
  await ensureStateDir();
  if (command === 'init') {
    const r = await initState(Boolean(args.force));
    process.stdout.write(JSON.stringify(r) + '\n');
  } else if (command === 'ca-fingerprint') {
    process.stdout.write((await caFingerprint()) + '\n');
  } else if (command === 'devices') {
    process.stdout.write(JSON.stringify(loadDevices(), null, 2) + '\n');
  } else if (command === 'runtime') {
    process.stdout.write(fs.readFileSync(runtimePath(), 'utf8'));
  } else if (command === 'revoke') {
    if (!args['device-id']) fail('revoke requires --device-id');
    const store = loadDevices();
    const d = store.devices.find((x) => x.device_id === args['device-id']);
    if (!d) fail(`unknown device ${args['device-id']}`);
    d.revoked = true;
    d.revoked_at = new Date().toISOString();
    saveDevices(store);
    log(`device ${d.device_id} revoked`);
  } else if (command === 'ctl') {
    if (!args.cmd) fail('ctl requires --cmd');
    let params = {};
    if (args.params) {
      try {
        params = JSON.parse(args.params);
      } catch {
        fail('--params must be valid JSON');
      }
    }
    if (args.minutes !== undefined) params.minutes = Number(args.minutes);
    if (args['until-disconnect']) params.until_disconnect = true;
    if (args['session-id']) params.session_id = args['session-id'];
    if (args['device-id']) params.device_id = args['device-id'];
    if (args['dev-cmd']) params.cmd = args['dev-cmd'];
    if (args.caps) params.capabilities = String(args.caps).split(',').map((s) => s.trim()).filter(Boolean);
    const result = await controlRequest({ cmd: args.cmd, params, role: args.role ?? 'ui' });
    process.stdout.write(JSON.stringify(result) + '\n');
  } else if (command === 'serve') {
    await serve();
  } else {
    fail(`unknown command ${command}`);
  }
}

main().catch((e) => {
  process.stderr.write(`nt6bridge-console fatal: ${e.stack ?? e.message}\n`);
  process.exit(1);
});
