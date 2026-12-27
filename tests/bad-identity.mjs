// Test-only client: connects with a self-signed certificate (not issued by the console CA)
// and expects the console to reject it with close(IDENTITY_MISMATCH).
import fs from 'node:fs';
import tls from 'node:tls';

const [host, portText, caPath, certPath, keyPath] = process.argv.slice(2);
const port = Number(portText);
if (!host || !port || !caPath || !certPath || !keyPath) {
  console.error('usage: bad-identity.mjs <host> <port> <ca.pem> <bad-cert.pem> <bad-key.pem>');
  process.exit(2);
}

const socket = tls.connect({
  host,
  port,
  ca: [fs.readFileSync(caPath)],
  cert: fs.readFileSync(certPath),
  key: fs.readFileSync(keyPath),
  minVersion: 'TLSv1.3',
  maxVersion: 'TLSv1.3',
  ALPNProtocols: ['vb/1'],
  rejectUnauthorized: false,
});

let buf = Buffer.alloc(0);
let done = false;

function finish(result) {
  if (done) return;
  done = true;
  process.stdout.write(JSON.stringify(result) + '\n');
  socket.destroy();
  process.exit(result.kind === 'close' && result.reason === 'IDENTITY_MISMATCH' ? 0 : 1);
}

socket.on('secureConnect', () => {
  // Send a syntactically valid hello; the console must reject before/after it based on the certificate.
  const hello = Buffer.from(JSON.stringify({
    v: 1,
    kind: 'hello',
    device_id: '00000000000000000000000000000000',
    agent_version: 'bad-identity-test',
    minor_max: 0,
    supported: [],
  }));
  const prefix = Buffer.alloc(8);
  prefix.writeUInt32BE(hello.length, 0);
  prefix.writeUInt32BE(0, 4);
  socket.write(Buffer.concat([prefix, hello]));
});

socket.on('data', (d) => {
  buf = Buffer.concat([buf, d]);
  while (buf.length >= 8) {
    const hlen = buf.readUInt32BE(0);
    const blen = buf.readUInt32BE(4);
    if (buf.length < 8 + hlen + blen) return;
    const header = JSON.parse(buf.subarray(8, 8 + hlen).toString('utf8'));
    buf = buf.subarray(8 + hlen + blen);
    finish({ tls: socket.getProtocol(), alpn: socket.alpnProtocol, kind: header.kind, reason: header.reason ?? null });
    return;
  }
});

socket.on('error', (e) => finish({ kind: 'error', reason: e.message }));
socket.setTimeout(10000, () => finish({ kind: 'timeout', reason: 'no frame from console' }));