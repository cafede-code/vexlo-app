// Pure-Node.js VLESS-over-WebSocket server, zero dependencies.
// Built for hosts that only run Node.js (no binary, no root, no SSH),
// e.g. Enzonic free Node.js panel (Node 18/20/22).
// Listens on process.env.PORT (panel-assigned) or 3000.
// UUID is taken from env VLESS_UUID (generate fresh at deploy time);
// never bake a UUID into this file. WS path: env WS_PATH or "/vless".
// Protocol: VLESS v0 over WS binary frames, TCP only (no UDP/MUX).
'use strict';
const http = require('http');
const net = require('net');
const crypto = require('crypto');

const PORT = parseInt(process.env.PORT || '3000', 10);
const WS_PATH = process.env.WS_PATH || '/vless';
const UUID = (process.env.VLESS_UUID || '').toLowerCase();
if (!UUID || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(UUID)) {
  console.error('VLESS_UUID env var missing or not a UUID; refusing to start.');
  process.exit(1);
}
const UUID_BIN = Buffer.from(UUID.replace(/-/g, ''), 'hex');

function wsAccept(key) {
  return crypto.createHash('sha1')
    .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
}

// Encode one server->client WS frame (unmasked, FIN=1).
function wsFrame(opcode, payload) {
  const len = payload.length;
  let head;
  if (len < 126) { head = Buffer.from([0x80 | opcode, len]); }
  else if (len < 65536) { head = Buffer.alloc(4); head[0] = 0x80 | opcode; head[1] = 126; head.writeUInt16BE(len, 2); }
  else { head = Buffer.alloc(10); head[0] = 0x80 | opcode; head[1] = 127; head.writeBigUInt64BE(BigInt(len), 2); }
  return Buffer.concat([head, payload]);
}

// Minimal WS frame parser: yields complete messages {opcode, payload}.
class WsParser {
  constructor(onMessage, onControl) { this.buf = Buffer.alloc(0); this.frags = []; this.op = 0; this.onMessage = onMessage; this.onControl = onControl; }
  push(chunk) {
    this.buf = Buffer.concat([this.buf, chunk]);
    for (;;) {
      if (this.buf.length < 2) return;
      const b0 = this.buf[0], b1 = this.buf[1];
      const fin = (b0 & 0x80) !== 0, op = b0 & 0x0f, masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f, off = 2;
      if (len === 126) { if (this.buf.length < 4) return; len = this.buf.readUInt16BE(2); off = 4; }
      else if (len === 127) { if (this.buf.length < 10) return; len = Number(this.buf.readBigUInt64BE(2)); off = 10; }
      const maskLen = masked ? 4 : 0;
      if (this.buf.length < off + maskLen + len) return;
      let payload = this.buf.subarray(off + maskLen, off + maskLen + len);
      if (masked) {
        const key = this.buf.subarray(off, off + 4);
        payload = Buffer.from(payload);
        for (let i = 0; i < payload.length; i++) payload[i] ^= key[i & 3];
      }
      this.buf = this.buf.subarray(off + maskLen + len);
      if (op === 9) { this.onControl('ping', payload); continue; }       // ping -> pong
      if (op === 8) { this.onControl('close', payload); return; }        // close
      if (op === 10) continue;                                            // pong, ignore
      if (op === 0) { this.frags.push(payload); if (fin) { const m = Buffer.concat(this.frags); this.frags = []; this.onMessage(this.op, m); } continue; }
      if (op === 1 || op === 2) { if (fin) this.onMessage(op, payload); else { this.op = op; this.frags = [payload]; } continue; }
    }
  }
}

function parseVlessHeader(buf) {
  // Returns {uuid, command, port, host, headerLen} or throws.
  if (buf.length < 22) throw new Error('short header');
  if (buf[0] !== 0) throw new Error('bad version ' + buf[0]);
  if (!buf.subarray(1, 17).equals(UUID_BIN)) throw new Error('uuid mismatch');
  const addonLen = buf[17];
  let p = 18 + addonLen;
  const command = buf[p]; p += 1;
  const port = buf.readUInt16BE(p); p += 2;
  const atype = buf[p]; p += 1;
  let host;
  if (atype === 1) { host = Array.from(buf.subarray(p, p + 4)).join('.'); p += 4; }
  else if (atype === 2) { const n = buf[p]; p += 1; host = buf.subarray(p, p + n).toString('utf8'); p += n; }
  else if (atype === 3) { host = buf.subarray(p, p + 16).toString('hex').replace(/(.{4})(?=.)/g, '$1:'); p += 16; }
  else throw new Error('bad atype ' + atype);
  return { command, port, host, headerLen: p };
}

const server = http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'text/plain' });
  res.end('ok\n');
});

server.on('upgrade', (req, socket) => {
  const url = new URL(req.url, 'http://x');
  if (url.pathname !== WS_PATH) { socket.destroy(); return; }
  const key = req.headers['sec-websocket-key'];
  if (!key) { socket.destroy(); return; }
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
    'Sec-WebSocket-Accept: ' + wsAccept(key) + '\r\n\r\n');
  let target = null, headerParsed = false, closed = false;
  const send = (op, data) => { if (!closed) { try { socket.write(wsFrame(op, data)); } catch (e) { /* ignore */ } } };
  const parser = new WsParser((op, payload) => {
    if (op !== 2) return; // binary only
    if (!headerParsed) {
      let h;
      try { h = parseVlessHeader(payload); }
      catch (e) { console.error('header reject:', e.message); socket.destroy(); return; }
      if (h.command !== 1) { console.error('unsupported command', h.command); socket.destroy(); return; }
      headerParsed = true;
      target = net.connect(h.port, h.host, () => {
        send(2, Buffer.from([0, 0])); // VLESS response header
        const rest = payload.subarray(h.headerLen);
        if (rest.length) target.write(rest);
      });
      target.on('data', (d) => { for (let i = 0; i < d.length; i += 65536) send(2, d.subarray(i, i + 65536)); });
      target.on('error', () => socket.destroy());
      target.on('close', () => socket.destroy());
    } else if (target) {
      target.write(payload);
    }
  }, (kind, payload) => {
    if (kind === 'ping') send(10, payload);
    if (kind === 'close') { closed = true; socket.destroy(); }
  });
  socket.on('data', (d) => parser.push(d));
  socket.on('error', () => { if (target) target.destroy(); });
  socket.on('close', () => { closed = true; if (target) target.destroy(); });
});

server.listen(PORT, () => console.log('vless-ws listening on ' + PORT + ' path ' + WS_PATH));
