// Node's built-in WebSocket is client-only. This small server endpoint handles
// the workbench's raw stdin/stdout protocol without exposing Control credentials.
import { isUtf8 } from "node:buffer";
import { createHash } from "node:crypto";

const maxInput = 64 * 1024;

function send(socket, opcode, data) {
  const size = data.length;
  const frame = Buffer.allocUnsafe((size < 126 ? 2 : size <= 65535 ? 4 : 10) + size);
  frame[0] = 0x80 | opcode;
  frame[1] = size < 126 ? size : size <= 65535 ? 126 : 127;
  if (frame[1] === 126) frame.writeUInt16BE(size, 2);
  if (frame[1] === 127) frame.writeBigUInt64BE(BigInt(size), 2);
  data.copy(frame, frame.length - size);
  return new Promise((resolve, reject) => {
    socket.write(frame, (error) => error ? reject(error) : resolve());
  });
}

async function readInput(socket, head, pty) {
  let bytes = Buffer.alloc(0);
  let fragments = [];
  let size = 0;
  let kind = 0;
  if (head.length) socket.unshift(head);
  for await (const chunk of socket.iterator({ destroyOnReturn: false })) {
    bytes = bytes.length ? Buffer.concat([bytes, chunk]) : chunk;
    while (bytes.length >= 2) {
      const fin = bytes[0] & 0x80;
      const opcode = bytes[0] & 0x0f;
      const len = bytes[1] & 0x7f;
      if ((bytes[0] & 0x70) || !(bytes[1] & 0x80) || (opcode >= 8 && (!fin || len > 125))) return 1002;
      const offset = len < 126 ? 2 : len === 126 ? 4 : 10;
      if (bytes.length < offset + 4) break;
      const length = len < 126 ? len : len === 126 ? bytes.readUInt16BE(2) : Number(bytes.readBigUInt64BE(2));
      if (length > maxInput) return 1009;
      if (bytes.length < offset + 4 + length) break;
      const data = bytes.subarray(offset + 4, offset + 4 + length);
      for (let i = 0; i < length; i++) data[i] ^= bytes[offset + (i % 4)];
      bytes = bytes.subarray(offset + 4 + length);

      if (opcode === 8) return 1000;
      if (opcode === 9) {
        await send(socket, 10, data);
        continue;
      }
      if (opcode === 10) continue;
      if (opcode > 2 || (opcode === 0) !== Boolean(kind)) return 1002;
      kind ||= opcode;
      size += length;
      if (size > maxInput || fragments.length >= 1024) return 1009;
      fragments.push(data);
      if (fin) {
        const message = Buffer.concat(fragments, size);
        if (kind === 1 && !isUtf8(message)) return 1007;
        await pty.write(message);
        fragments = [];
        size = kind = 0;
      }
    }
  }
  return 1000;
}

export async function attachPty(capsules, id, req, socket, head) {
  const key = req.headers["sec-websocket-key"];
  if (req.method !== "GET" || req.headers.upgrade?.toLowerCase() !== "websocket" ||
      req.headers["sec-websocket-version"] !== "13" || !/^[A-Za-z0-9+/]{22}==$/.test(key)) {
    socket.end("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
    return;
  }
  let pty;
  try {
    pty = await capsules.openPty(id, { timeoutMs: 5000 });
  } catch {
    socket.end("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
    return;
  }
  try {
    if (socket.destroyed) return;
    const accept = createHash("sha1").update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
    socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n" +
      `Connection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
    const code = await Promise.race([
      readInput(socket, head, pty),
      (async () => {
        for await (const chunk of pty) await send(socket, 2, chunk);
        return 1000;
      })(),
    ]).catch(() => 1011);
    if (socket.writable) await send(socket, 8, Buffer.from([code >> 8, code & 255]));
  } finally {
    socket.destroySoon();
    await pty.close();
  }
}
