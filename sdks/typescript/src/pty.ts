import crypto from "node:crypto";
import http from "node:http";
import https from "node:https";
import type net from "node:net";

const WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

export interface OpenPtyOptions {
  command?: string[];
  cols?: number;
  rows?: number;
  timeoutMs?: number;
}

/**
 * Zero-dependency RFC 6455 WebSocket client session for Karyon interactive PTY
 * endpoints (`/v1/capsules/{id}/pty`). Uses `node:http` / `node:https` Upgrade so
 * custom `Authorization`, `X-Karyon-Namespace`, and `traceparent` headers are sent.
 */
export class PtySession implements AsyncIterable<Buffer> {
  private readonly socket: net.Socket;
  private buffer: Buffer;
  private readonly queue: Buffer[] = [];
  private readonly waiters: Array<{
    resolve: (chunk: Buffer | null) => void;
    reject: (err: Error) => void;
  }> = [];
  private closed = false;
  private failure: Error | null = null;

  constructor(socket: net.Socket, initialHead: Buffer) {
    this.socket = socket;
    this.buffer = initialHead.length > 0 ? Buffer.from(initialHead) : Buffer.alloc(0);

    socket.on("data", (chunk: Buffer) => {
      this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);
      this.drainFrames();
    });
    socket.on("end", () => this.finish());
    socket.on("close", () => this.finish());
    socket.on("error", (err: Error) => this.fail(err));

    if (this.buffer.length > 0) {
      this.drainFrames();
    }
  }

  private pushChunk(chunk: Buffer): void {
    const waiter = this.waiters.shift();
    if (waiter) {
      waiter.resolve(chunk);
    } else {
      this.queue.push(chunk);
    }
  }

  private finish(): void {
    if (this.closed) return;
    this.closed = true;
    while (this.waiters.length > 0) {
      this.waiters.shift()!.resolve(null);
    }
  }

  private fail(err: Error): void {
    if (this.closed) return;
    this.closed = true;
    this.failure = err;
    while (this.waiters.length > 0) {
      this.waiters.shift()!.reject(err);
    }
  }

  private drainFrames(): void {
    while (this.buffer.length >= 2) {
      const b0 = this.buffer[0];
      const b1 = this.buffer[1];
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let payloadLen = b1 & 0x7f;
      let offset = 2;

      if (payloadLen === 126) {
        if (this.buffer.length < 4) return;
        payloadLen = this.buffer.readUInt16BE(2);
        offset = 4;
      } else if (payloadLen === 127) {
        if (this.buffer.length < 10) return;
        const bigLen = this.buffer.readBigUInt64BE(2);
        if (bigLen > BigInt(Number.MAX_SAFE_INTEGER)) {
          this.fail(new Error("WebSocket frame exceeds safe integer length"));
          return;
        }
        payloadLen = Number(bigLen);
        offset = 10;
      }

      const maskOffset = offset;
      if (masked) {
        offset += 4;
      }
      if (this.buffer.length < offset + payloadLen) {
        return;
      }

      const payload = Buffer.from(this.buffer.subarray(offset, offset + payloadLen));
      if (masked) {
        for (let i = 0; i < payload.length; i++) {
          payload[i] ^= this.buffer[maskOffset + (i % 4)];
        }
      }
      this.buffer = this.buffer.subarray(offset + payloadLen);

      if (opcode === 0x1 || opcode === 0x2) {
        this.pushChunk(payload);
      } else if (opcode === 0x8) {
        this.finish();
        this.socket.end();
        return;
      } else if (opcode === 0x9) {
        // Ping -> reply Pong
        void this.writeFrame(0x0a, payload).catch(() => {});
      }
    }
  }

  private writeFrame(opcode: number, payload: Buffer): Promise<void> {
    if (this.closed || this.socket.destroyed) {
      return Promise.reject(new Error("PTY WebSocket session is closed"));
    }
    const mask = crypto.randomBytes(4);
    const len = payload.length;
    let hdrLen = 2 + 4;
    if (len >= 126 && len <= 65535) {
      hdrLen += 2;
    } else if (len > 65535) {
      hdrLen += 8;
    }

    const frame = Buffer.allocUnsafe(hdrLen + len);
    frame[0] = 0x80 | (opcode & 0x0f);
    let pos = 2;
    if (len < 126) {
      frame[1] = 0x80 | len;
    } else if (len <= 65535) {
      frame[1] = 0x80 | 126;
      frame.writeUInt16BE(len, 2);
      pos = 4;
    } else {
      frame[1] = 0x80 | 127;
      frame.writeBigUInt64BE(BigInt(len), 2);
      pos = 10;
    }
    mask.copy(frame, pos);
    pos += 4;
    for (let i = 0; i < len; i++) {
      frame[pos + i] = payload[i] ^ mask[i % 4];
    }

    return new Promise((resolve, reject) => {
      this.socket.write(frame, (err) => {
        if (err) reject(err);
        else resolve();
      });
    });
  }

  /** Sends raw stdin bytes over a masked WebSocket binary frame. */
  write(data: Uint8Array | string): Promise<void> {
    const buf = typeof data === "string" ? Buffer.from(data, "utf8") : Buffer.from(data);
    return this.writeFrame(0x02, buf);
  }

  /** Sends a JSON `TIOCSWINSZ` resize control frame over a masked WebSocket text frame. */
  resize(cols: number, rows: number): Promise<void> {
    const body = Buffer.from(JSON.stringify({ type: "resize", cols, rows }), "utf8");
    return this.writeFrame(0x01, body);
  }

  /** Reads the next output payload chunk, or `null` when the PTY stream closes. */
  read(): Promise<Buffer | null> {
    if (this.queue.length > 0) {
      return Promise.resolve(this.queue.shift()!);
    }
    if (this.failure) {
      return Promise.reject(this.failure);
    }
    if (this.closed) {
      return Promise.resolve(null);
    }
    return new Promise((resolve, reject) => {
      this.waiters.push({ resolve, reject });
    });
  }

  async *[Symbol.asyncIterator](): AsyncIterator<Buffer> {
    while (true) {
      const chunk = await this.read();
      if (chunk === null) {
        return;
      }
      yield chunk;
    }
  }

  async close(): Promise<void> {
    if (!this.closed && !this.socket.destroyed) {
      await this.writeFrame(0x08, Buffer.alloc(0)).catch(() => {});
    }
    this.finish();
    this.socket.destroy();
  }
}

export function dialPtyWebSocket(
  baseUrl: string,
  pathAndQuery: string,
  extraHeaders: Record<string, string>,
  timeoutMs: number,
): Promise<PtySession> {
  const url = new URL(`${baseUrl}${pathAndQuery}`);
  const isTls = url.protocol === "https:" || url.protocol === "wss:";
  const secKey = crypto.randomBytes(16).toString("base64");
  const expectedAccept = crypto
    .createHash("sha1")
    .update(secKey + WS_MAGIC_GUID)
    .digest("base64");

  const headers: Record<string, string> = {
    ...extraHeaders,
    Upgrade: "websocket",
    Connection: "Upgrade",
    "Sec-WebSocket-Key": secKey,
    "Sec-WebSocket-Version": "13",
  };

  return new Promise((resolve, reject) => {
    const reqModule = isTls ? https : http;
    const req = reqModule.request({
      hostname: url.hostname,
      port: url.port ? Number(url.port) : isTls ? 443 : 80,
      path: `${url.pathname}${url.search}`,
      method: "GET",
      headers,
      timeout: timeoutMs,
    });

    req.on("upgrade", (res, socket, head) => {
      const accept = res.headers["sec-websocket-accept"];
      if (accept !== expectedAccept) {
        socket.destroy();
        reject(new Error("invalid Sec-WebSocket-Accept header"));
        return;
      }
      resolve(new PtySession(socket, head));
    });

    req.on("response", (res) => {
      res.resume();
      reject(new Error(`WebSocket upgrade rejected (HTTP ${res.statusCode ?? 0})`));
    });

    req.on("timeout", () => {
      req.destroy(new Error("WebSocket upgrade timed out"));
    });

    req.on("error", (err) => {
      reject(err);
    });

    req.end();
  });
}
