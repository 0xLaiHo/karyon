import crypto from "node:crypto";
import http from "node:http";
import https from "node:https";
import type net from "node:net";
import timers from "node:timers";

const WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

export interface OpenPtyOptions {
  command?: string[];
  cols?: number;
  rows?: number;
  timeoutMs?: number;
}

/** Shared byte stream. Only PTYs can carry text or resize control frames. */
class WebSocketSession implements AsyncIterable<Buffer> {
  private readonly socket: net.Socket;
  private readonly allowText: boolean;
  private buffer: Buffer;
  private fragmented = false;
  private readonly queue: Buffer[] = [];
  private readonly waiters: Array<{
    resolve: (chunk: Buffer | null) => void;
    reject: (err: unknown) => void;
  }> = [];
  private closed = false;
  private failure?: unknown;

  constructor(socket: net.Socket, initialHead: Buffer, allowText: boolean, signal?: AbortSignal) {
    this.socket = socket;
    this.allowText = allowText;
    this.buffer = initialHead.length > 0 ? Buffer.from(initialHead) : Buffer.alloc(0);

    socket.on("data", (chunk: Buffer) => {
      this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);
      this.drainFrames();
    });
    socket.on("end", () => this.finish());
    socket.on("close", () => this.finish());
    socket.on("error", (err: Error) => this.fail(err));

    if (signal) {
      const onAbort = () => {
        this.queue.length = 0;
        this.fail(signal.reason);
      };
      signal.addEventListener("abort", onAbort, { once: true });
      socket.once("close", () => signal.removeEventListener("abort", onAbort));
      if (signal.aborted) onAbort();
    }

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

  private fail(err: unknown): void {
    if (this.closed) return;
    this.closed = true;
    this.failure = err;
    this.socket.destroy();
    while (this.waiters.length > 0) {
      this.waiters.shift()!.reject(err);
    }
  }

  private drainFrames(): void {
    while (!this.closed && this.buffer.length >= 2) {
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

      if (opcode === 0x0 || opcode === 0x1 || opcode === 0x2) {
        if (opcode === 0x1 && !this.allowText) {
          this.fail(new Error("expected a binary port-forward frame"));
          return;
        }
        if ((opcode === 0x0) !== this.fragmented) {
          this.fail(new Error("invalid WebSocket continuation"));
          return;
        }
        // Each fragment carries contiguous stream bytes, even across ping/pong.
        this.fragmented = (b0 & 0x80) === 0;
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

  protected writeFrame(opcode: number, payload: Uint8Array): Promise<void> {
    if (this.closed || this.socket.destroyed) {
      return Promise.reject(new Error("WebSocket session is closed"));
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

  write(data: Uint8Array): Promise<void> {
    return this.writeFrame(0x02, data);
  }

  /** Reads the next payload chunk, or `null` when the stream closes. */
  read(): Promise<Buffer | null> {
    if (this.queue.length > 0) {
      return Promise.resolve(this.queue.shift()!);
    }
    if (this.failure !== undefined) {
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

export class PtySession extends WebSocketSession {
  constructor(socket: net.Socket, initialHead: Buffer) {
    super(socket, initialHead, true);
  }

  /** Sends raw stdin bytes over a masked WebSocket binary frame. */
  override write(data: Uint8Array | string): Promise<void> {
    return super.write(typeof data === "string" ? Buffer.from(data, "utf8") : data);
  }

  /** Sends a JSON `TIOCSWINSZ` resize control frame over a masked WebSocket text frame. */
  resize(cols: number, rows: number): Promise<void> {
    const body = Buffer.from(JSON.stringify({ type: "resize", cols, rows }), "utf8");
    return this.writeFrame(0x01, body);
  }
}

/** A raw TCP tunnel. After the handshake, bytes are never replayed across seeds. */
export class PortForwardSession extends WebSocketSession {
  constructor(socket: net.Socket, initialHead: Buffer, signal?: AbortSignal) {
    super(socket, initialHead, false, signal);
  }
}

export class WebSocketUpgradeError extends Error {
  readonly status: number;
  readonly retryAfter?: string;

  constructor(status: number, retryAfter?: string) {
    super(`WebSocket upgrade rejected (HTTP ${status})`);
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

export function dialPtyWebSocket(
  baseUrl: string,
  pathAndQuery: string,
  extraHeaders: Record<string, string>,
  timeoutMs: number,
): Promise<PtySession> {
  return dialWebSocket(PtySession, baseUrl, pathAndQuery, extraHeaders, timeoutMs);
}

export type SessionConstructor<T> = new (socket: net.Socket, head: Buffer, signal?: AbortSignal) => T;

/** Use HTTP Upgrade so the connection supports cluster CAs and Karyon headers. */
export function dialWebSocket<T extends PtySession | PortForwardSession>(
  Session: SessionConstructor<T>,
  baseUrl: string,
  pathAndQuery: string,
  extraHeaders: Record<string, string>,
  timeoutMs: number,
  ca?: string,
  signal?: AbortSignal,
): Promise<T> {
  const url = new URL(`${baseUrl}${pathAndQuery}`);
  if (url.protocol === "wss:") url.protocol = "https:";
  if (url.protocol === "ws:") url.protocol = "http:";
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
    const transport = url.protocol === "https:" ? https : http;
    const options: https.RequestOptions = { headers, ca, signal };
    const req = transport.request(url, options);
    const timer = timeoutMs > 0 ? timers.setTimeout(() => {
      req.destroy(new Error("WebSocket upgrade timed out"));
    }, timeoutMs) : undefined;

    req.once("upgrade", (res, socket, head) => {
      timers.clearTimeout(timer);
      const connection = res.headers.connection?.toLowerCase().split(",").map((token) => token.trim());
      if (res.statusCode !== 101 || res.headers.upgrade?.toLowerCase() !== "websocket" ||
          !connection?.includes("upgrade") || res.headers["sec-websocket-accept"] !== expectedAccept ||
          res.headers["sec-websocket-protocol"] || res.headers["sec-websocket-extensions"]) {
        socket.destroy();
        reject(new Error("invalid WebSocket upgrade response"));
        return;
      }
      socket.setTimeout(0);
      resolve(new Session(socket, head, signal));
    });

    req.once("response", (res) => {
      timers.clearTimeout(timer);
      res.destroy();
      reject(new WebSocketUpgradeError(res.statusCode ?? 0, res.headers["retry-after"]));
    });

    req.once("error", (err) => {
      timers.clearTimeout(timer);
      reject(signal?.aborted ? signal.reason : err);
    });

    req.end();
  });
}
