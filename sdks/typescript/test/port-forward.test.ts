import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import type { Duplex } from "node:stream";
import test, { type TestContext } from "node:test";
import { KaryonClient, PortForwardSession } from "../src/index.ts";

const fixture = JSON.parse(fs.readFileSync(
  new URL("../../fixtures/contract_fixtures.json", import.meta.url), "utf8",
)).scenarioParity.portForward;

async function seed(
  t: TestContext,
  upgrade: (req: http.IncomingMessage, socket: Duplex) => void,
): Promise<string> {
  const server = http.createServer();
  const sockets = new Set<Duplex>();
  server.on("upgrade", (req, socket) => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
    upgrade(req, socket);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => {
    for (const socket of sockets) socket.destroy();
    server.close();
  });
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  return `http://127.0.0.1:${addr.port}`;
}

function accept(req: http.IncomingMessage, socket: Duplex): void {
  const hash = crypto.createHash("sha1")
    .update(req.headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
    .digest("base64");
  socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n" +
    `Connection: Upgrade\r\nSec-WebSocket-Accept: ${hash}\r\n\r\n`);
}

test("port forward retries election handshakes, then echoes binary bytes", { timeout: 5000 }, async (t) => {
  const attempts: number[] = [];
  const payload = Uint8Array.from(fixture.payloadBytes);
  const unavailable = "HTTP/1.1 503 Unavailable\r\nConnection: close\r\n\r\n";
  const first = await seed(t, (_, socket) => {
    attempts.push(1);
    socket.end(unavailable);
  });
  const second = await seed(t, (req, socket) => {
    attempts.push(2);
    if (attempts.length === 2) {
      socket.end(unavailable);
      return;
    }
    assert.equal(req.method, fixture.method);
    assert.equal(req.url, fixture.path);
    assert.equal(req.headers.upgrade, fixture.upgrade);
    assert.equal(req.headers.authorization, "Bearer test-key");
    assert.equal(req.headers["x-karyon-namespace"], "team-sdk");
    assert.equal(req.headers.traceparent, "test-trace");
    accept(req, socket);

    // The fixture fits in one short masked client frame. Echo it in two fragments.
    let frame = Buffer.alloc(0);
    socket.on("data", (chunk: Buffer) => {
      frame = Buffer.concat([frame, chunk]);
      if (frame.length < 6 + payload.length) return;
      assert.equal(frame[0], 0x82);
      assert.equal(frame[1], 0x80 | payload.length);
      const bytes = frame.subarray(6);
      for (let i = 0; i < bytes.length; i++) bytes[i] ^= frame[2 + i % 4];
      socket.end(Buffer.from([0x02, 1, bytes[0], 0x80, bytes.length - 1, ...bytes.subarray(1), 0x88, 0]));
    });
  });
  const client = new KaryonClient({
    baseUrls: [first, second], namespace: "team-sdk", apiKey: "test-key", traceparent: "test-trace",
  });
  const tunnel = await client.capsules.openPortForward("cap_child_1", 8080);
  assert.ok(tunnel instanceof PortForwardSession);
  assert.equal(client.baseUrl, second);
  await tunnel.write(payload);
  const head = await tunnel.read();
  assert.ok(head instanceof Uint8Array);
  const bytes = [...head];
  for await (const chunk of tunnel) bytes.push(...chunk);
  assert.deepEqual(bytes, fixture.payloadBytes);
  assert.equal(await tunnel.read(), null);
  await tunnel.close();
  assert.deepEqual(attempts, [1, 2, 1, 2]);
});

test("port forward validates ports and stops on a permanent rejection", async (t) => {
  let attempts = 0;
  const baseUrl = await seed(t, (_, socket) => {
    attempts++;
    socket.end("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
  });
  const client = new KaryonClient({ baseUrl, namespace: "team-sdk", failoverBudgetMs: 500 });
  for (const port of [0, 1.5, 65536]) {
    await assert.rejects(client.capsules.openPortForward("cap", port), RangeError);
  }
  await assert.rejects(
    client.capsules.openPortForward("cap", 8080, { signal: AbortSignal.abort() }),
    { name: "AbortError" },
  );
  await assert.rejects(client.capsules.openPortForward("cap", 8080), { status: 403 });
  assert.equal(attempts, 1);
});

test("port forward aborts pending handshakes and active reads", { timeout: 5000 }, async (t) => {
  const pending = new AbortController();
  const baseUrl = await seed(t, (req, socket) => {
    if (!pending.signal.aborted) pending.abort();
    else accept(req, socket);
  });
  const client = new KaryonClient({ baseUrl, namespace: "team-sdk" });
  await assert.rejects(
    client.capsules.openPortForward("cap", 8080, { signal: pending.signal }),
    { name: "AbortError" },
  );
  const active = new AbortController();
  const tunnel = await client.capsules.openPortForward("cap", 8080, { signal: active.signal });
  const read = tunnel.read();
  active.abort();
  await assert.rejects(read, { name: "AbortError" });
  await assert.rejects(tunnel.write(Uint8Array.of(42)), /closed/);
  await tunnel.close();
});

test("port forward rejects text frames", { timeout: 5000 }, async (t) => {
  const baseUrl = await seed(t, (req, socket) => {
    accept(req, socket);
    socket.end(Buffer.from([0x81, 1, 65]));
  });
  const client = new KaryonClient({ baseUrl, namespace: "team-sdk" });
  const tunnel = await client.capsules.openPortForward("cap", 8080);
  await assert.rejects(tunnel.read(), /binary/);
  await tunnel.close();
});
