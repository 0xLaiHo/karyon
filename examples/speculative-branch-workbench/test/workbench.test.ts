import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { once } from "node:events";
import http from "node:http";
import net from "node:net";
import type { Duplex } from "node:stream";
import test, { type TestContext } from "node:test";
import { gzipSync } from "node:zlib";
import { KaryonClient, PortForwardSession } from "../../../sdks/typescript/src/index.ts";
import { dialPtyWebSocket } from "../../../sdks/typescript/src/pty.ts";
import { buildTree, startWorkbench } from "../server.mjs";

const host = "127.0.0.1";
const previewPath = "/api/capsules/branch0/preview";
const timeout = 5000;

async function setup(t: TestContext) {
  const control = http.createServer();
  const sockets = new Set<net.Socket>();
  control.on("connection", (socket) => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
  });
  control.listen(0, host);
  await once(control, "listening");
  const address = control.address();
  assert.ok(address && typeof address === "object");
  const client = new KaryonClient({
    baseUrl: `http://${host}:${address.port}`, namespace: "workbench",
    apiKey: "test-key", failoverBudgetMs: 0,
  });
  const app = await startWorkbench(client);
  t.after(async () => {
    await app.close();
    for (const socket of sockets) socket.destroy();
    control.close();
  });
  const post = (path: string, body: unknown) => fetch(app.url + path, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  });
  return { control, ...app, post };
}

function upgrade(req: http.IncomingMessage, socket: Duplex, head: Buffer) {
  assert.equal(req.headers.authorization, "Bearer test-key");
  assert.equal(req.headers["x-karyon-namespace"], "workbench");
  const hash = createHash("sha1").update(req.headers["sec-websocket-key"] +
    "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
  socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n" +
    `Connection: Upgrade\r\nSec-WebSocket-Accept: ${hash}\r\n\r\n`);
  socket.once("end", () => socket.end());
  // Decode incoming masked binary frames with the SDK. Mock server responses
  // use short, unmasked binary frames, as required by RFC 6455.
  return new PortForwardSession(socket as net.Socket, head);
}

async function assertClosed(url: string) {
  const socket = net.connect(Number(new URL(url).port), host);
  try {
    await assert.rejects(once(socket, "connect"), { code: "ECONNREFUSED" });
  } finally {
    socket.destroy();
  }
}

test("tree retains labels, missing parents, and nested children regardless of list order", () => {
  const tree = buildTree([
    { capsuleId: "branch1", parentId: "parent", branchLabel: "preview-1" },
    { capsuleId: "deep", parentId: "branch1", branchLabel: "nested", lifecycle: "READY" },
    { capsuleId: "parent", budgetPoolId: "shared", createdAtMs: 100, capsuleToken: "excluded" },
    { capsuleId: "branch0", parentId: "parent", branchLabel: "preview-0" },
    { capsuleId: "orphan", parentId: "prior" },
  ]);
  assert.equal(tree.length, 2);
  assert.equal(tree[1].parentId, "prior");
  assert.equal(tree[0].budgetPoolId, "shared");
  assert.equal(tree[0].createdAtMs, 100);
  assert.equal(tree[0].branchLabel, null);
  assert.ok(!("capsuleToken" in tree[0]));
  assert.equal(tree[0].children[1].branchLabel, "preview-0");
  assert.equal(tree[0].children[0].branchLabel, "preview-1");
  assert.equal(tree[0].children[0].children[0].lifecycle, "READY");
});

test("SDK list, fork idempotency, and upstream conflict reach the UI", { timeout }, async (t) => {
  const { control, post, url } = await setup(t);
  const params = { parentId: "parent", count: 2, timeoutMs: 12000, label: "preview" };
  control.on("request", async (req, res) => {
    assert.equal(req.headers["x-karyon-namespace"], "workbench");
    if (req.url === "/v1/capsules") {
      res.end(JSON.stringify([{ capsuleId: "parent" }, { capsuleId: "branch0", parentId: "parent" }]));
      return;
    }
    assert.equal(req.url, "/v1/capsules/parent/fork-many");
    assert.equal(req.method, "POST");
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    assert.deepEqual(JSON.parse(Buffer.concat(chunks).toString()), params);
    if (req.headers["idempotency-key"] === "busy") {
      res.writeHead(409).end('{"error":"capsule busy"}');
    } else {
      assert.equal(req.headers["idempotency-key"], "fork-request-1");
      res.end('{"children":[{"childId":"branch0"},{"childId":"branch1"}]}');
    }
  });
  const tree = await (await fetch(url + "/api/tree")).json();
  assert.equal(tree[0].children[0].capsuleId, "branch0");
  const fork = await post("/api/fork-many", { ...params, idempotencyKey: "fork-request-1" });
  assert.equal((await fork.json()).children[1].childId, "branch1");
  const conflict = await post("/api/fork-many", { ...params, idempotencyKey: "busy" });
  assert.equal(conflict.status, 409);
  assert.match((await conflict.json()).error, /capsule busy/);
});

test("reject invalid inputs and requests from preview origins before contacting Control", { timeout }, async (t) => {
  const { control, post, url } = await setup(t);
  control.on("request", () => assert.fail("unexpected upstream request"));
  const home = await fetch(url);
  assert.equal(home.status, 200);
  assert.match(home.headers.get("content-type")!, /^text\/html/);
  assert.match(home.headers.get("content-security-policy")!, /frame-ancestors 'none'/);
  assert.doesNotMatch(await home.text(), /test-key/);
  const fork = { parentId: "parent", count: 2, label: "preview", idempotencyKey: "fork-request" };
  for (const invalid of [{ count: 0 }, { count: 65 }, { count: 1.5 }, { parentId: "../other" },
    { idempotencyKey: "" }, { timeoutMs: -1 }, { label: "a\nb" }, { label: "x".repeat(129) }]) {
    assert.equal((await post("/api/fork-many", { ...fork, ...invalid })).status, 400);
  }
  for (const remotePort of [0, -1, 65536, 1.1, "8080"]) {
    assert.equal((await post(previewPath, { remotePort })).status, 400);
  }
  assert.equal((await fetch(url + previewPath, { method: "POST", body: "{}" })).status, 415);
  assert.equal((await fetch(url + previewPath, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: "{",
  })).status, 400);
  assert.equal((await post(previewPath, { extra: "a".repeat(8192) })).status, 413);
  assert.equal((await fetch(url + "/unknown")).status, 404);
  assert.equal((await fetch(url + previewPath, {
    method: "DELETE", headers: { Origin: "http://127.0.0.1:1234" },
  })).status, 403);
});

test("real loopback HTTP GET over SDK WebSocket tunnel, duplicate opens and teardown", { timeout }, async (t) => {
  const { control, post, url, close } = await setup(t);
  const upstreamClosed = Promise.withResolvers<void>();
  control.on("request", (_, res) => res.end('[{"capsuleId":"branch0"}]'));
  control.on("upgrade", async (req, socket, head) => {
    assert.equal(req.url, "/v1/capsules/branch0/port-forward?port=8080");
    socket.once("close", upstreamClosed.resolve);
    const tunnel = upgrade(req, socket, head);
    let request = "";
    for await (const bytes of tunnel) {
      request += bytes.toString();
      if (request.includes("\r\n\r\n")) break;
    }
    assert.match(request, /^GET \/page HTTP\/1\.1\r\n/);
    assert.doesNotMatch(request, /test-key/);
    const payload = Buffer.from("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\npreview-0");
    socket.write(Buffer.concat([Buffer.from([0x82, payload.length]), payload]));
  });
  const open = async () => (await (await post(previewPath, { remotePort: 8080 })).json()).previewUrl;
  const [preview, same] = await Promise.all([open(), open()]);
  assert.match(preview, /^http:\/\/127\.0\.0\.1:\d+$/);
  assert.equal(preview, same);
  assert.equal((await post(previewPath, { remotePort: 9000 })).status, 409);
  assert.equal((await (await fetch(url + "/api/tree")).json())[0].previewUrl, preview);
  assert.equal(await (await fetch(preview + "/page")).text(), "preview-0");
  assert.equal((await fetch(url + previewPath, { method: "DELETE" })).status, 204);
  await upstreamClosed.promise;
  await assertClosed(preview);
  const again = await open();
  await close();
  await assertClosed(again);
  await assertClosed(url);
});

test("SSE resumes at Last-Event-ID and aborts upstream on browser close", { timeout }, async (t) => {
  const { control, url } = await setup(t);
  const closed = Promise.withResolvers<void>();
  control.on("request", (req, res) => {
    assert.equal(req.url, "/v1/capsules/branch0/events?follow=true");
    assert.equal(req.headers["last-event-id"], "6");
    res.once("close", closed.resolve);
    res.writeHead(200, { "Content-Type": "text/event-stream" });
    res.write('id: 7\nevent: agent\ndata: {"seq":7,"payload":{"type":"agent"}}\n\n');
  });
  const response = await fetch(url + "/api/capsules/branch0/events", { headers: { "Last-Event-ID": "6" } });
  assert.equal(response.headers.get("content-type"), "text/event-stream");
  const reader = response.body!.getReader();
  let text = "";
  while (!text.includes("\n\n")) {
    const { value, done } = await reader.read();
    assert.ok(!done);
    text += new TextDecoder().decode(value);
  }
  assert.equal(text, 'id: 7\ndata: {"seq":7,"payload":{"type":"agent"}}\n\n');
  await reader.cancel();
  await closed.promise;
});

test("shutdown aborts an outstanding upgrade and closes the active preview listener", { timeout }, async (t) => {
  const { control, post, close } = await setup(t);
  const waiting = Promise.withResolvers<void>();
  const aborted = Promise.withResolvers<void>();
  control.once("upgrade", (_, socket) => {
    socket.once("end", () => {
      socket.end();
      aborted.resolve();
    });
    socket.resume();
    waiting.resolve();
  });
  const { previewUrl } = await (await post(previewPath, { remotePort: 8000 })).json();
  const browser = net.connect(Number(new URL(previewUrl).port), host);
  const closed = once(browser, "close");
  browser.resume();
  await waiting.promise;
  await close();
  await Promise.all([closed, aborted.promise, assertClosed(previewUrl)]);
});

test("streams the winning capsule's gzip archive as a download", { timeout }, async (t) => {
  const { control, url } = await setup(t);
  const payload = gzipSync("branch0");
  control.on("request", (req, res) => {
    assert.equal(req.url, "/v1/capsules/branch0/archive");
    res.writeHead(200, { "Content-Type": "application/gzip" }).end(payload);
  });
  const archive = await fetch(url + "/api/capsules/branch0/archive");
  assert.equal(archive.headers.get("content-disposition"), 'attachment; filename="branch0.tar.gz"');
  assert.deepEqual(Buffer.from(await archive.arrayBuffer()), payload);
});

test("PTY relays stdin/stdout via two WebSockets and rejects foreign origins", { timeout }, async (t) => {
  const { control, url } = await setup(t);
  const path = "/api/capsules/branch0/pty";
  await assert.rejects(dialPtyWebSocket(url, path, { Origin: "http://127.0.0.1:1234" }, 1000), { status: 403 });
  control.on("upgrade", async (req, socket, head) => {
    assert.equal(req.url, "/v1/capsules/branch0/pty?cols=80&rows=24");
    const upstream = upgrade(req, socket, head);
    assert.equal((await upstream.read())?.toString(), "echo winner\r");
    socket.end(Buffer.concat([Buffer.from([0x82, 6]), Buffer.from("winner"), Buffer.from([0x88, 0])]));
  });
  const shell = await dialPtyWebSocket(url, path, { Origin: url }, 1000);
  await shell.write("echo winner\r");
  assert.equal((await shell.read())?.toString(), "winner");
  assert.equal(await shell.read(), null);
  await shell.close();
});
