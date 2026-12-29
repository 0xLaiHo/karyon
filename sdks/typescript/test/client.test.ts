import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import { EventEmitter, once } from "node:events";
import os from "node:os";
import path from "node:path";
import { Writable } from "node:stream";
import type { Duplex } from "node:stream";
import test, { type TestContext } from "node:test";
import zlib from "node:zlib";
import {
  DEFAULT_SNAPSHOT_MAX_BYTES,
  KaryonApiError,
  KaryonClient,
  KaryonGuestClient,
  SnapshotChecksumError,
  packDirPreservingGit,
  parseSseStream,
} from "../src/index.ts";

const fixturesPath = path.resolve(import.meta.dirname, "../../fixtures/contract_fixtures.json");
const fx = JSON.parse(fs.readFileSync(fixturesPath, "utf8"));

async function withMockServer(
  handler: http.RequestListener,
  fn: (baseUrl: string) => Promise<void>,
): Promise<void> {
  const server = http.createServer(handler);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  try {
    await fn(baseUrl);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

// Advance only the failover clock, so these tests can assert exact sweep timing.
function mockBackoff(t: TestContext): number[] {
  const delays: number[] = [];
  let now = 0;
  t.mock.method(performance, "now", () => now);
  t.mock.method(Math, "random", () => 0.5);
  t.mock.method(globalThis, "setTimeout", (done: () => void, ms: number) => {
    delays.push(ms);
    now += ms;
    queueMicrotask(done);
  });
  return delays;
}

test("election failover retries GET and keyed POST after complete sweeps", async (t) => {
  const delays = mockBackoff(t);
  const baseUrls = ["http://first", "http://second"];
  for (const method of ["GET", "POST"]) {
    const attempts: string[] = [];
    delays.length = 0;
    const client = new KaryonClient({
      baseUrls, namespace: "ha",
      fetchImpl: async (url, init) => {
        attempts.push(new URL(String(url)).origin);
        assert.equal(init?.method, method);
        if (method === "POST") {
          assert.equal(new Headers(init?.headers).get("Idempotency-Key"), "spawn-1");
          assert.equal(init?.body, JSON.stringify({ namespace: "ha", image: "test" }));
        }
        if (attempts.length <= 4) {
          return new Response(null, { status: 503, headers: { "Retry-After": "1" } });
        }
        return Response.json({ recovered: true });
      },
    });
    assert.equal(client.failoverBudgetMs, 5_000);
    const result = method === "GET" ? await client.getOpenApi()
      : await client.capsules.spawn({ namespace: "ha", image: "test" }, "spawn-1");
    assert.deepEqual(result, { recovered: true });
    assert.deepEqual(attempts, [...baseUrls, ...baseUrls, baseUrls[0]]);
    assert.deepEqual(delays, [500, 500]);
  }
});

test("election failover retries a single seed and stops at the elapsed budget", async (t) => {
  const delays = mockBackoff(t);
  let attempts = 0;
  const client = new KaryonClient({
    baseUrl: "http://single", namespace: "ha", failoverBudgetMs: 2_500,
    fetchImpl: async () => {
      if (++attempts <= 6) throw new TypeError("connection reset");
      return Response.json([]);
    },
  });
  assert.deepEqual(await client.capsules.list(), []);
  assert.deepEqual(delays, [50, 100, 200, 400, 800, 800]);

  delays.length = 0;
  attempts = 0;
  const down = new KaryonClient({
    baseUrl: "http://single", namespace: "ha", failoverBudgetMs: 175,
    fetchImpl: async () => Response.json({ error: "election ongoing" }, { status: ++attempts === 1 ? 502 : 504 }),
  });
  await assert.rejects(down.getOpenApi(), { status: 504, message: /election ongoing/ });
  assert.equal(attempts, 3);
  assert.deepEqual(delays, [50, 100, 25]);
});

test("election failover never sleeps before a healthy second seed", async (t) => {
  const delays = mockBackoff(t);
  const baseUrls = ["http://down", "http://healthy"];
  const client = new KaryonClient({
    baseUrls, namespace: "ha",
    fetchImpl: async (url) => {
      if (String(url).startsWith(baseUrls[0])) throw new TypeError("connection refused");
      return Response.json([]);
    },
  });
  assert.deepEqual(await client.capsules.list(), []);
  assert.equal(client.activeBaseUrl(), baseUrls[1]);
  assert.deepEqual(delays, []);
});

test("election failover never replays unkeyed writes or terminal statuses", async (t) => {
  const delays = mockBackoff(t);
  let attempts = 0;
  let status = 503;
  const client = new KaryonClient({
    baseUrls: ["http://first", "http://second"], namespace: "ha",
    fetchImpl: async () => {
      attempts++;
      return Response.json({ error: "turn_outcome_unknown" }, { status });
    },
  });
  for (const method of ["POST", "PATCH", "DELETE"]) {
    attempts = 0;
    await assert.rejects(client.request(method, "/v1/write"), { status });
    assert.equal(attempts, 1);
  }
  for (status of [400, 401, 402, 403, 404, 409, 422, 500]) {
    attempts = 0;
    await assert.rejects(client.getOpenApi(), { status });
    assert.equal(attempts, 1);
  }
  const caClient = new KaryonClient({
    baseUrl: "https://single", namespace: "ha", caCertPem: "-----BEGIN CERTIFICATE-----",
  });
  await assert.rejects(caClient.request("PUT", "/v1/write", { body: new URLSearchParams() }),
    /expects a string or binary request body/);
  assert.deepEqual(delays, []);
});

test("election failover can be aborted during backoff", async () => {
  const controller = new AbortController();
  let attempts = 0;
  const client = new KaryonClient({
    baseUrl: "http://single", namespace: "ha",
    fetchImpl: async () => {
      attempts++;
      setImmediate(() => controller.abort());
      return new Response(null, { status: 503, headers: { "Retry-After": "1" } });
    },
  });
  await assert.rejects(client.request("GET", "/v1/capsules", { signal: controller.signal }),
    { name: "AbortError" });
  assert.equal(attempts, 1);

  attempts = 0;
  const aborted = new KaryonClient({
    baseUrls: ["http://first", "http://second"], namespace: "ha",
    fetchImpl: async () => {
      attempts++;
      throw new DOMException("cancelled by transport", "AbortError");
    },
  });
  await assert.rejects(aborted.getOpenApi(), { name: "AbortError" });
  assert.equal(attempts, 1);
});

test("election failover limits retry headers but keeps successful response streams alive", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let now = 0;
  t.mock.method(performance, "now", () => now);
  const controller = new AbortController();
  let retrySignal!: AbortSignal;
  let stalled = true;
  const client = new KaryonClient({
    baseUrls: ["http://down", "http://retry"], namespace: "ha", failoverBudgetMs: 200,
    fetchImpl: async (url, init) => {
      if (String(url).startsWith("http://down")) {
        assert.equal(init?.signal, controller.signal);
        now += 75;
        return new Response(null, { status: 503 });
      }
      retrySignal = init!.signal!;
      if (!stalled) return new Response("ok");
      return new Promise<Response>((_, reject) => {
        retrySignal.addEventListener("abort", () => reject(retrySignal.reason), { once: true });
      });
    },
  });
  const request = () => client.request("GET", "/v1/events", { signal: controller.signal });
  const pending = request();
  await new Promise<void>((resolve) => setImmediate(resolve));
  t.mock.timers.tick(124);
  assert.equal(retrySignal.aborted, false);
  t.mock.timers.tick(1);
  await assert.rejects(pending, { name: "TimeoutError" });
  stalled = false;
  const resp = await request();
  t.mock.timers.tick(1_000);
  assert.equal(retrySignal.aborted, false);
  assert.equal(await resp.text(), "ok");
  controller.abort();
  assert.equal(retrySignal.aborted, true);
});

test("live SSE setup uses one election window and honors fractional Retry-After", async (t) => {
  const delays = mockBackoff(t);
  let attempts = 0;
  const client = new KaryonClient({
    baseUrl: "http://single", namespace: "ha", failoverBudgetMs: 175,
    fetchImpl: async () => {
      attempts++;
      return new Response(null, { status: 503, headers: { "Retry-After": "0.15" } });
    },
  });
  await assert.rejects(client.capsules.streamEventsLive("cap").next(), { status: 503 });
  assert.equal(attempts, 2);
  assert.deepEqual(delays, [150, 25]);
});

test("shared cross-language contract fixtures + ReadableStream SSE", async () => {
  const seenForks = new Map<string, string>();
  const seenJobs = new Map<string, unknown>();
  let queueIndex = 0;
  let capturedLastEventId = "";

  await withMockServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const bodyText = Buffer.concat(chunks).toString("utf8");
    const ns = String(req.headers["x-karyon-namespace"] ?? "");
    const idem = String(req.headers["idempotency-key"] ?? "");

    if (req.method === "POST" && req.url?.endsWith("/fork")) {
      if (idem === fx.namespaceReplay.idempotencyKey) {
        const key = `${ns}:${idem}`;
        if (seenForks.has(key) && seenForks.get(key) !== bodyText) {
          res.writeHead(fx.namespaceReplay.conflictStatus, { "Content-Type": "application/json" });
          res.end(JSON.stringify(fx.namespaceReplay.conflictBody));
          return;
        }
        seenForks.set(key, bodyText);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(fx.namespaceReplay.responseBody));
        return;
      }
      const childId = fx.queuedSameParentFork.expectedChildIds[queueIndex++];
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          ...fx.namespaceReplay.responseBody,
          forkKey: { namespace: ns, requestId: idem },
          childId,
        }),
      );
      return;
    }

    if (req.method === "POST" && req.url === "/v1/capsules/cap_parent_1/turns") {
      res.writeHead(fx.capsuleBusy.status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(fx.capsuleBusy.body));
      return;
    }

    if (req.method === "POST" && req.url === "/v1/capsules") {
      res.writeHead(fx.writableExternalMountRejection.status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(fx.writableExternalMountRejection.body));
      return;
    }

    if (req.method === "GET" && req.url?.endsWith("/events")) {
      capturedLastEventId = String(req.headers["last-event-id"] ?? "");
      res.writeHead(200, { "Content-Type": "text/event-stream" });
      // Split across uneven byte boundaries to test incremental ReadableStream framing
      const raw: string = fx.sseCursorAndEvictionGap.rawStream;
      res.write(raw.slice(0, 37));
      res.write(raw.slice(37, 160));
      res.end(raw.slice(160));
      return;
    }

    if (req.method === "POST" && req.url === "/v1/jobs") {
      const key = `${ns}:${idem}`;
      if (!seenJobs.has(key)) {
        const parsed = JSON.parse(bodyText);
        seenJobs.set(key, {
          jobId: "job_best_1",
          namespace: ns,
          status: "PENDING",
          budgetPoolId: "pool_job_best_1",
          spec: parsed.spec,
          candidateCount: parsed.candidateCount,
          candidateCapsuleIds: [],
          winningCandidateIndex: null,
        });
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(seenJobs.get(key)));
      return;
    }

    res.writeHead(404);
    res.end();
  }, async (baseUrl) => {
    const client = new KaryonClient({
      baseUrl,
      namespace: fx.namespaceReplay.namespace,
      apiKey: "kry_test_token",
    });

    // 1. (Namespace, request_id) replay + 409 conflict
    const f1 = await client.capsules.forkWithKey(
      fx.namespaceReplay.parentId,
      fx.namespaceReplay.idempotencyKey,
      fx.namespaceReplay.requestBody,
    );
    const f2 = await client.capsules.forkWithKey(
      fx.namespaceReplay.parentId,
      fx.namespaceReplay.idempotencyKey,
      fx.namespaceReplay.requestBody,
    );
    assert.equal(f1.childId, f2.childId);
    assert.equal(f1.decisionSeq, fx.namespaceReplay.responseBody.decisionSeq);

    await assert.rejects(
      () =>
        client.capsules.forkWithKey(
          fx.namespaceReplay.parentId,
          fx.namespaceReplay.idempotencyKey,
          { ...fx.namespaceReplay.requestBody, label: "different-branch" },
        ),
      (err: unknown) => err instanceof KaryonApiError && err.isConflict(),
    );

    // 2. Queued same-parent Fork
    for (let i = 0; i < fx.queuedSameParentFork.keys.length; i++) {
      const key = fx.queuedSameParentFork.keys[i];
      const out = await client.capsules.forkWithKey(fx.queuedSameParentFork.parentId, key, {
        parentId: fx.queuedSameParentFork.parentId,
        label: key,
      });
      assert.equal(out.childId, fx.queuedSameParentFork.expectedChildIds[i]);
    }

    // 3. CapsuleBusy
    await assert.rejects(
      () => client.capsules.runTurn("cap_parent_1", "hello"),
      (err: unknown) => err instanceof KaryonApiError && err.isCapsuleBusy(),
    );

    // 4. Writable external mount rejection
    await assert.rejects(
      () => client.capsules.spawn(fx.writableExternalMountRejection.spec),
      (err: unknown) => err instanceof KaryonApiError && err.status === 400,
    );

    // 5. Streaming SSE cursor & evictionGap
    let sawGap = false;
    let lastSeq = 0;
    for await (const ev of client.capsules.streamEvents(
      "cap_child_1",
      fx.sseCursorAndEvictionGap.afterSeq,
    )) {
      if (ev.payload.type === "evictionGap") {
        assert.equal(
          ev.payload.dropped_before_seq,
          fx.sseCursorAndEvictionGap.expectedDroppedBeforeSeq,
        );
        sawGap = true;
      }
      lastSeq = ev.seq;
    }
    assert.equal(capturedLastEventId, "0");
    assert.equal(sawGap, true);
    assert.equal(lastSeq, fx.sseCursorAndEvictionGap.expectedLastSeq);

    // 6. protectedTestPaths job submit idempotency
    const j1 = await client.jobs.submitWithKey(
      fx.protectedTestPathsJob.requestBody,
      fx.protectedTestPathsJob.idempotencyKey,
    );
    const j2 = await client.jobs.submitWithKey(
      fx.protectedTestPathsJob.requestBody,
      fx.protectedTestPathsJob.idempotencyKey,
    );
    assert.equal(j1.jobId, j2.jobId);
    assert.deepEqual(j1.spec.protectedTestPaths, ["tests"]);
  });
});

test("snapshots.uploadDir preserves .git, filters .gitignore artifacts, and enforces byte limit", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "karyon-ts-snap-"));
  try {
    fs.mkdirSync(path.join(tmpDir, ".git"), { recursive: true });
    fs.mkdirSync(path.join(tmpDir, "src"), { recursive: true });
    fs.mkdirSync(path.join(tmpDir, "target", "debug"), { recursive: true });
    fs.mkdirSync(path.join(tmpDir, "build_cache"), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, ".gitignore"), "build_cache/\n");
    fs.writeFileSync(path.join(tmpDir, ".git", "HEAD"), "ref: refs/heads/main\n");
    fs.writeFileSync(path.join(tmpDir, "src", "index.ts"), "export const ok = true;\n");
    fs.writeFileSync(path.join(tmpDir, "target", "debug", "artifact.bin"), "ignored");
    fs.writeFileSync(path.join(tmpDir, "build_cache", "tmp.o"), "ignored");

    let uploadedBuf = Buffer.alloc(0);
    await withMockServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      uploadedBuf = Buffer.concat(chunks);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          snapshotId: "snap_ts_1",
          sha256: "abc",
          bytes: uploadedBuf.length,
          preservedGit: true,
        }),
      );
    }, async (baseUrl) => {
      const client = new KaryonClient({ baseUrl, namespace: "team-sdk" });
      const res = await client.snapshots.uploadDir(tmpDir);
      assert.equal(res.preservedGit, true);

      const rawTar = zlib.gunzipSync(uploadedBuf).toString("utf8");
      assert.ok(rawTar.includes(".git/HEAD"), "archive must preserve .git/HEAD");
      assert.ok(rawTar.includes("src/index.ts"), "archive must include src/index.ts");
      assert.ok(!rawTar.includes("target/debug/artifact.bin"), "archive must exclude target/");
      assert.ok(!rawTar.includes("build_cache/tmp.o"), "archive must exclude .gitignore entries");

      await assert.rejects(() => client.snapshots.uploadDir(tmpDir, { maxBytes: 16 }));
    });
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("parseSseStream chunking, timeout enforcement, and karyon-guest UDS client", async () => {
  // Verify standalone ReadableStream frame split across 1-byte chunks
  const raw = fx.sseCursorAndEvictionGap.rawStream as string;
  const encoder = new TextEncoder();
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const ch of raw) {
        controller.enqueue(encoder.encode(ch));
      }
      controller.close();
    },
  });
  const frames = [];
  for await (const frame of parseSseStream(stream)) {
    frames.push(frame);
  }
  assert.equal(frames.length, 3);
  assert.equal(frames[0].event, "evictionGap");

  // Timeout abort check
  await withMockServer((_req, res) => {
    setTimeout(() => {
      res.writeHead(200);
      res.end("[]");
    }, 150);
  }, async (baseUrl) => {
    const client = new KaryonClient({ baseUrl, namespace: "team-sdk", timeoutMs: 30 });
    await assert.rejects(() => client.capsules.list());
  });

  // Zero-MCP karyon-guest local socket check (named pipe on Windows, Unix domain socket on Linux/macOS)
  const tmpSockDir = fs.mkdtempSync(path.join(os.tmpdir(), "karyon-guest-"));
  const socketPath =
    process.platform === "win32"
      ? `\\\\.\\pipe\\karyon-hub-test-${process.pid}-${Date.now()}`
      : path.join(tmpSockDir, "hub.sock");

  const hubServer = http.createServer((req, res) => {
    if (req.method === "GET" && req.url === "/v1/capabilities") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ capsuleId: "cap_ts_guest", activeGrants: [] }));
      return;
    }
    if (req.method === "POST" && req.url === "/v1/plugins/activate") {
      res.writeHead(202, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          capabilityId: "git.push",
          status: "pending_approval",
          approvalId: "apr_ts_1",
        }),
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => hubServer.listen(socketPath, () => resolve()));
  try {
    const guest = new KaryonGuestClient(socketPath);
    const caps = await guest.listCapabilities();
    assert.equal(caps.capsuleId, "cap_ts_guest");
    const act = await guest.activateCapability("git.push", { type: "custom", detail: "refs/heads/agent/*" });
    assert.equal(act.status, "pending_approval");
    assert.equal(act.approvalId, "apr_ts_1");
  } finally {
    await new Promise<void>((resolve) => hubServer.close(() => resolve()));
    fs.rmSync(tmpSockDir, { recursive: true, force: true });
  }
});

function listUstarEntryNames(tarGz: Buffer): Set<string> {
  const tarBuf = zlib.gunzipSync(tarGz);
  const names = new Set<string>();
  let offset = 0;
  while (offset + 512 <= tarBuf.length) {
    const hdr = tarBuf.subarray(offset, offset + 512);
    if (hdr.every((b) => b === 0)) break;
    const nul = hdr.indexOf(0, 0);
    const nameEnd = nul >= 0 && nul < 100 ? nul : 100;
    const name = hdr.subarray(0, nameEnd).toString("utf8");
    const sizeOct = hdr.subarray(124, 136).toString("ascii").replace(/\0.*$/, "").trim();
    const size = parseInt(sizeOct || "0", 8);
    if (name) names.add(name);
    const dataBlocks = Math.ceil(size / 512) * 512;
    offset += 512 + dataBlocks;
  }
  return names;
}

test("K21: .gitignore snapshot packing contract matches wildcards, paths, negation, and nested rules", () => {
  const gi = fx.gitignoreSnapshotPacking;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "karyon-ts-k21-"));
  try {
    const writeRel = (rel: string, content: string): void => {
      const full = path.join(tmpDir, ...rel.split("/"));
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content, "utf8");
    };
    writeRel(".gitignore", gi.rootGitignore);
    for (const [rel, content] of Object.entries<string>(gi.nestedGitignores)) {
      writeRel(rel, content);
    }
    for (const rel of gi.files as string[]) {
      writeRel(rel, `content:${rel}`);
    }

    const tarGz = packDirPreservingGit(tmpDir, DEFAULT_SNAPSHOT_MAX_BYTES);
    const names = listUstarEntryNames(tarGz);
    for (const inc of gi.expectedIncluded as string[]) {
      assert.ok(names.has(inc), `K21 TS SDK must include '${inc}', got: ${[...names].join(", ")}`);
    }
    for (const exc of gi.expectedExcluded as string[]) {
      assert.ok(!names.has(exc), `K21 TS SDK must exclude '${exc}', got: ${[...names].join(", ")}`);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

function buildServerWsFrame(opcode: number, payload: Buffer): Buffer {
  const hdr =
    payload.length < 126
      ? Buffer.from([0x80 | opcode, payload.length])
      : Buffer.from([0x80 | opcode, 126, (payload.length >> 8) & 0xff, payload.length & 0xff]);
  return Buffer.concat([hdr, payload]);
}

function generateClusterCertificates(dir: string) {
  const run = (...args: string[]) => execFileSync("openssl", args, { cwd: dir, stdio: "pipe" });
  run("version");
  const newKey = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-sha256"];
  run("req", "-x509", ...newKey, "-days", "1", "-subj", "/CN=Karyon TS test CA",
    "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    "-keyout", "ca.key", "-out", "ca.pem");
  run("req", "-new", ...newKey, "-subj", "/CN=localhost", "-keyout", "server.key", "-out", "server.csr");
  fs.writeFileSync(path.join(dir, "server.ext"), [
    "basicConstraints=critical,CA:FALSE", "keyUsage=critical,digitalSignature", "extendedKeyUsage=serverAuth",
    "subjectAltName=IP:127.0.0.1,DNS:localhost",
  ].join("\n"));
  run("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
    "-days", "1", "-sha256", "-extfile", "server.ext", "-out", "server.pem");
  const pem = fs.readFileSync(path.join(dir, "ca.pem"));
  fs.writeFileSync(path.join(dir, "ca.cert.der"), new crypto.X509Certificate(pem).raw);
  return { pem, key: fs.readFileSync(path.join(dir, "server.key")), cert: fs.readFileSync(path.join(dir, "server.pem")) };
}

function echoPtyFrames(req: http.IncomingMessage, socket: Duplex): void {
  const secKey = String(req.headers["sec-websocket-key"] ?? "");
  const accept = crypto
    .createHash("sha1")
    .update(secKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
    .digest("base64");
  const u = new URL(`http://127.0.0.1${req.url ?? "/"}`);
  socket.write(
    `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
  );
  socket.write(
    buildServerWsFrame(
      0x2,
      Buffer.from(`INIT:${u.searchParams.get("cols")}x${u.searchParams.get("rows")}`),
    ),
  );
  let buf = Buffer.alloc(0);
  socket.on("data", (chunk: Buffer) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length >= 2) {
      const opcode = buf[0] & 0x0f;
      const masked = (buf[1] & 0x80) !== 0;
      let plen = buf[1] & 0x7f;
      let off = 2;
      if (plen === 126) {
        if (buf.length < 4) return;
        plen = buf.readUInt16BE(2);
        off = 4;
      }
      const maskOff = off;
      if (masked) off += 4;
      if (buf.length < off + plen) return;
      const payload = Buffer.from(buf.subarray(off, off + plen));
      if (masked) {
        for (let i = 0; i < payload.length; i++) payload[i] ^= buf[maskOff + (i % 4)];
      }
      buf = buf.subarray(off + plen);
      if (opcode === 0x8) {
        socket.end();
        return;
      }
      const prefix = opcode === 0x1 ? "CTRL:" : "STDIN:";
      socket.write(buildServerWsFrame(0x2, Buffer.concat([Buffer.from(prefix), payload])));
    }
  });
}

test("private cluster CA, recovery failover, streaming checksums and OpenAPI", async (t) => {
  const f = fx.recoveryAndSnapshots;
  const ns = "team-sdk";
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "karyon-ts-recovery-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const tls = generateClusterCertificates(dir);
  const routes = fx.openapiRequiredEndpoints as Record<string, string[]>;
  const schemas = fx.openapiRequiredSchemas as string[];
  const spec = {
    openapi: "3.1.0",
    paths: Object.fromEntries(Object.entries(routes).map(([url, methods]) =>
      [url, Object.fromEntries(methods.map((method) => [method, { responses: {} }]))])),
    components: { schemas: Object.fromEntries(schemas.map((name) => [name, { type: "object" }])) },
  };
  const node = "/v1/nodes/" + encodeURIComponent(f.escapedNodeId);
  const capsule = "/v1/capsules/" + f.capsuleId;
  const job = "/v1/jobs/" + f.retryJobId;
  const snapshotId = f.snapshotUploadResponse.snapshotId;
  const archive = "/v1/snapshots/" + snapshotId;
  const data = Buffer.from(f.sampleSnapshotUtf8);
  const receipt = { sha256: f.snapshotUploadResponse.sha256, bytes: data.length };
  assert.equal(crypto.createHash("sha256").update(data).digest("hex"), receipt.sha256);
  assert.equal(f.snapshotUploadResponse.bytes, receipt.bytes);

  const block = Buffer.alloc(64 * 1024, 0x5a);
  const blockCount = 1024;
  const digest = crypto.createHash("sha256");
  for (let i = 0; i < blockCount; i++) digest.update(block);
  const largeReceipt = { sha256: digest.digest("hex"), bytes: block.length * blockCount };
  let firstWrite!: () => void;
  const firstChunkReceived = new Promise<void>((resolve) => { firstWrite = resolve; });
  const seenPosts: Array<{ route: string; body: string; length?: string }> = [];
  const connections = new EventEmitter();
  const server = https.createServer({ key: tls.key, cert: tls.cert }, async (req, res) => {
    const route = `${req.method} ${req.url}`;
    if (route === "GET /v1/health") {
      res.once("close", () => connections.emit("probe-closed"));
      res.write("ok");
      return;
    }
    if (req.headers["x-karyon-namespace"] !== ns) {
      res.writeHead(403).end();
      return;
    }
    if (req.method === "POST") {
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(chunk as Buffer);
      seenPosts.push({ route, body: Buffer.concat(chunks).toString(), length: req.headers["content-length"] });
    }
    const json = (body: unknown) => res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify(body));
    switch (route) {
      case "GET /v1/openapi.json": json(spec); break;
      case "GET " + node + "/recovery": json(f.nodeRecovery); break;
      case "POST " + node + "/disk-loss": json(f.diskLossReceipt); break;
      case "GET " + capsule + "/recovery": json(f.capsuleRecovery); break;
      case "POST " + capsule + "/snapshots":
      case "POST /v1/snapshots/upload": json(f.snapshotUploadResponse); break;
      case "POST " + capsule + "/release": json({ capsuleId: f.capsuleId, released: true }); break;
      case "POST " + job + "/retry": json(f.retryJobResponse); break;
      case "GET " + archive:
      case "GET " + job + "/archive/snapshot":
        res.setHeader(f.snapshotChecksumHeader, receipt.sha256.toUpperCase());
        res.write(data.subarray(0, 7));
        res.end(data.subarray(7));
        break;
      case "GET /v1/snapshots/tampered":
        res.setHeader(f.snapshotChecksumHeader, receipt.sha256);
        res.end("corrupt");
        break;
      case "GET /v1/snapshots/bad-header":
        res.setHeader(f.snapshotChecksumHeader, "!".repeat(64));
        res.end(data);
        break;
      case "GET /v1/snapshots/no-header": res.end(data); break;
      case "GET /v1/snapshots/large":
        res.setHeader(f.snapshotChecksumHeader, largeReceipt.sha256);
        res.write(block);
        // Hold the rest until a chunk reaches the SDK caller's writable.
        await firstChunkReceived;
        for (let i = 1; i < blockCount && !res.destroyed; i++) {
          if (!res.write(block)) await once(res, "drain");
        }
        res.end();
        break;
      case "GET /v1/snapshots/ongoing":
        res.setHeader(f.snapshotChecksumHeader, receipt.sha256);
        res.write(data);
        break;
      case "GET " + capsule + "/events":
      case "GET " + capsule + "/events?follow=true":
        res.writeHead(200, { "Content-Type": "text/event-stream" });
        res.once("close", () => connections.emit("events-closed"));
        res.write(`id: 9\ndata: {"seq":9,"capsuleId":"${f.capsuleId}"}\n\n`);
        break;
      default: res.writeHead(404).end();
    }
  });
  server.on("upgrade", echoPtyFrames);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  const healthy = `https://127.0.0.1:${addr.port}`;
  t.after(() => new Promise<void>((resolve) => server.close(() => resolve())));

  const untrusted = new KaryonClient({ baseUrl: healthy, namespace: ns, failoverBudgetMs: 100 });
  await assert.rejects(untrusted.getOpenApi());
  await assert.rejects(untrusted.capsules.openPty(f.capsuleId));
  for (const caPath of ["ca.pem", "ca.cert.der"]) {
    const trusted = new KaryonClient({ baseUrl: healthy, namespace: ns, caCertPath: path.join(dir, caPath) });
    const doc = await trusted.getOpenApi() as typeof spec;
    for (const [url, methods] of Object.entries(routes)) {
      for (const method of methods) assert.ok(doc.paths[url][method], method + " " + url);
    }
    for (const name of schemas) assert.ok(doc.components.schemas[name], name);
    const session = await trusted.capsules.openPty(f.capsuleId);
    try {
      assert.equal((await session.read())?.toString(), "INIT:80x24");
    } finally {
      await session.close();
    }
  }

  let primaryRequests = 0;
  await withMockServer((_req, res) => { primaryRequests++; res.writeHead(503).end(); }, async (primary) => {
    const fresh = () => new KaryonClient({ baseUrls: [primary, healthy], namespace: ns, caCertPem: tls.pem, timeoutMs: 30_000 });
    async function failover<T>(operation: (client: KaryonClient) => Promise<T>): Promise<T> {
      const client = fresh();
      const before = primaryRequests;
      const value = await operation(client);
      assert.equal(primaryRequests, before + 1);
      assert.equal(client.activeBaseUrl(), healthy);
      return value;
    }
    assert.deepEqual(await failover((c) => c.nodes.getRecovery(f.escapedNodeId)), f.nodeRecovery);
    const declaration = f.diskLossDeclaration;
    assert.deepEqual(await failover((c) =>
      c.nodes.confirmDiskLoss(f.escapedNodeId, declaration.expectedEpoch, declaration.reason)), f.diskLossReceipt);
    assert.deepEqual(JSON.parse(seenPosts.at(-1)!.body), declaration);
    assert.equal(Number(seenPosts.at(-1)!.length), Buffer.byteLength(seenPosts.at(-1)!.body));
    assert.deepEqual(await failover((c) => c.capsules.getRecovery(f.capsuleId)), f.capsuleRecovery);
    assert.deepEqual(await failover((c) => c.capsules.snapshot(f.capsuleId)), f.snapshotUploadResponse);
    assert.deepEqual(await failover((c) => c.jobs.retryLost(f.retryJobId)), f.retryJobResponse);
    assert.deepEqual(JSON.parse(seenPosts.at(-1)!.body), {});
    assert.deepEqual(await failover((c) => c.jobs.retryLost(f.retryJobId, f.replacementParentId)), f.retryJobResponse);
    assert.deepEqual(JSON.parse(seenPosts.at(-1)!.body), { parentCapsuleId: f.replacementParentId });
    assert.ok((await failover((c) => c.capsules.release(f.capsuleId))).released);
    const workspace = path.join(dir, "workspace");
    fs.mkdirSync(workspace);
    fs.writeFileSync(path.join(workspace, "README"), "snapshot test");
    assert.deepEqual(await failover((c) => c.snapshots.uploadDir(workspace)), f.snapshotUploadResponse);

    for (const kind of ["snapshot", "job"]) {
      const output: Buffer[] = [];
      const dst = new Writable({ highWaterMark: 1, write(chunk, _encoding, cb) {
        output.push(Buffer.from(chunk));
        setImmediate(cb);
      } });
      assert.deepEqual(await failover((c) => kind === "job"
        ? c.jobs.downloadSnapshotToStream(f.retryJobId, dst) : c.snapshots.downloadToStream(snapshotId, dst)), receipt);
      assert.deepEqual(Buffer.concat(output), data);
      const file = path.join(dir, kind);
      assert.deepEqual(await failover((c) => kind === "job"
        ? c.jobs.downloadSnapshotToFile(f.retryJobId, file) : c.snapshots.downloadToFile(snapshotId, file)), receipt);
      assert.deepEqual(fs.readFileSync(file), data);
    }
    const failed = path.join(dir, "failed");
    for (const id of ["tampered", "no-header", "bad-header"]) {
      await assert.rejects(fresh().snapshots.downloadToFile(id, failed), SnapshotChecksumError);
      assert.equal(fs.existsSync(failed), false);
      assert.ok(!fs.readdirSync(dir).some((name) => name.endsWith(".part")));
    }
    let receivedBytes = 0;
    const sink = new Writable({ highWaterMark: 1024, write(chunk, _encoding, cb) {
      receivedBytes += chunk.length;
      firstWrite();
      setImmediate(cb);
    } });
    try {
      assert.deepEqual(await failover((c) => c.snapshots.downloadToStream("large", sink)), largeReceipt);
      assert.equal(receivedBytes, largeReceipt.bytes);
    } finally {
      firstWrite();
    }
    const controller = new AbortController();
    const aborting = new Writable({ write(_chunk, _encoding, cb) { controller.abort(); cb(); } });
    await assert.rejects(fresh().snapshots.downloadToStream("ongoing", aborting, { signal: controller.signal }),
      { name: "AbortError" });
    const [, probed] = await Promise.all([
      once(connections, "probe-closed", { signal: AbortSignal.timeout(5000) }),
      fresh().probeHealthySeed(),
    ]);
    assert.equal(probed, healthy);
    for (const live of [false, true]) {
      const capsules = fresh().capsules;
      const events = live ? capsules.streamEventsLive(f.capsuleId) : capsules.streamEvents(f.capsuleId);
      const first = await events.next();
      assert.equal(first.done, false);
      assert.equal(first.value?.seq, 9);
      await Promise.all([
        once(connections, "events-closed", { signal: AbortSignal.timeout(5000) }),
        events.return(),
      ]);
    }
    const pty = await fresh().capsules.openPty(f.capsuleId, { cols: 90, rows: 28 });
    try {
      assert.equal((await pty.read())?.toString(), "INIT:90x28");
      await pty.resize(120, 40);
      assert.equal((await pty.read())?.toString(), 'CTRL:{"type":"resize","cols":120,"rows":40}');
      await pty.write("tls echo");
      assert.equal((await pty.read())?.toString(), "STDIN:tls echo");
    } finally {
      await pty.close();
    }
  });
});

test("multi-server failover, live SSE Last-Event-ID resume, Services HMAC, and WebSocket PTY", async () => {
  let srv2LastEventId = "";
  let srv2Sig = "";
  let srv2Body = "";
  let srv2Traceparent = "";

  const srv1 = http.createServer((req, res) => {
    if (req.url === "/v1/health" || req.url?.endsWith("/fork")) {
      res.writeHead(503, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "primary stepped down" }));
      return;
    }
    if (req.url?.startsWith("/v1/capsules/cap_ha_1/events")) {
      res.writeHead(200, { "Content-Type": "text/event-stream" });
      res.write(
        `id: 1\nevent: agent\ndata: {"seq":1,"namespace":"team-ha","capsuleId":"cap_ha_1","epoch":1,"timestampMs":1000,"payload":{"type":"agent","kind":"outputText","text":"s1-1"}}\n\n`,
      );
      res.write(
        `id: 2\nevent: agent\ndata: {"seq":2,"namespace":"team-ha","capsuleId":"cap_ha_1","epoch":1,"timestampMs":2000,"payload":{"type":"agent","kind":"outputText","text":"s1-2"}}\n\n`,
      );
      // Abruptly terminate primary server mid-stream to simulate SIGKILL!
      setTimeout(() => {
        res.socket?.destroy();
        srv1.close();
      }, 20);
      return;
    }
    res.writeHead(503);
    res.end();
  });

  const srv2 = http.createServer(async (req, res) => {
    srv2Traceparent = String(req.headers["traceparent"] ?? "");
    if (req.url === "/v1/health") {
      res.writeHead(200);
      res.end("ok");
      return;
    }
    if (req.method === "POST" && req.url?.endsWith("/fork")) {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(fx.namespaceReplay.responseBody));
      return;
    }
    if (req.method === "GET" && req.url?.startsWith("/v1/capsules/cap_ha_1/events")) {
      srv2LastEventId = String(req.headers["last-event-id"] ?? "");
      res.writeHead(200, { "Content-Type": "text/event-stream" });
      res.write(
        `id: 3\nevent: agent\ndata: {"seq":3,"namespace":"team-ha","capsuleId":"cap_ha_1","epoch":1,"timestampMs":3000,"payload":{"type":"agent","kind":"outputText","text":"s2-3"}}\n\n`,
      );
      res.end(
        `id: 4\nevent: agent\ndata: {"seq":4,"namespace":"team-ha","capsuleId":"cap_ha_1","epoch":1,"timestampMs":4000,"payload":{"type":"agent","kind":"outputText","text":"s2-4"}}\n\n`,
      );
      return;
    }
    if (req.method === "POST" && req.url === "/v1/services") {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      res.writeHead(201, { "Content-Type": "application/json" });
      res.end(Buffer.concat(chunks));
      return;
    }
    if (req.method === "POST" && req.url === "/v1/services/svc-alerts/events") {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      srv2Sig = String(req.headers["x-karyon-signature"] ?? "");
      srv2Body = Buffer.concat(chunks).toString("utf8");
      res.writeHead(202, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ accepted: true }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  srv2.on("upgrade", echoPtyFrames);

  await new Promise<void>((r) => srv1.listen(0, "127.0.0.1", () => r()));
  await new Promise<void>((r) => srv2.listen(0, "127.0.0.1", () => r()));
  const a1 = srv1.address();
  const a2 = srv2.address();
  assert.ok(a1 && typeof a1 === "object" && a2 && typeof a2 === "object");
  const url1 = `http://127.0.0.1:${a1.port}`;
  const url2 = `http://127.0.0.1:${a2.port}`;

  try {
    const tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    const client = new KaryonClient({
      baseUrls: [url1, url2],
      namespace: "team-ha",
      apiKey: "kry_ha_ts",
      traceparent: tp,
    });

    // 1. Live SSE stream gets seq 1, 2 from srv1 -> srv1 dies -> seamlessly resumes on srv2 with Last-Event-ID: 2!
    const ac = new AbortController();
    const seqs: number[] = [];
    for await (const ev of client.capsules.streamEventsLive("cap_ha_1", 0, {
      signal: ac.signal,
      reconnectDelayMs: 20,
    })) {
      seqs.push(ev.seq);
      if (seqs.length >= 4) {
        ac.abort();
        break;
      }
    }
    assert.deepEqual(seqs, [1, 2, 3, 4]);
    assert.equal(srv2LastEventId, "2");
    assert.equal(client.activeBaseUrl(), url2);

    // 2. Idempotent Fork & health probe failover from closed/503 seed 1 -> seed 2.
    const c2 = new KaryonClient({
      baseUrls: [url1, url2],
      namespace: "team-ha",
      apiKey: "kry_ha_ts",
      traceparent: tp,
    });
    const forked = await c2.capsules.forkWithKey(
      fx.namespaceReplay.parentId,
      fx.namespaceReplay.idempotencyKey,
      fx.namespaceReplay.requestBody,
    );
    assert.equal(forked.childId, fx.namespaceReplay.responseBody.childId);
    assert.equal(await c2.probeHealthySeed(), url2);
    assert.equal(srv2Traceparent, tp);

    // 3. Services CRUD + HMAC-SHA256 webhook signature.
    const svc = await c2.services.create({ workloadId: "svc-alerts" });
    assert.equal(svc.workloadId, "svc-alerts");
    const secret = "whsec-contract-test";
    const wh = await c2.services.ingestWebhook("svc-alerts", secret, "evt-ts-1", { ok: true });
    assert.equal(wh.accepted, true);
    const expectedSig = `sha256=${crypto.createHmac("sha256", secret).update(srv2Body, "utf8").digest("hex")}`;
    assert.equal(srv2Sig, expectedSig);

    // 4. Zero-dep RFC 6455 WebSocket PTY with failover + resize + stdin/stdout.
    const ptyClient = new KaryonClient({
      baseUrls: [url1, url2],
      namespace: "team-ha",
      apiKey: "kry_ha_ts",
    });
    const pty = await ptyClient.capsules.openPty("cap_ha_1", {
      command: ["/bin/sh"],
      cols: 100,
      rows: 30,
    });
    try {
      const init = await pty.read();
      assert.equal(init?.toString("utf8"), "INIT:100x30");
      await pty.resize(132, 42);
      const ctrl = await pty.read();
      assert.ok(ctrl?.toString("utf8").includes('"cols":132'));
      await pty.write("ts-pty-ok");
      const echoed = await pty.read();
      assert.equal(echoed?.toString("utf8"), "STDIN:ts-pty-ok");
    } finally {
      await pty.close();
    }
  } finally {
    await new Promise<void>((r) => srv2.close(() => r()));
    srv1.close();
  }
});
