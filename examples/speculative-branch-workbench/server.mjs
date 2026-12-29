import { once } from "node:events";
import { readFile } from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import { pipeline } from "node:stream/promises";
import { pathToFileURL } from "node:url";
import { KaryonApiError, KaryonClient } from "../../sdks/typescript/src/index.ts";
import { attachPty } from "./pty.mjs";

const host = "127.0.0.1";
const validId = /^[A-Za-z0-9_-]{1,256}$/;

// Explicit projection keeps future SDK fields out of the browser.
export function buildTree(records, previews = new Map()) {
  const nodes = new Map();
  for (const row of records) {
    const { capsuleId, namespace, lifecycle, parentId = null, branchLabel = null,
      budgetPoolId = null, createdAtMs = null } = row;
    const preview = previews.get(capsuleId);
    nodes.set(capsuleId, {
      capsuleId, namespace, lifecycle, parentId, branchLabel, budgetPoolId, createdAtMs,
      previewUrl: preview?.url ?? null, remotePort: preview?.remotePort ?? null, children: [],
    });
  }
  const roots = [];
  for (const node of nodes.values()) {
    // A parent can have left the visible set while a child is still live.
    (nodes.get(node.parentId)?.children ?? roots).push(node);
  }
  return roots;
}

class RequestError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function check(ok, message, status = 400) {
  if (!ok) throw new RequestError(status, message);
}

function json(res, status, body) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(body));
}

async function readJson(req) {
  check(req.headers["content-type"]?.split(";")[0].trim().toLowerCase() === "application/json",
    "Expected application/json", 415);
  const chunks = [];
  let size = 0;
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    size += chunk.length;
    check(size <= 8192, "Request exceeds 8192 bytes", 413);
    chunks.push(chunk);
  }
  let value;
  try {
    value = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new RequestError(400, "Invalid JSON");
  }
  check(value && typeof value === "object" && !Array.isArray(value), "Expected a JSON object");
  return value;
}

function fork(capsules, { parentId, count, timeoutMs = 30000, label = null, idempotencyKey }) {
  check(typeof parentId === "string" && validId.test(parentId), "Invalid parentId");
  check(typeof idempotencyKey === "string" && /^[!-~]{1,128}$/.test(idempotencyKey),
    "Provide a stable idempotencyKey (1–128 visible ASCII characters)");
  check(Number.isInteger(count) && count >= 1 && count <= 64, "Expected count between 1 and 64");
  check(Number.isInteger(timeoutMs) && timeoutMs >= 1 && timeoutMs <= 120000,
    "Expected timeoutMs between 1 and 120000");
  check(label === null || (typeof label === "string" && !/\p{Cc}/u.test(label) &&
    label.trim() && [...label.trim()].length <= 128), "Invalid label (1–128 printable characters)");
  return capsules.forkManyWithKey(parentId, idempotencyKey, { parentId, count, timeoutMs, label });
}

async function events(capsules, id, req, res, signal) {
  const cursor = Number(req.headers["last-event-id"] ?? 0);
  check(Number.isSafeInteger(cursor) && cursor >= 0, "Invalid Last-Event-ID");
  res.writeHead(200, { "Content-Type": "text/event-stream", "X-Accel-Buffering": "no" });
  res.flushHeaders();
  try {
    for await (const event of capsules.streamEventsLive(id, cursor, { signal })) {
      const seq = Number.isSafeInteger(event.seq) ? `id: ${event.seq}\n` : "";
      if (!res.write(`${seq}data: ${JSON.stringify(event)}\n\n`)) await once(res, "drain", { signal });
    }
  } catch (error) {
    if (!signal.aborted) {
      res.write(`event: upstreamError\ndata: ${JSON.stringify({ error: error.message })}\n\n`);
    }
  } finally {
    res.end();
  }
}

// A browser may open multiple keep-alive sockets. Each needs its own upstream
// tunnel, and no TCP bytes may be replayed on a replacement tunnel.
async function forward(capsules, id, port, socket) {
  const controller = new AbortController();
  socket.once("close", () => controller.abort());
  socket.setTimeout(120000, () => socket.destroy());
  const tunnel = await capsules.openPortForward(id, port, { signal: controller.signal });
  try {
    await Promise.race([
      (async () => {
        for await (const chunk of socket) await tunnel.write(chunk);
      })(),
      (async () => {
        for await (const chunk of tunnel) {
          if (!socket.write(chunk)) await once(socket, "drain", { signal: controller.signal });
        }
      })(),
    ]);
  } finally {
    socket.destroySoon();
    await tunnel.close();
  }
}

function listen(server, port) {
  server.listen(port, host);
  return once(server, "listening").then(() => `http://${host}:${server.address().port}`);
}

// http.Server.closeAllConnections() excludes WebSocket upgrades.
function trackSockets(server) {
  const sockets = new Set();
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.on("error", () => socket.destroy());
    socket.once("close", () => sockets.delete(socket));
  });
  return () => new Promise((resolve) => {
    server.close(resolve);
    for (const socket of sockets) socket.destroy();
  });
}

export async function startWorkbench(client, port = 0) {
  const { capsules } = client;
  const previews = new Map();
  const server = http.createServer();
  const stop = trackSockets(server);
  const url = await listen(server, port);

  async function openPreview(id, remotePort) {
    check(Number.isInteger(remotePort) && remotePort > 0 && remotePort <= 65535,
      "Expected remotePort between 1 and 65535");
    check(server.listening, "Server shutting down", 503);
    const current = previews.get(id);
    if (current) {
      check(current.remotePort === remotePort, "Stop the existing preview before changing ports", 409);
      return current.ready;
    }
    const listener = net.createServer((socket) => {
      forward(capsules, id, remotePort, socket).catch(() => socket.destroy());
    });
    const preview = { remotePort, stop: trackSockets(listener), ready: listen(listener, 0) };
    // Reserve the slot synchronously so concurrent POSTs share one listener.
    previews.set(id, preview);
    try {
      preview.url = await preview.ready;
      return preview.url;
    } catch (error) {
      if (previews.get(id) === preview) previews.delete(id);
      throw error;
    }
  }

  async function stopPreview(id) {
    const preview = previews.get(id);
    if (!preview) return;
    previews.delete(id);
    await preview.ready.catch(() => {});
    await preview.stop();
  }

  // The preview page is a separate origin, even though it is on loopback.
  // Reject browser requests from other origins and unexpected Host headers.
  function local(req) {
    const { host, origin, "sec-fetch-site": site } = req.headers;
    return `http://${host}` === url && (origin === undefined || origin === url) &&
      (!site || site === "same-origin" || site === "none");
  }

  async function handle(req, res) {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
    check(local(req), "Only local same-origin access is allowed", 403);
    const path = req.url;
    if (req.method === "GET" && path === "/") {
      res.setHeader("Content-Type", "text/html; charset=utf-8");
      res.setHeader("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; " +
        `style-src 'unsafe-inline'; connect-src 'self' ${url.replace("http:", "ws:")}; ` +
        "base-uri 'none'; frame-ancestors 'none'; form-action 'none'");
      res.end(await readFile(new URL("./public/index.html", import.meta.url)));
      return;
    }
    if (req.method === "GET" && path === "/api/tree") {
      return json(res, 200, buildTree(await capsules.list(), previews));
    }
    if (req.method === "POST" && path === "/api/fork-many") {
      return json(res, 200, await fork(capsules, await readJson(req)));
    }
    const match = /^\/api\/capsules\/([^/]+)\/(preview|events|archive)$/.exec(path);
    check(match, "Unknown route", 404);
    const [, id, action] = match;
    check(validId.test(id), "Invalid capsule ID");
    const controller = new AbortController();
    res.once("close", () => controller.abort());
    switch (`${req.method} ${action}`) {
      case "GET events":
        return events(capsules, id, req, res, controller.signal);
      case "GET archive": {
        // Control exposes the live capsule archive separately from job snapshots.
        const { signal } = controller;
        const archive = await client.request("GET", `/v1/capsules/${id}/archive`, { signal });
        res.writeHead(200, {
          "Content-Type": "application/gzip",
          "Content-Disposition": `attachment; filename="${id}.tar.gz"`,
        });
        return pipeline(archive.body, res, { signal });
      }
      case "POST preview": {
        const { remotePort } = await readJson(req);
        return json(res, 200, { previewUrl: await openPreview(id, remotePort) });
      }
      case "DELETE preview":
        await stopPreview(id);
        res.writeHead(204).end();
        return;
      default:
        throw new RequestError(405, "Method not allowed");
    }
  }

  server.on("request", (req, res) => {
    handle(req, res).catch((error) => {
      if (res.headersSent || res.destroyed) return res.destroy();
      const status = error instanceof KaryonApiError || error instanceof RequestError ? error.status : 502;
      if (!req.complete) res.setHeader("Connection", "close");
      json(res, status, { error: error.message });
    });
  });
  server.on("upgrade", (req, socket, head) => {
    const match = /^\/api\/capsules\/([^/]+)\/pty$/.exec(req.url);
    if (!local(req) || req.headers.origin !== url || !match || !validId.test(match[1])) {
      socket.end("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
      return;
    }
    attachPty(capsules, match[1], req, socket, head).catch(() => socket.destroy());
  });

  return {
    url,
    close: () => Promise.all([stop(), ...Array.from(previews.keys(), stopPreview)]),
  };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const env = process.env;
  const app = await startWorkbench(new KaryonClient({
    baseUrls: (env.KARYON_URLS ?? "http://127.0.0.1:7788").split(","),
    namespace: env.KARYON_NAMESPACE ?? "default",
    apiKey: env.KARYON_API_KEY,
    caCertPath: env.KARYON_CA_CERT,
    timeoutMs: 125000,
  }), Number(env.WORKBENCH_PORT ?? 8787));
  console.log(`Workbench ${app.url}`);
  const shutdown = async () => {
    await app.close();
    process.exit(0);
  };
  process.once("SIGTERM", shutdown);
  process.once("SIGINT", shutdown);
}
