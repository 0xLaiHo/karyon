// Live Linux probe. The shell harness owns the cluster, server and temporary files.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createWriteStream } from "node:fs";
import { pipeline } from "node:stream/promises";
import { KaryonClient } from "../../sdks/typescript/src/index.ts";

const [, , base, archivePath] = process.argv;
const { capsules } = new KaryonClient({
  baseUrl: process.env.KARYON_URL, namespace: "default", apiKey: process.env.KARYON_API_KEY,
});
const previews = new Map();
const sessions = new Set();

async function api(path, json, method = json ? "POST" : "GET") {
  const res = await fetch(base + "/api/" + path, {
    method, signal: AbortSignal.timeout(60000),
    headers: json ? { "Content-Type": "application/json" } : {},
    body: JSON.stringify(json),
  });
  if (!res.ok) throw new Error(`${path} HTTP ${res.status}: ${await res.text()}`);
  return res;
}

async function command(id, command, marker) {
  const pty = await capsules.openPty(id, { command });
  sessions.add(pty);
  const timer = setTimeout(() => pty.close(), 15000);
  let output = "";
  try {
    for await (const chunk of pty) {
      output += chunk.toString();
      if (output.includes(marker)) return pty;
    }
    throw new Error(`PTY did not print ${marker}: ${output}`);
  } finally {
    clearTimeout(timer);
  }
}

const python = ["/usr/bin/python3", "-ISBu", "-c"];
const serve = `
import http.server, os, sys
os.chdir("/workspace")
with open("index.html", "w") as f:
    f.write(sys.argv[1])
class Handler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args): pass
with http.server.HTTPServer(("127.0.0.1", 8080), Handler) as server:
    print("serving", sys.argv[1])
    server.serve_forever()
`;

// Both sides use identical HTTP clients, payload checks and nearest-rank p95.
// The direct probe runs *inside* the winning Capsule's network namespace.
const measure = `
import http.client, sys, time
samples = []
for _ in range(50):
    connection = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=5)
    start = time.perf_counter()
    connection.request("GET", "/")
    response = connection.getresponse()
    data = response.read()
    samples.append((time.perf_counter() - start) * 1000)
    if response.status != 200 or data != b"preview-0":
        raise ValueError((response.status, data))
    connection.close()
print(sorted(samples)[47])
`;

async function run() {
  const parent = await capsules.spawn({ namespace: "default", image: "local/pr07:1" }, "pr07-parent");
  const parentId = parent.record.capsuleId;
  const outcome = await (await api("fork-many", {
    parentId, count: 2, label: "preview", timeoutMs: 30000, idempotencyKey: "pr07-preview",
  })).json();
  assert.equal(outcome.children.length, 2);
  const tree = await (await api("tree")).json();
  assert.equal(tree.length, 1);
  assert.equal(tree[0].capsuleId, parentId);
  const children = tree[0].children.sort((a, b) => a.branchLabel.localeCompare(b.branchLabel));
  assert.equal(children.length, 2);
  for (const [index, child] of children.entries()) {
    const { capsuleId: id, branchLabel: label } = child;
    assert.equal(child.parentId, parentId);
    assert.equal(label, "preview-" + index);
    assert.equal(id, outcome.children[index].childId);
    assert.equal(child.lifecycle, "ready");
    assert.deepEqual(child.children, []);
    await command(id, [...python, serve, label], "serving " + label);
    const path = "capsules/" + id + "/preview";
    const { previewUrl } = await (await api(path, { remotePort: 8080 })).json();
    previews.set(path, previewUrl);
    const response = await fetch(previewUrl, { signal: AbortSignal.timeout(5000) });
    assert.equal(response.status, 200);
    assert.equal(await response.text(), label);
    console.log(`${parentId} -> ${id} (${label}) verified at ${previewUrl}`);
  }
  assert.equal(new Set(previews.values()).size, 2);

  const winner = children[0].capsuleId;
  const result = await capsules.exec(winner, [...python, measure, "8080"]);
  assert.equal(result.exitCode, 0, result.stderr);
  const direct = Number.parseFloat(result.stdout);
  const port = new URL(previews.values().next().value).port;
  const proxy = Number.parseFloat(execFileSync(python[0], [...python.slice(1), measure, port],
    { encoding: "utf8", timeout: 30000 }));
  console.log(`requests=50 direct_p95_ms=${direct.toFixed(2)} proxied_p95_ms=${proxy.toFixed(2)} overhead_p95_ms=${(proxy - direct).toFixed(2)}`);

  // A Capsule owns one PTY. Finish its server session before attaching a shell.
  for (const pty of sessions) await pty.close();
  const shell = await command(winner, ["/bin/sh", "-c",
    "cd /workspace && echo reviewed > review.txt && cat review.txt"], "reviewed");
  await shell.close();
  const download = await api("capsules/" + winner + "/archive");
  await pipeline(download.body, createWriteStream(archivePath));
  execFileSync(python[0], [...python.slice(1), `
import sys, tarfile
with tarfile.open(sys.argv[1], "r:gz") as archive:
    files = {e.name.removeprefix("./"): archive.extractfile(e).read() for e in archive if e.isfile()}
    assert files["index.html"] == b"preview-0" and files["review.txt"] == b"reviewed\\n", files.keys()
`, archivePath]);
  console.log("Winner PTY command and workspace archive verified");
  assert.ok(direct > 0 && proxy > 0 && proxy - direct <= 15, "preview p95 overhead exceeded 15 ms");
}

try {
  await run();
} finally {
  for (const pty of sessions) await pty.close();
  for (const [path, url] of previews) {
    await api(path, undefined, "DELETE");
    await assert.rejects(fetch(url, { signal: AbortSignal.timeout(2000) }),
      (error) => error.cause?.code === "ECONNREFUSED");
  }
}
