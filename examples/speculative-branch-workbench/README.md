# Speculative branch workbench

Fork a ready Karyon Capsule into independent workspaces, compare their HTTP previews side by side, and download the winner. The [Node server](server.mjs) uses the checked-in [TypeScript SDK](../../sdks/typescript/src/index.ts) for Control requests. The [browser UI](public/index.html) talks only to the workbench. No npm install, bundler, or CDN is needed.

Run the workbench as an ordinary user on the machine running your browser. It binds to IPv4 loopback and serves one trusted operator. **Local processes can use the workbench with your Karyon permissions.** Use a dedicated namespace key, avoid shared hosts, and keep the listener off public networks. Open only trusted previews in your browser. Each preview serves the actual branch application on a separate loopback port.

## Connect to Control

Run these commands from the repository root. Use Node 22.18+ with built-in TypeScript support. On Node 22.6–22.17, pass `--experimental-strip-types` immediately after `node`. The browser should support WebSocket, EventSource, and CSS `light-dark()`.

For a fresh local deployment, follow the [Linux build prerequisites](../../README.md). Use root on native ext4 or XFS for Karyon. Port forwarding requires an isolated Capsule with its own network namespace. Set a private, nonempty `KARYON_API_KEY` in the two terminals through your secret manager. The local bootstrap command below grants that key admin privileges, so use it only in an isolated development environment.

```bash
# Terminal 1, for a new single-host deployment
: "${KARYON_API_KEY:?Set the local bootstrap key first}"
sudo --preserve-env=KARYON_API_KEY ./target/release/karyon up \
  --listen 127.0.0.1:7788 --state-dir /var/lib/karyon-workbench
```

```bash
# Terminal 2, or connect to an existing karyon up with its own API key
export KARYON_URLS=http://127.0.0.1:7788
export KARYON_NAMESPACE=default
node examples/speculative-branch-workbench/server.mjs
```

For a three-server HA deployment, use the Control HTTPS addresses, a CA file in PEM or DER format, and an exported `KARYON_API_KEY` for the target namespace. Replace the example addresses with names or IPs in your servers’ certificates.

```bash
export KARYON_URLS=https://10.0.1.11:7788,https://10.0.1.12:7788,https://10.0.1.13:7788
export KARYON_NAMESPACE=review
export KARYON_CA_CERT=/etc/karyon/tls/ca.cert.der
node examples/speculative-branch-workbench/server.mjs
```

Open the printed URL, normally `http://127.0.0.1:8787`. Set `WORKBENCH_PORT=0` to choose a free port. Use the exact host in the printed URL. The server checks the Host and browser origin. The SDK can retry eligible requests on another seed and resume events with `Last-Event-ID`. If an established preview or shell connection drops, reload the preview or reattach the shell.

## Compare two branches

1. Select a ready parent from the tree. If the namespace is empty, acquire one in another terminal using the same exported variables. This example assumes the Node can pull or has cached a Python image with `/bin/sh`. Use an equivalent approved image if needed. The command prints only the Capsule ID.

   ```bash
   node --input-type=module <<'JS'
   import { KaryonClient } from './sdks/typescript/src/index.ts';
   const { KARYON_URLS, KARYON_NAMESPACE: namespace, KARYON_API_KEY, KARYON_CA_CERT } = process.env;
   const client = new KaryonClient({
     baseUrls: KARYON_URLS.split(','), namespace,
     apiKey: KARYON_API_KEY, caCertPath: KARYON_CA_CERT, timeoutMs: 120000,
   });
   const { record } = await client.capsules.spawn({ namespace, image: 'python:3.12-alpine' }, crypto.randomUUID());
   console.log(record.capsuleId);
   JS
   ```

2. Click **Refresh**, select the parent, and make sure it has no active work or attached shell. In **Fork N Branches**, choose count `2` and prefix `preview`, then click **Fork**. Control seals the parent once and assigns each child a `branchLabel` of `preview-0` or `preview-1`. The children share the parent's budget pool. Use **Refresh** to check readiness. The event log follows the selected Capsule and shows up to 250 recent events.

3. Select **preview-0**, click **Attach shell**, and send this line. It writes the marker in the default workspace and keeps a guest HTTP server running in the foreground.

   ```sh
   cd /workspace && mkdir -p site && echo 'branch zero' > site/index.html && python3 -m http.server 8080 --bind 127.0.0.1 --directory site
   ```

4. Click **Start preview** for guest port `8080`, then follow the generated URL. Check that it serves `branch zero`. A preview URL identifies a listener. The SDK opens a fresh port-forward tunnel on each browser TCP connection, so the first HTTP request checks that the guest is listening.

5. Keep that workbench tab open. In a **second workbench tab**, select **preview-1** and repeat with `branch one`. Both guests can listen on `8080` and get different local URLs. Changing branches disconnects the current shell. Karyon supports one PTY per Capsule, so a new attachment to the same Capsule replaces the previous one.

6. Compare the two preview tabs. In each workbench tab, click **Stop preview**, send **Ctrl+C** to the foreground process, and disconnect. Select the winner and click **Export archive** while the Capsule is still live. The browser downloads its workspace as `<capsule-id>.tar.gz`. Check the contents with `tar -tzf` before extracting. Export does not merge changes or release Capsules.

The browser shell sends UTF-8 input lines to an 80×24 WebSocket PTY and renders plain text. For full-screen programs, **Copy CLI command** gives a command such as `karyon exec -it cap_example -- /bin/sh`. Configure the CLI separately with `KARYON_API_URL` (one Control endpoint) and `KARYON_API_KEY`. The current interactive CLI does not read the workbench's `KARYON_CA_CERT`. Use the browser shell for a private-CA cluster unless the CLI can already validate its certificate.

## API and cleanup

All paths below are relative to the printed workbench URL. Send POST bodies as `application/json`.

| Request | Result |
| --- | --- |
| `GET /api/tree` | Nested Capsule records with `children`, parent, label, lifecycle, budget pool, creation time, and active preview details. |
| `POST /api/fork-many` | Submit `{"parentId":"cap_example","count":2,"label":"preview","timeoutMs":30000,"idempotencyKey":"review-001"}` for a batch of 1–64. Inspect each child's `ready` flag. |
| `GET /api/capsules/:id/events` | Server-sent events with sequence IDs. Use `Last-Event-ID` to resume. |
| `POST /api/capsules/:id/preview` | Send `{"remotePort":8080}` to get a loopback `previewUrl`. Stop the old listener before changing ports. |
| `DELETE /api/capsules/:id/preview` | Close the listener and active connections. |
| `GET /api/capsules/:id/pty` | Same-origin WebSocket upgrade for raw input and binary output. |
| `GET /api/capsules/:id/archive` | Stream the selected workspace as a gzip-compressed tar archive. |

Use a fresh idempotency key for each intentional batch. If the response is lost, retry with **the same key and parameters**. The UI keeps the last failed request key in memory for an unchanged retry. Check the tree before submitting again after a page reload.

Closing a tab disconnects its event stream and shell. Preview listeners remain available across tabs until stopped. Press Ctrl+C in the server terminal to close all remaining listeners. Release disposable Capsules through `client.capsules.release(id)` or Control's `POST /v1/capsules/{id}/release` after saving the winner.

## Checks

Run the Node tests without a cluster. For the [live smoke test](smoke.sh), the checkout, release binary, and `/var/tmp` must be on native Linux ext4 or XFS. Use a trusted PATH, root containment, Node 22.18+, `/usr/bin/python3` (3.11+ with its standard library), `ldd` and `findmnt`. The smoke test uses the [shared runtime harness](../aiops-incident-responder/smoke_runtime.sh) and [offline image fixture](../aiops-incident-responder/smoke_runtime.py).

The [probe](smoke.mjs) checks both HTTP markers, runs a shell command over the winning PTY and inspects both files in the downloaded archive. It times 50 HTTP GETs inside the winning Capsule and 50 through its proxy using the same Python client and a new connection per request. The difference between the two p95 values must be at most 15 ms. The temporary archive is removed on exit.

```bash
node --test examples/speculative-branch-workbench/test/workbench.test.ts
sudo env PATH="$PATH" bash examples/speculative-branch-workbench/smoke.sh --binary /absolute/path/to/release/karyon
```
