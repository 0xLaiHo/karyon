# Air-gapped Karyon for three departments

Run three OpenRaft voters and one or more execution Nodes inside the enclave.
A department uses its own bearer token to access its namespace and budget pool.
Each Node holds the upstream credentials for the namespaces it serves. The
Broker talks to the internal model gateway and the Hub talks to GitLab or Gitea.
Keep the CA signing key on an offline signing station.

## Prepare the release

Use x86-64 Linux with glibc 2.31 or newer. On execution Nodes use Linux 6.8+
as root, native ext4 or XFS, cgroup v2, namespaces, seccomp, eBPF and OverlayFS.
Use a dedicated state disk, internal time sync and DNS. Provision Bash and
Python 3.10+ on the operator host. The helpers use the standard library.

Build and check the portable executable on a connected build host with Rust,
Zig and cargo-zigbuild, from the repository root.

```bash
bash scripts/build_portable_linux.sh --mode glibc --glibc-version 2.31
bash scripts/build_portable_linux.sh --mode glibc --glibc-version 2.31 --verify-only dist/karyon-linux-amd64
```

Transfer `dist/`, `deploy/`, `examples/`, approved Docker save archives and
any required driver binaries, rules and dashboards on approved media. Verify
the release manifest against an independently trusted record, including the
archives and driver hashes. Run `(cd dist && sha256sum -c SHA256SUMS)`, then
`install -m 0755 dist/karyon-linux-amd64 /usr/local/bin/karyon` on each host.
The following commands assume the release root as the working directory and
`example=examples/airgapped-multi-team`.

Allow TCP 7790 only among voters, 7789 from Nodes to voters, and HTTPS 7788
among voters and from approved clients and monitoring. Restrict Node host
egress to required internal services, including HTTPS to the gateway and Git.
Block Internet access independently of the route configuration.

## Issue identities offline

Use dedicated output directories for each voter and Node. Change the sample
addresses consistently in certificates, both env files and the client URL.

```bash
umask 077
pki=/secure/karyon-pki
karyon cert init-ca --out-dir "$pki/ca"
for id in 1 2 3; do
    ip="10.20.0.1$id"
    karyon cert issue-server --ca-dir "$pki/ca" --out-dir "$pki/v$id" --ip "$ip"
    karyon cert issue-raft-peer --ca-dir "$pki/ca" --out-dir "$pki/v$id" --ip "$ip" --raft-id "$id"
done
karyon cert issue-node --ca-dir "$pki/ca" --out-dir "$pki/worker-01" --node-id worker-01
```

The issuers include `ca.cert.der` in each leaf directory. Record expiration
dates. Generate a single 32-byte random Capsule signing seed for the cluster
on the signing station. For a fresh deployment only, run the following once.

```bash
python3 -c 'import secrets,sys; sys.stdout.buffer.write(secrets.token_bytes(32))' >"$pki/signer"
for id in 1 2 3; do
    install -m 0600 "$pki/signer" "$pki/v$id/capsule-token.ed25519.key"
done
```

Deliver only the corresponding leaf directory contents to each host, under
`/var/lib/karyon/server/tls` or `/var/lib/karyon/node/tls` (directories 0700,
keys 0600). Keep the CA private key offline. Each voter publishes the same
`capsule-token.ed25519.pub` on startup. Verify those files agree, then copy
only that public key into each Node TLS directory. Nodes require no voter
private keys. Preserve the signing seed across upgrades.

## Start Control

Install the [server unit](../../deploy/systemd/karyon-server.service) and
[server environment](systemd/karyon-server-airgapped.env.example) on each voter.

```bash
example=examples/airgapped-multi-team
install -d -m 0700 /etc/karyon /var/lib/karyon/server
install -m 0644 deploy/systemd/karyon-server.service /etc/systemd/system/
install -m 0600 "$example/systemd/karyon-server-airgapped.env.example" /etc/karyon/server.env
```

Set `KARYON_RAFT_ID` to the local ID, keeping the full peer map identical.
Use your secret manager to append the same high-entropy `KARYON_API_KEY` to
each private server env file. Never put it into the Node env or a workload.
The server reads the three admission variables as `--max-inflight-requests`,
`--tenant-rate-limit-rps` and `--tenant-rate-limit-burst`. These limits apply
per gateway. The rate bucket is per bearer key.

Run `systemctl daemon-reload && systemctl enable --now karyon-server` on
voters 2, 3, then 1. With the example settings an uninitialized voter 1
bootstraps automatically. Keep `--bootstrap` out of persistent unit arguments.
Check HTTPS `/readyz` on all voters for a common leader and cluster ID. On
the operator host, set up a root-only `/etc/karyon/operator.env` with a
shell-safe admin key assignment, `KARYON_API_URL=https://10.20.0.11:7788`
and `KARYON_CA_CERT=/etc/karyon/ca.cert.der`. Copy the cluster CA certificate
to that path. Set permissions to 0600 on the env file.

```bash
set -a
. /etc/karyon/operator.env
set +a
karyon cluster member list --api-url "$KARYON_API_URL" --ca-cert "$KARYON_CA_CERT"
```

Confirm three voters. During maintenance restart one at a time and wait for
readiness and quorum before touching the next host.

## Prepare each execution Node

Install the [Node unit](../../deploy/systemd/karyon-node.service) and
[Node environment](systemd/karyon-node-airgapped.env.example). Match the Node
ID to its certificate. Preload every image before accepting work. Use one
image per archive with the intended tag in its Docker manifest `RepoTags`.
The CLI prints `--image-ref` in its receipt. The cache uses the archive tags
and manifest digest. Record that digest for subsequent verification.

```bash
example=examples/airgapped-multi-team
state=/var/lib/karyon/node
install -d -m 0700 /etc/karyon "$state"
install -m 0644 deploy/systemd/karyon-node.service /etc/systemd/system/
install -m 0600 "$example/systemd/karyon-node-airgapped.env.example" /etc/karyon/node.env
karyon image load /media/release/build.tar --image-ref corp/build:1 --state-dir "$state"
install -m 0600 "$example/config/broker-routes.example.json" "$state/broker-routes.json"
install -m 0600 "$example/config/git-remotes.example.json" "$state/git-remotes.json"
install -m 0644 /media/release/git-ca.pem /etc/karyon/git-ca.pem
```

* The [Broker overlay](config/broker-routes.example.json) replaces both
  providers and binds all five built-in paths. The gateway must serve the
  Anthropic messages API with `x-api-key` and the OpenAI-compatible routes
  with bearer auth. Route supported models to internal vLLM and preserve
  usage accounting. Remove competing upstream and inline JSON overrides.
  **Check gateway trust before deployment.** This build uses bundled WebPKI
  roots for the Broker and has no route-specific CA option. The example
  `llm-gw.corp.internal` is a placeholder. For a private CA, front the gateway
  with a TLS endpoint on an organization-owned domain using internal DNS
  and a chain trusted by the binary. Update both provider URLs. The Control
  CA variable only affects Control clients.
* The [Git remote](config/git-remotes.example.json) explicitly permits a
  private network target and supplies its own corporate CA file. Adjust
  URL, username and object format for the actual repository. Restrict
  capability grants to required refs and operations.
* Import namespace-specific Vault values on each eligible Node. Each private
  JSON file below is an array of objects with `credentialId`, `provider`
  and `secret`. Populate `corp-anthropic`, `corp-openai` and `corp-git`
  from your secret manager on a protected tmpfs. Revoke access to the
  staging files after import. Keep the Node Vault and key in protected backups.

```bash
for ns in finops core-eng secops; do
    karyon auth import "/run/karyon-import/$ns.json" --namespace "$ns" --state-dir "$state"
done
systemctl daemon-reload
systemctl enable --now karyon-node
journalctl -u karyon-node -n 50 --no-pager
```

Confirm each Node connects by mTLS. Run an approved small workload per
namespace to check local image resolution, gateway TLS and metering before
enabling production traffic.

## Provision departments

On the operator host install the helper directory under a root-owned path.
Review the [department spec](config/departments.example.json). The sample caps
are 100, 500 and 250 USD expressed in micro-USD. Use unique pool IDs cluster-wide.

```bash
install -d -m 0700 /opt/karyon-ops
cp -R examples/airgapped-multi-team/. /opt/karyon-ops/
cd /opt/karyon-ops
bash provision_departments.sh --config config/departments.example.json --output-dir /var/lib/karyon-ops/tokens
```

Use the same operator and private output directory on every run. On a live
cluster, issuance uses the replicated `POST /v1/tokens`. Each run checks
namespace and label via `GET /v1/tokens`, invokes `karyon budget create`
and checks each balance and cap with `karyon budget get` under the scoped
token. Re-running preserves existing keys and spend. If a local receipt is
missing, empty, revoked or inconsistent, reconcile the server key inventory
before retrying. Deliver only the corresponding token to each department
via its own secret store. Reference the desired pool explicitly in workloads.
A provisioned pool does not automatically cap every job in the namespace.

For a **fresh single-host** installation only, prepare tokens before first
boot with `bash provision_departments.sh --offline-state-dir /var/lib/karyon/server --output-dir /var/lib/karyon-ops/tokens`.
This calls `karyon token create`, which locks local Control state and writes
local SQLite. It cannot provision a running cluster. After startup rerun
without `--offline-state-dir` to verify the keys and create the pools.
Offline issuance leaves no token creation event in the replicated audit
chain. Use live issuance when audit policy requires that evidence.

## Observe and verify daily

Scrape each voter directly over HTTPS on port 7788 at `/metrics` with the
cluster CA converted to PEM. Use one Control job per cluster and a separate
Node job through a local collector at `http://127.0.0.1:9101/metrics`.
Load the [Prometheus rules](../../deploy/observability/prometheus-alerts.yml)
and import the [Grafana dashboard](../../deploy/observability/grafana-dashboard.json)
with the internal Prometheus source. Route leader loss, storage pressure,
admission rejections and unexpected egress drops to on-call. Check scrape
health before diagnosing loss of quorum.

Run once manually, then install this entry in the operator's crontab and
route failures and missing daily receipts to the internal monitoring service.

```cron
PATH=/usr/local/bin:/usr/bin:/bin
15 2 * * * set -a && . /etc/karyon/operator.env && set +a && /bin/bash /opt/karyon-ops/audit_verify_cron.sh --output-dir /var/lib/karyon-ops/audit
```

The helper runs `karyon audit verify --api-url "$KARYON_API_URL"`, exports
the verified prefix with its archive checkpoint and recomputes the SHA-256
chain offline using `karyon audit verify --file`. It publishes the JSON only
when both counts and head hashes agree. Save each `VERIFIED` receipt and
export on independent immutable storage. Compare checkpoints with prior
trusted records to detect rollback. Investigate nonzero exits, sequence gaps
or a changed checkpoint before accepting a new baseline.

## Local verification

From the repository root, run the following against a release binary.

```bash
python3 -B -m unittest examples/airgapped-multi-team/test_blueprint.py
bash examples/airgapped-multi-team/smoke.sh --binary target/release/karyon
```

The smoke uses the [shared Linux harness](../cve-remediation-factory/smoke_common.sh)
and a disposable TLS voter. It provisions twice, checks isolation in both
directions and rejects a modified audit export. It measures 50 successful B
reads at baseline and 50 more alongside 1,000 A reads in 50 synchronized
bursts. It requires 429s for A, 100% 200s for B and a B p95 ratio at most 2.5.
Review the printed ratio against a tighter 2x operating target. This local
probe excludes HA failover, real corporate TLS and workload execution.
