# Karyon

[中文说明](README.zh-CN.md)

Karyon is a Linux-native execution platform for AI agents and multi-agent workloads. It combines millisecond Copy-on-Write (`CoW`) **Capsule** branching (`Fork` and `ForkMany`), zero-secret host governance (`Broker`, `Hub`, `Capability Grant`, and `Budget Pool`), an embedded `OpenRaft` control plane, daemonless `internal-shim` hot upgrades, and official HA SDKs in Rust, Go, TypeScript, and Python.

## Requirements

- Linux `x86_64` kernel `>= 6.7` for production containment (`>= 6.8` recommended for OverlayFS `lowerdir+` beyond the 4,096-byte legacy `mount(2)` option limit).
- Native Linux filesystem (`ext4` or `xfs`) with root privileges on execution Nodes for namespaces, `cgroup v2`, `seccomp`, eBPF policy, and `OverlayFsBackend` or `DmThinBackend`.
- Rust `1.85+` (edition 2024) to build from source.

## Architecture

- **Single binary (`karyon`).** One Rust executable ships `karyon up` (single-host dev), `karyon server` (embedded 3-to-5 node `OpenRaft` HA control plane), `karyon node` (Linux execution Node), `karyon internal-shim` (detached `setsid` per-Capsule supervisor), offline DR and certificate tooling (`restore-cutpoint`, `cert`), and an interactive CLI plus `ratatui` TUI.
- **Control plane (`karyon-control` and `vendor/openraft`).**
  - Embedded `OpenRaft 0.9.26` (see [vendor/openraft/KARYON.md](vendor/openraft/KARYON.md)) with group-commit WAL (`fdatasync`), deterministic SQLite state machine, background `wal_checkpoint` pacing, and Zstd snapshots.
  - All-replica gateway where both Leader and Followers serve HTTP, SSE, WebSocket PTY, port-forward, and outbound `karyon-node` dual-plane mTLS tunnels (separate `TCP_NODELAY` control socket plus `tokio-yamux` data socket). Raft leader elections cause zero Node tunnel disconnects on surviving servers.
  - Peer and leader forwarding failures return `HTTP 503` with `Retry-After: 1` rather than `HTTP 500`.
  - Shared-device paced backup cutpoint export (`POST /v1/cluster/backup-cutpoint`), multi-replica P2P CAS for `.tar.gz` workspace snapshots, Best-of-N `AgentJob` matrix verification (`label`, `driver`, `model`, `args` overrides, tamper-proof `protectedTestPaths`, isolated `.karyon-verifier-score.json` scoring, and per-candidate micro-USD spend attribution), and HMAC-SHA256 `AgentService` failover.
  - Durable Raft-replicated approval events (`GET /v1/approvals/events?follow=true` with `Last-Event-ID` resume across all replicas and leader elections) plus persisted `parentId` and `branchLabel` lineage on `CapsuleRecord`.
  - Multi-tenant HTTP admission control with per-tenant SHA-256-keyed token buckets (`HTTP 429`, bounded to 16,384 buckets) and a global inflight concurrency cap (`HTTP 503`), exempting `/v1/health`, `/livez`, `/readyz`, `/metrics`, and `/internal/v1/`.
- **Linux data plane (`karyon-node`, `karyon-substrate`, `karyon-oci`, `karyon-drivers`).**
  - `DmThinBackend` talks directly to `/dev/mapper/control` via `ioctl` with a single-transaction SQLite WAL FULL journal and watermark guards. Preflight skips OverlayFS checks when `KARYON_THIN_POOL` is active.
  - `OverlayFsBackend` uses the Linux new mount API (`fsopen`, `fsconfig(lowerdir+)`, `fsmount`, `move_mount`) with explicit `index=off`, automatic `modprobe overlay` during root preflight, XFS `prjquota` or sparse loopback quotas, and `open_tree` plus `move_mount` read-only capability hot-mounts.
  - Real Linux namespaces (`CLONE_NEWPID`, `NEWNS`, `NEWIPC`, `NEWUTS`, `NEWNET`), `pivot_root`, `cgroup v2` (`cgroup.freeze` on lease expiry), `seccomp-bpf`, `NetnsWarmPool`, eBPF default-deny egress, and Host DNS Guard.
  - Detached `setsid` `karyon internal-shim` (`oom_score_adj = -999`) with persistent `MAP_SHARED` `events.ring` and resident container handoff so turns survive `karyon-node` `SIGTERM` and `SIGKILL` restarts.
- **Zero-secret host governance (`karyon-broker`, `karyon-hub`).**
  - Upstream LLM secrets stay in the encrypted host Vault and never enter guest environments. Per-Capsule UDS `Broker` proxies enforce origin-bound Ed25519 tokens, SSRF rules, and local `Budget Pool` quota slices.
  - Host `Hub` UDS proxies enforce scoped `Capability Grant` rules, zero-token Git Smart-HTTP ref-scoped push to both local bare repositories and remote HTTPS upstreams (`git-remotes.json` with host Vault auth, DNS pinning, redirect blocking, SSRF checks, and durable unknown-outcome reconciliation), and upstream HTTPS MCP tool relay (`mcp-servers.json` with per-tool `on_demand` vs `approval_required` policy and Node-to-Control approval bridging).
- **Observability and live streams.**
  - Prometheus `/metrics` on both `karyon server` and `karyon node`, paired with ready-to-use alert rules in [deploy/observability/prometheus-alerts.yml](deploy/observability/prometheus-alerts.yml) and a Grafana dashboard in [deploy/observability/grafana-dashboard.json](deploy/observability/grafana-dashboard.json).
  - W3C `traceparent` propagation, SHA-256 hash-chained audit logs (`GET /v1/audit`), bounded SSE (`?follow=true`, `Last-Event-ID`, `evictionGap`), WebSocket PTY (`TIOCSWINSZ`), and bidirectional TCP `port-forward`.

## Build and install

### Build for the local Linux host

```bash
cargo build --release --locked -p karyon-cli --bin karyon
```

### Build a portable Linux `x86_64` binary

Use [scripts/build_portable_linux.sh](scripts/build_portable_linux.sh) to build and verify a portable binary with SHA-256 checksums. The `glibc` mode targets `GLIBC_2.31` via `cargo-zigbuild` (verified output max symbol `GLIBC_2.30`, compatible with Ubuntu 20.04+, Debian 11+, RHEL 9, and Rocky 9).

```bash
bash scripts/build_portable_linux.sh --mode glibc --glibc-version 2.31
bash scripts/build_portable_linux.sh --mode glibc --glibc-version 2.31 --verify-only dist/karyon-linux-amd64
```

## Quick start

### Single-host development (`karyon up`)

```bash
sudo ./target/release/karyon up \
	--listen 127.0.0.1:7788 \
	--state-dir /var/lib/karyon-dev
```

Pass `--dev-unisolated` only for non-production local testing without Linux kernel containment.

### Production HA cluster (`karyon server` and `karyon node`)

1. Issue offline cluster CA, server, Raft peer, and Node mTLS certificates with `karyon cert`:

```bash
karyon cert init-ca --out-dir /etc/karyon/ca
karyon cert issue server --ca-dir /etc/karyon/ca --out-dir /etc/karyon/tls --ip 10.0.1.11
karyon cert issue raft-peer --ca-dir /etc/karyon/ca --out-dir /etc/karyon/tls --raft-id 1 --ip 10.0.1.11
karyon cert issue node --ca-dir /etc/karyon/ca --out-dir /etc/karyon/node-tls --node-id node-01
```

2. Start 3 or 5 Control Plane servers (pass `--bootstrap` only on the first boot of the initial cluster):

```bash
karyon server \
	--raft-id 1 \
	--bootstrap \
	--http-listen 0.0.0.0:7788 \
	--tunnel-listen 0.0.0.0:7789 \
	--raft-listen 0.0.0.0:7790 \
	--peers "1=10.0.1.11:7790,2=10.0.1.12:7790,3=10.0.1.13:7790" \
	--state-dir /var/lib/karyon/server \
	--tls-dir /etc/karyon/tls \
	--max-inflight-requests 1024 \
	--tenant-rate-limit-rps 200 \
	--tenant-rate-limit-burst 400 \
	--api-key "$KARYON_ADMIN_KEY"
```

3. Start each Linux execution Node pointing at all Control Plane tunnel addresses:

```bash
sudo karyon node \
	--node-id node-01 \
	--server-addrs "10.0.1.11:7789,10.0.1.12:7789,10.0.1.13:7789" \
	--metrics-listen 127.0.0.1:9101 \
	--state-dir /var/lib/karyon/node \
	--tls-dir /etc/karyon/node-tls
```

Set `KARYON_THIN_POOL=<pool-name>` to use `DmThinBackend`, or `KARYON_PROJECT_QUOTA_MOUNT=<xfs-mount>` to enable XFS project quotas on `OverlayFsBackend`.

Reference `systemd` units live in [deploy/systemd/karyon-server.service](deploy/systemd/karyon-server.service) and [deploy/systemd/karyon-node.service](deploy/systemd/karyon-node.service).

### CLI operations and disaster recovery

```bash
# Live TUI dashboard
karyon top --api-url https://10.0.1.11:7788 --api-key "$KARYON_API_KEY"

# Interactive PTY shell and bidirectional TCP port-forward
karyon exec -it <capsule-id> -- /bin/sh
karyon port-forward <capsule-id> 18080:8080

# Cluster membership, certificate rotation, and node drain
karyon cluster member list --api-url https://10.0.1.11:7788 --ca-cert /etc/karyon/tls/ca.cert.der
karyon cluster member replace --remove-raft-id 2 --add-raft-id 4 --rpc-addr 10.0.1.14:7790
karyon cert rotate --role server --ca-dir /etc/karyon/ca --out-dir /etc/karyon/tls
karyon node drain --node-id node-01 --api-url https://10.0.1.11:7788

# Audit hash-chain verification and multi-tenant Budget Pool management
karyon audit verify --api-url https://10.0.1.11:7788 --ca-cert /etc/karyon/tls/ca.cert.der
karyon budget create --pool-id team-core --max-cost-micro-usd 50000000 --namespace core-eng --api-url https://10.0.1.11:7788
karyon budget get --pool-id team-core --api-url https://10.0.1.11:7788

# Offline voter rebuild from a verified backup cutpoint
karyon restore-cutpoint \
	--cutpoint-dir /backup/bcp_<id> \
	--state-dir /var/lib/karyon/server \
	--raft-id 1 \
	--cluster-id <cluster-id> \
	--manifest-sha256 <trusted-manifest-sha256>
```

## Official HA SDKs

All four SDKs share contract fixtures in `sdks/fixtures/contract_fixtures.json`. Each client implements zero-sleep first-sweep failover across `baseUrls`, a default 5-second election-window jittered exponential backoff on `502`, `503`, `504`, and transport errors for idempotent calls and keyed writes (never replaying unkeyed non-idempotent writes or terminal statuses such as `409` or `500`), `ForkMany` and branch lineage, matrix `AgentJob` submission and scored verification reads, `Last-Event-ID` SSE resume for Capsule and approval streams, `Capability Grant` issue and revoke, `Budget Pool` management, paginated audit reads, HMAC-SHA256 `Services` helpers, W3C `traceparent`, `.gitignore`-compliant snapshot upload, WebSocket PTY, and binary WebSocket `port-forward`.

| Language | Path | Runtime and dependencies |
| --- | --- | --- |
| Rust | `sdks/rust` (`karyon-sdk`) | Async `tokio`, `reqwest`, `tokio-tungstenite` |
| Go | `sdks/go` (`github.com/karyon-sh/karyon-go`) | `CGO_ENABLED=0`, zero third-party dependencies |
| TypeScript | `sdks/typescript` (`@karyon/sdk`) | Node `>= 22`, zero runtime dependencies |
| Python | `sdks/python` (`karyon`) | Sync and async clients (`httpx` and `pydantic` only) |

## Production blueprints

Runnable reference templates live under `examples/`, each with unit tests and an end-to-end Linux `smoke.sh` script.

| Scenario | Blueprint | Core capabilities |
| --- | --- | --- |
| CVE and dependency remediation factory | [examples/cve-remediation-factory](examples/cve-remediation-factory/README.md) | `AgentJob` `protectedTestPaths`, zero-token Hub HTTPS Git push to `refs/heads/karyon-fix/*`, PR hook summary |
| 24/7 AIOps incident responder | [examples/aiops-incident-responder](examples/aiops-incident-responder/README.md) | Alertmanager and PagerDuty HMAC adapter, `AgentService` deduplication, upstream MCP read/write split, signed ChatOps approval SSE bridge |
| Air-gapped regulated multi-team platform | [examples/airgapped-multi-team](examples/airgapped-multi-team/README.md) | Offline OCI load, 3-node `systemd`, internal `broker-routes.json` and `git-remotes.json`, department `Budget Pool` provisioning, daily `karyon audit verify` |
| Speculative multi-branch workbench | [examples/speculative-branch-workbench](examples/speculative-branch-workbench/README.md) | Node 22 zero-dependency UI and proxy, `ForkMany` branch tree, live HTTP previews via `port-forward`, WebSocket PTY, archive export |
| Anti-cheat agent evaluation CI | [examples/agent-eval-ci](examples/agent-eval-ci/README.md) | Python SDK matrix `AgentJob` runner, `.karyon-verifier-score.json` scoring, tamper and pass-rate CI gate, JSON/CSV/Markdown reports |

## Verification and qualification

Run the core lint, Clippy (`-D warnings`), repository invariants, and control-plane recovery suite on Linux or WSL2:

```bash
bash scripts/ci_lint.sh
```

Run root kernel qualification suites and the release sign-off harness on a native Linux filesystem (`ext4` or `xfs`):

```bash
sudo bash scripts/qualify/run_chaos_suite.sh
sudo bash scripts/qualify/run_latency_qualification.sh
sudo bash scripts/qualify/run_crash_oracle.sh
sudo bash scripts/qualify/run_release_signoff.sh --profile release --out-dir /var/tmp/karyon-signoff
python3 scripts/qualify/verify_signoff_bundle.py --verify /var/tmp/karyon-signoff --require-release
```

GitHub Actions workflows live in [.github/workflows/ci.yml](.github/workflows/ci.yml) and [.github/workflows/release.yml](.github/workflows/release.yml).

### Measured highlights

- **Local WSL2 (`Linux 6.18.58.1`, native ext4).** `bash scripts/ci_lint.sh`, OpenRaft (`192` default and `194` `serde,storage-v2` tests), all 4 SDK suites (`Rust 19/19`, `Go 32/32` with `go vet`, `TypeScript 31/31`, `Python 92/92` with `-W error`), 3-node disaster rebuild (`production_recovery` 3/3), 60-layer OverlayFS `lowerdir+` mount beyond 4,500 bytes (`overlay_same_disk` 2/2), Hub HTTPS Git proxy (`5.81 ms` median overhead for 100 KiB push), Hub upstream MCP relay (`0.591 ms` p95 overhead) with 3-node approval SSE failover (`6.185 ms` p95 approve-to-grant), 8-candidate matrix `AgentJob` scoring (`-2.31%` median delta), `karyon audit verify` on 10,000 events (`16.15 ms` median), release sign-off smoke (`member-pairs` `0.70%` degradation, `450` concurrent capsules across OverlayFS and `dm-thin`), and all 5 production blueprint `smoke.sh` suites pass with zero leaked mounts, dm devices, or shims.
- **3-AZ GCP qualification (`5` VMs across `us-central1-a/b/f`, `Linux 7.0.0-1022-gcp`, `CONFIG_HZ=1000`).** Verified rolling upgrades, 64-concurrency throughput median `15,373 req/s`, 240,000 fixed-rate writes with `p99 5.54 ms` and `max 15.61 ms` (`0` TCP retransmits), `10/10` paired backup P95 pass, all 6 fault drills including real `fanotify` plus `pidfd` snapshot publish crash recovery, `1,447,736`-row 3-replica SHA-256 identity, and native gates `C1`, `C2`, `C3`, `HOT`, and `S2`. Target hardware sign-off remains required via `scripts/qualify/run_release_signoff.sh --profile release` for full 30,000-sample dual-backend `S1`, single-SSD 10-pair `member-pairs`, and a 72-hour soak on the final release artifact.

## Repository layout

- `crates/karyon-schema`: Shared API types, `ResourceLimits` defaults, W3C `traceparent`, OpenAPI export, and repository invariants.
- `crates/karyon-oci`: Offline and online OCI CAS image store with whiteout handling and SUID/SGID stripping.
- `crates/karyon-substrate`: `DmThinBackend`, `OverlayFsBackend` (`fsopen`/`lowerdir+`), namespaces, `cgroup v2`, `seccomp`, `NetnsWarmPool`, eBPF policy, and Host DNS Guard.
- `crates/karyon-drivers`: Declarative subprocess agent drivers (`claude-code`, `codex`, `opencode`, `exec`, `acp-jsonl`) and stall detector.
- `crates/karyon-broker`: Zero-secret host LLM proxy, encrypted Vault, SSRF guard, and local `Budget Pool` quota slices.
- `crates/karyon-hub`: Host `Capability Grant` UDS Hub and Git push ref-scope enforcement proxy.
- `crates/karyon-control`: Embedded `OpenRaft` HA control plane, all-replica gateway, multi-tenant rate limiter and concurrency admission, P2P CAS, `AgentJob` and `AgentService` reconcilers, backup cutpoint export and offline restore, Prometheus `/metrics`, SHA-256 audit log, SSE, PTY, and port-forward.
- `crates/karyon-node`: Linux Node daemon, detached `setsid` `internal-shim` with `events.ring`, `NodeLeaseFencer`, `WarmPool`, watermark monitor, and Yamux data-plane handler.
- `crates/karyon-cli`: Single `karyon` binary, `ratatui` TUI, certificate and DR commands, and qualification test suites.
- `vendor/openraft`: Local `OpenRaft 0.9.26` patches documented in [vendor/openraft/KARYON.md](vendor/openraft/KARYON.md).
- `sdks/{rust,go,typescript,python}`: Official HA SDKs and shared fixtures.
- `examples/`: Five runnable production blueprints covering CVE remediation, AIOps incident triage, air-gapped multi-team deployment, speculative branch workbench, and agent evaluation CI.
- `deploy/systemd` and `deploy/observability`: Production `systemd` units, Prometheus alerting rules, and Grafana dashboard.
- `scripts/` and `.github/workflows/`: Lint, qualification, release sign-off harness, portable Linux release build scripts, and CI/Release workflows.

## License

[Apache-2.0](LICENSE)
