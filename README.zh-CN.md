# Karyon

[English README](README.md)

Karyon 是一个面向 AI Agent 与多智能体工作负载的 Linux 原生持久状态执行平台。它将毫秒级写时复制（`CoW`）**Capsule** 分支能力（`Fork` 与 `ForkMany`）、零密钥宿主机侧治理（`Broker`、`Hub`、`Capability Grant` 与 `Budget Pool`）、嵌入式 `OpenRaft` 高可用控制面、无守护进程中断的 `internal-shim` 热升级，以及 Rust、Go、TypeScript、Python 四语言官方高可用 SDK 整合在单个二进制中。

## 运行要求

- 生产隔离需要 Linux `x86_64` 内核 `>= 6.7`（推荐 `>= 6.8`，以便 OverlayFS 通过 `lowerdir+` 突破传统 `mount(2)` 4,096 字节参数页限制）。
- 执行节点需在原生 Linux 文件系统（`ext4` 或 `xfs`）上以 root 权限运行，用于命名空间、`cgroup v2`、`seccomp`、eBPF 策略以及 `OverlayFsBackend` 或 `DmThinBackend`。
- 从源码编译需要 Rust `1.85+`（2024 edition）。

## 核心架构

- **单一二进制（`karyon`）。** 一个 Rust 可执行文件包含全部角色：`karyon up`（单机开发）、`karyon server`（嵌入式 3 到 5 节点 `OpenRaft` 高可用控制面）、`karyon node`（Linux 执行节点）、`karyon internal-shim`（独立 `setsid` Capsule 守护进程）、离线灾备与证书工具（`restore-cutpoint`、`cert`），以及交互式 CLI 与 `ratatui` 终端面板。
- **高可用控制面（`karyon-control` 与 `vendor/openraft`）。**
  - 嵌入式 `OpenRaft 0.9.26`（本地补丁说明见 [vendor/openraft/KARYON.md](vendor/openraft/KARYON.md)），采用 Group-Commit WAL（`fdatasync`）、确定性 SQLite 状态机、低优先级后台检查点与 Zstd 快照。
  - 全副本网关架构下，Leader 与 Follower 均可承接 HTTP、SSE、WebSocket PTY、端口转发及 `karyon-node` 双平面 mTLS 隧道（独立 `TCP_NODELAY` 控制连接加 `tokio-yamux` 数据连接）。Leader 切主期间存活 Server 上 0 个 Node 隧道断连。
  - 节点间转发与选主窗口断连统一映射为 `HTTP 503` 与 `Retry-After: 1`，不再返回 `HTTP 500`。
  - 支持同盘限速的在线备份切点导出（`POST /v1/cluster/backup-cutpoint`）、多副本 P2P CAS 工作区快照存储、带防篡改 `protectedTestPaths`、按候选矩阵覆盖（`label`/`driver`/`model`/`args`）、独立 `.karyon-verifier-score.json` 打分及分候选微美元成本归因的 Best-of-N `AgentJob` 协调器，以及带 HMAC-SHA256 验签与跨节点接管的 `AgentService`。
  - 支持经 Raft 复制的持久化审批事件流（`GET /v1/approvals/events?follow=true`，支持 `Last-Event-ID` 跨副本与切主续传）以及 `CapsuleRecord` 上的 `parentId` 与 `branchLabel` 分支血缘。
  - 内置零外部依赖的多租户网关准入控制，包括按密钥 SHA-256 指纹或命名空间隔离的令牌桶限流（`HTTP 429`，上限 16,384 桶防内存放大）与全局并发上限（`HTTP 503`），豁免 `/v1/health`、`/livez`、`/readyz`、`/metrics` 及 `/internal/v1/` 路由。
- **Linux 数据平面（`karyon-node`、`karyon-substrate`、`karyon-oci`、`karyon-drivers`）。**
  - `DmThinBackend` 直连 `/dev/mapper/control` `ioctl` 并配合单事务 SQLite WAL FULL 日志与水位保护。配置 `KARYON_THIN_POOL` 时预检不再要求内核加载 `overlay`。
  - `OverlayFsBackend` 采用 Linux 新挂载接口（`fsopen`、`fsconfig(lowerdir+)`、`fsmount`、`move_mount`）强制 `index=off`，root 预检时自动按需执行 `modprobe overlay`，支持 XFS `prjquota` 或稀疏回环配额，以及 `open_tree` 加 `move_mount` 能力层只读热挂载。
  - 真实 Linux 命名空间（`CLONE_NEWPID`、`NEWNS`、`NEWIPC`、`NEWUTS`、`NEWNET`）、`pivot_root`、`cgroup v2`（租约失效自动触发 `cgroup.freeze`）、`seccomp-bpf`、`NetnsWarmPool` 预热复用网络命名空间、eBPF 默认拒绝出网及宿主机 DNS Guard。
  - 独立 `setsid` `karyon internal-shim`（`oom_score_adj = -999`）持有崩溃持久化 `MAP_SHARED` `events.ring` 与常驻容器接管能力，在 `karyon-node` 遭遇 `SIGTERM` 或 `SIGKILL` 热重启时在途回合零中断。
- **零密钥宿主机治理（`karyon-broker`、`karyon-hub`）。**
  - 上游 LLM 凭据仅存于宿主机加密 Vault，永不注入容器环境。每 Capsule 专属 UDS `Broker` 代理执行来源绑定 Ed25519 令牌校验、SSRF 拦截及本地 `Budget Pool` 有界额度切片。
  - 宿主机 `Hub` UDS 代理执行细粒度 `Capability Grant` 审批、同时支持本地裸仓库与远端 HTTPS 上游（`git-remotes.json`，含宿主机 Vault 鉴权、DNS 固定、禁用重定向、SSRF 防护与持久化未知结果对账）的零令牌 Git 推送范围校验，以及上游 HTTPS MCP 工具转发（`mcp-servers.json`，支持按工具 `on_demand`/`approval_required` 策略与节点到控制面审批桥接）。
- **可观测性与有界实时流。**
  - `karyon server` 与 `karyon node` 均暴露 Prometheus `/metrics`，仓库附带与真实指标逐项对齐的告警规则 [deploy/observability/prometheus-alerts.yml](deploy/observability/prometheus-alerts.yml) 与 Grafana 仪表盘 [deploy/observability/grafana-dashboard.json](deploy/observability/grafana-dashboard.json)。
  - 支持全链路 W3C `traceparent`、SHA-256 哈希链审计日志（`GET /v1/audit`）、有界背压 SSE（`?follow=true`、`Last-Event-ID`、`evictionGap`）、WebSocket PTY（`TIOCSWINSZ`）及双向 TCP `port-forward`。

## 构建与打包

### 本机 Linux 编译

```bash
cargo build --release --locked -p karyon-cli --bin karyon
```

### 构建可移植 Linux `x86_64` 二进制

使用 [scripts/build_portable_linux.sh](scripts/build_portable_linux.sh) 生成并校验可移植发布产物与 SHA-256 校验文件。`glibc` 模式通过 `cargo-zigbuild` 锁定 `GLIBC_2.31`（实测最高符号 `GLIBC_2.30`，兼容 Ubuntu 20.04+、Debian 11+、RHEL 9 与 Rocky 9）。

```bash
bash scripts/build_portable_linux.sh --mode glibc --glibc-version 2.31
bash scripts/build_portable_linux.sh --mode glibc --glibc-version 2.31 --verify-only dist/karyon-linux-amd64
```

## 快速开始

### 单机开发（`karyon up`）

```bash
sudo ./target/release/karyon up \
	--listen 127.0.0.1:7788 \
	--state-dir /var/lib/karyon-dev
```

仅在非生产本地无隔离开发时才传入 `--dev-unisolated`。

### 生产高可用集群（`karyon server` 与 `karyon node`）

1. 使用 `karyon cert` 离线签发集群 CA、Server、Raft 对等体及执行节点 mTLS 证书：

```bash
karyon cert init-ca --out-dir /etc/karyon/ca
karyon cert issue server --ca-dir /etc/karyon/ca --out-dir /etc/karyon/tls --ip 10.0.1.11
karyon cert issue raft-peer --ca-dir /etc/karyon/ca --out-dir /etc/karyon/tls --raft-id 1 --ip 10.0.1.11
karyon cert issue node --ca-dir /etc/karyon/ca --out-dir /etc/karyon/node-tls --node-id node-01
```

2. 启动 3 或 5 台控制面节点（仅在全新集群首次建群时附加 `--bootstrap`）：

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

3. 在各 Linux 执行节点启动 `karyon node` 并指向全部控制面隧道地址：

```bash
sudo karyon node \
	--node-id node-01 \
	--server-addrs "10.0.1.11:7789,10.0.1.12:7789,10.0.1.13:7789" \
	--metrics-listen 127.0.0.1:9101 \
	--state-dir /var/lib/karyon/node \
	--tls-dir /etc/karyon/node-tls
```

设置 `KARYON_THIN_POOL=<pool-name>` 可切换至 `DmThinBackend`，设置 `KARYON_PROJECT_QUOTA_MOUNT=<xfs-mount>` 可在 `OverlayFsBackend` 启用 XFS 项目配额。

生产参考 `systemd` 服务单元位于 [deploy/systemd/karyon-server.service](deploy/systemd/karyon-server.service) 与 [deploy/systemd/karyon-node.service](deploy/systemd/karyon-node.service)。

### 运维 CLI 与离线灾备恢复

```bash
# 交互式终端仪表盘
karyon top --api-url https://10.0.1.11:7788 --api-key "$KARYON_API_KEY"

# 交互式 WebSocket PTY 与双向 TCP 端口转发
karyon exec -it <capsule-id> -- /bin/sh
karyon port-forward <capsule-id> 18080:8080

# 集群成员变更、证书轮换与节点排空
karyon cluster member list --api-url https://10.0.1.11:7788 --ca-cert /etc/karyon/tls/ca.cert.der
karyon cluster member replace --remove-raft-id 2 --add-raft-id 4 --rpc-addr 10.0.1.14:7790
karyon cert rotate --role server --ca-dir /etc/karyon/ca --out-dir /etc/karyon/tls
karyon node drain --node-id node-01 --api-url https://10.0.1.11:7788

# 审计链独立核验与多租户预算池管理
karyon audit verify --api-url https://10.0.1.11:7788 --ca-cert /etc/karyon/tls/ca.cert.der
karyon budget create --pool-id team-core --max-cost-micro-usd 50000000 --namespace core-eng --api-url https://10.0.1.11:7788
karyon budget get --pool-id team-core --api-url https://10.0.1.11:7788

# 基于可信备份切点离线重建投票节点
karyon restore-cutpoint \
	--cutpoint-dir /backup/bcp_<id> \
	--state-dir /var/lib/karyon/server \
	--raft-id 1 \
	--cluster-id <cluster-id> \
	--manifest-sha256 <trusted-manifest-sha256>
```

## 官方四语言高可用 SDK

四语言 SDK 共享跨语言契约夹具 `sdks/fixtures/contract_fixtures.json`。全部客户端支持多 `baseUrls` 首轮零延迟切流、面向选主窗口的默认 5 秒带抖动指数退避（仅针对幂等调用与携带 `Idempotency-Key` 写请求在 `502`、`503`、`504` 或网络中断时重试，严格禁止重放无幂等键写请求及 `409`/`500` 终态错误）、`ForkMany` 与分支血缘、矩阵 `AgentJob` 提交与打分读取、Capsule 与审批流的 `Last-Event-ID` SSE 断线续传、`Capability Grant` 下发与撤销、`Budget Pool` 管理、分页审计读取、HMAC-SHA256 `Services` 签名、W3C `traceparent`、遵循 `.gitignore` 的快照打包、WebSocket PTY 以及二进制 WebSocket `port-forward`。

| 语言 | 路径 | 运行时与依赖约束 |
| --- | --- | --- |
| Rust | `sdks/rust` (`karyon-sdk`) | 异步 `tokio`、`reqwest`、`tokio-tungstenite` |
| Go | `sdks/go` (`github.com/karyon-sh/karyon-go`) | `CGO_ENABLED=0`，零第三方依赖 |
| TypeScript | `sdks/typescript` (`@karyon/sdk`) | Node `>= 22`，零运行时依赖 |
| Python | `sdks/python` (`karyon`) | 同步与异步双客户端（仅依赖 `httpx` 与 `pydantic`） |

## 生产场景参考蓝图

`examples/` 目录提供 5 套可直接运行的薄参考蓝图，每套均附带单元测试与端到端 Linux `smoke.sh` 验证脚本。

| 应用场景 | 蓝图目录 | 核心组合能力 |
| --- | --- | --- |
| CVE 与依赖自动修复工厂 | [examples/cve-remediation-factory](examples/cve-remediation-factory/README.md) | `AgentJob` `protectedTestPaths`、零密钥 Hub HTTPS 推送至 `refs/heads/karyon-fix/*`、PR 触发摘要 |
| 7x24 AIOps 告警值班员 | [examples/aiops-incident-responder](examples/aiops-incident-responder/README.md) | Alertmanager/PagerDuty HMAC 适配器、`AgentService` 去重、上游 MCP 读写分级、签名 ChatOps 审批 SSE 桥接 |
| 强合规内网多团队平台 | [examples/airgapped-multi-team](examples/airgapped-multi-team/README.md) | 离线镜像导入、三节点 `systemd`、内网 `broker-routes.json`/`git-remotes.json`、多部门 `Budget Pool` 与每日 `karyon audit verify` |
| 多分支并行探索与预览工作台 | [examples/speculative-branch-workbench](examples/speculative-branch-workbench/README.md) | Node 22 零依赖后端与页面、`ForkMany` 分支树、`port-forward` 实时 HTTP 预览、WebSocket PTY 与归档导出 |
| 防作弊 Agent 回归评测 CI | [examples/agent-eval-ci](examples/agent-eval-ci/README.md) | Python SDK 矩阵 `AgentJob` 调度、`.karyon-verifier-score.json` 打分、防篡改与通过率门禁及 JSON/CSV/Markdown 报表 |

## 验收与测试

在 Linux 或 WSL2 上执行核心静态检查、Clippy（`-D warnings`）、仓库不变量与控制面恢复测试：

```bash
bash scripts/ci_lint.sh
```

在原生 Linux 文件系统（`ext4` 或 `xfs`）上以 root 权限执行内核资格验收与发布签收编排套件：

```bash
sudo bash scripts/qualify/run_chaos_suite.sh
sudo bash scripts/qualify/run_latency_qualification.sh
sudo bash scripts/qualify/run_crash_oracle.sh
sudo bash scripts/qualify/run_release_signoff.sh --profile release --out-dir /var/tmp/karyon-signoff
python3 scripts/qualify/verify_signoff_bundle.py --verify /var/tmp/karyon-signoff --require-release
```

GitHub Actions 流水线配置位于 [.github/workflows/ci.yml](.github/workflows/ci.yml) 与 [.github/workflows/release.yml](.github/workflows/release.yml)。

### 实测摘要

- **本地 WSL2（`Linux 6.18.58.1`，原生 ext4）。** `bash scripts/ci_lint.sh`、OpenRaft（默认 `192` 项及 `serde,storage-v2` `194` 项）、四套官方 SDK（Rust `19/19`、Go `32/32` 含 `go vet`、TypeScript `31/31`、Python `92/92` 含 `-W error`）、三节点灾备重建测试（`production_recovery` 3/3）、60 层超 4,500 字节 OverlayFS `lowerdir+` 挂载恢复测试（`overlay_same_disk` 2/2）、Hub 远端 HTTPS Git 代理（100 KiB 推送中位开销 `5.81 ms`）、Hub 上游 MCP 转发（`p95` 代理开销 `0.591 ms`）与三节点切主审批 SSE（批准生效 `p95=6.185 ms`）、8 候选矩阵 `AgentJob` 打分（中位开销 `-2.31%`）、10,000 条审计离线核验（中位 `16.15 ms`）、发布签收冒烟（`member-pairs` 退化 `0.70%`、OverlayFS 与 `dm-thin` 共 `450` 并发）以及全部 5 套生产蓝图 `smoke.sh` 均已通过且零泄漏。
- **跨三可用区 GCP 验收（`us-central1-a/b/f` 共 5 台主机，`Linux 7.0.0-1022-gcp`，`CONFIG_HZ=1000`）。** 已实测通过滚动升级、64 并发中位吞吐 `15,373 req/s`、24 万次恒速写 `p99 5.54ms` 且最大 `15.61ms`（0 次 TCP 重传）、10/10 交替备份 P95 门禁、含 `fanotify` 与 `pidfd` 精确快照发布崩溃在内的全部 6 项故障注入与 `1,447,736` 行三副本逐行一致审计，以及 `C1`、`C2`、`C3`、`HOT`、`S2` 原生硬件门禁。目标硬件签收仍需通过 `scripts/qualify/run_release_signoff.sh --profile release` 补跑最终发布包上的全量 30,000 样本双后端 `S1`、单盘 10 对 `member-pairs` 对照与完整 72 小时长稳。

## 仓库结构

- `crates/karyon-schema`：共享 API 类型、`ResourceLimits` 默认值、W3C `traceparent`、OpenAPI 导出与仓库不变量测试。
- `crates/karyon-oci`：在线/离线 OCI CAS 镜像存储，支持 whiteout 处理与 SUID/SGID 剥离。
- `crates/karyon-substrate`：`DmThinBackend`、`OverlayFsBackend`（`fsopen`/`lowerdir+`）、命名空间、`cgroup v2`、`seccomp`、`NetnsWarmPool`、eBPF 策略与宿主机 DNS Guard。
- `crates/karyon-drivers`：声明式子进程 Agent 驱动（`claude-code`、`codex`、`opencode`、`exec`、`acp-jsonl`）与停滞检测器。
- `crates/karyon-broker`：零密钥宿主机 LLM 代理、加密 Vault、SSRF 防护与本地 `Budget Pool` 额度切片。
- `crates/karyon-hub`：宿主机 `Capability Grant` UDS Hub 与 Git 推送分支范围强制校验代理。
- `crates/karyon-control`：嵌入式 `OpenRaft` 高可用控制面、全副本网关、多租户限流与并发准入、P2P CAS、`AgentJob` 与 `AgentService` 协调器、备份切点导出与离线恢复、Prometheus `/metrics`、SHA-256 审计日志、SSE、PTY 与端口转发。
- `crates/karyon-node`：Linux 执行节点守护进程、独立 `setsid` `internal-shim` 及 `events.ring`、`NodeLeaseFencer`、`WarmPool`、水位监控与 Yamux 数据平面处理。
- `crates/karyon-cli`：`karyon` 单一二进制入口、`ratatui` TUI、证书与灾备命令及资格验收测试套件。
- `vendor/openraft`：本地 `OpenRaft 0.9.26` 补丁，详见 [vendor/openraft/KARYON.md](vendor/openraft/KARYON.md)。
- `sdks/{rust,go,typescript,python}`：官方高可用 SDK 与共享跨语言契约夹具。
- `examples/`：5 套可直接运行的生产场景蓝图（CVE 自动修复、AIOps 告警值班、内网合规多团队平台、多分支探索预览工作台与 Agent 回归评测 CI）。
- `deploy/systemd` 与 `deploy/observability`：生产 `systemd` 单元、Prometheus 告警规则与 Grafana 仪表盘模板。
- `scripts/` 与 `.github/workflows/`：静态检查、资格验收、发布签收编排、可移植 Linux 构建脚本及 CI/Release 流水线。

## 开源协议

[Apache-2.0](LICENSE)
