#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod commands;
mod tui_top;
mod wsl_bridge;

use clap::{Parser, Subcommand};
use karyon_broker::{CapsuleBrokerRegistry, CapsuleTokenSigner, CapsuleTokenVerifier};
use karyon_control::http_api::{
    build_http_router_with_auth_and_shutdown, serve_router_with_tls_graceful,
};
use karyon_control::{
    ControlService, GatewayAdmissionConfig, HttpAuthConfig, MtlsClusterBundle,
    NetworkFaultController, RaftControlConfig, RaftControlNode, RaftPeerNode,
    ensure_secret_dir_0700, write_secret_file_0600,
};

use karyon_node::{
    DetachedShimRuntimeConfig, KaryonNode, connect_dual_plane_mtls,
    run_internal_shim_daemon_with_config,
};
use karyon_oci::{CasImageStore, HttpRegistryFetcher, ImageStore};
use karyon_schema::{NodeId, SystemClock};
use karyon_substrate::{FakeMemorySubstrate, NodeOperationalJournal, Substrate};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "karyon",
    version,
    about = "Karyon single-binary AI Agent runtime (up / server / node / internal-shim / CLI)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum NodeAction {
    Cordon(NodeMaintenance),
    Uncordon(NodeMaintenance),
    Drain(NodeMaintenance),
}

#[derive(clap::Args)]
struct NodeMaintenance {
    node_id: String,
    #[arg(long, default_value_t = 60)]
    grace_timeout: u32,
    #[arg(
        long,
        alias = "server-url",
        env = "KARYON_SERVER",
        default_value = "http://127.0.0.1:7788"
    )]
    server: String,
    #[arg(long, env = "KARYON_API_KEY")]
    api_key: Option<String>,
}

#[derive(Subcommand)]
enum Commands {
    /// Restore a fenced cluster voter offline into an empty state directory.
    RestoreCutpoint {
        #[arg(long)]
        cutpoint_dir: PathBuf,
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        raft_id: u64,
        #[arg(long)]
        cluster_id: String,
        /// SHA-256 of the original manifest.json from an independent trusted record.
        #[arg(long)]
        manifest_sha256: String,
    },
    /// Run single-host Control (single-node OpenRaft) + Node sharing local durable state.
    Up {
        #[arg(long, default_value = "127.0.0.1:7788")]
        listen: SocketAddr,
        #[arg(long, default_value = "127.0.0.1:0")]
        raft_listen: SocketAddr,
        #[arg(long, default_value = "/var/lib/karyon")]
        state_dir: PathBuf,
        #[arg(long, default_value = "local-node")]
        node_id: String,
        #[arg(long, env = "KARYON_API_KEY")]
        api_key: Option<String>,
        /// Serve the Control HTTP API over TLS (`https://`) using the cluster CA certificate.
        /// Automatically enabled when `--listen` binds a non-loopback address (`K11`).
        #[arg(long, default_value_t = false)]
        http_tls: bool,
        /// On Windows, transparently bridge into a WSL2 distro storing state on native Linux ext4
        /// (enabled automatically on Windows unless `--dev-unisolated` is explicitly requested).
        #[arg(long, default_value_t = false)]
        wsl_bridge: bool,
        #[arg(long)]
        wsl_distro: Option<String>,
        /// EXPLICIT NON-PRODUCTION OPT-IN: bypass Fail-Closed Linux kernel isolation preflight
        /// and run against unisolated `FakeMemorySubstrate` for local unit/dev testing only.
        #[arg(long, default_value_t = false)]
        dev_unisolated: bool,
    },
    /// Run standalone Control Plane HTTP/OpenAPI/SSE API + mTLS Yamux acceptor + embedded OpenRaft.
    Server {
        #[arg(long, default_value = "127.0.0.1:7788")]
        http_listen: SocketAddr,
        #[arg(long, default_value = "127.0.0.1:7789")]
        tunnel_listen: SocketAddr,
        #[arg(long, default_value_t = 1)]
        raft_id: u64,
        #[arg(long, default_value = "127.0.0.1:7790")]
        raft_listen: SocketAddr,
        /// Optional multi-node Raft peer list in `<id>=<host:port>` format (comma-separated or repeated).
        #[arg(long, value_delimiter = ',')]
        peers: Vec<String>,
        /// Bootstrap a brand-new Raft cluster on first boot (refuses non-empty Raft state directories).
        #[arg(long, num_args = 0..=1, default_missing_value = "true")]
        bootstrap: Option<bool>,
        #[arg(long, default_value = "/var/lib/karyon/server")]
        state_dir: PathBuf,
        #[arg(long)]
        tls_dir: Option<PathBuf>,
        /// Override the name verified on outgoing Raft peer connections.
        #[arg(long)]
        tls_server_name: Option<String>,
        #[arg(long, env = "KARYON_API_KEY")]
        api_key: Option<String>,
        /// Serve the Control HTTP API over TLS (`https://`) using the cluster CA certificate.
        /// Automatically enabled when `--http-listen` binds a non-loopback address (`K11`).
        #[arg(long, default_value_t = false)]
        http_tls: bool,
        /// Maximum concurrent HTTP requests across tenants. Omit or set to zero for no cap.
        #[arg(long, env = "KARYON_MAX_INFLIGHT_REQUESTS")]
        max_inflight_requests: Option<usize>,
        /// Sustained HTTP requests per second per tenant. Omit or set to zero to disable limiting.
        #[arg(long, env = "KARYON_TENANT_RATE_LIMIT_RPS")]
        tenant_rate_limit_rps: Option<u32>,
        /// Per-tenant burst capacity. Omit or set to zero to use one second of the configured rate.
        #[arg(long, env = "KARYON_TENANT_RATE_LIMIT_BURST")]
        tenant_rate_limit_burst: Option<u32>,
    },
    /// Run standalone Linux execution Node dialing outbound mTLS Yamux to Server (Fail-Closed by default).
    Node {
        #[command(subcommand)]
        action: Option<NodeAction>,
        #[arg(long, default_value = "127.0.0.1:7789")]
        server_addr: String,
        /// Optional comma-separated multi-server tunnel seed list (`--server-addrs s1,s2,s3`).
        #[arg(long, value_delimiter = ',')]
        server_addrs: Vec<String>,
        /// Override the DNS name or IP verified on outgoing tunnel connections.
        #[arg(long)]
        tls_server_name: Option<String>,
        /// Optional Prometheus `/metrics` HTTP listen address on this Node (e.g. `127.0.0.1:9101`).
        #[arg(long)]
        metrics_listen: Option<SocketAddr>,
        #[arg(long, default_value = "/var/lib/karyon/node")]
        state_dir: PathBuf,
        #[arg(long, default_value = "node-1")]
        node_id: String,
        #[arg(long)]
        tls_dir: Option<PathBuf>,
        #[arg(long, default_value_t = 100)]
        reconnect_backoff_ms: u64,
        /// EXPLICIT NON-PRODUCTION OPT-IN: allow unisolated `FakeMemorySubstrate` fallback.
        #[arg(long, default_value_t = false)]
        dev_unisolated: bool,
    },
    /// Internal single-threaded Linux container init (`CLONE_NEW*`, `pivot_root`, `uid=1000`, `seccomp`).
    InternalCapsuleInit {
        #[arg(long)]
        config_fd: i32,
        #[arg(long)]
        c2p_fd: i32,
        #[arg(long)]
        p2c_fd: i32,
        #[arg(long)]
        keepalive_fd: Option<i32>,
    },
    /// Internal single-threaded Linux namespace entry for exec, PTY, and TCP forwarding.
    InternalCapsuleEnter {
        #[arg(long)]
        config_fd: i32,
        #[arg(long)]
        c2p_fd: Option<i32>,
        #[arg(long)]
        p2c_fd: Option<i32>,
        #[arg(long)]
        sock_fd: Option<i32>,
        #[arg(long)]
        netns_fd: Option<i32>,
    },
    /// Detached per-Capsule internal shim supervisor (same binary, ADR-0005).
    InternalShim {
        #[arg(long)]
        capsule: String,
        #[arg(long, default_value_t = 1)]
        epoch: u64,
        #[arg(long)]
        sock: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Resident pinned session-capable driver worker subprocess.
    InternalDriverWorker {
        #[arg(long)]
        home: PathBuf,
        #[arg(long)]
        workspace: PathBuf,
    },
    /// Issue and rotate cluster TLS certificates offline.
    Cert {
        #[command(subcommand)]
        action: CertCmd,
    },
    /// Manage Raft cluster membership through any Control API server.
    Cluster {
        #[command(subcommand)]
        action: ClusterCmd,
    },
    /// OCI image store management (`karyon image load`).
    Image {
        #[command(subcommand)]
        action: ImageCmd,
    },
    /// Declarative agent driver management (`karyon driver install|register|list`).
    Driver {
        #[command(subcommand)]
        action: DriverCmd,
    },
    /// Namespace-scoped API token management (`karyon token create`).
    Token {
        #[command(subcommand)]
        action: TokenCmd,
    },
    /// Encrypted host Vault credential management (`karyon auth add|import`).
    Auth {
        #[command(subcommand)]
        action: AuthCmd,
    },
    /// Capability plugin packaging (`karyon plugin push`).
    Plugin {
        #[command(subcommand)]
        action: PluginCmd,
    },
    /// Apply a JSON Capsule manifest against Control API.
    Apply {
        #[arg(short = 'f', long)]
        file: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:7788", env = "KARYON_API_URL")]
        api_url: String,
        #[arg(long, env = "KARYON_API_KEY")]
        api_key: Option<String>,
    },
    /// Execute a command inside a live Capsule (`karyon exec [-i] [-t] <id> -- <cmd...>`).
    Exec {
        #[arg(short = 'i', default_value_t = false)]
        stdin: bool,
        #[arg(short = 't', default_value_t = false)]
        tty: bool,
        #[arg(long, default_value = "default")]
        namespace: String,
        #[arg(long, default_value = "http://127.0.0.1:7788", env = "KARYON_API_URL")]
        api_url: String,
        #[arg(long, env = "KARYON_API_KEY")]
        api_key: Option<String>,
        capsule_id: String,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Establish bidirectional TCP port forwarding (`<port>` or `<local_port>:<remote_port>`).
    PortForward {
        capsule_id: String,
        port: String,
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
        #[arg(long, default_value_t = false)]
        probe_only: bool,
        #[arg(long, default_value = "default")]
        namespace: String,
        #[arg(long, default_value = "http://127.0.0.1:7788", env = "KARYON_API_URL")]
        api_url: String,
        #[arg(long, env = "KARYON_API_KEY")]
        api_key: Option<String>,
    },
    /// AgentJob orchestration & archived winner artifacts (`karyon job list|get|submit|artifacts`).
    Job {
        #[command(subcommand)]
        action: JobCmd,
    },
    /// Capability approval queue management (`karyon approvals list|approve|deny`).
    Approvals {
        #[command(subcommand)]
        action: ApprovalsCmd,
    },
    /// List or independently verify the governance audit log.
    Audit {
        #[command(subcommand)]
        action: AuditCmd,
    },
    /// Create and inspect shared budget pools.
    Budget {
        #[command(subcommand)]
        action: BudgetCmd,
    },
    /// Durable AgentService management (`karyon service list|get|create|delete`).
    Service {
        #[command(subcommand)]
        action: ServiceCmd,
    },
    /// Live terminal status dashboard (`karyon top`).
    Top {
        #[arg(long, default_value = "http://127.0.0.1:7788", env = "KARYON_API_URL")]
        api_url: String,
        #[arg(long, env = "KARYON_API_KEY")]
        api_key: Option<String>,
        #[arg(long, default_value = "default")]
        namespace: String,
        #[arg(long, default_value_t = false)]
        once: bool,
        #[arg(long, default_value_t = 1000)]
        interval_ms: u64,
    },
}

#[derive(Subcommand)]
enum ClusterCmd {
    Member {
        #[command(subcommand)]
        action: ClusterMemberCmd,
    },
}

#[derive(clap::Args)]
struct ClusterApiArgs {
    #[arg(long, aliases = ["server", "server-url"], env = "KARYON_API_URL", default_value = "http://127.0.0.1:7788")]
    api_url: String,
    #[arg(long, env = "KARYON_API_KEY")]
    api_key: Option<String>,
    /// Trust the cluster CA for HTTPS connections (DER or PEM).
    #[arg(long, env = "KARYON_CA_CERT")]
    ca_cert: Option<PathBuf>,
}

#[derive(Subcommand)]
enum ClusterMemberCmd {
    /// Show the leader, voters, learners and replication progress.
    List {
        #[command(flatten)]
        api: ClusterApiArgs,
    },
    /// Add a learner and wait for it to catch up.
    Add {
        #[arg(long)]
        raft_id: u64,
        #[arg(long)]
        rpc_addr: String,
        #[arg(long)]
        no_wait: bool,
        #[arg(long, default_value_t = 15_000)]
        timeout_ms: u64,
        #[command(flatten)]
        api: ClusterApiArgs,
    },
    /// Promote a learner to a voting member.
    Promote {
        #[arg(long)]
        raft_id: u64,
        #[arg(long)]
        rpc_addr: Option<String>,
        #[arg(long)]
        no_wait: bool,
        #[arg(long, default_value_t = 15_000)]
        timeout_ms: u64,
        #[command(flatten)]
        api: ClusterApiArgs,
    },
    /// Remove a voter or learner.
    Remove {
        #[arg(long)]
        raft_id: u64,
        #[command(flatten)]
        api: ClusterApiArgs,
    },
    /// Replace a cluster member, using an atomic voter swap when promoting a learner.
    Replace {
        #[arg(long)]
        remove_raft_id: u64,
        #[arg(long)]
        add_raft_id: u64,
        #[arg(long)]
        rpc_addr: String,
        #[arg(long, default_value_t = 30_000)]
        timeout_ms: u64,
        #[command(flatten)]
        api: ClusterApiArgs,
    },
}

#[derive(Subcommand)]
enum CertCmd {
    InitCa {
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long)]
        common_name: Option<String>,
        #[arg(long, default_value_t = 3650)]
        valid_days: u32,
        #[arg(long)]
        force: bool,
    },
    IssueServer {
        #[command(flatten)]
        issue: CertIssueArgs,
        #[command(flatten)]
        sans: CertSans,
    },
    IssueRaftPeer {
        #[command(flatten)]
        issue: CertIssueArgs,
        #[arg(long)]
        raft_id: u64,
        #[command(flatten)]
        sans: CertSans,
    },
    IssueNode {
        #[command(flatten)]
        issue: CertIssueArgs,
        #[arg(long)]
        node_id: String,
    },
    /// If both --dns and --ip are omitted, preserve all existing server or Raft peer SANs.
    Rotate(CertRotation),
}

#[derive(clap::Args)]
struct CertIssueArgs {
    #[arg(long)]
    ca_dir: PathBuf,
    #[arg(long)]
    out_dir: PathBuf,
    #[arg(long, default_value_t = 365)]
    valid_days: u32,
}

#[derive(clap::Args)]
struct CertSans {
    #[arg(long, value_delimiter = ',')]
    dns: Vec<String>,
    #[arg(long, value_delimiter = ',')]
    ip: Vec<IpAddr>,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum CertRole {
    Ca,
    Server,
    RaftPeer,
    Node,
}

#[derive(clap::Args)]
struct CertRotation {
    #[arg(long, value_enum)]
    role: CertRole,
    #[arg(long)]
    ca_dir: PathBuf,
    #[arg(long)]
    out_dir: PathBuf,
    #[arg(long)]
    raft_id: Option<u64>,
    #[arg(long)]
    node_id: Option<String>,
    #[command(flatten)]
    sans: CertSans,
    #[arg(long)]
    common_name: Option<String>,
    #[arg(long)]
    valid_days: Option<u32>,
    #[arg(long)]
    finalize_ca: bool,
}

#[derive(Subcommand)]
enum ImageCmd {
    Load {
        archive: PathBuf,
        #[arg(long, default_value = "local/image:latest")]
        image_ref: String,
        #[arg(long, default_value = "/var/lib/karyon")]
        state_dir: PathBuf,
    },
}

#[derive(Subcommand)]
enum DriverCmd {
    Install {
        name: String,
        #[arg(long)]
        from_file: PathBuf,
        #[arg(long)]
        sha256: Option<String>,
        #[arg(long, default_value = "/var/lib/karyon")]
        state_dir: PathBuf,
    },
    Register {
        manifest: PathBuf,
        #[arg(long, default_value = "/var/lib/karyon")]
        state_dir: PathBuf,
    },
    List {
        #[arg(long, default_value = "/var/lib/karyon")]
        state_dir: PathBuf,
    },
}

#[derive(Subcommand)]
enum TokenCmd {
    Create {
        #[arg(long, default_value = "default")]
        namespace: String,
        #[arg(long, default_value = "cli")]
        label: String,
        #[arg(long, default_value_t = false)]
        admin: bool,
        #[arg(long, default_value = "/var/lib/karyon")]
        state_dir: PathBuf,
    },
}

#[derive(Subcommand)]
enum AuthCmd {
    Add {
        credential_id: String,
        #[arg(long)]
        provider: String,
        #[arg(long)]
        secret: String,
        #[arg(long, default_value = "default")]
        namespace: String,
        #[arg(long, default_value = "/var/lib/karyon")]
        state_dir: PathBuf,
    },
    Import {
        file: PathBuf,
        #[arg(long, default_value = "default")]
        namespace: String,
        #[arg(long, default_value = "/var/lib/karyon")]
        state_dir: PathBuf,
    },
}

#[derive(Subcommand)]
enum PluginCmd {
    Push {
        name: String,
        source_dir: PathBuf,
        #[arg(long, default_value = "/var/lib/karyon")]
        state_dir: PathBuf,
    },
}

#[derive(Subcommand)]
enum JobCmd {
    List {
        #[arg(long, default_value = "http://127.0.0.1:7788", env = "KARYON_API_URL")]
        api_url: String,
        #[arg(long, env = "KARYON_API_KEY")]
        api_key: Option<String>,
        #[arg(long, default_value = "default")]
        namespace: String,
        /// Optional offline local state-dir fallback instead of querying Control REST API.
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    Get {
        job_id: String,
        #[arg(long, default_value = "http://127.0.0.1:7788", env = "KARYON_API_URL")]
        api_url: String,
        #[arg(long, env = "KARYON_API_KEY")]
        api_key: Option<String>,
        #[arg(long, default_value = "default")]
        namespace: String,
    },
    Submit {
        #[arg(short = 'f', long)]
        file: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:7788", env = "KARYON_API_URL")]
        api_url: String,
        #[arg(long, env = "KARYON_API_KEY")]
        api_key: Option<String>,
        #[arg(long, default_value = "default")]
        namespace: String,
    },
    Artifacts {
        job_id: String,
        #[arg(long, default_value = "http://127.0.0.1:7788", env = "KARYON_API_URL")]
        api_url: String,
        #[arg(long, env = "KARYON_API_KEY")]
        api_key: Option<String>,
        #[arg(long, default_value = "default")]
        namespace: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ApprovalsCmd {
    List {
        #[arg(long)]
        job_id: Option<String>,
        #[arg(long, default_value = "http://127.0.0.1:7788", env = "KARYON_API_URL")]
        api_url: String,
        #[arg(long, env = "KARYON_API_KEY")]
        api_key: Option<String>,
        #[arg(long, default_value = "default")]
        namespace: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    Approve {
        approval_id: String,
        #[arg(long, default_value = "http://127.0.0.1:7788", env = "KARYON_API_URL")]
        api_url: String,
        #[arg(long, env = "KARYON_API_KEY")]
        api_key: Option<String>,
        #[arg(long, default_value = "default")]
        namespace: String,
    },
    Deny {
        approval_id: String,
        #[arg(long, default_value = "http://127.0.0.1:7788", env = "KARYON_API_URL")]
        api_url: String,
        #[arg(long, env = "KARYON_API_KEY")]
        api_key: Option<String>,
        #[arg(long, default_value = "default")]
        namespace: String,
    },
}

#[derive(Subcommand)]
enum AuditCmd {
    /// Show recent events, or page forward from an exclusive sequence number.
    List {
        #[arg(long, default_value_t = 200)]
        limit: usize,
        #[arg(long)]
        after_seq: Option<u64>,
        /// Emit the complete API envelope as compact JSON.
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        api: ClusterApiArgs,
    },
    /// Recompute the SHA-256 chain from genesis or the archive checkpoint.
    Verify {
        /// Verify a JSON export or event array offline instead of contacting Control.
        #[arg(long)]
        file: Option<PathBuf>,
        #[command(flatten)]
        api: ClusterApiArgs,
    },
}

#[derive(Subcommand)]
enum BudgetCmd {
    /// Create a pool using the current pricing catalog unless overridden.
    Create {
        #[arg(long)]
        pool_id: String,
        #[arg(long)]
        max_cost_micro_usd: u64,
        #[arg(long)]
        pricing_version: Option<String>,
        #[arg(long, default_value = "default")]
        namespace: String,
        #[command(flatten)]
        api: ClusterApiArgs,
    },
    /// Fetch pool balances and outstanding holds.
    Get {
        #[arg(long)]
        pool_id: String,
        #[command(flatten)]
        api: ClusterApiArgs,
    },
}

#[derive(Subcommand)]
enum ServiceCmd {
    List {
        #[arg(long, default_value = "http://127.0.0.1:7788", env = "KARYON_API_URL")]
        api_url: String,
        #[arg(long, env = "KARYON_API_KEY")]
        api_key: Option<String>,
        #[arg(long, default_value = "default")]
        namespace: String,
    },
    Get {
        service_id: String,
        #[arg(long, default_value = "http://127.0.0.1:7788", env = "KARYON_API_URL")]
        api_url: String,
        #[arg(long, env = "KARYON_API_KEY")]
        api_key: Option<String>,
        #[arg(long, default_value = "default")]
        namespace: String,
    },
    Create {
        #[arg(short = 'f', long)]
        file: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:7788", env = "KARYON_API_URL")]
        api_url: String,
        #[arg(long, env = "KARYON_API_KEY")]
        api_key: Option<String>,
        #[arg(long, default_value = "default")]
        namespace: String,
    },
    Delete {
        service_id: String,
        #[arg(long, default_value = "http://127.0.0.1:7788", env = "KARYON_API_URL")]
        api_url: String,
        #[arg(long, env = "KARYON_API_KEY")]
        api_key: Option<String>,
        #[arg(long, default_value = "default")]
        namespace: String,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Both init and enter must dispatch before Tokio starts worker threads.
    #[cfg(target_os = "linux")]
    if let Some(code) = karyon_substrate::maybe_run_capsule_init_from_cli_args() {
        std::process::exit(code);
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async_main())
}

async fn async_main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::RestoreCutpoint {
            cutpoint_dir,
            state_dir,
            raft_id,
            cluster_id,
            manifest_sha256,
        } => {
            let manifest = karyon_control::recovery::restore_raft_voter(
                &cutpoint_dir,
                &state_dir,
                raft_id,
                &cluster_id,
                &manifest_sha256,
            )?;
            println!("{}", serde_json::to_string(&manifest)?);
        }
        Commands::InternalCapsuleInit { .. } => {
            return Err("internal-capsule-init requires Linux".into());
        }
        Commands::InternalCapsuleEnter { .. } => {
            return Err("internal-capsule-enter requires Linux".into());
        }
        Commands::InternalShim {
            capsule,
            epoch,
            sock,
            config,
        } => {
            run_internal_shim_daemon_with_config(capsule, epoch, sock, config).await?;
        }
        Commands::InternalDriverWorker { home, workspace } => {
            karyon_drivers::run_worker_stdio_loop(&home, &workspace)?;
        }
        Commands::Up {
            listen,
            raft_listen,
            state_dir,
            node_id,
            api_key,
            http_tls,
            wsl_bridge,
            wsl_distro,
            dev_unisolated,
        } => {
            #[cfg(target_os = "windows")]
            if wsl_bridge || !dev_unisolated {
                let ext4 = state_dir.to_string_lossy();
                let linux_state = if ext4.starts_with('/') && !ext4.starts_with("/mnt/") {
                    ext4.into_owned()
                } else {
                    "/var/lib/karyon".to_owned()
                };
                wsl_bridge::launch_windows_wsl_bridge(
                    wsl_distro.as_deref(),
                    listen,
                    "karyon",
                    &linux_state,
                )
                .await?;
                return Ok(());
            }
            #[cfg(not(target_os = "windows"))]
            {
                let _ = (wsl_bridge, wsl_distro);
            }
            run_up(
                listen,
                raft_listen,
                state_dir,
                NodeId::new(node_id),
                api_key,
                http_tls,
                dev_unisolated,
            )
            .await?;
        }
        Commands::Server {
            http_listen,
            tunnel_listen,
            raft_id,
            raft_listen,
            peers,
            bootstrap,
            state_dir,
            tls_dir,
            tls_server_name,
            api_key,
            http_tls,
            max_inflight_requests,
            tenant_rate_limit_rps,
            tenant_rate_limit_burst,
        } => {
            let certs = tls_dir.unwrap_or_else(|| state_dir.join("tls"));
            run_server(
                http_listen,
                tunnel_listen,
                raft_id,
                raft_listen,
                peers,
                bootstrap,
                state_dir,
                certs,
                tls_server_name,
                api_key,
                http_tls,
                GatewayAdmissionConfig {
                    max_inflight_requests,
                    tenant_rate_limit_rps,
                    tenant_rate_limit_burst,
                },
            )
            .await?;
        }
        Commands::Node {
            action,
            server_addr,
            server_addrs,
            tls_server_name,
            metrics_listen,
            state_dir,
            node_id,
            tls_dir,
            reconnect_backoff_ms,
            dev_unisolated,
        } => {
            if let Some(action) = action {
                let (verb, options) = match action {
                    NodeAction::Cordon(args) => ("cordon", args),
                    NodeAction::Uncordon(args) => ("uncordon", args),
                    NodeAction::Drain(args) => ("drain", args),
                };
                return commands::cmd_node_maintenance(verb, options).await;
            }
            let certs = tls_dir.unwrap_or_else(|| state_dir.join("tls"));
            let seeds = if server_addrs.is_empty() {
                vec![server_addr]
            } else {
                server_addrs
            };
            run_node(
                seeds,
                metrics_listen,
                state_dir,
                NodeId::new(node_id),
                certs,
                tls_server_name,
                reconnect_backoff_ms.max(20),
                dev_unisolated,
            )
            .await?;
        }
        Commands::Cert { action } => commands::cmd_cert(action)?,
        Commands::Cluster {
            action: ClusterCmd::Member { action },
        } => commands::cmd_cluster_member(action).await?,
        Commands::Image { action } => match action {
            ImageCmd::Load {
                archive,
                image_ref,
                state_dir,
            } => commands::cmd_image_load(&state_dir, &archive, &image_ref).await?,
        },
        Commands::Driver { action } => match action {
            DriverCmd::Install {
                name,
                from_file,
                sha256,
                state_dir,
            } => commands::cmd_driver_install(&state_dir, &name, &from_file, sha256.as_deref())?,
            DriverCmd::Register {
                manifest,
                state_dir,
            } => commands::cmd_driver_register(&state_dir, &manifest)?,
            DriverCmd::List { state_dir } => commands::cmd_driver_list(&state_dir)?,
        },
        Commands::Token { action } => match action {
            TokenCmd::Create {
                namespace,
                label,
                admin,
                state_dir,
            } => commands::cmd_token_create(&state_dir, &namespace, &label, admin)?,
        },
        Commands::Auth { action } => match action {
            AuthCmd::Add {
                credential_id,
                provider,
                secret,
                namespace,
                state_dir,
            } => {
                commands::cmd_auth_add(&state_dir, &namespace, &credential_id, &provider, &secret)?
            }
            AuthCmd::Import {
                file,
                namespace,
                state_dir,
            } => commands::cmd_auth_import(&state_dir, &namespace, &file)?,
        },
        Commands::Plugin { action } => match action {
            PluginCmd::Push {
                name,
                source_dir,
                state_dir,
            } => commands::cmd_plugin_push(&state_dir, &name, &source_dir)?,
        },
        Commands::Apply {
            file,
            api_url,
            api_key,
        } => commands::cmd_apply(&api_url, api_key.as_deref(), &file).await?,
        Commands::Exec {
            stdin,
            tty,
            namespace,
            api_url,
            api_key,
            capsule_id,
            command,
        } => {
            commands::cmd_exec(
                &api_url,
                api_key.as_deref(),
                &namespace,
                &capsule_id,
                stdin,
                tty,
                command,
            )
            .await?
        }
        Commands::PortForward {
            capsule_id,
            port,
            bind,
            probe_only,
            namespace,
            api_url,
            api_key,
        } => {
            commands::cmd_port_forward(
                &api_url,
                api_key.as_deref(),
                &namespace,
                &capsule_id,
                &port,
                &bind,
                probe_only,
            )
            .await?
        }
        Commands::Job { action } => match action {
            JobCmd::List {
                api_url,
                api_key,
                namespace,
                state_dir,
            } => {
                if let Some(sd) = state_dir {
                    commands::cmd_job_list(&sd)?;
                } else {
                    commands::cmd_job_list_api(&api_url, api_key.as_deref(), &namespace).await?;
                }
            }
            JobCmd::Get {
                job_id,
                api_url,
                api_key,
                namespace,
            } => {
                commands::cmd_job_get_api(&api_url, api_key.as_deref(), &namespace, &job_id)
                    .await?;
            }
            JobCmd::Submit {
                file,
                api_url,
                api_key,
                namespace,
            } => {
                commands::cmd_job_submit_api(&api_url, api_key.as_deref(), &namespace, &file)
                    .await?;
            }
            JobCmd::Artifacts {
                job_id,
                api_url,
                api_key,
                namespace,
                state_dir,
            } => {
                if let Some(sd) = state_dir {
                    commands::cmd_job_artifacts(&sd, &job_id)?;
                } else {
                    commands::cmd_job_artifacts_api(
                        &api_url,
                        api_key.as_deref(),
                        &namespace,
                        &job_id,
                    )
                    .await?;
                }
            }
        },
        Commands::Approvals { action } => match action {
            ApprovalsCmd::List {
                job_id,
                api_url,
                api_key,
                namespace,
                state_dir,
            } => {
                if let Some(sd) = state_dir {
                    commands::cmd_approvals_list(&sd)?;
                } else {
                    commands::cmd_approvals_list_api(
                        &api_url,
                        api_key.as_deref(),
                        &namespace,
                        job_id.as_deref(),
                    )
                    .await?;
                }
            }
            ApprovalsCmd::Approve {
                approval_id,
                api_url,
                api_key,
                namespace,
            } => {
                commands::cmd_approvals_approve_api(
                    &api_url,
                    api_key.as_deref(),
                    &namespace,
                    &approval_id,
                )
                .await?;
            }
            ApprovalsCmd::Deny {
                approval_id,
                api_url,
                api_key,
                namespace,
            } => {
                commands::cmd_approvals_deny_api(
                    &api_url,
                    api_key.as_deref(),
                    &namespace,
                    &approval_id,
                )
                .await?;
            }
        },
        Commands::Audit { action } => commands::cmd_audit(action).await?,
        Commands::Budget { action } => commands::cmd_budget(action).await?,
        Commands::Service { action } => match action {
            ServiceCmd::List {
                api_url,
                api_key,
                namespace,
            } => {
                commands::cmd_service_list_api(&api_url, api_key.as_deref(), &namespace).await?;
            }
            ServiceCmd::Get {
                service_id,
                api_url,
                api_key,
                namespace,
            } => {
                commands::cmd_service_get_api(
                    &api_url,
                    api_key.as_deref(),
                    &namespace,
                    &service_id,
                )
                .await?;
            }
            ServiceCmd::Create {
                file,
                api_url,
                api_key,
                namespace,
            } => {
                commands::cmd_service_create_api(&api_url, api_key.as_deref(), &namespace, &file)
                    .await?;
            }
            ServiceCmd::Delete {
                service_id,
                api_url,
                api_key,
                namespace,
            } => {
                commands::cmd_service_delete_api(
                    &api_url,
                    api_key.as_deref(),
                    &namespace,
                    &service_id,
                )
                .await?;
            }
        },
        Commands::Top {
            api_url,
            api_key,
            namespace,
            once,
            interval_ms,
        } => {
            tui_top::run_top_command(&api_url, api_key.as_deref(), &namespace, once, interval_ms)
                .await?
        }
    }
    Ok(())
}

fn build_auth_config(control: &ControlService, api_key: Option<String>) -> HttpAuthConfig {
    let admin = api_key.filter(|k| !k.trim().is_empty());
    HttpAuthConfig::with_durable_auth(control.api_keys().clone(), admin)
}

async fn wait_for_shutdown_signal() -> &'static str {
    let interrupt = async {
        match tokio::signal::ctrl_c().await {
            Ok(()) => "SIGINT",
            Err(error) => {
                tracing::error!(%error, "cannot listen for SIGINT");
                "signal listener failure"
            }
        }
    };
    #[cfg(unix)]
    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(mut terminate) => {
            return tokio::select! {
                signal = interrupt => signal,
                _ = terminate.recv() => "SIGTERM",
            };
        }
        Err(error) => tracing::warn!(%error, "cannot listen for SIGTERM"),
    }
    interrupt.await
}

async fn abort_and_join(task: tokio::task::JoinHandle<()>) {
    task.abort();
    let _ = task.await;
}

async fn serve_control_until_shutdown(
    listener: tokio::net::TcpListener,
    control: &Arc<ControlService>,
    auth: HttpAuthConfig,
    tls: Option<&MtlsClusterBundle>,
    reload_certs_from: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let https_config = tls
        .map(|bundle| match reload_certs_from {
            Some(dir) => bundle.build_reloadable_https_server_config(dir),
            None => bundle.build_https_server_config(),
        })
        .transpose()?;
    let shutdown_flag = Arc::new(AtomicBool::new(false));
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let mut http_stop = stop_rx.clone();
    let router =
        build_http_router_with_auth_and_shutdown(control.clone(), auth, shutdown_flag.clone());
    let signal_task = tokio::spawn(async move {
        let signal = wait_for_shutdown_signal().await;
        tracing::info!("karyon server received {signal}; marking /readyz not-ready and draining");
        shutdown_flag.store(true, Ordering::SeqCst);
        let _ = stop_tx.send(true);
    });

    let shutdown = async move {
        let _ = http_stop.changed().await;
    };
    let server = async move {
        if let Some(config) = https_config {
            serve_router_with_tls_graceful(listener, router, config, shutdown).await
        } else {
            axum::serve(listener, router)
                .with_graceful_shutdown(shutdown)
                .await
        }
    };
    tokio::pin!(server);
    let result = tokio::select! {
        result = &mut server => result,
        _ = stop_rx.changed() => {
            match tokio::time::timeout(Duration::from_secs(3), server).await {
                Ok(result) => result,
                Err(_) => {
                    tracing::warn!("HTTP drain exceeded three seconds");
                    Ok(())
                }
            }
        }
    };
    abort_and_join(signal_task).await;
    Ok(result?)
}

async fn drop_node_for_shutdown(node: Arc<KaryonNode>) {
    let weak = Arc::downgrade(&node);
    drop(node);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    while weak.strong_count() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    if weak.strong_count() > 0 {
        tracing::warn!("node still has active tasks at the end of shutdown");
    }
}

async fn run_up(
    listen: SocketAddr,
    raft_listen: SocketAddr,
    state_dir: PathBuf,
    node_id: NodeId,
    api_key: Option<String>,
    http_tls: bool,
    dev_unisolated: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // Fail-Closed Linux isolation preflight runs FIRST, before touching disk or binding ports!
    ensure_platform_isolation_preflight(&state_dir, dev_unisolated)?;
    #[cfg(target_os = "linux")]
    karyon_node::shim::validate_state_dir_for_shims(&state_dir)?;
    std::fs::create_dir_all(&state_dir)?;

    let tls_dir = state_dir.join("tls");
    let bundle = MtlsClusterBundle::load_or_create_for_server(&tls_dir)?;

    let journal = Arc::new(NodeOperationalJournal::open(
        &state_dir.join("node-journal.sqlite"),
    )?);
    let substrate: Arc<dyn Substrate> =
        build_platform_substrate(&state_dir, journal.clone(), dev_unisolated)?;

    let raft_cfg = RaftControlConfig::single_node(state_dir.clone(), raft_listen)
        .with_tls(bundle.load_or_build_raft_peer_tls(&tls_dir, 1, None, None)?);
    let raft_node = RaftControlNode::start(
        raft_cfg,
        Arc::new(SystemClock),
        NetworkFaultController::new(),
    )
    .await?;
    raft_node.initialize_single_node().await?;
    let _ = raft_node.wait_for_leader(Duration::from_secs(5)).await;
    let signer = load_or_create_token_signer(&tls_dir)?;
    let verifier = signer.verifier();
    let control = raft_service(
        raft_node.clone(),
        signer,
        &state_dir,
        Some(&bundle.ca_cert_der),
    )?;
    let volumes_path = state_dir.join("volumes.json");
    if volumes_path.is_file() {
        control.load_host_volumes_from_file(&volumes_path)?;
    }

    let image_store = Arc::new(CasImageStore::new(
        state_dir.join("oci-cas"),
        2 * 1024 * 1024 * 1024,
        vec![],
        Arc::new(HttpRegistryFetcher::new()?),
    )?);
    image_store.set_eviction_paused(true);
    let broker = Arc::new(CapsuleBrokerRegistry::new_with_verifier(
        verifier,
        state_dir.join("run/capsules"),
    )?);
    let hub = KaryonNode::production_hub(&state_dir)?;

    let node = KaryonNode::new(
        node_id.clone(),
        state_dir.join("node-runtime"),
        substrate,
        image_store,
        journal,
        broker,
        hub,
        std::env::current_exe().ok(),
    )?;
    if volumes_path.is_file() {
        node.load_host_volumes_from_file(&volumes_path)?;
    }
    node.set_enforce_registered_volumes(!dev_unisolated);
    node.start_runtime(&state_dir, commands::load_or_create_vault_key(&state_dir)?)
        .await?;
    if !dev_unisolated && let Ok(exe) = std::env::current_exe() {
        node.enable_detached_shims(DetachedShimRuntimeConfig {
            shim_bin: exe,
            drivers_root: state_dir.join("drivers"),
            custom_manifest_dir: None,
        });
    }
    let unresolved = node.recover_from_journal().await?;
    node.set_isolation_ready(true);

    let (tx_c2n, rx_c2n) = tokio::sync::mpsc::unbounded_channel();
    let (tx_n2c, rx_n2c) = tokio::sync::mpsc::unbounded_channel();
    control.set_local_data_plane_opener(node.local_data_plane_opener());
    control
        .attach_node_durable(node_id, node.instance_id().to_owned(), tx_c2n, rx_n2c)
        .await?;
    let node_loop = node.spawn_control_loop(tx_n2c, rx_c2n, unresolved);
    let listener = tokio::net::TcpListener::bind(listen).await?;
    let use_tls = http_tls || !listen.ip().is_loopback();
    let scheme = if use_tls { "https" } else { "http" };
    tracing::info!(
        "karyon up listening on {scheme}://{listen} (mTLS openraft on {})",
        raft_node.bound_addr()
    );
    let result = serve_control_until_shutdown(
        listener,
        &control,
        build_auth_config(&control, api_key),
        use_tls.then_some(&bundle),
        None,
    )
    .await;
    node.graceful_shutdown().await;
    abort_and_join(node_loop).await;
    raft_node.shutdown().await;
    drop(control);
    drop(raft_node);
    drop_node_for_shutdown(node).await;
    result
}

fn raft_service(
    raft: Arc<RaftControlNode>,
    signer: CapsuleTokenSigner,
    state: &std::path::Path,
    ca_cert_der: Option<&[u8]>,
) -> Result<Arc<ControlService>, Box<dyn std::error::Error>> {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    digest.update(b"karyon/cas-peer/v1");
    digest.update(signer.secret_bytes());
    let mut cas = karyon_control::ReplicatedCasStore::open(
        raft.node_id(),
        state.join("cas"),
        Default::default(),
        None,
    )?
    .with_peer_token(hex::encode(digest.finalize()));
    if let Some(ca_der) = ca_cert_der {
        cas = cas.with_cluster_ca_cert(ca_der)?;
    }
    let control = ControlService::new_with_raft(raft, signer);
    control.set_workload_cas(Arc::new(cas))?;
    Ok(control)
}

fn parse_raft_peers(
    peers: &[String],
    self_id: u64,
    self_addr: SocketAddr,
) -> Result<BTreeMap<u64, RaftPeerNode>, Box<dyn std::error::Error>> {
    let mut map = BTreeMap::new();
    map.insert(self_id, RaftPeerNode::new(self_addr.to_string()));
    for raw in peers {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (id_s, addr_s) = trimmed.split_once('=').ok_or_else(|| {
            format!("invalid --peers entry '{trimmed}', expected <id>=<host:port>")
        })?;
        let id: u64 = id_s
            .trim()
            .parse()
            .map_err(|_| format!("invalid peer raft node id '{id_s}'"))?;
        map.insert(id, RaftPeerNode::new(addr_s.trim().to_owned()));
    }
    Ok(map)
}

fn advertised_http_addr(
    bound: SocketAddr,
    own_peer: Option<&RaftPeerNode>,
) -> Result<String, axum::http::uri::InvalidUri> {
    if bound.ip().is_unspecified()
        && let Some(peer) = own_peer
    {
        let authority = peer.rpc_addr.parse::<axum::http::uri::Authority>()?;
        return Ok(format!("{}:{}", authority.host(), bound.port()));
    }
    Ok(bound.to_string())
}

#[allow(clippy::too_many_arguments)]
async fn run_server(
    http_listen: SocketAddr,
    tunnel_listen: SocketAddr,
    raft_id: u64,
    raft_listen: SocketAddr,
    peers: Vec<String>,
    bootstrap: Option<bool>,
    state_dir: PathBuf,
    tls_dir: PathBuf,
    tls_server_name: Option<String>,
    api_key: Option<String>,
    http_tls: bool,
    admission: GatewayAdmissionConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(&state_dir)?;
    let bundle = MtlsClusterBundle::load_or_create_for_server(&tls_dir)?;

    let mut raft_cfg = RaftControlConfig::single_node(state_dir.clone(), raft_listen)
        .with_tls(bundle.load_or_build_raft_peer_tls(&tls_dir, raft_id, None, tls_server_name)?);
    raft_cfg.node_id = raft_id;
    let raft_node = RaftControlNode::start(
        raft_cfg,
        Arc::new(SystemClock),
        NetworkFaultController::new(),
    )
    .await?;

    let peer_map = parse_raft_peers(&peers, raft_id, raft_node.bound_addr())?;
    let http_listener = tokio::net::TcpListener::bind(http_listen).await?;
    let advertised = advertised_http_addr(http_listener.local_addr()?, peer_map.get(&raft_id))?;
    let already_initialized = raft_node.is_initialized().await?;
    if bootstrap.unwrap_or(!already_initialized && raft_id == 1)
        && let Err(error) = raft_node.bootstrap_cluster(peer_map).await
    {
        raft_node.shutdown().await;
        return Err(error.into());
    }

    let signer = load_or_create_token_signer(&tls_dir)?;
    let control = raft_service(
        raft_node.clone(),
        signer,
        &state_dir,
        Some(&bundle.ca_cert_der),
    )?;
    let volumes_path = state_dir.join("volumes.json");
    if volumes_path.is_file() {
        control.load_host_volumes_from_file(&volumes_path)?;
    }
    let tls_srv = bundle.build_reloadable_server_config(&tls_dir)?;

    let use_http_tls = http_tls || !http_listen.ip().is_loopback();
    let scheme = if use_http_tls { "https" } else { "http" };
    let advertised_url = format!("{scheme}://{advertised}");
    control.set_public_endpoint(advertised_url.clone())?;

    let tunnel_listener = tokio::net::TcpListener::bind(tunnel_listen).await?;
    let ctrl_for_tun = control.clone();
    let data_control = control.clone();
    let tunnel_task = tokio::spawn(
        karyon_control::tunnel_hub::serve_dual_plane_mtls_acceptor_bound(
            tunnel_listener,
            tls_srv,
            move |nid, inst, _conn_epoch, tx, rx| {
                let control = ctrl_for_tun.clone();
                tokio::spawn(async move {
                    if let Err(e) = control.attach_node_durable(nid, inst, tx, rx).await {
                        tracing::warn!("Node registration failed: {e}");
                    }
                });
            },
            move |dp| data_control.register_data_plane(dp),
            |_node, _epoch, _stream| {},
        ),
    );

    let cas_control = control.clone();
    let cas_url = advertised_url.clone();
    let cas_task = tokio::spawn(async move {
        loop {
            if cas_control
                .propose(karyon_control::ControlCommand::AdvertiseCasPeer {
                    server_id: raft_id,
                    url: cas_url.clone(),
                })
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
    tracing::info!(
        "karyon server on {advertised_url}, mTLS/Yamux on {tunnel_listen}, mTLS OpenRaft node {raft_id} on {}",
        raft_node.bound_addr()
    );
    let result = serve_control_until_shutdown(
        http_listener,
        &control,
        build_auth_config(&control, api_key).with_admission(admission),
        use_http_tls.then_some(&bundle),
        Some(&tls_dir),
    )
    .await;
    abort_and_join(tunnel_task).await;
    abort_and_join(cas_task).await;
    raft_node.shutdown().await;
    drop(control);
    drop(raft_node);
    result
}

#[allow(clippy::too_many_arguments)]
async fn run_node(
    server_addrs: Vec<String>,
    metrics_listen: Option<SocketAddr>,
    state_dir: PathBuf,
    node_id: NodeId,
    tls_dir: PathBuf,
    tls_server_name: Option<String>,
    initial_backoff_ms: u64,
    dev_unisolated: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // Fail-Closed Linux isolation preflight runs FIRST, before touching disk or dialing Control!
    ensure_platform_isolation_preflight(&state_dir, dev_unisolated)?;
    #[cfg(target_os = "linux")]
    karyon_node::shim::validate_state_dir_for_shims(&state_dir)?;
    std::fs::create_dir_all(&state_dir)?;
    let journal = Arc::new(NodeOperationalJournal::open(
        &state_dir.join("node-journal.sqlite"),
    )?);
    let substrate: Arc<dyn Substrate> =
        build_platform_substrate(&state_dir, journal.clone(), dev_unisolated)?;
    let image_store = Arc::new(CasImageStore::new(
        state_dir.join("oci-cas"),
        2 * 1024 * 1024 * 1024,
        vec![],
        Arc::new(HttpRegistryFetcher::new()?),
    )?);
    image_store.set_eviction_paused(true);
    // K09/K10: Load per-Node mTLS identity (never requires Control's server.key.der when
    // pre-provisioned) and public-key-only Ed25519 Capsule Token verifier.
    MtlsClusterBundle::load_or_provision_node_identity(&tls_dir, &node_id)?
        .build_client_config()?;
    let verifier = load_token_verifier(&tls_dir)?;
    let broker = Arc::new(CapsuleBrokerRegistry::new_with_verifier(
        verifier,
        state_dir.join("run/capsules"),
    )?);
    let hub = KaryonNode::production_hub(&state_dir)?;
    let node = KaryonNode::new(
        node_id.clone(),
        state_dir.join("node-runtime"),
        substrate,
        image_store,
        journal,
        broker,
        hub,
        std::env::current_exe().ok(),
    )?;
    let volumes_path = state_dir.join("volumes.json");
    if volumes_path.is_file() {
        node.load_host_volumes_from_file(&volumes_path)?;
    }
    node.set_enforce_registered_volumes(!dev_unisolated);
    node.start_runtime(&state_dir, commands::load_or_create_vault_key(&state_dir)?)
        .await?;
    if !dev_unisolated && let Ok(exe) = std::env::current_exe() {
        node.enable_detached_shims(DetachedShimRuntimeConfig {
            shim_bin: exe,
            drivers_root: state_dir.join("drivers"),
            custom_manifest_dir: None,
        });
    }
    let _ = node.recover_from_journal().await?;
    node.set_isolation_ready(true);
    let metrics_task = if let Some(addr) = metrics_listen {
        let weak = Arc::downgrade(&node);
        let metrics_id = node_id.0.clone();
        let (bound, handle) = karyon_node::metrics::spawn_node_metrics_server_with_readiness(
            addr,
            node_id.0.clone(),
            node.metrics().clone(),
            move || match weak.upgrade() {
                Some(node) => node.readiness_snapshot(),
                None => karyon_node::daemon::NodeReadinessSnapshot {
                    ready: false,
                    role: "node".into(),
                    node_id: metrics_id.clone(),
                    connected: false,
                    lease_valid: false,
                    drained: false,
                    isolation_ready: false,
                    shutting_down: true,
                    reason: Some("shutting_down".into()),
                },
            },
        )
        .await?;
        tracing::info!(
            "karyon node '{}' Prometheus metrics on http://{bound}/metrics",
            node_id.0
        );
        Some(handle)
    } else {
        None
    };

    let max_backoff_ms = 2_000u64.max(initial_backoff_ms);
    let mut backoff_ms = initial_backoff_ms;
    let mut seed_idx = 0usize;
    let mut conn_epoch = 0u64;

    let signal = wait_for_shutdown_signal();
    tokio::pin!(signal);
    let (received, active_tunnel) = loop {
        let target_addr = &server_addrs[seed_idx % server_addrs.len()];
        seed_idx = seed_idx.wrapping_add(1);
        conn_epoch = conn_epoch.saturating_add(1);
        let tunnel = tokio::select! {
            biased;
            sig = &mut signal => break (sig, None),
            tunnel = dial_node_tunnel(
                target_addr, tls_server_name.as_deref(), &tls_dir, &node_id, node.instance_id(), conn_epoch,
            ) => tunnel,
        };
        match tunnel {
            Ok(mut tun) => {
                backoff_ms = initial_backoff_ms;
                let unresolved = node
                    .journal()
                    .list_unresolved_fork_ops()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|r| r.fork_key)
                    .collect();
                tracing::info!(
                    "karyon node '{}' connected to {target_addr} (dual-plane epoch={})",
                    node_id.0,
                    tun.conn_epoch
                );
                let (rx_from_control, inbound_data_streams) = tun.take_receivers();
                let mut control_loop =
                    node.spawn_control_loop(tun.tx_to_control.clone(), rx_from_control, unresolved);
                let mut data_loop = node.spawn_data_plane_loop(inbound_data_streams);
                tokio::select! {
                    biased;
                    sig = &mut signal => break (sig, Some((control_loop, data_loop, tun))),
                    _ = &mut control_loop => abort_and_join(data_loop).await,
                    _ = &mut data_loop => abort_and_join(control_loop).await,
                }
                tun.shutdown_and_join().await;
                tracing::warn!(
                    "karyon node '{}' tunnel closed; reconnecting in {}ms",
                    node_id.0,
                    backoff_ms
                );
            }
            Err(err) => {
                tracing::warn!(
                    "karyon node '{}' dial to {target_addr} failed ({err}); retrying in {}ms",
                    node_id.0,
                    backoff_ms
                );
            }
        }
        tokio::select! {
            biased;
            sig = &mut signal => break (sig, None),
            _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
        }
        backoff_ms = (backoff_ms.saturating_mul(2)).min(max_backoff_ms);
    };
    tracing::info!(
        "karyon node '{}' received {received}; detaching shims",
        node_id.0
    );
    node.graceful_shutdown().await;
    if let Some((control_loop, data_loop, tun)) = active_tunnel {
        abort_and_join(control_loop).await;
        abort_and_join(data_loop).await;
        tun.shutdown_and_join().await;
    }
    if let Some(task) = metrics_task {
        abort_and_join(task).await;
    }
    drop_node_for_shutdown(node).await;
    Ok(())
}

async fn dial_node_tunnel(
    target: &str,
    server_name_override: Option<&str>,
    tls_dir: &Path,
    node_id: &NodeId,
    instance_id: &str,
    conn_epoch: u64,
) -> Result<karyon_node::DualPlaneTunnelHandle, Box<dyn std::error::Error>> {
    let tls = MtlsClusterBundle::load_or_provision_node_identity(tls_dir, node_id)?
        .build_client_config()?;
    let name = karyon_control::mtls::resolve_tls_server_name(target, server_name_override)?;
    let addrs = tokio::net::lookup_host(target).await?.collect::<Vec<_>>();
    Ok(connect_dual_plane_mtls(
        &addrs,
        &name.to_str(),
        tls,
        node_id.clone(),
        instance_id.to_owned(),
        conn_epoch,
    )
    .await?)
}

fn load_or_create_token_signer(
    dir: &std::path::Path,
) -> Result<CapsuleTokenSigner, Box<dyn std::error::Error>> {
    ensure_secret_dir_0700(dir)?;
    let key_path = dir.join("capsule-token.ed25519.key");
    let pub_path = dir.join("capsule-token.ed25519.pub");
    if key_path.exists() {
        let bytes = std::fs::read(&key_path)?;
        if bytes.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            let signer = CapsuleTokenSigner::from_secret_bytes(arr);
            // Enforce 0600 permissions even on pre-existing key files and publish `.pub` for Nodes.
            write_secret_file_0600(&key_path, &arr)?;
            if !pub_path.exists() {
                std::fs::write(&pub_path, signer.verifier().public_bytes())?;
            }
            return Ok(signer);
        }
    }
    let signer = CapsuleTokenSigner::generate();
    write_secret_file_0600(&key_path, &signer.secret_bytes())?;
    std::fs::write(&pub_path, signer.verifier().public_bytes())?;
    Ok(signer)
}

/// Loads ONLY the Ed25519 public verifying key on execution Nodes (`K10`), so compromised
/// Node hosts never hold the Control Plane's token signing private key.
fn load_token_verifier(
    dir: &std::path::Path,
) -> Result<CapsuleTokenVerifier, Box<dyn std::error::Error>> {
    let pub_path = dir.join("capsule-token.ed25519.pub");
    if pub_path.exists() {
        let bytes = std::fs::read(&pub_path)?;
        if bytes.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            return Ok(CapsuleTokenVerifier::from_public_bytes(arr)?);
        }
        return Err(format!(
            "invalid capsule-token.ed25519.pub length ({} bytes, expected 32)",
            bytes.len()
        )
        .into());
    }
    // Single-host co-located fallback: if only the legacy `.key` exists, derive public verifier
    // in memory without ever generating a private key on a Node.
    let key_path = dir.join("capsule-token.ed25519.key");
    if key_path.exists() {
        let bytes = std::fs::read(&key_path)?;
        if bytes.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            return Ok(CapsuleTokenSigner::from_secret_bytes(arr).verifier());
        }
    }
    Err(format!(
        "missing Ed25519 public verifying key '{}' for Node Capsule Token verification (K10)",
        pub_path.display()
    )
    .into())
}

#[cfg(target_os = "linux")]
fn configured_thin_pool() -> Option<String> {
    std::env::var("KARYON_THIN_POOL")
        .ok()
        .filter(|pool| !pool.is_empty())
}

fn ensure_platform_isolation_preflight(
    state_dir: &std::path::Path,
    dev_unisolated: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if dev_unisolated {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        let probe_dir = if state_dir.exists() {
            state_dir
        } else {
            state_dir.parent().unwrap_or(std::path::Path::new("/"))
        };
        karyon_substrate::preflight_check_with_options(
            probe_dir,
            karyon_substrate::DEFAULT_CGROUP_SLICE,
            configured_thin_pool().is_none(),
        )
        .ensure_ready()?;
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = state_dir;
        Err(
            "Fail-Closed: linux-native Capsule containment requires Linux root (or Windows WSL2 bridge). Pass --dev-unisolated ONLY for local unisolated development."
                .into(),
        )
    }
}

fn build_platform_substrate(
    state_dir: &std::path::Path,
    journal: Arc<NodeOperationalJournal>,
    dev_unisolated: bool,
) -> Result<Arc<dyn Substrate>, Box<dyn std::error::Error>> {
    if dev_unisolated {
        tracing::warn!(
            "RUNNING IN EXPLICIT --dev-unisolated MODE (FakeMemorySubstrate): NO Linux container/cgroup/seccomp isolation!"
        );
        return Ok(Arc::new(FakeMemorySubstrate::new(
            state_dir.join("substrate"),
            journal,
        )?));
    }

    #[cfg(target_os = "linux")]
    {
        // Each adapter also checks its required primitives against the substrate directory.
        if let Some(pool) = configured_thin_pool() {
            return Ok(Arc::new(
                karyon_substrate::LinuxNamespaceAdapter::new_dm_thin(
                    state_dir.join("substrate"),
                    journal,
                    pool,
                )?,
            ));
        }
        let quota_mode = std::env::var_os("KARYON_PROJECT_QUOTA_MOUNT").map_or(
            karyon_substrate::QuotaBackingMode::DirectoryTracked,
            |path| karyon_substrate::QuotaBackingMode::XfsProjectQuota {
                backing_mount: path.into(),
            },
        );
        let adapter = karyon_substrate::LinuxNamespaceAdapter::new(
            state_dir.join("substrate"),
            journal,
            quota_mode,
        )?;
        Ok(Arc::new(adapter))
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (state_dir, journal);
        Err(
            "Fail-Closed: linux-native Capsule containment requires Linux root (or Windows WSL2 bridge). Pass --dev-unisolated ONLY for local unisolated development."
                .into(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::tui_top::render_top_frame;
    use super::wsl_bridge::{build_wsl_up_plan, parse_wsl_list_verbose, verify_version_match};
    use karyon_schema::{
        BudgetPoolId, CapsuleId, CapsuleLifecycle, CapsuleRecord, Epoch, Namespace, NodeId,
    };

    #[test]
    fn node_accepts_comma_separated_and_repeated_server_addrs() {
        use clap::Parser;

        let cli = super::Cli::try_parse_from([
            "karyon",
            "node",
            "--server-addrs",
            "one:7789,two:7789",
            "--server-addrs",
            "three:7789",
        ])
        .expect("parse node tunnel seeds");
        let super::Commands::Node { server_addrs, .. } = cli.command else {
            panic!("expected node");
        };
        assert_eq!(server_addrs, ["one:7789", "two:7789", "three:7789"]);
    }

    #[test]
    fn server_parses_http_admission_limits() {
        use clap::Parser;

        let cli = super::Cli::try_parse_from([
            "karyon",
            "server",
            "--max-inflight-requests",
            "128",
            "--tenant-rate-limit-rps",
            "50",
            "--tenant-rate-limit-burst",
            "75",
        ])
        .expect("parse server admission limits");
        let super::Commands::Server {
            max_inflight_requests,
            tenant_rate_limit_rps,
            tenant_rate_limit_burst,
            ..
        } = cli.command
        else {
            panic!("expected server");
        };
        assert_eq!(max_inflight_requests, Some(128));
        assert_eq!(tenant_rate_limit_rps, Some(50));
        assert_eq!(tenant_rate_limit_burst, Some(75));
    }

    #[test]
    fn server_bootstrap_parses_explicit_and_implicit_modes() {
        use clap::Parser;

        for (options, expected) in [
            (&[][..], None),
            (&["--bootstrap"][..], Some(true)),
            (&["--bootstrap=true"][..], Some(true)),
            (&["--bootstrap=false"][..], Some(false)),
        ] {
            let cli = super::Cli::try_parse_from(
                ["karyon", "server"]
                    .into_iter()
                    .chain(options.iter().copied()),
            )
            .expect("parse server command");
            let super::Commands::Server { bootstrap, .. } = cli.command else {
                panic!("expected server");
            };
            assert_eq!(bootstrap, expected);
        }
    }

    #[test]
    fn cluster_member_cli_parses_api_options_and_membership_actions() {
        use super::{Cli, ClusterCmd, ClusterMemberCmd, Commands};
        use clap::Parser;

        let parse = |args: &[&str]| {
            let cli = Cli::try_parse_from(
                ["karyon", "cluster", "member"]
                    .into_iter()
                    .chain(args.iter().copied()),
            )
            .expect("parse cluster member command");
            let Commands::Cluster {
                action: ClusterCmd::Member { action },
            } = cli.command
            else {
                panic!("expected cluster member");
            };
            action
        };
        for flag in ["--api-url", "--server", "--server-url"] {
            let ClusterMemberCmd::List { api } = parse(&[
                "list",
                flag,
                "https://control.test",
                "--ca-cert",
                "ca.pem",
                "--api-key",
                "admin",
            ]) else {
                panic!("expected list");
            };
            assert_eq!(api.api_url, "https://control.test");
            assert_eq!(api.ca_cert.as_deref(), Some(std::path::Path::new("ca.pem")));
            assert_eq!(api.api_key.as_deref(), Some("admin"));
        }
        assert!(matches!(
            parse(&["add", "--raft-id", "4", "--rpc-addr", "node4:7790", "--no-wait"]),
            ClusterMemberCmd::Add { raft_id: 4, rpc_addr, no_wait: true, timeout_ms: 15_000, .. }
                if rpc_addr == "node4:7790"
        ));
        assert!(matches!(
            parse(&["promote", "--raft-id", "4", "--timeout-ms", "8000"]),
            ClusterMemberCmd::Promote {
                raft_id: 4,
                rpc_addr: None,
                no_wait: false,
                timeout_ms: 8000,
                ..
            }
        ));
        assert!(matches!(
            parse(&["remove", "--raft-id", "3"]),
            ClusterMemberCmd::Remove { raft_id: 3, .. }
        ));
        assert!(matches!(
            parse(&["replace", "--remove-raft-id", "3", "--add-raft-id", "4", "--rpc-addr", "node4:7790"]),
            ClusterMemberCmd::Replace { remove_raft_id: 3, add_raft_id: 4, rpc_addr, timeout_ms: 30_000, .. }
                if rpc_addr == "node4:7790"
        ));
    }

    #[test]
    fn cert_cli_rotates_server_and_raft_peer_with_their_existing_sans() {
        use clap::Parser;
        use karyon_control::mtls::extract_dns_and_ip_sans_from_cert_der;
        use std::net::IpAddr;

        let root = tempfile::tempdir().expect("tempdir");
        let ca = root.path().join("ca");
        let deploy = root.path().join("deploy");
        let ca_dir = ca.to_str().expect("CA path");
        let out_dir = deploy.to_str().expect("deployment path");
        let run = |args: &[&str]| {
            let parsed = super::Cli::try_parse_from(
                ["karyon", "cert"].into_iter().chain(args.iter().copied()),
            )
            .expect("parse certificate command");
            let super::Commands::Cert { action } = parsed.command else {
                panic!("expected cert subcommand");
            };
            super::commands::cmd_cert(action).expect("execute certificate command");
        };
        run(&["init-ca", "--out-dir", ca_dir]);
        for (role, command, id, cert_file) in [
            ("server", "issue-server", &[][..], "server.cert.der"),
            (
                "raft-peer",
                "issue-raft-peer",
                &["--raft-id", "7"][..],
                "raft-peer-7.cert.der",
            ),
        ] {
            let mut issue = vec![
                command,
                "--ca-dir",
                ca_dir,
                "--out-dir",
                out_dir,
                "--dns",
                "one.test,two.test",
                "--dns",
                "three.test",
                "--ip",
                "10.2.0.1,::1",
            ];
            issue.extend_from_slice(id);
            run(&issue);
            let cert = deploy.join(cert_file);
            let original = std::fs::read(&cert).expect("original certificate");
            let mut rotate = vec![
                "rotate",
                "--role",
                role,
                "--ca-dir",
                ca_dir,
                "--out-dir",
                out_dir,
            ];
            rotate.extend_from_slice(id);
            run(&rotate);
            let rotated = std::fs::read(cert).expect("rotated certificate");
            assert_ne!(original, rotated);
            let (dns, ips) = extract_dns_and_ip_sans_from_cert_der(&rotated);
            assert_eq!(dns, ["one.test", "two.test", "three.test"]);
            assert_eq!(
                ips,
                [
                    "10.2.0.1".parse::<IpAddr>().expect("IPv4 SAN"),
                    "::1".parse::<IpAddr>().expect("IPv6 SAN"),
                ]
            );
            assert!(!deploy.join("ca.key.der").exists());
        }
    }

    #[test]
    fn wildcard_http_listener_advertises_raft_host_with_bound_http_port() {
        for (listen, peer, expected) in [
            ("0.0.0.0:45000", "one.test:7790", "one.test:45000"),
            ("[::]:45000", "[fd00::1]:7790", "[fd00::1]:45000"),
            ("127.0.0.1:45000", "one.test:7790", "127.0.0.1:45000"),
        ] {
            let bound = listen.parse().expect("listener");
            let own_peer = super::RaftPeerNode::new(peer);
            assert_eq!(
                super::advertised_http_addr(bound, Some(&own_peer)).expect("address"),
                expected
            );
        }
    }

    #[test]
    fn wsl_bridge_selects_wsl2_requires_native_ext4_and_checks_version() {
        let sample = "  NAME            STATE           VERSION\r\n  LegacyDistro    Stopped         1\r\n* Ubuntu-24.04    Running         2\r\n";
        let distros = parse_wsl_list_verbose(sample);
        assert_eq!(distros.len(), 2);
        assert_eq!(distros[1].name, "Ubuntu-24.04");
        assert!(distros[1].is_default);

        // Rejects WSL1 distro
        assert!(
            build_wsl_up_plan(
                &distros,
                Some("LegacyDistro"),
                "127.0.0.1:7788".parse().unwrap(),
                "karyon",
                "/var/lib/karyon",
                "0.1.0",
            )
            .is_err()
        );
        // Rejects /mnt/c DrvFs state path
        assert!(
            build_wsl_up_plan(
                &distros,
                None,
                "127.0.0.1:7788".parse().unwrap(),
                "karyon",
                "/mnt/c/karyon",
                "0.1.0",
            )
            .is_err()
        );
        // Succeeds on WSL2 + native ext4
        let plan = build_wsl_up_plan(
            &distros,
            None,
            "127.0.0.1:7788".parse().unwrap(),
            "karyon",
            "/var/lib/karyon",
            "0.1.0",
        )
        .expect("valid wsl2 plan");
        assert_eq!(plan.distro, "Ubuntu-24.04");
        assert!(verify_version_match("0.1.0", "karyon 0.1.0").is_ok());
        assert!(verify_version_match("0.1.0", "karyon 0.0.9").is_err());
    }

    #[test]
    fn tui_top_renders_nodes_and_capsules() {
        let cap = CapsuleRecord {
            capsule_id: CapsuleId::new("cap_demo_1"),
            namespace: Namespace::new("team-a"),
            node_id: NodeId::new("node-1"),
            parent_id: None,
            branch_label: None,
            family_baseline_id: "b0".into(),
            generation: 2,
            current_generation_id: "g2".into(),
            epoch: Epoch(3),
            budget_pool_id: BudgetPoolId::new("pool-1"),
            lifecycle: CapsuleLifecycle::Ready,
            created_at_ms: 0,
            updated_at_ms: 0,
        };
        let frame = render_top_frame(
            "http://127.0.0.1:7788",
            &serde_json::json!({"connectedNodes": ["node-1"]}),
            &[cap],
        );
        assert!(frame.contains("KARYON TOP"));
        assert!(frame.contains("Connected Nodes: 1"));
        assert!(frame.contains("cap_demo_1"));
        assert!(frame.contains("team-a"));
    }
}
