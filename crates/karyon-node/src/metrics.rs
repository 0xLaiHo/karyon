//! Prometheus text-format (`0.0.4`) observability registry for `karyon node` (Ticket 09).
//!
//! Exposes local `Acquire`/`Fork`/`Mount`/`Release` histograms, `dm-thin` data/metadata ratios,
//! `WarmPool` availability, eBPF drops, local `QuotaSliceManager` usage, and active data-plane
//! streams via `GET /metrics`.

use crate::daemon::NodeReadinessSnapshot;
use karyon_control::PrometheusHistogram;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

pub struct NodeMetrics {
    pub acquire_duration: PrometheusHistogram,
    pub fork_duration: PrometheusHistogram,
    pub mount_duration: PrometheusHistogram,
    pub release_duration: PrometheusHistogram,
    /// Stored as basis points (`0..=10000` => `0.0000..=1.0000`).
    dmthin_data_bps: AtomicU64,
    dmthin_metadata_bps: AtomicU64,
    pub warm_pool_available: AtomicU64,
    pub ebpf_drops_total: AtomicU64,
    pub budget_slice_remaining_micro_usd: AtomicU64,
    pub budget_slice_spent_micro_usd_total: AtomicU64,
    pub active_pty_streams: AtomicI64,
    pub active_port_forward_streams: AtomicI64,
}

impl Default for NodeMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl NodeMetrics {
    pub fn new() -> Self {
        Self {
            acquire_duration: PrometheusHistogram::new(),
            fork_duration: PrometheusHistogram::new(),
            mount_duration: PrometheusHistogram::new(),
            release_duration: PrometheusHistogram::new(),
            dmthin_data_bps: AtomicU64::new(0),
            dmthin_metadata_bps: AtomicU64::new(0),
            warm_pool_available: AtomicU64::new(0),
            ebpf_drops_total: AtomicU64::new(0),
            budget_slice_remaining_micro_usd: AtomicU64::new(0),
            budget_slice_spent_micro_usd_total: AtomicU64::new(0),
            active_pty_streams: AtomicI64::new(0),
            active_port_forward_streams: AtomicI64::new(0),
        }
    }

    pub fn set_dmthin_usage(&self, data_pct: u8, metadata_pct: u8) {
        self.dmthin_data_bps
            .store(u64::from(data_pct.min(100)) * 100, Ordering::Relaxed);
        self.dmthin_metadata_bps
            .store(u64::from(metadata_pct.min(100)) * 100, Ordering::Relaxed);
    }

    pub fn set_warm_pool_available(&self, count: u64) {
        self.warm_pool_available.store(count, Ordering::Relaxed);
    }

    pub fn set_ebpf_drops_total(&self, count: u64) {
        self.ebpf_drops_total.store(count, Ordering::Relaxed);
    }

    pub fn set_budget_slice_stats(&self, remaining_micro_usd: u64, spent_micro_usd: u64) {
        self.budget_slice_remaining_micro_usd
            .store(remaining_micro_usd, Ordering::Relaxed);
        self.budget_slice_spent_micro_usd_total
            .store(spent_micro_usd, Ordering::Relaxed);
    }

    pub fn render_prometheus(&self, node_id: &str) -> String {
        let mut out = String::with_capacity(2048);
        let escaped = node_id.replace('\\', "\\\\").replace('"', "\\\"");

        self.acquire_duration.write_prometheus(
            &mut out,
            "karyon_acquire_duration_seconds",
            "Node-local Capsule Acquire latency in seconds.",
        );
        self.fork_duration.write_prometheus(
            &mut out,
            "karyon_fork_duration_seconds",
            "Node-local Capsule Fork latency in seconds.",
        );
        self.mount_duration.write_prometheus(
            &mut out,
            "karyon_mount_duration_seconds",
            "Node-local capability hot-mount latency in seconds.",
        );
        self.release_duration.write_prometheus(
            &mut out,
            "karyon_release_duration_seconds",
            "Node-local Capsule Release latency in seconds.",
        );

        let data_ratio = (self.dmthin_data_bps.load(Ordering::Relaxed) as f64) / 10_000.0;
        let meta_ratio = (self.dmthin_metadata_bps.load(Ordering::Relaxed) as f64) / 10_000.0;
        let _ = writeln!(
            out,
            "# HELP karyon_dmthin_data_usage_ratio Ratio of dm-thin data blocks used on this Node (0.0-1.0)."
        );
        let _ = writeln!(out, "# TYPE karyon_dmthin_data_usage_ratio gauge");
        let _ = writeln!(
            out,
            "karyon_dmthin_data_usage_ratio{{node_id=\"{escaped}\"}} {data_ratio:.4}"
        );

        let _ = writeln!(
            out,
            "# HELP karyon_dmthin_metadata_usage_ratio Ratio of dm-thin metadata blocks used on this Node (0.0-1.0)."
        );
        let _ = writeln!(out, "# TYPE karyon_dmthin_metadata_usage_ratio gauge");
        let _ = writeln!(
            out,
            "karyon_dmthin_metadata_usage_ratio{{node_id=\"{escaped}\"}} {meta_ratio:.4}"
        );

        let _ = writeln!(
            out,
            "# HELP karyon_warm_pool_available Number of pre-warmed netns/sandbox slots available on this Node."
        );
        let _ = writeln!(out, "# TYPE karyon_warm_pool_available gauge");
        let _ = writeln!(
            out,
            "karyon_warm_pool_available{{node_id=\"{escaped}\"}} {}",
            self.warm_pool_available.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP karyon_ebpf_drops_total Total packets/connect attempts dropped by eBPF policy on this Node."
        );
        let _ = writeln!(out, "# TYPE karyon_ebpf_drops_total counter");
        let _ = writeln!(
            out,
            "karyon_ebpf_drops_total{{node_id=\"{escaped}\"}} {}",
            self.ebpf_drops_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP karyon_budget_slice_remaining_micro_usd Local remaining bounded Budget Pool quota slice in micro-USD."
        );
        let _ = writeln!(out, "# TYPE karyon_budget_slice_remaining_micro_usd gauge");
        let _ = writeln!(
            out,
            "karyon_budget_slice_remaining_micro_usd{{node_id=\"{escaped}\"}} {}",
            self.budget_slice_remaining_micro_usd
                .load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP karyon_budget_spent_micro_usd_total Cumulative locally settled micro-USD on this Node."
        );
        let _ = writeln!(out, "# TYPE karyon_budget_spent_micro_usd_total counter");
        let _ = writeln!(
            out,
            "karyon_budget_spent_micro_usd_total{{node_id=\"{escaped}\"}} {}",
            self.budget_slice_spent_micro_usd_total
                .load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP karyon_active_streams Active Data-Plane streams hosted by this Node."
        );
        let _ = writeln!(out, "# TYPE karyon_active_streams gauge");
        let _ = writeln!(
            out,
            "karyon_active_streams{{node_id=\"{escaped}\",kind=\"pty\"}} {}",
            self.active_pty_streams.load(Ordering::Relaxed).max(0)
        );
        let _ = writeln!(
            out,
            "karyon_active_streams{{node_id=\"{escaped}\",kind=\"port_forward\"}} {}",
            self.active_port_forward_streams
                .load(Ordering::Relaxed)
                .max(0)
        );

        out
    }
}

/// Spawns a lightweight HTTP/1.1 Prometheus `/metrics` server for `karyon node` (zero extra deps).
pub async fn spawn_node_metrics_server(
    listen_addr: SocketAddr,
    node_id: String,
    metrics: Arc<NodeMetrics>,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let snapshot = NodeReadinessSnapshot {
        ready: true,
        role: "node".into(),
        node_id: node_id.clone(),
        connected: true,
        lease_valid: true,
        drained: false,
        isolation_ready: true,
        shutting_down: false,
        reason: None,
    };
    spawn_node_metrics_server_with_readiness(listen_addr, node_id, metrics, move || {
        snapshot.clone()
    })
    .await
}

/// Serves liveness and readiness alongside the Node's local metrics.
pub async fn spawn_node_metrics_server_with_readiness<F>(
    listen_addr: SocketAddr,
    node_id: String,
    metrics: Arc<NodeMetrics>,
    readiness: F,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)>
where
    F: Fn() -> NodeReadinessSnapshot + Send + Sync + 'static,
{
    let listener = tokio::net::TcpListener::bind(listen_addr).await?;
    let bound = listener.local_addr()?;
    let readiness = Arc::new(readiness);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let nid = node_id.clone();
            let m = metrics.clone();
            let readiness = Arc::clone(&readiness);
            tokio::spawn(async move {
                let mut first_line = String::new();
                let mut reader = BufReader::new((&mut stream).take(8192));
                let Ok(Ok(_)) = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    reader.read_line(&mut first_line),
                )
                .await
                else {
                    return;
                };
                if !first_line.ends_with('\n') {
                    return;
                }
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("").split('?').next().unwrap_or("");
                let (status, content_type, body) = match (method, path) {
                    ("GET", "/metrics") => (
                        "200 OK",
                        "text/plain; version=0.0.4; charset=utf-8",
                        m.render_prometheus(&nid),
                    ),
                    ("GET", "/health") => ("200 OK", "text/plain; charset=utf-8", "ok\n".into()),
                    ("GET", "/livez") => (
                        "200 OK",
                        "application/json",
                        serde_json::json!({"status": "alive", "role": "node", "nodeId": nid})
                            .to_string(),
                    ),
                    ("GET", "/readyz") => {
                        let snapshot = readiness();
                        let status = if snapshot.ready {
                            "200 OK"
                        } else {
                            "503 Service Unavailable"
                        };
                        (
                            status,
                            "application/json",
                            serde_json::json!(snapshot).to_string(),
                        )
                    }
                    _ => (
                        "404 Not Found",
                        "text/plain; charset=utf-8",
                        "not found\n".into(),
                    ),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    Ok((bound, handle))
}
