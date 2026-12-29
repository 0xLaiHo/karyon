//! Prometheus text-format (`0.0.4`) observability registry for `karyon server` (Ticket 09).
//!
//! Exposes lock-free histograms and gauges for `OpenRaft` commit/apply latencies & leadership,
//! `Acquire`/`Fork`/`Mount`/`Release` operation latencies, per-Node `dm-thin` data & metadata
//! usage ratios, `WarmPool` availability, eBPF drops, `Budget Pool` & Quota Slice accounting,
//! active live streams (`sse`, `pty`, `port_forward`), and governance audit volume.

use karyon_schema::NodeTelemetry;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

const HISTOGRAM_BUCKETS_SECS: [f64; 11] = [
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
];

/// Lock-free fixed-bucket Prometheus histogram tracking durations in microseconds.
pub struct PrometheusHistogram {
    buckets: [AtomicU64; 11],
    inf_count: AtomicU64,
    sum_micros: AtomicU64,
}

impl Default for PrometheusHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl PrometheusHistogram {
    pub const fn new() -> Self {
        Self {
            buckets: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
            inf_count: AtomicU64::new(0),
            sum_micros: AtomicU64::new(0),
        }
    }

    pub fn observe(&self, dur: Duration) {
        let secs = dur.as_secs_f64();
        let micros = dur.as_micros().min(u64::MAX as u128) as u64;
        for (i, &le) in HISTOGRAM_BUCKETS_SECS.iter().enumerate() {
            if secs <= le {
                self.buckets[i].fetch_add(1, Ordering::Relaxed);
            }
        }
        self.inf_count.fetch_add(1, Ordering::Relaxed);
        self.sum_micros.fetch_add(micros, Ordering::Relaxed);
    }

    pub fn observe_micros(&self, micros: u64) {
        self.observe(Duration::from_micros(micros));
    }

    pub fn count(&self) -> u64 {
        self.inf_count.load(Ordering::Relaxed)
    }

    pub fn write_prometheus(&self, out: &mut String, name: &str, help: &str) {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} histogram");
        for (i, &le) in HISTOGRAM_BUCKETS_SECS.iter().enumerate() {
            let v = self.buckets[i].load(Ordering::Relaxed);
            let _ = writeln!(out, "{name}_bucket{{le=\"{le}\"}} {v}");
        }
        let total = self.inf_count.load(Ordering::Relaxed);
        let sum_secs = (self.sum_micros.load(Ordering::Relaxed) as f64) / 1_000_000.0;
        let _ = writeln!(out, "{name}_bucket{{le=\"+Inf\"}} {total}");
        let _ = writeln!(out, "{name}_sum {sum_secs:.6}");
        let _ = writeln!(out, "{name}_count {total}");
    }
}

#[derive(Clone, Debug, Default)]
pub struct NodeMetricReport {
    pub dmthin_data_usage_ratio: f64,
    pub dmthin_metadata_usage_ratio: f64,
    pub warm_pool_available: u64,
    pub ebpf_drops_total: u64,
    pub free_memory_mb: u64,
    pub active_capsules: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamKind {
    Sse,
    Pty,
    PortForward,
}

/// RAII guard decrementing `karyon_active_streams` when a live SSE/PTY/port-forward stream ends.
pub struct ActiveStreamGuard {
    metrics: Arc<ControlMetrics>,
    kind: StreamKind,
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.metrics.dec_stream(self.kind);
    }
}

/// Can follow a streaming response beyond the lifetime of its handler.
pub(crate) struct InflightRequest(Arc<ControlMetrics>);

impl Drop for InflightRequest {
    fn drop(&mut self) {
        self.0
            .http_inflight_requests
            .fetch_sub(1, Ordering::Relaxed);
    }
}

/// Process-wide Prometheus metrics registry attached to `ControlService`.
pub struct ControlMetrics {
    pub raft_commit_duration: PrometheusHistogram,
    pub raft_apply_duration: PrometheusHistogram,
    pub raft_is_leader: AtomicU64,
    pub acquire_duration: PrometheusHistogram,
    pub fork_duration: PrometheusHistogram,
    pub mount_duration: PrometheusHistogram,
    pub release_duration: PrometheusHistogram,
    pub budget_spent_micro_usd_total: AtomicU64,
    pub budget_slice_leased_micro_usd: AtomicU64,
    pub active_streams_sse: AtomicI64,
    pub active_streams_pty: AtomicI64,
    pub active_streams_port_forward: AtomicI64,
    pub sse_eviction_gaps_total: AtomicU64,
    pub audit_events_total: AtomicU64,
    pub http_rate_limited_total: AtomicU64,
    pub http_concurrency_rejected_total: AtomicU64,
    http_inflight_requests: AtomicU64,
    nodes: RwLock<BTreeMap<String, NodeMetricReport>>,
}

impl Default for ControlMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl ControlMetrics {
    pub fn new() -> Self {
        Self {
            raft_commit_duration: PrometheusHistogram::new(),
            raft_apply_duration: PrometheusHistogram::new(),
            raft_is_leader: AtomicU64::new(0),
            acquire_duration: PrometheusHistogram::new(),
            fork_duration: PrometheusHistogram::new(),
            mount_duration: PrometheusHistogram::new(),
            release_duration: PrometheusHistogram::new(),
            budget_spent_micro_usd_total: AtomicU64::new(0),
            budget_slice_leased_micro_usd: AtomicU64::new(0),
            active_streams_sse: AtomicI64::new(0),
            active_streams_pty: AtomicI64::new(0),
            active_streams_port_forward: AtomicI64::new(0),
            sse_eviction_gaps_total: AtomicU64::new(0),
            audit_events_total: AtomicU64::new(0),
            http_rate_limited_total: AtomicU64::new(0),
            http_concurrency_rejected_total: AtomicU64::new(0),
            http_inflight_requests: AtomicU64::new(0),
            nodes: RwLock::new(BTreeMap::new()),
        }
    }

    pub fn set_raft_is_leader(&self, is_leader: bool) {
        self.raft_is_leader
            .store(u64::from(is_leader), Ordering::Relaxed);
    }

    pub(crate) fn track_http_request(self: &Arc<Self>) -> InflightRequest {
        self.http_inflight_requests.fetch_add(1, Ordering::Relaxed);
        InflightRequest(self.clone())
    }

    pub fn track_stream(self: &Arc<Self>, kind: StreamKind) -> ActiveStreamGuard {
        match kind {
            StreamKind::Sse => self.active_streams_sse.fetch_add(1, Ordering::Relaxed),
            StreamKind::Pty => self.active_streams_pty.fetch_add(1, Ordering::Relaxed),
            StreamKind::PortForward => self
                .active_streams_port_forward
                .fetch_add(1, Ordering::Relaxed),
        };
        ActiveStreamGuard {
            metrics: Arc::clone(self),
            kind,
        }
    }

    fn dec_stream(&self, kind: StreamKind) {
        match kind {
            StreamKind::Sse => self.active_streams_sse.fetch_sub(1, Ordering::Relaxed),
            StreamKind::Pty => self.active_streams_pty.fetch_sub(1, Ordering::Relaxed),
            StreamKind::PortForward => self
                .active_streams_port_forward
                .fetch_sub(1, Ordering::Relaxed),
        };
    }

    pub fn record_node_telemetry(&self, node_id: &str, sample: &NodeTelemetry) {
        let mut map = self.nodes.write().unwrap_or_else(|e| e.into_inner());
        let entry = map.entry(node_id.to_owned()).or_default();
        if let Some(avail) = sample.thin_data_available_pct {
            entry.dmthin_data_usage_ratio = f64::from(100u8.saturating_sub(avail.min(100))) / 100.0;
        }
        if let Some(avail) = sample.thin_metadata_available_pct {
            entry.dmthin_metadata_usage_ratio =
                f64::from(100u8.saturating_sub(avail.min(100))) / 100.0;
        }
        entry.warm_pool_available = sample.warm_pool_available;
        entry.ebpf_drops_total = sample.ebpf_drops_total;
        entry.free_memory_mb = sample.free_memory_mb;
        entry.active_capsules = sample.active_capsules;
    }

    pub fn record_node_report(&self, node_id: &str, report: NodeMetricReport) {
        self.nodes
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(node_id.to_owned(), report);
    }

    pub fn add_budget_spent(&self, micro_usd: u64) {
        self.budget_spent_micro_usd_total
            .fetch_add(micro_usd, Ordering::Relaxed);
    }

    pub fn add_budget_slice_leased(&self, micro_usd: u64) {
        self.budget_slice_leased_micro_usd
            .fetch_add(micro_usd, Ordering::Relaxed);
    }

    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(4096);

        let _ = writeln!(
            out,
            "# HELP karyon_http_rate_limited_total Total HTTP requests rejected with 429 by per-tenant rate limiting."
        );
        let _ = writeln!(out, "# TYPE karyon_http_rate_limited_total counter");
        let _ = writeln!(
            out,
            "karyon_http_rate_limited_total {}",
            self.http_rate_limited_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP karyon_http_concurrency_rejected_total Total HTTP requests rejected with 503 by global concurrency admission control."
        );
        let _ = writeln!(out, "# TYPE karyon_http_concurrency_rejected_total counter");
        let _ = writeln!(
            out,
            "karyon_http_concurrency_rejected_total {}",
            self.http_concurrency_rejected_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP karyon_http_inflight_requests Currently active HTTP requests admitted by the Control Plane gateway."
        );
        let _ = writeln!(out, "# TYPE karyon_http_inflight_requests gauge");
        let _ = writeln!(
            out,
            "karyon_http_inflight_requests {}",
            self.http_inflight_requests.load(Ordering::Relaxed)
        );

        self.raft_commit_duration.write_prometheus(
            &mut out,
            "karyon_raft_commit_duration_seconds",
            "OpenRaft Group-Commit WAL quorum commit latency in seconds.",
        );
        self.raft_apply_duration.write_prometheus(
            &mut out,
            "karyon_raft_apply_duration_seconds",
            "OpenRaft SQLite state machine batch apply latency in seconds.",
        );
        let _ = writeln!(
            out,
            "# HELP karyon_raft_is_leader Whether this Control Plane replica is the current OpenRaft leader (1=leader, 0=follower)."
        );
        let _ = writeln!(out, "# TYPE karyon_raft_is_leader gauge");
        let _ = writeln!(
            out,
            "karyon_raft_is_leader {}",
            self.raft_is_leader.load(Ordering::Relaxed)
        );

        self.acquire_duration.write_prometheus(
            &mut out,
            "karyon_acquire_duration_seconds",
            "Capsule Acquire end-to-end latency in seconds.",
        );
        self.fork_duration.write_prometheus(
            &mut out,
            "karyon_fork_duration_seconds",
            "Quiescent Capsule Fork latency in seconds.",
        );
        self.mount_duration.write_prometheus(
            &mut out,
            "karyon_mount_duration_seconds",
            "Capability layer hot-mount latency in seconds.",
        );
        self.release_duration.write_prometheus(
            &mut out,
            "karyon_release_duration_seconds",
            "Logical Capsule Release latency in seconds.",
        );

        let nodes = self.nodes.read().unwrap_or_else(|e| e.into_inner());
        let _ = writeln!(
            out,
            "# HELP karyon_dmthin_data_usage_ratio Ratio of dm-thin data blocks used per Node (0.0-1.0)."
        );
        let _ = writeln!(out, "# TYPE karyon_dmthin_data_usage_ratio gauge");
        for (nid, r) in nodes.iter() {
            let escaped = escape_label(nid);
            let _ = writeln!(
                out,
                "karyon_dmthin_data_usage_ratio{{node_id=\"{escaped}\"}} {:.4}",
                r.dmthin_data_usage_ratio
            );
        }

        let _ = writeln!(
            out,
            "# HELP karyon_dmthin_metadata_usage_ratio Ratio of dm-thin metadata blocks used per Node (0.0-1.0)."
        );
        let _ = writeln!(out, "# TYPE karyon_dmthin_metadata_usage_ratio gauge");
        for (nid, r) in nodes.iter() {
            let escaped = escape_label(nid);
            let _ = writeln!(
                out,
                "karyon_dmthin_metadata_usage_ratio{{node_id=\"{escaped}\"}} {:.4}",
                r.dmthin_metadata_usage_ratio
            );
        }

        let _ = writeln!(
            out,
            "# HELP karyon_warm_pool_available Number of pre-warmed netns/sandbox slots available per Node."
        );
        let _ = writeln!(out, "# TYPE karyon_warm_pool_available gauge");
        for (nid, r) in nodes.iter() {
            let escaped = escape_label(nid);
            let _ = writeln!(
                out,
                "karyon_warm_pool_available{{node_id=\"{escaped}\"}} {}",
                r.warm_pool_available
            );
        }

        let _ = writeln!(
            out,
            "# HELP karyon_ebpf_drops_total Total packets/connect attempts dropped by eBPF policy per Node."
        );
        let _ = writeln!(out, "# TYPE karyon_ebpf_drops_total counter");
        for (nid, r) in nodes.iter() {
            let escaped = escape_label(nid);
            let _ = writeln!(
                out,
                "karyon_ebpf_drops_total{{node_id=\"{escaped}\"}} {}",
                r.ebpf_drops_total
            );
        }
        drop(nodes);

        let _ = writeln!(
            out,
            "# HELP karyon_budget_spent_micro_usd_total Cumulative settled Budget Pool spend in micro-USD."
        );
        let _ = writeln!(out, "# TYPE karyon_budget_spent_micro_usd_total counter");
        let _ = writeln!(
            out,
            "karyon_budget_spent_micro_usd_total {}",
            self.budget_spent_micro_usd_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP karyon_budget_slice_leased_micro_usd Cumulative micro-USD leased to Node quota slices."
        );
        let _ = writeln!(out, "# TYPE karyon_budget_slice_leased_micro_usd counter");
        let _ = writeln!(
            out,
            "karyon_budget_slice_leased_micro_usd {}",
            self.budget_slice_leased_micro_usd.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP karyon_active_streams Currently active live streams on this Control replica."
        );
        let _ = writeln!(out, "# TYPE karyon_active_streams gauge");
        let _ = writeln!(
            out,
            "karyon_active_streams{{kind=\"sse\"}} {}",
            self.active_streams_sse.load(Ordering::Relaxed).max(0)
        );
        let _ = writeln!(
            out,
            "karyon_active_streams{{kind=\"pty\"}} {}",
            self.active_streams_pty.load(Ordering::Relaxed).max(0)
        );
        let _ = writeln!(
            out,
            "karyon_active_streams{{kind=\"port_forward\"}} {}",
            self.active_streams_port_forward
                .load(Ordering::Relaxed)
                .max(0)
        );

        let _ = writeln!(
            out,
            "# HELP karyon_sse_eviction_gaps_total Total evictionGap frames emitted to slow SSE subscribers."
        );
        let _ = writeln!(out, "# TYPE karyon_sse_eviction_gaps_total counter");
        let _ = writeln!(
            out,
            "karyon_sse_eviction_gaps_total {}",
            self.sse_eviction_gaps_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP karyon_audit_events_total Total hash-chained governance audit events committed."
        );
        let _ = writeln!(out, "# TYPE karyon_audit_events_total counter");
        let _ = writeln!(
            out,
            "karyon_audit_events_total {}",
            self.audit_events_total.load(Ordering::Relaxed)
        );

        out
    }
}

fn escape_label(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}
