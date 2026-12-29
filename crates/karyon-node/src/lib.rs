#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod activity;
pub mod daemon;
pub mod fencer;
pub mod metrics;
pub mod shim;
mod slice_client;
pub mod tunnel_client;
pub mod warm_pool;
pub mod watermarks;

pub use activity::{ActivityTracker, CapsuleActivitySnapshot};
pub use daemon::{
    DetachedShimRuntimeConfig, KaryonNode, NodeFaultHooks, pack_workspace_dir_no_follow,
};
pub use fencer::{
    CgroupFreezer, DEFAULT_NODE_LEASE_TTL_MS, FenceState, LinuxCgroupV2Freezer, NodeLeaseFencer,
    parse_cgroup_events_frozen,
};
pub use metrics::{NodeMetrics, spawn_node_metrics_server};
#[cfg(unix)]
pub use shim::DetachedShimClient;
pub use shim::{
    CapsuleShim, EventRingBuffer, ShimBootstrapConfig, ShimRpcRequest, ShimRpcResponse,
    ShimStatusSnapshot, run_internal_shim_daemon, run_internal_shim_daemon_with_config,
};
pub use tunnel_client::{
    DataPlaneClientHandle, DualPlaneTunnelHandle, MtlsTunnelHandle, connect_dual_plane_mtls,
    connect_outbound_mtls_yamux,
};
pub use warm_pool::{WarmPool, WarmStandby};
pub use watermarks::{
    HARD_WATERMARK_PCT, RECOVERY_HYSTERESIS_PCT, ResourceUsageSample, SOFT_WATERMARK_PCT,
    WatermarkMonitor, WatermarkStatus,
};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum NodeError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("OCI error: {0}")]
    Oci(#[from] karyon_oci::OciError),
    #[error("substrate error: {0}")]
    Substrate(#[from] karyon_substrate::SubstrateError),
    #[error("driver error: {0}")]
    Driver(#[from] karyon_drivers::DriverError),
    #[error("broker error: {0}")]
    Broker(#[from] karyon_broker::BrokerError),
    #[error("hub error: {0}")]
    Hub(#[from] karyon_hub::HubError),
    #[error("shim error: {0}")]
    Shim(String),
    #[error("turn outcome unknown after recovery")]
    TurnOutcomeUnknown,
    #[error("transport error: {0}")]
    Transport(String),
    #[error("capsule '{0}' not found")]
    NotFound(String),
    #[error("admission closed for capsule '{0}'")]
    AdmissionClosed(String),
}
