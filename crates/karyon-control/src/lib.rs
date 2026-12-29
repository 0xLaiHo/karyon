#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod audit;
pub mod auth;
pub mod blackboard;
pub mod budget;
pub mod cas_store;
pub mod command;
pub mod http_api;
#[cfg(target_os = "linux")]
#[path = "reconciler/idle_timer.rs"]
mod idle_timer;
mod job_controller;
pub mod job_store;
pub mod jobs_api;
mod maintenance;
pub mod metrics;
pub mod mtls;
pub mod raft;
pub mod reconciler;
pub mod recovery;
pub mod scheduler;
pub mod service;
pub mod store;
pub mod tunnel_hub;
pub mod workspace_snapshot;
pub mod ws_pty;
pub use workspace_snapshot::WorkspaceArtifactRef;

pub use audit::{
    GENESIS_AUDIT_HASH, compute_audit_entry_hash, seal_audit_event, verify_audit_chain,
};
pub use auth::{API_KEY_PREFIX, ApiKeyAuth, ApiKeyRecord, AuthenticatedPrincipal};
pub use blackboard::{
    BlackboardEntry, BlackboardEvent, BlackboardLease, BlackboardService, BlackboardSubscription,
};
pub use budget::{ControlStateBudgetAuthority, RaftBudgetAuthority};
pub use cas_store::{
    CasObjectStoreTier, CasPutResult, CasRepairSummary, FilesystemS3BucketTier, ReplicatedCasStore,
    inspect_tar_gz_preserves_git, validate_sha256_hex,
};
pub use command::{
    BudgetReservationRecord, BudgetReservationStatus, CasBlobLocation, CommandOutput,
    ControlCommand, NodeGatewayRecord, PreparedHeadDispatch,
};
pub use http_api::{
    GatewayAdmissionConfig, HttpAuthConfig, KaryonServer, MAX_SNAPSHOT_UPLOAD_BYTES,
    SnapshotUploadResponse, build_http_router, build_http_router_with_auth, serve_router_with_tls,
};
pub use jobs_api::{
    ControlWorkloadStore, JobArchiveResponse, JobEvent, JobRunRecord, JobRunStatus,
    ParkedJobApproval, SubmitJobRequest,
};
pub use metrics::{
    ActiveStreamGuard, ControlMetrics, NodeMetricReport, PrometheusHistogram, StreamKind,
};
pub use mtls::{
    MtlsClusterBundle, NodeTlsIdentity, RaftPeerTlsConfig, ensure_secret_dir_0700,
    extract_bound_node_id_from_cert_der, extract_raft_peer_id_from_cert_der,
    verify_secret_file_permissions, write_secret_file_0600,
};
pub use raft::{
    GroupCommitStats, KaryonRaftTypeConfig, NetworkFaultController, RaftBatchRequest,
    RaftBatchResponse, RaftControlConfig, RaftControlNode, RaftNodeId, RaftPeerNode,
    TimestampedCommand,
};
pub use reconciler::{
    AgentJobRequest, AgentJobResult, AgentServiceReconciler, CandidateInput, CandidateVerification,
    CoalesceOutcome, DiffEntry, DiffKind, PinnedProtectedPath, ProtectedPathTamper,
    ServiceAlertEvent, ServiceBindingState, ServiceCapsuleRuntime, WinnerArchive, WorkspaceDiff,
    compute_hook_free_workspace_diff,
};
pub use scheduler::{
    LocalityScheduler, NodeCapacitySnapshot, NodeTaint, ScheduledNodeChoice, SchedulingRequest,
};
pub use service::{
    AcquireApiResponse, ControlFaultHooks, ControlService, ExecApiResponse,
    GovernanceProbeApiResponse, ReleaseApiResponse, TurnApiResponse,
};
pub use store::{ControlDurabilityInfo, OutboxIntent, StateEngine};
pub use tunnel_hub::{
    DataPlaneHandle, TunnelPeerChannels, read_control_frame, read_framed_envelope,
    read_framed_envelope_bounded, serve_dual_plane_mtls_acceptor, serve_mtls_yamux_acceptor,
    serve_mtls_yamux_acceptor_bound, write_control_frame, write_framed_envelope,
    write_framed_envelope_bounded,
};
pub use ws_pty::{
    BoundedSseFeeder, BoundedSseReceiverStream, BoxableDataStream, BoxedDataStream,
    DEFAULT_SSE_KEEPALIVE, DEFAULT_SSE_SUBSCRIBER_CAPACITY, DataStreamOpenParams, DataStreamRoute,
    LocalDataStreamOpener, bridge_ws_to_data_stream, into_keepalive_sse,
    open_local_node_data_stream, relay_ws_to_peer_server, resolve_data_stream_route,
};

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ControlError {
    #[error("I/O error: {0}")]
    IoMsg(String),
    #[error("SQLite error: {0}")]
    SqliteMsg(String),
    #[error("JSON error: {0}")]
    JsonMsg(String),
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("401 unauthorized: {0}")]
    Unauthorized(String),
    #[error("402 budget exceeded: {0}")]
    BudgetExceeded(String),
    #[error("403 forbidden: {0}")]
    Forbidden(String),
    #[error("409 conflict: {0}")]
    Conflict(String),
    #[error("409 capsule busy: {0}")]
    CapsuleBusy(String),
    #[error("stale receipt or epoch: {0}")]
    StaleReceipt(String),
    #[error("invalid state: {0}")]
    InvalidState(String),
    #[error("GC denied: {0}")]
    GcDenied(String),
    #[error("fork aborted: {0}")]
    ForkAborted(String),
    #[error("node unavailable: {0}")]
    NodeUnavailable(String),
    #[error("node execution failed: {0}")]
    NodeExecutionFailed(String),
    #[error("turn outcome unknown. Check for side effects before submitting another turn.")]
    TurnOutcomeUnknown,
    #[error("504 RPC timeout: {0}")]
    RpcTimeout(String),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("simulated client ACK drop after durable commit")]
    SimulatedAckDrop,
}

impl From<std::io::Error> for ControlError {
    fn from(e: std::io::Error) -> Self {
        Self::IoMsg(e.to_string())
    }
}

impl From<rusqlite::Error> for ControlError {
    fn from(e: rusqlite::Error) -> Self {
        Self::SqliteMsg(e.to_string())
    }
}

impl From<serde_json::Error> for ControlError {
    fn from(e: serde_json::Error) -> Self {
        Self::JsonMsg(e.to_string())
    }
}
