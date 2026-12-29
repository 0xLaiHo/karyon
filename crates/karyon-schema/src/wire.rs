use crate::capsule::{
    BudgetPoolId, CapsuleId, CapsuleSpec, Epoch, ForkKey, ForkOutcome, ForkStageTimingsUs,
    ForkStorageReceipt, NodeId,
};
use crate::governance::{BudgetReservationRequest, BudgetSettlementRequest, CapabilityGrant};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const NODE_LEASE_TTL_MS: i64 = 20_000;
pub const PROTOCOL_VERSION_V1: u16 = 1;
/// Hard ceiling for Control Plane frames on the dedicated `TCP_NODELAY` mTLS connection (256 KiB).
pub const MAX_CONTROL_FRAME_BYTES: usize = 256 * 1024;
/// Ceiling for bulk Data Plane frames on the separate `tokio-yamux` mTLS connection (64 MiB).
pub const MAX_DATA_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// Discriminates the two physically separate mTLS TCP connections between `karyon-node` and
/// `karyon server` so bulk archive/snapshot/PTY streams never Head-of-Line block `Fork`/control RPCs.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum TunnelPlane {
    /// Dedicated `TCP_NODELAY` mTLS stream strictly for `<= 256 KiB` control frames.
    Control,
    /// Separate `tokio-yamux` mTLS session for bulk `Snapshot`, `ExportArchive`, PTY, and port-forward.
    Data,
}

/// First named MessagePack frame sent by `karyon-node` immediately after mTLS handshake on each
/// dual-plane connection.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DualPlaneHandshake {
    pub plane: TunnelPlane,
    pub node_id: NodeId,
    pub instance_id: String,
    pub conn_epoch: u64,
}

/// Kind of bulk stream opened over the Data Plane Yamux session.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum DataStreamKind {
    ExportArchive,
    SnapshotTransfer,
    Pty,
    PortForward,
}

/// Stream messages exchanged over an individual Data Plane Yamux stream.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum DataPlaneMessage {
    StreamHeader {
        stream_id: String,
        stream_kind: DataStreamKind,
        capsule_id: Option<CapsuleId>,
        total_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_port: Option<u16>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pty_command: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pty_cols: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pty_rows: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        traceparent: Option<String>,
    },
    Chunk {
        data: Vec<u8>,
    },
    PtyResize {
        cols: u16,
        rows: u16,
    },
    Eof {
        sha256: Option<String>,
        total_bytes: u64,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Error)]
pub enum WireError {
    #[error("failed to encode named MessagePack frame: {0}")]
    Encode(#[from] rmp_serde::encode::Error),
    #[error("failed to decode named MessagePack frame: {0}")]
    Decode(#[from] rmp_serde::decode::Error),
    #[error("unsupported wire protocol version: {0} (expected {PROTOCOL_VERSION_V1})")]
    UnsupportedProtocolVersion(u16),
}

/// Versioned wire envelope serialized exclusively via named-field MessagePack
/// (`rmp_serde::to_vec_named`) for zero-`protoc` forward/backward compatibility.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct WireEnvelope<T> {
    pub protocol_version: u16,
    pub payload: T,
}

impl<T> WireEnvelope<T> {
    pub fn v1(payload: T) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION_V1,
            payload,
        }
    }
}

impl<T: Serialize> WireEnvelope<T> {
    pub fn encode_named(&self) -> Result<Vec<u8>, WireError> {
        Ok(rmp_serde::to_vec_named(self)?)
    }
}

impl<T: for<'de> Deserialize<'de>> WireEnvelope<T> {
    pub fn decode_named(bytes: &[u8]) -> Result<Self, WireError> {
        let env: Self = rmp_serde::from_slice(bytes)?;
        if env.protocol_version != PROTOCOL_VERSION_V1 {
            return Err(WireError::UnsupportedProtocolVersion(env.protocol_version));
        }
        Ok(env)
    }
}

/// Durable GC authorization issued by Control after atomically closing a generation to new refs.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GcPermit {
    pub permit_id: String,
    pub generation_id: String,
    pub node_id: NodeId,
    pub control_epoch: Epoch,
    pub issued_at_ms: i64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GcCompletionEvidence {
    pub permit_id: String,
    pub generation_id: String,
    pub node_id: NodeId,
    pub completed_at_ms: i64,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct WarmPoolDirective {
    pub revision: u64,
    pub paused: bool,
}

/// Authority for restarting one disk-backed branch after an expired Node lease.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CapsuleDiskRecovery {
    pub disk_id: String,
    pub lease_epoch: Epoch,
    pub capsule_id: CapsuleId,
    pub capsule_epoch: Epoch,
    pub generation_id: String,
    pub namespace: crate::Namespace,
    pub budget_pool_id: BudgetPoolId,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForkManyDiskRecovery {
    pub disk_id: String,
    pub lease_epoch: Epoch,
    pub parent_token: String,
}

/// Control -> Node tunnel messages sent over mTLS/Yamux (and in-process in `karyon up`).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "op", rename_all = "camelCase")]
pub enum ControlToNodeFrame {
    CapsuleDiskReadyAck {
        recovery: CapsuleDiskRecovery,
    },
    AuthorizeCapsuleDiskRecovery {
        recovery: CapsuleDiskRecovery,
        capsule_token: String,
    },
    SetWarmPoolPaused {
        request_id: String,
        state: WarmPoolDirective,
    },
    JobStep {
        request_id: String,
        job_id: String,
        capsule_id: CapsuleId,
        epoch: Epoch,
        operation: crate::workload::JobNodeOperation,
    },
    LeaseRenewed {
        epoch: Epoch,
        expires_at_ms: i64,
        #[serde(default)]
        warm_pool: Option<WarmPoolDirective>,
    },
    SliceDecision {
        request_id: String,
        result: Result<(Box<crate::BudgetSliceLease>, u64), String>,
    },
    RegisterAck {
        node_id: NodeId,
        epoch: Epoch,
    },
    AcquireCapsule {
        request_id: String,
        capsule_id: CapsuleId,
        budget_pool_id: BudgetPoolId,
        epoch: Epoch,
        spec: Box<CapsuleSpec>,
        capsule_token: String,
    },
    /// Sent immediately when Control accepts a distinct Fork into the parent's durable FIFO queue,
    /// even if an earlier Fork for the same parent is still running (ADR-0013).
    EnqueueForkNotice {
        fork_key: ForkKey,
        parent_id: CapsuleId,
        queue_pos: u64,
        /// When queue was empty, Control may bundle head execution grant in the same dispatch.
        execute: Option<ExecuteForkGrant>,
    },
    ExecuteFork {
        grant: ExecuteForkGrant,
    },
    /// Single-seal batch Fork: seal quiescent parent generation ONCE and stage `N` children.
    ExecuteForkMany {
        grant: ExecuteForkManyGrant,
    },
    ForkDecision {
        outcome: ForkOutcome,
        child_token: Option<String>,
        parent_token: Option<String>,
    },
    ForkManyDecision {
        fork_key: ForkKey,
        parent_id: CapsuleId,
        parent_epoch: Epoch,
        committed: bool,
        child_ids: Vec<CapsuleId>,
        child_epochs: Vec<Epoch>,
        child_tokens: Vec<String>,
        error_reason: Option<String>,
        #[serde(default)]
        disk_recovery: Option<ForkManyDiskRecovery>,
    },
    ForkManyReadyAck {
        fork_key: ForkKey,
    },
    RunTurn {
        request_id: String,
        capsule_id: CapsuleId,
        prompt: String,
        write_file: Option<(String, Vec<u8>)>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        service_delivery: Option<crate::ServiceDelivery>,
        /// Only peers advertising support may receive TurnRecoverable.
        #[serde(default)]
        recover_result: bool,
    },
    /// Read the outcome of this exact detached turn without executing it again.
    RecoverTurn {
        request_id: String,
        capsule_id: CapsuleId,
        epoch: Epoch,
    },
    ReadFile {
        request_id: String,
        capsule_id: CapsuleId,
        rel_path: String,
    },
    WriteFile {
        request_id: String,
        capsule_id: CapsuleId,
        rel_path: String,
        contents: Vec<u8>,
    },
    ReleaseCapsule {
        request_id: String,
        capsule_id: CapsuleId,
        epoch: Epoch,
    },
    VerifyGovernance {
        request_id: String,
        capsule_id: CapsuleId,
        presented_token: String,
        required_grant_capability: Option<String>,
    },
    AuthorizeGc {
        permit: GcPermit,
    },
    /// Synchronize an authoritative scoped `CapabilityGrant` from Control to Node's Hub registry.
    SyncGrant {
        request_id: Option<String>,
        grant: Box<CapabilityGrant>,
    },
    /// Revoke a `CapabilityGrant` on the target Node's Hub registry.
    RevokeGrant {
        request_id: Option<String>,
        grant_id: String,
    },
    /// Authoritative Control decision for a Node Broker's `ReserveBudget` or `SettleBudget` RPC.
    BudgetDecision {
        request_id: String,
        ok: bool,
        decision_id: Option<String>,
        error_code: Option<String>,
        error: Option<String>,
    },
    /// Read bounded gap-aware Capsule shim events after `after_seq` for SSE resume (ADR-0005).
    ReadEvents {
        request_id: String,
        capsule_id: CapsuleId,
        after_seq: u64,
    },
    /// Execute a command inside a Capsule's workspace directory.
    ExecCommand {
        request_id: String,
        capsule_id: CapsuleId,
        command: Vec<String>,
    },
    /// Export a `.tar.gz` archive of a Capsule's `/workspace` directory.
    ExportArchive {
        request_id: String,
        capsule_id: CapsuleId,
    },
    /// Lightweight control-plane liveness/latency probe (`<= 256 KiB` control lane).
    Ping {
        request_id: String,
        sent_at_us: u64,
    },
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExecuteForkGrant {
    pub fork_key: ForkKey,
    pub parent_id: CapsuleId,
    pub child_id: CapsuleId,
    pub parent_generation: u64,
    pub parent_epoch: Epoch,
    pub child_epoch: Epoch,
    pub budget_pool_id: BudgetPoolId,
    pub timeout_ms: u64,
    pub child_token: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExecuteForkManyGrant {
    pub fork_key: ForkKey,
    pub parent_id: CapsuleId,
    pub child_ids: Vec<CapsuleId>,
    pub parent_generation: u64,
    pub parent_epoch: Epoch,
    pub child_epochs: Vec<Epoch>,
    pub budget_pool_id: BudgetPoolId,
    pub timeout_ms: u64,
    pub child_tokens: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ForkManyStorageReceipt {
    pub fork_key: ForkKey,
    pub parent_id: CapsuleId,
    pub child_ids: Vec<CapsuleId>,
    pub parent_generation: u64,
    pub parent_epoch: Epoch,
    pub sealed_generation_id: String,
    pub parent_next_generation_id: String,
    pub child_generation_ids: Vec<String>,
    pub ancestor_generation_ids: Vec<String>,
    pub effective_mount_options: String,
    pub checkpoint: crate::DriverCheckpoint,
    pub timings_us: ForkStageTimingsUs,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct NodeTelemetry {
    #[serde(default)]
    pub warm_pool_paused: bool,
    pub cached_images: Vec<String>,
    pub cached_repos: Vec<String>,
    pub free_memory_mb: u64,
    pub total_memory_mb: u64,
    pub storage_backend: String,
    #[serde(default)]
    pub supports_hard_disk_quota: bool,
    pub disk_available_pct: u8,
    pub thin_data_available_pct: Option<u8>,
    pub thin_metadata_available_pct: Option<u8>,
    pub taints: Vec<String>,
    #[serde(default)]
    pub warm_pool_available: u64,
    #[serde(default)]
    pub ebpf_drops_total: u64,
    #[serde(default)]
    pub active_capsules: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum SliceRequest {
    Lease(crate::BudgetSliceLeaseRequest),
    Reconcile(crate::BudgetSliceReconcileRequest),
    Return(crate::BudgetSliceReturnRequest),
    ReportUnknownSpend(crate::BudgetUnknownSpendReportRequest),
}

/// Recovery can lose the result of an already dispatched turn, including any side effects.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum TurnErrorCode {
    #[serde(rename = "turn_outcome_unknown")]
    OutcomeUnknown,
}

/// Node -> Control tunnel messages.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "op", rename_all = "camelCase")]
pub enum NodeToControlFrame {
    RequestCapsuleDiskRecovery {
        recovery: CapsuleDiskRecovery,
    },
    CapsuleDiskReady {
        recovery: CapsuleDiskRecovery,
    },
    JobStepResult {
        request_id: String,
        result: Result<Vec<u8>, String>,
    },
    Telemetry {
        sample: NodeTelemetry,
    },
    RequestGenerationGc {
        generation_id: String,
    },
    BudgetSlice {
        request_id: String,
        request: SliceRequest,
    },
    RegisterNode {
        node_id: NodeId,
        instance_id: String,
    },
    AcquireResult {
        request_id: String,
        capsule_id: CapsuleId,
        ok: bool,
        generation_id: Option<String>,
        family_baseline_id: Option<String>,
        error: Option<String>,
        elapsed_us: u64,
    },
    ForkPrepared {
        receipt: Box<ForkStorageReceipt>,
    },
    ForkManyPrepared {
        receipt: Box<ForkManyStorageReceipt>,
    },
    ForkStageFailed {
        fork_key: ForkKey,
        parent_id: CapsuleId,
        parent_epoch: Epoch,
        code: u16,
        reason: String,
        parent_recovered: bool,
    },
    ForkManyStageFailed {
        fork_key: ForkKey,
        parent_id: CapsuleId,
        parent_epoch: Epoch,
        code: u16,
        reason: String,
    },
    ForkReady {
        fork_key: ForkKey,
        parent_id: CapsuleId,
        child_id: CapsuleId,
        parent_epoch: Epoch,
        timings_us: ForkStageTimingsUs,
    },
    ForkManyReady {
        fork_key: ForkKey,
        parent_id: CapsuleId,
        child_ids: Vec<CapsuleId>,
        parent_epoch: Epoch,
        timings_us: ForkStageTimingsUs,
    },
    ForkManyActivationFailed {
        fork_key: ForkKey,
        parent_id: CapsuleId,
        parent_epoch: Epoch,
        reason: String,
    },
    QueryForkManyDecision {
        receipt: Box<ForkManyStorageReceipt>,
        #[serde(default)]
        disk_lease: Option<(String, Epoch)>,
        fork_key: ForkKey,
        parent_id: CapsuleId,
        parent_epoch: Epoch,
        child_ids: Vec<CapsuleId>,
        child_epochs: Vec<Epoch>,
    },
    /// Reported when Control already durably `COMMITTED` the Fork, but post-commit local child
    /// activation (shim start, session resume, Broker UDS probe, or journal write) failed.
    ForkActivationFailed {
        fork_key: ForkKey,
        parent_id: CapsuleId,
        child_id: CapsuleId,
        parent_epoch: Epoch,
        reason: String,
    },
    QueryForkDecision {
        fork_key: ForkKey,
    },
    /// The Node is handing this public request to a detached shim.
    TurnRecoverable {
        request_id: String,
        capsule_id: CapsuleId,
        epoch: Epoch,
    },
    TurnResult {
        request_id: String,
        ok: bool,
        turn_seq: u64,
        session_id: Option<String>,
        workspace_digest: Option<String>,
        output: Option<String>,
        error: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_code: Option<TurnErrorCode>,
    },
    FileOpResult {
        request_id: String,
        ok: bool,
        contents: Option<Vec<u8>>,
        error: Option<String>,
    },
    ReleaseResult {
        request_id: String,
        capsule_id: CapsuleId,
        ok: bool,
        locally_unpinned_generations: Vec<String>,
        elapsed_us: u64,
        error: Option<String>,
    },
    GovernanceCheckResult {
        request_id: String,
        broker_status: u16,
        hub_grant_allowed: bool,
        budget_pool_id: Option<BudgetPoolId>,
        detail: String,
    },
    GcCompleted {
        evidence: GcCompletionEvidence,
    },
    /// Replay the original Hub request ID when the tunnel reconnects.
    ParkApproval {
        approval: Box<crate::ApprovalRequest>,
    },
    GrantAck {
        request_id: String,
        ok: bool,
        error: Option<String>,
    },
    /// Node Broker -> Control authoritative budget reservation request (ADR-0009).
    ReserveBudget {
        request_id: String,
        req: Box<BudgetReservationRequest>,
    },
    /// Node Broker -> Control authoritative idempotent budget settlement request (ADR-0009).
    SettleBudget {
        request_id: String,
        req: Box<BudgetSettlementRequest>,
    },
    EventsResult {
        request_id: String,
        ok: bool,
        events: Vec<crate::event::KaryonEvent>,
        error: Option<String>,
    },
    ExecResult {
        request_id: String,
        ok: bool,
        exit_code: i32,
        stdout: String,
        stderr: String,
        error: Option<String>,
    },
    ArchiveResult {
        request_id: String,
        ok: bool,
        tar_gz: Vec<u8>,
        error: Option<String>,
    },
    Pong {
        request_id: String,
        sent_at_us: u64,
    },
    ReportAuditEvent {
        input: Box<crate::trace::AuditRecordInput>,
    },
}
