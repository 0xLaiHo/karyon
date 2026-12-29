use karyon_schema::{
    BudgetPoolId, BudgetPoolSpec, BudgetPoolState, BudgetReservationRequest,
    BudgetSettlementRequest, BudgetSliceId, BudgetSliceLease, BudgetSliceLeaseRequest,
    BudgetSliceReconcileRequest, BudgetSliceReturnRequest, CapabilityGrant, CapsuleId,
    CapsuleRecord, Epoch, ForkKey, ForkManyOutcome, ForkManyStorageReceipt, ForkOutcome,
    ForkStageTimingsUs, ForkStorageReceipt, GcCompletionEvidence, GcPermit, GrantScope, Namespace,
    NodeId, OperationId,
};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BudgetReservationStatus {
    Reserved,
    Settled,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BudgetReservationRecord {
    pub namespace: Namespace,
    pub operation_id: OperationId,
    pub pool_id: BudgetPoolId,
    pub capsule_id: CapsuleId,
    pub epoch: Epoch,
    pub pricing_version: String,
    pub reserved_micro_usd: u64,
    pub actual_micro_usd: Option<u64>,
    pub status: BudgetReservationStatus,
    pub created_at_ms: i64,
    pub settled_at_ms: Option<i64>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UnknownSpendStatus {
    Pending,
    Resolved,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UnknownSpendSource {
    SliceOp,
    Reservation,
    NodeDiskLoss,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BudgetUnknownSpendRecord {
    pub namespace: Namespace,
    pub operation_id: OperationId,
    pub pool_id: BudgetPoolId,
    pub capsule_id: Option<CapsuleId>,
    pub slice_id: Option<BudgetSliceId>,
    pub node_id: Option<NodeId>,
    pub source: UnknownSpendSource,
    pub reserved_micro_usd: u64,
    pub actual_micro_usd: Option<u64>,
    pub released_micro_usd: Option<u64>,
    pub status: UnknownSpendStatus,
    pub request_digest_hex: Option<String>,
    pub reason: String,
    pub external_bill_ref: Option<String>,
    pub resolved_by: Option<String>,
    pub reported_at_ms: i64,
    pub resolved_at_ms: Option<i64>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BudgetSliceHoldSummary {
    pub slice_id: BudgetSliceId,
    pub node_id: NodeId,
    pub capsule_id: Option<CapsuleId>,
    pub granted_micro_usd: u64,
    pub spent_micro_usd: u64,
    pub returned_micro_usd: u64,
    pub held_micro_usd: u64,
    pub returning: bool,
    pub node_epoch: Epoch,
    pub pending_unknown_micro_usd: u64,
    pub active: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BudgetPoolDetailView {
    #[serde(flatten)]
    pub state: BudgetPoolState,
    pub available_micro_usd: u64,
    pub pending_unknown_micro_usd: u64,
    pub pending_unknown_spends: Vec<BudgetUnknownSpendRecord>,
    pub active_slices: Vec<BudgetSliceHoldSummary>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ReconcileUnknownBudgetSpendRequest {
    pub namespace: Namespace,
    pub pool_id: BudgetPoolId,
    pub operation_id: OperationId,
    pub actual_micro_usd: u64,
    pub external_bill_ref: Option<String>,
    pub actor: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NodeGatewayRecord {
    pub node_id: NodeId,
    pub hosting_server_id: u64,
    pub conn_epoch: u64,
    pub server_mesh_addr: String,
    pub updated_at_ms: i64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CasBlobLocation {
    pub sha256: String,
    pub snapshot_id: Option<String>,
    pub bytes: u64,
    pub replicas: Vec<u64>,
    pub s3_key: Option<String>,
    pub preserved_git: bool,
    pub updated_at_ms: i64,
}

/// Retention windows use the replicated command timestamp. A missing window disables that prune.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ArchivePrunePolicy {
    #[serde(default)]
    pub audit_retention_ms: Option<u64>,
    #[serde(default)]
    pub audit_keep_min_rows: u64,
    #[serde(default)]
    pub service_inbox_retention_ms: Option<u64>,
    #[serde(default)]
    pub service_inbox_keep_min_per_binding: u64,
    #[serde(default)]
    pub terminal_job_retention_ms: Option<u64>,
    #[serde(default)]
    pub idempotency_retention_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_cutpoint_id: Option<String>,
}

impl Default for ArchivePrunePolicy {
    fn default() -> Self {
        const DAY_MS: u64 = 24 * 60 * 60 * 1000;
        Self {
            audit_retention_ms: Some(7 * DAY_MS),
            service_inbox_retention_ms: Some(DAY_MS),
            terminal_job_retention_ms: Some(7 * DAY_MS),
            idempotency_retention_ms: Some(7 * DAY_MS),
            ..Self::prune_all_before_now(None)
        }
    }
}

impl ArchivePrunePolicy {
    pub fn prune_all_before_now(archive_cutpoint_id: Option<String>) -> Self {
        Self {
            audit_retention_ms: Some(0),
            audit_keep_min_rows: 0,
            service_inbox_retention_ms: Some(0),
            service_inbox_keep_min_per_binding: 0,
            terminal_job_retention_ms: Some(0),
            idempotency_retention_ms: Some(0),
            archive_cutpoint_id,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ArchivePruneSummary {
    pub pruned_audit_events: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_checkpoint_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_checkpoint_hash: Option<String>,
    pub pruned_service_alerts: u64,
    pub pruned_service_events: u64,
    pub pruned_job_runs: u64,
    pub pruned_job_events: u64,
    pub pruned_acquire_requests: u64,
    pub compacted_fork_operations: u64,
    pub skipped_unacknowledged_service_alerts: u64,
    pub skipped_jobs_with_unsettled_budget: u64,
    pub skipped_jobs_with_cas_refs: u64,
    pub skipped_acquires_active_or_unsettled: u64,
    pub skipped_forks_active_or_unsettled: u64,
}

/// Deterministic control-plane transitions. SQLite commits projections and outbox intents
/// together. Standalone engines also record the command in the same transaction.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "cmd", rename_all = "camelCase")]
pub enum ControlCommand {
    PruneArchivedHistory {
        policy: ArchivePrunePolicy,
    },
    ResolveFrozenWorkloads {
        node_id: NodeId,
        recovery: karyon_schema::CapsuleDiskRecovery,
    },
    ConfirmWorkspaceRecovered {
        node_id: NodeId,
        recovery: karyon_schema::CapsuleDiskRecovery,
    },
    DeclareNodeDiskLost {
        node_id: NodeId,
        expected_epoch: Epoch,
        reason: String,
    },
    AdvertiseCasPeer {
        server_id: u64,
        url: String,
    },
    Job {
        mutation: Box<crate::job_store::JobMutation>,
    },
    SetNodeCordon {
        node_id: NodeId,
        cordoned: bool,
    },
    FinishNodeDrain {
        node_id: NodeId,
    },
    RenewNodeLease {
        node_id: NodeId,
        epoch: Epoch,
        sample: karyon_schema::NodeTelemetry,
    },
    Service(Box<crate::reconciler::service_ledger::ServiceCommand>),
    RegisterNode {
        node_id: NodeId,
        instance_id: String,
    },
    CreateBudgetPool {
        spec: BudgetPoolSpec,
    },
    CreateBudgetPools {
        pools: Vec<BudgetPoolSpec>,
    },
    /// Sets or updates a single Capsule's own internal spending cap (in micro-USD), enforced
    /// alongside its outer shared `BudgetPool` limit (ADR-0009).
    SetCapsuleBudgetLimit {
        capsule_id: CapsuleId,
        max_cost_micro_usd: Option<u64>,
    },
    /// Atomically reserves conservative spending authority against both the shared `BudgetPool`
    /// and the individual Capsule cap in one Control SQLite `WAL FULL` transaction (ADR-0009).
    ReserveBudget {
        req: Box<BudgetReservationRequest>,
    },
    /// Idempotently settles a previously reserved budget operation, charging actual internal cost
    /// and releasing any unused difference once (ADR-0009).
    SettleBudget {
        req: Box<BudgetSettlementRequest>,
    },
    /// Atomically debits a bounded micro-USD quota slice from a `BudgetPool` to a Node for
    /// sub-10us local Broker admission and Raft Leader-election continuity.
    LeaseBudgetSlice {
        req: Box<BudgetSliceLeaseRequest>,
    },
    /// Idempotently settles incremental micro-USD usage reported by a Node against an active
    /// leased quota slice, deduplicated by `(slice_id, seq)`.
    ReconcileBudgetSlice {
        req: Box<BudgetSliceReconcileRequest>,
    },
    MarkBudgetSliceReturning {
        namespace: Namespace,
        slice_id: BudgetSliceId,
    },
    ReportUnknownBudgetSpend {
        req: Box<karyon_schema::BudgetUnknownSpendReportRequest>,
    },
    ReconcileUnknownBudgetSpend {
        req: Box<ReconcileUnknownBudgetSpendRequest>,
    },
    /// Returns unused credit after the Node seals and reconciles its slice.
    ReturnBudgetSlice {
        req: Box<BudgetSliceReturnRequest>,
    },
    /// Phase 1 of durable Capsule acquisition: persists an `Acquiring` record (and optional
    /// `(Namespace, Idempotency-Key)` binding) BEFORE sending `AcquireCapsule` to the Node so
    /// crashes never leave untracked Node orphans.
    BeginAcquireCapsule {
        idempotency_key: Option<String>,
        params_digest: Option<String>,
        capsule_id: CapsuleId,
        namespace: Namespace,
        node_id: NodeId,
        budget_pool_id: BudgetPoolId,
        epoch: Epoch,
    },
    /// Phase 2 of durable Capsule acquisition: transitions `Acquiring -> Ready` with authoritative
    /// generation/baseline identifiers returned by the Node.
    CompleteAcquireCapsule {
        capsule_id: CapsuleId,
        family_baseline_id: String,
        initial_generation_id: String,
    },
    /// Rolls back an unfinished `Acquiring` Capsule after Node failure, timeout, or crash sweep.
    FailAcquireCapsule {
        capsule_id: CapsuleId,
        reason: String,
    },
    RegisterCapsule {
        capsule_id: CapsuleId,
        namespace: Namespace,
        node_id: NodeId,
        budget_pool_id: BudgetPoolId,
        family_baseline_id: String,
        initial_generation_id: String,
        epoch: Epoch,
    },
    EnqueueFork {
        fork_key: ForkKey,
        parent_id: CapsuleId,
        params_digest: String,
        preallocated_child_id: CapsuleId,
        timeout_ms: u64,
    },
    /// Commit the request metadata before the asynchronous storage receipt arrives.
    /// Existing EnqueueFork commands continue to represent unlabeled requests.
    CommitForkIntent {
        fork_key: ForkKey,
        parent_id: CapsuleId,
        params_digest: String,
        preallocated_child_id: CapsuleId,
        timeout_ms: u64,
        #[serde(default)]
        branch_label: Option<String>,
    },
    CommitFork {
        fork_key: ForkKey,
        receipt: Box<ForkStorageReceipt>,
    },
    CommitForkMany {
        fork_key: ForkKey,
        params_digest: String,
        receipt: Box<ForkManyStorageReceipt>,
    },
    CommitForkManyWithLabel {
        fork_key: ForkKey,
        params_digest: String,
        receipt: Box<ForkManyStorageReceipt>,
        #[serde(default)]
        branch_label: Option<String>,
    },
    ResolveForkManyStage {
        node_id: NodeId,
        fork_key: ForkKey,
        parent_id: CapsuleId,
        parent_epoch: Epoch,
        child_ids: Vec<CapsuleId>,
        receipt: Box<ForkManyStorageReceipt>,
    },
    RecoverForkManyOnDisk {
        node_id: NodeId,
        disk_id: String,
        lease_epoch: Epoch,
        receipt: Box<ForkManyStorageReceipt>,
    },
    MarkForkManyReady {
        node_id: NodeId,
        fork_key: ForkKey,
        parent_id: CapsuleId,
        parent_epoch: Epoch,
        child_ids: Vec<CapsuleId>,
    },
    AbortFork {
        fork_key: ForkKey,
        parent_epoch: Epoch,
        reason: String,
        parent_recovered: bool,
    },
    MarkForkReady {
        fork_key: ForkKey,
        parent_id: CapsuleId,
        child_id: CapsuleId,
        parent_epoch: Epoch,
        timings_us: ForkStageTimingsUs,
    },
    /// Records post-COMMIT activation failure on the Node so child enters `Faulted` (preserving
    /// COMMITTED decision immutability), parent head slot is released if healthy, and callers fail
    /// deterministically instead of hanging forever.
    MarkForkActivationFailed {
        fork_key: ForkKey,
        parent_id: CapsuleId,
        child_id: CapsuleId,
        parent_epoch: Epoch,
        reason: String,
    },
    ReleaseCapsule {
        capsule_id: CapsuleId,
        namespace: Namespace,
    },
    IssueGrant {
        grant: CapabilityGrant,
    },
    RevokeGrant {
        grant_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        namespace: Option<Namespace>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capsule_id: Option<CapsuleId>,
    },
    MarkOutboxDelivered {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        intent_id: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operation_id: Option<String>,
    },
    ParkApproval {
        approval_id: String,
        capsule_id: CapsuleId,
        namespace: Namespace,
        capability_id: String,
        scope: GrantScope,
        job_id: Option<String>,
    },
    ApproveApproval {
        approval_id: String,
        namespace: Namespace,
        grant_id: String,
        scope_override: Option<GrantScope>,
        expires_at_ms: Option<i64>,
    },
    DenyApproval {
        approval_id: String,
        namespace: Namespace,
    },
    AuthorizeGc {
        generation_id: String,
        node_id: NodeId,
        permit_id: String,
    },
    ConfirmGcDeletion {
        evidence: GcCompletionEvidence,
    },
    /// Records which `karyon server` replica currently holds a `karyon-node`'s live dual-plane
    /// mTLS tunnel (`(NodeId, ConnEpoch)`) so ANY server replica can route Node RPCs directly.
    RegisterNodeGateway {
        node_id: NodeId,
        hosting_server_id: u64,
        conn_epoch: u64,
        server_mesh_addr: String,
    },
    /// Persists/merges multi-replica P2P CAS blob placement (`Snapshot` or `WinnerArchive`)
    /// across `karyon server` peers and optional `--cas-s3-bucket` object storage.
    RecordCasBlobLocation {
        sha256: String,
        snapshot_id: Option<String>,
        bytes: u64,
        replicas: Vec<u64>,
        s3_key: Option<String>,
        preserved_git: bool,
    },
    /// Publish a tenant-visible reference after the CAS placement has committed.
    RecordWorkspaceSnapshot {
        namespace: Namespace,
        snapshot_id: String,
        sha256: String,
        source_capsule: Option<CapsuleId>,
    },
    /// Replicated durable API key creation via OpenRaft (`K08`).
    CreateApiKey {
        key_id: String,
        namespace: Namespace,
        label: String,
        is_admin: bool,
        key_prefix: String,
        key_hash: String,
        expires_at_ms: Option<i64>,
    },
    /// Replicated scoped API key revocation via OpenRaft enforcing tenant & admin boundaries (`K07`, `K08`).
    RevokeApiKey {
        key_id: String,
        actor_namespace: Namespace,
        actor_is_admin: bool,
    },
    /// Appends a tamper-evident hash-chained governance audit event (`VaultCredentialUsed`,
    /// `GitPush`, `GrantIssued`, etc.) replicated deterministically across OpenRaft (Ticket 09).
    RecordAuditEvent {
        input: Box<karyon_schema::AuditRecordInput>,
    },
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PreparedHeadDispatch {
    pub fork_key: ForkKey,
    pub parent_id: CapsuleId,
    pub child_id: CapsuleId,
    pub node_id: NodeId,
    pub parent_generation: u64,
    pub parent_epoch: Epoch,
    pub child_epoch: Epoch,
    pub budget_pool_id: BudgetPoolId,
    pub timeout_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum CommandOutput {
    HistoryPruned {
        summary: Box<ArchivePruneSummary>,
    },
    WorkspaceRecovered,
    NodeDiskLost(crate::recovery::DiskLossReceipt),
    WorkspaceSnapshotRecorded,
    CasPeerAdvertised,
    JobApplied {
        job_id: String,
    },
    NodeCordonSet {
        node_id: NodeId,
        cordoned: bool,
        #[serde(default)]
        warm_pool: Option<karyon_schema::WarmPoolDirective>,
    },
    NodeLeaseRenewed {
        expires_at_ms: i64,
        #[serde(default)]
        warm_pool: Option<karyon_schema::WarmPoolDirective>,
    },
    ServiceChanged,
    ServiceRetryAfterIdle {
        until: i64,
    },
    ServiceEventAccepted {
        seq: u64,
        replay: bool,
    },
    NodeRegistered {
        node_id: NodeId,
        epoch: Epoch,
    },
    BudgetPoolCreated {
        pool_id: BudgetPoolId,
    },
    BudgetPoolsCreated {
        pools: Vec<BudgetPoolState>,
    },
    CapsuleBudgetLimitSet {
        capsule_id: CapsuleId,
        max_cost_micro_usd: Option<u64>,
    },
    BudgetReserved {
        reservation: BudgetReservationRecord,
        is_replay: bool,
    },
    BudgetSettled {
        reservation: BudgetReservationRecord,
        is_replay: bool,
    },
    BudgetSliceLeased {
        lease: BudgetSliceLease,
        is_replay: bool,
    },
    BudgetSliceReconciled {
        lease: BudgetSliceLease,
        is_replay: bool,
    },
    BudgetSliceMarkedReturning {
        lease: BudgetSliceLease,
        is_replay: bool,
    },
    UnknownBudgetSpendReported {
        record: Box<BudgetUnknownSpendRecord>,
        slice_lease: Option<BudgetSliceLease>,
        is_replay: bool,
    },
    UnknownBudgetSpendReconciled {
        record: Box<BudgetUnknownSpendRecord>,
        pool_state: BudgetPoolState,
        is_replay: bool,
    },
    BudgetSliceReturned {
        lease: BudgetSliceLease,
        returned_micro_usd: u64,
        is_replay: bool,
    },
    AcquireStarted {
        record: CapsuleRecord,
        is_replay: bool,
    },
    AcquireFailed {
        capsule_id: CapsuleId,
    },
    CapsuleRegistered {
        record: CapsuleRecord,
    },
    ForkEnqueued {
        outcome: ForkOutcome,
        node_id: NodeId,
        is_replay: bool,
        queue_pos: u64,
        promoted_head: Option<PreparedHeadDispatch>,
        outbox_intent_ids: Vec<i64>,
    },
    ForkCommitted {
        outcome: ForkOutcome,
        child_record: Option<CapsuleRecord>,
        node_id: NodeId,
        outbox_intent_id: Option<i64>,
    },
    ForkManyCommitted {
        outcome: ForkManyOutcome,
        is_replay: bool,
    },
    ForkManyStageAborted,
    ForkManyDiskDecision {
        outcome: Option<ForkManyOutcome>,
        reauthorize_pool: Option<BudgetPoolId>,
    },
    ForkAborted {
        outcome: ForkOutcome,
        next_head: Option<PreparedHeadDispatch>,
        next_head_outbox_id: Option<i64>,
    },
    ForkMarkedReady {
        outcome: ForkOutcome,
        next_head: Option<PreparedHeadDispatch>,
        next_head_outbox_id: Option<i64>,
    },
    ForkActivationMarkedFailed {
        outcome: ForkOutcome,
        next_head: Option<PreparedHeadDispatch>,
        next_head_outbox_id: Option<i64>,
    },
    CapsuleReleased {
        capsule_id: CapsuleId,
        aborted_forks: Vec<ForkKey>,
    },
    GrantIssued {
        grant_id: String,
        node_id: NodeId,
        outbox_intent_id: i64,
        #[serde(default)]
        outbox_operation_id: String,
    },
    GrantRevoked {
        grant_id: String,
        node_id: Option<NodeId>,
        outbox_intent_id: Option<i64>,
        #[serde(default)]
        outbox_operation_id: Option<String>,
    },
    OutboxDelivered {
        updated: u64,
    },
    ApprovalParked {
        approval: Box<crate::ParkedJobApproval>,
    },
    ApprovalApproved {
        approval: Box<crate::ParkedJobApproval>,
        grant: Box<CapabilityGrant>,
        node_id: NodeId,
        outbox_intent_id: i64,
        outbox_operation_id: String,
    },
    ApprovalDenied {
        approval: Box<crate::ParkedJobApproval>,
    },
    GcAuthorized {
        permit: GcPermit,
    },
    GcDeletionConfirmed {
        generation_id: String,
    },
    NodeGatewayRegistered {
        record: NodeGatewayRecord,
    },
    CasBlobLocationRecorded {
        location: CasBlobLocation,
    },
    ApiKeyCreated {
        record: crate::ApiKeyRecord,
    },
    ApiKeyRevoked {
        revoked: bool,
    },
    AuditEventRecorded {
        event: Box<karyon_schema::GovernanceAuditEvent>,
    },
}
