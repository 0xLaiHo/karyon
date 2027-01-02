mod recovery;

use recovery::JobRunRecord;
use std::collections::{BTreeMap, BTreeSet};

use crate::capsule::{
    AgentSpec, BudgetPoolId, BudgetSliceId, CapabilityPolicy, CapsuleId, CapsuleLifecycle, CapsuleRecord, CapsuleSpec, CapsuleStorageBackend,
    DriverCheckpoint, Epoch, ExtraMountSpec, ForkDecisionStatus, ForkKey, ForkManyOutcome, ForkManyRequestParams, ForkOutcome,
    ForkRequestParams, ForkStageTimingsUs, ForkStorageReceipt, IsolationClass, Namespace, NodeId,
    OperationId, ResourceLimits, SecurityPolicy, WorkloadId, WorkspaceMountSpec,
};
use crate::governance::{
    ApprovalEvent, ApprovalRequest, ApprovalStatus, BudgetPoolSpec, BudgetPoolState,
    BudgetReservationRequest, BudgetSettlementRequest, CapabilityGrant, CapsuleTokenClaims,
    GitGrantScope, GrantScope,
};
use crate::pricing::{ModelPrice, PricingCatalog, TokenUsage};
use crate::trace::{AuditEventKind, GovernanceAuditEvent};
use crate::workload::{AgentJobSpec, AgentServiceSpec};
use serde::Serialize;
use utoipa::{OpenApi, ToSchema};

#[allow(dead_code)]
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
enum ClusterMemberRole {
    Voter,
    Learner,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ClusterMemberInfo {
    raft_id: u64,
    rpc_addr: String,
    role: ClusterMemberRole,
    is_leader: bool,
    is_self: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    matched_log_index: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    caught_up: Option<bool>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ClusterMembersStatus {
    cluster_id: String,
    cluster_name: String,
    self_raft_id: u64,
    current_term: u64,
    #[schema(required = true)]
    leader_id: Option<u64>,
    #[schema(required = true)]
    leader_rpc_addr: Option<String>,
    #[schema(required = true)]
    last_log_index: Option<u64>,
    #[schema(required = true)]
    last_applied_index: Option<u64>,
    #[schema(required = true)]
    membership_log_index: Option<u64>,
    voters: Vec<u64>,
    learners: Vec<u64>,
    members: Vec<ClusterMemberInfo>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ClusterMemberUpsertRequest {
    #[schema(minimum = 1)]
    raft_id: u64,
    /// Required to add a new learner. Supply its Raft RPC host and port.
    rpc_addr: Option<String>,
    /// Defaults to learner.
    #[schema(required = false)]
    role: ClusterMemberRole,
    /// With role voter, atomically replace this existing voter with raftId.
    #[schema(minimum = 1)]
    replace_raft_id: Option<u64>,
    #[schema(required = false, default = true)]
    wait_caught_up: bool,
    /// Catch-up timeout in milliseconds. The server clamps this to 500–120000.
    #[schema(default = 15000)]
    timeout_ms: Option<u64>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct BackupCutpointDownloadPaths {
    manifest: String,
    sqlite: String,
    zstd: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct BackupTableCounts {
    nodes: u64,
    capsules: u64,
    budget_pools: u64,
    budget_reservations: u64,
    budget_slices: u64,
    fork_operations: u64,
    job_runs: u64,
    workspace_snapshots: u64,
    cas_blob_locations: u64,
    audit_events: u64,
    api_keys: u64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct BackupCasBlobLocation {
    sha256: String,
    #[schema(required = true)]
    snapshot_id: Option<String>,
    bytes: u64,
    replicas: Vec<u64>,
    #[schema(required = true)]
    s3_key: Option<String>,
    preserved_git: bool,
    updated_at_ms: i64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct BackupWorkspaceSnapshotRef {
    namespace: Namespace,
    snapshot_id: String,
    sha256: String,
    #[schema(required = true)]
    source_capsule: Option<CapsuleId>,
    recorded_at_ms: i64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct BackupJobWinnerRef {
    job_id: String,
    namespace: Namespace,
    #[schema(schema_with = job_run_status_schema)]
    status: String,
    #[schema(required = true)]
    winning_candidate_index: Option<usize>,
    #[schema(required = true)]
    winner_capsule_id: Option<CapsuleId>,
    #[schema(required = true)]
    workspace_digest: Option<String>,
    #[schema(required = true)]
    snapshot_sha256: Option<String>,
    #[schema(required = true)]
    diff_sha256: Option<String>,
    #[schema(required = true)]
    manifest_sha256: Option<String>,
    updated_at_ms: i64,
}

fn job_run_status_schema() -> utoipa::openapi::Ref {
    utoipa::openapi::Ref::from_schema_name("JobRunStatus")
}

// OpenRaft serializes these fields in snake_case. Peer metadata uses Karyon's wire format.
#[derive(Serialize, ToSchema)]
struct RaftLeaderId {
    term: u64,
    node_id: u64,
}

#[derive(Serialize, ToSchema)]
struct RaftLogId {
    leader_id: RaftLeaderId,
    index: u64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct RaftPeerNode {
    rpc_addr: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    cluster_id: Option<String>,
}

#[derive(Serialize, ToSchema)]
struct RaftMembership {
    configs: Vec<std::collections::BTreeSet<u64>>,
    nodes: std::collections::BTreeMap<String, RaftPeerNode>,
}

#[derive(Serialize, ToSchema)]
struct RaftStoredMembership {
    #[schema(required = true)]
    log_id: Option<RaftLogId>,
    membership: RaftMembership,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct BackupCutpointManifest {
    #[schema(pattern = "^bcp_[0-9a-f]{32}$")]
    cutpoint_id: String,
    format_version: u32,
    software_version: String,
    sqlite_version: String,
    created_at_ms: i64,
    cluster_id: String,
    cluster_name: String,
    #[schema(required = true)]
    server_raft_id: Option<u64>,
    #[schema(required = true)]
    last_applied: Option<RaftLogId>,
    last_membership: RaftStoredMembership,
    /// SHA-256 of the raw SQLite image.
    projection_sha256: String,
    projection_bytes: u64,
    /// SHA-256 of the zstd download.
    snapshot_zst_sha256: String,
    snapshot_zst_bytes: u64,
    snapshot_id: String,
    /// Snapshot store directory on the exporting server.
    snapshot_dir: String,
    /// Compressed projection file on the exporting server.
    projection_path: String,
    download_paths: BackupCutpointDownloadPaths,
    table_counts: BackupTableCounts,
    cas_blob_locations: Vec<BackupCasBlobLocation>,
    workspace_snapshots: Vec<BackupWorkspaceSnapshotRef>,
    job_winners: Vec<BackupJobWinnerRef>,
    /// Distinct CAS digests referenced by workspace snapshots and Job winners.
    referenced_cas_digests: Vec<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct LivenessResponse {
    status: String,
    role: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ReadinessResponse {
    ready: bool,
    role: String,
    mode: Option<String>,
    raft_id: Option<u64>,
    leader_id: Option<u64>,
    cluster_id: Option<String>,
    current_term: Option<u64>,
    reason: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct AuditChainCheckpoint {
    archived_through_seq: u64,
    checkpoint_hash: String,
    archived_at_ms: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    archive_cutpoint_id: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct AuditResponse {
    events: Vec<GovernanceAuditEvent>,
    #[schema(required = true)]
    checkpoint: Option<AuditChainCheckpoint>,
    chain_valid: bool,
    head_hash: Option<String>,
    chain_error: Option<String>,
}

#[allow(dead_code)]
#[derive(Serialize, ToSchema)]
enum NodeTaint {
    DiskPressure,
    MemoryPressure,
    ThinPoolMetadataPressure,
    Cordoned,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct NodeCapacitySnapshot {
    node_id: NodeId,
    cached_images: BTreeSet<String>,
    cached_repos: BTreeSet<String>,
    free_memory_mb: u64,
    total_memory_mb: u64,
    active_capsules: usize,
    taints: Vec<NodeTaint>,
    online: bool,
    supports_hard_disk_quota: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct NodesResponse {
    connected_nodes: Vec<NodeId>,
    capacities: Vec<NodeCapacitySnapshot>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct BackupCutpointArtifactEntry {
    sha256: String,
    #[schema(required = true)]
    bytes: Option<u64>,
    #[schema(required = true)]
    snapshot_id: Option<String>,
    download_path: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct BackupCutpointArtifactsResponse {
    cutpoint_id: String,
    referenced_cas_digests: Vec<String>,
    artifacts: Vec<BackupCutpointArtifactEntry>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ApiKeyRecord {
    key_id: String,
    namespace: Namespace,
    label: String,
    is_admin: bool,
    key_prefix: String,
    created_at_ms: i64,
    expires_at_ms: Option<i64>,
    revoked: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct CreateTokenBody {
    namespace: Option<String>,
    label: Option<String>,
    #[schema(required = false)]
    is_admin: bool,
    expires_at_ms: Option<i64>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct CreateTokenResponse {
    token: String,
    record: ApiKeyRecord,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct AcquireApiResponse {
    record: CapsuleRecord,
    capsule_token: String,
    node_elapsed_us: u64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ReleaseApiResponse {
    capsule_id: CapsuleId,
    aborted_forks: Vec<ForkKey>,
    locally_unpinned_generations: Vec<String>,
    node_elapsed_us: u64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct TurnApiResponse {
    turn_seq: u64,
    session_id: Option<String>,
    workspace_digest: Option<String>,
    output: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ExecApiResponse {
    exit_code: i32,
    stdout: String,
    stderr: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct GovernanceProbeApiResponse {
    broker_status: u16,
    hub_grant_allowed: bool,
    budget_pool_id: Option<BudgetPoolId>,
    detail: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct TurnRequestBody {
    prompt: String,
    write_file_path: Option<String>,
    write_file_content: Option<String>,
    /// Control wait in milliseconds, clamped to 1,000–600,000. Defaults to
    /// KARYON_TURN_TIMEOUT_MS or 300,000. Expiry does not cancel the node turn.
    timeout_ms: Option<u64>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ExecRequestBody {
    command: Vec<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct GovProbeBody {
    presented_token: String,
    required_grant_capability: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct PtyInfo {
    capsule_id: CapsuleId,
    node_id: NodeId,
    epoch: Epoch,
    pty_ready: bool,
    protocol: String,
    exec_endpoint: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct PortForwardInfo {
    capsule_id: CapsuleId,
    node_id: NodeId,
    target_port: u16,
    tunnel_protocol: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct CandidateTurn {
    prompt: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    driver: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    args: Option<Vec<String>>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct SubmitJobRequest {
    name: Option<String>,
    spec: AgentJobSpec,
    #[schema(required = false)]
    candidate_count: usize,
    #[schema(required = false)]
    shared_budget_micro_usd: u64,
    parent_capsule_id: Option<CapsuleId>,
    baseline_workspace_dir: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct JobSubmission {
    #[serde(flatten)]
    request: SubmitJobRequest,
    template: Option<CapsuleSpec>,
    #[schema(required = false)]
    baseline_files: BTreeMap<String, String>,
    #[schema(required = false)]
    candidate_turns: Vec<CandidateTurn>,
}

#[allow(dead_code)]
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum DiffKind {
    Added,
    Modified,
    Deleted,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct DiffEntry {
    rel_path: String,
    kind: DiffKind,
    before_sha256: Option<String>,
    after_sha256: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct WorkspaceDiff {
    entries: Vec<DiffEntry>,
    diff_digest: String,
}

#[allow(dead_code)]
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
enum ProtectedPathTamper {
    SymlinkAliasOrEscape { path: String, detail: String },
    HardLinkAlias { path: String, protected_path: String },
    WhiteoutOrCharDevice { path: String },
    GitConfigurationChanged,
    DeletedProtectedCopy { protected_path: String },
    ParentDirectoryReplaced { ancestor: String, protected_path: String },
    FileTypeReplaced { protected_path: String, detail: String },
    ProtectedContentModified { protected_path: String },
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct CandidateVerification {
    candidate_index: usize,
    candidate_capsule_id: CapsuleId,
    verifier_capsule_id: CapsuleId,
    exit_code: i32,
    passed: bool,
    stdout: String,
    stderr: String,
    tamper_attempts: Vec<ProtectedPathTamper>,
    mounted_ro_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    score: Option<f64>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    #[schema(required = false)]
    metrics: BTreeMap<String, f64>,
    #[schema(required = false, default = 0)]
    spent_micro_usd: u64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct WinnerArchive {
    job_id: String,
    winning_candidate_index: usize,
    snapshot_dir: String,
    manifest_path: String,
    diff_path: String,
    workspace_digest: String,
    diff: WorkspaceDiff,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct JobArchiveResponse {
    job_id: String,
    winning_candidate_index: usize,
    workspace_digest: String,
    diff: WorkspaceDiff,
    files: BTreeMap<String, String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct Binding {
    dedup_key: String,
    capsule_id: Option<CapsuleId>,
    node_id: Option<NodeId>,
    epoch: Epoch,
    ack_seq: u64,
    received_seq: u64,
    active: bool,
    updated_at_ms: i64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ServiceView {
    spec: AgentServiceSpec,
    budget_pool_id: BudgetPoolId,
    idle_ttl_ms: u64,
    bindings: Vec<Binding>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct CreateServiceBody {
    #[serde(flatten)]
    spec: AgentServiceSpec,
    webhook_secret: String,
    #[schema(required = false)]
    idle_ttl_ms: u64,
    #[schema(required = false)]
    max_cost_micro_usd: u64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct WebhookEvent {
    event_id: String,
    payload: serde_json::Value,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ServiceEventReceipt {
    seq: u64,
    replay: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ParkedJobApproval {
    request: ApprovalRequest,
    job_id: Option<String>,
    epoch: Epoch,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ParkApprovalBody {
    capsule_id: String,
    capability_id: String,
    scope: GrantScope,
    job_id: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ApproveBody {
    scope_override: Option<GrantScope>,
    expires_at_ms: Option<i64>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ApprovedGrant {
    approval: ApprovalRequest,
    grant: CapabilityGrant,
}

#[allow(dead_code)]
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum UnknownSpendSource {
    SliceOp,
    Reservation,
    NodeDiskLoss,
}

#[allow(dead_code)]
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum UnknownSpendStatus {
    Pending,
    Resolved,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct BudgetUnknownSpendRecord {
    namespace: Namespace,
    operation_id: OperationId,
    pool_id: BudgetPoolId,
    capsule_id: Option<CapsuleId>,
    slice_id: Option<BudgetSliceId>,
    node_id: Option<NodeId>,
    source: UnknownSpendSource,
    reserved_micro_usd: u64,
    actual_micro_usd: Option<u64>,
    released_micro_usd: Option<u64>,
    status: UnknownSpendStatus,
    request_digest_hex: Option<String>,
    reason: String,
    external_bill_ref: Option<String>,
    resolved_by: Option<String>,
    reported_at_ms: i64,
    resolved_at_ms: Option<i64>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct BudgetSliceHoldSummary {
    slice_id: BudgetSliceId,
    node_id: NodeId,
    capsule_id: Option<CapsuleId>,
    granted_micro_usd: u64,
    spent_micro_usd: u64,
    returned_micro_usd: u64,
    held_micro_usd: u64,
    returning: bool,
    node_epoch: Epoch,
    pending_unknown_micro_usd: u64,
    active: bool,
}

#[derive(serde::Deserialize, Serialize, ToSchema)]
pub struct BudgetPoolBatchRequest {
    #[schema(min_items = 1, max_items = 1024)]
    pub pools: Vec<BudgetPoolSpec>,
}

#[derive(Serialize, ToSchema)]
pub struct BudgetPoolBatchResponse {
    pub pools: Vec<BudgetPoolState>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct BudgetPoolDetailView {
    #[serde(flatten)]
    state: BudgetPoolState,
    available_micro_usd: u64,
    pending_unknown_micro_usd: u64,
    pending_unknown_spends: Vec<BudgetUnknownSpendRecord>,
    active_slices: Vec<BudgetSliceHoldSummary>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct UnknownSpendReportBody {
    operation_id: OperationId,
    capsule_id: CapsuleId,
    slice_id: Option<BudgetSliceId>,
    node_id: Option<NodeId>,
    reserved_micro_usd: u64,
    request_digest_hex: Option<String>,
    reason: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct UnknownSpendReconcileBody {
    actual_micro_usd: u64,
    external_bill_ref: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ReconciledSpend {
    record: BudgetUnknownSpendRecord,
    pool: BudgetPoolDetailView,
    is_replay: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct AcquireLeaseBody {
    lease_key: String,
    holder_capsule_id: String,
    holder_epoch: u64,
    ttl_ms: u64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct BlackboardPutBody {
    value: serde_json::Value,
    writer_capsule_id: String,
    writer_epoch: u64,
    lease_key: Option<String>,
    fencing_token: Option<u64>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct BlackboardLease {
    namespace: Namespace,
    lease_key: String,
    holder_capsule_id: CapsuleId,
    holder_epoch: Epoch,
    fencing_token: u64,
    expires_at_ms: i64,
    updated_at_ms: i64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct BlackboardEntry {
    namespace: Namespace,
    key: String,
    value: serde_json::Value,
    version: u64,
    last_writer_capsule_id: CapsuleId,
    last_writer_epoch: Epoch,
    last_fencing_token: u64,
    updated_at_ms: i64,
}

#[derive(Serialize, ToSchema)]
#[schema(value_type = String, format = Binary)]
struct BinaryPayload(Vec<u8>);

/// Export a consistent SQLite projection, its Raft position and its CAS references.
#[utoipa::path(
    post,
    path = "/v1/cluster/backup-cutpoint",
    security(("bearerAuth" = [])),
    responses(
        (status = 200, description = "Persisted backup cutpoint", body = BackupCutpointManifest),
        (status = 401, description = "Missing or invalid bearer token"),
        (status = 403, description = "Requires cluster administrator authority"),
        (status = 409, description = "Inconsistent projection or dangling CAS reference"),
        (status = 503, description = "Raft authority unavailable")
    )
)]
#[allow(dead_code)]
fn export_backup_cutpoint() {}

/// Read a verified cutpoint from the exporting server.
#[utoipa::path(
    get,
    path = "/v1/cluster/backup-cutpoints/{id}",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path, description = "Cutpoint ID returned by export", pattern = "^bcp_[0-9a-f]{32}$"),
        ("download" = Option<String>, Query, description = "manifest (default), zstd (alias snapshot), or sqlite")
    ),
    responses(
        (status = 200, description = "Manifest JSON, zstd-compressed projection, or raw SQLite image",
            content(
                (BackupCutpointManifest = "application/json"),
                ("application/zstd"),
                ("application/vnd.sqlite3")
            ),
            headers(
                ("x-karyon-cutpoint-id" = String, description = "Cutpoint ID for either binary download"),
                ("x-karyon-projection-sha256" = String, description = "Raw SQLite SHA-256 for either binary download"),
                ("x-karyon-snapshot-sha256" = String, description = "Compressed SHA-256 for the zstd download")
            )
        ),
        (status = 400, description = "Invalid cutpoint ID or download format"),
        (status = 401, description = "Missing or invalid bearer token"),
        (status = 403, description = "Requires cluster administrator authority"),
        (status = 404, description = "Unknown cutpoint on this server"),
        (status = 409, description = "Cutpoint verification failed"),
        (status = 503, description = "Raft authority unavailable for the credential check")
    )
)]
#[allow(dead_code)]
fn get_backup_cutpoint() {}

/// Read cluster membership and leader replication progress.
#[utoipa::path(
    get,
    path = "/v1/cluster/members",
    security(("bearerAuth" = [])),
    responses(
        (status = 200, description = "Current cluster membership", body = ClusterMembersStatus),
        (status = 401, description = "Missing or invalid bearer token"),
        (status = 403, description = "Requires cluster administrator authority"),
        (status = 503, description = "Raft authority unavailable")
    )
)]
#[allow(dead_code)]
fn list_cluster_members() {}

/// Add a learner, promote a member, or atomically replace a voter.
#[utoipa::path(
    post,
    path = "/v1/cluster/members",
    security(("bearerAuth" = [])),
    request_body = ClusterMemberUpsertRequest,
    responses(
        (status = 200, description = "Updated cluster membership", body = ClusterMembersStatus),
        (status = 400, description = "Invalid member ID or RPC address"),
        (status = 401, description = "Missing or invalid bearer token"),
        (status = 403, description = "Requires cluster administrator authority"),
        (status = 404, description = "Unknown member"),
        (status = 409, description = "Conflicting membership change"),
        (status = 503, description = "Raft authority unavailable"),
        (status = 504, description = "Timed out waiting for replication")
    )
)]
#[allow(dead_code)]
fn upsert_cluster_member() {}

/// Remove a learner or voter from the cluster.
#[utoipa::path(
    delete,
    path = "/v1/cluster/members/{raft_id}",
    params(("raft_id" = u64, Path, description = "Raft member ID")),
    security(("bearerAuth" = [])),
    responses(
        (status = 200, description = "Remaining cluster membership", body = ClusterMembersStatus),
        (status = 400, description = "Invalid member ID"),
        (status = 401, description = "Missing or invalid bearer token"),
        (status = 403, description = "Requires cluster administrator authority"),
        (status = 404, description = "Unknown member"),
        (status = 409, description = "Last voter or conflicting membership change"),
        (status = 503, description = "Raft authority unavailable"),
        (status = 504, description = "Timed out waiting for replication")
    )
)]
#[allow(dead_code)]
fn remove_cluster_member() {}

#[utoipa::path(
    post,
    path = "/v1/capsules",
    security(("bearerAuth" = [])),
    params(("Idempotency-Key" = Option<String>, Header, description = "Namespace-scoped replay key")),
    request_body = CapsuleSpec,
    responses(
        (status = 200, description = "Capsule acquired", body = AcquireApiResponse)
    )
)]
#[allow(dead_code)]
fn doc_acquire_capsule() {}

#[utoipa::path(
    post,
    path = "/v1/capsules/{id}/fork",
    security(("bearerAuth" = [])),
    params(("id" = String, Path), ("Idempotency-Key" = String, Header)),
    request_body = ForkRequestParams,
    responses(
        (status = 200, description = "Durable Fork committed and READY", body = ForkOutcome),
        (status = 409, description = "Capsule busy or idempotency key parameter conflict")
    )
)]
#[allow(dead_code)]
fn doc_fork_capsule() {}

#[utoipa::path(
    post,
    path = "/v1/capsules/{id}/release",
    security(("bearerAuth" = [])),
    params(("id" = String, Path)),
    responses(
        (status = 200, description = "Capsule logically released", body = ReleaseApiResponse)
    )
)]
#[allow(dead_code)]
fn doc_release_capsule() {}

#[utoipa::path(
    get,
    path = "/v1/health",
    responses(
        (status = 200, description = "Health check", body = String, content_type = "text/plain")
    )
)]
#[allow(dead_code)]
fn doc_health() {}

#[utoipa::path(
    get,
    path = "/livez",
    responses(
        (status = 200, description = "Process is alive", body = LivenessResponse)
    )
)]
#[allow(dead_code)]
fn doc_livez() {}

#[utoipa::path(
    get,
    path = "/readyz",
    responses(
        (status = 200, description = "Server is ready", body = ReadinessResponse),
        (status = 503, description = "Server is shutting down or lacks quorum", body = ReadinessResponse)
    )
)]
#[allow(dead_code)]
fn doc_readyz() {}

#[utoipa::path(
    get,
    path = "/metrics",
    responses(
        (status = 200, description = "Prometheus metrics", body = String, content_type = "text/plain")
    )
)]
#[allow(dead_code)]
fn doc_metrics() {}

#[utoipa::path(
    get,
    path = "/v1/audit",
    security(("bearerAuth" = [])),
    params(
        ("after_seq" = Option<u64>, Query, description = "Return events strictly after this sequence in ascending order. Omit to select the latest events."),
        ("limit" = Option<usize>, Query, description = "Maximum events to return (default 200, clamped to 1–2000)"),
        ("verify" = Option<bool>, Query, description = "Verify the audit hash chain (default true)")
    ),
    responses(
        (status = 200, description = "Visible audit events and chain verification result", body = AuditResponse)
    )
)]
#[allow(dead_code)]
fn doc_audit() {}

#[utoipa::path(
    get,
    path = "/v1/openapi.json",
    responses(
        (status = 200, description = "OpenAPI document", body = serde_json::Value)
    )
)]
#[allow(dead_code)]
fn doc_openapi() {}

#[utoipa::path(
    get,
    path = "/v1/cluster/backup-cutpoints/{id}/artifacts",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path)
    ),
    responses(
        (status = 200, description = "CAS artifacts referenced by the cutpoint", body = BackupCutpointArtifactsResponse)
    )
)]
#[allow(dead_code)]
fn doc_cutpoint_artifacts() {}

#[utoipa::path(
    get,
    path = "/v1/cluster/backup-cutpoints/{id}/artifacts/{digest}",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path),
        ("digest" = String, Path, description = "Referenced CAS SHA-256 digest")
    ),
    responses(
        (status = 200, description = "Immutable artifact bytes", body = BinaryPayload, content_type = "application/octet-stream", headers(
            ("x-karyon-cutpoint-id" = String, description = "Exporting cutpoint ID"),
            ("x-karyon-sha256" = String, description = "SHA-256 of the response body")
        ))
    )
)]
#[allow(dead_code)]
fn doc_cutpoint_artifact() {}

#[utoipa::path(
    get,
    path = "/v1/nodes",
    security(("bearerAuth" = [])),
    responses(
        (status = 200, description = "Connected Nodes and capacity reports", body = NodesResponse)
    )
)]
#[allow(dead_code)]
fn doc_nodes() {}

#[utoipa::path(
    post,
    path = "/v1/nodes/{id}/cordon",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path)
    ),
    responses(
        (status = 204, description = "Node cordoned")
    )
)]
#[allow(dead_code)]
fn doc_cordon() {}

#[utoipa::path(
    post,
    path = "/v1/nodes/{id}/uncordon",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path)
    ),
    responses(
        (status = 204, description = "Node uncordoned")
    )
)]
#[allow(dead_code)]
fn doc_uncordon() {}

#[utoipa::path(
    post,
    path = "/v1/nodes/{id}/drain",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path),
        ("graceTimeout" = Option<u32>, Query, description = "Grace period in seconds (default 60)")
    ),
    responses(
        (status = 204, description = "Node drained")
    )
)]
#[allow(dead_code)]
fn doc_drain() {}

#[utoipa::path(
    get,
    path = "/v1/tokens",
    security(("bearerAuth" = [])),
    responses(
        (status = 200, description = "Visible API keys", body = [ApiKeyRecord])
    )
)]
#[allow(dead_code)]
fn doc_tokens() {}

#[utoipa::path(
    post,
    path = "/v1/tokens",
    security(("bearerAuth" = [])),
    request_body = CreateTokenBody,
    responses(
        (status = 200, description = "New bearer token and metadata", body = CreateTokenResponse)
    )
)]
#[allow(dead_code)]
fn doc_create_token() {}

#[utoipa::path(
    post,
    path = "/v1/tokens/{key_id}/revoke",
    security(("bearerAuth" = [])),
    params(
        ("key_id" = String, Path)
    ),
    responses(
        (status = 204, description = "API key revoked")
    )
)]
#[allow(dead_code)]
fn doc_revoke_token() {}

#[utoipa::path(
    get,
    path = "/v1/capsules",
    security(("bearerAuth" = [])),
    responses(
        (status = 200, description = "Capsules in the caller namespace", body = [CapsuleRecord])
    )
)]
#[allow(dead_code)]
fn doc_capsules() {}

#[utoipa::path(
    get,
    path = "/v1/capsules/{id}",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path)
    ),
    responses(
        (status = 200, description = "Current Capsule record", body = CapsuleRecord)
    )
)]
#[allow(dead_code)]
fn doc_capsule() {}

#[utoipa::path(
    post,
    path = "/v1/capsules/{id}/fork-many",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path),
        ("Idempotency-Key" = String, Header, description = "Namespace-scoped replay key")
    ),
    request_body = ForkManyRequestParams,
    responses(
        (status = 200, description = "Committed child forks", body = ForkManyOutcome),
        (status = 409, description = "Parent busy or replay parameters conflict")
    )
)]
#[allow(dead_code)]
fn doc_fork_many() {}

#[utoipa::path(
    post,
    path = "/v1/capsules/{id}/turns",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path)
    ),
    request_body = TurnRequestBody,
    responses(
        (status = 200, description = "Completed turn", body = TurnApiResponse),
        (status = 409, description = "Conflict. If code is turn_outcome_unknown the original turn may have executed. safeToRetry is false. Inspect the workspace and events before taking further action.")
    )
)]
#[allow(dead_code)]
fn doc_turn() {}

#[utoipa::path(
    post,
    path = "/v1/capsules/{id}/exec",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path)
    ),
    request_body = ExecRequestBody,
    responses(
        (status = 200, description = "Command output and exit code", body = ExecApiResponse)
    )
)]
#[allow(dead_code)]
fn doc_exec() {}

#[utoipa::path(
    get,
    path = "/v1/capsules/{id}/events",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path),
        ("afterSeq" = Option<u64>, Query, description = "Resume after this sequence, overriding Last-Event-ID"),
        ("queueCap" = Option<usize>, Query, description = "Maximum queued events per subscriber"),
        ("Last-Event-ID" = Option<u64>, Header, description = "Resume cursor"),
        ("follow" = Option<bool>, Query, description = "Keep streaming new events")
    ),
    responses(
        (status = 200, description = "Capsule event stream", body = String, content_type = "text/event-stream")
    )
)]
#[allow(dead_code)]
fn doc_capsule_events() {}

#[utoipa::path(
    get,
    path = "/v1/capsules/{id}/files",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path),
        ("path" = String, Query, description = "Workspace-relative file path")
    ),
    responses(
        (status = 200, description = "Workspace file bytes", body = BinaryPayload, content_type = "application/octet-stream")
    )
)]
#[allow(dead_code)]
fn doc_read_file() {}

#[utoipa::path(
    put,
    path = "/v1/capsules/{id}/files",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path),
        ("path" = String, Query, description = "Workspace-relative file path")
    ),
    request_body(content = BinaryPayload, content_type = "application/octet-stream"),
    responses(
        (status = 204, description = "Workspace file written")
    )
)]
#[allow(dead_code)]
fn doc_write_file() {}

#[utoipa::path(
    get,
    path = "/v1/capsules/{id}/archive",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path)
    ),
    responses(
        (status = 200, description = "Live workspace archive streamed from the data plane", body = BinaryPayload, content_type = "application/gzip", headers(
            ("X-Karyon-Sha256" = String, description = "Optional SHA-256 when available. The live stream can omit this header.")
        ))
    )
)]
#[allow(dead_code)]
fn doc_archive() {}

#[utoipa::path(
    get,
    path = "/v1/capsules/{id}/pty",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path),
        ("cols" = Option<u16>, Query, description = "Terminal columns (default 80)"),
        ("rows" = Option<u16>, Query, description = "Terminal rows (default 24)"),
        ("cmd" = Option<String>, Query, description = "Command, optionally a JSON argv array")
    ),
    responses(
        (status = 101, description = "WebSocket upgraded to a data-plane PTY"),
        (status = 200, description = "PTY connection information when queried without an upgrade", body = PtyInfo)
    )
)]
#[allow(dead_code)]
fn doc_pty() {}

#[utoipa::path(
    get,
    path = "/v1/capsules/{id}/port-forward",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path),
        ("port" = Option<u16>, Query, description = "TCP destination port (default 8080)")
    ),
    responses(
        (status = 101, description = "WebSocket upgraded to a data-plane port forward"),
        (status = 200, description = "Connection information when queried without an upgrade", body = PortForwardInfo)
    )
)]
#[allow(dead_code)]
fn doc_port_forward() {}

#[utoipa::path(
    post,
    path = "/v1/capsules/{id}/grants",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path)
    ),
    request_body = CapabilityGrant,
    responses(
        (status = 201, description = "Grant issued")
    )
)]
#[allow(dead_code)]
fn doc_issue_grant() {}

#[utoipa::path(
    post,
    path = "/v1/capsules/{id}/grants/{grant_id}/revoke",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path),
        ("grant_id" = String, Path)
    ),
    responses(
        (status = 204, description = "Grant revoked")
    )
)]
#[allow(dead_code)]
fn doc_revoke_grant() {}

#[utoipa::path(
    post,
    path = "/v1/capsules/{id}/governance-check",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path)
    ),
    request_body = GovProbeBody,
    responses(
        (status = 200, description = "Broker and capability grant decisions", body = GovernanceProbeApiResponse)
    )
)]
#[allow(dead_code)]
fn doc_governance_check() {}

#[utoipa::path(
    get,
    path = "/v1/jobs",
    security(("bearerAuth" = [])),
    responses(
        (status = 200, description = "Jobs in the caller namespace", body = [JobRunRecord])
    )
)]
#[allow(dead_code)]
fn doc_jobs() {}

#[utoipa::path(
    post,
    path = "/v1/jobs",
    security(("bearerAuth" = [])),
    params(
        ("Idempotency-Key" = Option<String>, Header, description = "Namespace-scoped replay key")
    ),
    request_body = JobSubmission,
    responses(
        (status = 200, description = "Submitted job", body = JobRunRecord)
    )
)]
#[allow(dead_code)]
fn doc_submit_job() {}

#[utoipa::path(
    get,
    path = "/v1/jobs/{id}",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path)
    ),
    responses(
        (status = 200, description = "Job record", body = JobRunRecord)
    )
)]
#[allow(dead_code)]
fn doc_job() {}

#[utoipa::path(
    get,
    path = "/v1/jobs/{id}/events",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path),
        ("afterSeq" = Option<u64>, Query, description = "Resume after this sequence, overriding Last-Event-ID"),
        ("queueCap" = Option<usize>, Query, description = "Maximum queued events per subscriber"),
        ("Last-Event-ID" = Option<u64>, Header, description = "Resume cursor"),
        ("follow" = Option<bool>, Query, description = "Keep streaming new events")
    ),
    responses(
        (status = 200, description = "Job event stream", body = String, content_type = "text/event-stream")
    )
)]
#[allow(dead_code)]
fn doc_job_events() {}

#[utoipa::path(
    get,
    path = "/v1/jobs/{id}/archive",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path)
    ),
    responses(
        (status = 200, description = "Winner archive including diff and files", body = JobArchiveResponse)
    )
)]
#[allow(dead_code)]
fn doc_job_archive() {}

#[utoipa::path(
    get,
    path = "/v1/services",
    security(("bearerAuth" = [])),
    responses(
        (status = 200, description = "Services in the caller namespace", body = [ServiceView])
    )
)]
#[allow(dead_code)]
fn doc_services() {}

#[utoipa::path(
    post,
    path = "/v1/services",
    security(("bearerAuth" = [])),
    request_body = CreateServiceBody,
    responses(
        (status = 201, description = "Registered service", body = ServiceView)
    )
)]
#[allow(dead_code)]
fn doc_create_service() {}

#[utoipa::path(
    get,
    path = "/v1/services/{id}",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path)
    ),
    responses(
        (status = 200, description = "Service and active bindings", body = ServiceView)
    )
)]
#[allow(dead_code)]
fn doc_service() {}

#[utoipa::path(
    delete,
    path = "/v1/services/{id}",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path)
    ),
    responses(
        (status = 204, description = "Service removed")
    )
)]
#[allow(dead_code)]
fn doc_delete_service() {}

#[utoipa::path(
    get,
    path = "/v1/services/{id}/events",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path),
        ("afterSeq" = Option<u64>, Query, description = "Resume after this sequence, overriding Last-Event-ID"),
        ("queueCap" = Option<usize>, Query, description = "Maximum queued events per subscriber"),
        ("Last-Event-ID" = Option<u64>, Header, description = "Resume cursor")
    ),
    responses(
        (status = 200, description = "Service event stream", body = String, content_type = "text/event-stream")
    )
)]
#[allow(dead_code)]
fn doc_service_events() {}

#[utoipa::path(
    post,
    path = "/v1/services/{id}/events",
    params(
        ("id" = String, Path),
        ("X-Karyon-Signature" = String, Header, description = "sha256= followed by the hex HMAC-SHA256 of the raw body")
    ),
    request_body = WebhookEvent,
    responses(
        (status = 202, description = "New event accepted", body = ServiceEventReceipt),
        (status = 200, description = "Previously accepted event", body = ServiceEventReceipt),
        (status = 401, description = "Invalid webhook signature")
    )
)]
#[allow(dead_code)]
fn doc_ingest_service_event() {}

#[utoipa::path(
    get,
    path = "/v1/approvals",
    security(("bearerAuth" = [])),
    params(
        ("jobId" = Option<String>, Query, description = "Filter approvals by job")
    ),
    responses(
        (status = 200, description = "Parked approvals", body = [ParkedJobApproval])
    )
)]
#[allow(dead_code)]
fn doc_approvals() {}

#[utoipa::path(
    get,
    path = "/v1/approvals/events",
    security(("bearerAuth" = [])),
    params(
        ("afterSeq" = Option<u64>, Query, description = "Resume after this sequence, overriding Last-Event-ID"),
        ("follow" = Option<bool>, Query, description = "Keep streaming after replay (default false)"),
        ("Last-Event-ID" = Option<u64>, Header, description = "Resume cursor"),
        ("queueCap" = Option<usize>, Query, description = "Subscriber queue capacity, clamped to 1–1024")
    ),
    responses(
        (status = 200, description = "Approval events in the caller namespace. Each SSE data field contains an ApprovalEvent.", body = String, content_type = "text/event-stream")
    )
)]
#[allow(dead_code)]
fn doc_approval_events() {}

#[utoipa::path(
    post,
    path = "/v1/approvals",
    security(("bearerAuth" = [])),
    request_body = ParkApprovalBody,
    responses(
        (status = 202, description = "Approval parked", body = ApprovalRequest)
    )
)]
#[allow(dead_code)]
fn doc_park_approval() {}

#[utoipa::path(
    post,
    path = "/v1/approvals/{id}/approve",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path)
    ),
    request_body = Option<ApproveBody>,
    responses(
        (status = 200, description = "Approval decision and issued grant", body = ApprovedGrant)
    )
)]
#[allow(dead_code)]
fn doc_approve() {}

#[utoipa::path(
    post,
    path = "/v1/approvals/{id}/deny",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path)
    ),
    responses(
        (status = 200, description = "Denied approval", body = ApprovalRequest)
    )
)]
#[allow(dead_code)]
fn doc_deny() {}

#[utoipa::path(
    post,
    path = "/v1/budget-pools",
    security(("bearerAuth" = [])),
    request_body = BudgetPoolSpec,
    responses(
        (status = 200, description = "Created or matched pool. Reuse poolId only with the same limit and pricingVersion.", body = BudgetPoolState),
        (status = 400, description = "Invalid poolId or amount outside the SQLite integer range"),
        (status = 403, description = "Pool belongs to another namespace"),
        (status = 409, description = "Pool ID is already bound to different parameters"),
        (status = 503, description = "Write unavailable. For write_outcome_unknown, query the original poolId before any retry."),
        (status = 504, description = "Write deadline exceeded. A write_outcome_unknown may still commit. Reconcile via GET using the original poolId and resubmit only identical parameters.")
    )
)]
#[allow(dead_code)]
fn doc_create_pool() {}

#[utoipa::path(
    post,
    path = "/v1/budget-pools:batch",
    security(("bearerAuth" = [])),
    request_body = BudgetPoolBatchRequest,
    responses(
        (status = 200, description = "Atomically created or matched all pools in the caller namespace. States follow request order.", body = BudgetPoolBatchResponse),
        (status = 400, description = "Require 1 to 1024 valid, distinct pool IDs and a command of at most 180 KiB"),
        (status = 403, description = "A pool belongs to another namespace. No pools created."),
        (status = 409, description = "A pool has different creation parameters. No pools created."),
        (status = 503, description = "Write unavailable. For write_outcome_unknown, reconcile all poolIds via GET."),
        (status = 504, description = "Batch may still commit. Reconcile all poolIds via GET and retry only with identical parameters.")
    )
)]
#[allow(dead_code)]
fn doc_create_pools() {}

#[utoipa::path(
    get,
    path = "/v1/budget-pools/{id}",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path)
    ),
    responses(
        (status = 200, description = "Pool balance, holds and pending unknown spends", body = BudgetPoolDetailView)
    )
)]
#[allow(dead_code)]
fn doc_pool() {}

#[utoipa::path(
    post,
    path = "/v1/budget-pools/{id}/unknown-spends",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path)
    ),
    request_body = UnknownSpendReportBody,
    responses(
        (status = 200, description = "Recorded unknown spend", body = BudgetUnknownSpendRecord)
    )
)]
#[allow(dead_code)]
fn doc_unknown_spend() {}

#[utoipa::path(
    post,
    path = "/v1/budget-pools/{id}/unknown-spends/{operation_id}/reconcile",
    security(("bearerAuth" = [])),
    params(
        ("id" = String, Path),
        ("operation_id" = String, Path)
    ),
    request_body = UnknownSpendReconcileBody,
    responses(
        (status = 200, description = "Reconciled spend and current pool balance", body = ReconciledSpend)
    )
)]
#[allow(dead_code)]
fn doc_reconcile_spend() {}

#[utoipa::path(
    post,
    path = "/v1/blackboard/leases",
    security(("bearerAuth" = [])),
    request_body = AcquireLeaseBody,
    responses(
        (status = 200, description = "Acquired fencing lease", body = BlackboardLease)
    )
)]
#[allow(dead_code)]
fn doc_blackboard_lease() {}

#[utoipa::path(
    get,
    path = "/v1/blackboard/{key}",
    security(("bearerAuth" = [])),
    params(
        ("key" = String, Path, description = "Blackboard key, including any slash-separated segments")
    ),
    responses(
        (status = 200, description = "Blackboard entry", body = BlackboardEntry)
    )
)]
#[allow(dead_code)]
fn doc_blackboard_get() {}

#[utoipa::path(
    put,
    path = "/v1/blackboard/{key}",
    security(("bearerAuth" = [])),
    params(
        ("key" = String, Path, description = "Blackboard key, including any slash-separated segments")
    ),
    request_body = BlackboardPutBody,
    responses(
        (status = 200, description = "Updated blackboard entry", body = BlackboardEntry)
    )
)]
#[allow(dead_code)]
fn doc_blackboard_put() {}

#[allow(dead_code)]
#[derive(utoipa::IntoParams)]
#[into_params(parameter_in = Header)]
struct TraceHeader {
    /// W3C trace context propagated by the HTTP middleware.
    traceparent: Option<String>,
}

#[allow(dead_code)]
#[derive(utoipa::IntoParams)]
#[into_params(parameter_in = Header)]
struct NamespaceHeader {
    /// Requested namespace, subject to the bearer's namespace permissions.
    #[param(rename = "X-Karyon-Namespace")]
    namespace: Option<String>,
}

struct RecoveryBearer;

impl utoipa::Modify for RecoveryBearer {
    fn modify(&self, doc: &mut utoipa::openapi::OpenApi) {
        use utoipa::openapi::security::{Http, HttpAuthScheme, SecurityScheme};
        use utoipa::IntoParams;
        for (path, item) in &mut doc.paths.paths {
            let headers = item.parameters.get_or_insert_with(Vec::new);
            headers.extend(TraceHeader::into_params(|| None));
            if !matches!(path.as_str(), "/v1/health" | "/livez" | "/readyz" | "/metrics" | "/v1/openapi.json") {
                headers.extend(NamespaceHeader::into_params(|| None));
            }
        }
        doc.components
            .get_or_insert_with(Default::default)
            .add_security_scheme(
                "bearerAuth",
                SecurityScheme::Http(Http::new(HttpAuthScheme::Bearer)),
            );
    }
}

#[derive(OpenApi)]
#[openapi(
    modifiers(&RecoveryBearer),
    info(
        title = "Karyon Runtime API",
        version = "0.1.0",
        license(name = "Apache-2.0")
    ),
    paths(
        doc_health,
        doc_livez,
        doc_readyz,
        doc_metrics,
        doc_audit,
        doc_openapi,
        doc_cutpoint_artifacts,
        doc_cutpoint_artifact,
        doc_nodes,
        doc_cordon,
        doc_uncordon,
        doc_drain,
        doc_tokens,
        doc_create_token,
        doc_revoke_token,
        doc_capsules,
        doc_capsule,
        doc_fork_many,
        doc_turn,
        doc_exec,
        doc_capsule_events,
        doc_read_file,
        doc_write_file,
        doc_archive,
        doc_pty,
        doc_port_forward,
        doc_issue_grant,
        doc_revoke_grant,
        doc_governance_check,
        doc_jobs,
        doc_submit_job,
        doc_job,
        doc_job_events,
        doc_job_archive,
        doc_services,
        doc_create_service,
        doc_service,
        doc_delete_service,
        doc_service_events,
        doc_ingest_service_event,
        doc_approvals,
        doc_approval_events,
        doc_park_approval,
        doc_approve,
        doc_deny,
        doc_create_pool,
        doc_create_pools,
        doc_pool,
        doc_unknown_spend,
        doc_reconcile_spend,
        doc_blackboard_lease,
        doc_blackboard_get,
        doc_blackboard_put,
        doc_acquire_capsule,
        doc_fork_capsule,
        doc_release_capsule,
        list_cluster_members,
        upsert_cluster_member,
        remove_cluster_member,
        export_backup_cutpoint,
        get_backup_cutpoint,
        recovery::node_recovery,
        recovery::confirm_disk_loss,
        recovery::capsule_recovery,
        recovery::snapshot_capsule,
        recovery::download_snapshot,
        recovery::retry_job,
        recovery::upload_snapshot,
        recovery::job_snapshot
    ),
    components(schemas(
        recovery::NodeRecoveryState,
        recovery::WorkspaceState,
        recovery::DiskLossReceipt,
        recovery::NodeRecovery,
        recovery::DiskLossDeclaration,
        recovery::WorkspaceArtifactRef,
        recovery::CapsuleRecovery,
        recovery::SnapshotUploadResponse,
        recovery::RetryLostJobRequest,
        recovery::JobExecution,
        recovery::JobRunStatus,
        recovery::JobRunRecord,
        LivenessResponse,
        ReadinessResponse,
        AuditResponse,
        AuditChainCheckpoint,
        NodeTaint,
        NodeCapacitySnapshot,
        NodesResponse,
        BackupCutpointArtifactEntry,
        BackupCutpointArtifactsResponse,
        ApiKeyRecord,
        CreateTokenBody,
        CreateTokenResponse,
        AcquireApiResponse,
        ReleaseApiResponse,
        TurnApiResponse,
        ExecApiResponse,
        GovernanceProbeApiResponse,
        TurnRequestBody,
        ExecRequestBody,
        GovProbeBody,
        PtyInfo,
        PortForwardInfo,
        CandidateTurn,
        SubmitJobRequest,
        JobSubmission,
        DiffKind,
        DiffEntry,
        WorkspaceDiff,
        ProtectedPathTamper,
        CandidateVerification,
        WinnerArchive,
        JobArchiveResponse,
        Binding,
        ServiceView,
        CreateServiceBody,
        WebhookEvent,
        ServiceEventReceipt,
        ParkedJobApproval,
        ParkApprovalBody,
        ApproveBody,
        ApprovedGrant,
        UnknownSpendSource,
        UnknownSpendStatus,
        BudgetUnknownSpendRecord,
        BudgetSliceHoldSummary,
        BudgetPoolDetailView,
        UnknownSpendReportBody,
        UnknownSpendReconcileBody,
        ReconciledSpend,
        AcquireLeaseBody,
        BlackboardPutBody,
        BlackboardLease,
        BlackboardEntry,
        BinaryPayload,
        RaftLeaderId,
        RaftLogId,
        RaftPeerNode,
        RaftMembership,
        RaftStoredMembership,
        BudgetSliceId,
        CapabilityPolicy,
        CapsuleStorageBackend,
        GovernanceAuditEvent,
        AuditEventKind,
        ForkManyRequestParams,
        ForkManyOutcome,
        ClusterMemberRole,
        ClusterMemberInfo,
        ClusterMembersStatus,
        ClusterMemberUpsertRequest,
        BackupCutpointDownloadPaths,
        BackupTableCounts,
        BackupCasBlobLocation,
        BackupWorkspaceSnapshotRef,
        BackupJobWinnerRef,
        BackupCutpointManifest,
        CapsuleId,
        WorkloadId,
        NodeId,
        Namespace,
        BudgetPoolId,
        OperationId,
        Epoch,
        ForkKey,
        IsolationClass,
        CapsuleLifecycle,
        AgentSpec,
        WorkspaceMountSpec,
        ExtraMountSpec,
        ResourceLimits,
        SecurityPolicy,
        CapsuleSpec,
        ForkRequestParams,
        ForkDecisionStatus,
        DriverCheckpoint,
        ForkStorageReceipt,
        ForkStageTimingsUs,
        ForkOutcome,
        CapsuleRecord,
        AgentServiceSpec,
        AgentJobSpec,
        BudgetPoolSpec,
        BudgetPoolState,
        BudgetPoolBatchRequest,
        BudgetPoolBatchResponse,
        BudgetReservationRequest,
        BudgetSettlementRequest,
        GitGrantScope,
        GrantScope,
        CapabilityGrant,
        ApprovalStatus,
        ApprovalEvent,
        ApprovalRequest,
        CapsuleTokenClaims,
        TokenUsage,
        ModelPrice,
        PricingCatalog
    ))
)]
pub struct KaryonApiDoc;

pub fn export_openapi_json() -> String {
    KaryonApiDoc::openapi()
        .to_pretty_json()
        .unwrap_or_else(|_| "{}".to_owned())
}

#[cfg(test)]
mod tests {
    use super::export_openapi_json;
    use serde_json::{Map, Value};

    fn check_references(value: &Value, schemas: &Map<String, Value>) {
        match value {
            Value::Object(object) => {
                if let Some(name) = object.get("$ref").and_then(Value::as_str)
                    .and_then(|reference| reference.strip_prefix("#/components/schemas/"))
                {
                    assert!(schemas.contains_key(name), "unresolved schema reference {name}");
                }
                for child in object.values() {
                    check_references(child, schemas);
                }
            }
            Value::Array(items) => {
                for item in items {
                    check_references(item, schemas);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn public_routes_and_schema_references_match_the_sdk_contract() {
        let doc: Value = serde_json::from_str(&export_openapi_json()).expect("OpenAPI JSON");
        let paths = doc["paths"].as_object().expect("paths");
        let schemas = doc["components"]["schemas"].as_object().expect("schemas");
        let fixtures: Value = serde_json::from_str(include_str!(
            "../../../sdks/fixtures/contract_fixtures.json"
        )).expect("SDK contract");
        for (path, methods) in fixtures["openapiRequiredEndpoints"].as_object().expect("endpoints") {
            for method in methods.as_array().expect("methods") {
                let method = method.as_str().expect("method");
                assert!(paths.get(path).and_then(|item| item.get(method)).is_some(), "{method} {path}");
            }
        }
        for name in fixtures["openapiRequiredSchemas"].as_array().expect("required schemas") {
            assert!(schemas.contains_key(name.as_str().expect("schema name")), "missing {name}");
        }
        check_references(&doc, schemas);
    }

    #[test]
    fn lineage_and_audit_page_contract() {
        let doc: Value = serde_json::from_str(&export_openapi_json()).expect("OpenAPI JSON");
        let schemas = &doc["components"]["schemas"];
        let capsule = &schemas["CapsuleRecord"];
        for field in ["capsuleId", "parentId", "branchLabel", "createdAtMs"] {
            assert!(capsule["properties"][field].is_object(), "{field}");
        }
        assert!(!capsule["required"].as_array().expect("required fields").iter().any(|s| s == "branchLabel"));
        assert!(schemas["ApprovalEvent"]["properties"]["seq"].is_object());
        assert!(schemas["AuditResponse"]["properties"]["checkpoint"].is_object());
        assert!(schemas["AuditChainCheckpoint"]["properties"]["archivedThroughSeq"].is_object());
        let params = doc["paths"]["/v1/audit"]["get"]["parameters"].as_array().expect("parameters");
        for name in ["after_seq", "limit", "verify"] {
            assert!(params.iter().any(|p| p["in"] == "query" && p["name"] == name));
        }
    }

    #[test]
    fn streams_and_upgrades_advertise_their_wire_formats() {
        let doc: Value = serde_json::from_str(&export_openapi_json()).expect("OpenAPI JSON");
        let paths = &doc["paths"];
        let artifact = &paths["/v1/cluster/backup-cutpoints/{id}/artifacts/{digest}"]["get"]["responses"]["200"];
        assert!(artifact["content"]["application/octet-stream"].is_object());
        for header in ["x-karyon-cutpoint-id", "x-karyon-sha256"] {
            assert!(artifact["headers"][header].is_object(), "{header}");
        }
        for resource in ["capsules/{id}", "jobs/{id}", "services/{id}", "approvals"] {
            let path = format!("/v1/{resource}/events");
            let get = &paths[&path]["get"];
            assert!(get["responses"]["200"]["content"]["text/event-stream"].is_object(), "{path}");
            assert!(get["parameters"].as_array().expect("SSE parameters").iter().any(|p| {
                p["name"] == "Last-Event-ID" && p["in"] == "header"
            }), "{path}");
        }
        for suffix in ["pty", "port-forward"] {
            let path = format!("/v1/capsules/{{id}}/{suffix}");
            assert!(paths[&path]["get"]["responses"]["101"].is_object(), "{path}");
        }
        let get_archive = &paths["/v1/capsules/{id}/archive"]["get"];
        assert!(get_archive["responses"]["200"]["content"]["application/gzip"].is_object());
        let job_archive = &paths["/v1/jobs/{id}/archive"]["get"];
        assert!(job_archive["responses"]["200"]["content"]["application/json"].is_object());
    }
}
