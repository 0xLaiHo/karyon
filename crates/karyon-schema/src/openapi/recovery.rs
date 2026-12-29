//! Wire contract for the recovery endpoints served by karyon-control.
#![allow(dead_code)]
use super::{BinaryPayload, CandidateVerification, JobSubmission, WinnerArchive};
use crate::{AgentJobSpec, CapsuleLifecycle};
use serde::Serialize;
use std::collections::BTreeMap;
use utoipa::ToSchema;

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) enum NodeRecoveryState {
    Available,
    Recovering,
    TemporarilyUnreachable,
    PermanentlyLost,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) enum WorkspaceState {
    Available,
    Recovering,
    TemporarilyUnreachable,
    PermanentlyLost,
    Released,
    Faulted,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct DiskLossReceipt {
    node_id: String,
    node_epoch: u64,
    confirmed_at_ms: i64,
    reason: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct NodeRecovery {
    node_id: String,
    epoch: u64,
    state: NodeRecoveryState,
    lease_deadline_ms: i64,
    disk_loss: Option<DiskLossReceipt>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct DiskLossDeclaration {
    /// Epoch observed by the operator immediately before the declaration.
    expected_epoch: u64,
    /// After whitespace trimming, 1 through 1024 UTF-8 bytes.
    reason: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct WorkspaceArtifactRef {
    snapshot_id: String,
    sha256: String,
    bytes: u64,
    download_path: String,
    recorded_at_ms: i64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct CapsuleRecovery {
    capsule_id: String,
    node_id: String,
    node_epoch: u64,
    lifecycle: CapsuleLifecycle,
    workspace_state: WorkspaceState,
    artifacts: Vec<WorkspaceArtifactRef>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct SnapshotUploadResponse {
    snapshot_id: String,
    sha256: String,
    bytes: u64,
    preserved_git: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RetryLostJobRequest {
    /// For a parent-based Job, provide a replacement if the original disk was lost. After a fenced
    /// execution on a surviving disk, omission reuses the original parent. Each parent must be Ready
    /// and share the original Namespace and Budget Pool.
    parent_capsule_id: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct JobExecution {
    submission: Option<JobSubmission>,
    parent_capsule_id: Option<String>,
    node_id: Option<String>,
    baseline_digest: Option<String>,
    protected_digests: BTreeMap<String, String>,
    verifier_capsule_ids: Vec<String>,
    snapshot_sha256: Option<String>,
    diff_sha256: Option<String>,
    failure: Option<String>,
    candidate_errors: BTreeMap<String, String>,
    lost_node_id: Option<String>,
    /// The Node retained its disk but the previous execution was fenced after lease expiry.
    interrupted_on_node: Option<String>,
    retry_of: Option<String>,
    retried_by: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(super) enum JobRunStatus {
    Submitted,
    BaselinePinned,
    CandidatesRunning,
    Verifying,
    Archiving,
    Pending,
    Running,
    Completed,
    Failed,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct JobRunRecord {
    job_id: String,
    namespace: String,
    revision: u64,
    execution: JobExecution,
    name: Option<String>,
    status: JobRunStatus,
    budget_pool_id: String,
    spec: AgentJobSpec,
    candidate_count: usize,
    candidate_capsule_ids: Vec<String>,
    verifications: Vec<CandidateVerification>,
    winning_candidate_index: Option<usize>,
    winner_archive: Option<WinnerArchive>,
    winner_files: BTreeMap<String, String>,
    created_at_ms: i64,
    updated_at_ms: i64,
}

/// Read a Node's recovery state with a quorum read barrier. Requires cluster administrator authority.
#[utoipa::path(
    get,
    security(("bearerAuth" = [])),
    path = "/v1/nodes/{id}/recovery",
    params(("id" = String, Path, description = "Node ID")),
    responses(
        (status = 200, description = "Current execution disk and lease state", body = NodeRecovery),
        (status = 403, description = "Requires cluster administrator authority"),
        (status = 404, description = "Unknown Node"),
        (status = 503, description = "Raft authority unavailable")
    )
)]
pub(super) fn node_recovery() {}

/// Permanently retire a Node ID after its lease expires. Requires cluster administrator authority.
#[utoipa::path(
    post,
    security(("bearerAuth" = [])),
    path = "/v1/nodes/{id}/disk-loss",
    params(("id" = String, Path, description = "Node ID")),
    request_body = DiskLossDeclaration,
    responses(
        (status = 200, description = "Committed receipt; replay at the same epoch returns the original receipt", body = DiskLossReceipt),
        (status = 400, description = "Invalid reason"),
        (status = 403, description = "Requires cluster administrator authority"),
        (status = 404, description = "Unknown Node"),
        (status = 409, description = "Epoch changed or lease remains valid"),
        (status = 503, description = "Raft authority unavailable")
    )
)]
pub(super) fn confirm_disk_loss() {}

/// Read workspace status and published artifact references in the caller namespace.
#[utoipa::path(
    get,
    security(("bearerAuth" = [])),
    path = "/v1/capsules/{id}/recovery",
    params(("id" = String, Path, description = "Capsule ID")),
    responses(
        (status = 200, description = "Workspace and published artifact references", body = CapsuleRecovery),
        (status = 403, description = "Different namespace"),
        (status = 404, description = "Unknown Capsule"),
        (status = 503, description = "Raft authority unavailable")
    )
)]
pub(super) fn capsule_recovery() {}

/// Publish the current workspace of an accessible Capsule to the replicated CAS.
#[utoipa::path(
    post,
    security(("bearerAuth" = [])),
    path = "/v1/capsules/{id}/snapshots",
    params(("id" = String, Path, description = "Capsule ID")),
    responses(
        (status = 200, description = "Committed workspace reference", body = SnapshotUploadResponse),
        (status = 403, description = "Different namespace"),
        (status = 404, description = "Unknown Capsule"),
        (status = 503, description = "Node or required replicas unavailable")
    )
)]
pub(super) fn snapshot_capsule() {}

/// Download an immutable gzip archive referenced by the caller namespace.
#[utoipa::path(
    get,
    security(("bearerAuth" = [])),
    path = "/v1/snapshots/{id}",
    params(("id" = String, Path, description = "Snapshot ID")),
    responses(
        (status = 200, description = "Compressed bytes; the SHA-256 covers this representation", body = BinaryPayload, content_type = "application/gzip", headers(("X-Karyon-Sha256" = String, description = "Hex SHA-256 of the response body"))),
        (status = 404, description = "Unknown namespace reference or unavailable blob")
    )
)]
pub(super) fn download_snapshot() {}

/// Create or retrieve the single successor after confirmed disk loss or a lease-fenced Job execution.
/// A fenced attempt becomes eligible once cleanup completes and status is FAILED. Check the external
/// effects of the previous attempt before requesting another execution.
#[utoipa::path(
    post,
    security(("bearerAuth" = [])),
    path = "/v1/jobs/{id}/retry",
    params(("id" = String, Path, description = "Failed Job ID")),
    request_body = Option<RetryLostJobRequest>,
    responses(
        (status = 200, description = "Successor in the original Budget Pool; identical retry inputs return the same Job", body = JobRunRecord),
        (status = 400, description = "Missing or unexpected replacement parent"),
        (status = 403, description = "Caller lacks authority"),
        (status = 404, description = "Unknown Job"),
        (status = 409, description = "Job ineligible, replacement invalid, changed mounts or retry inputs conflict")
    )
)]
pub(super) fn retry_job() {}

/// Publish an uploaded compressed workspace under a namespace-scoped Snapshot ID (512 MiB limit).
#[utoipa::path(
    post,
    security(("bearerAuth" = [])),
    path = "/v1/snapshots/upload",
    request_body(content = BinaryPayload, content_type = "application/gzip"),
    responses(
        (status = 200, description = "Durable snapshot placement and reference", body = SnapshotUploadResponse),
        (status = 400, description = "Snapshot exceeds the upload limit"),
        (status = 503, description = "Required replication unavailable")
    )
)]
pub(super) fn upload_snapshot() {}

/// Download the immutable winner snapshot of a Job in the caller namespace.
#[utoipa::path(
    get,
    security(("bearerAuth" = [])),
    path = "/v1/jobs/{id}/archive/snapshot",
    params(("id" = String, Path, description = "Job ID")),
    responses(
        (status = 200, description = "Compressed winner snapshot", body = BinaryPayload, content_type = "application/gzip", headers(("X-Karyon-Sha256" = String, description = "Hex SHA-256 of the response body"))),
        (status = 403, description = "Different namespace"),
        (status = 404, description = "No published winner snapshot or unknown Job")
    )
)]
pub(super) fn job_snapshot() {}
