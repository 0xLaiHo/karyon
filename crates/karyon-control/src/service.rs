mod fork_many;
mod relay;
use crate::ControlError;
use crate::auth::ApiKeyAuth;
use crate::blackboard::BlackboardService;
use crate::cas_store::CAS_STREAM_CHUNK_BYTES;
use crate::command::{CommandOutput, ControlCommand, PreparedHeadDispatch};
use crate::jobs_api::{ControlWorkloadStore, ParkedJobApproval};
use crate::raft::{ClusterMemberRole, ClusterMembersStatus};
use crate::scheduler::{LocalityScheduler, NodeCapacitySnapshot, SchedulingRequest};
use crate::store::{OutboxIntent, StateEngine};
use futures::StreamExt;
use karyon_broker::{BROKER_AUDIENCE, CapsuleTokenSigner};
use karyon_schema::{
    ApprovalRequest, BudgetPoolId, BudgetPoolSpec, CapabilityGrant, CapsuleId, CapsuleLifecycle,
    CapsuleRecord, CapsuleSpec, CapsuleTokenClaims, ControlToNodeFrame, Epoch, ExecuteForkGrant,
    ExecuteForkManyGrant, ForkDecisionStatus, ForkKey, ForkManyOutcome, ForkManyRequestParams,
    ForkOutcome, ForkRequestParams, GcCompletionEvidence, GcPermit, GrantScope, KaryonEvent,
    Namespace, NodeId, NodeToControlFrame, PricingCatalog, RegisteredHostVolume,
    validate_capsule_spec,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;

const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const TURN_TIMEOUT_HEADER: &str = "x-karyon-turn-timeout-ms";

fn turn_timeout_ms(requested_ms: Option<u64>, configured: Option<&str>) -> u64 {
    requested_ms
        .or_else(|| configured?.trim().parse().ok())
        .unwrap_or(300_000)
        .clamp(1_000, 600_000)
}

pub type BoxedArchiveStream =
    std::pin::Pin<Box<dyn futures::Stream<Item = Result<bytes::Bytes, std::io::Error>> + Send>>;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BackupCutpointArtifactEntry {
    pub sha256: String,
    pub bytes: Option<u64>,
    pub snapshot_id: Option<String>,
    pub download_path: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BackupCutpointArtifactsExport {
    pub cutpoint_id: String,
    pub exported_digests: Vec<String>,
    pub total_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcquireApiResponse {
    pub record: CapsuleRecord,
    pub capsule_token: String,
    pub node_elapsed_us: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TurnApiResponse {
    pub turn_seq: u64,
    pub session_id: Option<String>,
    pub workspace_digest: Option<String>,
    pub output: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseApiResponse {
    pub capsule_id: CapsuleId,
    pub aborted_forks: Vec<ForkKey>,
    pub locally_unpinned_generations: Vec<String>,
    pub node_elapsed_us: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GovernanceProbeApiResponse {
    pub broker_status: u16,
    pub hub_grant_allowed: bool,
    pub budget_pool_id: Option<BudgetPoolId>,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecApiResponse {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Optional deterministic fault switches for M1 Gate 4B/4C closed-loop recovery tests.
#[derive(Default)]
pub struct ControlFaultHooks {
    /// When true, Control drops the `ForkDecision` message after durably committing `COMMITTED`
    /// in SQLite (simulating disconnect after Commit before delivery / READY).
    pub drop_decision_after_commit: AtomicBool,
    /// When true, Control simulates a lost client HTTP ACK once after READY is recorded.
    pub drop_first_client_ack: AtomicBool,
}

// The value identifies the connection whose acknowledged grants have been restored.
type NodeOutboxLock = tokio::sync::Mutex<Option<u64>>;

struct ConnectedNode {
    outbox_lifetime: tokio::sync::watch::Sender<()>,
    outbox_lock: Arc<NodeOutboxLock>,
    epoch: Epoch,
    conn_id: u64,
    tx: tokio::sync::mpsc::UnboundedSender<ControlToNodeFrame>,
}

struct TelemetryRenewalGuard(Arc<AtomicBool>);

impl Drop for TelemetryRenewalGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

struct PendingRpc<T> {
    node_id: NodeId,
    tx: oneshot::Sender<T>,
}

enum NodeRoute {
    Direct,
    Relayed,
}

struct RecoverableTurn {
    request_id: String,
    capsule_id: CapsuleId,
    epoch: Epoch,
    lease_epoch: Epoch,
    waiter: PendingRpc<NodeToControlFrame>,
}

fn node_request_key(node: &NodeId, request_id: &str) -> String {
    format!("{}:{node}:{request_id}", node.0.len())
}

type ForkWaiter = oneshot::Sender<Result<ForkOutcome, ControlError>>;

struct PendingForkGroup {
    node_id: NodeId,
    waiters: Vec<(u64, ForkWaiter)>,
}

/// RAII cleanup guard ensuring cancelled or timed-out callers never leak pending RPC entries.
struct MapCleanupGuard<V> {
    map: Arc<Mutex<HashMap<String, V>>>,
    key: String,
}

impl<V> Drop for MapCleanupGuard<V> {
    fn drop(&mut self) {
        let mut g = self.map.lock().unwrap_or_else(|e| e.into_inner());
        g.remove(&self.key);
    }
}

/// RAII cleanup guard removing a single cancelled waiter from `pending_forks`.
struct ForkWaiterGuard {
    map: Arc<Mutex<HashMap<String, PendingForkGroup>>>,
    key: String,
    waiter_id: u64,
}

impl Drop for ForkWaiterGuard {
    fn drop(&mut self) {
        let mut g = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let remove_group = if let Some(group) = g.get_mut(&self.key) {
            group.waiters.retain(|(id, _)| *id != self.waiter_id);
            group.waiters.is_empty()
        } else {
            false
        };
        if remove_group {
            g.remove(&self.key);
        }
    }
}

/// Coordinates the authoritative `StateEngine` with one or more connected Nodes (either via
/// in-process channels in Mode 4B `karyon up` or real mTLS/Yamux tunnels in Mode 4C).
pub struct ControlService {
    pub(crate) service_controller_started: AtomicBool,
    pub(crate) cas_repair_controller_started: AtomicBool,
    raft: Option<Arc<crate::RaftControlNode>>,
    peer_waiters: Arc<Mutex<HashMap<String, PendingRpc<NodeToControlFrame>>>>,
    public_endpoint: std::sync::OnceLock<String>,
    cas: std::sync::OnceLock<Arc<crate::ReplicatedCasStore>>,
    engine: Arc<StateEngine>,
    signer: CapsuleTokenSigner,
    api_keys: ApiKeyAuth,
    blackboard: BlackboardService,
    workloads: Arc<ControlWorkloadStore>,
    scheduler: LocalityScheduler,
    node_capacities: RwLock<HashMap<NodeId, NodeCapacitySnapshot>>,
    registered_volumes: RwLock<HashMap<String, RegisteredHostVolume>>,
    require_hard_disk_quota: AtomicBool,
    nodes: RwLock<HashMap<NodeId, ConnectedNode>>,
    outbox_locks: Mutex<HashMap<NodeId, std::sync::Weak<NodeOutboxLock>>>,
    next_conn_id: AtomicU64,
    next_waiter_id: AtomicU64,
    rpc_timeout: Duration,
    pub(crate) job_controller_started: std::sync::atomic::AtomicBool,
    pending_acquires: Arc<Mutex<HashMap<String, PendingRpc<NodeToControlFrame>>>>,
    pending_turns: Arc<Mutex<HashMap<String, PendingRpc<NodeToControlFrame>>>>,
    recoverable_turns: Arc<Mutex<HashMap<String, RecoverableTurn>>>,
    pending_files: Arc<Mutex<HashMap<String, PendingRpc<NodeToControlFrame>>>>,
    pending_releases: Arc<Mutex<HashMap<String, PendingRpc<NodeToControlFrame>>>>,
    pending_gov: Arc<Mutex<HashMap<String, PendingRpc<NodeToControlFrame>>>>,
    pending_grants: Arc<Mutex<HashMap<String, PendingRpc<NodeToControlFrame>>>>,
    pending_events: Arc<Mutex<HashMap<String, PendingRpc<NodeToControlFrame>>>>,
    pending_execs: Arc<Mutex<HashMap<String, PendingRpc<NodeToControlFrame>>>>,
    pending_archives: Arc<Mutex<HashMap<String, PendingRpc<NodeToControlFrame>>>>,
    pending_forks: Arc<Mutex<HashMap<String, PendingForkGroup>>>,
    pending_fork_many: Arc<Mutex<HashMap<String, PendingRpc<NodeToControlFrame>>>>,
    batch_calls: Arc<Mutex<HashMap<String, ()>>>,
    pending_gc: Arc<Mutex<HashMap<String, PendingRpc<GcCompletionEvidence>>>>,
    pending_pings: Arc<Mutex<HashMap<String, PendingRpc<NodeToControlFrame>>>>,
    data_planes: RwLock<HashMap<NodeId, crate::DataPlaneHandle>>,
    local_data_plane_opener: RwLock<Option<crate::ws_pty::LocalDataStreamOpener>>,
    metrics: Arc<crate::ControlMetrics>,
    faults: Arc<ControlFaultHooks>,
}

impl ControlService {
    pub fn new(engine: Arc<StateEngine>, signer: CapsuleTokenSigner) -> Arc<Self> {
        Self::new_with_rpc_timeout(engine, signer, DEFAULT_RPC_TIMEOUT)
    }

    pub fn new_with_rpc_timeout(
        engine: Arc<StateEngine>,
        signer: CapsuleTokenSigner,
        rpc_timeout: Duration,
    ) -> Arc<Self> {
        Self::build(engine, signer, rpc_timeout, None)
    }

    pub fn new_with_raft(
        raft: Arc<crate::RaftControlNode>,
        signer: CapsuleTokenSigner,
    ) -> Arc<Self> {
        Self::build(
            raft.state_engine().clone(),
            signer,
            DEFAULT_RPC_TIMEOUT,
            Some(raft),
        )
    }

    fn build(
        engine: Arc<StateEngine>,
        signer: CapsuleTokenSigner,
        rpc_timeout: Duration,
        raft: Option<Arc<crate::RaftControlNode>>,
    ) -> Arc<Self> {
        let api_keys = ApiKeyAuth::new(engine.clone());
        let blackboard = BlackboardService::new(engine.clone());
        let workloads = Arc::new(ControlWorkloadStore::new(engine.clone()));
        Arc::new(Self {
            peer_waiters: Default::default(),
            public_endpoint: Default::default(),
            service_controller_started: AtomicBool::new(false),
            cas_repair_controller_started: AtomicBool::new(false),
            cas: Default::default(),
            raft,
            engine,
            signer,
            api_keys,
            blackboard,
            workloads,
            scheduler: LocalityScheduler::new(),
            node_capacities: RwLock::new(HashMap::new()),
            registered_volumes: RwLock::new(HashMap::new()),
            require_hard_disk_quota: AtomicBool::new(
                std::env::var("KARYON_REQUIRE_HARD_DISK_QUOTA")
                    .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true")),
            ),
            nodes: RwLock::new(HashMap::new()),
            outbox_locks: Mutex::default(),
            next_conn_id: AtomicU64::new(1),
            next_waiter_id: AtomicU64::new(1),
            rpc_timeout,
            job_controller_started: Default::default(),
            pending_acquires: Arc::new(Mutex::new(HashMap::new())),
            pending_turns: Arc::new(Mutex::new(HashMap::new())),
            recoverable_turns: Arc::default(),
            pending_files: Arc::new(Mutex::new(HashMap::new())),
            pending_releases: Arc::new(Mutex::new(HashMap::new())),
            pending_gov: Arc::new(Mutex::new(HashMap::new())),
            pending_grants: Arc::new(Mutex::new(HashMap::new())),
            pending_events: Arc::new(Mutex::new(HashMap::new())),
            pending_execs: Arc::new(Mutex::new(HashMap::new())),
            pending_archives: Arc::new(Mutex::new(HashMap::new())),
            pending_forks: Arc::new(Mutex::new(HashMap::new())),
            pending_fork_many: Arc::new(Mutex::new(HashMap::new())),
            batch_calls: Default::default(),
            pending_gc: Arc::new(Mutex::new(HashMap::new())),
            pending_pings: Arc::new(Mutex::new(HashMap::new())),
            data_planes: RwLock::new(HashMap::new()),
            local_data_plane_opener: RwLock::new(None),
            metrics: Arc::new(crate::ControlMetrics::new()),
            faults: Arc::new(ControlFaultHooks::default()),
        })
    }

    pub fn metrics(&self) -> &Arc<crate::ControlMetrics> {
        &self.metrics
    }

    pub fn set_local_data_plane_opener(&self, opener: crate::ws_pty::LocalDataStreamOpener) {
        *self
            .local_data_plane_opener
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(opener);
    }

    pub fn local_data_plane_opener(&self) -> Option<crate::ws_pty::LocalDataStreamOpener> {
        self.local_data_plane_opener
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn register_data_plane(&self, handle: crate::DataPlaneHandle) {
        let mut planes = self.data_planes.write().unwrap_or_else(|e| e.into_inner());
        if planes
            .get(&handle.node_id)
            .is_none_or(|existing| existing.is_closed() || handle.conn_epoch >= existing.conn_epoch)
        {
            planes.insert(handle.node_id.clone(), handle);
        }
    }

    pub fn data_plane(&self, node_id: &NodeId) -> Option<crate::DataPlaneHandle> {
        self.data_planes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(node_id)
            .filter(|handle| !handle.is_closed())
            .cloned()
    }

    pub async fn prune_archived_history(
        &self,
        policy: crate::command::ArchivePrunePolicy,
    ) -> Result<crate::command::ArchivePruneSummary, ControlError> {
        match self
            .propose(ControlCommand::PruneArchivedHistory { policy })
            .await?
        {
            CommandOutput::HistoryPruned { summary } => Ok(*summary),
            _ => Err(ControlError::InvalidState(
                "unexpected prune response".into(),
            )),
        }
    }

    pub async fn propose(&self, cmd: ControlCommand) -> Result<CommandOutput, ControlError> {
        self.propose_with_transfer(cmd, None, None).await
    }

    pub(crate) async fn propose_with_transfer(
        &self,
        cmd: ControlCommand,
        transfer: Option<tokio::sync::SemaphorePermit<'_>>,
        trace: Option<&crate::raft::timing::GatewayTrace>,
    ) -> Result<CommandOutput, ControlError> {
        // Unscoped revocations exist only in historical command logs.
        if matches!(
            &cmd,
            ControlCommand::RevokeGrant {
                namespace: None,
                capsule_id: None,
                ..
            }
        ) {
            return Err(ControlError::BadRequest(
                "revokeGrant requires namespace and capsule_id".into(),
            ));
        }
        let started = std::time::Instant::now();
        let out = match &self.raft {
            Some(raft) => {
                self.metrics.set_raft_is_leader(raft.is_leader());
                raft.propose_from_gateway_with_transfer(cmd, transfer, trace)
                    .await
            }
            None => {
                self.metrics.set_raft_is_leader(true);
                self.engine.apply(cmd)
            }
        }?;
        self.metrics.raft_commit_duration.observe(started.elapsed());
        self.metrics.raft_apply_duration.observe(started.elapsed());
        match &out {
            CommandOutput::BudgetSettled {
                reservation,
                is_replay: false,
            } => {
                if let Some(actual) = reservation.actual_micro_usd {
                    self.metrics.add_budget_spent(actual);
                }
                self.metrics
                    .audit_events_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            CommandOutput::BudgetSliceLeased {
                lease,
                is_replay: false,
            } => {
                self.metrics
                    .add_budget_slice_leased(lease.granted_micro_usd);
            }
            CommandOutput::BudgetSliceReconciled {
                lease,
                is_replay: false,
            } => {
                self.metrics.add_budget_spent(lease.spent_micro_usd);
                self.metrics
                    .audit_events_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            CommandOutput::ApprovalApproved { .. }
            | CommandOutput::ApprovalDenied { .. }
            | CommandOutput::GrantIssued { .. }
            | CommandOutput::GrantRevoked { .. }
            | CommandOutput::ApiKeyCreated { .. }
            | CommandOutput::ApiKeyRevoked { revoked: true }
            | CommandOutput::AuditEventRecorded { .. } => {
                self.metrics
                    .audit_events_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
        Ok(out)
    }

    pub fn has_workload_raft(&self) -> bool {
        self.raft.is_some()
    }

    pub(crate) fn requires_node_telemetry(&self) -> bool {
        self.has_workload_raft()
    }

    pub fn is_workload_leader(&self) -> bool {
        self.raft.as_ref().is_none_or(|r| r.is_leader())
    }

    pub(crate) fn workload_cas(&self) -> Result<&crate::ReplicatedCasStore, ControlError> {
        self.cas
            .get()
            .map(Arc::as_ref)
            .ok_or_else(|| ControlError::NodeUnavailable("CAS unavailable".into()))
    }

    pub fn set_workload_cas(
        &self,
        store: Arc<crate::ReplicatedCasStore>,
    ) -> Result<(), ControlError> {
        self.cas
            .set(store)
            .map_err(|_| ControlError::InvalidState("CAS already configured".into()))
    }

    pub(crate) fn refresh_workload_cas(
        &self,
        require_replication: bool,
    ) -> Result<&crate::ReplicatedCasStore, ControlError> {
        let cas = self.workload_cas()?;
        if let Some(raft) = &self.raft {
            let metrics = raft.metrics();
            let membership = metrics.membership_config.membership();
            let mut peers = cas.peer_addrs_snapshot();
            peers.retain(|id, _| membership.get_node(id).is_some());
            let announced = self.engine.with_conn(|conn| {
                let mut stmt = conn.prepare("SELECT server_id,url FROM cas_endpoints")?;
                Ok(stmt
                    .query_map([], |r| Ok((r.get::<_, u64>(0)?, r.get::<_, String>(1)?)))?
                    .collect::<Result<Vec<_>, _>>()?)
            })?;
            for (id, url) in announced {
                if membership.get_node(&id).is_some() {
                    peers.insert(id, url);
                }
            }
            if require_replication
                && membership.voter_ids().count() > 1
                && peers.keys().all(|id| *id == raft.node_id())
            {
                return Err(ControlError::NodeUnavailable(
                    "waiting for second CAS replica".into(),
                ));
            }
            cas.update_peer_addrs(peers);
        }
        Ok(cas)
    }

    pub(crate) async fn open_workload_blob(
        &self,
        digest: &str,
    ) -> Result<(tokio::fs::File, u64), ControlError> {
        let location = self.engine.get_cas_blob_location(digest)?;
        self.refresh_workload_cas(false)?
            .open_blob_or_fetch(digest, location.as_ref())
            .await?
            .ok_or_else(|| {
                ControlError::NodeUnavailable(
                    "no readable replica of the published artifact".into(),
                )
            })
    }

    pub async fn get_workload_blob(&self, digest: &str) -> Result<Vec<u8>, ControlError> {
        let (file, len) = self.open_workload_blob(digest).await?;
        crate::cas_store::read_file_bytes(file, len).await
    }

    pub fn start_cas_repair_controller(self: &Arc<Self>) {
        if !self.has_workload_raft()
            || self
                .cas_repair_controller_started
                .swap(true, Ordering::SeqCst)
        {
            return;
        }
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut cursor = 0;
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let Some(service) = weak.upgrade() else { break };
                if service.is_workload_leader()
                    && service.workload_cas().is_ok()
                    && let Err(err) = service.run_cas_repair_tick(&mut cursor, 32).await
                {
                    tracing::warn!(%err, "CAS repair tick failed");
                }
            }
        });
    }

    pub async fn run_cas_repair_once(&self) -> Result<crate::CasRepairSummary, ControlError> {
        let mut cursor = 0;
        self.run_cas_repair_tick(&mut cursor, usize::MAX).await
    }

    async fn run_cas_repair_tick(
        &self,
        cursor: &mut usize,
        verify_batch: usize,
    ) -> Result<crate::CasRepairSummary, ControlError> {
        let cas = self.refresh_workload_cas(false)?;
        let mut candidates = vec![cas.server_id()];
        if let Some(raft) = &self.raft {
            candidates.extend(
                raft.metrics()
                    .membership_config
                    .membership()
                    .nodes()
                    .map(|(id, _)| *id),
            );
        }
        let alive = cas.probe_alive_servers(&candidates).await;
        let (summary, updates, next_cursor) = cas
            .repair_under_replicated_verified(
                &self.engine,
                alive.len().clamp(1, 2),
                &alive,
                *cursor,
                verify_batch,
            )
            .await?;
        for loc in updates {
            self.propose(ControlCommand::RecordCasBlobLocation {
                sha256: loc.sha256,
                snapshot_id: loc.snapshot_id,
                bytes: loc.bytes,
                replicas: loc.replicas,
                s3_key: loc.s3_key,
                preserved_git: loc.preserved_git,
            })
            .await?;
        }
        *cursor = next_cursor;
        Ok(summary)
    }

    pub async fn open_backup_cutpoint_artifact(
        &self,
        cutpoint_id: &str,
        digest: &str,
    ) -> Result<
        (
            crate::recovery::BackupCutpointManifest,
            tokio::fs::File,
            u64,
        ),
        ControlError,
    > {
        crate::validate_sha256_hex(digest)?;
        let manifest = self.get_backup_cutpoint(cutpoint_id).await?;
        let digest = manifest
            .referenced_cas_digests
            .iter()
            .find(|referenced| referenced.eq_ignore_ascii_case(digest))
            .ok_or_else(|| {
                ControlError::NotFound(format!(
                    "CAS artifact '{digest}' is not referenced by cutpoint '{cutpoint_id}'"
                ))
            })?;
        let location = manifest
            .cas_blob_locations
            .iter()
            .find(|loc| loc.sha256.eq_ignore_ascii_case(digest));
        let (file, bytes) = self.open_referenced_blob(digest, location).await?;
        Ok((manifest, file, bytes))
    }

    async fn open_referenced_blob(
        &self,
        digest: &str,
        location_hint: Option<&crate::CasBlobLocation>,
    ) -> Result<(tokio::fs::File, u64), ControlError> {
        let current;
        let location = match location_hint {
            Some(hint) => Some(hint),
            None => {
                current = self.engine.get_cas_blob_location(digest)?;
                current.as_ref()
            }
        };
        self.refresh_workload_cas(false)?
            .open_blob_or_fetch(digest, location)
            .await?
            .ok_or_else(|| {
                ControlError::NodeUnavailable(format!(
                    "no readable replica for backup cutpoint artifact '{digest}'"
                ))
            })
    }

    pub async fn export_backup_cutpoint_artifacts(
        &self,
        cutpoint_id: &str,
        dest_dir: &std::path::Path,
    ) -> Result<BackupCutpointArtifactsExport, ControlError> {
        let manifest = self.get_backup_cutpoint(cutpoint_id).await?;
        let blobs_dir = dest_dir.join("blobs");
        tokio::fs::create_dir_all(&blobs_dir).await?;
        let mut total_bytes = 0u64;
        let mut buffer = vec![0; CAS_STREAM_CHUNK_BYTES];
        let locations: HashMap<_, _> = manifest
            .cas_blob_locations
            .iter()
            .map(|loc| (loc.sha256.as_str(), loc))
            .collect();
        for digest in &manifest.referenced_cas_digests {
            crate::validate_sha256_hex(digest)?;
            let (mut source, len) = self
                .open_referenced_blob(digest, locations.get(digest.as_str()).copied())
                .await?;
            let (file, path) = tempfile::NamedTempFile::new_in(&blobs_dir)?.into_parts();
            let mut dest = tokio::fs::File::from_std(file);
            let mut copied = 0;
            let mut hasher = Sha256::new();
            loop {
                let n = source.read(&mut buffer).await?;
                if n == 0 {
                    break;
                }
                copied += n as u64;
                if copied > len {
                    return Err(ControlError::InvalidState(format!(
                        "artifact '{digest}' grew during export"
                    )));
                }
                hasher.update(&buffer[..n]);
                dest.write_all(&buffer[..n]).await?;
            }
            if copied != len || !hex::encode(hasher.finalize()).eq_ignore_ascii_case(digest) {
                return Err(ControlError::InvalidState(format!(
                    "artifact '{digest}' changed during export"
                )));
            }
            dest.flush().await?;
            dest.sync_all().await?;
            drop(dest);
            path.persist(blobs_dir.join(digest))
                .map_err(|e| ControlError::from(e.error))?;
            total_bytes = total_bytes.checked_add(copied).ok_or_else(|| {
                ControlError::InvalidState("artifact export size overflow".into())
            })?;
        }
        #[cfg(unix)]
        tokio::fs::File::open(&blobs_dir).await?.sync_all().await?;
        let export = BackupCutpointArtifactsExport {
            cutpoint_id: manifest.cutpoint_id,
            exported_digests: manifest.referenced_cas_digests,
            total_bytes,
        };
        let (file, path) = tempfile::NamedTempFile::new_in(dest_dir)?.into_parts();
        let mut dest = tokio::fs::File::from_std(file);
        dest.write_all(&serde_json::to_vec_pretty(&export)?).await?;
        dest.flush().await?;
        dest.sync_all().await?;
        drop(dest);
        path.persist(dest_dir.join("artifacts-manifest.json"))
            .map_err(|e| ControlError::from(e.error))?;
        #[cfg(unix)]
        tokio::fs::File::open(dest_dir).await?.sync_all().await?;
        Ok(export)
    }

    pub async fn put_workload_blob(
        &self,
        bytes: Vec<u8>,
        snapshot_id: Option<String>,
    ) -> Result<crate::CasBlobLocation, ControlError> {
        let cas = self.refresh_workload_cas(true)?;
        if bytes.len() > crate::MAX_SNAPSHOT_UPLOAD_BYTES {
            return Err(ControlError::BadRequest(
                "CAS blob exceeds the artifact limit".into(),
            ));
        }
        let inspect_git = snapshot_id.is_some();
        let stream =
            tokio_util::io::ReaderStream::with_capacity(bytes.as_slice(), CAS_STREAM_CHUNK_BYTES);
        let blob = cas
            .put_stream_and_replicate(stream, snapshot_id, false, inspect_git)
            .await?;
        self.commit_cas_placement(blob).await
    }

    pub(crate) async fn commit_cas_placement(
        &self,
        blob: crate::CasPutResult,
    ) -> Result<crate::CasBlobLocation, ControlError> {
        match self
            .propose(ControlCommand::RecordCasBlobLocation {
                sha256: blob.sha256,
                snapshot_id: blob.snapshot_id,
                bytes: blob.bytes,
                replicas: blob.replicas,
                s3_key: blob.s3_key,
                preserved_git: blob.preserved_git,
            })
            .await?
        {
            CommandOutput::CasBlobLocationRecorded { location } => Ok(location),
            _ => Err(ControlError::InvalidState(
                "unexpected CAS location response".into(),
            )),
        }
    }

    pub async fn attach_node_durable(
        self: &Arc<Self>,
        node_id: NodeId,
        instance_id: String,
        tx: tokio::sync::mpsc::UnboundedSender<ControlToNodeFrame>,
        rx: tokio::sync::mpsc::UnboundedReceiver<NodeToControlFrame>,
    ) -> Result<(), ControlError> {
        match self
            .propose(ControlCommand::RegisterNode {
                node_id: node_id.clone(),
                instance_id,
            })
            .await?
        {
            CommandOutput::NodeRegistered { epoch, .. } => {
                if let (Some(raft), Some(addr)) = (&self.raft, self.public_endpoint.get()) {
                    self.propose(ControlCommand::RegisterNodeGateway {
                        node_id: node_id.clone(),
                        hosting_server_id: raft.node_id(),
                        conn_epoch: epoch.0,
                        server_mesh_addr: addr.clone(),
                    })
                    .await?;
                }
                self.attach_node_with_epoch(node_id, epoch, true, tx, rx);
                Ok(())
            }
            _ => Err(ControlError::InvalidState(
                "unexpected Node registration response".into(),
            )),
        }
    }

    /// Configures cluster-wide enforcement requiring kernel-enforced hard disk quota backing
    /// (`dm-thin`, XFS/ext4 project quota, or sparse ext4 loopback) for all scheduled Capsules (`K14`).
    pub fn set_require_hard_disk_quota(&self, require: bool) {
        self.require_hard_disk_quota
            .store(require, Ordering::SeqCst);
    }

    /// Registers an admin-approved host volume mount that non-admin callers may request by
    /// `volume_name` (K04).
    pub fn register_host_volume(&self, volume: RegisteredHostVolume) {
        self.registered_volumes
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(volume.name.clone(), volume);
    }

    /// Loads registered host volumes from `<state_dir>/volumes.json` if present.
    pub fn load_host_volumes_from_file(&self, path: &std::path::Path) -> Result<(), ControlError> {
        if !path.exists() {
            return Ok(());
        }
        let raw = std::fs::read(path)?;
        let vols: Vec<RegisteredHostVolume> = serde_json::from_slice(&raw)?;
        for vol in vols {
            self.register_host_volume(vol);
        }
        Ok(())
    }

    /// Enforces K04 mount authorization on `CapsuleSpec.mounts` and `CapsuleSpec.agent_code`:
    /// - Non-admin callers may only reference pre-registered `volume_name`s authorized for
    ///   `caller_ns`, and `read_only = false` requires `volume.allow_rw == true`.
    /// - Registered volume resolution always overrides `host_path` from the trusted registry.
    /// - Raw `host_path` mounts without `volume_name` require cluster-admin authority.
    pub fn authorize_and_resolve_mounts(
        &self,
        spec: &mut CapsuleSpec,
        caller_ns: &Namespace,
        is_admin: bool,
    ) -> Result<(), ControlError> {
        let vols = self
            .registered_volumes
            .read()
            .unwrap_or_else(|e| e.into_inner());

        let resolve_one = |m: &mut karyon_schema::ExtraMountSpec,
                           force_ro: bool|
         -> Result<(), ControlError> {
            if let Some(ref vname) = m.volume_name {
                let vol = vols.get(vname).ok_or_else(|| {
                    ControlError::Forbidden(format!("host volume '{vname}' is not registered"))
                })?;
                if !is_admin
                    && !vol.allowed_namespaces.is_empty()
                    && !vol.allowed_namespaces.contains(caller_ns)
                {
                    return Err(ControlError::Forbidden(format!(
                        "namespace '{}' is not authorized to mount host volume '{vname}'",
                        caller_ns.0
                    )));
                }
                if !m.read_only && !vol.allow_rw {
                    return Err(ControlError::Forbidden(format!(
                        "host volume '{vname}' does not permit read-write mounts"
                    )));
                }
                if force_ro {
                    m.read_only = true;
                }
                m.host_path = vol.host_path.clone();
                Ok(())
            } else if is_admin {
                Ok(())
            } else {
                Err(ControlError::Forbidden(
                    "raw hostPath mounts require cluster administrator authority or a pre-registered volumeName"
                        .into(),
                ))
            }
        };

        if let Some(ref mut agent_code) = spec.agent_code {
            resolve_one(agent_code, true)?;
        }
        for m in &mut spec.mounts {
            resolve_one(m, false)?;
        }
        Ok(())
    }

    pub fn engine(&self) -> &Arc<StateEngine> {
        &self.engine
    }

    pub fn raft(&self) -> Option<&Arc<crate::RaftControlNode>> {
        self.raft.as_ref()
    }

    fn membership_raft(&self) -> Result<&crate::RaftControlNode, ControlError> {
        self.raft.as_deref().ok_or_else(|| {
            ControlError::InvalidState(
                "cluster membership management requires an OpenRaft-enabled server".into(),
            )
        })
    }

    pub async fn cluster_members(&self) -> Result<ClusterMembersStatus, ControlError> {
        self.membership_raft()?.cluster_members_status().await
    }

    pub async fn upsert_cluster_member(
        &self,
        raft_id: u64,
        rpc_addr: Option<String>,
        role: ClusterMemberRole,
        replace_raft_id: Option<u64>,
        wait_caught_up: bool,
        timeout: Duration,
    ) -> Result<ClusterMembersStatus, ControlError> {
        if let Some(remove_id) = replace_raft_id {
            if role != ClusterMemberRole::Voter {
                return Err(ControlError::BadRequest(
                    "replaceRaftId requires role 'voter'".into(),
                ));
            }
            return self
                .membership_raft()?
                .replace_voter_from_gateway(raft_id, rpc_addr, remove_id, wait_caught_up, timeout)
                .await;
        }
        let raft = self.membership_raft()?;
        match role {
            ClusterMemberRole::Learner => {
                let addr = rpc_addr.ok_or_else(|| {
                    ControlError::BadRequest("rpcAddr is required when adding a learner".into())
                })?;
                raft.add_learner_from_gateway(raft_id, addr, wait_caught_up, timeout)
                    .await
            }
            ClusterMemberRole::Voter => {
                raft.promote_voter_from_gateway(raft_id, rpc_addr, wait_caught_up, timeout)
                    .await
            }
        }
    }

    pub async fn remove_cluster_member(
        &self,
        raft_id: u64,
    ) -> Result<ClusterMembersStatus, ControlError> {
        self.membership_raft()?
            .remove_member_from_gateway(raft_id)
            .await
    }

    pub fn signer(&self) -> &CapsuleTokenSigner {
        &self.signer
    }

    pub fn api_keys(&self) -> &ApiKeyAuth {
        &self.api_keys
    }

    pub fn blackboard(&self) -> &BlackboardService {
        &self.blackboard
    }

    pub fn workloads(&self) -> &Arc<ControlWorkloadStore> {
        &self.workloads
    }

    pub fn update_node_capacity(&self, snap: NodeCapacitySnapshot) {
        self.node_capacities
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(snap.node_id.clone(), snap);
    }

    pub(crate) fn configured_node_capacities(&self) -> Vec<NodeCapacitySnapshot> {
        self.node_capacities
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect()
    }

    pub fn connected_node_ids(&self) -> Vec<NodeId> {
        self.nodes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect()
    }

    pub fn faults(&self) -> &Arc<ControlFaultHooks> {
        &self.faults
    }

    /// Returns count of currently tracked pending single-shot RPCs (for leak testing).
    pub fn pending_rpc_count(&self) -> usize {
        let recovering = self
            .recoverable_turns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        self.pending_acquires
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
            + self
                .pending_turns
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len()
            + recovering
            + self
                .pending_files
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len()
            + self
                .pending_releases
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len()
            + self
                .pending_gov
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len()
            + self
                .pending_grants
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len()
            + self
                .pending_gc
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len()
    }

    /// Attaches a connected Node stream (in-process for 4B or mTLS/Yamux for 4C) and spawns the
    /// inbound message handler driving Control's authoritative state machine.
    ///
    /// Connection identity (`conn_id`) prevents a slow-closing old connection from deleting a
    /// newer live reconnect from the routing map.
    pub fn attach_node(
        self: &Arc<Self>,
        node_id: NodeId,
        instance_id: String,
        tx_to_node: tokio::sync::mpsc::UnboundedSender<ControlToNodeFrame>,
        rx_from_node: tokio::sync::mpsc::UnboundedReceiver<NodeToControlFrame>,
    ) -> Result<Epoch, ControlError> {
        let epoch = match self.engine.apply(ControlCommand::RegisterNode {
            node_id: node_id.clone(),
            instance_id,
        })? {
            CommandOutput::NodeRegistered { epoch, .. } => epoch,
            _ => Epoch(1),
        };
        self.attach_node_with_epoch(node_id, epoch, true, tx_to_node, rx_from_node);
        Ok(epoch)
    }

    /// Attaches a connected Node's Control Plane channels using an already-committed `epoch`
    /// (used by All-Replica Follower Gateways in an `OpenRaft` cluster where `RegisterNode` was
    /// committed via the active Raft Leader so Followers never mutate local SQLite outside Raft).
    pub fn attach_node_with_epoch(
        self: &Arc<Self>,
        node_id: NodeId,
        epoch: Epoch,
        run_local_reconcile: bool,
        tx_to_node: tokio::sync::mpsc::UnboundedSender<ControlToNodeFrame>,
        mut rx_from_node: tokio::sync::mpsc::UnboundedReceiver<NodeToControlFrame>,
    ) {
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::SeqCst);
        let _ = tx_to_node.send(ControlToNodeFrame::RegisterAck {
            node_id: node_id.clone(),
            epoch,
        });

        // Keep an in-flight delivery serialized even when a replacement connection takes over.
        let outbox_lock = {
            let mut locks = self.outbox_locks.lock().unwrap_or_else(|e| e.into_inner());
            locks.retain(|_, lock| lock.strong_count() != 0);
            match locks.get(&node_id).and_then(std::sync::Weak::upgrade) {
                Some(lock) => lock,
                None => {
                    let lock = Arc::new(NodeOutboxLock::default());
                    locks.insert(node_id.clone(), Arc::downgrade(&lock));
                    lock
                }
            }
        };
        let (outbox_lifetime, mut disconnected) = tokio::sync::watch::channel(());
        // Register synchronously before spawning so callers immediately see the live connection
        // and any older connection exiting later cannot clobber `conn_id`.
        {
            let mut map = self.nodes.write().unwrap_or_else(|e| e.into_inner());
            map.insert(
                node_id.clone(),
                ConnectedNode {
                    outbox_lifetime,
                    outbox_lock,
                    epoch,
                    conn_id,
                    tx: tx_to_node,
                },
            );
        }

        let pump = self.clone();
        let pump_node = node_id.clone();
        tokio::spawn(async move {
            // Dropping the routing entry cancels even an outstanding GrantAck wait.
            tokio::select! {
                biased;
                _ = disconnected.changed() => {}
                _ = async {
                    let mut grants_only = !run_local_reconcile;
                    loop {
                        match pump.replay_outbox(&pump_node, grants_only).await {
                            Ok(_) => grants_only = true,
                            Err(error) => tracing::debug!(node = %pump_node, %error, "outbox replay deferred"),
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                } => {}
            }
        });

        if run_local_reconcile {
            let svc_rec = self.clone();
            let nid_rec = node_id.clone();
            tokio::spawn(async move {
                svc_rec.reconcile_connected_node(&nid_rec, epoch).await;
            });
        }

        let svc = self.clone();
        let nid = node_id;
        tokio::spawn(async move {
            let telemetry_in_flight = Arc::new(AtomicBool::new(false));
            while let Some(frame) = rx_from_node.recv().await {
                let is_pong = matches!(frame, NodeToControlFrame::Pong { .. });
                if !is_pong && svc.engine.node_storage_lost(&nid).unwrap_or(true) {
                    break;
                }
                if svc
                    .nodes
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&nid)
                    .map(|n| n.conn_id)
                    != Some(conn_id)
                {
                    break;
                }
                if !is_pong {
                    if let Err(error) = svc.commit_batch_ready_receipt(&nid, &frame).await {
                        tracing::debug!(node = %nid, %error, "batch readiness acknowledgement withheld");
                        continue;
                    }
                }
                if let Some(waiter) = svc.take_relay_waiter(&nid, &frame) {
                    let _ = waiter.tx.send(frame);
                    continue;
                }
                if let NodeToControlFrame::Telemetry { sample } = frame {
                    svc.metrics.record_node_telemetry(&nid.0, &sample);
                    if telemetry_in_flight
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        let guard = TelemetryRenewalGuard(Arc::clone(&telemetry_in_flight));
                        let svc = Arc::clone(&svc);
                        let nid = nid.clone();
                        tokio::spawn(async move {
                            let _guard = guard;
                            svc.renew_node_lease(&nid, epoch, conn_id, sample).await;
                        });
                    }
                } else {
                    svc.handle_node_frame(&nid, epoch, frame).await;
                }
            }
            // Drain before publishing a replacement route, or the old disconnect can
            // remove waiters already dispatched on the next connection.
            let mut map = svc.nodes.write().unwrap_or_else(|e| e.into_inner());
            if map.get(&nid).is_some_and(|c| c.conn_id == conn_id) {
                map.remove(&nid);
                svc.fail_pending_for_node(&nid);
            }
        });
    }

    async fn renew_node_lease(
        &self,
        node_id: &NodeId,
        epoch: Epoch,
        conn_id: u64,
        sample: karyon_schema::NodeTelemetry,
    ) {
        let Ok(CommandOutput::NodeLeaseRenewed {
            expires_at_ms,
            warm_pool,
        }) = self
            .propose(ControlCommand::RenewNodeLease {
                node_id: node_id.clone(),
                epoch,
                sample,
            })
            .await
        else {
            return;
        };
        if self.engine.node_storage_lost(node_id).unwrap_or(true) {
            return;
        }
        {
            // A reconnect during the proposal must not receive the old lease acknowledgement.
            let nodes = self.nodes.read().unwrap_or_else(|e| e.into_inner());
            let Some(node) = nodes.get(node_id).filter(|node| node.conn_id == conn_id) else {
                return;
            };
            let _ = node.tx.send(ControlToNodeFrame::LeaseRenewed {
                epoch,
                expires_at_ms,
                warm_pool,
            });
        }
        // Re-send committed activations whose acknowledgements were lost.
        self.replay_batch_activations(node_id);
    }

    async fn reconcile_connected_node(&self, node_id: &NodeId, conn_epoch: Epoch) {
        // Clean up any capsules stuck in `Acquiring` from a PRIOR connection/crash (`epoch < conn_epoch`).
        //    Epoch fencing guarantees we never sweep a fresh in-flight Acquire started on `conn_epoch`!
        if let Ok(unfinished) = self.engine.list_unfinished_acquires_for_node(node_id) {
            for cap in unfinished {
                if cap.epoch >= conn_epoch {
                    continue;
                }
                let _ = self
                    .propose(ControlCommand::FailAcquireCapsule {
                        capsule_id: cap.capsule_id.clone(),
                        reason: "cleaned up unfinished acquire from prior epoch on node reconnect"
                            .into(),
                    })
                    .await;
                let _ = self.send_to_node(
                    node_id,
                    ControlToNodeFrame::ReleaseCapsule {
                        request_id: format!("sweep_{}", uuid::Uuid::new_v4().simple()),
                        capsule_id: cap.capsule_id,
                        epoch: cap.epoch,
                    },
                );
            }
        }

        // A disconnected Node can have missed a committed service release. Its old
        // processes must be torn down even when the replacement lives on another Node.
        if let Ok(capsules) = self.engine.list_capsules(None) {
            for cap in capsules
                .into_iter()
                .filter(|c| &c.node_id == node_id && c.lifecycle == CapsuleLifecycle::Released)
            {
                let _ = self.send_to_node(
                    node_id,
                    ControlToNodeFrame::ReleaseCapsule {
                        request_id: format!("reconcile-release-{}", cap.capsule_id),
                        capsule_id: cap.capsule_id,
                        epoch: cap.epoch,
                    },
                );
            }
        }
    }

    /// Replays pending work against the current local tunnel in commit order.
    pub async fn replay_pending_outbox_for_node(&self, node_id: &NodeId) -> usize {
        self.replay_outbox(node_id, false).await.unwrap_or(0)
    }

    async fn replay_outbox(
        &self,
        node_id: &NodeId,
        grants_only: bool,
    ) -> Result<usize, ControlError> {
        let connection = {
            let nodes = self.nodes.read().unwrap_or_else(|e| e.into_inner());
            nodes.get(node_id).map(|node| {
                (
                    node.tx.clone(),
                    node.outbox_lock.clone(),
                    node.outbox_lifetime.subscribe(),
                    node.conn_id,
                )
            })
        };
        let Some((sender, lock, mut disconnected, conn_id)) = connection else {
            // The server hosting this node's tunnel observes the same committed outbox.
            return Ok(0);
        };
        tokio::select! {
            biased;
            _ = disconnected.changed() => Ok(0),
            result = async {
                let mut restored = lock.lock().await;
                if self.engine.node_storage_lost(node_id)? {
                    return Err(ControlError::NodeUnavailable(node_id.0.clone()));
                }
                if *restored != Some(conn_id) {
                    self.restore_acknowledged_grants(node_id, &sender).await?;
                    *restored = Some(conn_id);
                }
                self.deliver_pending_outbox(node_id, Some(&sender), grants_only).await
            } => result,
        }
    }

    async fn restore_acknowledged_grants(
        &self,
        node_id: &NodeId,
        sender: &tokio::sync::mpsc::UnboundedSender<ControlToNodeFrame>,
    ) -> Result<(), ControlError> {
        if let Some(raft) = &self.raft {
            raft.sync_linearizable_read().await?;
        }
        // A restarted Hub needs its already acknowledged grants. Pending grants travel
        // only through the correlated ACK path, including those committed during reconnect.
        for grant in self
            .engine
            .list_acknowledged_active_grants_for_node(node_id)?
        {
            sender
                .send(ControlToNodeFrame::SyncGrant {
                    request_id: None,
                    grant: Box::new(grant),
                })
                .map_err(|_| ControlError::NodeUnavailable(node_id.0.clone()))?;
        }
        Ok(())
    }

    async fn deliver_pending_outbox(
        &self,
        node_id: &NodeId,
        sender: Option<&tokio::sync::mpsc::UnboundedSender<ControlToNodeFrame>>,
        grants_only: bool,
    ) -> Result<usize, ControlError> {
        let intents = if grants_only {
            self.engine.list_pending_grant_outbox(node_id)?
        } else {
            self.engine.list_pending_outbox(Some(node_id))?
        };
        let mut replayed = 0;
        for intent in intents {
            if matches!(intent.kind.as_str(), "SyncGrant" | "RevokeGrant") {
                self.deliver_grant_intent(node_id, sender, &intent).await?;
            } else if !self.replay_fork_intent(node_id, &intent)? {
                // A live fork's next phase confirms delivery in its own transaction.
                replayed += 1;
                continue;
            }
            self.propose(ControlCommand::MarkOutboxDelivered {
                intent_id: Some(intent.intent_id),
                operation_id: (!intent.operation_id.is_empty()).then_some(intent.operation_id),
            })
            .await?;
            replayed += 1;
        }
        Ok(replayed)
    }

    async fn deliver_grant_intent(
        &self,
        node_id: &NodeId,
        sender: Option<&tokio::sync::mpsc::UnboundedSender<ControlToNodeFrame>>,
        intent: &OutboxIntent,
    ) -> Result<(), ControlError> {
        let request_id = if sender.is_none() {
            format!(
                "relay_{}_{}",
                intent.intent_id,
                uuid::Uuid::new_v4().simple()
            )
        } else if intent.operation_id.is_empty() {
            format!("outbox_{}", intent.intent_id)
        } else {
            intent.operation_id.clone()
        };
        let frame = if intent.kind == "SyncGrant" {
            let mut grant: CapabilityGrant = serde_json::from_str(&intent.payload_json)?;
            self.refresh_grant_for_delivery(&mut grant)?;
            ControlToNodeFrame::SyncGrant {
                request_id: Some(request_id.clone()),
                grant: Box::new(grant),
            }
        } else {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Revocation {
                grant_id: String,
            }
            ControlToNodeFrame::RevokeGrant {
                request_id: Some(request_id.clone()),
                grant_id: serde_json::from_str::<Revocation>(&intent.payload_json)?.grant_id,
            }
        };
        let (tx, rx) = oneshot::channel();
        self.pending_grants
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                request_id.clone(),
                PendingRpc {
                    node_id: node_id.clone(),
                    tx,
                },
            );
        let _guard = MapCleanupGuard {
            map: self.pending_grants.clone(),
            key: request_id,
        };
        if let Some(sender) = sender {
            sender
                .send(frame)
                .map_err(|_| ControlError::NodeUnavailable(node_id.0.clone()))?;
        } else {
            self.send_to_node(node_id, frame)?;
        }
        match self.await_rpc_with_timeout(rx, "grant delivery").await? {
            NodeToControlFrame::GrantAck { ok: true, .. } => Ok(()),
            NodeToControlFrame::GrantAck { error, .. } => Err(ControlError::NodeExecutionFailed(
                error.unwrap_or_else(|| "node rejected grant delivery".into()),
            )),
            _ => Err(ControlError::InvalidState(
                "unexpected grant acknowledgement".into(),
            )),
        }
    }

    /// Returns true only when a leftover fork intent is already obsolete.
    fn replay_fork_intent(
        &self,
        node_id: &NodeId,
        intent: &OutboxIntent,
    ) -> Result<bool, ControlError> {
        let payload: serde_json::Value = serde_json::from_str(&intent.payload_json)?;
        let key: ForkKey = serde_json::from_value(payload["forkKey"].clone())?;
        match intent.kind.as_str() {
            "EnqueueForkNotice" => {
                if self
                    .engine
                    .query_fork_authoritative(&key)?
                    .is_some_and(|outcome| {
                        matches!(
                            outcome.status,
                            ForkDecisionStatus::Queued | ForkDecisionStatus::Prepared
                        )
                    })
                {
                    self.send_to_node(
                        node_id,
                        ControlToNodeFrame::EnqueueForkNotice {
                            fork_key: key,
                            parent_id: serde_json::from_value(payload["parentId"].clone())?,
                            queue_pos: serde_json::from_value(payload["queuePos"].clone())?,
                            execute: None,
                        },
                    )?;
                    return Ok(false);
                }
            }
            "ExecuteFork" => {
                if let Some(head) = self.engine.get_prepared_head_dispatch(&key)? {
                    self.send_to_node(
                        node_id,
                        ControlToNodeFrame::ExecuteFork {
                            grant: self.head_to_grant(&head)?,
                        },
                    )?;
                    return Ok(false);
                }
            }
            "ActivateFork" => {
                if let Some(outcome) = self.engine.query_fork_authoritative(&key)?
                    && outcome.status == ForkDecisionStatus::Committed
                    && !outcome.ready
                {
                    let epoch = self.resolve_child_epoch(&key, &outcome.child_id);
                    let child_token = self.mint_capsule_token(
                        &outcome.child_id,
                        &key.namespace,
                        &outcome.budget_pool_id,
                        epoch,
                    )?;
                    self.send_to_node(
                        node_id,
                        ControlToNodeFrame::ForkDecision {
                            outcome,
                            child_token: Some(child_token),
                            parent_token: None,
                        },
                    )?;
                    return Ok(false);
                }
            }
            _ => {
                return Err(ControlError::InvalidState(format!(
                    "unknown outbox kind '{}'",
                    intent.kind
                )));
            }
        }
        Ok(true)
    }

    fn fail_pending_for_node(&self, node_id: &NodeId) {
        fn drain_map<T>(map: &Mutex<HashMap<String, PendingRpc<T>>>, node_id: &NodeId) {
            let mut g = map.lock().unwrap_or_else(|e| e.into_inner());
            g.retain(|_, v| &v.node_id != node_id);
        }
        drain_map(&self.peer_waiters, node_id);
        drain_map(&self.pending_acquires, node_id);
        drain_map(&self.pending_turns, node_id);
        drain_map(&self.pending_files, node_id);
        drain_map(&self.pending_releases, node_id);
        drain_map(&self.pending_gov, node_id);
        drain_map(&self.pending_grants, node_id);
        drain_map(&self.pending_events, node_id);
        drain_map(&self.pending_execs, node_id);
        drain_map(&self.pending_archives, node_id);
        drain_map(&self.pending_fork_many, node_id);
        drain_map(&self.pending_gc, node_id);
        drain_map(&self.pending_pings, node_id);

        let failed_waiters: Vec<ForkWaiter> = {
            let mut g = self.pending_forks.lock().unwrap_or_else(|e| e.into_inner());
            let keys: Vec<String> = g
                .iter()
                .filter(|(_, grp)| &grp.node_id == node_id)
                .map(|(k, _)| k.clone())
                .collect();
            let mut out = Vec::new();
            for k in keys {
                if let Some(grp) = g.remove(&k) {
                    out.extend(grp.waiters.into_iter().map(|(_, tx)| tx));
                }
            }
            out
        };
        for tx in failed_waiters {
            let _ = tx.send(Err(ControlError::NodeUnavailable(format!(
                "node '{}' disconnected while fork was in progress",
                node_id.0
            ))));
        }
    }

    pub async fn wait_for_node(&self, node_id: &NodeId, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let connected = self
                .nodes
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(node_id);
            if connected {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    pub fn is_node_connected(&self, node_id: &NodeId) -> bool {
        self.nodes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(node_id)
            || self.remote_gateway(node_id).is_some()
    }

    pub fn connected_node_epoch(&self, node_id: &NodeId) -> Option<Epoch> {
        self.nodes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(node_id)
            .map(|c| c.epoch)
            .or_else(|| self.remote_gateway(node_id).map(|g| Epoch(g.conn_epoch)))
    }

    pub fn mint_capsule_token(
        &self,
        capsule_id: &CapsuleId,
        namespace: &Namespace,
        budget_pool_id: &BudgetPoolId,
        epoch: Epoch,
    ) -> Result<String, ControlError> {
        let now = self.engine.clock().now_ms();
        let claims = CapsuleTokenClaims {
            sub: capsule_id.clone(),
            namespace: namespace.clone(),
            budget_pool_id: budget_pool_id.clone(),
            epoch,
            aud: BROKER_AUDIENCE.to_owned(),
            iat_ms: now,
            exp_ms: now + 3_600_000,
        };
        self.signer
            .mint(&claims)
            .map_err(|e| ControlError::InvalidState(e.to_string()))
    }

    fn resolve_child_epoch(&self, fork_key: &ForkKey, child_id: &CapsuleId) -> Epoch {
        if let Ok(Some(rec)) = self.engine.get_capsule(child_id) {
            return rec.epoch;
        }
        if let Ok(Some((_, child_ep))) = self.engine.get_fork_epochs(fork_key) {
            return child_ep;
        }
        Epoch(1)
    }

    fn send_to_node(
        &self,
        node_id: &NodeId,
        frame: ControlToNodeFrame,
    ) -> Result<(), ControlError> {
        self.route_to_node(node_id, frame, None).map(drop)
    }

    fn effective_turn_timeout(&self, requested_ms: Option<u64>) -> Duration {
        if self.rpc_timeout < DEFAULT_RPC_TIMEOUT {
            return self.rpc_timeout;
        }
        let configured = std::env::var("KARYON_TURN_TIMEOUT_MS").ok();
        Duration::from_millis(turn_timeout_ms(requested_ms, configured.as_deref()))
    }

    fn turn_timeout_for_frame(
        &self,
        frame: &ControlToNodeFrame,
        requested_ms: Option<u64>,
    ) -> Option<Duration> {
        use karyon_schema::JobNodeOperation::{RunCandidateTurn, RunIsolatedVerification};
        match frame {
            ControlToNodeFrame::RunTurn { .. }
            | ControlToNodeFrame::JobStep {
                operation: RunCandidateTurn { .. } | RunIsolatedVerification { .. },
                ..
            } => Some(self.effective_turn_timeout(requested_ms)),
            _ => None,
        }
    }

    fn route_to_node(
        &self,
        node_id: &NodeId,
        frame: ControlToNodeFrame,
        requested_ms: Option<u64>,
    ) -> Result<(NodeRoute, Duration), ControlError> {
        if self.engine.node_storage_lost(node_id)? {
            return Err(ControlError::InvalidState(format!(
                "Node {node_id} execution disk was declared permanently lost"
            )));
        }
        let tx = self
            .nodes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(node_id)
            .map(|c| c.tx.clone());
        let turn_timeout = self.turn_timeout_for_frame(&frame, requested_ms);
        let route = match tx {
            Some(tx) => tx
                .send(frame)
                .map(|()| NodeRoute::Direct)
                .map_err(|_| ControlError::NodeUnavailable(node_id.0.clone())),
            None => self
                .relay_to_gateway(node_id, frame, turn_timeout)
                .map(|()| NodeRoute::Relayed),
        }?;
        Ok((route, turn_timeout.unwrap_or(self.rpc_timeout)))
    }

    pub(crate) fn pick_node_for_spec(
        &self,
        spec: &CapsuleSpec,
    ) -> Result<(NodeId, Epoch), ControlError> {
        let mut choices = self.live_capacity_snapshots()?;
        let telemetry = self.engine.node_telemetry()?;
        let backend = spec.storage_backend.map(|kind| kind.as_str());
        choices.retain(|n| {
            backend.is_none_or(|kind| {
                telemetry
                    .get(&n.node_id)
                    .is_some_and(|sample| sample.storage_backend == kind)
            })
        });
        let req = SchedulingRequest {
            image: spec.image.clone(),
            repo: spec.workspace.snapshot_id.clone(),
            required_memory_mb: spec.resources.memory_mb,
            require_hard_disk_quota: spec.security.require_hard_disk_quota
                || self.require_hard_disk_quota.load(Ordering::SeqCst),
        };
        let choice = self.scheduler.select_with_headroom(&choices, &req, |id| {
            telemetry.get(id).map_or(0.0, |sample| {
                let headroom = sample
                    .disk_available_pct
                    .min(sample.thin_data_available_pct.unwrap_or(100))
                    .min(sample.thin_metadata_available_pct.unwrap_or(100));
                f64::from(headroom.min(100)) / 100.0
            })
        })?;
        let epoch = self
            .connected_node_epoch(&choice.node_id)
            .ok_or_else(|| ControlError::NodeUnavailable(choice.node_id.0.clone()))?;
        Ok((choice.node_id, epoch))
    }

    /// Authoritative Namespace boundary check used by HTTP and internal callers.
    pub fn verify_capsule_namespace(
        &self,
        capsule_id: &CapsuleId,
        caller_namespace: &Namespace,
    ) -> Result<CapsuleRecord, ControlError> {
        let cap = self.capsule_record(capsule_id)?;
        if &cap.namespace != caller_namespace {
            return Err(ControlError::Forbidden(format!(
                "capsule '{}' belongs to namespace '{}', not '{}'",
                capsule_id.0, cap.namespace.0, caller_namespace.0
            )));
        }
        Ok(cap)
    }

    fn capsule_record(&self, id: &CapsuleId) -> Result<CapsuleRecord, ControlError> {
        self.engine
            .get_capsule(id)?
            .ok_or_else(|| ControlError::NotFound(id.0.clone()))
    }

    pub async fn verify_capsule_namespace_consistent(
        &self,
        capsule_id: &CapsuleId,
        caller_namespace: &Namespace,
    ) -> Result<CapsuleRecord, ControlError> {
        let result = self.verify_capsule_namespace(capsule_id, caller_namespace);
        if matches!(result, Err(ControlError::NotFound(_)))
            && let Some(raft) = &self.raft
        {
            raft.sync_linearizable_read().await?;
            return self.verify_capsule_namespace(capsule_id, caller_namespace);
        }
        result
    }

    fn capsule_for_operation(&self, id: &CapsuleId) -> Result<CapsuleRecord, ControlError> {
        let capsule = self.capsule_record(id)?;
        self.ensure_capsule_admission(&capsule)?;
        Ok(capsule)
    }

    async fn consistent_capsule_lookup(
        &self,
        lookup: impl Fn() -> Result<CapsuleRecord, ControlError>,
    ) -> Result<CapsuleRecord, ControlError> {
        let result = lookup();
        if let Some(raft) = &self.raft
            && !result
                .as_ref()
                .is_ok_and(|cap| self.is_node_connected(&cap.node_id))
        {
            raft.sync_linearizable_read().await?;
            return lookup();
        }
        result
    }

    pub(crate) async fn capsule_for_operation_consistent(
        &self,
        id: &CapsuleId,
    ) -> Result<CapsuleRecord, ControlError> {
        self.consistent_capsule_lookup(|| self.capsule_for_operation(id))
            .await
    }

    pub(crate) fn ensure_capsule_admission(
        &self,
        record: &CapsuleRecord,
    ) -> Result<(), ControlError> {
        ensure_capsule_lifecycle(record)?;
        self.engine
            .with_conn(|db| crate::recovery::require_confirmed_workspace(db, &record.capsule_id))
    }

    async fn await_rpc_with_timeout<T>(
        &self,
        rx: oneshot::Receiver<T>,
        op_name: &str,
    ) -> Result<T, ControlError> {
        Self::await_rpc_for(rx, op_name, self.rpc_timeout).await
    }

    async fn await_rpc_for<T>(
        rx: oneshot::Receiver<T>,
        op_name: &str,
        timeout: Duration,
    ) -> Result<T, ControlError> {
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(_)) => Err(ControlError::NodeUnavailable(format!(
                "node disconnected during {op_name}"
            ))),
            Err(_) => Err(ControlError::RpcTimeout(format!(
                "{op_name} timed out after {}ms",
                timeout.as_millis()
            ))),
        }
    }

    pub async fn acquire_capsule(
        &self,
        spec: CapsuleSpec,
    ) -> Result<AcquireApiResponse, ControlError> {
        self.acquire_capsule_with_key(None, spec).await
    }

    /// Two-phase durable & idempotent Capsule acquisition:
    /// 1. Persists `Acquiring` (plus optional `(Namespace, Idempotency-Key)`) in Control SQLite FIRST.
    /// 2. Dispatches `AcquireCapsule` to the target Node using its authoritative `Epoch`.
    /// 3. Commits `CompleteAcquireCapsule` -> `Ready` on success, or rolls back `FailAcquireCapsule`
    ///    and sends best-effort cleanup `ReleaseCapsule` on error/timeout.
    pub async fn acquire_capsule_with_key(
        &self,
        idempotency_key: Option<String>,
        spec: CapsuleSpec,
    ) -> Result<AcquireApiResponse, ControlError> {
        self.acquire_with_epoch(idempotency_key, spec, Epoch(1))
            .await
    }

    pub(crate) async fn acquire_with_epoch(
        &self,
        idempotency_key: Option<String>,
        spec: CapsuleSpec,
        minimum_epoch: Epoch,
    ) -> Result<AcquireApiResponse, ControlError> {
        validate_capsule_spec(&spec).map_err(|e| ControlError::BadRequest(e.to_string()))?;
        let (node_id, connection_epoch) = self.pick_node_for_spec(&spec)?;
        let epoch = connection_epoch.max(minimum_epoch);
        let capsule_id = CapsuleId::new(format!("cap_{}", uuid::Uuid::new_v4().simple()));
        let pool_id = spec.budget_pool_id.clone().unwrap_or_else(|| {
            BudgetPoolId::new(format!("pool_{}", uuid::Uuid::new_v4().simple()))
        });
        let params_digest = compute_spec_digest(&spec)?;

        let _ = self
            .propose(ControlCommand::CreateBudgetPool {
                spec: BudgetPoolSpec {
                    pool_id: pool_id.clone(),
                    namespace: spec.namespace.clone(),
                    max_cost_micro_usd: 50_000_000,
                    pricing_version: PricingCatalog::default_catalog().version,
                },
            })
            .await?;

        let (started_record, is_replay) = match self
            .propose(ControlCommand::BeginAcquireCapsule {
                idempotency_key,
                params_digest: Some(params_digest),
                capsule_id: capsule_id.clone(),
                namespace: spec.namespace.clone(),
                node_id: node_id.clone(),
                budget_pool_id: pool_id.clone(),
                epoch,
            })
            .await?
        {
            CommandOutput::AcquireStarted { record, is_replay } => (record, is_replay),
            _ => {
                return Err(ControlError::InvalidState(
                    "unexpected begin acquire output".into(),
                ));
            }
        };

        if is_replay {
            if started_record.lifecycle == CapsuleLifecycle::Acquiring {
                return Err(ControlError::Conflict(format!(
                    "acquire already in progress for capsule '{}'",
                    started_record.capsule_id.0
                )));
            }
            self.ensure_capsule_admission(&started_record)?;
            let token = self.mint_capsule_token(
                &started_record.capsule_id,
                &started_record.namespace,
                &started_record.budget_pool_id,
                started_record.epoch,
            )?;
            return Ok(AcquireApiResponse {
                record: started_record,
                capsule_token: token,
                node_elapsed_us: 0,
            });
        }

        let token = self.mint_capsule_token(
            &started_record.capsule_id,
            &started_record.namespace,
            &started_record.budget_pool_id,
            started_record.epoch,
        )?;
        let req_id = uuid::Uuid::new_v4().to_string();
        let (tx, rx) = oneshot::channel();
        {
            self.pending_acquires
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    req_id.clone(),
                    PendingRpc {
                        node_id: node_id.clone(),
                        tx,
                    },
                );
        }
        let _guard = MapCleanupGuard {
            map: self.pending_acquires.clone(),
            key: req_id.clone(),
        };

        let cap_max_micro_usd = spec
            .resources
            .max_cost_usd
            .map(|u| (u * 1_000_000.0).floor().max(0.0) as u64);

        let send_res = self.send_to_node(
            &node_id,
            ControlToNodeFrame::AcquireCapsule {
                request_id: req_id,
                capsule_id: started_record.capsule_id.clone(),
                budget_pool_id: started_record.budget_pool_id.clone(),
                epoch: started_record.epoch,
                spec: Box::new(spec),
                capsule_token: token.clone(),
            },
        );
        if let Err(err) = send_res {
            let _ = self
                .propose(ControlCommand::FailAcquireCapsule {
                    capsule_id: started_record.capsule_id,
                    reason: err.to_string(),
                })
                .await;
            return Err(err);
        }

        let reply = match self.await_rpc_with_timeout(rx, "acquire_capsule").await {
            Ok(r) => r,
            Err(err) => {
                let _ = self
                    .propose(ControlCommand::FailAcquireCapsule {
                        capsule_id: started_record.capsule_id.clone(),
                        reason: err.to_string(),
                    })
                    .await;
                let _ = self.send_to_node(
                    &node_id,
                    ControlToNodeFrame::ReleaseCapsule {
                        request_id: format!("rollback_{}", uuid::Uuid::new_v4().simple()),
                        capsule_id: started_record.capsule_id,
                        epoch: started_record.epoch,
                    },
                );
                return Err(err);
            }
        };

        let NodeToControlFrame::AcquireResult {
            ok,
            generation_id,
            family_baseline_id,
            error,
            elapsed_us,
            ..
        } = reply
        else {
            let _ = self
                .propose(ControlCommand::FailAcquireCapsule {
                    capsule_id: started_record.capsule_id,
                    reason: "unexpected acquire reply".into(),
                })
                .await;
            return Err(ControlError::Transport("unexpected acquire reply".into()));
        };
        if !ok {
            let reason = error.unwrap_or_else(|| "acquire failed".into());
            let _ = self
                .propose(ControlCommand::FailAcquireCapsule {
                    capsule_id: started_record.capsule_id,
                    reason: reason.clone(),
                })
                .await;
            return Err(ControlError::NodeExecutionFailed(reason));
        }

        let record = match self
            .propose(ControlCommand::CompleteAcquireCapsule {
                capsule_id: started_record.capsule_id,
                family_baseline_id: family_baseline_id.unwrap_or_default(),
                initial_generation_id: generation_id.unwrap_or_default(),
            })
            .await?
        {
            CommandOutput::CapsuleRegistered { record } => record,
            _ => {
                return Err(ControlError::InvalidState(
                    "unexpected complete acquire output".into(),
                ));
            }
        };
        if cap_max_micro_usd.is_some() {
            let _ = self
                .propose(ControlCommand::SetCapsuleBudgetLimit {
                    capsule_id: record.capsule_id.clone(),
                    max_cost_micro_usd: cap_max_micro_usd,
                })
                .await?;
        }

        self.metrics.acquire_duration.observe_micros(elapsed_us);
        Ok(AcquireApiResponse {
            record,
            capsule_token: token,
            node_elapsed_us: elapsed_us,
        })
    }

    /// Public durable Fork entrypoint (ADR-0013):
    /// 1. Accepts & persists `(Namespace, request_id)` + FIFO queue order in `StateEngine`.
    /// 2. Immediately dispatches `EnqueueForkNotice` to the Node (starting Node monotonic clock).
    /// 3. Dispatches `ExecuteFork` only when at queue head.
    /// 4. Waits for Control `COMMITTED` AND Node `READY` confirmation before returning `Ok`!
    pub async fn fork_capsule(
        &self,
        fork_key: ForkKey,
        params: ForkRequestParams,
    ) -> Result<ForkOutcome, ControlError> {
        params
            .validate_label()
            .map_err(|e| ControlError::BadRequest(e.into()))?;
        let params_digest = params.canonical_digest();
        let preallocated_child_id =
            CapsuleId::new(format!("cap_{}", uuid::Uuid::new_v4().simple()));

        let intent = match params.label {
            Some(label) => ControlCommand::CommitForkIntent {
                fork_key: fork_key.clone(),
                parent_id: params.parent_id.clone(),
                params_digest,
                preallocated_child_id,
                timeout_ms: params.timeout_ms,
                branch_label: Some(label),
            },
            None => ControlCommand::EnqueueFork {
                fork_key: fork_key.clone(),
                parent_id: params.parent_id.clone(),
                params_digest,
                preallocated_child_id,
                timeout_ms: params.timeout_ms,
            },
        };
        let enq = self.propose(intent).await?;

        let CommandOutput::ForkEnqueued {
            outcome,
            node_id,
            is_replay,
            queue_pos,
            promoted_head,
            ..
        } = enq
        else {
            return Err(ControlError::InvalidState(
                "unexpected enqueue output".into(),
            ));
        };

        let fork_wait_timeout =
            Duration::from_millis(params.timeout_ms).saturating_add(self.rpc_timeout);
        // A retry can race READY while its EnqueueFork proposal is returning.
        let (rx, _guard) = self.register_fork_waiter(&fork_key, &node_id);

        // Replay of an already-COMMITTED & READY (or ABORTED / tombstone) operation returns immediately!
        if is_replay {
            let outcome = self
                .engine
                .query_fork_authoritative(&fork_key)?
                .unwrap_or(outcome);
            if outcome.status == ForkDecisionStatus::Committed && outcome.ready {
                return Ok(outcome);
            }
            if outcome.status == ForkDecisionStatus::Aborted {
                return Err(ControlError::ForkAborted(
                    outcome
                        .error_reason
                        .unwrap_or_else(|| "fork aborted".into()),
                ));
            }
            // If COMMITTED but Node hasn't yet reported READY (e.g. lost decision before restart),
            // re-deliver durable COMMITTED decision to the Node using the child's authoritative Epoch!
            if outcome.status == ForkDecisionStatus::Committed && !outcome.ready {
                let child_epoch = self.resolve_child_epoch(&fork_key, &outcome.child_id);
                let child_token = self.mint_capsule_token(
                    &outcome.child_id,
                    &fork_key.namespace,
                    &outcome.budget_pool_id,
                    child_epoch,
                )?;
                self.send_to_node(
                    &node_id,
                    ControlToNodeFrame::ForkDecision {
                        outcome: outcome.clone(),
                        child_token: Some(child_token),
                        parent_token: None,
                    },
                )?;
                return self.await_fork_waiter(rx, fork_wait_timeout).await;
            }
        }

        // Immediately notify Node of enqueue (bundling head execution grant if queue was empty!)
        let bundled_exec = if let Some(head) = promoted_head {
            Some(self.head_to_grant(&head)?)
        } else {
            None
        };
        if !is_replay || self.remote_gateway(&node_id).is_some() {
            self.send_to_node(
                &node_id,
                ControlToNodeFrame::EnqueueForkNotice {
                    fork_key: fork_key.clone(),
                    parent_id: params.parent_id,
                    queue_pos,
                    execute: bundled_exec,
                },
            )?;
        }

        let res = self.await_fork_waiter(rx, fork_wait_timeout).await?;

        // Fault hook: simulate first successful client ACK dropped after durable COMMIT + READY
        if self
            .faults
            .drop_first_client_ack
            .swap(false, Ordering::SeqCst)
        {
            return Err(ControlError::SimulatedAckDrop);
        }

        Ok(res)
    }

    fn register_fork_waiter(
        &self,
        fork_key: &ForkKey,
        node_id: &NodeId,
    ) -> (
        oneshot::Receiver<Result<ForkOutcome, ControlError>>,
        ForkWaiterGuard,
    ) {
        let key_str = fork_key.canonical_key();
        let waiter_id = self.next_waiter_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        {
            let mut map = self.pending_forks.lock().unwrap_or_else(|e| e.into_inner());
            let grp = map
                .entry(key_str.clone())
                .or_insert_with(|| PendingForkGroup {
                    node_id: node_id.clone(),
                    waiters: Vec::new(),
                });
            grp.node_id = node_id.clone();
            grp.waiters.push((waiter_id, tx));
        }
        let guard = ForkWaiterGuard {
            map: self.pending_forks.clone(),
            key: key_str,
            waiter_id,
        };
        (rx, guard)
    }

    async fn await_fork_waiter(
        &self,
        rx: oneshot::Receiver<Result<ForkOutcome, ControlError>>,
        timeout: Duration,
    ) -> Result<ForkOutcome, ControlError> {
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(ControlError::Transport(
                "fork waiter closed before READY".into(),
            )),
            Err(_) => Err(ControlError::RpcTimeout(format!(
                "fork timed out waiting for READY after {}ms",
                timeout.as_millis()
            ))),
        }
    }

    fn head_to_grant(&self, head: &PreparedHeadDispatch) -> Result<ExecuteForkGrant, ControlError> {
        let child_token = self.mint_capsule_token(
            &head.child_id,
            &head.fork_key.namespace,
            &head.budget_pool_id,
            head.child_epoch,
        )?;
        Ok(ExecuteForkGrant {
            fork_key: head.fork_key.clone(),
            parent_id: head.parent_id.clone(),
            child_id: head.child_id.clone(),
            parent_generation: head.parent_generation,
            parent_epoch: head.parent_epoch,
            child_epoch: head.child_epoch,
            budget_pool_id: head.budget_pool_id.clone(),
            timeout_ms: head.timeout_ms,
            child_token,
        })
    }

    fn resolve_fork_waiters(&self, key: &ForkKey, res: Result<ForkOutcome, ControlError>) {
        relay::resolve_fork_waiters(&self.pending_forks, key, res);
    }

    fn dispatch_next_head(&self, next_head: Option<PreparedHeadDispatch>) {
        if let Some(head) = next_head
            && let Ok(grant) = self.head_to_grant(&head)
        {
            let _ = self.send_to_node(&head.node_id, ControlToNodeFrame::ExecuteFork { grant });
        }
    }

    pub(crate) async fn sync_node_warm_pool(
        &self,
        id: &NodeId,
        response: CommandOutput,
    ) -> Result<(), ControlError> {
        let CommandOutput::NodeCordonSet {
            warm_pool: Some(state),
            ..
        } = response
        else {
            return Err(ControlError::InvalidState(
                "missing committed WarmPool directive".into(),
            ));
        };
        let key = uuid::Uuid::new_v4().to_string();
        let (tx, rx) = oneshot::channel();
        self.pending_grants
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                key.clone(),
                PendingRpc {
                    node_id: id.clone(),
                    tx,
                },
            );
        let _guard = MapCleanupGuard {
            map: self.pending_grants.clone(),
            key: key.clone(),
        };
        self.send_to_node(
            id,
            ControlToNodeFrame::SetWarmPoolPaused {
                request_id: key,
                state,
            },
        )?;
        match self
            .await_rpc_with_timeout(rx, "Node WarmPool maintenance")
            .await?
        {
            NodeToControlFrame::GrantAck { ok: true, .. } => Ok(()),
            NodeToControlFrame::GrantAck { error, .. } => Err(ControlError::NodeExecutionFailed(
                error.unwrap_or_else(|| "Node maintenance failed".into()),
            )),
            _ => Err(ControlError::Transport(
                "invalid Node maintenance reply".into(),
            )),
        }
    }

    async fn apply_node_slice(
        &self,
        node_id: &NodeId,
        request: karyon_schema::SliceRequest,
    ) -> Result<(Box<karyon_schema::BudgetSliceLease>, u64), ControlError> {
        use karyon_schema::SliceRequest;
        let verify_owner =
            |id: &karyon_schema::BudgetSliceId| match self.engine.get_budget_slice(id)? {
                Some(slice) if &slice.node_id == node_id => Ok(()),
                _ => Err(ControlError::Forbidden(
                    "quota slice does not belong to this Node".into(),
                )),
            };
        let cmd = match request {
            SliceRequest::Lease(req) if &req.node_id == node_id => {
                ControlCommand::LeaseBudgetSlice { req: Box::new(req) }
            }
            SliceRequest::Lease(_) => {
                return Err(ControlError::Forbidden("invalid quota slice Node".into()));
            }
            SliceRequest::Reconcile(req) => {
                verify_owner(&req.slice_id)?;
                ControlCommand::ReconcileBudgetSlice { req: Box::new(req) }
            }
            SliceRequest::Return(req) => {
                verify_owner(&req.slice_id)?;
                ControlCommand::ReturnBudgetSlice { req: Box::new(req) }
            }
            SliceRequest::ReportUnknownSpend(mut req) => {
                let slice_id = req.slice_id.as_ref().ok_or_else(|| {
                    ControlError::BadRequest(
                        "sliceId is required for Node unknown spend report".into(),
                    )
                })?;
                verify_owner(slice_id)?;
                if req.node_id.as_ref().is_some_and(|owner| owner != node_id) {
                    return Err(ControlError::Forbidden("invalid unknown spend Node".into()));
                }
                req.node_id = Some(node_id.clone());
                ControlCommand::ReportUnknownBudgetSpend { req: Box::new(req) }
            }
        };
        match self.propose(cmd).await? {
            CommandOutput::BudgetSliceLeased { lease, .. }
            | CommandOutput::BudgetSliceReconciled { lease, .. } => Ok((Box::new(lease), 0)),
            CommandOutput::UnknownBudgetSpendReported {
                slice_lease: Some(lease),
                ..
            } => Ok((Box::new(lease), 0)),
            CommandOutput::BudgetSliceReturned {
                lease,
                returned_micro_usd,
                ..
            } => Ok((Box::new(lease), returned_micro_usd)),
            _ => Err(ControlError::InvalidState(
                "unexpected quota slice response".into(),
            )),
        }
    }

    fn take_pending_turn(
        &self,
        node_id: &NodeId,
        request_id: &str,
    ) -> Option<PendingRpc<NodeToControlFrame>> {
        let mut pending = self.pending_turns.lock().unwrap_or_else(|e| e.into_inner());
        if &pending.get(request_id)?.node_id != node_id {
            return None;
        }
        pending.remove(request_id)
    }

    fn acknowledge_recovery(&self, node_id: &NodeId, recovery: karyon_schema::CapsuleDiskRecovery) {
        let nodes = self.nodes.read().unwrap_or_else(|e| e.into_inner());
        let Some(node) = nodes
            .get(node_id)
            .filter(|n| n.epoch == recovery.lease_epoch)
        else {
            return;
        };
        // The acknowledgment and result lookups must go to the same validated lease.
        let _ = node.tx.send(ControlToNodeFrame::CapsuleDiskReadyAck {
            recovery: recovery.clone(),
        });
        let mut turns = self
            .recoverable_turns
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for turn in turns.values_mut() {
            if &turn.waiter.node_id == node_id
                && turn.capsule_id == recovery.capsule_id
                && turn.epoch == recovery.capsule_epoch
                && turn.lease_epoch < recovery.lease_epoch
                && !turn.waiter.tx.is_closed()
            {
                turn.lease_epoch = recovery.lease_epoch;
                let _ = node.tx.send(ControlToNodeFrame::RecoverTurn {
                    request_id: turn.request_id.clone(),
                    capsule_id: turn.capsule_id.clone(),
                    epoch: turn.epoch,
                });
            }
        }
    }

    async fn handle_node_frame(
        &self,
        node_id: &NodeId,
        lease_epoch: Epoch,
        frame: NodeToControlFrame,
    ) {
        match frame {
            NodeToControlFrame::ParkApproval { approval } => {
                if let Err(error) = self
                    .park_node_approval(node_id, lease_epoch, *approval)
                    .await
                {
                    tracing::warn!(%node_id, %error, "Node approval was not parked");
                }
            }
            NodeToControlFrame::RequestCapsuleDiskRecovery { recovery } => {
                let result = self.resolve_frozen_workloads(node_id, &recovery).await;
                match result {
                    Ok(capsule_token) => {
                        let _ = self.send_to_node(
                            node_id,
                            ControlToNodeFrame::AuthorizeCapsuleDiskRecovery {
                                recovery,
                                capsule_token,
                            },
                        );
                    }
                    Err(error) => {
                        tracing::debug!(%node_id, %error, "workspace reauthorization withheld")
                    }
                }
            }
            NodeToControlFrame::CapsuleDiskReady { recovery } => {
                match self
                    .propose(ControlCommand::ConfirmWorkspaceRecovered {
                        node_id: node_id.clone(),
                        recovery: recovery.clone(),
                    })
                    .await
                {
                    Ok(CommandOutput::WorkspaceRecovered) => {
                        self.acknowledge_recovery(node_id, recovery);
                    }
                    Err(error) => {
                        tracing::debug!(%node_id, %error, "workspace recovery acknowledgement rejected")
                    }
                    Ok(_) => tracing::warn!(%node_id, "unexpected workspace confirmation result"),
                }
            }
            NodeToControlFrame::BudgetSlice {
                request_id,
                request,
            } => {
                let result = self
                    .apply_node_slice(node_id, request)
                    .await
                    .map_err(|e| e.to_string());
                let _ = self.send_to_node(
                    node_id,
                    ControlToNodeFrame::SliceDecision { request_id, result },
                );
            }
            NodeToControlFrame::RequestGenerationGc { generation_id } => {
                if let Ok(CommandOutput::GcAuthorized { permit }) = self
                    .propose(ControlCommand::AuthorizeGc {
                        generation_id,
                        node_id: node_id.clone(),
                        permit_id: uuid::Uuid::new_v4().to_string(),
                    })
                    .await
                {
                    let _ = self.send_to_node(node_id, ControlToNodeFrame::AuthorizeGc { permit });
                }
            }
            NodeToControlFrame::RegisterNode { .. } | NodeToControlFrame::Telemetry { .. } => {}
            NodeToControlFrame::AcquireResult { ref request_id, .. } => {
                if let Some(p) = self
                    .pending_acquires
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(request_id)
                {
                    let _ = p.tx.send(frame);
                }
            }
            NodeToControlFrame::TurnRecoverable {
                request_id,
                capsule_id,
                epoch,
            } => {
                // Move only an acknowledged, still-live waiter. Other operations keep
                // failing fast on disconnect. Both maps share the caller's deadline.
                let key = node_request_key(node_id, &request_id);
                let mut turns = self
                    .recoverable_turns
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let waiter = self
                    .peer_waiters
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&key)
                    .or_else(|| self.take_pending_turn(node_id, &request_id));
                if let Some(waiter) = waiter {
                    turns.insert(
                        key,
                        RecoverableTurn {
                            request_id,
                            capsule_id,
                            epoch,
                            lease_epoch,
                            waiter,
                        },
                    );
                }
            }
            NodeToControlFrame::TurnResult { ref request_id, .. } => {
                let mut turns = self
                    .recoverable_turns
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let key = node_request_key(node_id, request_id);
                if turns
                    .get(&key)
                    .is_some_and(|turn| turn.lease_epoch != lease_epoch)
                {
                    return;
                }
                let waiter = turns
                    .remove(&key)
                    .map(|turn| turn.waiter)
                    .or_else(|| self.take_pending_turn(node_id, request_id));
                if let Some(p) = waiter {
                    let _ = p.tx.send(frame);
                }
            }
            NodeToControlFrame::FileOpResult { ref request_id, .. } => {
                if let Some(p) = self
                    .pending_files
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(request_id)
                {
                    let _ = p.tx.send(frame);
                }
            }
            NodeToControlFrame::ReleaseResult { ref request_id, .. } => {
                if let Some(p) = self
                    .pending_releases
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(request_id)
                {
                    let _ = p.tx.send(frame);
                }
            }
            NodeToControlFrame::GovernanceCheckResult { ref request_id, .. } => {
                if let Some(p) = self
                    .pending_gov
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(request_id)
                {
                    let _ = p.tx.send(frame);
                }
            }
            NodeToControlFrame::GrantAck { ref request_id, .. } => {
                let mut waiters = self
                    .pending_grants
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if waiters
                    .get(request_id)
                    .is_some_and(|p| &p.node_id == node_id)
                    && let Some(waiter) = waiters.remove(request_id)
                {
                    let _ = waiter.tx.send(frame);
                }
            }
            NodeToControlFrame::ForkPrepared { receipt } => {
                let fk = receipt.fork_key.clone();
                match self
                    .propose(ControlCommand::CommitFork {
                        fork_key: fk.clone(),
                        receipt,
                    })
                    .await
                {
                    Ok(CommandOutput::ForkCommitted {
                        outcome,
                        child_record,
                        ..
                    }) => {
                        // Fault injection: drop decision after durable COMMITTED before delivery!
                        if self
                            .faults
                            .drop_decision_after_commit
                            .swap(false, Ordering::SeqCst)
                        {
                            self.resolve_fork_waiters(
                                &fk,
                                Err(ControlError::Transport(
                                    "injected disconnect after durable COMMIT before decision delivery"
                                        .into(),
                                )),
                            );
                            return;
                        }
                        let child_epoch = child_record
                            .as_ref()
                            .map(|c| c.epoch)
                            .unwrap_or_else(|| self.resolve_child_epoch(&fk, &outcome.child_id));
                        let child_token = self
                            .mint_capsule_token(
                                &outcome.child_id,
                                &fk.namespace,
                                &outcome.budget_pool_id,
                                child_epoch,
                            )
                            .ok();
                        let _ = self.send_to_node(
                            node_id,
                            ControlToNodeFrame::ForkDecision {
                                outcome,
                                child_token,
                                parent_token: None,
                            },
                        );
                    }
                    Ok(_) => {}
                    Err(err) => {
                        // Commit rejected (e.g., Release won or stale receipt) -> inform Node & waiters
                        if let Ok(Some(current)) = self.engine.query_fork_authoritative(&fk) {
                            let _ = self.send_to_node(
                                node_id,
                                ControlToNodeFrame::ForkDecision {
                                    outcome: current,
                                    child_token: None,
                                    parent_token: None,
                                },
                            );
                        }
                        self.resolve_fork_waiters(&fk, Err(err));
                    }
                }
            }
            NodeToControlFrame::ForkStageFailed {
                fork_key,
                parent_epoch,
                code,
                reason,
                parent_recovered,
                ..
            } => {
                let err = if code == 409 {
                    ControlError::CapsuleBusy(reason.clone())
                } else {
                    ControlError::ForkAborted(reason.clone())
                };
                if let Ok(CommandOutput::ForkAborted { next_head, .. }) = self
                    .propose(ControlCommand::AbortFork {
                        fork_key: fork_key.clone(),
                        parent_epoch,
                        reason,
                        parent_recovered,
                    })
                    .await
                {
                    self.dispatch_next_head(next_head);
                }
                self.resolve_fork_waiters(&fork_key, Err(err));
            }
            NodeToControlFrame::ForkReady {
                fork_key,
                parent_id,
                child_id,
                parent_epoch,
                timings_us,
            } => {
                match self
                    .propose(ControlCommand::MarkForkReady {
                        fork_key: fork_key.clone(),
                        parent_id,
                        child_id,
                        parent_epoch,
                        timings_us,
                    })
                    .await
                {
                    Ok(CommandOutput::ForkMarkedReady {
                        outcome, next_head, ..
                    }) => {
                        if let Some(t) = &outcome.node_timings_us {
                            self.metrics.fork_duration.observe_micros(t.total_node_us);
                        }
                        self.resolve_fork_waiters(&fork_key, Ok(outcome));
                        self.dispatch_next_head(next_head);
                    }
                    Ok(_) => {}
                    Err(err) => {
                        self.resolve_fork_waiters(&fork_key, Err(err));
                    }
                }
            }
            NodeToControlFrame::ForkActivationFailed {
                fork_key,
                parent_id,
                child_id,
                parent_epoch,
                reason,
            } => {
                match self
                    .propose(ControlCommand::MarkForkActivationFailed {
                        fork_key: fork_key.clone(),
                        parent_id,
                        child_id,
                        parent_epoch,
                        reason: reason.clone(),
                    })
                    .await
                {
                    Ok(CommandOutput::ForkActivationMarkedFailed { next_head, .. }) => {
                        self.resolve_fork_waiters(
                            &fork_key,
                            Err(ControlError::NodeExecutionFailed(format!(
                                "post-commit fork activation failed: {reason}"
                            ))),
                        );
                        self.dispatch_next_head(next_head);
                    }
                    Ok(_) => {}
                    Err(err) => {
                        self.resolve_fork_waiters(&fork_key, Err(err));
                    }
                }
            }
            NodeToControlFrame::QueryForkDecision { fork_key } => {
                if let Ok(Some(outcome)) = self.engine.query_fork_authoritative(&fork_key) {
                    let child_token = if outcome.status == ForkDecisionStatus::Committed {
                        let child_epoch = self.resolve_child_epoch(&fork_key, &outcome.child_id);
                        self.mint_capsule_token(
                            &outcome.child_id,
                            &fork_key.namespace,
                            &outcome.budget_pool_id,
                            child_epoch,
                        )
                        .ok()
                    } else {
                        None
                    };
                    let _ = self.send_to_node(
                        node_id,
                        ControlToNodeFrame::ForkDecision {
                            outcome,
                            child_token,
                            parent_token: None,
                        },
                    );
                }
            }
            NodeToControlFrame::GcCompleted { evidence } => {
                let confirmed = self.confirm_node_gc(node_id, &evidence).await;
                let mut pending = self.pending_gc.lock().unwrap_or_else(|e| e.into_inner());
                if let std::collections::hash_map::Entry::Occupied(entry) =
                    pending.entry(evidence.generation_id.clone())
                    && &entry.get().node_id == node_id
                {
                    let waiter = entry.remove();
                    if confirmed.is_ok() {
                        let _ = waiter.tx.send(evidence);
                    }
                }
            }
            NodeToControlFrame::ReserveBudget { request_id, req } => {
                let decision = match self.propose(ControlCommand::ReserveBudget { req }).await {
                    Ok(CommandOutput::BudgetReserved { reservation, .. }) => {
                        ControlToNodeFrame::BudgetDecision {
                            request_id,
                            ok: true,
                            decision_id: Some(reservation.operation_id.0),
                            error_code: None,
                            error: None,
                        }
                    }
                    Ok(_) => ControlToNodeFrame::BudgetDecision {
                        request_id,
                        ok: false,
                        decision_id: None,
                        error_code: Some("INTERNAL".into()),
                        error: Some("unexpected reserve output".into()),
                    },
                    Err(err) => {
                        let code = match &err {
                            ControlError::BudgetExceeded(_) => "BUDGET_EXCEEDED",
                            ControlError::Conflict(_) => "CONFLICT",
                            ControlError::StaleReceipt(_) | ControlError::Forbidden(_) => {
                                "STALE_EPOCH"
                            }
                            ControlError::NotFound(_) => "NOT_FOUND",
                            _ => "INTERNAL",
                        };
                        ControlToNodeFrame::BudgetDecision {
                            request_id,
                            ok: false,
                            decision_id: None,
                            error_code: Some(code.into()),
                            error: Some(err.to_string()),
                        }
                    }
                };
                let _ = self.send_to_node(node_id, decision);
            }
            NodeToControlFrame::SettleBudget { request_id, req } => {
                let decision = match self.propose(ControlCommand::SettleBudget { req }).await {
                    Ok(CommandOutput::BudgetSettled { reservation, .. }) => {
                        ControlToNodeFrame::BudgetDecision {
                            request_id,
                            ok: true,
                            decision_id: Some(reservation.operation_id.0),
                            error_code: None,
                            error: None,
                        }
                    }
                    Ok(_) => ControlToNodeFrame::BudgetDecision {
                        request_id,
                        ok: false,
                        decision_id: None,
                        error_code: Some("INTERNAL".into()),
                        error: Some("unexpected settle output".into()),
                    },
                    Err(err) => {
                        let code = match &err {
                            ControlError::Conflict(_) => "CONFLICT",
                            ControlError::NotFound(_) => "NOT_FOUND",
                            _ => "INTERNAL",
                        };
                        ControlToNodeFrame::BudgetDecision {
                            request_id,
                            ok: false,
                            decision_id: None,
                            error_code: Some(code.into()),
                            error: Some(err.to_string()),
                        }
                    }
                };
                let _ = self.send_to_node(node_id, decision);
            }
            NodeToControlFrame::EventsResult { ref request_id, .. } => {
                if let Some(p) = self
                    .pending_events
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(request_id)
                {
                    let _ = p.tx.send(frame);
                }
            }
            NodeToControlFrame::ExecResult { ref request_id, .. } => {
                if let Some(p) = self
                    .pending_execs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(request_id)
                {
                    let _ = p.tx.send(frame);
                }
            }
            NodeToControlFrame::JobStepResult { ref request_id, .. }
            | NodeToControlFrame::ArchiveResult { ref request_id, .. } => {
                if let Some(p) = self
                    .pending_archives
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(request_id)
                {
                    let _ = p.tx.send(frame);
                }
            }
            NodeToControlFrame::QueryForkManyDecision {
                fork_key,
                parent_id,
                parent_epoch,
                child_ids,
                child_epochs,
                receipt,
                disk_lease,
            } => {
                let _ = self
                    .recover_batch_decision(
                        node_id,
                        fork_key,
                        parent_id,
                        parent_epoch,
                        child_ids,
                        child_epochs,
                        receipt,
                        disk_lease,
                    )
                    .await;
            }
            NodeToControlFrame::ForkManyPrepared { ref receipt } => {
                self.deliver_batch_reply(
                    node_id,
                    format!("prep:{}", receipt.fork_key.canonical_key()),
                    frame,
                );
            }
            NodeToControlFrame::ForkManyStageFailed { ref fork_key, .. } => {
                self.deliver_batch_reply(
                    node_id,
                    format!("prep:{}", fork_key.canonical_key()),
                    frame,
                );
            }
            NodeToControlFrame::ForkManyActivationFailed { ref fork_key, .. } => {
                self.deliver_batch_reply(
                    node_id,
                    format!("ready:{}", fork_key.canonical_key()),
                    frame,
                );
            }
            NodeToControlFrame::ForkManyReady { ref fork_key, .. } => {
                let key = format!("ready:{}", fork_key.canonical_key());
                self.deliver_batch_reply(node_id, key, frame);
            }
            NodeToControlFrame::Pong { ref request_id, .. } => {
                if let Some(p) = self
                    .pending_pings
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(request_id)
                {
                    let _ = p.tx.send(frame);
                }
            }
            NodeToControlFrame::ReportAuditEvent { input } => {
                let _ = self
                    .propose(ControlCommand::RecordAuditEvent { input })
                    .await;
            }
        }
    }

    /// Sends an `AcquireCapsule` RPC while OpenRaft owns durable state mutations.
    pub async fn send_acquire_on_local_node(
        &self,
        node_id: &NodeId,
        capsule_id: CapsuleId,
        budget_pool_id: BudgetPoolId,
        epoch: Epoch,
        spec: CapsuleSpec,
        capsule_token: String,
    ) -> Result<(String, String, u64), ControlError> {
        let req_id = uuid::Uuid::new_v4().to_string();
        let (tx, rx) = oneshot::channel();
        {
            self.pending_acquires
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    req_id.clone(),
                    PendingRpc {
                        node_id: node_id.clone(),
                        tx,
                    },
                );
        }
        let _guard = MapCleanupGuard {
            map: self.pending_acquires.clone(),
            key: req_id.clone(),
        };
        self.send_to_node(
            node_id,
            ControlToNodeFrame::AcquireCapsule {
                request_id: req_id,
                capsule_id,
                budget_pool_id,
                epoch,
                spec: Box::new(spec),
                capsule_token,
            },
        )?;
        match self.await_rpc_with_timeout(rx, "acquire_capsule").await? {
            NodeToControlFrame::AcquireResult {
                ok: true,
                generation_id: Some(gen_id),
                family_baseline_id: Some(base_id),
                elapsed_us,
                ..
            } => Ok((gen_id, base_id, elapsed_us)),
            NodeToControlFrame::AcquireResult { error, .. } => Err(
                ControlError::NodeExecutionFailed(error.unwrap_or_else(|| "acquire failed".into())),
            ),
            _ => Err(ControlError::Transport("unexpected acquire reply".into())),
        }
    }

    pub fn mint_capsule_token_for_cluster(
        &self,
        capsule_id: &CapsuleId,
        namespace: &Namespace,
        budget_pool_id: &BudgetPoolId,
        epoch: Epoch,
    ) -> Result<String, ControlError> {
        self.mint_capsule_token(capsule_id, namespace, budget_pool_id, epoch)
    }

    /// Sends a lightweight Control Plane `Ping` RPC to `node_id` and returns round-trip latency in microseconds.
    pub async fn ping_node(&self, node_id: &NodeId) -> Result<u64, ControlError> {
        let req_id = uuid::Uuid::new_v4().to_string();
        let started = std::time::Instant::now();
        let (tx, rx) = oneshot::channel();
        {
            self.pending_pings
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    req_id.clone(),
                    PendingRpc {
                        node_id: node_id.clone(),
                        tx,
                    },
                );
        }
        let _guard = MapCleanupGuard {
            map: self.pending_pings.clone(),
            key: req_id.clone(),
        };
        self.send_to_node(
            node_id,
            ControlToNodeFrame::Ping {
                request_id: req_id,
                sent_at_us: 0,
            },
        )?;
        match self.await_rpc_with_timeout(rx, "ping_node").await? {
            NodeToControlFrame::Pong { .. } => Ok(started.elapsed().as_micros() as u64),
            _ => Err(ControlError::Transport("unexpected ping reply".into())),
        }
    }

    /// Native single-seal batch `fork_many(N)`: seals the quiescent parent generation ONCE on the
    /// hosting Node and atomically commits `N` independent child `Capsule`s sharing the parent's
    /// `BudgetPool`, idempotently keyed by `(Namespace, Idempotency-Key)` + parameter digest.
    pub async fn fork_many(
        &self,
        fork_key: ForkKey,
        params: ForkManyRequestParams,
    ) -> Result<ForkManyOutcome, ControlError> {
        self.fork_many_for_job(fork_key, params, None).await
    }

    pub(crate) async fn fork_many_for_job(
        &self,
        fork_key: ForkKey,
        params: ForkManyRequestParams,
        job: Option<(&str, u64)>,
    ) -> Result<ForkManyOutcome, ControlError> {
        params
            .validate_label()
            .map_err(|e| ControlError::BadRequest(e.into()))?;
        if params.count == 0 || params.count > 64 {
            return Err(ControlError::BadRequest(format!(
                "fork-many count must be in 1..=64, got {}",
                params.count
            )));
        }
        let params_digest = params.canonical_digest();

        // 1. Authoritative idempotent replay check FIRST (works even after parent release/restart!)
        if let Some(raft) = self.raft() {
            raft.sync_linearizable_read().await?;
        }
        let key = fork_key.canonical_key();
        if self
            .batch_calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.clone(), ())
            .is_some()
        {
            return Err(ControlError::Conflict(
                "ForkMany request is still in progress".into(),
            ));
        }
        let _call = MapCleanupGuard {
            map: self.batch_calls.clone(),
            key,
        };
        if let Some(existing) = self.engine.query_fork_many(&fork_key, &params_digest)? {
            return self.activate_batch(existing).await;
        }
        if self.engine.fork_many_was_aborted(&fork_key)? {
            return Err(ControlError::ForkAborted(
                "batch was aborted during recovery".into(),
            ));
        }

        let parent = self
            .engine
            .get_capsule(&params.parent_id)?
            .ok_or_else(|| ControlError::NotFound(format!("parent '{}'", params.parent_id.0)))?;
        if parent.namespace != fork_key.namespace {
            return Err(ControlError::Forbidden(format!(
                "parent '{}' belongs to namespace '{}', not '{}'",
                parent.capsule_id.0, parent.namespace.0, fork_key.namespace.0
            )));
        }
        self.ensure_capsule_admission(&parent)?;
        if parent.lifecycle != CapsuleLifecycle::Ready {
            return Err(ControlError::InvalidState(format!(
                "parent '{}' in lifecycle {:?} cannot accept fork-many",
                parent.capsule_id.0, parent.lifecycle
            )));
        }

        let mut child_ids = Vec::with_capacity(params.count as usize);
        let mut child_epochs = Vec::with_capacity(params.count as usize);
        let mut child_tokens = Vec::with_capacity(params.count as usize);
        for index in 0..params.count {
            // The same request must stage identical child IDs across gateway or leader restarts.
            let hash = Sha256::digest(serde_json::to_vec(&(
                "karyon.fork-many.v1",
                &fork_key,
                &params_digest,
                index,
            ))?);
            let cid = CapsuleId::new(format!("cap_{}", hex::encode(&hash[..16])));
            let cep = Epoch(1);
            let tok =
                self.mint_capsule_token(&cid, &parent.namespace, &parent.budget_pool_id, cep)?;
            child_ids.push(cid);
            child_epochs.push(cep);
            child_tokens.push(tok);
        }

        let prep_key = format!("prep:{}", fork_key.canonical_key());
        let (prep_tx, prep_rx) = oneshot::channel();
        {
            self.pending_fork_many
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    prep_key.clone(),
                    PendingRpc {
                        node_id: parent.node_id.clone(),
                        tx: prep_tx,
                    },
                );
        }
        let _prep_guard = MapCleanupGuard {
            map: self.pending_fork_many.clone(),
            key: prep_key,
        };

        self.send_to_node(
            &parent.node_id,
            ControlToNodeFrame::ExecuteForkMany {
                grant: ExecuteForkManyGrant {
                    fork_key: fork_key.clone(),
                    parent_id: parent.capsule_id.clone(),
                    child_ids: child_ids.clone(),
                    parent_generation: parent.generation,
                    parent_epoch: parent.epoch,
                    child_epochs: child_epochs.clone(),
                    budget_pool_id: parent.budget_pool_id.clone(),
                    timeout_ms: params.timeout_ms.max(100),
                    child_tokens: child_tokens.clone(),
                },
            },
        )?;

        let prep_reply = self
            .await_rpc_with_timeout(prep_rx, "fork_many_prepare")
            .await?;
        let receipt = match prep_reply {
            NodeToControlFrame::ForkManyPrepared { receipt }
                if receipt.fork_key == fork_key
                    && receipt.parent_id == parent.capsule_id
                    && receipt.parent_epoch == parent.epoch
                    && receipt.child_ids == child_ids =>
            {
                receipt
            }
            NodeToControlFrame::ForkManyStageFailed {
                code: 409, reason, ..
            } => return Err(ControlError::Conflict(reason)),
            NodeToControlFrame::ForkManyStageFailed { reason, .. } => {
                return Err(ControlError::ForkAborted(reason));
            }
            _ => {
                return Err(ControlError::Transport(
                    "unexpected fork_many prepare reply".into(),
                ));
            }
        };

        // 2. Durably commit parent + all N children atomically in ONE transaction!
        let recovery_receipt = receipt.clone();
        let commit = match job {
            Some((id, revision)) => ControlCommand::Job {
                mutation: Box::new(crate::job_store::JobMutation::CommitFork {
                    job_id: id.to_owned(),
                    revision,
                    key: fork_key.clone(),
                    digest: params_digest,
                    receipt,
                }),
            },
            None if params.label.is_some() => ControlCommand::CommitForkManyWithLabel {
                fork_key: fork_key.clone(),
                params_digest,
                receipt,
                branch_label: params.label,
            },
            None => ControlCommand::CommitForkMany {
                fork_key: fork_key.clone(),
                params_digest,
                receipt,
            },
        };
        let commit_out = match self.propose(commit).await {
            Ok(out) => out,
            Err(err) => {
                // Even an ambiguous commit result is resolved in Raft before instructing the Node.
                let _ = self
                    .recover_batch_decision(
                        &parent.node_id,
                        fork_key,
                        parent.capsule_id,
                        parent.epoch,
                        child_ids,
                        child_epochs,
                        recovery_receipt,
                        None,
                    )
                    .await;
                return Err(err);
            }
        };
        let outcome = match commit_out {
            CommandOutput::ForkManyCommitted { outcome, .. } => outcome,
            other => {
                return Err(ControlError::InvalidState(format!(
                    "unexpected CommitForkMany output: {other:?}"
                )));
            }
        };

        let outcome = self.activate_batch(outcome).await?;

        if self
            .faults
            .drop_first_client_ack
            .swap(false, Ordering::SeqCst)
        {
            return Err(ControlError::SimulatedAckDrop);
        }
        Ok(outcome)
    }

    pub async fn run_turn(
        &self,
        capsule_id: &CapsuleId,
        prompt: String,
        write_file: Option<(String, Vec<u8>)>,
    ) -> Result<TurnApiResponse, ControlError> {
        self.dispatch_turn(capsule_id, prompt, write_file, None, None)
            .await
    }

    pub(crate) async fn dispatch_turn(
        &self,
        capsule_id: &CapsuleId,
        prompt: String,
        write_file: Option<(String, Vec<u8>)>,
        service_delivery: Option<karyon_schema::ServiceDelivery>,
        timeout_ms: Option<u64>,
    ) -> Result<TurnApiResponse, ControlError> {
        let cap = self.capsule_for_operation_consistent(capsule_id).await?;
        let req_id = uuid::Uuid::new_v4().to_string();
        let (tx, rx) = oneshot::channel();
        {
            self.pending_turns
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    req_id.clone(),
                    PendingRpc {
                        node_id: cap.node_id.clone(),
                        tx,
                    },
                );
        }
        // Drop the source guard first so a concurrent TurnRecoverable cannot move
        // a cancelled request into the recovery map after its guard ran.
        let recovery_guard = MapCleanupGuard {
            map: self.recoverable_turns.clone(),
            key: node_request_key(&cap.node_id, &req_id),
        };
        let _guard = MapCleanupGuard {
            map: self.pending_turns.clone(),
            key: req_id.clone(),
        };
        let recover_result = service_delivery.is_none();
        let (route, timeout) = self.route_to_node(
            &cap.node_id,
            ControlToNodeFrame::RunTurn {
                request_id: req_id,
                capsule_id: capsule_id.clone(),
                prompt,
                write_file,
                recover_result,
                service_delivery,
            },
            timeout_ms,
        )?;
        // A disconnected shim may outlive the RPC deadline. For a relayed request
        // only the peer can see TurnRecoverable, so loss of its reply is ambiguous too.
        let reply = Self::await_rpc_for(rx, "run_turn", timeout).await.map_err(|err| {
            if recover_result
                && (matches!(route, NodeRoute::Relayed)
                    || self
                        .recoverable_turns
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .contains_key(&recovery_guard.key))
            {
                ControlError::TurnOutcomeUnknown
            } else {
                err
            }
        })?;
        match reply {
            NodeToControlFrame::TurnResult {
                error_code: Some(karyon_schema::TurnErrorCode::OutcomeUnknown),
                ..
            } => Err(ControlError::TurnOutcomeUnknown),
            NodeToControlFrame::TurnResult {
                ok: true,
                turn_seq,
                session_id,
                workspace_digest,
                output,
                ..
            } => Ok(TurnApiResponse {
                turn_seq,
                session_id,
                workspace_digest,
                output,
            }),
            NodeToControlFrame::TurnResult { error, .. } => Err(ControlError::NodeExecutionFailed(
                error.unwrap_or_else(|| "turn failed".into()),
            )),
            _ => Err(ControlError::Transport("unexpected turn reply".into())),
        }
    }

    pub async fn read_file(
        &self,
        capsule_id: &CapsuleId,
        rel_path: String,
    ) -> Result<Vec<u8>, ControlError> {
        let cap = self.capsule_for_operation_consistent(capsule_id).await?;
        let req_id = uuid::Uuid::new_v4().to_string();
        let (tx, rx) = oneshot::channel();
        {
            self.pending_files
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    req_id.clone(),
                    PendingRpc {
                        node_id: cap.node_id.clone(),
                        tx,
                    },
                );
        }
        let _guard = MapCleanupGuard {
            map: self.pending_files.clone(),
            key: req_id.clone(),
        };
        self.send_to_node(
            &cap.node_id,
            ControlToNodeFrame::ReadFile {
                request_id: req_id,
                capsule_id: capsule_id.clone(),
                rel_path,
            },
        )?;
        let reply = self.await_rpc_with_timeout(rx, "read_file").await?;
        match reply {
            NodeToControlFrame::FileOpResult {
                ok: true,
                contents: Some(bytes),
                ..
            } => Ok(bytes),
            NodeToControlFrame::FileOpResult { error, .. } => Err(
                ControlError::NodeExecutionFailed(error.unwrap_or_else(|| "read failed".into())),
            ),
            _ => Err(ControlError::Transport("unexpected file reply".into())),
        }
    }

    pub async fn write_file(
        &self,
        capsule_id: &CapsuleId,
        rel_path: String,
        contents: Vec<u8>,
    ) -> Result<(), ControlError> {
        let cap = self.capsule_for_operation_consistent(capsule_id).await?;
        let req_id = uuid::Uuid::new_v4().to_string();
        let (tx, rx) = oneshot::channel();
        {
            self.pending_files
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    req_id.clone(),
                    PendingRpc {
                        node_id: cap.node_id.clone(),
                        tx,
                    },
                );
        }
        let _guard = MapCleanupGuard {
            map: self.pending_files.clone(),
            key: req_id.clone(),
        };
        self.send_to_node(
            &cap.node_id,
            ControlToNodeFrame::WriteFile {
                request_id: req_id,
                capsule_id: capsule_id.clone(),
                rel_path,
                contents,
            },
        )?;
        let reply = self.await_rpc_with_timeout(rx, "write_file").await?;
        match reply {
            NodeToControlFrame::FileOpResult { ok: true, .. } => Ok(()),
            NodeToControlFrame::FileOpResult { error, .. } => Err(
                ControlError::NodeExecutionFailed(error.unwrap_or_else(|| "write failed".into())),
            ),
            _ => Err(ControlError::Transport("unexpected file reply".into())),
        }
    }

    pub async fn release_capsule(
        &self,
        capsule_id: &CapsuleId,
        namespace: &Namespace,
    ) -> Result<ReleaseApiResponse, ControlError> {
        let cap = self
            .consistent_capsule_lookup(|| self.capsule_record(capsule_id))
            .await?;

        let aborted_forks = match self
            .propose(ControlCommand::ReleaseCapsule {
                capsule_id: capsule_id.clone(),
                namespace: namespace.clone(),
            })
            .await?
        {
            CommandOutput::CapsuleReleased { aborted_forks, .. } => aborted_forks,
            _ => Vec::new(),
        };

        for fk in &aborted_forks {
            if let Ok(Some(aborted_outcome)) = self.engine.query_fork_authoritative(fk) {
                let _ = self.send_to_node(
                    &cap.node_id,
                    ControlToNodeFrame::ForkDecision {
                        outcome: aborted_outcome,
                        child_token: None,
                        parent_token: None,
                    },
                );
            }
            self.resolve_fork_waiters(
                fk,
                Err(ControlError::ForkAborted(
                    "parent released before commit".into(),
                )),
            );
        }

        let req_id = uuid::Uuid::new_v4().to_string();
        let (tx, rx) = oneshot::channel();
        {
            self.pending_releases
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    req_id.clone(),
                    PendingRpc {
                        node_id: cap.node_id.clone(),
                        tx,
                    },
                );
        }
        let _guard = MapCleanupGuard {
            map: self.pending_releases.clone(),
            key: req_id.clone(),
        };
        self.send_to_node(
            &cap.node_id,
            ControlToNodeFrame::ReleaseCapsule {
                request_id: req_id,
                capsule_id: capsule_id.clone(),
                epoch: cap.epoch,
            },
        )?;
        let reply = self.await_rpc_with_timeout(rx, "release_capsule").await?;
        match reply {
            NodeToControlFrame::ReleaseResult {
                ok: true,
                locally_unpinned_generations,
                elapsed_us,
                ..
            } => {
                self.metrics.release_duration.observe_micros(elapsed_us);
                Ok(ReleaseApiResponse {
                    capsule_id: capsule_id.clone(),
                    aborted_forks,
                    locally_unpinned_generations,
                    node_elapsed_us: elapsed_us,
                })
            }
            NodeToControlFrame::ReleaseResult { error, .. } => Err(
                ControlError::NodeExecutionFailed(error.unwrap_or_else(|| "release failed".into())),
            ),
            _ => Err(ControlError::Transport("unexpected release reply".into())),
        }
    }

    pub async fn probe_governance(
        &self,
        capsule_id: &CapsuleId,
        presented_token: String,
        required_grant_capability: Option<String>,
    ) -> Result<GovernanceProbeApiResponse, ControlError> {
        let cap = self
            .consistent_capsule_lookup(|| self.capsule_record(capsule_id))
            .await?;
        if matches!(
            cap.lifecycle,
            CapsuleLifecycle::Released | CapsuleLifecycle::Releasing
        ) {
            return Ok(GovernanceProbeApiResponse {
                broker_status: 403,
                hub_grant_allowed: false,
                budget_pool_id: None,
                detail: "Capsule released".into(),
            });
        }
        let req_id = uuid::Uuid::new_v4().to_string();
        let (tx, rx) = oneshot::channel();
        {
            self.pending_gov
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    req_id.clone(),
                    PendingRpc {
                        node_id: cap.node_id.clone(),
                        tx,
                    },
                );
        }
        let _guard = MapCleanupGuard {
            map: self.pending_gov.clone(),
            key: req_id.clone(),
        };
        self.send_to_node(
            &cap.node_id,
            ControlToNodeFrame::VerifyGovernance {
                request_id: req_id,
                capsule_id: capsule_id.clone(),
                presented_token,
                required_grant_capability,
            },
        )?;
        let reply = self.await_rpc_with_timeout(rx, "probe_governance").await?;
        match reply {
            NodeToControlFrame::GovernanceCheckResult {
                broker_status,
                hub_grant_allowed,
                budget_pool_id,
                detail,
                ..
            } => Ok(GovernanceProbeApiResponse {
                broker_status,
                hub_grant_allowed,
                budget_pool_id,
                detail,
            }),
            _ => Err(ControlError::Transport("unexpected gov reply".into())),
        }
    }

    async fn flush_grants(&self, node_id: &NodeId) {
        // The grant transaction has committed. A lost tunnel or ACK leaves the ordered
        // intent pending for this gateway's next pump or the next reconnect.
        let local = self
            .nodes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(node_id);
        let result = if local {
            self.replay_outbox(node_id, true).await
        } else if self.remote_gateway(node_id).is_some() {
            async {
                if let Some(raft) = &self.raft {
                    raft.sync_linearizable_read().await?;
                }
                self.deliver_pending_outbox(node_id, None, true).await
            }
            .await
        } else {
            return;
        };
        if let Err(error) = result {
            tracing::debug!(node = %node_id, %error, "grant delivery deferred");
        }
    }

    pub async fn issue_grant(&self, grant: CapabilityGrant) -> Result<(), ControlError> {
        let CommandOutput::GrantIssued { node_id, .. } =
            self.propose(ControlCommand::IssueGrant { grant }).await?
        else {
            return Err(ControlError::InvalidState("unexpected grant output".into()));
        };
        self.flush_grants(&node_id).await;
        Ok(())
    }

    pub async fn revoke_grant(
        &self,
        namespace: Namespace,
        capsule_id: CapsuleId,
        grant_id: String,
    ) -> Result<(), ControlError> {
        let CommandOutput::GrantRevoked { node_id, .. } = self
            .propose(ControlCommand::RevokeGrant {
                grant_id,
                namespace: Some(namespace),
                capsule_id: Some(capsule_id),
            })
            .await?
        else {
            return Err(ControlError::InvalidState(
                "unexpected revoke output".into(),
            ));
        };
        if let Some(node_id) = node_id {
            self.flush_grants(&node_id).await;
        }
        Ok(())
    }

    async fn park_node_approval(
        &self,
        node_id: &NodeId,
        lease_epoch: Epoch,
        request: ApprovalRequest,
    ) -> Result<(), ControlError> {
        if request.status != karyon_schema::ApprovalStatus::Pending
            || request.approval_id.is_empty()
        {
            return Err(ControlError::BadRequest("invalid pending approval".into()));
        }
        // A follower may still have the previous gateway's lease in its local projection.
        if let Some(raft) = &self.raft {
            raft.sync_linearizable_read().await?;
        }
        let capsule = self.verify_capsule_namespace(&request.capsule_id, &request.namespace)?;
        if capsule.node_id != *node_id || self.engine.get_node_epoch(node_id)? != lease_epoch {
            return Err(ControlError::Forbidden(
                "approval from a non-owning Node or stale lease".into(),
            ));
        }
        // Reconnecting Nodes replay pending requests with the original id. Never reopen
        // a decided request, or accept a collision as an update to its scope.
        match self
            .workloads()
            .get_approval(&request.approval_id, &request.namespace)
        {
            Ok(previous) => {
                let old = previous.request;
                if old.capsule_id == request.capsule_id
                    && old.capability_id == request.capability_id
                    && old.scope == request.scope
                {
                    return Ok(());
                }
                return Err(ControlError::Conflict("approval id already in use".into()));
            }
            Err(ControlError::NotFound(_)) => {}
            Err(error) => return Err(error),
        }
        match self
            .propose(ControlCommand::ParkApproval {
                approval_id: request.approval_id,
                capsule_id: request.capsule_id,
                namespace: request.namespace,
                capability_id: request.capability_id,
                scope: request.scope,
                job_id: None,
            })
            .await
        {
            // A concurrent retry or release can still win the race at apply time.
            Ok(CommandOutput::ApprovalParked { .. }) | Err(ControlError::Conflict(_)) => Ok(()),
            Err(error) => Err(error),
            _ => Err(ControlError::InvalidState(
                "unexpected park approval output".into(),
            )),
        }
    }

    pub async fn park_approval(
        &self,
        capsule_id: CapsuleId,
        namespace: Namespace,
        capability_id: String,
        scope: GrantScope,
        job_id: Option<String>,
    ) -> Result<ApprovalRequest, ControlError> {
        let CommandOutput::ApprovalParked { approval } = self
            .propose(ControlCommand::ParkApproval {
                approval_id: format!("apr_{}", uuid::Uuid::new_v4().simple()),
                capsule_id,
                namespace,
                capability_id,
                scope,
                job_id,
            })
            .await?
        else {
            return Err(ControlError::InvalidState(
                "unexpected park approval output".into(),
            ));
        };
        Ok(approval.request)
    }

    pub async fn approve_approval(
        &self,
        approval_id: String,
        namespace: Namespace,
        scope_override: Option<GrantScope>,
        expires_at_ms: Option<i64>,
    ) -> Result<(ParkedJobApproval, CapabilityGrant), ControlError> {
        let CommandOutput::ApprovalApproved {
            approval,
            grant,
            node_id,
            ..
        } = self
            .propose(ControlCommand::ApproveApproval {
                approval_id,
                namespace,
                grant_id: format!("grt_{}", uuid::Uuid::new_v4().simple()),
                scope_override,
                expires_at_ms,
            })
            .await?
        else {
            return Err(ControlError::InvalidState(
                "unexpected approve output".into(),
            ));
        };
        self.flush_grants(&node_id).await;
        Ok((*approval, *grant))
    }

    pub async fn deny_approval(
        &self,
        approval_id: String,
        namespace: Namespace,
    ) -> Result<ParkedJobApproval, ControlError> {
        let CommandOutput::ApprovalDenied { approval } = self
            .propose(ControlCommand::DenyApproval {
                approval_id,
                namespace,
            })
            .await?
        else {
            return Err(ControlError::InvalidState("unexpected deny output".into()));
        };
        Ok(*approval)
    }

    async fn confirm_node_gc(
        &self,
        node_id: &NodeId,
        evidence: &GcCompletionEvidence,
    ) -> Result<(), ControlError> {
        if &evidence.node_id != node_id {
            return Err(ControlError::StaleReceipt(
                "GC evidence belongs to a different Node".into(),
            ));
        }
        self.propose(ControlCommand::ConfirmGcDeletion {
            evidence: evidence.clone(),
        })
        .await?;
        Ok(())
    }

    pub async fn authorize_and_execute_gc(
        &self,
        generation_id: String,
        node_id: NodeId,
    ) -> Result<(GcPermit, GcCompletionEvidence), ControlError> {
        let permit_id = format!("gc_{}", uuid::Uuid::new_v4().simple());
        let permit = match self
            .propose(ControlCommand::AuthorizeGc {
                generation_id: generation_id.clone(),
                node_id: node_id.clone(),
                permit_id,
            })
            .await?
        {
            CommandOutput::GcAuthorized { permit } => permit,
            _ => return Err(ControlError::InvalidState("unexpected gc output".into())),
        };
        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self.pending_gc.lock().unwrap_or_else(|e| e.into_inner());
            let std::collections::hash_map::Entry::Vacant(entry) =
                pending.entry(generation_id.clone())
            else {
                return Err(ControlError::Conflict(
                    "GC already in progress for this generation".into(),
                ));
            };
            entry.insert(PendingRpc {
                node_id: node_id.clone(),
                tx,
            });
        }
        let _guard = MapCleanupGuard {
            map: self.pending_gc.clone(),
            key: generation_id,
        };
        self.send_to_node(
            &node_id,
            ControlToNodeFrame::AuthorizeGc {
                permit: permit.clone(),
            },
        )?;
        let evidence = self
            .await_rpc_with_timeout(rx, "authorize_and_execute_gc")
            .await?;
        Ok((permit, evidence))
    }

    /// Reads gap-aware events after `after_seq` from the target Capsule's `CapsuleShim` ring buffer.
    pub async fn read_events(
        &self,
        capsule_id: &CapsuleId,
        after_seq: u64,
    ) -> Result<Vec<KaryonEvent>, ControlError> {
        let cap = self
            .consistent_capsule_lookup(|| self.capsule_record(capsule_id))
            .await?;
        let req_id = uuid::Uuid::new_v4().to_string();
        let (tx, rx) = oneshot::channel();
        {
            self.pending_events
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    req_id.clone(),
                    PendingRpc {
                        node_id: cap.node_id.clone(),
                        tx,
                    },
                );
        }
        let _guard = MapCleanupGuard {
            map: self.pending_events.clone(),
            key: req_id.clone(),
        };
        self.send_to_node(
            &cap.node_id,
            ControlToNodeFrame::ReadEvents {
                request_id: req_id,
                capsule_id: capsule_id.clone(),
                after_seq,
            },
        )?;
        match self.await_rpc_with_timeout(rx, "read_events").await? {
            NodeToControlFrame::EventsResult {
                ok: true, events, ..
            } => Ok(events),
            NodeToControlFrame::EventsResult { error, .. } => {
                Err(ControlError::NodeExecutionFailed(
                    error.unwrap_or_else(|| "read_events failed".into()),
                ))
            }
            _ => Err(ControlError::Transport("unexpected events reply".into())),
        }
    }

    pub async fn exec_command(
        &self,
        capsule_id: &CapsuleId,
        command: Vec<String>,
    ) -> Result<ExecApiResponse, ControlError> {
        let cap = self.capsule_for_operation_consistent(capsule_id).await?;
        let req_id = uuid::Uuid::new_v4().to_string();
        let (tx, rx) = oneshot::channel();
        {
            self.pending_execs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    req_id.clone(),
                    PendingRpc {
                        node_id: cap.node_id.clone(),
                        tx,
                    },
                );
        }
        let _guard = MapCleanupGuard {
            map: self.pending_execs.clone(),
            key: req_id.clone(),
        };
        self.send_to_node(
            &cap.node_id,
            ControlToNodeFrame::ExecCommand {
                request_id: req_id,
                capsule_id: capsule_id.clone(),
                command,
            },
        )?;
        match self.await_rpc_with_timeout(rx, "exec_command").await? {
            NodeToControlFrame::ExecResult {
                ok: true,
                exit_code,
                stdout,
                stderr,
                ..
            } => Ok(ExecApiResponse {
                exit_code,
                stdout,
                stderr,
            }),
            NodeToControlFrame::ExecResult { error, .. } => Err(ControlError::NodeExecutionFailed(
                error.unwrap_or_else(|| "exec failed".into()),
            )),
            _ => Err(ControlError::Transport("unexpected exec reply".into())),
        }
    }

    pub(crate) async fn job_step(
        &self,
        job_id: &str,
        capsule_id: &CapsuleId,
        op: karyon_schema::workload::JobNodeOperation,
    ) -> Result<Vec<u8>, ControlError> {
        let record = self
            .engine
            .get_capsule(capsule_id)?
            .ok_or_else(|| ControlError::NotFound(capsule_id.0.clone()))?;
        if !matches!(op, karyon_schema::JobNodeOperation::ReleaseArtifacts) {
            self.ensure_capsule_admission(&record)?;
        }
        let request_id = uuid::Uuid::new_v4().to_string();
        let (tx, rx) = oneshot::channel();
        self.pending_archives
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                request_id.clone(),
                PendingRpc {
                    node_id: record.node_id.clone(),
                    tx,
                },
            );
        let _guard = MapCleanupGuard {
            map: self.pending_archives.clone(),
            key: request_id.clone(),
        };
        let (_, timeout) = self.route_to_node(
            &record.node_id,
            ControlToNodeFrame::JobStep {
                request_id,
                job_id: job_id.to_owned(),
                capsule_id: capsule_id.clone(),
                epoch: record.epoch,
                operation: op,
            },
            None,
        )?;
        match Self::await_rpc_for(rx, "AgentJob Node step", timeout).await? {
            NodeToControlFrame::JobStepResult { result, .. } => {
                result.map_err(ControlError::NodeExecutionFailed)
            }
            _ => Err(ControlError::Transport(
                "unexpected AgentJob Node reply".into(),
            )),
        }
    }

    pub async fn open_archive_export_stream(
        &self,
        capsule_id: &CapsuleId,
        traceparent: Option<String>,
    ) -> Result<BoxedArchiveStream, ControlError> {
        use crate::ws_pty::DataStreamRoute;

        let cap = self.capsule_for_operation_consistent(capsule_id).await?;
        match crate::ws_pty::resolve_data_stream_route_consistent(self, &cap.node_id).await {
            Ok(DataStreamRoute::Local) => {
                let stream = crate::ws_pty::open_local_export_archive_stream(
                    self,
                    cap.capsule_id,
                    cap.node_id,
                    traceparent,
                )
                .await?;
                Ok(Box::pin(stream))
            }
            Ok(DataStreamRoute::PeerServer { mesh_base_url }) => {
                let mut url = reqwest::Url::parse(&mesh_base_url)
                    .map_err(|err| ControlError::Transport(err.to_string()))?;
                url.path_segments_mut()
                    .map_err(|_| ControlError::Transport("invalid archive peer URL".into()))?
                    .pop_if_empty()
                    .extend(["internal", "v1", "capsules", &cap.capsule_id.0, "archive"]);
                let mut request = self
                    .refresh_workload_cas(false)?
                    .peer_streaming_request(reqwest::Method::GET, url.as_str())?;
                if let Some(traceparent) = traceparent {
                    request = request.header(karyon_schema::TRACEPARENT_HEADER, traceparent);
                }
                let response = request
                    .send()
                    .await
                    .map_err(|err| ControlError::NodeUnavailable(err.to_string()))?;
                let status = response.status();
                if !status.is_success() {
                    let message =
                        format!("archive peer returned {status} for capsule {capsule_id}");
                    return Err(match status {
                        reqwest::StatusCode::NOT_FOUND => ControlError::NotFound(message),
                        reqwest::StatusCode::CONFLICT => ControlError::Conflict(message),
                        reqwest::StatusCode::SERVICE_UNAVAILABLE => {
                            ControlError::NodeUnavailable(message)
                        }
                        _ => ControlError::NodeExecutionFailed(message),
                    });
                }
                Ok(Box::pin(
                    response
                        .bytes_stream()
                        .map(|chunk| chunk.map_err(std::io::Error::other)),
                ))
            }
            Err(ControlError::NodeUnavailable(_))
                if self.is_node_connected(&cap.node_id)
                    && self.data_plane(&cap.node_id).is_none()
                    && self.local_data_plane_opener().is_none() =>
            {
                let archive = self.export_legacy_archive(&cap).await?;
                Ok(Box::pin(futures::stream::iter([Ok(bytes::Bytes::from(
                    archive,
                ))])))
            }
            Err(err) => Err(err),
        }
    }

    pub async fn export_archive(&self, capsule_id: &CapsuleId) -> Result<Vec<u8>, ControlError> {
        let mut stream = self.open_archive_export_stream(capsule_id, None).await?;
        let mut archive = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            if chunk.len() > crate::MAX_SNAPSHOT_UPLOAD_BYTES - archive.len() {
                return Err(ControlError::BadRequest(
                    "archive exceeds the artifact limit".into(),
                ));
            }
            archive.extend_from_slice(&chunk);
        }
        Ok(archive)
    }

    async fn export_legacy_archive(&self, cap: &CapsuleRecord) -> Result<Vec<u8>, ControlError> {
        let req_id = uuid::Uuid::new_v4().to_string();
        let (tx, rx) = oneshot::channel();
        {
            self.pending_archives
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    req_id.clone(),
                    PendingRpc {
                        node_id: cap.node_id.clone(),
                        tx,
                    },
                );
        }
        let _guard = MapCleanupGuard {
            map: self.pending_archives.clone(),
            key: req_id.clone(),
        };
        self.send_to_node(
            &cap.node_id,
            ControlToNodeFrame::ExportArchive {
                request_id: req_id,
                capsule_id: cap.capsule_id.clone(),
            },
        )?;
        match self.await_rpc_with_timeout(rx, "export_archive").await? {
            NodeToControlFrame::ArchiveResult {
                ok: true, tar_gz, ..
            } if tar_gz.len() <= karyon_schema::MAX_CONTROL_FRAME_BYTES => Ok(tar_gz),
            NodeToControlFrame::ArchiveResult { error, .. } => Err(
                ControlError::NodeExecutionFailed(error.unwrap_or_else(|| "archive failed".into())),
            ),
            _ => Err(ControlError::Transport("unexpected archive reply".into())),
        }
    }
}

fn compute_spec_digest(spec: &CapsuleSpec) -> Result<String, ControlError> {
    let bytes = serde_json::to_vec(spec)?;
    let mut hasher = Sha256::new();
    hasher.update(b"karyon-acquire-spec-v1\0");
    hasher.update(&bytes);
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

fn ensure_capsule_lifecycle(record: &CapsuleRecord) -> Result<(), ControlError> {
    if matches!(
        record.lifecycle,
        CapsuleLifecycle::Released | CapsuleLifecycle::Releasing
    ) {
        return Err(ControlError::Conflict(format!(
            "Capsule {} has been released",
            record.capsule_id
        )));
    }
    if matches!(
        record.lifecycle,
        CapsuleLifecycle::Recovering | CapsuleLifecycle::Faulted | CapsuleLifecycle::Acquiring
    ) {
        return Err(ControlError::InvalidState(format!(
            "Capsule {} is {:?}",
            record.capsule_id, record.lifecycle
        )));
    }
    Ok(())
}

#[cfg(test)]
mod turn_timeout_tests {
    use super::*;
    use karyon_schema::JobNodeOperation;

    #[test]
    fn turn_wait_defaults_to_five_minutes_and_bounds_operator_and_request_values() {
        assert_eq!(turn_timeout_ms(None, None), 300_000);
        assert_eq!(turn_timeout_ms(None, Some("invalid")), 300_000);
        assert_eq!(turn_timeout_ms(None, Some("45000")), 45_000);
        assert_eq!(turn_timeout_ms(None, Some("0")), 1_000);
        assert_eq!(turn_timeout_ms(None, Some("600001")), 600_000);
        assert_eq!(turn_timeout_ms(Some(0), Some("45000")), 1_000);
        assert_eq!(turn_timeout_ms(Some(u64::MAX), None), 600_000);
    }

    #[test]
    fn effective_turn_timeout_preserves_short_rpcs_and_only_extends_long_operations() {
        let dir = tempfile::tempdir().unwrap();
        let engine = Arc::new(
            StateEngine::open(&dir.path().join("control"), Arc::new(karyon_schema::SystemClock))
                .unwrap(),
        );
        let short = Duration::from_millis(120);
        let signer = CapsuleTokenSigner::generate();
        let fast = ControlService::new_with_rpc_timeout(engine.clone(), signer.clone(), short);
        assert_eq!(fast.effective_turn_timeout(None), short);
        assert_eq!(fast.effective_turn_timeout(Some(90_000)), short);

        let ctl = ControlService::new(engine, signer);
        let requested = Some(90_000);
        let expected = Some(Duration::from_secs(90));
        assert_eq!(ctl.rpc_timeout, Duration::from_secs(30));
        let turn = ControlToNodeFrame::RunTurn {
            request_id: "req".into(),
            capsule_id: CapsuleId::new("cap"),
            prompt: "hello".into(),
            write_file: None,
            recover_result: true,
            service_delivery: None,
        };
        assert_eq!(ctl.turn_timeout_for_frame(&turn, requested), expected);
        let job_timeout = |operation| {
            let frame = ControlToNodeFrame::JobStep {
                request_id: "req".into(),
                job_id: "job".into(),
                capsule_id: CapsuleId::new("cap"),
                epoch: Epoch(1),
                operation,
            };
            ctl.turn_timeout_for_frame(&frame, requested)
        };
        assert_eq!(
            job_timeout(JobNodeOperation::RunCandidateTurn {
                index: 0,
                prompt: "hello".into(),
                driver: None,
                model: None,
                args: None,
            }),
            expected
        );
        assert_eq!(
            job_timeout(JobNodeOperation::RunIsolatedVerification {
                candidate_index: 0,
                verifier_id: CapsuleId::new("verifier"),
                spec: karyon_schema::AgentJobSpec {
                    verify_command: vec!["true".into()],
                    protected_test_paths: vec![],
                },
                baseline_digest: "digest".into(),
            }),
            expected
        );
        assert_eq!(job_timeout(JobNodeOperation::ReleaseArtifacts), None);
    }
}
