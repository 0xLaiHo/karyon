//! Embedded 3/5-node `OpenRaft` consensus engine running on a physically isolated Tokio runtime
//! (`karyon-raft`) with Group-Commit WAL batching and `zstd`-compressed SQLite state snapshots.

pub mod group_commit;
pub mod log_store;
pub mod network;
pub mod snapshot;
pub mod state_machine;
pub(crate) mod timing;

pub use group_commit::{GroupCommitCoordinator, GroupCommitStats};
pub use log_store::FileRaftLogStore;
pub use network::{NetworkFaultController, TcpRaftNetworkFactory};
pub(crate) use state_machine::SnapshotPosition;
pub use state_machine::SqliteRaftStateMachine;

use crate::ControlError;
use crate::command::{CommandOutput, ControlCommand};
use crate::store::StateEngine;
use karyon_schema::Clock;
use network::{LeaderReplicationSnapshot, map_client_write_error};
use openraft::error::{ClientWriteError, InitializeError, RaftError};
use openraft::{
    ChangeMembers, Config, Membership, Raft, RaftMetrics, SnapshotPolicy, StoredMembership,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::File;
use std::io::{self, Cursor};
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::{Instant, timeout_at};

pub type RaftNodeId = u64;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RaftPeerNode {
    pub rpc_addr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_id: Option<String>,
}

impl RaftPeerNode {
    pub fn new(rpc_addr: impl Into<String>) -> Self {
        Self {
            rpc_addr: rpc_addr.into(),
            cluster_id: None,
        }
    }

    pub fn with_cluster_id(mut self, cluster_id: impl Into<String>) -> Self {
        self.cluster_id = Some(cluster_id.into());
        self
    }
}

impl fmt::Display for RaftPeerNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.rpc_addr)
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ClusterMemberRole {
    Voter,
    Learner,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ClusterMemberInfo {
    pub raft_id: RaftNodeId,
    pub rpc_addr: String,
    pub role: ClusterMemberRole,
    pub is_leader: bool,
    pub is_self: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_log_index: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caught_up: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ClusterMembersStatus {
    pub cluster_id: String,
    pub cluster_name: String,
    pub self_raft_id: RaftNodeId,
    pub current_term: u64,
    pub leader_id: Option<RaftNodeId>,
    pub leader_rpc_addr: Option<String>,
    pub last_log_index: Option<u64>,
    pub last_applied_index: Option<u64>,
    pub membership_log_index: Option<u64>,
    pub voters: Vec<RaftNodeId>,
    pub learners: Vec<RaftNodeId>,
    pub members: Vec<ClusterMemberInfo>,
}

fn stamp_cluster_id(
    nodes: &mut BTreeMap<RaftNodeId, RaftPeerNode>,
) -> Result<String, ControlError> {
    let mut ids = nodes.values().filter_map(|peer| peer.cluster_id.as_deref());
    let cluster_id = match ids.next() {
        Some(id) if id.trim().is_empty() || ids.any(|other| other != id) => {
            return Err(ControlError::BadRequest(
                "initial Raft members must specify the same non-empty cluster ID".into(),
            ));
        }
        Some(id) => id.to_owned(),
        None => format!("cls_{}", uuid::Uuid::new_v4().simple()),
    };
    for peer in nodes.values_mut() {
        peer.cluster_id = Some(cluster_id.clone());
    }
    Ok(cluster_id)
}

fn membership_cluster_id<'a>(
    membership: &'a Membership<RaftNodeId, RaftPeerNode>,
    cluster_name: &'a str,
) -> &'a str {
    membership
        .nodes()
        .filter_map(|(_, peer)| peer.cluster_id.as_deref())
        .find(|id| !id.is_empty())
        .unwrap_or(cluster_name)
}

async fn add_learner_on_leader(
    raft: &Raft<KaryonRaftTypeConfig>,
    writer: &tokio::sync::Mutex<()>,
    node_id: RaftNodeId,
    peer: RaftPeerNode,
    require_learner: bool,
) -> Result<u64, ControlError> {
    let _writer = writer.lock().await;
    let cluster_name = raft.config().cluster_name.clone();
    let cluster_id = raft
        .with_raft_state(move |state| {
            membership_cluster_id(
                state.membership_state.effective().membership(),
                &cluster_name,
            )
            .to_owned()
        })
        .await
        .map_err(|err| ControlError::InvalidState(err.to_string()))?;
    if peer
        .cluster_id
        .as_deref()
        .is_some_and(|id| id != cluster_id)
    {
        return Err(ControlError::Conflict(format!(
            "Raft member {node_id} belongs to a different cluster"
        )));
    }
    let addr = peer.rpc_addr.clone();
    let response = raft
        .add_learner(node_id, peer.with_cluster_id(cluster_id), false)
        .await
        .map_err(map_client_write_error)?;
    // OpenRaft keeps an existing node's address in a concurrent add.
    if require_learner && let Some(membership) = &response.membership {
        if membership.voter_ids().any(|id| id == node_id) {
            return Err(ControlError::Conflict(format!(
                "Raft member {node_id} is already a voter"
            )));
        }
        if let Some(existing) = membership.get_node(&node_id) {
            check_member_addr(node_id, existing, Some(&addr))?;
        }
    }
    Ok(response.log_id.index)
}

async fn change_membership_on_leader(
    raft: &Raft<KaryonRaftTypeConfig>,
    writer: &tokio::sync::Mutex<()>,
    changes: ChangeMembers<u64, RaftPeerNode>,
    retain: bool,
) -> Result<openraft::raft::ClientWriteResponse<KaryonRaftTypeConfig>, ControlError> {
    // OpenRaft commits joint and uniform membership in two separate calls.
    let _writer = writer.lock().await;
    if let ChangeMembers::RemoveVoters(ids) = &changes {
        let ids = ids.clone();
        let removes_all = raft
            .with_raft_state(move |state| {
                state
                    .membership_state
                    .effective()
                    .membership()
                    .voter_ids()
                    .all(|id| ids.contains(&id))
            })
            .await
            .map_err(|err| ControlError::InvalidState(err.to_string()))?;
        if removes_all {
            return Err(ControlError::Conflict(
                "cannot remove the last remaining voter from the Raft cluster".into(),
            ));
        }
    }
    raft.change_membership(changes, retain)
        .await
        .map_err(map_client_write_error)
}

async fn promote_voter_on_leader(
    raft: &Raft<KaryonRaftTypeConfig>,
    writer: &tokio::sync::Mutex<()>,
    node_id: RaftNodeId,
    expected_addr: String,
) -> Result<u64, ControlError> {
    // A concurrent remove and re-add can bind this ID to a different endpoint
    // after the gateway's catch-up check. Validate and promote under one lock.
    let _writer = writer.lock().await;
    raft.with_raft_state(move |state| {
        let peer = state
            .membership_state
            .effective()
            .membership()
            .get_node(&node_id)
            .ok_or_else(|| {
                ControlError::NotFound(format!("Raft learner {node_id} no longer exists"))
            })?;
        check_member_addr(node_id, peer, Some(&expected_addr))
    })
    .await
    .map_err(|err| ControlError::InvalidState(err.to_string()))??;
    raft.change_membership(ChangeMembers::AddVoterIds(BTreeSet::from([node_id])), true)
        .await
        .map(|response| response.log_id.index)
        .map_err(map_client_write_error)
}

fn validate_replacement_ids(add_id: RaftNodeId, remove_id: RaftNodeId) -> Result<(), ControlError> {
    validate_member_id(add_id)?;
    validate_member_id(remove_id)?;
    if add_id == remove_id {
        return Err(ControlError::BadRequest(
            "raftId and replaceRaftId must be different".into(),
        ));
    }
    Ok(())
}

fn replacement_complete(
    membership: &Membership<RaftNodeId, RaftPeerNode>,
    add_id: RaftNodeId,
    remove_id: RaftNodeId,
) -> Result<bool, ControlError> {
    if membership.voter_ids().any(|id| id == remove_id) {
        return Ok(false);
    }
    if membership.get_node(&remove_id).is_some() {
        return Err(ControlError::Conflict(
            "replaceRaftId must refer to a voting member".into(),
        ));
    }
    if let [voters] = membership.get_joint_config().as_slice()
        && voters.contains(&add_id)
    {
        return Ok(true);
    }
    Err(ControlError::NotFound(format!(
        "Raft voter {remove_id} not found"
    )))
}

fn committed_membership_response(
    response: openraft::raft::ClientWriteResponse<KaryonRaftTypeConfig>,
) -> Result<StoredMembership<RaftNodeId, RaftPeerNode>, ControlError> {
    let membership = response.membership.ok_or_else(|| {
        ControlError::InvalidState("Raft membership write returned no committed membership".into())
    })?;
    Ok(StoredMembership::new(Some(response.log_id), membership))
}

async fn replace_voter_on_leader(
    raft: &Raft<KaryonRaftTypeConfig>,
    writer: &tokio::sync::Mutex<()>,
    add_id: RaftNodeId,
    expected_addr: String,
    remove_id: RaftNodeId,
) -> Result<StoredMembership<RaftNodeId, RaftPeerNode>, ControlError> {
    validate_replacement_ids(add_id, remove_id)?;
    let _writer = writer.lock().await;
    let current = raft
        .with_raft_state(|state| {
            let memberships = &state.membership_state;
            if memberships.effective().log_id() != memberships.committed().log_id() {
                return Err(ControlError::Conflict(
                    "Raft membership change in progress".into(),
                ));
            }
            Ok(memberships.committed().clone())
        })
        .await
        .map_err(|err| ControlError::InvalidState(err.to_string()))??;
    let membership = current.membership();
    let peer = membership
        .get_node(&add_id)
        .ok_or_else(|| ControlError::NotFound(format!("Raft member {add_id} no longer exists")))?;
    check_member_addr(add_id, peer, Some(&expected_addr))?;
    if replacement_complete(membership, add_id, remove_id)? {
        // A concurrent gateway may already have completed this exact swap.
        raft.ensure_linearizable()
            .await
            .map_err(|err| ControlError::NodeUnavailable(err.to_string()))?;
        return Ok(StoredMembership::new(*current.log_id(), membership.clone()));
    }
    let mut voters: BTreeSet<_> = membership.voter_ids().collect();
    voters.remove(&remove_id);
    voters.insert(add_id);
    let configs = membership.get_joint_config();
    if configs.len() > 1 && configs.last() != Some(&voters) {
        return Err(ControlError::Conflict(
            "another Raft voter transition is in progress".into(),
        ));
    }
    let retain = membership
        .learner_ids()
        .any(|id| id != add_id && id != remove_id);
    let mut response = raft
        .change_membership(ChangeMembers::ReplaceAllVoters(voters), retain)
        .await
        .map_err(map_client_write_error)?;
    // A replaced leader steps down after the uniform configuration commits.
    // While retained as a learner, it can discover its successor for cleanup.
    if retain && raft.metrics().borrow().id != remove_id {
        match raft
            .change_membership(removal_change(remove_id, false), true)
            .await
        {
            Ok(cleaned) => response = cleaned,
            // This leader committed the swap before an election intervened.
            Err(RaftError::APIError(ClientWriteError::ForwardToLeader(_))) => {}
            Err(err) => return Err(map_client_write_error(err)),
        }
    }
    committed_membership_response(response)
}

fn removal_change(node_id: RaftNodeId, voter: bool) -> ChangeMembers<u64, RaftPeerNode> {
    let ids = BTreeSet::from([node_id]);
    if voter {
        ChangeMembers::RemoveVoters(ids)
    } else {
        ChangeMembers::RemoveNodes(ids)
    }
}

fn validate_member_id(node_id: RaftNodeId) -> Result<(), ControlError> {
    if node_id == 0 {
        return Err(ControlError::BadRequest(
            "raftId must be greater than zero".into(),
        ));
    }
    Ok(())
}

fn validate_raft_rpc_addr(addr: &str) -> Result<String, ControlError> {
    let addr = addr.trim();
    let valid = addr
        .parse::<SocketAddr>()
        .is_ok_and(|socket| socket.port() != 0)
        || addr.rsplit_once(':').is_some_and(|(host, port)| {
            !host.is_empty()
                && host.len() <= 253
                && host.trim_end_matches('.').split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
                && !host.ends_with("..")
                && port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|p| p != 0)
        });
    if !valid {
        return Err(ControlError::BadRequest(format!(
            "invalid Raft RPC address {addr:?}; expected a host and non-zero port"
        )));
    }
    Ok(addr.to_owned())
}

fn check_member_addr(
    node_id: RaftNodeId,
    peer: &RaftPeerNode,
    addr: Option<&str>,
) -> Result<(), ControlError> {
    if addr.is_some_and(|addr| addr != peer.rpc_addr) {
        return Err(ControlError::Conflict(format!(
            "Raft member {node_id} already uses RPC address {}",
            peer.rpc_addr
        )));
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TimestampedCommand {
    pub command: ControlCommand,
    pub timestamp_ms: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RaftBatchRequest {
    pub commands: Vec<TimestampedCommand>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RaftBatchResponse {
    pub results: Vec<Result<CommandOutput, ControlError>>,
}

openraft::declare_raft_types!(
    pub KaryonRaftTypeConfig:
        D = RaftBatchRequest,
        R = RaftBatchResponse,
        Node = RaftPeerNode,
);

#[derive(Clone)]
pub struct RaftControlConfig {
    pub node_id: RaftNodeId,
    pub cluster_name: String,
    pub raft_listen_addr: SocketAddr,
    pub state_dir: PathBuf,
    pub raft_worker_threads: usize,
    pub group_commit_max_batch: usize,
    pub group_commit_linger_us: u64,
    pub heartbeat_interval_ms: u64,
    pub election_timeout_min_ms: u64,
    pub election_timeout_max_ms: u64,
    pub snapshot_logs_since_last: u64,
    /// Optional mutual-TLS identity protecting OpenRaft peer RPC (`K06`). Always enabled in
    /// production `karyon server` / `karyon up`.
    pub tls: Option<crate::RaftPeerTlsConfig>,
}

impl RaftControlConfig {
    pub fn single_node(state_dir: PathBuf, raft_listen_addr: SocketAddr) -> Self {
        Self {
            node_id: 1,
            cluster_name: "karyon-control".to_owned(),
            raft_listen_addr,
            state_dir,
            raft_worker_threads: 2,
            group_commit_max_batch: 128,
            group_commit_linger_us: 250,
            heartbeat_interval_ms: 120,
            // Allow five heartbeat intervals for transient stalls. OpenRaft adds
            // a lease to this randomized timeout for an established leader.
            election_timeout_min_ms: 600,
            election_timeout_max_ms: 960,
            snapshot_logs_since_last: 8_192,
            tls: None,
        }
    }

    pub fn with_tls(mut self, tls: crate::RaftPeerTlsConfig) -> Self {
        self.tls = Some(tls);
        self
    }
}

/// Embedded `OpenRaft` consensus controller owning its physically isolated `karyon-raft` Tokio
/// runtime so HTTP/SSE/Yamux business load can never starve Raft heartbeats.
pub struct RaftControlNode {
    #[cfg(test)]
    completion_pause: log_store::CompletionPause,
    #[cfg(test)]
    parallel: Arc<Mutex<Option<std::sync::mpsc::Receiver<()>>>>,
    node_id: RaftNodeId,
    cluster_name: String,
    bound_addr: SocketAddr,
    raft: Raft<KaryonRaftTypeConfig>,
    membership_writer: Arc<tokio::sync::Mutex<()>>,
    group_commit: GroupCommitCoordinator,
    gateway: network::GatewayStreams,
    applied: tokio::sync::watch::Receiver<SnapshotPosition>,
    engine: Arc<StateEngine>,
    faults: NetworkFaultController,
    tls: Option<crate::RaftPeerTlsConfig>,
    rpc_abort: Mutex<Option<tokio::task::AbortHandle>>,
    isolated_rt: Mutex<Option<tokio::runtime::Runtime>>,
}

fn snapshot_due(bytes: u64, since_publication: Option<Duration>) -> bool {
    const SOFT_LIMIT: u64 = 32 * 1024 * 1024;
    // A long build can leave another full WAL behind its own cutoff.
    // Give writes a break, unless retained bytes have doubled already.
    bytes >= SOFT_LIMIT
        && (bytes >= 2 * SOFT_LIMIT
            || since_publication.is_none_or(|age| age >= Duration::from_secs(8)))
}

#[test]
fn snapshot_cooldown_defers_only_the_soft_byte_trigger() {
    let limit = 32 * 1024 * 1024;
    assert!(!snapshot_due(limit - 1, None));
    assert!(snapshot_due(limit, None));
    assert!(!snapshot_due(limit, Some(Duration::from_secs(7))));
    assert!(snapshot_due(limit, Some(Duration::from_secs(8))));
    assert!(snapshot_due(2 * limit, Some(Duration::ZERO)));
}

// A paused follower wakes with an expired lease and queued ticks. Give incoming
// heartbeats a chance to renew it before allowing a disruptive higher vote.
// Sleep after each sample so a long scheduling gap counts only once. OpenRaft
// still checks its own randomized timeout, lease, log and voter eligibility.
async fn arm_elections(raft: Raft<KaryonRaftTypeConfig>, interval: Duration) {
    let mut previous = None;
    let mut missed = 0_u8;
    loop {
        let Ok((voters, contact)) = raft
            .with_raft_state(|s| {
                // No voters during bootstrap is not a singleton. Do not leave an
                // election armed for the first tick after a learner is promoted.
                let voters = if s.server_state.is_follower() || s.server_state.is_candidate() {
                    s.membership_state.effective().voter_ids().take(2).count()
                } else {
                    0
                };
                (voters, s.vote_last_modified())
            })
            .await
        else {
            return;
        };
        missed = if voters == 2 && contact == previous {
            missed.saturating_add(1)
        } else {
            0
        };
        previous = contact;
        raft.runtime_config().elect(voters == 1 || missed >= 6);
        tokio::time::sleep(interval).await;
    }
}

// Count limits alone make a small log of short requests as expensive as a full WAL.
// Sample outside the append lock. The published snapshot still controls every purge.
async fn snapshot_large_wal(raft: Raft<KaryonRaftTypeConfig>, store: FileRaftLogStore) {
    let metrics = raft.metrics();
    let mut previous = metrics.borrow().snapshot;
    let mut published = None;
    loop {
        tokio::time::sleep(Duration::from_millis(250)).await;
        {
            let state = metrics.borrow();
            if state.running_state.is_err() {
                return;
            }
            if state.snapshot != previous {
                previous = state.snapshot;
                published = Some(Instant::now());
            }
            let applied = state.last_applied.map_or(0, |id| id.index);
            let saved = state.snapshot.map_or(0, |id| id.index);
            if applied.saturating_sub(saved) < 50 {
                continue;
            }
        }
        if snapshot_due(store.wal_bytes(), published.map(|at| at.elapsed())) {
            if raft.trigger().snapshot().await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

// The projection is shared by every node ID under this root. Take the lock
// before opening SQLite or recovering segments, including on failed starts.
pub fn lock_state_dir(path: &std::path::Path) -> Result<Arc<File>, ControlError> {
    std::fs::create_dir_all(path)?;
    lock_open_state_dir(path, File::open(path)?)
}

fn lock_open_state_dir(path: &std::path::Path, dir: File) -> Result<Arc<File>, ControlError> {
    use std::os::unix::fs::MetadataExt;

    // SAFETY: dir owns a valid fd for the call. flock takes no ownership and
    // Linux releases the lock on the last close. File::try_lock needs Rust 1.89.
    if unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock {
            return Err(ControlError::Conflict(format!(
                "Raft state directory is already in use: {}",
                path.display()
            )));
        }
        return Err(err.into());
    }
    // Restore replaces an empty directory in one rename. A process that
    // opened the old inode before that rename must not use the new path.
    let opened = dir.metadata()?;
    let current = std::fs::metadata(path)?;
    if (opened.dev(), opened.ino()) != (current.dev(), current.ino()) {
        return Err(ControlError::Conflict(format!(
            "state directory changed while locking: {}",
            path.display()
        )));
    }
    Ok(Arc::new(dir))
}

#[test]
fn state_lock_rejects_descriptor_opened_before_restore_rename() {
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("state");
    let staged = root.path().join("staged");
    std::fs::create_dir(&target).unwrap();
    let stale = File::open(&target).unwrap();
    let _live = lock_state_dir(&staged).unwrap();
    std::fs::rename(staged, &target).unwrap();
    assert!(matches!(
        lock_open_state_dir(&target, stale),
        Err(ControlError::Conflict(_))
    ));
}

impl RaftControlNode {
    /// Starts an `OpenRaft` node on a dedicated isolated Tokio runtime (`karyon-raft`), binding
    /// its TCP peer RPC listener and launching the adaptive `GroupCommitCoordinator`.
    pub async fn start(
        cfg: RaftControlConfig,
        clock: Arc<dyn Clock>,
        faults: NetworkFaultController,
    ) -> Result<Arc<Self>, ControlError> {
        let state_dir_lock = lock_state_dir(&cfg.state_dir)?;
        timing::init();
        crate::store::incremental::reap_abandoned(&cfg.state_dir)?;
        let raft_dir = cfg.state_dir.join(format!("raft-node-{}", cfg.node_id));
        let wal_dir = raft_dir.join("wal");
        let snap_dir = raft_dir.join("snapshots");
        let db_path = cfg.state_dir.join("control.sqlite");

        let engine = Arc::new(StateEngine::open_raft_projection(
            &db_path,
            &snap_dir,
            clock.clone(),
        )?);
        let applied = engine.raft_position()?.last_applied;
        let lock = state_dir_lock.clone();
        let snapshots = snap_dir.clone();
        let log_store = tokio::task::spawn_blocking(move || {
            FileRaftLogStore::open_for_node(&wal_dir, applied, &snapshots, lock, cfg.node_id)
        })
        .await
        .map_err(io::Error::other)??;
        let state_machine = SqliteRaftStateMachine::open_with_lock(
            engine.clone(),
            &snap_dir,
            Some(state_dir_lock),
            Some(cfg.node_id),
        )?;

        let applied = state_machine.applied();
        let raft_cfg = Arc::new(
            Config {
                cluster_name: cfg.cluster_name.clone(),
                heartbeat_interval: cfg.heartbeat_interval_ms,
                enable_elect: false,
                // OpenRaft uses one heartbeat interval for an entire AppendEntries round trip.
                max_payload_entries: network::CATCHUP_ENTRIES as u64,
                snapshot_max_chunk_size: network::SNAPSHOT_CHUNK_BYTES as u64,
                install_snapshot_timeout: 10_000,
                election_timeout_min: cfg.election_timeout_min_ms,
                election_timeout_max: cfg.election_timeout_max_ms,
                snapshot_policy: SnapshotPolicy::LogsSinceLast(
                    cfg.snapshot_logs_since_last.max(50),
                ),
                replication_lag_threshold: cfg
                    .snapshot_logs_since_last
                    .saturating_mul(2)
                    .max(5_000),
                max_in_snapshot_log_to_keep: 100,
                ..Default::default()
            }
            .validate()
            .map_err(|e| ControlError::InvalidState(format!("invalid openraft config: {e}")))?,
        );

        // Physically isolate Raft heartbeats, WAL, and RPC onto its own dedicated Tokio runtime!
        let isolated_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(cfg.raft_worker_threads.max(1))
            .thread_name(format!("karyon-raft-{}", cfg.node_id))
            .enable_all()
            .build()
            .map_err(|e| ControlError::IoMsg(format!("build isolated raft runtime: {e}")))?;
        let rt_handle = isolated_rt.handle().clone();

        let network_factory =
            TcpRaftNetworkFactory::with_tls(cfg.node_id, faults.clone(), cfg.tls.clone());
        #[cfg(test)]
        let parallel = log_store.parallel.clone();
        #[cfg(test)]
        let completion_pause = log_store.completion_pause.clone();
        let listen_addr = cfg.raft_listen_addr;
        let node_id = cfg.node_id;
        let rpc_tls = cfg.tls.clone();
        let membership_writer = Arc::new(tokio::sync::Mutex::new(()));
        let rpc_membership_writer = membership_writer.clone();

        // Spawn Raft core + TCP/mTLS peer RPC server strictly inside the isolated `karyon-raft` runtime
        let (raft, bound_addr, group_commit, rpc_abort) = rt_handle
            .spawn(async move {
                let listener = tokio::net::TcpListener::bind(listen_addr)
                    .await
                    .map_err(|e| {
                        ControlError::IoMsg(format!("bind raft rpc {listen_addr}: {e}"))
                    })?;
                let actual_addr = listener.local_addr()?;

                let raft = Raft::new(
                    node_id,
                    raft_cfg,
                    network_factory,
                    log_store.clone(),
                    state_machine,
                )
                .await
                .map_err(|e| ControlError::InvalidState(format!("openraft start failed: {e}")))?;

                tokio::spawn(arm_elections(
                    raft.clone(),
                    Duration::from_millis(cfg.heartbeat_interval_ms),
                ));
                tokio::spawn(snapshot_large_wal(raft.clone(), log_store));
                let group_commit = GroupCommitCoordinator::spawn_on_handle(
                    &tokio::runtime::Handle::current(),
                    raft.clone(),
                    clock,
                    cfg.group_commit_max_batch,
                    cfg.group_commit_linger_us,
                );
                let rpc_task = tokio::spawn(network::serve_raft_rpc_with_writer(
                    listener,
                    raft.clone(),
                    rpc_tls,
                    rpc_membership_writer,
                    group_commit.clone(),
                ));
                Ok::<_, ControlError>((raft, actual_addr, group_commit, rpc_task.abort_handle()))
            })
            .await
            .map_err(|e| ControlError::InvalidState(format!("raft boot join error: {e}")))??;

        Ok(Arc::new(Self {
            node_id,
            cluster_name: cfg.cluster_name,
            bound_addr,
            #[cfg(test)]
            parallel,
            #[cfg(test)]
            completion_pause,
            raft,
            membership_writer,
            group_commit,
            gateway: network::GatewayStreams::default(),
            applied,
            engine,
            faults,
            tls: cfg.tls,
            rpc_abort: Mutex::new(Some(rpc_abort)),
            isolated_rt: Mutex::new(Some(isolated_rt)),
        }))
    }

    pub fn node_id(&self) -> RaftNodeId {
        self.node_id
    }

    pub fn cluster_name(&self) -> &str {
        &self.cluster_name
    }

    pub fn cluster_id(&self) -> String {
        membership_cluster_id(
            self.metrics().membership_config.membership(),
            self.cluster_name(),
        )
        .to_owned()
    }

    pub fn bound_addr(&self) -> SocketAddr {
        self.bound_addr
    }

    pub fn state_engine(&self) -> &Arc<StateEngine> {
        &self.engine
    }

    pub fn raft(&self) -> &Raft<KaryonRaftTypeConfig> {
        &self.raft
    }

    pub fn faults(&self) -> &NetworkFaultController {
        &self.faults
    }

    pub(crate) fn maintenance(&self) -> group_commit::Maintenance {
        self.group_commit.maintenance()
    }

    pub fn group_commit_stats(&self) -> GroupCommitStats {
        self.group_commit.stats()
    }

    pub fn metrics(&self) -> RaftMetrics<u64, RaftPeerNode> {
        self.raft.metrics().borrow().clone()
    }

    pub fn current_leader(&self) -> Option<RaftNodeId> {
        self.raft.metrics().borrow().current_leader
    }

    pub fn is_leader(&self) -> bool {
        self.current_leader() == Some(self.node_id)
    }

    /// Bootstraps a fresh single-node cluster (used by `karyon up` or initial seed node).
    pub async fn initialize_single_node(&self) -> Result<(), ControlError> {
        let mut nodes = BTreeMap::new();
        nodes.insert(self.node_id, RaftPeerNode::new(self.bound_addr.to_string()));
        self.initialize_cluster(nodes).await
    }

    /// Bootstraps a multi-node cluster membership map (idempotent if already initialized).
    pub async fn initialize_cluster(
        &self,
        mut nodes: BTreeMap<RaftNodeId, RaftPeerNode>,
    ) -> Result<(), ControlError> {
        stamp_cluster_id(&mut nodes)?;
        match self.raft.initialize(nodes).await {
            Ok(()) => Ok(()),
            Err(openraft::error::RaftError::APIError(
                openraft::error::InitializeError::NotAllowed(_),
            )) => Ok(()),
            Err(e) => Err(ControlError::InvalidState(format!(
                "raft initialize failed: {e}"
            ))),
        }
    }

    pub async fn is_initialized(&self) -> Result<bool, ControlError> {
        self.raft
            .is_initialized()
            .await
            .map_err(|e| ControlError::InvalidState(e.to_string()))
    }

    pub async fn bootstrap_cluster(
        &self,
        mut nodes: BTreeMap<RaftNodeId, RaftPeerNode>,
    ) -> Result<(), ControlError> {
        if !nodes.contains_key(&self.node_id) {
            return Err(ControlError::BadRequest(
                "initial Raft membership must include this node".into(),
            ));
        }
        if self.is_initialized().await? {
            return Err(ControlError::Conflict("refusing to bootstrap non-empty Raft state directory: cluster is already initialized".into()));
        }
        stamp_cluster_id(&mut nodes)?;
        self.raft.initialize(nodes).await.map_err(|err| match err {
            RaftError::APIError(InitializeError::NotAllowed(_)) => {
                ControlError::Conflict("refusing to bootstrap already-initialized Raft node".into())
            }
            other => ControlError::InvalidState(format!("raft initialize failed: {other}")),
        })
    }

    pub async fn add_learner(
        &self,
        node_id: RaftNodeId,
        peer: RaftPeerNode,
    ) -> Result<(), ControlError> {
        let _maintenance = self.maintenance();
        let index =
            add_learner_on_leader(&self.raft, &self.membership_writer, node_id, peer, false)
                .await?;
        self.wait_for_learner_caught_up(node_id, index, Duration::from_secs(15))
            .await?;
        Ok(())
    }

    pub async fn change_membership(
        &self,
        voters: BTreeSet<RaftNodeId>,
    ) -> Result<(), ControlError> {
        let _maintenance = self.maintenance();
        change_membership_on_leader(&self.raft, &self.membership_writer, voters.into(), false)
            .await?;
        Ok(())
    }

    /// Returns the remote endpoint, or None when this node is the leader.
    fn remote_leader(
        &self,
        metrics: &RaftMetrics<RaftNodeId, RaftPeerNode>,
    ) -> Result<Option<(RaftNodeId, String)>, ControlError> {
        let leader = metrics
            .current_leader
            .ok_or_else(|| ControlError::NodeUnavailable("Raft election in progress".into()))?;
        if leader == self.node_id {
            return Ok(None);
        }
        if self.faults.is_blocked(self.node_id, leader) {
            return Err(ControlError::NodeUnavailable(format!(
                "Raft leader {leader} unreachable from node {} (partitioned)",
                self.node_id
            )));
        }
        let peer = metrics
            .membership_config
            .membership()
            .get_node(&leader)
            .ok_or_else(|| {
                ControlError::NodeUnavailable("Raft leader endpoint unavailable".into())
            })?;
        Ok(Some((leader, peer.rpc_addr.clone())))
    }

    async fn leader_replication(&self) -> Result<LeaderReplicationSnapshot, ControlError> {
        let metrics = self.metrics();
        match self.remote_leader(&metrics)? {
            Some((leader, addr)) => tokio::time::timeout(
                Duration::from_secs(3),
                network::cluster_replication(&addr, leader, self.tls.as_ref()),
            )
            .await
            .map_err(|_| ControlError::RpcTimeout("Raft replication status timed out".into()))?,
            None => LeaderReplicationSnapshot::from_metrics(&metrics),
        }
    }

    fn members_status_from_metrics(
        &self,
        metrics: &RaftMetrics<RaftNodeId, RaftPeerNode>,
        snapshot: Option<&LeaderReplicationSnapshot>,
    ) -> ClusterMembersStatus {
        let membership = metrics.membership_config.membership();
        let voters: BTreeSet<_> = membership.voter_ids().collect();
        let leader_id = metrics
            .current_leader
            .filter(|id| membership.get_node(id).is_some());
        let snapshot = snapshot.filter(|snap| Some(snap.leader_id) == leader_id);
        let members = membership
            .nodes()
            .map(|(&id, peer)| {
                let is_leader = Some(id) == leader_id;
                let (matched_log_index, caught_up) = snapshot.map_or((None, None), |snap| {
                    if is_leader {
                        (snap.last_log_index, Some(true))
                    } else if let Some(&matched) = snap.replication.get(&id) {
                        (
                            matched,
                            Some(
                                matched
                                    .is_some_and(|index| index >= snap.last_log_index.unwrap_or(0)),
                            ),
                        )
                    } else {
                        (None, None)
                    }
                });
                ClusterMemberInfo {
                    raft_id: id,
                    rpc_addr: peer.rpc_addr.clone(),
                    role: if voters.contains(&id) {
                        ClusterMemberRole::Voter
                    } else {
                        ClusterMemberRole::Learner
                    },
                    is_leader,
                    is_self: id == self.node_id,
                    matched_log_index,
                    caught_up,
                }
            })
            .collect();
        ClusterMembersStatus {
            cluster_id: membership_cluster_id(membership, self.cluster_name()).to_owned(),
            cluster_name: self.cluster_name.clone(),
            self_raft_id: self.node_id,
            current_term: metrics.current_term,
            leader_id,
            leader_rpc_addr: leader_id
                .and_then(|id| membership.get_node(&id))
                .map(|peer| peer.rpc_addr.clone()),
            last_log_index: metrics.last_log_index,
            last_applied_index: metrics.last_applied.map(|log| log.index),
            membership_log_index: metrics.membership_config.log_id().map(|log| log.index),
            voters: voters.into_iter().collect(),
            learners: membership.learner_ids().collect(),
            members,
        }
    }

    async fn applied_membership_metrics(
        &self,
    ) -> Result<RaftMetrics<RaftNodeId, RaftPeerNode>, ControlError> {
        // The effective membership in metrics can also include an uncommitted log entry.
        self.raft
            .wait(Some(Duration::from_secs(5)))
            .metrics(
                |metrics| {
                    metrics.membership_config.log_id().map(|id| id.index)
                        <= metrics.last_applied.map(|id| id.index)
                },
                "wait for applied membership",
            )
            .await
            .map_err(|err| ControlError::NodeUnavailable(err.to_string()))
    }

    async fn committed_membership_metrics(
        &self,
    ) -> Result<RaftMetrics<RaftNodeId, RaftPeerNode>, ControlError> {
        self.sync_linearizable_read().await?;
        self.applied_membership_metrics().await
    }

    pub async fn cluster_members_status(&self) -> Result<ClusterMembersStatus, ControlError> {
        let metrics = self.committed_membership_metrics().await?;
        let snapshot = self.leader_replication().await.ok();
        Ok(self.members_status_from_metrics(&metrics, snapshot.as_ref()))
    }

    async fn status_after_membership_write(
        &self,
        wrote_locally: bool,
    ) -> Result<ClusterMembersStatus, ControlError> {
        if wrote_locally && self.is_leader() {
            let metrics = self.applied_membership_metrics().await?;
            if let Ok(replication) = LeaderReplicationSnapshot::from_metrics(&metrics) {
                return Ok(self.members_status_from_metrics(&metrics, Some(&replication)));
            }
        }
        self.cluster_members_status().await
    }

    pub async fn wait_for_learner_caught_up(
        &self,
        node_id: RaftNodeId,
        target_index: u64,
        timeout: Duration,
    ) -> Result<u64, ControlError> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.is_leader() {
                let matched = |metrics: &RaftMetrics<u64, RaftPeerNode>| {
                    if node_id == self.node_id {
                        metrics.last_log_index
                    } else {
                        metrics
                            .replication
                            .as_ref()?
                            .get(&node_id)?
                            .map(|id| id.index)
                    }
                };
                let remaining = deadline.saturating_duration_since(Instant::now());
                let Ok(metrics) = self
                    .raft
                    .wait(Some(remaining))
                    .metrics(
                        |metrics| {
                            metrics.current_leader != Some(self.node_id)
                                || matched(metrics).is_some_and(|index| index >= target_index)
                        },
                        "wait for learner replication or leadership change",
                    )
                    .await
                else {
                    break;
                };
                if metrics.current_leader == Some(self.node_id)
                    && let Some(index) = matched(&metrics)
                {
                    return Ok(index);
                }
                continue;
            }
            if let Ok(Ok(snapshot)) = timeout_at(deadline, self.leader_replication()).await {
                let matched = if snapshot.leader_id == node_id {
                    snapshot.last_log_index
                } else {
                    snapshot.replication.get(&node_id).copied().flatten()
                };
                if let Some(index) = matched.filter(|index| *index >= target_index) {
                    return Ok(index);
                }
            }
            tokio::time::sleep_until(deadline.min(Instant::now() + Duration::from_millis(20)))
                .await;
        }
        Err(ControlError::RpcTimeout(format!(
            "learner {node_id} did not catch up to log index {target_index} within {}ms",
            timeout.as_millis()
        )))
    }

    async fn wait_membership_write(
        &self,
        write: impl Future<Output = Result<u64, ControlError>>,
    ) -> Result<u64, ControlError> {
        let timeout = Duration::from_secs(10);
        tokio::time::timeout(timeout, async {
            let index = write.await?;
            self.raft
                .wait(Some(timeout))
                .applied_index_at_least(Some(index), "apply membership change")
                .await
                .map_err(|err| ControlError::RpcTimeout(err.to_string()))?;
            Ok(index)
        })
        .await
        .map_err(|_| ControlError::RpcTimeout("Raft membership write timed out".into()))?
    }

    pub async fn add_learner_from_gateway(
        &self,
        node_id: RaftNodeId,
        rpc_addr: String,
        wait_caught_up: bool,
        timeout: Duration,
    ) -> Result<ClusterMembersStatus, ControlError> {
        let _maintenance = self.maintenance();
        validate_member_id(node_id)?;
        let addr = validate_raft_rpc_addr(&rpc_addr)?;
        let metrics = self.committed_membership_metrics().await?;
        let membership = metrics.membership_config.membership();
        if membership.voter_ids().any(|id| id == node_id) {
            return Err(ControlError::Conflict(format!(
                "Raft member {node_id} is already a voter"
            )));
        }
        let mut wrote_locally = false;
        let target = if let Some(existing) = membership.get_node(&node_id) {
            check_member_addr(node_id, existing, Some(&addr))?;
            metrics.last_log_index.unwrap_or(0)
        } else {
            let peer = RaftPeerNode::new(addr)
                .with_cluster_id(membership_cluster_id(membership, self.cluster_name()));
            self.wait_membership_write(async {
                match self.remote_leader(&metrics)? {
                    Some((leader, addr)) => {
                        network::add_learner(&addr, leader, node_id, peer, self.tls.as_ref()).await
                    }
                    None => {
                        wrote_locally = true;
                        add_learner_on_leader(
                            &self.raft,
                            &self.membership_writer,
                            node_id,
                            peer,
                            true,
                        )
                        .await
                    }
                }
            })
            .await?
        };
        if wait_caught_up {
            self.wait_for_learner_caught_up(node_id, target, timeout)
                .await?;
        }
        self.status_after_membership_write(wrote_locally).await
    }

    async fn change_membership_from_gateway(
        &self,
        changes: ChangeMembers<u64, RaftPeerNode>,
        retain: bool,
    ) -> Result<bool, ControlError> {
        let remote = self.remote_leader(&self.metrics())?;
        let wrote_locally = remote.is_none();
        self.wait_membership_write(async {
            match remote {
                Some((leader, addr)) => {
                    network::change_membership(&addr, leader, changes, retain, self.tls.as_ref())
                        .await
                }
                None => change_membership_on_leader(
                    &self.raft,
                    &self.membership_writer,
                    changes,
                    retain,
                )
                .await
                .map(|response| response.log_id.index),
            }
        })
        .await?;
        Ok(wrote_locally)
    }

    async fn prepare_voter_from_gateway(
        &self,
        node_id: RaftNodeId,
        addr: Option<String>,
        metrics: &RaftMetrics<RaftNodeId, RaftPeerNode>,
        wait_caught_up: bool,
        timeout: Duration,
    ) -> Result<String, ControlError> {
        let membership = metrics.membership_config.membership();
        if let Some(existing) = membership.get_node(&node_id) {
            check_member_addr(node_id, existing, addr.as_deref())?;
            if wait_caught_up
                && membership
                    .get_joint_config()
                    .iter()
                    .any(|cfg| !cfg.contains(&node_id))
            {
                self.wait_for_learner_caught_up(
                    node_id,
                    metrics.last_log_index.unwrap_or(0),
                    timeout,
                )
                .await?;
            }
            return Ok(existing.rpc_addr.clone());
        }
        let addr = addr.ok_or_else(|| {
            ControlError::NotFound(format!(
                "Raft learner {node_id} not found; add it as a learner or supply rpcAddr first"
            ))
        })?;
        self.add_learner_from_gateway(node_id, addr.clone(), true, timeout)
            .await?;
        Ok(addr)
    }

    pub async fn promote_voter_from_gateway(
        &self,
        node_id: RaftNodeId,
        rpc_addr: Option<String>,
        wait_caught_up: bool,
        timeout: Duration,
    ) -> Result<ClusterMembersStatus, ControlError> {
        let _maintenance = self.maintenance();
        validate_member_id(node_id)?;
        let addr = rpc_addr
            .as_deref()
            .map(validate_raft_rpc_addr)
            .transpose()?;
        let metrics = self.committed_membership_metrics().await?;
        let membership = metrics.membership_config.membership();
        // A promotion interrupted in joint consensus still needs its uniform commit.
        if let Some(existing) = membership.get_node(&node_id)
            && membership
                .get_joint_config()
                .iter()
                .all(|config| config.contains(&node_id))
        {
            check_member_addr(node_id, existing, addr.as_deref())?;
            return self.cluster_members_status().await;
        }
        let expected_addr = self
            .prepare_voter_from_gateway(node_id, addr, &metrics, wait_caught_up, timeout)
            .await?;
        let remote = self.remote_leader(&self.metrics())?;
        let wrote_locally = remote.is_none();
        self.wait_membership_write(async {
            match remote {
                Some((leader, addr)) => {
                    network::promote_voter(&addr, leader, node_id, expected_addr, self.tls.as_ref())
                        .await
                }
                None => {
                    promote_voter_on_leader(
                        &self.raft,
                        &self.membership_writer,
                        node_id,
                        expected_addr,
                    )
                    .await
                }
            }
        })
        .await?;
        self.status_after_membership_write(wrote_locally).await
    }

    pub async fn replace_voter_from_gateway(
        &self,
        add_id: RaftNodeId,
        rpc_addr: Option<String>,
        remove_id: RaftNodeId,
        wait_caught_up: bool,
        timeout: Duration,
    ) -> Result<ClusterMembersStatus, ControlError> {
        let _maintenance = self.maintenance();
        validate_replacement_ids(add_id, remove_id)?;
        let addr = rpc_addr
            .as_deref()
            .map(validate_raft_rpc_addr)
            .transpose()?;
        let metrics = self.committed_membership_metrics().await?;
        let complete =
            replacement_complete(metrics.membership_config.membership(), add_id, remove_id)?;
        let expected_addr = self
            .prepare_voter_from_gateway(add_id, addr, &metrics, wait_caught_up, timeout)
            .await?;
        if complete {
            return self.cluster_members_status().await;
        }

        let remote = self.remote_leader(&self.metrics())?;
        let mut wrote_locally = remote.is_none();
        let write_leader = remote.as_ref().map_or(self.node_id, |(id, _)| *id);
        let write_timeout = Duration::from_secs(10);
        let mut committed = tokio::time::timeout(write_timeout, async {
            match remote {
                Some((leader, addr)) => {
                    network::replace_voter(
                        &addr,
                        leader,
                        add_id,
                        expected_addr,
                        remove_id,
                        self.tls.as_ref(),
                    )
                    .await
                }
                None => {
                    replace_voter_on_leader(
                        &self.raft,
                        &self.membership_writer,
                        add_id,
                        expected_addr,
                        remove_id,
                    )
                    .await
                }
            }
        })
        .await
        .map_err(|_| ControlError::RpcTimeout("Raft voter replacement timed out".into()))??;

        let needs_cleanup = committed.membership().get_node(&remove_id).is_some();
        if needs_cleanup || (write_leader == remove_id && self.node_id != remove_id) {
            self.wait_for_surviving_leader(write_leader).await?;
        }
        if needs_cleanup {
            // After a handoff the successor only removes the old node record.
            // OpenRaft rejects this change if the node has since become a voter.
            let remote = self.remote_leader(&self.metrics())?;
            wrote_locally = remote.is_none();
            committed = tokio::time::timeout(write_timeout, async {
                match remote {
                    Some((leader, addr)) => {
                        network::remove_gateway(&addr, leader, remove_id, false, self.tls.as_ref())
                            .await
                    }
                    None => change_membership_on_leader(
                        &self.raft,
                        &self.membership_writer,
                        removal_change(remove_id, false),
                        true,
                    )
                    .await
                    .and_then(committed_membership_response),
                }
            })
            .await
            .map_err(|_| {
                ControlError::RpcTimeout("Raft replaced member cleanup timed out".into())
            })??;
        }
        if self.node_id == remove_id {
            // A removed gateway may never apply the entry which removes it.
            let mut metrics = self.metrics();
            metrics.membership_config = Arc::new(committed);
            return Ok(self.members_status_from_metrics(&metrics, None));
        }
        self.raft
            .wait(Some(write_timeout))
            .applied_index_at_least(
                committed.log_id().map(|id| id.index),
                "apply voter replacement",
            )
            .await
            .map_err(|err| ControlError::RpcTimeout(err.to_string()))?;
        self.status_after_membership_write(wrote_locally).await
    }

    pub async fn remove_member_from_gateway(
        &self,
        node_id: RaftNodeId,
    ) -> Result<ClusterMembersStatus, ControlError> {
        let _maintenance = self.maintenance();
        validate_member_id(node_id)?;
        let metrics = self.committed_membership_metrics().await?;
        let membership = metrics.membership_config.membership();
        if membership.get_node(&node_id).is_none() {
            return Err(ControlError::NotFound(format!(
                "Raft member {node_id} not found"
            )));
        }
        let mut is_voter = membership.voter_ids().any(|id| id == node_id);
        if is_voter {
            if membership.voter_ids().count() <= 1 {
                return Err(ControlError::Conflict(
                    "cannot remove the last remaining voter from the Raft cluster".into(),
                ));
            }
            if membership.learner_ids().any(|id| id != node_id) {
                self.change_membership_from_gateway(removal_change(node_id, true), true)
                    .await?;
                is_voter = false;
                self.wait_for_surviving_leader(node_id).await?;
            }
        }
        if self.node_id == node_id
            && let Some((leader, addr)) = self.remote_leader(&self.metrics())?
        {
            // A removed follower stops receiving logs. Its final configuration must
            // come from the leader's committed write, even if its last_applied lags.
            let membership = tokio::time::timeout(
                Duration::from_secs(10),
                network::remove_gateway(&addr, leader, node_id, is_voter, self.tls.as_ref()),
            )
            .await
            .map_err(|_| ControlError::RpcTimeout("Raft self-removal timed out".into()))??;
            let mut metrics = self.metrics();
            metrics.membership_config = Arc::new(membership);
            return Ok(self.members_status_from_metrics(&metrics, None));
        }
        let wrote_locally = self
            .change_membership_from_gateway(removal_change(node_id, is_voter), !is_voter)
            .await?;
        if self.node_id == node_id {
            return Ok(self.members_status_from_metrics(&self.metrics(), None));
        }
        if metrics.current_leader == Some(node_id) {
            self.wait_for_surviving_leader(node_id).await?;
        }
        self.status_after_membership_write(wrote_locally).await
    }

    async fn wait_for_surviving_leader(&self, removed: RaftNodeId) -> Result<(), ControlError> {
        self.raft
            .wait(Some(Duration::from_secs(3)))
            .metrics(
                |metrics| {
                    metrics
                        .current_leader
                        .is_some_and(|leader| leader != removed)
                },
                "wait for surviving Raft leader",
            )
            .await
            .map_err(|e| ControlError::NodeUnavailable(e.to_string()))?;
        Ok(())
    }

    pub async fn trigger_snapshot(&self) -> Result<(), ControlError> {
        self.raft.trigger().snapshot().await.map_err(|e| {
            ControlError::InvalidState(format!("raft trigger snapshot failed: {e}"))
        })?;
        Ok(())
    }

    /// Waits until this node observes a live elected Leader (either itself or a peer).
    pub async fn wait_for_leader(&self, timeout: Duration) -> Option<RaftNodeId> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(lid) = self.current_leader() {
                return Some(lid);
            }
            if tokio::time::Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Proposes a deterministic `ControlCommand` through the `GroupCommitCoordinator` into
    /// `OpenRaft`, returning the exact replicated `CommandOutput`.
    pub async fn propose(&self, cmd: ControlCommand) -> Result<CommandOutput, ControlError> {
        self.group_commit.propose(cmd).await
    }

    /// A follower waits for the committed index to reach its state machine before
    /// returning, so callers may immediately resolve Capsule and Workload records.
    pub async fn propose_from_gateway(
        &self,
        command: ControlCommand,
    ) -> Result<CommandOutput, ControlError> {
        self.propose_from_gateway_with_transfer(command, None, None)
            .await
    }

    pub(crate) async fn propose_from_gateway_with_transfer(
        &self,
        command: ControlCommand,
        transfer: Option<tokio::sync::SemaphorePermit<'_>>,
        trace: Option<&crate::raft::timing::GatewayTrace>,
    ) -> Result<CommandOutput, ControlError> {
        let target = self.remote_leader(&self.raft.metrics().borrow())?;
        let Some((leader, addr)) = target else {
            let (index, out) = self.group_commit.submit(command, None).await?;
            if let Some(trace) = trace {
                trace.received(self.node_id, index, true);
            }
            return Ok(out);
        };
        let request = TimestampedCommand {
            command,
            timestamp_ms: self.engine.clock().now_ms(),
        };
        tokio::time::timeout(Duration::from_secs(10), async {
            let start = std::time::Instant::now();
            let (index, out) = self
                .gateway
                .forward(&addr, leader, request, self.tls.as_ref(), trace)
                .await?;
            // The leader has returned a committed receipt. Admit another transfer,
            // but keep this request pending until its exact index is applied here.
            drop(transfer);
            if let Some(trace) = trace {
                trace.received(leader, index, false);
            }
            let catchup = std::time::Instant::now();
            // The apply worker can finish while the Raft core is syncing a later
            // entry. Its position covers both applied batches and installed snapshots.
            let mut progress = self.applied.clone();
            let applied = progress.wait_for(|m| m.last_applied.is_some_and(|id| id.index >= index));
            tokio::time::timeout(Duration::from_secs(9), applied)
                .await
                .map_err(|_| {
                    ControlError::Transport(format!(
                        "timeout after 9s when waiting for forwarded commit {index}"
                    ))
                })?
                .map_err(|_| ControlError::Transport("raft is shutting down".into()))?;
            if let Some(trace) = trace {
                let _ = trace.applied_us.set(timing::micros());
            }
            timing::forwarded(index, leader, start, catchup);
            Ok(out)
        })
        .await
        .map_err(|_| ControlError::Transport("Raft leader forwarding timed out".into()))?
    }

    /// Ensures this replica's in-memory state machine has applied at least the cluster Leader's
    /// linearizable read index — preventing lagging or partitioned Followers from accepting
    /// revoked API keys (`K08`).
    pub async fn sync_linearizable_read(&self) -> Result<(), ControlError> {
        tokio::time::timeout(Duration::from_secs(5), async {
            let index = match self.remote_leader(&self.metrics())? {
                Some((leader, addr)) => Some(
                    self.gateway
                        .read_index(&addr, leader, self.tls.as_ref())
                        .await?,
                ),
                None => self
                    .raft
                    .ensure_linearizable()
                    .await
                    .map_err(|e| ControlError::NodeUnavailable(e.to_string()))?
                    .map(|log| log.index),
            };
            self.raft
                .wait(Some(Duration::from_secs(4)))
                .applied_index_at_least(index, "wait for linearizable read index")
                .await
                .map_err(|e| ControlError::NodeUnavailable(e.to_string()))?;
            self.engine.check_projection_health()
        })
        .await
        .map_err(|_| ControlError::NodeUnavailable("Raft linearizable read timed out".into()))?
    }

    /// Cleanly shuts down the Raft node, stops its TCP RPC listener, and shuts down its isolated
    /// `karyon-raft` runtime without blocking the caller's async runtime.
    pub async fn shutdown(&self) {
        if let Some(abort) = self
            .rpc_abort
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            abort.abort();
        }
        // A retained diagnostic handle may outlive this node. Close the
        // checkpoint connection while the state machine still owns the lock.
        self.engine.request_checkpoint_stop();
        let _ = self.raft.shutdown().await;
        let engine = self.engine.clone();
        let _ = tokio::task::spawn_blocking(move || engine.stop_checkpoint()).await;
        let rt = self
            .isolated_rt
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(rt) = rt {
            let _ = tokio::task::spawn_blocking(move || {
                rt.shutdown_timeout(Duration::from_secs(2));
            })
            .await;
        }
    }
}

impl Drop for RaftControlNode {
    fn drop(&mut self) {
        self.engine.request_checkpoint_stop();
        if let Some(abort) = self
            .rpc_abort
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            abort.abort();
        }
        if let Some(rt) = self
            .isolated_rt
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            rt.shutdown_background();
        }
    }
}

#[cfg(test)]
mod membership_tests {
    use super::*;

    #[test]
    fn cluster_id_stamping_preserves_existing_and_legacy_membership() {
        let legacy: RaftPeerNode =
            serde_json::from_str(r#"{"rpcAddr":"node1:5001"}"#).expect("legacy peer");
        assert_eq!(legacy.cluster_id, None);
        let mut nodes = BTreeMap::from([(1, legacy), (2, RaftPeerNode::new("node2:5002"))]);
        let generated = stamp_cluster_id(&mut nodes).expect("fresh cluster");
        assert!(generated.starts_with("cls_"));
        assert!(
            nodes
                .values()
                .all(|peer| peer.cluster_id.as_deref() == Some(generated.as_str()))
        );
        nodes.insert(3, RaftPeerNode::new("node3:5003"));
        assert_eq!(
            stamp_cluster_id(&mut nodes).expect("same cluster"),
            generated
        );
        assert_eq!(nodes[&3].cluster_id.as_ref(), Some(&generated));
        nodes.insert(
            4,
            RaftPeerNode::new("node4:5004").with_cluster_id("unrelated"),
        );
        let original = nodes.clone();
        assert!(matches!(
            stamp_cluster_id(&mut nodes),
            Err(ControlError::BadRequest(_))
        ));
        assert_eq!(nodes, original);
    }

    #[test]
    fn rpc_addr_requires_a_host_and_nonzero_port() {
        for addr in [
            "127.0.0.1:1",
            "[2001:db8::1]:65535",
            "raft-2.example.test:7789",
        ] {
            assert_eq!(
                validate_raft_rpc_addr(&format!(" {addr} ")).expect("valid address"),
                addr
            );
        }
        for addr in [
            "",
            ":42",
            "node:0",
            "node:65536",
            "node",
            "http://node:42",
            "node:42/path",
            "two hosts:42",
            "2001:db8::1:42",
            "[invalid]:42",
        ] {
            assert!(
                matches!(
                    validate_raft_rpc_addr(addr),
                    Err(ControlError::BadRequest(_))
                ),
                "{addr}"
            );
        }
    }
}
