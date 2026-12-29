mod export_io;

use crate::raft::snapshot::{
    SnapshotDiskStore, StagedFile, StagedImage, run_snapshot_work, sync_staged,
};
pub use crate::store::{BackupJobWinnerRef, BackupTableCounts, BackupWorkspaceSnapshotRef};
use crate::{
    CasBlobLocation, CommandOutput, ControlCommand, ControlError, ControlService, RaftPeerNode,
    StateEngine,
};
use karyon_schema::{CapsuleId, CapsuleLifecycle, Epoch, NODE_LEASE_TTL_MS, Namespace, NodeId};
use openraft::{LogId, SnapshotMeta, StoredMembership};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const BACKUP_CUTPOINT_FORMAT_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupCutpointDownloadFormat {
    Manifest,
    Zstd,
    Sqlite,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BackupCutpointDownloadPaths {
    pub manifest: String,
    pub sqlite: String,
    pub zstd: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BackupCutpointManifest {
    pub cutpoint_id: String,
    pub format_version: u32,
    pub software_version: String,
    pub sqlite_version: String,
    pub created_at_ms: i64,
    pub cluster_id: String,
    pub cluster_name: String,
    pub server_raft_id: Option<u64>,
    pub last_applied: Option<LogId<u64>>,
    pub last_membership: StoredMembership<u64, RaftPeerNode>,
    pub projection_sha256: String,
    pub projection_bytes: u64,
    pub snapshot_zst_sha256: String,
    pub snapshot_zst_bytes: u64,
    pub snapshot_id: String,
    pub snapshot_dir: String,
    pub projection_path: String,
    pub download_paths: BackupCutpointDownloadPaths,
    pub table_counts: BackupTableCounts,
    pub cas_blob_locations: Vec<CasBlobLocation>,
    pub workspace_snapshots: Vec<BackupWorkspaceSnapshotRef>,
    pub job_winners: Vec<BackupJobWinnerRef>,
    pub referenced_cas_digests: Vec<String>,
}

pub fn validate_backup_cutpoint_id(id: &str) -> Result<(), ControlError> {
    if id.strip_prefix("bcp_").is_some_and(|suffix| {
        suffix.len() == 32
            && suffix
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    }) {
        Ok(())
    } else {
        Err(ControlError::BadRequest(
            "invalid backup cutpoint ID".into(),
        ))
    }
}

fn cutpoint_root(engine: &StateEngine) -> PathBuf {
    engine
        .durability_info()
        .db_path
        .parent()
        .unwrap_or(Path::new("."))
        .join("backup-cutpoints")
}

fn publish_cutpoint(
    engine: &StateEngine,
    cluster_name: String,
    fallback_cluster_id: String,
    server_raft_id: Option<u64>,
    progress: Option<export_io::Progress>,
) -> Result<BackupCutpointManifest, ControlError> {
    #[cfg(target_os = "linux")]
    {
        // Production runs this on a dedicated, short-lived snapshot thread.
        // Its sync workers inherit BATCH, so a burst of writeback completions
        // does not earn wake-up priority over Raft. Keep fair scheduling
        // under sustained load. A denied scheduling hint is harmless.
        // SAFETY: pid 0 selects only this thread, and the parameter lives
        // through the call. SCHED_BATCH requires static priority zero.
        let param = libc::sched_param { sched_priority: 0 };
        unsafe { libc::sched_setscheduler(0, libc::SCHED_BATCH, &param) };
    }
    let cutpoint_id = format!("bcp_{}", uuid::Uuid::new_v4().simple());
    let root = cutpoint_root(engine);
    #[cfg(unix)]
    let root_existed = root.is_dir();
    fs::create_dir_all(&root)?;
    #[cfg(unix)]
    if !root_existed {
        fs::File::open(
            root.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?
        .sync_all()?;
    }
    let staging = tempfile::Builder::new()
        .prefix(&format!(".staging-{cutpoint_id}-"))
        .tempdir_in(&root)?;
    let mut io = export_io::ExportIo::new(&root, &engine.durability_info().db_path, progress);
    let mut stream = StagedImage::new(staging.path())?;
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let scratch = builder.tempdir_in(staging.path())?;
    let exported =
        engine.export_backup_cutpoint_projection(scratch.path(), io.writer(&mut stream))?;
    scratch.close()?;
    let cluster_id = exported
        .position
        .cluster_id()
        .map(str::to_owned)
        .unwrap_or(fallback_cluster_id);
    let meta = exported.position.into_snapshot_meta(cutpoint_id.clone());

    let snapshot_zst_sha256 = hex::encode(stream.sha256());
    let snapshot_zst_bytes = stream.len();
    let (image_path, image, index) = SnapshotDiskStore::stage_cutpoint(&staging, &meta, stream)?;
    let final_dir = root.join(&cutpoint_id);
    let snapshot_dir = final_dir.join("snapshot");
    let filename = image_path.file_name().ok_or_else(|| {
        ControlError::InvalidState("snapshot store returned an empty generation path".into())
    })?;
    let download_path = format!("/v1/cluster/backup-cutpoints/{cutpoint_id}");
    let manifest = BackupCutpointManifest {
        cutpoint_id,
        format_version: BACKUP_CUTPOINT_FORMAT_VERSION,
        software_version: env!("CARGO_PKG_VERSION").into(),
        sqlite_version: exported.sqlite_version,
        created_at_ms: engine.clock().now_ms(),
        cluster_id,
        cluster_name,
        server_raft_id,
        last_applied: meta.last_log_id,
        last_membership: meta.last_membership,
        projection_sha256: exported.projection_sha256,
        projection_bytes: exported.projection_bytes,
        snapshot_zst_sha256,
        snapshot_zst_bytes,
        snapshot_id: meta.snapshot_id,
        snapshot_dir: snapshot_dir.display().to_string(),
        projection_path: snapshot_dir.join(filename).display().to_string(),
        download_paths: BackupCutpointDownloadPaths {
            sqlite: format!("{download_path}?download=sqlite"),
            zstd: format!("{download_path}?download=zstd"),
            manifest: download_path,
        },
        table_counts: exported.table_counts,
        cas_blob_locations: exported.cas_blob_locations,
        workspace_snapshots: exported.workspace_snapshots,
        job_winners: exported.job_winners,
        referenced_cas_digests: exported.referenced_cas_digests,
    };
    let mut file = StagedFile::new(staging.path())?;
    {
        let mut writer = BufWriter::with_capacity(64 * 1024, io.writer(&mut file));
        serde_json::to_writer(&mut writer, &manifest)?;
        writer.flush()?;
    }
    let manifest_file = file.persist(&staging.path().join("manifest.json"))?;
    sync_staged(
        &image,
        &[
            &index,
            &manifest_file,
            #[cfg(unix)]
            &fs::File::open(staging.path().join("snapshot"))?,
            #[cfg(unix)]
            &fs::File::open(staging.path())?,
        ],
    )?;
    // Keep the TempDir guard until rename succeeds so it also cleans up failed exports.
    fs::rename(staging.path(), final_dir)?;
    let _ = staging.keep();
    #[cfg(unix)]
    fs::File::open(root)?.sync_all()?;
    Ok(manifest)
}

struct VerifiedCutpoint {
    manifest: BackupCutpointManifest,
    meta: SnapshotMeta<u64, RaftPeerNode>,
    zstd: Vec<u8>,
}

impl VerifiedCutpoint {
    fn decode_sqlite(&self, mut dest: impl Write) -> Result<(), ControlError> {
        let mut decoder = zstd::stream::read::Decoder::new(self.zstd.as_slice())?;
        let mut hash = Sha256::new();
        let mut bytes = 0;
        let mut buf = vec![0; 64 * 1024];
        loop {
            let n = decoder.read(&mut buf)?;
            if n == 0 {
                break;
            }
            bytes += n as u64;
            if bytes > self.manifest.projection_bytes {
                return Err(ControlError::InvalidState(
                    "cutpoint SQLite image exceeds manifest size".into(),
                ));
            }
            hash.update(&buf[..n]);
            dest.write_all(&buf[..n])?;
        }
        if bytes != self.manifest.projection_bytes
            || hex::encode(hash.finalize()) != self.manifest.projection_sha256
        {
            return Err(ControlError::InvalidState(
                "cutpoint SQLite image size or SHA-256 mismatch".into(),
            ));
        }
        Ok(())
    }
}

fn cutpoint_read_error(err: io::Error) -> ControlError {
    match err.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::InvalidData => {
            ControlError::InvalidState(format!("invalid cutpoint artifact: {err}"))
        }
        _ => err.into(),
    }
}

fn load_verified_cutpoint(
    dir: &Path,
    expected_id: Option<&str>,
    manifest_sha256: Option<&str>,
) -> Result<VerifiedCutpoint, ControlError> {
    if !dir.try_exists()? {
        return Err(ControlError::NotFound(
            "backup cutpoint does not exist".into(),
        ));
    }
    let encoded = fs::read(dir.join("manifest.json")).map_err(cutpoint_read_error)?;
    if manifest_sha256.is_some_and(|pin| hex::encode(Sha256::digest(&encoded)) != pin) {
        return Err(ControlError::InvalidState(
            "cutpoint manifest digest mismatch".into(),
        ));
    }
    let manifest: BackupCutpointManifest = serde_json::from_slice(&encoded)
        .map_err(|err| ControlError::InvalidState(format!("invalid cutpoint manifest: {err}")))?;
    if validate_backup_cutpoint_id(&manifest.cutpoint_id).is_err()
        || expected_id.is_some_and(|id| id != manifest.cutpoint_id)
        || manifest.format_version != BACKUP_CUTPOINT_FORMAT_VERSION
    {
        return Err(ControlError::InvalidState(
            "cutpoint manifest ID or format version mismatch".into(),
        ));
    }
    // Resolve the generation locally so a copied backup can be restored on another host.
    let snapshot_dir = dir.join("snapshot");
    if !snapshot_dir.is_dir() {
        return Err(ControlError::InvalidState(
            "missing cutpoint snapshot directory".into(),
        ));
    }
    let (meta, zstd) = SnapshotDiskStore::open(&snapshot_dir)?
        .load_current()
        .map_err(cutpoint_read_error)?
        .ok_or_else(|| ControlError::InvalidState("missing cutpoint snapshot generation".into()))?;
    if meta.snapshot_id != manifest.snapshot_id
        || meta.last_log_id != manifest.last_applied
        || meta.last_membership != manifest.last_membership
        || zstd.len() as u64 != manifest.snapshot_zst_bytes
        || hex::encode(Sha256::digest(&zstd)) != manifest.snapshot_zst_sha256
    {
        return Err(ControlError::InvalidState(
            "cutpoint snapshot does not match its manifest".into(),
        ));
    }
    Ok(VerifiedCutpoint {
        manifest,
        meta,
        zstd,
    })
}

/// Restore a local or copied cutpoint into a fresh control database. Supplying a Raft node
/// ID also installs the durable snapshot used when that node restarts.
pub fn restore_backup_cutpoint_to_state_dir(
    cutpoint_dir: &Path,
    target_state_dir: &Path,
    raft_node_id: Option<u64>,
) -> Result<BackupCutpointManifest, ControlError> {
    let verified = verify_restore_source(cutpoint_dir, None)?;
    restore_verified(verified, target_state_dir, raft_node_id)
}

/// Offline disaster recovery. Fence all prior nodes before starting a restored voter.
pub fn restore_raft_voter(
    cutpoint_dir: &Path,
    target_state_dir: &Path,
    node_id: u64,
    cluster_id: &str,
    manifest_sha256: &str,
) -> Result<BackupCutpointManifest, ControlError> {
    let verified = verify_restore_source(cutpoint_dir, Some(manifest_sha256))?;
    let manifest = &verified.manifest;
    let membership = &manifest.last_membership;
    if manifest.cluster_id != cluster_id
        || cluster_id.is_empty()
        || manifest.last_applied.is_none()
        || membership.membership().get_joint_config().len() != 1
        || !membership.voter_ids().any(|id| id == node_id)
        || membership
            .nodes()
            .any(|(_, peer)| peer.cluster_id.as_deref() != Some(cluster_id))
    {
        return Err(ControlError::InvalidState(
            "restore requires a stable voting member of the expected cluster".into(),
        ));
    }
    restore_verified(verified, target_state_dir, Some(node_id))
}

fn verify_restore_source(dir: &Path, pin: Option<&str>) -> Result<VerifiedCutpoint, ControlError> {
    let expected_id = dir
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| n.starts_with("bcp_"));
    load_verified_cutpoint(dir, expected_id, pin)
}

fn restore_verified(
    verified: VerifiedCutpoint,
    target: &Path,
    raft_node_id: Option<u64>,
) -> Result<BackupCutpointManifest, ControlError> {
    let conflict = || {
        ControlError::Conflict(format!(
            "restore requires an empty, unused state directory: {}",
            target.display()
        ))
    };
    if target.file_name().is_none() || target.is_symlink() {
        return Err(conflict());
    }
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    // Sync the directory entries that link newly created ancestors to
    // the existing tree before making a restored generation visible.
    let mut created_in = Vec::new();
    for path in parent.ancestors() {
        if path.as_os_str().is_empty() || path.try_exists()? {
            break;
        }
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        created_in.push(dir);
    }
    fs::create_dir_all(parent)?;
    for dir in created_in {
        fs::File::open(dir)?.sync_all()?;
    }
    let _lock = crate::raft::lock_state_dir(target)?;
    if fs::read_dir(target)?.next().transpose()?.is_some() {
        return Err(conflict());
    }
    let stage = tempfile::Builder::new()
        .prefix(".karyon-restore-")
        .tempdir_in(parent)?;
    let stage_lock = crate::raft::lock_state_dir(stage.path())?;
    let db_path = stage.path().join("control.sqlite");
    let image = tempfile::NamedTempFile::new_in(stage.path())?;
    verified.decode_sqlite(image.as_file())?;
    {
        let db =
            Connection::open_with_flags(image.path(), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        crate::store::check_sqlite_image(&db, "PRAGMA integrity_check")?;
        crate::raft::SnapshotPosition::read(&db)?.verify(&verified.meta)?;
    }
    image.as_file().sync_all()?;
    image.persist_noclobber(&db_path).map_err(|e| e.error)?;
    let engine = StateEngine::open(&db_path, Arc::new(karyon_schema::SystemClock))?;
    engine.install_snapshot_image(&verified.zstd, Some(&verified.meta), || {
        if let Some(node_id) = raft_node_id {
            let node_dir = stage.path().join(format!("raft-node-{node_id}"));
            SnapshotDiskStore::open(&node_dir.join("snapshots"))?
                .save(&verified.meta, &verified.zstd)?;
            if let Some(last) = verified.meta.last_log_id {
                crate::raft::FileRaftLogStore::seed_snapshot_term(
                    &node_dir.join("wal"),
                    last.leader_id.term,
                )?;
            }
            #[cfg(unix)]
            fs::File::open(node_dir)?.sync_all()?;
        }
        Ok(())
    })?;
    engine.raft_position()?.verify(&verified.meta)?;
    engine.integrity_check()?;
    drop(engine);
    fs::File::open(&db_path)?.sync_all()?;
    stage_lock.sync_all()?;
    // Linux can atomically replace an empty directory. Keep both inodes
    // locked until the parent records the complete database, vote and snapshot.
    fs::rename(stage.path(), target)?;
    let _ = stage.keep();
    fs::File::open(parent)?.sync_all()?;
    Ok(verified.manifest)
}

impl ControlService {
    /// Publish a backup on this server after its projection reaches the Raft read index.
    pub async fn export_backup_cutpoint(&self) -> Result<BackupCutpointManifest, ControlError> {
        // Queue concurrent exports before pinning any reader or consuming a
        // blocking thread. Cancelling the caller cannot cancel publication.
        let engine = self.engine().clone();
        let slot = engine.backup_export.clone().lock_owned().await;
        let maintenance = self.raft().map(|raft| raft.maintenance());
        let (name, cluster_id, node_id) = if let Some(raft) = self.raft() {
            raft.sync_linearizable_read().await?;
            (
                raft.cluster_name().to_owned(),
                raft.cluster_id(),
                Some(raft.node_id()),
            )
        } else {
            ("standalone".into(), "standalone".into(), None)
        };
        let progress = self.raft().map(|raft| raft.raft().data_metrics());
        run_snapshot_work(move || {
            let _slot = slot;
            let _maintenance = maintenance;
            publish_cutpoint(&engine, name, cluster_id, node_id, progress)
        })
        .await?
    }

    pub async fn get_backup_cutpoint(
        &self,
        cutpoint_id: &str,
    ) -> Result<BackupCutpointManifest, ControlError> {
        self.read_backup_cutpoint_artifact(cutpoint_id, BackupCutpointDownloadFormat::Manifest)
            .await
            .map(|(manifest, _)| manifest)
    }

    pub async fn read_backup_cutpoint_artifact(
        &self,
        cutpoint_id: &str,
        format: BackupCutpointDownloadFormat,
    ) -> Result<(BackupCutpointManifest, Option<Vec<u8>>), ControlError> {
        validate_backup_cutpoint_id(cutpoint_id)?;
        let dir = cutpoint_root(self.engine()).join(cutpoint_id);
        let id = cutpoint_id.to_owned();
        tokio::task::spawn_blocking(move || {
            let verified = load_verified_cutpoint(&dir, Some(&id), None)?;
            let artifact = match format {
                BackupCutpointDownloadFormat::Manifest => None,
                BackupCutpointDownloadFormat::Zstd => Some(verified.zstd),
                BackupCutpointDownloadFormat::Sqlite => {
                    let mut bytes = Vec::new();
                    verified.decode_sqlite(&mut bytes)?;
                    Some(bytes)
                }
            };
            Ok((verified.manifest, artifact))
        })
        .await
        .map_err(io::Error::other)?
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DiskLossReceipt {
    pub node_id: NodeId,
    pub node_epoch: Epoch,
    pub confirmed_at_ms: i64,
    pub reason: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum RecoveryState {
    Available,
    Recovering,
    TemporarilyUnreachable,
    PermanentlyLost,
    Released,
    Faulted,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeRecovery {
    pub node_id: NodeId,
    pub epoch: Epoch,
    pub state: RecoveryState,
    pub lease_deadline_ms: i64,
    pub disk_loss: Option<DiskLossReceipt>,
}

pub(crate) fn node_loss(
    db: &Connection,
    node: &NodeId,
) -> Result<Option<DiskLossReceipt>, ControlError> {
    Ok(db
        .query_row(
            "SELECT node_epoch,confirmed_at_ms,reason FROM node_storage_losses WHERE node_id=?",
            [&node.0],
            |r| {
                Ok(DiskLossReceipt {
                    node_id: node.clone(),
                    node_epoch: Epoch(r.get(0)?),
                    confirmed_at_ms: r.get(1)?,
                    reason: r.get(2)?,
                })
            },
        )
        .optional()?)
}

pub(crate) fn require_live_storage(db: &Connection, node: &NodeId) -> Result<(), ControlError> {
    if node_loss(db, node)?.is_some() {
        return Err(ControlError::Conflict(format!(
            "Node {node} has permanently lost its execution disk; register its replacement under a new NodeId"
        )));
    }
    Ok(())
}

pub(crate) fn require_branch_confirmation(
    db: &Connection,
    node: &NodeId,
) -> Result<(), ControlError> {
    db.execute(
        "INSERT OR IGNORE INTO pending_workspace_recovery(capsule_id,node_id)
                SELECT c.capsule_id,c.node_id FROM capsules c JOIN nodes n ON n.node_id=c.node_id
                WHERE n.node_id=? AND substr(n.instance_id,1,8)='disk_v1_'
                  AND c.lifecycle IN ('Ready','Recovering','Forking')",
        [&node.0],
    )?;
    Ok(())
}

fn node_status(db: &Connection, node: &NodeId, now: i64) -> Result<NodeRecovery, ControlError> {
    let (epoch, registered, renewed): (u64, i64, Option<i64>) = db
        .query_row(
            "SELECT n.epoch,n.updated_at_ms,l.expires_at_ms FROM nodes n LEFT JOIN node_leases l
         ON l.node_id=n.node_id AND l.epoch=n.epoch WHERE n.node_id=?",
            [&node.0],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
        .ok_or_else(|| ControlError::NotFound(node.0.clone()))?;
    let loss = node_loss(db, node)?;
    let deadline = renewed.unwrap_or_else(|| registered.saturating_add(NODE_LEASE_TTL_MS));
    let state = if loss.is_some() {
        RecoveryState::PermanentlyLost
    } else if now >= deadline {
        RecoveryState::TemporarilyUnreachable
    } else if renewed.is_none() {
        RecoveryState::Recovering
    } else {
        RecoveryState::Available
    };
    Ok(NodeRecovery {
        node_id: node.clone(),
        epoch: Epoch(epoch),
        state,
        lease_deadline_ms: deadline,
        disk_loss: loss,
    })
}

// Applied in the same replicated transaction as the retirement and all workload transitions.
// A lease timeout alone can never enter this path.
pub(crate) fn declare_loss(
    db: &Connection,
    node: &NodeId,
    epoch: Epoch,
    reason: &str,
    now: i64,
) -> Result<CommandOutput, ControlError> {
    let reason = reason.trim();
    if reason.is_empty() || reason.len() > 1024 {
        return Err(ControlError::BadRequest(
            "reason must contain 1..=1024 UTF-8 bytes".into(),
        ));
    }
    let status = node_status(db, node, now)?;
    if epoch != status.epoch {
        return Err(ControlError::Conflict(
            "Node has reconnected; inspect the current epoch before declaring permanent disk loss"
                .into(),
        ));
    }
    if let Some(loss) = status.disk_loss {
        return Ok(CommandOutput::NodeDiskLost(loss));
    }
    if now < status.lease_deadline_ms {
        return Err(ControlError::Conflict(format!(
            "Node {node} still has execution authority until {}",
            status.lease_deadline_ms
        )));
    }

    db.execute("INSERT INTO node_storage_losses(node_id,node_epoch,confirmed_at_ms,reason) VALUES (?,?,?,?)",
        params![node.0, epoch.0, now, reason])?;
    crate::job_store::apply_node_disk_loss(db, node, now)?;
    crate::reconciler::service_ledger::apply_node_disk_loss(db, node, now)?;
    db.execute("INSERT INTO node_maintenance(node_id,cordoned) VALUES(?,1) ON CONFLICT(node_id) DO UPDATE SET cordoned=1", [&node.0])?;
    db.execute("DELETE FROM node_gateways WHERE node_id=?", [&node.0])?;
    db.execute(
        "UPDATE capsules SET lifecycle='Faulted',active_fork_key=NULL,updated_at_ms=?
                WHERE node_id=? AND lifecycle<>'Released'",
        params![now, node.0],
    )?;
    db.execute("UPDATE fork_operations SET ready=0,error_reason='execution disk permanently lost',updated_at_ms=?,
                status=CASE WHEN status IN ('QUEUED','PREPARED') THEN 'ABORTED' ELSE status END WHERE node_id=?",
                params![now, node.0])?;
    Ok(CommandOutput::NodeDiskLost(DiskLossReceipt {
        node_id: node.clone(),
        node_epoch: epoch,
        confirmed_at_ms: now,
        reason: reason.into(),
    }))
}

fn awaiting_confirmation(db: &Connection, id: &CapsuleId) -> Result<bool, ControlError> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pending_workspace_recovery WHERE capsule_id=?)",
        [&id.0],
        |row| row.get(0),
    )?)
}

pub(crate) fn require_confirmed_workspace(
    db: &Connection,
    id: &CapsuleId,
) -> Result<(), ControlError> {
    if awaiting_confirmation(db, id)? {
        return Err(ControlError::NodeUnavailable(format!(
            "Capsule {id} is recovering on its execution disk"
        )));
    }
    Ok(())
}

impl StateEngine {
    pub fn workspace_confirmation_pending(&self, id: &CapsuleId) -> Result<bool, ControlError> {
        self.with_conn(|db| awaiting_confirmation(db, id))
    }

    pub fn node_storage_lost(&self, node: &NodeId) -> Result<bool, ControlError> {
        self.with_conn(|db| Ok(node_loss(db, node)?.is_some()))
    }

    pub fn node_recovery(&self, node: &NodeId) -> Result<NodeRecovery, ControlError> {
        self.with_conn(|db| node_status(db, node, self.clock().now_ms()))
    }
}

pub(crate) fn validate_branch(
    db: &Connection,
    node: &NodeId,
    r: &karyon_schema::CapsuleDiskRecovery,
    now: i64,
    reauthorize: bool,
) -> Result<(), ControlError> {
    let valid: bool = db.query_row("SELECT EXISTS(
        SELECT 1 FROM nodes n JOIN node_leases l ON l.node_id=n.node_id AND l.epoch=n.epoch
        JOIN capsules c ON c.node_id=n.node_id WHERE n.node_id=?1 AND n.instance_id=?2 AND n.epoch=?3
        AND l.expires_at_ms>?4 AND c.capsule_id=?5 AND c.epoch=?6 AND c.current_generation_id=?7
        AND c.namespace=?8 AND c.budget_pool_id=?9 AND c.lifecycle='Ready'
        AND NOT EXISTS (SELECT 1 FROM node_storage_losses WHERE node_id=n.node_id))",
        params![node.0,r.disk_id,r.lease_epoch.0,now,r.capsule_id.0,r.capsule_epoch.0,r.generation_id,
                r.namespace.0,r.budget_pool_id.0], |row| row.get(0))?;
    if !valid || !r.disk_id.starts_with("disk_v1_") {
        return Err(ControlError::StaleReceipt(
            "disk recovery identity or authority is no longer current".into(),
        ));
    }
    if reauthorize {
        // A workload controller owns its own handoff and replay policy. A disk reconnect
        // cannot independently start a replacement for a Service binding or a Job step.
        let retired: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM service_retired_capsules WHERE capsule_id=? AND namespace=?)",
            params![r.capsule_id.0,r.namespace.0], |row|row.get(0))?;
        let managed = retired
            || crate::reconciler::service_ledger::frozen_service_binding(db, r)?.is_some()
            || !crate::job_store::frozen_job_ids(db, r)?.is_empty();
        if managed {
            return Err(ControlError::Conflict(
                "workload controller owns Capsule recovery".into(),
            ));
        }
    }
    Ok(())
}

impl ControlService {
    pub(crate) async fn authorize_disk_recovery(
        &self,
        node: &NodeId,
        r: &karyon_schema::CapsuleDiskRecovery,
    ) -> Result<String, ControlError> {
        if let Some(raft) = self.raft() {
            raft.sync_linearizable_read().await?;
        }
        self.engine()
            .with_conn(|db| validate_branch(db, node, r, self.engine().clock().now_ms(), true))?;
        self.mint_capsule_token(
            &r.capsule_id,
            &r.namespace,
            &r.budget_pool_id,
            r.capsule_epoch,
        )
    }
    pub async fn confirm_node_disk_loss(
        &self,
        node_id: NodeId,
        expected_epoch: Epoch,
        reason: String,
    ) -> Result<DiskLossReceipt, ControlError> {
        match self
            .propose(ControlCommand::DeclareNodeDiskLost {
                node_id,
                expected_epoch,
                reason,
            })
            .await?
        {
            CommandOutput::NodeDiskLost(receipt) => Ok(receipt),
            _ => Err(ControlError::InvalidState(
                "unexpected node disk loss result".into(),
            )),
        }
    }

    pub async fn capsule_recovery(
        &self,
        id: &CapsuleId,
        namespace: &Namespace,
    ) -> Result<serde_json::Value, ControlError> {
        if let Some(raft) = self.raft() {
            raft.sync_linearizable_read().await?;
        }
        self.engine().with_conn(|db| {
            let now = self.engine().clock().now_ms();
            let cap = crate::store::visible_capsule(db, id, now)?
                .ok_or_else(|| ControlError::NotFound(id.0.clone()))?;
            if &cap.namespace != namespace {
                return Err(ControlError::Forbidden("Capsule belongs to another namespace".into()));
            }
            let node = node_status(db, &cap.node_id, now)?;
            let workspace_state = match (cap.lifecycle, node.state) {
                (CapsuleLifecycle::Released, _) => RecoveryState::Released,
                (_, RecoveryState::PermanentlyLost) => RecoveryState::PermanentlyLost,
                (_, RecoveryState::TemporarilyUnreachable) => RecoveryState::TemporarilyUnreachable,
                (CapsuleLifecycle::Faulted, _) => RecoveryState::Faulted,
                (CapsuleLifecycle::Ready, _) if awaiting_confirmation(db, id)? => RecoveryState::Recovering,
                (CapsuleLifecycle::Ready, state) => state,
                _ => RecoveryState::Recovering,
            };
            let artifacts = crate::workspace_snapshot::list_capsule_artifacts(db, namespace, id)?;
            Ok(serde_json::json!({
                "capsuleId": id, "nodeId": cap.node_id, "nodeEpoch": node.epoch,
                "lifecycle": cap.lifecycle, "workspaceState": workspace_state, "artifacts": artifacts
            }))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use karyon_schema::SystemClock;

    #[test]
    fn backup_succeeds_without_scratch_space_on_the_raft_snapshot_volume() {
        let root = tempfile::tempdir().unwrap();
        let snapshots = root.path().join("snapshots");
        let engine = StateEngine::open_raft_projection(
            &root.path().join("control.sqlite"),
            &snapshots,
            Arc::new(SystemClock),
        )
        .unwrap();
        // An unavailable snapshot directory must not prevent an independent export.
        fs::rename(&snapshots, root.path().join("unmounted")).unwrap();
        fs::write(&snapshots, b"unavailable").unwrap();
        let m = publish_cutpoint(&engine, "test".into(), "test".into(), Some(1), None).unwrap();
        let path = cutpoint_root(&engine).join(&m.cutpoint_id);
        let verified = load_verified_cutpoint(&path, Some(&m.cutpoint_id), None).unwrap();
        assert_eq!(verified.manifest.projection_sha256, m.projection_sha256);
        assert_eq!(fs::read_dir(&path).unwrap().count(), 2);
        assert_eq!(fs::read(&snapshots).unwrap(), b"unavailable");
    }
}
