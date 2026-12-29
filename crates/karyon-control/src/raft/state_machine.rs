//! `OpenRaft` v2 `RaftStateMachine` driving Karyon's deterministic SQLite `StateEngine`
//! with atomic Group-Commit batch application and `zstd`-compressed snapshot transfer.

use crate::raft::snapshot::{SnapshotDiskStore, run_snapshot_work};
use crate::raft::{KaryonRaftTypeConfig, RaftBatchResponse, RaftPeerNode};
use crate::store::{StateEngine, incremental::SnapshotImage};
use openraft::storage::{RaftSnapshotBuilder, RaftStateMachine, SnapshotRead};
use openraft::{
    Entry, EntryPayload, ErrorSubject, ErrorVerb, LogId, Snapshot, SnapshotMeta, StorageError,
    StorageIOError, StoredMembership,
};
use std::io::{self, Cursor};
use std::path::Path;
use std::sync::{Arc, Mutex};
use tokio::sync::watch;

pub(crate) struct SnapshotPosition {
    pub(crate) last_applied: Option<LogId<u64>>,
    pub(crate) last_membership: StoredMembership<u64, RaftPeerNode>,
}

impl SnapshotPosition {
    pub(crate) fn cluster_id(&self) -> Option<&str> {
        self.last_membership
            .membership()
            .nodes()
            .filter_map(|(_, peer)| peer.cluster_id.as_deref())
            .find(|id| !id.is_empty())
    }

    pub(crate) fn into_snapshot_meta(self, snapshot_id: String) -> SnapshotMeta<u64, RaftPeerNode> {
        SnapshotMeta {
            last_log_id: self.last_applied,
            last_membership: self.last_membership,
            snapshot_id,
        }
    }

    pub(crate) fn read(db: &rusqlite::Connection) -> Result<Self, crate::ControlError> {
        use rusqlite::OptionalExtension;
        let read = |key: &str| {
            db.query_row(
                "SELECT meta_value FROM raft_meta WHERE meta_key=?1",
                [key],
                |r| r.get::<_, String>(0),
            )
            .optional()
        };
        Ok(Self {
            last_applied: read("last_applied")?
                .map(|s| serde_json::from_str(&s))
                .transpose()?,
            last_membership: read("last_membership")?
                .map(|s| serde_json::from_str(&s))
                .transpose()?
                .unwrap_or_default(),
        })
    }

    pub(crate) fn verify(
        &self,
        meta: &SnapshotMeta<u64, RaftPeerNode>,
    ) -> Result<(), crate::ControlError> {
        if self.last_applied != meta.last_log_id || self.last_membership != meta.last_membership {
            return Err(crate::ControlError::InvalidState(
                "snapshot metadata does not match its SQLite image".into(),
            ));
        }
        Ok(())
    }
}

// A shutdown timeout cannot cancel a running SQLite or snapshot write.
// Keep the directory locked until these workers release the projection.
struct Projection {
    engine: Arc<StateEngine>,
    state_dir_lock: Option<Arc<std::fs::File>>,
}

impl Drop for Projection {
    fn drop(&mut self) {
        // Implicit teardown must also stop the worker before unlocking.
        if self.state_dir_lock.is_some() {
            self.engine.stop_checkpoint();
        }
    }
}

struct ApplyJob {
    projection: Arc<Projection>,
    meta: watch::Sender<SnapshotPosition>,
    entries: Vec<Entry<KaryonRaftTypeConfig>>,
    trace: Option<super::timing::ApplyTrace>,
    done: tokio::sync::oneshot::Sender<Result<Vec<RaftBatchResponse>, StorageError<u64>>>,
}

fn apply_error(msg: impl ToString) -> StorageError<u64> {
    sm_io_err(ErrorSubject::StateMachine, ErrorVerb::Write, msg)
}

// Keep apply independent of backup and recovery jobs on Tokio's blocking pool.
// A queued write owns its directory lock, even if the submitting task exits.
fn start_apply_worker() -> io::Result<tokio::sync::mpsc::Sender<ApplyJob>> {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<ApplyJob>(1);
    std::thread::Builder::new()
        .name("raft-apply".into())
        .spawn(move || {
            while let Some(job) = rx.blocking_recv() {
                let result = apply_entries(&job.projection, &job.meta, job.entries, job.trace);
                let failed = result.is_err();
                let _ = job.done.send(result.map_err(|e| *e));
                if failed {
                    break;
                }
            }
        })?;
    Ok(tx)
}

fn apply_entries(
    projection: &Projection,
    meta: &watch::Sender<SnapshotPosition>,
    batch_entries: Vec<Entry<KaryonRaftTypeConfig>>,
    mut trace: Option<super::timing::ApplyTrace>,
) -> Result<Vec<RaftBatchResponse>, Box<StorageError<u64>>> {
    let mut mark = |stage| {
        if let Some(t) = &mut trace {
            t.mark(stage);
        }
    };
    mark("apply_queue");
    let mut new_last_applied: Option<LogId<u64>> = None;
    let mut new_last_membership: Option<StoredMembership<u64, RaftPeerNode>> = None;

    let mut commands = Vec::new();
    let mut entry_lengths = Vec::with_capacity(batch_entries.len());
    for entry in batch_entries {
        new_last_applied = Some(entry.log_id);
        let count = match entry.payload {
            EntryPayload::Blank => 0,
            EntryPayload::Membership(mem) => {
                new_last_membership = Some(StoredMembership::new(Some(entry.log_id), mem));
                0
            }
            EntryPayload::Normal(req) => {
                let count = req.commands.len();
                commands.extend(req.commands);
                count
            }
        };
        entry_lengths.push((entry.log_id, count));
    }

    let applied_json = new_last_applied
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(apply_error)?;
    let membership_json = new_last_membership
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(apply_error)?;

    mark("apply_prepare");
    let flat_results = projection
        .engine
        .apply_owned_batch(
            commands.into_iter().map(|tc| (tc.command, tc.timestamp_ms)),
            applied_json.as_deref(),
            membership_json.as_deref(),
            mark,
        )
        .map_err(apply_error)?;

    if let Some(trace) = trace {
        trace.finish(&entry_lengths, flat_results.len());
    }
    let mut results = flat_results.into_iter();
    let responses = entry_lengths
        .into_iter()
        .map(|(_, count)| RaftBatchResponse {
            results: results.by_ref().take(count).collect(),
        })
        .collect();

    meta.send_modify(|position| {
        position.last_applied = new_last_applied;
        if let Some(mem) = new_last_membership {
            position.last_membership = mem;
        }
    });
    Ok(responses)
}

/// Deterministic `OpenRaft` v2 state machine wrapping `Arc<StateEngine>`.
#[derive(Clone)]
pub struct SqliteRaftStateMachine {
    node_id: Option<u64>,
    apply_tx: tokio::sync::mpsc::Sender<ApplyJob>,
    projection: Arc<Projection>,
    snapshots: Arc<SnapshotDiskStore>,
    meta: watch::Sender<SnapshotPosition>,
    snapshot_writer: Arc<Mutex<Option<SnapshotImage>>>,
}

impl SqliteRaftStateMachine {
    pub fn open(engine: Arc<StateEngine>, snapshot_dir: &Path) -> Result<Self, io::Error> {
        Self::open_with_lock(engine, snapshot_dir, None, None)
    }

    pub(super) fn open_with_lock(
        engine: Arc<StateEngine>,
        snapshot_dir: &Path,
        state_dir_lock: Option<Arc<std::fs::File>>,
        node_id: Option<u64>,
    ) -> Result<Self, io::Error> {
        let snapshots = Arc::new(SnapshotDiskStore::open(snapshot_dir)?);

        let mut position = engine.raft_position().map_err(io::Error::other)?;
        if let Some((meta, bytes)) = snapshots.load_current()?
            && meta.last_log_id > position.last_applied
        {
            engine
                .install_snapshot_image(&bytes, Some(&meta), || Ok(()))
                .map_err(io::Error::other)?;
            position = engine.raft_position().map_err(io::Error::other)?;
        }
        Ok(Self {
            apply_tx: start_apply_worker()?,
            node_id,
            projection: Arc::new(Projection {
                engine,
                state_dir_lock,
            }),
            snapshots,
            meta: watch::Sender::new(position),
            snapshot_writer: Arc::default(),
        })
    }

    pub(super) fn applied(&self) -> watch::Receiver<SnapshotPosition> {
        self.meta.subscribe()
    }

    pub fn engine(&self) -> &Arc<StateEngine> {
        &self.projection.engine
    }
}

fn sm_io_err(subject: ErrorSubject<u64>, verb: ErrorVerb, msg: impl ToString) -> StorageError<u64> {
    let err = io::Error::other(msg.to_string());
    StorageError::IO {
        source: StorageIOError::new(subject, verb, openraft::AnyError::new(&err)),
    }
}

fn snapshot_read_error(e: impl ToString) -> StorageError<u64> {
    sm_io_err(ErrorSubject::Snapshot(None), ErrorVerb::Read, e)
}

impl RaftSnapshotBuilder<KaryonRaftTypeConfig> for SqliteRaftStateMachine {
    async fn build_snapshot(
        &mut self,
    ) -> Result<Snapshot<KaryonRaftTypeConfig>, StorageError<u64>> {
        let projection = self.projection.clone();
        let snapshots = self.snapshots.clone();
        let writer = self.snapshot_writer.clone();
        let (meta, zstd_bytes) = run_snapshot_work(move || -> Result<_, crate::ControlError> {
            let mut basis = writer.lock().unwrap_or_else(|e| e.into_inner());
            let mut generation = snapshots.begin_generation()?;
            let pos = projection
                .engine
                .write_incremental_snapshot(&mut basis, &mut generation)?;
            let meta = pos.into_snapshot_meta(format!("snap-{}", uuid::Uuid::new_v4()));
            let start = std::time::Instant::now();
            let bytes = snapshots.finish_generation(&meta, generation)?;
            tracing::info!(
                publish_us = start.elapsed().as_micros(),
                bytes = bytes.len(),
                "published Raft snapshot"
            );
            Ok((meta, bytes))
        })
        .await
        .map_err(|e| sm_io_err(ErrorSubject::Snapshot(None), ErrorVerb::Write, e))?
        .map_err(|e| sm_io_err(ErrorSubject::Snapshot(None), ErrorVerb::Write, e))?;

        Ok(Snapshot {
            meta,
            snapshot: Box::new(Cursor::new(zstd_bytes)),
        })
    }
}

impl RaftStateMachine<KaryonRaftTypeConfig> for SqliteRaftStateMachine {
    type SnapshotBuilder = Self;

    async fn applied_state(
        &mut self,
    ) -> Result<(Option<LogId<u64>>, StoredMembership<u64, RaftPeerNode>), StorageError<u64>> {
        let g = self.meta.borrow();
        Ok((g.last_applied, g.last_membership.clone()))
    }

    async fn apply<I>(&mut self, entries: I) -> Result<Vec<RaftBatchResponse>, StorageError<u64>>
    where
        I: IntoIterator<Item = Entry<KaryonRaftTypeConfig>> + Send,
        I::IntoIter: Send,
    {
        let batch_entries: Vec<Entry<KaryonRaftTypeConfig>> = entries.into_iter().collect();
        if batch_entries.is_empty() {
            return Ok(Vec::new());
        }

        let (done, result) = tokio::sync::oneshot::channel();
        self.apply_tx
            .send(ApplyJob {
                projection: self.projection.clone(),
                meta: self.meta.clone(),
                entries: batch_entries,
                trace: super::timing::ApplyTrace::start(self.node_id),
                done,
            })
            .await
            .map_err(|_| apply_error("Raft apply worker unavailable"))?;
        result
            .await
            .map_err(|_| apply_error("Raft apply worker stopped during application"))?
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn begin_receiving_snapshot(
        &mut self,
    ) -> Result<Box<Cursor<Vec<u8>>>, StorageError<u64>> {
        Ok(Box::new(Cursor::new(Vec::new())))
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta<u64, RaftPeerNode>,
        snapshot: Box<Cursor<Vec<u8>>>,
    ) -> Result<(), StorageError<u64>> {
        let zstd_bytes = snapshot.into_inner();
        let meta_clone = meta.clone();
        let projection = self.projection.clone();
        let snapshots = self.snapshots.clone();

        let writer = self.snapshot_writer.clone();
        let position = run_snapshot_work(move || -> Result<_, Box<StorageError<u64>>> {
            let mut basis = writer.lock().unwrap_or_else(|e| e.into_inner());
            *basis = None;
            projection
                .engine
                .install_snapshot_image(&zstd_bytes, Some(&meta_clone), || {
                    snapshots.save(&meta_clone, &zstd_bytes)?;
                    Ok(())
                })
                .map_err(|e| {
                    Box::new(sm_io_err(ErrorSubject::Snapshot(None), ErrorVerb::Write, e))
                })?;

            tracing::info!(snapshot_id = %meta_clone.snapshot_id, bytes = zstd_bytes.len(), "installed Raft snapshot");
            Ok(SnapshotPosition {
                last_applied: meta_clone.last_log_id,
                last_membership: meta_clone.last_membership,
            })
        })
        .await
        .map_err(|e| sm_io_err(ErrorSubject::Snapshot(None), ErrorVerb::Write, e))?
        .map_err(|e| *e)?;
        self.meta.send_replace(position);
        Ok(())
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<Snapshot<KaryonRaftTypeConfig>>, StorageError<u64>> {
        self.prepare_snapshot_read().await.await
    }

    async fn prepare_snapshot_read(&mut self) -> SnapshotRead<KaryonRaftTypeConfig> {
        // Blocking tasks can outlive a cancelled worker. Retain the directory
        // lock through both pinning and the legacy SQLite verification.
        let projection = self.projection.clone();
        let snapshots = self.snapshots.clone();
        let start = std::time::Instant::now();
        // Opening a generation can wait on a manifest publication (including
        // fsync). Start it in command order, but never make Apply wait for
        // that lock. The worker serializes reads and fences installations.
        let read = tokio::task::spawn_blocking(move || {
            let _guard = projection;
            let Some(pin) = snapshots.pin_current()? else {
                return Ok::<_, std::io::Error>(None);
            };
            let id = pin.meta.last_log_id.unwrap_or_default();
            super::timing::record(id, "snapshot_pin", start, 0);
            let start = std::time::Instant::now();
            let (meta, bytes) = snapshots.load_pinned(pin)?;
            super::timing::record(id, "snapshot_read", start, bytes.len() as u64);
            Ok(Some(Snapshot {
                meta,
                snapshot: Box::new(Cursor::new(bytes)),
            }))
        });
        Box::pin(async move {
            read.await
                .map_err(snapshot_read_error)?
                .map_err(snapshot_read_error)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raft::{
        NetworkFaultController, RaftBatchRequest, RaftControlConfig, RaftControlNode,
    };
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::time::Duration;
    use tokio::time::{sleep, timeout};

    #[test]
    fn durable_quorum_applies_while_the_blocking_pool_is_exhausted() {
        use crate::raft::{FileRaftLogStore, TcpRaftNetworkFactory};
        use std::collections::BTreeMap;

        tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let root = tempfile::tempdir().unwrap();
                let db = StateEngine::open(
                    &root.path().join("control.sqlite"),
                    Arc::new(karyon_schema::SystemClock),
                )
                .unwrap();
                let sm =
                    SqliteRaftStateMachine::open(Arc::new(db), &root.path().join("snap")).unwrap();
                let applied = sm.applied();
                let raft = openraft::Raft::<KaryonRaftTypeConfig>::new(
                    1,
                    Arc::new(openraft::Config::default()),
                    TcpRaftNetworkFactory::new(1, NetworkFaultController::new()),
                    FileRaftLogStore::open(&root.path().join("wal")).unwrap(),
                    sm,
                )
                .await
                .unwrap();
                raft.initialize(BTreeMap::from([(
                    1,
                    RaftPeerNode::new("127.0.0.1:0".to_owned()),
                )]))
                .await
                .unwrap();
                raft.wait(Some(Duration::from_secs(4)))
                    .current_leader(1, "leader")
                    .await
                    .unwrap();
                let warm = raft
                    .client_write(RaftBatchRequest { commands: vec![] })
                    .await
                    .unwrap();
                let (occupied, ready) = tokio::sync::oneshot::channel();
                let (release, wait) = std::sync::mpsc::channel();
                let background = tokio::task::spawn_blocking(move || {
                    occupied.send(()).unwrap();
                    wait.recv_timeout(Duration::from_secs(5)).unwrap();
                });
                ready.await.unwrap();
                let write = raft.client_write(RaftBatchRequest { commands: vec![] });
                let observed = timeout(Duration::from_secs(1), write).await;
                assert!(!background.is_finished());
                release.send(()).unwrap();
                background.await.unwrap();
                let response = observed
                    .expect("durable quorum waited for unrelated blocking work")
                    .unwrap();
                assert_eq!(response.log_id.index, warm.log_id.index + 1);
                assert_eq!(applied.borrow().last_applied, Some(response.log_id));
                raft.shutdown().await.unwrap();
            });
    }

    #[tokio::test]
    async fn blocked_snapshot_read_allows_apply_and_keeps_its_generation() {
        let root = tempfile::tempdir().unwrap();
        let cfg =
            RaftControlConfig::single_node(root.path().to_owned(), "127.0.0.1:0".parse().unwrap());
        let dir = root
            .path()
            .join(format!("raft-node-{}/snapshots", cfg.node_id));
        let node = RaftControlNode::start(
            cfg,
            Arc::new(karyon_schema::SystemClock),
            NetworkFaultController::new(),
        )
        .await
        .unwrap();
        node.initialize_single_node().await.unwrap();
        let limit = Duration::from_secs(5);
        node.wait_for_leader(limit).await.unwrap();

        // A nonblocking FIFO writer connects only after the snapshot task
        // has opened its read end. Stall the manifest and the body separately.
        fn replace_with_fifo(path: &std::path::Path) {
            fs::remove_file(path).unwrap();
            assert!(
                std::process::Command::new("mkfifo")
                    .arg(path)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        async fn connect(path: &std::path::Path) -> fs::File {
            loop {
                match OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(path)
                {
                    Ok(writer) => return writer,
                    Err(e) if e.raw_os_error() == Some(libc::ENXIO) => {
                        sleep(Duration::from_millis(1)).await
                    }
                    Err(e) => panic!("failed to open FIFO writer: {e}"),
                }
            }
        }
        let store = SnapshotDiskStore::open(&dir).unwrap();
        let old = store.save(&SnapshotMeta::default(), b"old").unwrap();
        let manifest = dir.join("current.manifest.json");
        let encoded = fs::read(&manifest).unwrap();
        replace_with_fifo(&manifest);
        replace_with_fifo(&old.data_path);
        let raft = node.raft().clone();
        let first = tokio::spawn(async move { raft.get_snapshot().await });
        let mut index = timeout(limit, connect(&manifest)).await.unwrap();
        timeout(
            limit,
            node.raft()
                .client_write(RaftBatchRequest { commands: vec![] }),
        )
        .await
        .expect("snapshot pin stalled Apply")
        .unwrap();
        index.write_all(&encoded).unwrap();
        drop(index);
        let mut writer = timeout(limit, connect(&old.data_path)).await.unwrap();
        fs::remove_file(&manifest).unwrap();
        fs::write(&manifest, encoded).unwrap();
        let applied = timeout(
            limit,
            node.raft()
                .client_write(RaftBatchRequest { commands: vec![] }),
        )
        .await
        .expect("snapshot read stalled Apply")
        .unwrap();
        node.raft().trigger().snapshot().await.unwrap();
        node.raft()
            .wait(Some(limit))
            .metrics(
                |m| m.snapshot == Some(applied.log_id),
                "publish replacement while the previous generation is being read",
            )
            .await
            .unwrap();
        assert!(!first.is_finished());
        assert!(!old.data_path.exists());
        writer.write_all(b"old").unwrap();
        drop(writer);

        let first = timeout(limit, first)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(first.meta, old.meta);
        assert_eq!(first.snapshot.into_inner(), b"old");
        let latest = node.raft().get_snapshot().await.unwrap().unwrap();
        assert_eq!(latest.meta.last_log_id, Some(applied.log_id));
        node.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn forwarded_receipt_wakes_on_apply_while_the_followers_next_sync_is_stalled() {
        use crate::{CommandOutput, ControlCommand};
        use karyon_schema::{BudgetPoolId, BudgetPoolSpec, Namespace, PricingCatalog};

        let root = tempfile::tempdir().unwrap();
        let nodes = crate::raft::group_commit::isolated_cluster(root.path(), 1, 0).await;
        let leader = &nodes[0];
        let gateway = &nodes[1];
        let bound = Duration::from_secs(2);
        leader.faults().heal_all();
        gateway.wait_for_leader(bound).await.unwrap();
        gateway.sync_linearizable_read().await.unwrap();
        let initial = leader.metrics().last_applied.unwrap().index;
        let forward = |id: &'static str| {
            let node = gateway.clone();
            tokio::spawn(async move {
                node.propose_from_gateway(ControlCommand::CreateBudgetPools {
                    pools: vec![BudgetPoolSpec {
                        pool_id: BudgetPoolId::new(id),
                        namespace: Namespace::new("test"),
                        max_cost_micro_usd: 100,
                        pricing_version: PricingCatalog::default_catalog().version,
                    }],
                })
                .await
                .unwrap()
            })
        };

        // Hold the first Apply on this follower until it starts syncing the next log.
        let (release, held) = std::sync::mpsc::channel();
        let (entered, locked) = tokio::sync::oneshot::channel();
        let db = gateway.state_engine().clone();
        let lock = tokio::task::spawn_blocking(move || {
            db.with_conn(|_| {
                entered.send(()).unwrap();
                held.recv_timeout(Duration::from_secs(8)).unwrap();
                Ok(())
            })
            .unwrap();
        });
        locked.await.unwrap();
        let first = forward("first");
        timeout(bound, async {
            while !gateway
                .raft()
                .with_raft_state(move |s| s.committed.is_some_and(|id| id.index == initial + 1))
                .await
                .unwrap()
            {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("gateway did not learn the committed prefix");
        let (resume, paused) = std::sync::mpsc::channel();
        *gateway.parallel.lock().unwrap() = Some(paused);
        let second = forward("second");
        timeout(bound, async {
            while gateway.parallel.lock().unwrap().is_some() {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("gateway did not begin the second WAL sync");
        leader
            .raft()
            .wait(Some(bound))
            .applied_index_at_least(
                Some(initial + 2),
                "leader committed both writes with the other voter",
            )
            .await
            .unwrap();
        assert!(!first.is_finished());
        release.send(()).unwrap();
        lock.await.unwrap();
        let result = timeout(bound, first)
            .await
            .expect("gateway blocked an applied receipt on the next WAL sync")
            .unwrap();
        let CommandOutput::BudgetPoolsCreated { pools } = result else {
            panic!("unexpected receipt");
        };
        let pool = gateway
            .state_engine()
            .get_budget_pool_state(&BudgetPoolId::new("first"))
            .unwrap();
        assert_eq!(pools.as_slice(), &[pool.unwrap()]);
        assert!(!second.is_finished());
        resume.send(()).unwrap();
        timeout(bound, second).await.unwrap().unwrap();
        for node in &nodes {
            node.shutdown().await;
        }
    }
}
