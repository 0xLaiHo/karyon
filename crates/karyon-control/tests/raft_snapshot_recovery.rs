use karyon_broker::CapsuleTokenSigner;
use karyon_control::job_store::JobMutation;
use karyon_control::raft::snapshot::SnapshotDiskStore;
use karyon_control::raft::{
    FileRaftLogStore, KaryonRaftTypeConfig, RaftBatchRequest, SqliteRaftStateMachine,
    TimestampedCommand,
};
use karyon_control::recovery::{BackupCutpointManifest, restore_backup_cutpoint_to_state_dir};
use karyon_control::{
    ControlCommand, ControlError, ControlService, HttpAuthConfig, JobRunRecord, JobRunStatus,
    NetworkFaultController, RaftControlConfig, RaftControlNode, RaftPeerNode, StateEngine,
    WinnerArchive, WorkspaceDiff, build_http_router_with_auth,
};
use karyon_schema::{
    AgentJobSpec, BudgetPoolId, BudgetPoolSpec, BudgetReservationRequest, BudgetSettlementRequest,
    CapsuleId, Epoch, Namespace, NodeId, OperationId, PricingCatalog, SystemClock,
};
use openraft::storage::{
    RaftLogReader, RaftLogStorage, RaftLogStorageExt, RaftSnapshotBuilder, RaftStateMachine,
};
use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId, Vote};
use reqwest::{Client, StatusCode};
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn open(root: &Path) -> SqliteRaftStateMachine {
    let db = StateEngine::open(&root.join("control.sqlite"), Arc::new(SystemClock)).unwrap();
    SqliteRaftStateMachine::open(Arc::new(db), &root.join("snapshots")).unwrap()
}

fn entry(index: u64) -> Entry<KaryonRaftTypeConfig> {
    Entry {
        log_id: LogId::new(CommittedLeaderId::new(1, 1), index),
        payload: EntryPayload::Normal(RaftBatchRequest {
            commands: vec![TimestampedCommand {
                timestamp_ms: index as i64,
                command: ControlCommand::CreateBudgetPool {
                    spec: BudgetPoolSpec {
                        pool_id: BudgetPoolId::new(format!("pool-{index}")),
                        namespace: Namespace::new("snapshot-recovery"),
                        max_cost_micro_usd: index,
                        pricing_version: PricingCatalog::default_catalog().version,
                    },
                },
            }],
        }),
    }
}

#[tokio::test]
async fn raft_wal_bytes_trigger_snapshot_before_log_count() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = RaftControlConfig::single_node(tmp.path().to_owned(), "127.0.0.1:0".parse().unwrap());
    let log_limit = cfg.snapshot_logs_since_last;
    let snapshots = tmp
        .path()
        .join(format!("raft-node-{}/snapshots", cfg.node_id));
    let abandoned = snapshots.join(".karyon-raft-cache-a1b2c3");
    fs::create_dir_all(&abandoned).unwrap();
    fs::write(abandoned.join("snapshot.sqlite"), b"stale").unwrap();
    let unrelated = snapshots.join("keep");
    fs::write(&unrelated, b"retain").unwrap();
    let node = RaftControlNode::start(cfg, Arc::new(SystemClock), NetworkFaultController::new())
        .await
        .unwrap();
    node.initialize_single_node().await.unwrap();
    let timeout = Duration::from_secs(10);
    node.wait_for_leader(timeout).await.unwrap();

    let pricing_version = "v".repeat(160 * 1024);
    for i in 0..210 {
        if i == 100 {
            assert!(node.metrics().snapshot.is_none());
        }
        node.propose(ControlCommand::CreateBudgetPools {
            pools: vec![BudgetPoolSpec {
                pool_id: BudgetPoolId::new(format!("wal-{i}")),
                namespace: Namespace::new("snapshot-recovery"),
                max_cost_micro_usd: 1,
                pricing_version: pricing_version.clone(),
            }],
        })
        .await
        .unwrap();
    }
    assert!(node.metrics().last_applied.unwrap().index < log_limit);
    node.raft()
        .wait(Some(timeout))
        .metrics(
            |m| m.snapshot.is_some_and(|id| id.index >= 200),
            "WAL exceeded 32 MiB before the log count threshold",
        )
        .await
        .unwrap();
    assert!(!abandoned.exists());
    assert_eq!(fs::read(unrelated).unwrap(), b"retain");
    let has_image = |dir: &Path| {
        fs::read_dir(dir)
            .unwrap()
            .flatten()
            .any(|e| e.path().join("snapshot.sqlite").is_file())
    };
    assert!(has_image(&snapshots));
    assert!(!has_image(tmp.path()));
    node.shutdown().await;
}

#[tokio::test]
async fn raft_apply_storage_failure_rolls_back_the_entire_batch_and_replays_after_restart() {
    for fault in [
        "BEFORE INSERT ON budget_pools WHEN NEW.pool_id='pool-2'",
        "BEFORE UPDATE ON raft_meta WHEN NEW.meta_key='last_applied'",
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let mut sm = open(tmp.path());
        apply(&mut sm, entry(1)).await;
        let before = sm.applied_state().await.unwrap();
        let db = Connection::open(tmp.path().join("control.sqlite")).unwrap();
        db.execute_batch(&format!(
            "CREATE TRIGGER fail_write {fault} BEGIN SELECT RAISE(ABORT,'local SQL failure'); END;"
        ))
        .unwrap();
        let logs = [
            batch(2, 2, vec![pool_command("sibling"), pool_command("pool-2")]),
            entry(3),
        ];
        let result = sm.apply(logs.clone()).await;
        assert!(
            matches!(result, Err(openraft::StorageError::IO { .. })),
            "{fault} returned {result:?}"
        );
        assert_eq!(sm.applied_state().await.unwrap(), before);
        drop(sm);

        db.execute_batch("DROP TRIGGER fail_write").unwrap();
        let mut restored = open(tmp.path());
        assert_eq!(restored.applied_state().await.unwrap(), before);
        let pools = || {
            db.prepare("SELECT pool_id FROM budget_pools ORDER BY pool_id")
                .unwrap()
                .query_map([], |row| row.get::<_, String>(0))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        };
        assert_eq!(pools(), ["pool-1"]);
        let results = restored.apply(logs).await.unwrap();
        assert!(results.iter().flat_map(|r| &r.results).all(Result::is_ok));
        drop(restored);
        let mut reopened = open(tmp.path());
        assert_eq!(
            reopened.applied_state().await.unwrap().0,
            Some(entry(3).log_id)
        );
        assert_eq!(pools(), ["pool-1", "pool-2", "pool-3", "sibling"]);
        assert_eq!(
            reopened
                .engine()
                .get_raft_meta("projection_seq")
                .unwrap()
                .as_deref(),
            Some("4")
        );
    }
}

#[tokio::test]
async fn invalid_pool_batch_does_not_block_committed_siblings_or_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let mut sm = open(tmp.path());
    let spec = |id: &str, amount| BudgetPoolSpec {
        pool_id: BudgetPoolId::new(id),
        namespace: Namespace::new("test"),
        max_cost_micro_usd: amount,
        pricing_version: "v1".into(),
    };
    let commands = vec![
        ControlCommand::CreateBudgetPools {
            pools: vec![spec("rolled-back", 1), spec("overflow", u64::MAX)],
        },
        ControlCommand::CreateBudgetPools {
            pools: vec![spec("duplicate", 1), spec("duplicate", 1)],
        },
        ControlCommand::CreateBudgetPools {
            pools: vec![spec("accepted", 17)],
        },
    ];
    let first = batch(1, 1, commands);
    let index = first.log_id;
    let replies = sm.apply([first]).await.unwrap();
    assert!(matches!(
        replies[0].results.as_slice(),
        [
            Err(ControlError::BadRequest(_)),
            Err(ControlError::BadRequest(_)),
            Ok(_)
        ]
    ));
    drop(sm);
    let mut restored = open(tmp.path());
    assert_eq!(restored.applied_state().await.unwrap().0, Some(index));
    let read = |id: &str| {
        restored
            .engine()
            .get_budget_pool_state(&BudgetPoolId::new(id))
            .unwrap()
    };
    for absent in ["rolled-back", "overflow", "duplicate"] {
        assert!(read(absent).is_none());
    }
    assert_eq!(read("accepted").unwrap().max_cost_micro_usd, 17);
}

#[tokio::test]
async fn grouped_pool_replays_and_conflicts_only_advance_successful_commands() {
    let tmp = tempfile::tempdir().unwrap();
    let mut sm = open(tmp.path());
    let pool = |name: &str, cost| BudgetPoolSpec {
        pool_id: BudgetPoolId::new(name),
        namespace: Namespace::new("test"),
        max_cost_micro_usd: cost,
        pricing_version: "v1".into(),
    };
    let create = |pools| ControlCommand::CreateBudgetPools { pools };
    let commands = vec![
        create(vec![pool("one", 10), pool("two", 20)]),
        create(vec![pool("failed", 30), pool("two", 99)]),
        create(vec![pool("two", 20), pool("three", 30)]),
        create(vec![pool("dup", 1), pool("dup", 1)]),
        create(vec![pool("four", 40)]),
    ];
    let replies = sm.apply([batch(1, 1, commands)]).await.unwrap();
    let [
        Ok(_),
        Err(ControlError::Conflict(_)),
        Ok(CommandOutput::BudgetPoolsCreated { pools }),
        Err(ControlError::BadRequest(_)),
        Ok(_),
    ] = replies[0].results.as_slice()
    else {
        panic!("unexpected results {:?}", replies[0].results);
    };
    assert_eq!(pools[0].pool_id.0, "two");
    assert_eq!(pools[1].pool_id.0, "three");
    drop(sm);
    let restored = open(tmp.path());
    let engine = restored.engine();
    assert_eq!(
        engine.get_raft_meta("projection_seq").unwrap().as_deref(),
        Some("3")
    );
    for (id, cost) in [
        ("one", Some(10)),
        ("two", Some(20)),
        ("three", Some(30)),
        ("four", Some(40)),
        ("failed", None),
        ("dup", None),
    ] {
        let state = engine
            .get_budget_pool_state(&BudgetPoolId::new(id))
            .unwrap();
        assert_eq!(state.map(|pool| pool.max_cost_micro_usd), cost);
    }
}

#[tokio::test]
async fn raft_apply_domain_rejection_only_rolls_back_the_rejected_command() {
    let tmp = tempfile::tempdir().unwrap();
    let mut sm = open(tmp.path());
    apply(&mut sm, entry(1)).await;
    // pool-1 already belongs to the namespace used by entry(1).
    let commands = vec![
        pool_command("left"),
        pool_command("pool-1"),
        pool_command("right"),
    ];
    let results = sm.apply([batch(2, 2, commands)]).await.unwrap();
    assert!(matches!(
        results[0].results.as_slice(),
        [Ok(_), Err(ControlError::Forbidden(_)), Ok(_)]
    ));
    drop(sm);
    let mut restored = open(tmp.path());
    assert_eq!(
        restored.applied_state().await.unwrap().0,
        Some(entry(2).log_id)
    );
    assert_eq!(
        restored
            .engine()
            .get_raft_meta("projection_seq")
            .unwrap()
            .as_deref(),
        Some("3")
    );
    for id in ["left", "right"] {
        assert!(
            restored
                .engine()
                .get_budget_pool_state(&BudgetPoolId::new(id))
                .unwrap()
                .is_some()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restored_projection_matches_advertised_index_during_writes() {
    let tmp = tempfile::tempdir().unwrap();
    let mut writer = open(&tmp.path().join("writer"));
    let restored_dir = tmp.path().join("restored");
    let mut restored = open(&restored_dir);
    // Force a reusable base before racing incremental copies with live writes.
    Connection::open(tmp.path().join("writer/control.sqlite"))
        .unwrap()
        .execute(
            "INSERT INTO budget_pools(pool_id,namespace,max_cost_micro_usd,pricing_version)
             VALUES ('seed', 'snapshot-recovery', 1, hex(zeroblob(2500000)))",
            [],
        )
        .unwrap();
    writer.apply([entry(1)]).await.unwrap();
    writer.build_snapshot().await.unwrap();
    let mut builder = writer.get_snapshot_builder().await;
    let writes = tokio::spawn(async move {
        for i in 2..=64 {
            writer.apply([entry(i)]).await.unwrap();
        }
    });
    for _ in 0..4 {
        let snapshot = builder.build_snapshot().await.unwrap();
        let cutoff = snapshot.meta.last_log_id.unwrap().index;
        restored
            .install_snapshot(&snapshot.meta, snapshot.snapshot)
            .await
            .unwrap();
        for i in 1..=64 {
            let saved = restored
                .engine()
                .get_budget_pool_state(&BudgetPoolId::new(format!("pool-{i}")))
                .unwrap();
            assert_eq!(saved.is_some(), i <= cutoff, "pool {i} at index {cutoff}");
        }
        assert_eq!(
            restored.applied_state().await.unwrap().0,
            snapshot.meta.last_log_id
        );
    }
    writes.await.unwrap();
    let snapshot = builder.build_snapshot().await.unwrap();
    let mut mismatched = snapshot.meta.clone();
    mismatched.last_log_id = None;
    let before = restored.applied_state().await.unwrap();
    assert!(
        restored
            .install_snapshot(&mismatched, snapshot.snapshot)
            .await
            .is_err()
    );
    drop(restored);
    assert_eq!(open(&restored_dir).applied_state().await.unwrap(), before);
}

#[tokio::test]
async fn incremental_snapshot_reuses_clean_rows_and_discards_invalid_bases() {
    let tmp = tempfile::tempdir().unwrap();
    let mut source = open(tmp.path());
    let db_path = tmp.path().join("control.sqlite");
    let live = Connection::open(&db_path).unwrap();
    live.execute_batch(
        "WITH RECURSIVE cnt(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM cnt WHERE i<6000)
         INSERT INTO budget_pools(pool_id,namespace,max_cost_micro_usd,pricing_version)
         SELECT 'old-'||i, 'existing', i, printf('%01024d', i) FROM cnt;",
    )
    .unwrap();
    let access = source.engine().clone();
    let node_id = NodeId::new("lease-node");
    access
        .apply(ControlCommand::RegisterNode {
            node_id: node_id.clone(),
            instance_id: "before-snapshot".into(),
        })
        .unwrap();
    let marker = "stale-lease-telemetry";
    let old = karyon_schema::NodeTelemetry {
        storage_backend: marker.repeat(2048),
        ..Default::default()
    };
    live.execute(
        "INSERT OR REPLACE INTO node_leases(node_id,epoch,expires_at_ms,telemetry)
         VALUES ('lease-node',1,100,?1)",
        [serde_json::to_string(&old).unwrap()],
    )
    .unwrap();
    let contains_marker = |raw: &[u8]| raw.windows(marker.len()).any(|w| w == marker.as_bytes());
    apply(&mut source, entry(1)).await;
    source.build_snapshot().await.unwrap();
    let basis = || {
        fs::read_dir(tmp.path())
            .unwrap()
            .flatten()
            .map(|e| e.path().join("snapshot.sqlite"))
            .find(|p| p.is_file())
            .expect("a disposable SQLite image should exist for large projections")
    };
    let prior = basis();
    assert!(contains_marker(&fs::read(&prior).unwrap()));
    let mut renewal = entry(2);
    if let EntryPayload::Normal(batch) = &mut renewal.payload {
        batch.commands.push(TimestampedCommand {
            timestamp_ms: 2,
            command: ControlCommand::RenewNodeLease {
                node_id: node_id.clone(),
                epoch: Epoch(1),
                sample: karyon_schema::NodeTelemetry {
                    free_memory_mb: 877,
                    ..Default::default()
                },
            },
        });
    }
    apply(&mut source, renewal).await;
    let second = source.build_snapshot().await.unwrap();
    assert_eq!(basis(), prior);
    let raw = zstd::decode_all(second.snapshot.get_ref().as_slice()).unwrap();
    assert!(!contains_marker(&raw));
    let mut replica = open(&tmp.path().join("replica"));
    replica
        .install_snapshot(&second.meta, second.snapshot)
        .await
        .unwrap();
    let get = |s: &SqliteRaftStateMachine, key: &str| {
        s.engine()
            .get_budget_pool_state(&BudgetPoolId::new(key))
            .unwrap()
    };
    assert_eq!(get(&replica, "old-6000").unwrap().max_cost_micro_usd, 6000);
    assert_eq!(get(&replica, "pool-2").unwrap().max_cost_micro_usd, 2);
    assert_eq!(
        replica.engine().node_telemetry().unwrap()[&node_id].free_memory_mb,
        877
    );
    assert_eq!(
        replica.applied_state().await.unwrap().0,
        Some(entry(2).log_id)
    );

    // A valid but altered staging database cannot become authoritative.
    Connection::open(&prior)
        .unwrap()
        .execute(
            "UPDATE budget_pools SET max_cost_micro_usd=999 WHERE pool_id='pool-1'",
            [],
        )
        .unwrap();
    apply(&mut source, entry(3)).await;
    let repaired = source.build_snapshot().await.unwrap();
    assert_ne!(basis(), prior);
    replica
        .install_snapshot(&repaired.meta, repaired.snapshot)
        .await
        .unwrap();
    assert_eq!(get(&replica, "pool-1").unwrap().max_cost_micro_usd, 1);
    assert_eq!(get(&replica, "pool-3").unwrap().max_cost_micro_usd, 3);

    let prior = basis();
    live.execute_batch(
        "UPDATE budget_pools SET spent_micro_usd=11 WHERE pool_id='old-6000';
                        DELETE FROM budget_pools WHERE pool_id='pool-2';",
    )
    .unwrap();
    apply(&mut source, entry(4)).await;
    let fresh = source.build_snapshot().await.unwrap();
    assert_ne!(basis(), prior);
    replica
        .install_snapshot(&fresh.meta, fresh.snapshot)
        .await
        .unwrap();
    assert_eq!(get(&replica, "old-6000").unwrap().spent_micro_usd, 11);
    assert!(get(&replica, "pool-2").is_none());

    // A separate Arc can write via the same SQLite connection without
    // changing PRAGMA data_version. Its non-Raft mutations must survive.
    let prior = basis();
    access
        .apply(ControlCommand::RegisterNode {
            node_id: NodeId::new("registered-after-basis"),
            instance_id: "outside-raft".into(),
        })
        .unwrap();
    let updated = source.build_snapshot().await.unwrap();
    assert_ne!(basis(), prior);
    replica
        .install_snapshot(&updated.meta, updated.snapshot)
        .await
        .unwrap();
    assert_eq!(
        replica.engine().command_log_len().unwrap(),
        access.command_log_len().unwrap()
    );
    let prior = basis();
    let replacement = replica.build_snapshot().await.unwrap();
    source
        .install_snapshot(&replacement.meta, replacement.snapshot)
        .await
        .unwrap();
    assert!(!prior.exists());
    apply(&mut source, entry(5)).await;
    source.build_snapshot().await.unwrap();
    let clean = basis();
    drop(source);
    assert!(!clean.exists());
    assert_eq!(
        open(tmp.path()).applied_state().await.unwrap().0,
        Some(entry(5).log_id)
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn killed_builder_leaves_no_trusted_incremental_state_after_restart() {
    const CHILD: &str = "KARYON_TEST_KILL_SNAPSHOT_CACHE";
    if let Some(root) = std::env::var_os(CHILD) {
        let root = Path::new(&root);
        let mut source = open(root);
        let live = Connection::open(root.join("control.sqlite")).unwrap();
        live.execute(
            "INSERT INTO raft_meta VALUES ('marker',hex(zeroblob(2500000)))",
            [],
        )
        .unwrap();
        apply(&mut source, entry(1)).await;
        source.build_snapshot().await.unwrap();
        fs::write(root.join("ready"), b"ready").unwrap();
        tokio::time::sleep(Duration::from_secs(30)).await;
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "killed_builder_leaves_no_trusted_incremental_state_after_restart",
        ])
        .env(CHILD, tmp.path())
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let start = Instant::now();
    let ready = tmp.path().join("ready");
    while !ready.exists()
        && start.elapsed() < Duration::from_secs(20)
        && child.try_wait().unwrap().is_none()
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    child.kill().unwrap();
    let exit = child.wait().unwrap();
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&exit),
        Some(9)
    );
    assert!(ready.exists());
    let stale = fs::read_dir(tmp.path())
        .unwrap()
        .flatten()
        .map(|e| e.path().join("snapshot.sqlite"))
        .find(|p| p.is_file())
        .unwrap();
    fs::write(stale, b"abandoned cache").unwrap();
    let mut restored = open(tmp.path());
    assert_eq!(
        restored.applied_state().await.unwrap().0,
        Some(entry(1).log_id)
    );
    apply(&mut restored, entry(2)).await;
    let latest = restored.build_snapshot().await.unwrap();
    let mut peer = open(&tmp.path().join("peer"));
    peer.install_snapshot(&latest.meta, latest.snapshot)
        .await
        .unwrap();
    assert_eq!(peer.applied_state().await.unwrap().0, Some(entry(2).log_id));
    for id in ["pool-1", "pool-2"] {
        assert!(
            peer.engine()
                .get_budget_pool_state(&BudgetPoolId::new(id))
                .unwrap()
                .is_some()
        );
    }
}

#[tokio::test]
async fn large_raft_snapshot_excludes_deleted_bytes_and_restores_the_cutoff() {
    let tmp = tempfile::tempdir().unwrap();
    let mut source = open(tmp.path());
    apply(&mut source, entry(1)).await;
    let path = tmp.path().join("control.sqlite");
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch(
        "PRAGMA secure_delete = OFF;
         WITH RECURSIVE cnt(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM cnt WHERE i<256)
         INSERT INTO raft_meta SELECT 'payload-'||i, printf('%032768d', i) FROM cnt;
         INSERT INTO raft_meta SELECT 'noise-'||meta_key, hex(randomblob(4096))
         FROM raft_meta WHERE meta_key LIKE 'payload-%';",
    )
    .unwrap();
    let marker = "deleted-raft-value-";
    conn.execute(
        "INSERT INTO raft_meta VALUES ('obsolete', ?1)",
        [marker.repeat(4096)],
    )
    .unwrap();
    conn.execute_batch(
        "DELETE FROM raft_meta WHERE meta_key='obsolete';
         PRAGMA wal_checkpoint(TRUNCATE);",
    )
    .unwrap();
    drop(conn);
    let contains_marker =
        |bytes: &[u8]| bytes.windows(marker.len()).any(|w| w == marker.as_bytes());
    assert!(contains_marker(&fs::read(path).unwrap()));

    let snapshot = source.build_snapshot().await.unwrap();
    let bytes = zstd::decode_all(snapshot.snapshot.get_ref().as_slice()).unwrap();
    assert!(bytes.len() >= 8 * 1024 * 1024);
    assert!(!contains_marker(&bytes));
    let (meta, stored) = SnapshotDiskStore::open(&tmp.path().join("snapshots"))
        .unwrap()
        .load_current()
        .unwrap()
        .unwrap();
    assert!(stored.len() > 512 * 1024);
    assert_eq!(meta, snapshot.meta);
    assert_eq!(&stored, snapshot.snapshot.get_ref());
    apply(&mut source, entry(2)).await;
    let mut replica = open(&tmp.path().join("replica"));
    replica
        .install_snapshot(&snapshot.meta, snapshot.snapshot)
        .await
        .unwrap();
    assert_eq!(
        replica.applied_state().await.unwrap().0,
        Some(entry(1).log_id)
    );
    let engine = replica.engine();
    let read = |id: &str| {
        engine
            .get_budget_pool_state(&BudgetPoolId::new(id))
            .unwrap()
    };
    assert_eq!(read("pool-1").unwrap().max_cost_micro_usd, 1);
    assert!(read("pool-2").is_none());
    assert_eq!(
        engine.get_raft_meta("payload-256").unwrap().unwrap(),
        format!("{:032768}", 256)
    );
}

#[tokio::test]
async fn failed_generation_publish_preserves_the_previous_snapshot_and_allows_retry() {
    use sha2::{Digest, Sha256};
    let tmp = tempfile::tempdir().unwrap();
    let mut source = open(tmp.path());
    apply(&mut source, entry(1)).await;
    let first = source.build_snapshot().await.unwrap();
    apply(&mut source, entry(2)).await;

    let dir = tmp.path().join("snapshots");
    let digest = hex::encode(Sha256::digest(
        source.engine().export_zstd_snapshot().unwrap(),
    ));
    let blocked = dir.join(format!("generation-{digest}.zst"));
    fs::create_dir(&blocked).unwrap();
    assert!(source.build_snapshot().await.is_err());
    let disk = SnapshotDiskStore::open(&dir).unwrap();
    let (meta, data) = disk.load_current().unwrap().unwrap();
    assert_eq!(meta, first.meta);
    assert_eq!(&data, first.snapshot.get_ref());

    fs::remove_dir(blocked).unwrap();
    let second = source.build_snapshot().await.unwrap();
    assert_eq!(second.meta.last_log_id, Some(entry(2).log_id));
    assert_eq!(disk.load_current().unwrap().unwrap().0, second.meta);
}

#[tokio::test]
async fn legacy_snapshot_remains_readable_and_only_published_generation_is_selected() {
    use sha2::{Digest, Sha256};
    let tmp = tempfile::tempdir().unwrap();
    let mut source = open(&tmp.path().join("source"));
    source.apply([entry(1)]).await.unwrap();
    let old = source.build_snapshot().await.unwrap();
    source.apply([entry(2)]).await.unwrap();
    let new = source.build_snapshot().await.unwrap();

    let dir = tmp.path().join("previous-release");
    let disk = SnapshotDiskStore::open(&dir).unwrap();
    let old_meta = dir.join("current.snapshot.meta.json");
    fs::write(&old_meta, serde_json::to_vec(&old.meta).unwrap()).unwrap();
    fs::write(dir.join("current.snapshot.zst"), old.snapshot.get_ref()).unwrap();
    assert_eq!(disk.load_current().unwrap().unwrap().0, old.meta);
    fs::write(&old_meta, serde_json::to_vec(&new.meta).unwrap()).unwrap();
    assert!(disk.load_current().is_err());
    fs::write(&old_meta, serde_json::to_vec(&old.meta).unwrap()).unwrap();

    disk.save(&old.meta, old.snapshot.get_ref()).unwrap();
    let digest = hex::encode(Sha256::digest(new.snapshot.get_ref()));
    // Crash after persisting the next generation but before the manifest switch.
    fs::write(
        dir.join(format!("generation-{digest}.zst")),
        new.snapshot.get_ref(),
    )
    .unwrap();
    let reopened = SnapshotDiskStore::open(&dir).unwrap();
    assert_eq!(reopened.load_current().unwrap().unwrap().0, old.meta);
    let published = reopened.save(&new.meta, new.snapshot.get_ref()).unwrap();
    assert_eq!(reopened.load_current().unwrap().unwrap().0, new.meta);
    let index = dir.join("current.manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(&index).unwrap()).unwrap();
    let valid = manifest["meta"].clone();
    manifest["meta"] = serde_json::to_value(&old.meta).unwrap();
    fs::write(&index, serde_json::to_vec(&manifest).unwrap()).unwrap();
    assert!(reopened.load_current().is_err());
    manifest.as_object_mut().unwrap().remove("manifest_sha256");
    fs::write(&index, serde_json::to_vec(&manifest).unwrap()).unwrap();
    assert!(reopened.load_current().is_err());
    manifest["meta"] = valid;
    fs::write(&index, serde_json::to_vec(&manifest).unwrap()).unwrap();
    assert_eq!(reopened.load_current().unwrap().unwrap().0, new.meta);
    fs::write(published.data_path, b"corrupt").unwrap();
    assert!(reopened.load_current().is_err());
}

#[tokio::test]
async fn restart_finishes_a_verified_snapshot_published_before_database_install() {
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("follower");
    let mut leader = open(&tmp.path().join("leader"));
    leader.apply([entry(1), entry(2)]).await.unwrap();
    let snapshot = leader.build_snapshot().await.unwrap();

    let mut follower = open(&target);
    follower.apply([entry(1)]).await.unwrap();
    drop(follower);
    SnapshotDiskStore::open(&target.join("snapshots"))
        .unwrap()
        .save(&snapshot.meta, snapshot.snapshot.get_ref())
        .unwrap();

    let mut recovered = open(&target);
    assert_eq!(
        recovered.applied_state().await.unwrap().0,
        snapshot.meta.last_log_id
    );
    assert_eq!(
        recovered
            .engine()
            .get_budget_pool_state(&BudgetPoolId::new("pool-2"))
            .unwrap()
            .unwrap()
            .max_cost_micro_usd,
        2
    );
    recovered.apply([entry(3)]).await.unwrap();
    drop(recovered);
    let mut restarted = open(&target);
    assert_eq!(
        restarted.applied_state().await.unwrap().0,
        Some(entry(3).log_id)
    );
}

#[tokio::test]
async fn installing_pre_recovery_schema_upgrades_the_running_follower() {
    let tmp = tempfile::tempdir().unwrap();
    let mut leader = open(&tmp.path().join("leader"));
    leader.apply([entry(1)]).await.unwrap();
    let snapshot = leader.build_snapshot().await.unwrap();
    let legacy = tmp.path().join("legacy.sqlite");
    fs::write(
        &legacy,
        zstd::stream::decode_all(snapshot.snapshot.get_ref().as_slice()).unwrap(),
    )
    .unwrap();
    let db = rusqlite::Connection::open(&legacy).unwrap();
    db.execute_batch("PRAGMA journal_mode=DELETE; DROP TABLE node_storage_losses;")
        .unwrap();
    drop(db);
    let bytes = zstd::stream::encode_all(fs::File::open(legacy).unwrap(), 3).unwrap();
    let path = tmp.path().join("follower");
    let mut follower = open(&path);
    follower
        .install_snapshot(&snapshot.meta, Box::new(std::io::Cursor::new(bytes)))
        .await
        .unwrap();
    let absent = karyon_schema::NodeId::new("no-declaration");
    assert!(!follower.engine().node_storage_lost(&absent).unwrap());
    drop(follower);
    assert!(!open(&path).engine().node_storage_lost(&absent).unwrap());
}

fn digest(label: &str) -> String {
    hex::encode(Sha256::digest(label.as_bytes()))
}

fn cas_location(digest: &str) -> ControlCommand {
    ControlCommand::RecordCasBlobLocation {
        sha256: digest.into(),
        snapshot_id: Some(format!("snap_{}", &digest[..16])),
        bytes: 123,
        replicas: vec![1, 2],
        s3_key: Some(format!("cas/{digest}")),
        preserved_git: true,
    }
}

fn job_record() -> JobRunRecord {
    JobRunRecord {
        revision: 0,
        execution: Default::default(),
        job_id: "fixture-job".into(),
        namespace: Namespace::new("tenant-a"),
        name: None,
        status: JobRunStatus::Submitted,
        budget_pool_id: BudgetPoolId::new("job-pool"),
        spec: AgentJobSpec {
            verify_command: vec!["true".into()],
            protected_test_paths: vec![],
        },
        candidate_count: 1,
        candidate_capsule_ids: vec![CapsuleId::new("candidate")],
        verifications: vec![],
        winning_candidate_index: None,
        winner_archive: None,
        winner_files: Default::default(),
        created_at_ms: 0,
        updated_at_ms: 0,
    }
}

fn job_with_candidate_errors() -> ControlCommand {
    let mut job = job_record();
    job.status = JobRunStatus::Verifying;
    job.candidate_count = 4;
    job.candidate_capsule_ids = (0..4)
        .map(|i| CapsuleId::new(format!("candidate-{i}")))
        .collect();
    job.execution.candidate_errors = [(0, "driver failed".into()), (3, "timeout".into())].into();
    ControlCommand::Job {
        mutation: Box::new(JobMutation::Advance {
            record: Box::new(job),
            event: "verifying".into(),
            detail: json!({}),
        }),
    }
}

#[test]
fn candidate_errors_round_trip_in_tagged_job_command() {
    let command = job_with_candidate_errors();
    let bytes = serde_json::to_vec(&command).unwrap();
    let json: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        json["mutation"]["Advance"]["record"]["execution"]["candidateErrors"],
        json!({"0": "driver failed", "3": "timeout"})
    );
    assert_eq!(
        serde_json::from_slice::<ControlCommand>(&bytes).unwrap(),
        command
    );
}

#[tokio::test]
async fn candidate_errors_survive_wal_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let entry = batch(1, 1, vec![job_with_candidate_errors()]);
    let mut store = FileRaftLogStore::open(dir.path()).unwrap();
    store.save_vote(&Vote::new_committed(1, 1)).await.unwrap();
    store.blocking_append([entry.clone()]).await.unwrap();
    drop(store);

    let mut reopened = FileRaftLogStore::open(dir.path()).unwrap();
    assert_eq!(reopened.try_get_log_entries(1..=1).await.unwrap(), [entry]);
}

fn job_commands() -> [ControlCommand; 2] {
    let mut job = job_record();
    let submit = JobMutation::Submit {
        record: Box::new(job.clone()),
        idempotency_key: None,
        digest: digest("submission"),
        budget: 1_000,
    };
    job.status = JobRunStatus::Completed;
    job.winning_candidate_index = Some(0);
    job.execution.snapshot_sha256 = Some(digest("workspace-0"));
    job.execution.diff_sha256 = Some(digest("diff"));
    job.winner_archive = Some(WinnerArchive {
        job_id: job.job_id.clone(),
        winning_candidate_index: 0,
        snapshot_dir: format!("cas/{}", digest("workspace-0")).into(),
        manifest_path: format!("cas/{}", digest("manifest")).into(),
        diff_path: format!("cas/{}", digest("diff")).into(),
        workspace_digest: digest("workspace-tree"),
        diff: WorkspaceDiff {
            entries: vec![],
            diff_digest: digest("diff"),
        },
    });
    let advance = JobMutation::Advance {
        record: Box::new(job),
        event: "winnerArchived".into(),
        detail: json!({}),
    };
    [submit, advance].map(|mutation| ControlCommand::Job {
        mutation: Box::new(mutation),
    })
}

fn pool_command(pool_id: &str) -> ControlCommand {
    ControlCommand::CreateBudgetPool {
        spec: BudgetPoolSpec {
            namespace: Namespace::new("tenant-a"),
            pool_id: BudgetPoolId::new(pool_id),
            max_cost_micro_usd: 1_000_000,
            pricing_version: PricingCatalog::default_catalog().version,
        },
    }
}

async fn write_round(control: &ControlService, round: u64) {
    let namespace = Namespace::new("tenant-a");
    let capsule_id = CapsuleId::new("candidate");
    let pool_id = BudgetPoolId::new("candidate-pool");
    let operation_id = OperationId::new(format!("operation-{round}"));
    let sha = digest(&format!("workspace-{round}"));
    let commands = [
        pool_command(&format!("round-{round}")),
        cas_location(&sha),
        ControlCommand::RecordWorkspaceSnapshot {
            namespace: namespace.clone(),
            snapshot_id: format!("snap_{}", &sha[..16]),
            sha256: sha,
            source_capsule: Some(capsule_id.clone()),
        },
        ControlCommand::ReserveBudget {
            req: Box::new(BudgetReservationRequest {
                namespace: namespace.clone(),
                operation_id: operation_id.clone(),
                pool_id: pool_id.clone(),
                capsule_id: capsule_id.clone(),
                epoch: Epoch(1),
                pricing_version: PricingCatalog::default_catalog().version,
                conservative_max_micro_usd: 10,
            }),
        },
        ControlCommand::SettleBudget {
            req: Box::new(BudgetSettlementRequest {
                namespace,
                operation_id,
                pool_id,
                capsule_id,
                actual_micro_usd: 3,
            }),
        },
    ];
    for command in commands {
        control.propose(command).await.unwrap();
    }
}

async fn boot_cluster(root: &Path) -> (Vec<Arc<RaftControlNode>>, Arc<ControlService>) {
    let mut nodes = Vec::new();
    for id in 1..=3 {
        let mut cfg = RaftControlConfig::single_node(
            root.join(format!("node-{id}")),
            "127.0.0.1:0".parse().unwrap(),
        );
        cfg.node_id = id;
        nodes.push(
            RaftControlNode::start(cfg, Arc::new(SystemClock), NetworkFaultController::new())
                .await
                .unwrap(),
        );
    }
    let peers = nodes
        .iter()
        .map(|node| {
            (
                node.node_id(),
                RaftPeerNode::new(node.bound_addr().to_string()),
            )
        })
        .collect();
    nodes[0].initialize_cluster(peers).await.unwrap();
    let leader = nodes[0]
        .wait_for_leader(Duration::from_secs(10))
        .await
        .unwrap();
    let gateway = nodes.iter().find(|n| n.node_id() != leader).unwrap();
    gateway
        .wait_for_leader(Duration::from_secs(10))
        .await
        .unwrap();
    let control = ControlService::new_with_raft(gateway.clone(), CapsuleTokenSigner::generate());
    (nodes, control)
}

// Compare the public manifest with SQL read independently from the downloaded bytes.
fn verify_projection(path: &Path, manifest: &BackupCutpointManifest) {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let check: String = db
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(check, "ok");
    let version: String = db
        .query_row("SELECT sqlite_version()", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, manifest.sqlite_version);
    for (key, expected) in [
        ("last_applied", json!(manifest.last_applied)),
        ("last_membership", json!(manifest.last_membership)),
    ] {
        let raw: String = db
            .query_row(
                "SELECT meta_value FROM raft_meta WHERE meta_key=?",
                [key],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&raw).unwrap(),
            expected,
            "{key}"
        );
    }
    assert_eq!(
        manifest
            .last_membership
            .membership()
            .voter_ids()
            .collect::<Vec<_>>(),
        [1, 2, 3]
    );
    let counts = &manifest.table_counts;
    for (table, count) in [
        ("nodes", counts.nodes),
        ("capsules", counts.capsules),
        ("budget_pools", counts.budget_pools),
        ("budget_reservations", counts.budget_reservations),
        ("budget_slices", counts.budget_slices),
        ("fork_operations", counts.fork_operations),
        ("job_runs", counts.job_runs),
        ("workspace_snapshots", counts.workspace_snapshots),
        ("cas_blob_locations", counts.cas_blob_locations),
        ("audit_events", counts.audit_events),
        ("api_keys", counts.api_keys),
    ] {
        let rows: u64 = db
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, count, "{table}");
    }
    assert_eq!(counts.api_keys, 2);
    assert_eq!(counts.capsules, 1);
    assert!(counts.budget_reservations >= 1);

    let mut cas = db
        .prepare(
            "SELECT sha256, snapshot_id, bytes, replicas_json, s3_key, preserved_git, updated_at_ms
                              FROM cas_blob_locations ORDER BY sha256",
        )
        .unwrap();
    let placements = cas
        .query_map([], |r| {
            Ok(karyon_control::CasBlobLocation {
                sha256: r.get(0)?,
                snapshot_id: r.get(1)?,
                bytes: r.get(2)?,
                replicas: serde_json::from_str(&r.get::<_, String>(3)?).unwrap(),
                s3_key: r.get(4)?,
                preserved_git: r.get(5)?,
                updated_at_ms: r.get(6)?,
            })
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(placements, manifest.cas_blob_locations);
    let known: BTreeSet<_> = placements.iter().map(|p| p.sha256.clone()).collect();
    let mut refs = BTreeSet::new();
    let mut snapshots = db
        .prepare(
            "SELECT namespace, snapshot_id, sha256, source_capsule, recorded_at_ms
        FROM workspace_snapshots ORDER BY namespace,snapshot_id,source_capsule",
        )
        .unwrap();
    let snapshots = snapshots
        .query_map([], |r| {
            let source: String = r.get(3)?;
            Ok(karyon_control::recovery::BackupWorkspaceSnapshotRef {
                namespace: Namespace::new(r.get::<_, String>(0)?),
                snapshot_id: r.get(1)?,
                sha256: r.get(2)?,
                source_capsule: (!source.is_empty()).then(|| CapsuleId::new(source)),
                recorded_at_ms: r.get(4)?,
            })
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(snapshots, manifest.workspace_snapshots);
    refs.extend(snapshots.into_iter().map(|s| s.sha256));
    assert_eq!(manifest.job_winners.len(), 1);
    let job = &manifest.job_winners[0];
    let job_json: String = db
        .query_row(
            "SELECT record FROM job_runs WHERE id='fixture-job'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let record: JobRunRecord = serde_json::from_str(&job_json).unwrap();
    assert_eq!(job.job_id, record.job_id);
    assert_eq!(job.namespace, record.namespace);
    assert_eq!(job.updated_at_ms, record.updated_at_ms);
    assert_eq!(job.status, JobRunStatus::Completed);
    assert_eq!(job.winning_candidate_index, Some(0));
    assert_eq!(job.winner_capsule_id, Some(CapsuleId::new("candidate")));
    assert_eq!(job.workspace_digest, Some(digest("workspace-tree")));
    assert_eq!(job.snapshot_sha256, Some(digest("workspace-0")));
    assert_eq!(job.diff_sha256, Some(digest("diff")));
    assert_eq!(job.manifest_sha256, Some(digest("manifest")));
    refs.extend([digest("workspace-0"), digest("diff"), digest("manifest")]);
    assert!(refs.is_subset(&known));
    assert_eq!(
        refs.into_iter().collect::<Vec<_>>(),
        manifest.referenced_cas_digests
    );
}

async fn verify_downloads(
    client: &Client,
    base: &str,
    admin_token: &str,
    manifest: &BackupCutpointManifest,
    image: &Path,
) {
    let paths = &manifest.download_paths;
    assert_eq!(
        paths.manifest,
        format!("/v1/cluster/backup-cutpoints/{}", manifest.cutpoint_id)
    );
    assert_eq!(paths.sqlite, format!("{}?download=sqlite", paths.manifest));
    assert_eq!(paths.zstd, format!("{}?download=zstd", paths.manifest));
    let get = |path: &str| client.get(format!("{base}{path}")).bearer_auth(admin_token);
    let actual: BackupCutpointManifest = get(&paths.manifest)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(&actual, manifest);
    let mut decoded = Vec::new();
    for (path, mime, len, hash) in [
        (
            &paths.zstd,
            "application/zstd",
            manifest.snapshot_zst_bytes,
            &manifest.snapshot_zst_sha256,
        ),
        (
            &paths.sqlite,
            "application/vnd.sqlite3",
            manifest.projection_bytes,
            &manifest.projection_sha256,
        ),
    ] {
        let response = get(path).send().await.unwrap().error_for_status().unwrap();
        let headers = response.headers();
        assert_eq!(headers["content-type"], mime);
        assert_eq!(
            headers["x-karyon-cutpoint-id"],
            manifest.cutpoint_id.as_str()
        );
        assert_eq!(
            headers["x-karyon-projection-sha256"],
            manifest.projection_sha256.as_str()
        );
        if path == &paths.zstd {
            assert_eq!(
                headers["x-karyon-snapshot-sha256"],
                manifest.snapshot_zst_sha256.as_str()
            );
        }
        let bytes = response.bytes().await.unwrap();
        assert_eq!(bytes.len() as u64, len);
        assert_eq!(&hex::encode(Sha256::digest(&bytes)), hash);
        if path == &paths.zstd {
            decoded = zstd::stream::decode_all(bytes.as_ref()).unwrap();
        } else {
            assert_eq!(bytes.as_ref(), decoded.as_slice());
            fs::write(image, &bytes).unwrap();
        }
    }
    verify_projection(image, manifest);
}

async fn verify_restore(
    cutpoint: &Path,
    target: &Path,
    exported_db: &Path,
    manifest: &BackupCutpointManifest,
) {
    let restored = restore_backup_cutpoint_to_state_dir(cutpoint, target, Some(42)).unwrap();
    assert_eq!(&restored, manifest);
    assert!(matches!(
        restore_backup_cutpoint_to_state_dir(cutpoint, target, Some(42)),
        Err(ControlError::Conflict(_))
    ));
    let path = target.join("control.sqlite");
    let engine = StateEngine::open(&path, Arc::new(SystemClock)).unwrap();
    let snapshots = target.join("raft-node-42").join("snapshots");
    let mut sm = SqliteRaftStateMachine::open(Arc::new(engine), &snapshots).unwrap();
    assert_eq!(
        sm.applied_state().await.unwrap(),
        (manifest.last_applied, manifest.last_membership.clone())
    );
    let current = sm.get_current_snapshot().await.unwrap().unwrap();
    assert_eq!(current.meta.snapshot_id, manifest.snapshot_id);
    assert_eq!(
        hex::encode(Sha256::digest(current.snapshot.get_ref())),
        manifest.snapshot_zst_sha256
    );

    let db = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    db.execute(
        "ATTACH DATABASE ?1 AS exported",
        [exported_db.to_str().unwrap()],
    )
    .unwrap();
    // Match every column, including ledger totals, per-operation settlements, and winner JSON.
    for table in [
        "budget_pools",
        "budget_reservations",
        "capsule_budgets",
        "capsules",
        "workspace_snapshots",
        "cas_blob_locations",
        "job_runs",
        "job_events",
        "raft_meta",
    ] {
        for (lhs, rhs) in [("main", "exported"), ("exported", "main")] {
            let sql = format!(
                "SELECT EXISTS(SELECT * FROM {lhs}.{table} EXCEPT SELECT * FROM {rhs}.{table})"
            );
            assert!(
                !db.query_row(&sql, [], |r| r.get::<_, bool>(0)).unwrap(),
                "{lhs}.{table} differs from {rhs}.{table}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backup_cutpoint_export_consistent_under_concurrent_writes_and_restores_empty_state_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let (nodes, control) = boot_cluster(tmp.path()).await;
    let gateway = control.raft().unwrap();
    let auth =
        HttpAuthConfig::with_durable_auth(control.api_keys().clone(), Some("bootstrap".into()));
    let router = build_http_router_with_auth(control.clone(), auth);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let http = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();
    let post = format!("{base}/v1/cluster/backup-cutpoint");
    let lookup = format!("{base}/v1/cluster/backup-cutpoints");
    let issue_token = async |is_admin: bool| {
        let body: Value = client
            .post(format!("{base}/v1/tokens"))
            .bearer_auth("bootstrap")
            .json(&json!({"namespace":"tenant-a","isAdmin":is_admin}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        body["token"].as_str().unwrap().to_owned()
    };
    let admin = issue_token(true).await;
    let tenant = issue_token(false).await;
    let unknown = format!("{lookup}/bcp_{}", "0".repeat(32));
    for request in [client.post(&post), client.get(&unknown)] {
        assert_eq!(
            request.try_clone().unwrap().send().await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            request.bearer_auth(&tenant).send().await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
    }
    for (url, status) in [
        (format!("{lookup}/bad"), StatusCode::BAD_REQUEST),
        (
            format!("{lookup}/..%2Fcontrol.sqlite"),
            StatusCode::BAD_REQUEST,
        ),
        (
            format!("{lookup}/bcp_{}", "A".repeat(32)),
            StatusCode::BAD_REQUEST,
        ),
        (format!("{unknown}?download=tar"), StatusCode::BAD_REQUEST),
        (unknown, StatusCode::NOT_FOUND),
    ] {
        assert_eq!(
            client
                .get(&url)
                .bearer_auth(&admin)
                .send()
                .await
                .unwrap()
                .status(),
            status,
            "{url}"
        );
    }

    for cmd in [
        ControlCommand::RegisterNode {
            node_id: NodeId::new("worker"),
            instance_id: "worker-1".into(),
        },
        pool_command("candidate-pool"),
        ControlCommand::RegisterCapsule {
            capsule_id: CapsuleId::new("candidate"),
            namespace: Namespace::new("tenant-a"),
            node_id: NodeId::new("worker"),
            budget_pool_id: BudgetPoolId::new("candidate-pool"),
            family_baseline_id: "baseline".into(),
            initial_generation_id: "initial".into(),
            epoch: Epoch(1),
        },
        cas_location(&digest("diff")),
        cas_location(&digest("manifest")),
        cas_location(&digest("unreferenced")),
    ] {
        control.propose(cmd).await.unwrap();
    }
    write_round(&control, 0).await;
    let sha = digest("workspace-0");
    control
        .propose(ControlCommand::RecordWorkspaceSnapshot {
            namespace: Namespace::new("tenant-b"),
            snapshot_id: format!("snap_{}", &sha[..16]),
            sha256: sha,
            source_capsule: None,
        })
        .await
        .unwrap();
    for cmd in job_commands() {
        control.propose(cmd).await.unwrap();
    }

    // A committed round separates successive exports; writes continue while each request runs.
    let (committed, mut progress) = tokio::sync::watch::channel(0);
    let writer = control.clone();
    let writes = tokio::spawn(async move {
        for round in 1.. {
            write_round(&writer, round).await;
            if committed.send(round).is_err() {
                break;
            }
        }
    });
    let mut cutpoints: Vec<BackupCutpointManifest> = Vec::new();
    for _ in 0..3 {
        progress.borrow_and_update();
        tokio::time::timeout(Duration::from_secs(15), progress.changed())
            .await
            .unwrap()
            .unwrap();
        cutpoints.push(
            client
                .post(&post)
                .bearer_auth(&admin)
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap(),
        );
    }
    drop(progress);
    writes.await.unwrap();
    for pair in cutpoints.windows(2) {
        assert_ne!(pair[0].cutpoint_id, pair[1].cutpoint_id);
        assert!(pair[0].last_applied < pair[1].last_applied);
    }
    for cut in &cutpoints {
        assert_eq!(cut.format_version, 1);
        assert_eq!(cut.software_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(cut.cluster_id, gateway.cluster_id());
        assert_eq!(cut.cluster_name, gateway.cluster_name());
        assert_eq!(cut.server_raft_id, Some(gateway.node_id()));
        assert!(cut.created_at_ms > 0);
        let image = tmp.path().join(format!("{}.sqlite", cut.cutpoint_id));
        verify_downloads(&client, &base, &admin, cut, &image).await;
    }
    let cut = &cutpoints[0];
    let dir = tmp
        .path()
        .join(format!("node-{}", gateway.node_id()))
        .join("backup-cutpoints")
        .join(&cut.cutpoint_id);
    verify_restore(
        &dir,
        &tmp.path().join("restored"),
        &tmp.path().join(format!("{}.sqlite", cut.cutpoint_id)),
        cut,
    )
    .await;
    let blob_path = Path::new(&cut.projection_path);
    assert_eq!(blob_path.parent(), Some(dir.join("snapshot").as_path()));
    let mut bytes = fs::read(blob_path).unwrap();
    bytes[0] ^= 1;
    fs::write(blob_path, bytes).unwrap();
    let response = client
        .get(format!("{base}{}", cut.download_paths.manifest))
        .bearer_auth(&admin)
        .send()
        .await
        .unwrap();
    assert!(!response.status().is_success());
    assert!(
        restore_backup_cutpoint_to_state_dir(&dir, &tmp.path().join("corrupt-restore"), None)
            .is_err()
    );
    http.abort();
    for node in &nodes {
        node.shutdown().await;
    }
}

#[tokio::test]
async fn backup_cutpoint_rejects_dangling_cas_reference() {
    let tmp = tempfile::tempdir().unwrap();
    let engine =
        StateEngine::open(&tmp.path().join("control.sqlite"), Arc::new(SystemClock)).unwrap();
    let control = ControlService::new(Arc::new(engine), CapsuleTokenSigner::generate());
    for cmd in job_commands() {
        control.propose(cmd).await.unwrap();
    }
    for missing in ["workspace-0", "diff", "manifest"] {
        let sha = digest(missing);
        let error = control
            .export_backup_cutpoint()
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("dangling")
                && error.contains("CAS reference")
                && error.contains("fixture-job")
                && error.contains(&sha),
            "{error}"
        );
        control.propose(cas_location(&sha)).await.unwrap();
    }
    let fixed = control.export_backup_cutpoint().await.unwrap();
    assert_eq!(fixed.referenced_cas_digests.len(), 3);

    // Model an old or externally damaged projection that bypassed referential checks.
    let db = Connection::open(tmp.path().join("control.sqlite")).unwrap();
    db.pragma_update(None, "foreign_keys", false).unwrap();
    let missing = digest("missing-workspace");
    db.execute(
        "INSERT INTO workspace_snapshots VALUES ('tenant-a', 'missing', ?1, '', 7)",
        [&missing],
    )
    .unwrap();
    let error = control
        .export_backup_cutpoint()
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("dangling workspace snapshot CAS reference") && error.contains(&missing),
        "{error}"
    );
    control.propose(cas_location(&missing)).await.unwrap();
    db.execute("UPDATE job_runs SET record='{' WHERE id='fixture-job'", [])
        .unwrap();
    assert!(matches!(
        control.export_backup_cutpoint().await,
        Err(ControlError::JsonMsg(_))
    ));
    assert_eq!(
        fs::read_dir(tmp.path().join("backup-cutpoints"))
            .unwrap()
            .count(),
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "host-dependent performance gate; run in release mode on a native Linux filesystem"]
async fn backup_cutpoint_export_and_raft_write_p95_at_10000_rows() {
    const PLACEMENTS: u64 = 10_000;
    const SAMPLES: usize = 200;
    let tmp = tempfile::tempdir().unwrap();
    let (nodes, _) = boot_cluster(tmp.path()).await;
    let leader = nodes.iter().find(|n| n.is_leader()).unwrap();
    let control = ControlService::new_with_raft(leader.clone(), CapsuleTokenSigner::generate());
    for first in (0..PLACEMENTS).step_by(100) {
        let commands = (first..first + 100)
            .map(|i| TimestampedCommand {
                timestamp_ms: i as i64,
                command: cas_location(&digest(&format!("placement-{i}"))),
            })
            .collect();
        let response = leader
            .raft()
            .client_write(RaftBatchRequest { commands })
            .await
            .unwrap();
        assert_eq!(response.data.results.len(), 100);
        for result in response.data.results {
            result.unwrap();
        }
    }

    // Re-acknowledge the same placement in both runs so the table size stays fixed.
    let command = cas_location(&digest("placement-0"));
    let write = || async {
        let start = Instant::now();
        leader.propose(command.clone()).await.unwrap();
        start.elapsed()
    };
    for _ in 0..20 {
        write().await;
    }
    let mut baseline = Vec::new();
    for _ in 0..SAMPLES {
        baseline.push(write().await);
    }
    let mut during = Vec::new();
    let mut durations = Vec::new();
    while during.len() < SAMPLES {
        let (finished, mut done) = tokio::sync::oneshot::channel();
        let export = async {
            let start = Instant::now();
            let manifest = control.export_backup_cutpoint().await.unwrap();
            durations.push(start.elapsed());
            finished.send(()).unwrap();
            assert_eq!(manifest.table_counts.cas_blob_locations, PLACEMENTS);
        };
        let measure = async {
            // Complete and count writes that straddle the end of an export.
            while done.try_recv().is_err() {
                during.push(write().await);
            }
        };
        tokio::join!(export, measure);
    }
    let p95 = |samples: &mut [Duration]| {
        samples.sort_unstable();
        samples[(samples.len() * 95).div_ceil(100) - 1]
    };
    let baseline = p95(&mut baseline);
    let during = p95(&mut during);
    let slowest = *durations.iter().max().unwrap();
    eprintln!(
        "10,000 CAS placements, {} exports, slowest {slowest:?}, Raft write p95 baseline {baseline:?}, during export {during:?}",
        durations.len()
    );
    for node in &nodes {
        node.shutdown().await;
    }
    assert!(slowest < Duration::from_secs(2), "export took {slowest:?}");
    assert!(
        during <= baseline.mul_f64(1.30),
        "write p95 increased from {baseline:?} to {during:?}"
    );
}

#[tokio::test]
async fn backup_cutpoint_rejects_inconsistent_manifest_metadata() {
    use karyon_control::recovery::BackupCutpointDownloadFormat;

    let tmp = tempfile::tempdir().unwrap();
    let engine =
        StateEngine::open(&tmp.path().join("control.sqlite"), Arc::new(SystemClock)).unwrap();
    let service = ControlService::new(Arc::new(engine), CapsuleTokenSigner::generate());
    let mut manifest = service.export_backup_cutpoint().await.unwrap();
    let id = manifest.cutpoint_id.clone();
    let dir = tmp.path().join("backup-cutpoints").join(&id);
    let path = dir.join("manifest.json");

    let original_hash = std::mem::replace(&mut manifest.projection_sha256, "0".repeat(64));
    fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    assert!(matches!(
        service
            .read_backup_cutpoint_artifact(&id, BackupCutpointDownloadFormat::Sqlite)
            .await,
        Err(ControlError::InvalidState(_))
    ));
    let target = tmp.path().join("restored");
    assert!(matches!(
        restore_backup_cutpoint_to_state_dir(&dir, &target, None),
        Err(ControlError::InvalidState(_))
    ));
    assert!(!target.join("control.sqlite").exists());

    manifest.projection_sha256 = original_hash;
    manifest.last_applied = Some(LogId::new(CommittedLeaderId::new(1, 1), 42));
    fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    assert!(matches!(
        service.get_backup_cutpoint(&id).await,
        Err(ControlError::InvalidState(_))
    ));
}

#[test]
fn backup_cutpoint_openapi_documents_endpoints() {
    let spec: Value = serde_json::from_str(&karyon_schema::export_openapi_json()).unwrap();
    for (method, path) in [
        ("post", "/v1/cluster/backup-cutpoint"),
        ("get", "/v1/cluster/backup-cutpoints/{id}"),
    ] {
        let op = &spec["paths"][path][method];
        assert_eq!(
            op["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/BackupCutpointManifest"
        );
        assert_eq!(op["security"], json!([{"bearerAuth":[]}]));
    }
    for schema in [
        "BackupCutpointDownloadPaths",
        "BackupTableCounts",
        "BackupCasBlobLocation",
        "BackupWorkspaceSnapshotRef",
        "BackupJobWinnerRef",
        "BackupCutpointManifest",
    ] {
        assert!(
            spec["components"]["schemas"][schema]["properties"].is_object(),
            "{schema}"
        );
    }
}

use karyon_control::CommandOutput;
use karyon_control::command::ArchivePrunePolicy;
use karyon_control::reconciler::service_ledger::ServiceCommand;
use retention_fixture as fixture;

fn batch(index: u64, now: i64, commands: Vec<ControlCommand>) -> Entry<KaryonRaftTypeConfig> {
    Entry {
        log_id: LogId::new(CommittedLeaderId::new(1, 1), index),
        payload: EntryPayload::Normal(RaftBatchRequest {
            commands: commands
                .into_iter()
                .map(|command| TimestampedCommand {
                    timestamp_ms: now,
                    command,
                })
                .collect(),
        }),
    }
}

async fn apply(
    sm: &mut SqliteRaftStateMachine,
    entry: Entry<KaryonRaftTypeConfig>,
) -> Vec<CommandOutput> {
    sm.apply([entry])
        .await
        .unwrap()
        .pop()
        .unwrap()
        .results
        .into_iter()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn alert(i: u64) -> ControlCommand {
    // Deterministic, distinct 512–960 byte payloads survive compression realistically.
    let body: String = (0..8 + i % 8)
        .map(|block| digest(&format!("{i}/{block}")))
        .collect();
    ControlCommand::Service(Box::new(ServiceCommand::Ingest {
        key: fixture::binding(),
        event_id: format!("event-{i}"),
        payload: json!({"body": body}),
    }))
}

async fn populate(sm: &mut SqliteRaftStateMachine, aged: u64, recent: u64) -> u64 {
    apply(
        sm,
        batch(
            1,
            1,
            vec![
                ControlCommand::RegisterNode {
                    node_id: NodeId::new("worker"),
                    instance_id: "disk".into(),
                },
                fixture::create_inbox(),
                fixture::register("consumer", "work"),
            ],
        ),
    )
    .await;
    let mut index = 1;
    for start in (0..aged).step_by(200) {
        let commands = (start..aged.min(start + 200))
            .flat_map(|i| [fixture::audit(&format!("audit-{i}")), alert(i)])
            .collect();
        index += 1;
        apply(sm, batch(index, 10, commands)).await;
    }
    index += 1;
    apply(
        sm,
        batch(
            index,
            10,
            vec![
                fixture::bind_inbox(),
                ControlCommand::Service(Box::new(ServiceCommand::Ack {
                    key: fixture::binding(),
                    epoch: Epoch(1),
                    previous: 0,
                    through: aged,
                })),
            ],
        ),
    )
    .await;
    index += 1;
    let tail = (aged..aged + recent)
        .flat_map(|i| [fixture::audit(&format!("audit-{i}")), alert(i)])
        .collect();
    apply(sm, batch(index, 100, tail)).await;
    index
}

fn prune() -> ControlCommand {
    ControlCommand::PruneArchivedHistory {
        policy: ArchivePrunePolicy {
            audit_retention_ms: Some(50),
            service_inbox_retention_ms: Some(50),
            ..ArchivePrunePolicy::prune_all_before_now(Some("archive-1".into()))
        },
    }
}

// Preserve native SQLite types (including every digest byte) and row order when comparing replicas.
fn history_tables(db: &Connection) -> Vec<Vec<Vec<rusqlite::types::Value>>> {
    [
        "audit_archive_checkpoints",
        "audit_events",
        "service_binding_records",
        "service_events",
        "service_alert_inbox",
        "service_alert_tombstones",
        "job_runs",
        "job_events",
        "job_idempotency_tombstones",
        "acquire_requests",
        "acquire_idempotency_tombstones",
        "fork_operations",
        "fork_idempotency_tombstones",
        "fork_queue_watermarks",
        "capsules",
        "budget_pools",
        "budget_reservations",
        "budget_slices",
        "cas_blob_locations",
        "command_log",
    ]
    .iter()
    .map(|table| {
        let mut stmt = db
            .prepare(&format!("SELECT * FROM {table} ORDER BY rowid"))
            .unwrap();
        let columns = stmt.column_count();
        stmt.query_map([], |r| (0..columns).map(|col| r.get(col)).collect())
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    })
    .collect()
}

#[tokio::test]
async fn prune_archived_history_crash_rollback_and_raft_replay_convergence() {
    let tmp = tempfile::tempdir().unwrap();
    let left = tmp.path().join("leader");
    let right = tmp.path().join("interrupted");
    let mut leader = open(&left);
    let mut replica = open(&right);
    let mut index = populate(&mut leader, 3, 1).await + 1;
    let (job, finish) = fixture::job("archived-job", "params", "candidate");
    apply(
        &mut leader,
        batch(
            index,
            10,
            vec![
                job,
                finish,
                fixture::acquire("archived-acquire", "work", "params"),
                ControlCommand::ReleaseCapsule {
                    capsule_id: CapsuleId::new("archived-acquire"),
                    namespace: fixture::namespace(),
                },
                fixture::enqueue("archived-fork", "consumer", "params"),
                fixture::abort("archived-fork"),
                fixture::reserve("consumer", "work"),
            ],
        ),
    )
    .await;
    let snapshot = leader.build_snapshot().await.unwrap();
    replica
        .install_snapshot(&snapshot.meta, snapshot.snapshot)
        .await
        .unwrap();
    let leader_db = Connection::open(left.join("control.sqlite")).unwrap();
    let replica_db = Connection::open(right.join("control.sqlite")).unwrap();
    let before = history_tables(&replica_db);
    index += 1;
    let log = batch(index, 100, vec![prune()]);
    let applied = apply(&mut leader, log.clone()).await;
    let [CommandOutput::HistoryPruned { summary }] = applied.as_slice() else {
        panic!("missing prune result")
    };
    assert_eq!(
        (
            summary.pruned_audit_events,
            summary.pruned_service_alerts,
            summary.pruned_job_runs,
            summary.pruned_acquire_requests,
            summary.compacted_fork_operations
        ),
        (3, 3, 1, 1, 1)
    );

    // Fail the outer transaction after the prune savepoint was released, just before commit.
    replica_db
        .execute_batch(
            "CREATE TRIGGER interrupt_prune BEFORE UPDATE ON raft_meta
            WHEN NEW.meta_key='last_applied' BEGIN SELECT RAISE(ABORT,'simulated crash'); END;",
        )
        .unwrap();
    assert!(replica.apply([log.clone()]).await.is_err());
    drop(replica);
    assert_eq!(history_tables(&replica_db), before);
    replica_db
        .execute_batch("DROP TRIGGER interrupt_prune")
        .unwrap();
    let mut restarted = open(&right);
    assert_eq!(
        restarted.applied_state().await.unwrap().0,
        snapshot.meta.last_log_id
    );
    assert_eq!(apply(&mut restarted, log).await, applied);
    let after = history_tables(&leader_db);
    assert_eq!(history_tables(&replica_db), after);
    assert_eq!(
        leader.engine().get_raft_meta("projection_seq").unwrap(),
        restarted.engine().get_raft_meta("projection_seq").unwrap()
    );
    assert_eq!(
        leader.engine().verify_audit_log().unwrap(),
        restarted.engine().verify_audit_log().unwrap()
    );
    let repeat = apply(&mut restarted, batch(index + 1, 100, vec![prune()])).await;
    let [CommandOutput::HistoryPruned { summary: again }] = repeat.as_slice() else {
        panic!("missing repeat result")
    };
    assert_eq!(again.audit_checkpoint_hash, summary.audit_checkpoint_hash);
    assert_eq!(
        (
            again.pruned_audit_events,
            again.pruned_service_alerts,
            again.pruned_job_runs,
            again.pruned_acquire_requests,
            again.compacted_fork_operations
        ),
        (0, 0, 0, 0, 0)
    );
    assert_eq!(history_tables(&replica_db), after);
}

async fn median_snapshot(sm: &mut SqliteRaftStateMachine) -> (usize, Duration) {
    let mut times = Vec::new();
    let mut sizes = Vec::new();
    for _ in 0..3 {
        let start = Instant::now();
        let snapshot = sm.build_snapshot().await.unwrap();
        times.push(start.elapsed());
        sizes.push(snapshot.snapshot.get_ref().len());
    }
    sizes.sort_unstable();
    times.sort_unstable();
    (sizes[1], times[1])
}

#[tokio::test]
#[ignore = "host-dependent performance gate; run in release mode on a native Linux filesystem"]
async fn prune_archived_history_20000_rows_snapshot_size_and_build_time_perf_gate() {
    let tmp = tempfile::tempdir().unwrap();
    let mut leader = open(&tmp.path().join("leader"));
    let index = populate(&mut leader, 10_000, 20).await + 1;
    assert_eq!(leader.engine().command_log_len().unwrap(), 0);
    let (pre_bytes, pre_build) = median_snapshot(&mut leader).await;
    let result = apply(&mut leader, batch(index, 100, vec![prune()])).await;
    let [CommandOutput::HistoryPruned { summary }] = result.as_slice() else {
        panic!("missing prune result")
    };
    assert_eq!(
        (
            summary.pruned_audit_events,
            summary.pruned_service_alerts,
            summary.skipped_unacknowledged_service_alerts
        ),
        (10_000, 10_000, 20)
    );
    let (post_bytes, post_build) = median_snapshot(&mut leader).await;
    println!(
        "median of 3 snapshots: {pre_bytes} -> {post_bytes} bytes; build {pre_build:?} -> {post_build:?}"
    );
    assert!(post_bytes <= pre_bytes * 50 / 100);
    assert!(post_build <= pre_build * 70 / 100);

    let snapshot = leader.get_current_snapshot().await.unwrap().unwrap();
    let follower_dir = tmp.path().join("fresh-follower");
    let mut follower = open(&follower_dir);
    follower
        .install_snapshot(&snapshot.meta, snapshot.snapshot)
        .await
        .unwrap();
    assert_eq!(follower.engine().verify_audit_log().unwrap().0, 20);
    assert_eq!(
        follower
            .engine()
            .audit_archive_checkpoint()
            .unwrap()
            .unwrap()
            .archived_through_seq,
        10_000
    );
    let replay = apply(&mut follower, batch(index + 1, 101, vec![alert(0)])).await;
    assert_eq!(
        replay,
        vec![CommandOutput::ServiceEventAccepted {
            seq: 1,
            replay: true
        }]
    );
    let db = Connection::open(follower_dir.join("control.sqlite")).unwrap();
    let mut stmt = db
        .prepare("SELECT event_id FROM service_alert_inbox ORDER BY seq")
        .unwrap();
    let ids = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(
        ids,
        (10_000..10_020)
            .map(|i| format!("event-{i}"))
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn prune_retention_floors_and_projection_sequence_survive_mode_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let mut sm = open(tmp.path());
    let engine = sm.engine().clone();
    let db = Connection::open(tmp.path().join("control.sqlite")).unwrap();
    let standalone = [
        (fixture::audit("first"), 10),
        (fixture::audit("newer"), 90),
        (fixture::audit("late old timestamp"), 20),
    ];
    let recorded = engine
        .apply_batch_deterministic(&standalone, None, None)
        .unwrap()
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let CommandOutput::AuditEventRecorded { event: first } = &recorded[0] else {
        panic!("expected audit head")
    };
    let mut policy: ArchivePrunePolicy = serde_json::from_value(json!({})).unwrap();
    policy.audit_retention_ms = Some(50);
    policy.audit_keep_min_rows = u64::MAX;
    let guarded = apply(
        &mut sm,
        batch(
            1,
            100,
            vec![ControlCommand::PruneArchivedHistory {
                policy: policy.clone(),
            }],
        ),
    )
    .await;
    assert!(
        matches!(&guarded[..], [CommandOutput::HistoryPruned {summary}] if summary.pruned_audit_events == 0)
    );
    policy.audit_keep_min_rows = 1;
    let pruned = apply(
        &mut sm,
        batch(
            2,
            100,
            vec![ControlCommand::PruneArchivedHistory {
                policy: policy.clone(),
            }],
        ),
    )
    .await;
    assert!(
        matches!(&pruned[..], [CommandOutput::HistoryPruned {summary}] if summary.pruned_audit_events == 1)
    );
    assert_eq!(
        engine
            .audit_archive_checkpoint()
            .unwrap()
            .unwrap()
            .checkpoint_hash,
        first.entry_hash
    );
    assert_eq!(engine.verify_audit_log().unwrap().0, 2);
    policy.audit_retention_ms = Some(0);
    let pruned = apply(
        &mut sm,
        batch(
            3,
            100,
            vec![ControlCommand::PruneArchivedHistory { policy }],
        ),
    )
    .await;
    assert!(
        matches!(&pruned[..], [CommandOutput::HistoryPruned {summary}] if summary.pruned_audit_events == 1)
    );
    assert_eq!(engine.verify_audit_log().unwrap().0, 1);
    assert_eq!(engine.command_log_len().unwrap(), 3);
    assert_eq!(
        engine.get_raft_meta("projection_seq").unwrap().as_deref(),
        Some("6")
    );
    engine.apply(fixture::audit("standalone resumed")).unwrap();
    let seq: u64 = db
        .query_row("SELECT MAX(seq) FROM command_log", [], |r| r.get(0))
        .unwrap();
    assert_eq!(seq, 7);
}

#[test]
fn audit_checkpoint_rejects_malformed_anchors_and_leading_gaps() {
    use karyon_control::audit::{
        AuditChainCheckpoint, GENESIS_AUDIT_HASH, seal_audit_event,
        verify_audit_chain_from_checkpoint,
    };
    let ControlCommand::RecordAuditEvent { input } = fixture::audit("gap") else {
        unreachable!()
    };
    let events = [seal_audit_event(3, 10, GENESIS_AUDIT_HASH, *input)];
    assert!(verify_audit_chain_from_checkpoint(&events, None).is_err());
    let mut cp = AuditChainCheckpoint {
        archived_through_seq: 1,
        checkpoint_hash: GENESIS_AUDIT_HASH.into(),
        archived_at_ms: 5,
        archive_cutpoint_id: None,
    };
    assert!(verify_audit_chain_from_checkpoint(&events, Some(&cp)).is_err());
    cp.archived_through_seq = 2;
    verify_audit_chain_from_checkpoint(&events, Some(&cp)).unwrap();
    cp.archived_through_seq = 0;
    assert!(verify_audit_chain_from_checkpoint(&[], Some(&cp)).is_err());
    cp.archived_through_seq = 2;
    for bad in ["A".repeat(64), "z".repeat(64), "0".repeat(63)] {
        cp.checkpoint_hash = bad;
        assert!(verify_audit_chain_from_checkpoint(&[], Some(&cp)).is_err());
    }
}

#[tokio::test]
async fn legacy_inbox_retains_acknowledged_floor_and_sse_cursor_after_prune() {
    let tmp = tempfile::tempdir().unwrap();
    let mut sm = open(tmp.path());
    let index = populate(&mut sm, 3, 1).await;
    drop(sm);
    let path = tmp.path().join("control.sqlite");
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "ALTER TABLE service_alert_inbox DROP COLUMN received_at_ms;
        ALTER TABLE service_events DROP COLUMN created_at_ms;
        DROP TABLE service_alert_tombstones;",
    )
    .unwrap();
    drop(db);
    let mut sm = open(tmp.path());
    let db = Connection::open(&path).unwrap();
    let latest: i64 = db
        .query_row("SELECT MAX(seq) FROM service_events", [], |r| r.get(0))
        .unwrap();
    let mut policy: ArchivePrunePolicy = serde_json::from_value(json!({
        "serviceInboxRetentionMs": 0, "serviceInboxKeepMinPerBinding": 2
    }))
    .unwrap();
    let out = apply(
        &mut sm,
        batch(
            index + 1,
            100,
            vec![ControlCommand::PruneArchivedHistory {
                policy: policy.clone(),
            }],
        ),
    )
    .await;
    assert!(matches!(&out[..], [CommandOutput::HistoryPruned {summary}]
        if summary.pruned_service_alerts == 1 && summary.skipped_unacknowledged_service_alerts == 1
            && summary.pruned_audit_events == 0));
    let retained: Vec<u64> = db
        .prepare("SELECT seq FROM service_alert_inbox ORDER BY seq")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(retained, [2, 3, 4]);
    policy.service_inbox_keep_min_per_binding = 0;
    apply(
        &mut sm,
        batch(
            index + 2,
            101,
            vec![
                ControlCommand::Service(Box::new(ServiceCommand::Ack {
                    key: fixture::binding(),
                    epoch: Epoch(1),
                    previous: 3,
                    through: 4,
                })),
                ControlCommand::PruneArchivedHistory { policy },
                alert(4),
            ],
        ),
    )
    .await;
    let next: i64 = db
        .query_row("SELECT seq FROM service_events", [], |r| r.get(0))
        .unwrap();
    assert_eq!(next, latest + 2);
}

mod retention_fixture {
    use super::*;
    use karyon_control::CommandOutput;
    use karyon_control::reconciler::service_ledger::{BindingKey, ServiceCommand, ServiceKey};
    use karyon_schema::{
        AgentServiceSpec, AuditEventKind, AuditRecordInput, CapsuleSpec, DriverCheckpoint, ForkKey,
        ForkStageTimingsUs, ForkStorageReceipt, WorkloadId,
    };

    pub(super) fn namespace() -> Namespace {
        Namespace::new("tenant-a")
    }

    pub(super) fn audit(label: &str) -> ControlCommand {
        ControlCommand::RecordAuditEvent {
            input: Box::new(AuditRecordInput {
                namespace: namespace(),
                capsule_id: None,
                actor: label.into(),
                kind: AuditEventKind::GitPush,
                traceparent: None,
                subject_fingerprint: None,
                detail: json!({"label":label}),
            }),
        }
    }

    pub(super) fn acquire(id: &str, pool: &str, params: &str) -> ControlCommand {
        ControlCommand::BeginAcquireCapsule {
            idempotency_key: Some(id.into()),
            params_digest: Some(digest(params)),
            capsule_id: CapsuleId::new(id),
            namespace: namespace(),
            node_id: NodeId::new("worker"),
            budget_pool_id: BudgetPoolId::new(pool),
            epoch: Epoch(1),
        }
    }

    pub(super) fn register(id: &str, pool: &str) -> ControlCommand {
        ControlCommand::RegisterCapsule {
            namespace: namespace(),
            capsule_id: CapsuleId::new(id),
            node_id: NodeId::new("worker"),
            budget_pool_id: BudgetPoolId::new(pool),
            family_baseline_id: format!("baseline-{id}"),
            initial_generation_id: format!("initial-{id}"),
            epoch: Epoch(1),
        }
    }

    pub(super) fn reserve(id: &str, pool: &str) -> ControlCommand {
        ControlCommand::ReserveBudget {
            req: Box::new(BudgetReservationRequest {
                namespace: namespace(),
                operation_id: OperationId::new(id),
                pool_id: BudgetPoolId::new(pool),
                capsule_id: CapsuleId::new(id),
                epoch: Epoch(1),
                pricing_version: PricingCatalog::default_catalog().version,
                conservative_max_micro_usd: 10,
            }),
        }
    }

    pub(super) fn job(id: &str, params: &str, candidate: &str) -> (ControlCommand, ControlCommand) {
        let [mut submit, mut finish] = job_commands();
        for cmd in [&mut submit, &mut finish] {
            let ControlCommand::Job { mutation } = cmd else {
                unreachable!()
            };
            let record = match &mut **mutation {
                JobMutation::Submit {
                    record,
                    idempotency_key,
                    digest: d,
                    ..
                } => {
                    *idempotency_key = Some(id.into());
                    *d = digest(params);
                    record
                }
                JobMutation::Advance { record, .. } => {
                    // Only "cas" owns a winner that refers to the published manifest.
                    if id != "cas" {
                        record.winner_archive = None;
                    }
                    record
                }
                _ => unreachable!(),
            };
            record.job_id = id.into();
            record.budget_pool_id = BudgetPoolId::new(format!("pool-{id}"));
            record.candidate_capsule_ids = vec![CapsuleId::new(candidate)];
        }
        (submit, finish)
    }

    pub(super) fn enqueue(id: &str, parent: &str, params: &str) -> ControlCommand {
        ControlCommand::EnqueueFork {
            fork_key: ForkKey::new(namespace(), id),
            parent_id: CapsuleId::new(parent),
            params_digest: digest(params),
            preallocated_child_id: CapsuleId::new(format!("child-{id}")),
            timeout_ms: 60_000,
        }
    }

    pub(super) fn abort(id: &str) -> ControlCommand {
        ControlCommand::AbortFork {
            fork_key: ForkKey::new(namespace(), id),
            parent_epoch: Epoch(1),
            reason: "cancelled".into(),
            parent_recovered: true,
        }
    }

    pub(super) async fn prepare(
        control: &ControlService,
        id: &str,
        parent: &str,
    ) -> (u64, ControlCommand, ControlCommand) {
        let CommandOutput::ForkEnqueued {
            queue_pos,
            promoted_head: Some(head),
            ..
        } = control.propose(enqueue(id, parent, id)).await.unwrap()
        else {
            panic!("fork {id} was not prepared");
        };
        let checkpoint = DriverCheckpoint {
            driver_name: "exec".into(),
            driver_version: "1".into(),
            binary_version: "1".into(),
            session_format_version: "1".into(),
            session_id: None,
            turn_seq: 1,
            workspace_digest: digest(id),
            checkpoint_path: None,
            sessionless: true,
            saved_at_ms: 1,
        };
        let sealed = format!("sealed-{id}");
        let next = format!("next-{id}");
        let child = format!("generation-{id}");
        let receipt_digest = ForkStorageReceipt::compute_digest(
            &head.fork_key,
            &head.parent_id,
            &head.child_id,
            head.parent_generation,
            head.parent_epoch,
            &sealed,
            &next,
            &child,
            &checkpoint,
        );
        let receipt = ForkStorageReceipt {
            fork_key: head.fork_key.clone(),
            parent_id: head.parent_id.clone(),
            child_id: head.child_id.clone(),
            parent_generation: head.parent_generation,
            parent_epoch: head.parent_epoch,
            node_id: head.node_id,
            sealed_generation_id: sealed,
            parent_next_generation_id: next,
            child_generation_id: child,
            family_baseline_id: format!("baseline-{parent}"),
            backend_kind: "overlayfs".into(),
            effective_mount_options: "index=off".into(),
            checkpoint,
            receipt_digest,
        };
        let commit = ControlCommand::CommitFork {
            fork_key: head.fork_key.clone(),
            receipt: Box::new(receipt),
        };
        let ready = ControlCommand::MarkForkReady {
            fork_key: head.fork_key,
            parent_id: head.parent_id,
            child_id: head.child_id,
            parent_epoch: head.parent_epoch,
            timings_us: ForkStageTimingsUs {
                queue_wait_us: 0,
                quiesce_us: 0,
                sync_seal_us: 0,
                stage_mount_us: 0,
                journal_us: 0,
                control_commit_rtt_us: 0,
                activate_us: 0,
                total_node_us: 0,
            },
        };
        (queue_pos, commit, ready)
    }

    pub(super) fn binding() -> BindingKey {
        BindingKey {
            owner: ServiceKey {
                namespace: namespace(),
                service: WorkloadId::new("inbox"),
            },
            dedup: "issues".into(),
        }
    }

    pub(super) fn ingest(id: &str, n: u64) -> ControlCommand {
        ControlCommand::Service(Box::new(ServiceCommand::Ingest {
            key: binding(),
            event_id: id.into(),
            payload: json!({"n": n}),
        }))
    }

    pub(super) async fn ack(control: &ControlService, previous: u64, through: u64) {
        control
            .propose(ControlCommand::RenewNodeLease {
                node_id: NodeId::new("worker"),
                epoch: Epoch(1),
                sample: Default::default(),
            })
            .await
            .unwrap();
        control
            .propose(ControlCommand::Service(Box::new(ServiceCommand::Ack {
                key: binding(),
                epoch: Epoch(1),
                previous,
                through,
            })))
            .await
            .unwrap();
    }

    pub(super) fn create_inbox() -> ControlCommand {
        let owner = binding().owner;
        let create = ServiceCommand::Create {
            spec: Box::new(AgentServiceSpec {
                namespace: owner.namespace,
                workload_id: owner.service,
                template: CapsuleSpec::minimal_for_test("fixture"),
                dedup_key_expression: "key".into(),
            }),
            pool: BudgetPoolId::new("work"),
            max_cost: 1000,
            idle_ttl_ms: 600_000,
            webhook_key: "key".into(),
        };
        ControlCommand::Service(Box::new(create))
    }

    pub(super) fn bind_inbox() -> ControlCommand {
        ControlCommand::Service(Box::new(ServiceCommand::Bind {
            key: binding(),
            epoch: Epoch(1),
            capsule: CapsuleId::new("consumer"),
            node: NodeId::new("worker"),
        }))
    }

    pub(super) async fn seed_inbox(control: &ControlService) {
        for cmd in [
            create_inbox(),
            ingest("old", 1),
            ingest("new", 2),
            bind_inbox(),
        ] {
            control.propose(cmd).await.unwrap();
        }
        ack(control, 0, 1).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prune_archived_history_preserves_idempotency_dedup_audit_chain_and_safety_guards() {
    use karyon_control::BudgetReservationStatus;
    use karyon_schema::{
        BudgetSliceId, BudgetSliceLeaseRequest, CapsuleLifecycle, ForkDecisionStatus, ForkKey,
    };
    use retention_fixture::*;

    let tmp = tempfile::tempdir().unwrap();
    let (nodes, gateway) = boot_cluster(tmp.path()).await;
    let leader = nodes.iter().find(|n| n.is_leader()).unwrap();
    let control = ControlService::new_with_raft(leader.clone(), CapsuleTokenSigner::generate());
    let engine = leader.state_engine();
    for cmd in [
        ControlCommand::RegisterNode {
            node_id: NodeId::new("worker"),
            instance_id: "instance".into(),
        },
        pool_command("work"),
        register("consumer", "work"),
        register("parent", "work"),
        register("busy-parent", "work"),
        acquire("settled", "work", "params"),
        acquire("active", "work", "params"),
        acquire("held", "work", "params"),
        acquire("slice", "work", "params"),
        reserve("held", "work"),
        reserve("settled", "work"),
        ControlCommand::SettleBudget {
            req: Box::new(BudgetSettlementRequest {
                namespace: namespace(),
                operation_id: OperationId::new("settled"),
                pool_id: BudgetPoolId::new("work"),
                capsule_id: CapsuleId::new("settled"),
                actual_micro_usd: 2,
            }),
        },
        ControlCommand::LeaseBudgetSlice {
            req: Box::new(BudgetSliceLeaseRequest {
                namespace: namespace(),
                slice_id: BudgetSliceId::new("archival-slice"),
                pool_id: BudgetPoolId::new("work"),
                node_id: NodeId::new("worker"),
                capsule_id: Some(CapsuleId::new("slice")),
                requested_micro_usd: 20,
                ttl_ms: 600_000,
                pricing_version: PricingCatalog::default_catalog().version,
            }),
        },
        cas_location(&digest("manifest")),
    ] {
        control.propose(cmd).await.unwrap();
    }
    for id in ["settled", "held", "slice"] {
        control
            .propose(ControlCommand::ReleaseCapsule {
                capsule_id: CapsuleId::new(id),
                namespace: namespace(),
            })
            .await
            .unwrap();
    }
    for (id, candidate) in [
        ("finished", "settled"),
        ("cas", "cas-candidate"),
        ("held-job", "held"),
        ("slice-job", "slice"),
        ("running", "running-candidate"),
    ] {
        let (submit, finish) = job(id, "same", candidate);
        control.propose(submit).await.unwrap();
        if id != "running" {
            control.propose(finish).await.unwrap();
        }
    }
    seed_inbox(&control).await;
    let (_, commit, ready) = prepare(&control, "committed", "parent").await;
    control.propose(commit.clone()).await.unwrap();
    control.propose(ready.clone()).await.unwrap();
    let (last_pos, aborted_commit, _) = prepare(&control, "aborted", "parent").await;
    control.propose(abort("aborted")).await.unwrap();
    let (_, held_commit, held_ready) = prepare(&control, "held-fork", "busy-parent").await;
    control.propose(held_commit).await.unwrap();
    control.propose(held_ready).await.unwrap();
    control
        .propose(reserve("child-held-fork", "work"))
        .await
        .unwrap();
    let _ = prepare(&control, "pending", "busy-parent").await;
    // This cancellation arrived before its enqueue and has no parameter digest or child.
    control.propose(abort("pre-cancelled")).await.unwrap();

    control.propose(audit("archive-one")).await.unwrap();
    let CommandOutput::AuditEventRecorded { event: boundary } =
        control.propose(audit("archive-two")).await.unwrap()
    else {
        panic!("expected audit event")
    };
    let policy = ArchivePrunePolicy::prune_all_before_now(Some("archive-fixture".into()));
    let summary = control.prune_archived_history(policy).await.unwrap();
    assert_eq!(summary.audit_checkpoint_seq, Some(boundary.seq));
    assert_eq!(
        summary.audit_checkpoint_hash.as_ref(),
        Some(&boundary.entry_hash)
    );
    assert_eq!(summary.pruned_audit_events, boundary.seq);
    assert_eq!(summary.pruned_service_alerts, 1);
    assert_eq!(summary.skipped_unacknowledged_service_alerts, 1);
    assert_eq!(summary.pruned_service_events, 4); // create, one received, bind, ack
    assert_eq!((summary.pruned_job_runs, summary.pruned_job_events), (1, 2));
    assert_eq!(summary.skipped_jobs_with_cas_refs, 1);
    assert_eq!(summary.skipped_jobs_with_unsettled_budget, 2);
    assert_eq!(summary.pruned_acquire_requests, 1);
    assert_eq!(summary.skipped_acquires_active_or_unsettled, 3);
    assert_eq!(summary.compacted_fork_operations, 3);
    assert_eq!(summary.skipped_forks_active_or_unsettled, 2);

    for node in &nodes {
        node.sync_linearizable_read().await.unwrap();
        let local = node.state_engine();
        let cp = local.audit_archive_checkpoint().unwrap().unwrap();
        assert_eq!(cp.archived_through_seq, boundary.seq);
        assert_eq!(cp.archive_cutpoint_id.as_deref(), Some("archive-fixture"));
        assert_eq!(
            local.verify_audit_log().unwrap(),
            (0, boundary.entry_hash.clone())
        );
    }
    let CommandOutput::AuditEventRecorded { event: tail } =
        control.propose(audit("after-archive")).await.unwrap()
    else {
        panic!("expected audit event")
    };
    assert_eq!(tail.seq, boundary.seq + 1);
    assert_eq!(tail.prev_hash, boundary.entry_hash);
    for node in &nodes {
        node.sync_linearizable_read().await.unwrap();
        assert_eq!(
            node.state_engine().verify_audit_log().unwrap(),
            (1, tail.entry_hash.clone())
        );
    }

    leader.state_engine().wait_for_projection().unwrap();
    let leader_db = tmp
        .path()
        .join(format!("node-{}/control.sqlite", leader.node_id()));
    let db = Connection::open_with_flags(&leader_db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let (seq, hash): (u64, Vec<u8>) = db
        .query_row(
            "SELECT seq,payload_digest FROM service_alert_tombstones WHERE event_id='old'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(seq, 1);
    assert_eq!(
        hash,
        Sha256::digest(json!({"n":1}).to_string().as_bytes()).to_vec()
    );
    assert_eq!(
        control.propose(ingest("old", 1)).await.unwrap(),
        CommandOutput::ServiceEventAccepted { seq, replay: true }
    );
    assert!(matches!(
        control.propose(ingest("old", 99)).await,
        Err(ControlError::Conflict(_))
    ));
    let pending: (u64, String, String) = db
        .query_row(
            "SELECT i.seq,i.event_id,i.payload FROM service_alert_inbox i
         JOIN service_binding_records b USING(namespace,service_id,dedup_key)
         WHERE i.seq>b.ack_seq",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(pending, (2, "new".into(), json!({"n":2}).to_string()));
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM service_alert_inbox", [], |r| r
            .get::<_, u64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        db.query_row(
            "SELECT coalesced_count FROM service_binding_records",
            [],
            |r| r.get::<_, u64>(0)
        )
        .unwrap(),
        2
    );
    let received: Vec<String> = db
        .prepare("SELECT json_extract(event,'$.eventId') FROM service_events")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(received, ["new"]);
    ack(&control, 1, pending.0).await;

    let (replay, _) = job("finished", "same", "settled");
    assert_eq!(
        control.propose(replay).await.unwrap(),
        CommandOutput::JobApplied {
            job_id: "finished".into()
        }
    );
    assert!(matches!(
        control
            .propose(job("finished", "changed", "settled").0)
            .await,
        Err(ControlError::Conflict(_))
    ));
    assert!(matches!(
        engine.job("finished"),
        Err(ControlError::NotFound(_))
    ));
    assert_eq!(
        db.query_row(
            "SELECT COUNT(*) FROM job_events WHERE job_id='finished'",
            [],
            |r| r.get::<_, u64>(0)
        )
        .unwrap(),
        0
    );
    for id in ["held-job", "slice-job", "cas"] {
        assert_eq!(engine.job(id).unwrap().status, JobRunStatus::Completed);
    }
    assert_eq!(
        engine.job("running").unwrap().status,
        JobRunStatus::Submitted
    );
    assert!(
        engine
            .get_cas_blob_location(&digest("manifest"))
            .unwrap()
            .is_some()
    );
    for id in ["held", "child-held-fork"] {
        let r = engine
            .get_budget_reservation(&namespace(), &OperationId::new(id))
            .unwrap()
            .unwrap();
        assert_eq!(r.status, BudgetReservationStatus::Reserved);
    }
    assert!(
        matches!(control.propose(acquire("settled", "work", "params")).await.unwrap(),
        CommandOutput::AcquireStarted { is_replay: true, record }
        if record.capsule_id == CapsuleId::new("settled") && record.lifecycle == CapsuleLifecycle::Released)
    );
    assert!(matches!(
        control.propose(acquire("settled", "work", "changed")).await,
        Err(ControlError::Conflict(_))
    ));
    for (id, status) in [
        ("committed", ForkDecisionStatus::Committed),
        ("aborted", ForkDecisionStatus::Aborted),
    ] {
        let key = ForkKey::new(namespace(), id);
        let decision = engine.query_fork_authoritative(&key).unwrap().unwrap();
        assert_eq!(decision.status, status);
        assert_eq!(decision.child_id, CapsuleId::new(format!("child-{id}")));
        let replay = control.propose(enqueue(id, "parent", id)).await.unwrap();
        assert!(matches!(replay, CommandOutput::ForkEnqueued {
            is_replay: true, outcome, promoted_head: None, queue_pos: 0, outbox_intent_ids, ..
        } if outcome == decision && outbox_intent_ids.is_empty()));
        assert!(matches!(
            control.propose(enqueue(id, "parent", "changed")).await,
            Err(ControlError::Conflict(_))
        ));
    }
    assert!(matches!(
        control.propose(commit).await.unwrap(),
        CommandOutput::ForkCommitted {
            outbox_intent_id: None,
            ..
        }
    ));
    assert!(matches!(
        control.propose(ready).await.unwrap(),
        CommandOutput::ForkMarkedReady {
            next_head: None,
            ..
        }
    ));
    assert!(matches!(control.propose(abort("committed")).await.unwrap(),
        CommandOutput::ForkAborted { outcome, .. } if outcome.status == ForkDecisionStatus::Committed));
    assert!(control.propose(aborted_commit).await.is_err());
    assert!(matches!(control.propose(abort("aborted")).await.unwrap(),
        CommandOutput::ForkAborted { outcome, .. } if outcome.status == ForkDecisionStatus::Aborted));
    assert!(
        matches!(control.propose(enqueue("pre-cancelled", "parent", "any")).await.unwrap(),
        CommandOutput::ForkEnqueued { outcome, is_replay: true, .. } if outcome.status == ForkDecisionStatus::Aborted)
    );
    assert!(
        matches!(control.propose(enqueue("next", "parent", "next")).await.unwrap(),
        CommandOutput::ForkEnqueued { queue_pos, is_replay: false, .. } if queue_pos == last_pos + 1)
    );
    leader.state_engine().wait_for_projection().unwrap();
    let hot_forks: Vec<String> = db
        .prepare("SELECT request_id FROM fork_operations ORDER BY request_id")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(hot_forks, ["held-fork", "next", "pending"]);
    let hot_acquires: Vec<String> = db
        .prepare("SELECT request_id FROM acquire_requests ORDER BY request_id")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(hot_acquires, ["active", "held", "slice"]);

    // Corrupt a copy so the cluster can continue to serve and shut down normally.
    let damaged = tmp.path().join("tampered.sqlite");
    db.execute("VACUUM INTO ?1", [damaged.to_str().unwrap()])
        .unwrap();
    let saved = Connection::open(&damaged).unwrap();
    assert_eq!(
        saved
            .execute(
                "UPDATE audit_events SET actor='forged' WHERE seq=?",
                [tail.seq]
            )
            .unwrap(),
        1
    );
    drop(saved);
    let corrupted = StateEngine::open(&damaged, Arc::new(SystemClock)).unwrap();
    assert!(corrupted.verify_audit_log().is_err());
    assert!(
        corrupted
            .apply(ControlCommand::PruneArchivedHistory {
                policy: ArchivePrunePolicy::prune_all_before_now(None),
            })
            .is_err()
    );
    assert_eq!(
        corrupted
            .audit_archive_checkpoint()
            .unwrap()
            .unwrap()
            .archived_through_seq,
        boundary.seq
    );
    drop(gateway);
    for node in &nodes {
        node.shutdown().await;
    }
}

async fn boot_live_history_cluster(root: &Path) -> Vec<Arc<RaftControlNode>> {
    let tls_dir = root.join("tls");
    let bundle = karyon_control::MtlsClusterBundle::load_or_create_for_server(&tls_dir).unwrap();
    let voters = BTreeSet::from([1, 2, 3]);
    let mut nodes = Vec::new();
    for &id in &voters {
        let tls = bundle
            .load_or_build_raft_peer_tls(&tls_dir, id, Some(voters.clone()), None)
            .unwrap();
        let mut cfg = RaftControlConfig::single_node(
            root.join(format!("node-{id}")),
            "127.0.0.1:0".parse().unwrap(),
        )
        .with_tls(tls);
        cfg.node_id = id;
        nodes.push(
            RaftControlNode::start(cfg, Arc::new(SystemClock), NetworkFaultController::new())
                .await
                .unwrap(),
        );
    }
    let members = nodes
        .iter()
        .map(|n| (n.node_id(), RaftPeerNode::new(n.bound_addr().to_string())))
        .collect();
    nodes[0].initialize_cluster(members).await.unwrap();
    let deadline = Duration::from_secs(10);
    let leader_id = nodes[0].wait_for_leader(deadline).await.unwrap();
    for node in &nodes {
        node.raft()
            .wait(Some(deadline))
            .metrics(
                |m| {
                    m.current_leader == Some(leader_id)
                        && m.membership_config.membership().voter_ids().eq([1, 2, 3])
                },
                "all three voters recognize the elected leader",
            )
            .await
            .unwrap();
    }
    nodes
}

async fn serve_live_history(control: Arc<ControlService>) -> (String, tokio::task::JoinHandle<()>) {
    let router =
        build_http_router_with_auth(control, HttpAuthConfig::with_admin_token("live-admin"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (base, task)
}

const LIVE_NAMESPACE: &str = "ns-live";
const LIVE_SECRET: &str = "whsec-pr3b-live";

fn live_alert_payload(seq: u64) -> Value {
    json!({"incident": "inc-1", "seq": seq, "body": digest(&format!("alert-{seq}"))})
}

fn live_audit_event(i: u64) -> ControlCommand {
    use karyon_schema::{AuditEventKind, AuditRecordInput};
    ControlCommand::RecordAuditEvent {
        input: Box::new(AuditRecordInput {
            namespace: Namespace::new(LIVE_NAMESPACE),
            capsule_id: None,
            actor: "worker-live".into(),
            kind: AuditEventKind::GitPush,
            traceparent: None,
            subject_fingerprint: None,
            detail: json!({"seq": i, "commit": digest(&format!("commit-{i}"))}),
        }),
    }
}

async fn seed_live_history(
    leader: &RaftControlNode,
    key: &karyon_control::reconciler::service_ledger::BindingKey,
    count: u64,
) {
    // Each Raft entry commits up to 100 audit/alert pairs on the voting replicas.
    for start in (0..count).step_by(100) {
        let mut commands = Vec::with_capacity(200);
        for i in start..count.min(start + 100) {
            let ingest = ServiceCommand::Ingest {
                key: key.clone(),
                event_id: format!("evt-{i}"),
                payload: live_alert_payload(i),
            };
            for command in [
                live_audit_event(i),
                ControlCommand::Service(Box::new(ingest)),
            ] {
                commands.push(TimestampedCommand {
                    timestamp_ms: 10,
                    command,
                });
            }
        }
        let len = commands.len();
        let response = leader
            .raft()
            .client_write(RaftBatchRequest { commands })
            .await
            .unwrap();
        assert_eq!(response.data.results.len(), len);
        for result in response.data.results {
            result.unwrap();
        }
    }
}

async fn post_live_alert(client: &Client, base: &str, i: u64, payload: Value) -> reqwest::Response {
    use ring::hmac;
    let body =
        serde_json::to_vec(&json!({"eventId": format!("evt-{i}"), "payload": payload})).unwrap();
    let key = hmac::Key::new(hmac::HMAC_SHA256, LIVE_SECRET.as_bytes());
    let signature = hex::encode(hmac::sign(&key, &body).as_ref());
    client
        .post(format!("{base}/v1/services/svc-live/events"))
        .header("X-Karyon-Namespace", LIVE_NAMESPACE)
        .header("X-Karyon-Signature", format!("sha256={signature}"))
        .body(body)
        .send()
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prune_archived_history_live_3_server_cluster_20000_records_and_cross_server_verify() {
    use futures::FutureExt;

    let tmp = tempfile::tempdir().unwrap();
    let nodes = boot_live_history_cluster(tmp.path()).await;
    let leader = nodes.iter().find(|n| n.is_leader()).unwrap();
    let follower = nodes
        .iter()
        .find(|n| n.node_id() != leader.node_id())
        .unwrap();
    let leader_control =
        ControlService::new_with_raft(leader.clone(), CapsuleTokenSigner::generate());
    let follower_control =
        ControlService::new_with_raft(follower.clone(), CapsuleTokenSigner::generate());
    let (leader_base, leader_http) = serve_live_history(leader_control.clone()).await;
    let (follower_base, follower_http) = serve_live_history(follower_control.clone()).await;
    // A failed HTTP assertion must also release the isolated Raft runtimes.
    let result = std::panic::AssertUnwindSafe(verify_live_history(
        tmp.path(),
        &leader_control,
        &leader_base,
        &follower_control,
        &follower_base,
    ))
    .catch_unwind()
    .await;
    leader_http.abort();
    follower_http.abort();
    let http_results = tokio::join!(leader_http, follower_http);
    for node in &nodes {
        node.shutdown().await;
    }
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
    for result in [http_results.0, http_results.1] {
        assert!(result.unwrap_err().is_cancelled());
    }
}

async fn verify_live_history(
    root: &Path,
    leader_control: &ControlService,
    leader_base: &str,
    follower_control: &ControlService,
    follower_base: &str,
) {
    use karyon_control::reconciler::service_ledger::{BindingKey, ServiceKey};
    use karyon_schema::WorkloadId;

    const AGED: u64 = 10_000;
    const TOTAL: u64 = AGED + 5;
    let leader = leader_control.raft().unwrap();
    let follower = follower_control.raft().unwrap();
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();
    let key = BindingKey {
        owner: ServiceKey {
            namespace: Namespace::new(LIVE_NAMESPACE),
            service: WorkloadId::new("svc-live"),
        },
        dedup: "inc-1".into(),
    };
    let worker = NodeId::new("worker-live");
    let consumer = CapsuleId::new("consumer-live");
    leader_control
        .propose(ControlCommand::RegisterNode {
            node_id: worker.clone(),
            instance_id: "worker-instance".into(),
        })
        .await
        .unwrap();
    let created = client
        .post(format!("{leader_base}/v1/services"))
        .bearer_auth("live-admin")
        .header("X-Karyon-Namespace", LIVE_NAMESPACE)
        .json(&json!({
            "workloadId": "svc-live",
            "namespace": LIVE_NAMESPACE,
            "template": {"image": "fixture:live", "agent": {"driver": "exec", "args": ["-c", "true"]}},
            "webhookSecret": LIVE_SECRET,
            "dedupKeyExpression": "payload.incident",
            "idleTtlMs": 600_000
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let service: Value = created.json().await.unwrap();
    leader_control
        .propose(ControlCommand::RegisterCapsule {
            capsule_id: consumer.clone(),
            node_id: worker.clone(),
            namespace: key.owner.namespace.clone(),
            budget_pool_id: BudgetPoolId::new(service["budgetPoolId"].as_str().unwrap()),
            family_baseline_id: "baseline-live".into(),
            initial_generation_id: "initial-live".into(),
            epoch: Epoch(1),
        })
        .await
        .unwrap();

    seed_live_history(leader, &key, AGED).await;
    let renew_lease = || ControlCommand::RenewNodeLease {
        node_id: worker.clone(),
        epoch: Epoch(1),
        sample: Default::default(),
    };
    let ack = |previous, through| {
        ControlCommand::Service(Box::new(ServiceCommand::Ack {
            key: key.clone(),
            epoch: Epoch(1),
            previous,
            through,
        }))
    };
    leader_control.propose(renew_lease()).await.unwrap();
    leader_control
        .propose(ControlCommand::Service(Box::new(ServiceCommand::Bind {
            key: key.clone(),
            epoch: Epoch(1),
            capsule: consumer,
            node: worker.clone(),
        })))
        .await
        .unwrap();
    leader_control.propose(ack(0, AGED)).await.unwrap();
    let mut audit_tail = Vec::new();
    for i in AGED..TOTAL {
        let response = post_live_alert(&client, leader_base, i, live_alert_payload(i + 1)).await;
        let status = response.status();
        let receipt: Value = response.json().await.unwrap();
        assert_eq!(status, StatusCode::ACCEPTED, "evt-{i}: {receipt}");
        assert_eq!(receipt, json!({"seq": i + 1, "replay": false}));
        let CommandOutput::AuditEventRecorded { event } =
            leader_control.propose(live_audit_event(i)).await.unwrap()
        else {
            panic!("missing audit receipt for event {i}");
        };
        audit_tail.push(*event);
    }

    let engine = leader.state_engine();
    let pre_size = engine.export_zstd_snapshot().unwrap().len();
    let summary = leader_control
        .prune_archived_history(ArchivePrunePolicy::default())
        .await
        .unwrap();
    assert_eq!(summary.pruned_audit_events, AGED);
    assert_eq!(summary.pruned_service_alerts, AGED);
    assert_eq!(summary.skipped_unacknowledged_service_alerts, TOTAL - AGED);
    let prune_index = leader.metrics().last_applied.unwrap().index;
    leader.raft().trigger().snapshot().await.unwrap();
    leader
        .raft()
        .wait(Some(Duration::from_secs(10)))
        .metrics(
            |m| m.snapshot.is_some_and(|log| log.index >= prune_index),
            "snapshot includes the prune",
        )
        .await
        .unwrap();
    let post_size = engine.export_zstd_snapshot().unwrap().len();
    assert!(
        post_size <= pre_size / 2,
        "snapshot size {pre_size} -> {post_size} bytes"
    );

    follower.sync_linearizable_read().await.unwrap();
    assert_eq!(follower.metrics().state, openraft::ServerState::Follower);
    let follower_get = async |path: &str| {
        let response = client
            .get(format!("{follower_base}{path}"))
            .bearer_auth("live-admin")
            .header("X-Karyon-Namespace", LIVE_NAMESPACE)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        response.json::<Value>().await.unwrap()
    };
    let audit = follower_get("/v1/audit?verify=true").await;
    assert_eq!(audit["chainValid"], true, "{audit}");
    assert_eq!(audit.get("chainError"), Some(&Value::Null));
    let head = audit["headHash"].as_str().unwrap();
    assert_eq!(head.len(), 64);
    assert!(head.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(audit["events"], json!(audit_tail));
    assert_eq!(head, audit_tail.last().unwrap().entry_hash);
    for i in [0, AGED - 1] {
        let response = post_live_alert(&client, follower_base, i, live_alert_payload(i)).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.json::<Value>().await.unwrap(),
            json!({"seq": i + 1, "replay": true})
        );
    }
    let mut changed = live_alert_payload(0);
    changed["body"] = json!("changed");
    assert_eq!(
        post_live_alert(&client, follower_base, 0, changed)
            .await
            .status(),
        StatusCode::CONFLICT
    );

    let check_binding = async |ack_seq: u64| {
        let service = follower_get("/v1/services/svc-live").await;
        let bindings = service["bindings"].as_array().unwrap();
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0]["dedupKey"], key.dedup);
        assert_eq!(bindings[0]["ackSeq"], ack_seq);
        assert_eq!(bindings[0]["receivedSeq"], TOTAL);
    };
    check_binding(AGED).await;
    follower.state_engine().wait_for_projection().unwrap();
    {
        let db = Connection::open_with_flags(
            root.join(format!("node-{}/control.sqlite", follower.node_id())),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let pending = db
            .prepare("SELECT seq, event_id, payload FROM service_alert_inbox ORDER BY seq")
            .unwrap()
            .query_map([], |r| {
                Ok((
                    r.get::<_, u64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let expected: Vec<_> = (AGED..TOTAL)
            .map(|i| {
                (
                    i + 1,
                    format!("evt-{i}"),
                    live_alert_payload(i + 1).to_string(),
                )
            })
            .collect();
        assert_eq!(pending, expected);
    }
    follower_control.propose(renew_lease()).await.unwrap();
    follower_control.propose(ack(AGED, TOTAL)).await.unwrap();
    follower.sync_linearizable_read().await.unwrap();
    assert_eq!(follower.metrics().state, openraft::ServerState::Follower);
    check_binding(TOTAL).await;
}
