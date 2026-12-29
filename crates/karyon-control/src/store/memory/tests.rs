use super::*;
use crate::{ApiKeyAuth, RaftPeerNode};
use karyon_schema::{BudgetPoolId, BudgetPoolSpec, Namespace, SystemClock};
use openraft::{CommittedLeaderId, LogId, Membership, StoredMembership};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Barrier, mpsc};
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(5);

fn open() -> (tempfile::TempDir, Arc<StateEngine>) {
    let dir = tempfile::tempdir().unwrap();
    let engine = StateEngine::open_raft_projection(
        &dir.path().join("control.sqlite"),
        &dir.path().join("snapshots"),
        Arc::new(SystemClock),
    )
    .unwrap();
    (dir, Arc::new(engine))
}

fn log_id(index: u64) -> LogId<u64> {
    LogId::new(CommittedLeaderId::new(1, 1), index)
}

fn position(index: u64) -> String {
    serde_json::to_string(&log_id(index)).unwrap()
}

fn pool(index: u64) -> ControlCommand {
    ControlCommand::CreateBudgetPool {
        spec: BudgetPoolSpec {
            pool_id: BudgetPoolId::new(format!("pool-{index}")),
            namespace: Namespace::new("memory"),
            max_cost_micro_usd: index,
            pricing_version: "v1".into(),
        },
    }
}

fn put(engine: &StateEngine, index: u64) -> Result<(), ControlError> {
    let mut outcomes = engine.apply_owned_batch(
        [(pool(index), 1000)].into_iter(),
        Some(&position(index)),
        None,
        |_| {},
    )?;
    assert!(matches!(
        outcomes.pop().unwrap()?,
        CommandOutput::BudgetPoolCreated { .. }
    ));
    Ok(())
}

#[test]
fn foreign_commit_halts_projection_before_advancing_its_position() {
    let (_dir, engine) = open();
    put(&engine, 1).unwrap();
    engine.wait_for_projection().unwrap();
    let other = Connection::open(&engine.durability_info().db_path).unwrap();
    assert_eq!(
        other
            .execute(
                "UPDATE budget_pools SET max_cost_micro_usd = 99 WHERE pool_id = 'pool-1'",
                []
            )
            .unwrap(),
        1
    );

    let error = put(&engine, 2)
        .and_then(|_| engine.wait_for_projection())
        .unwrap_err();
    assert!(
        matches!(error, ControlError::InvalidState(ref message) if message.contains("external write"))
    );
    assert!(
        engine
            .get_budget_pool_state(&BudgetPoolId::new("pool-1"))
            .is_err()
    );
    assert!(engine.export_zstd_snapshot().is_err());
    assert!(put(&engine, 3).is_err());
    let disk = crate::raft::SnapshotPosition::read(&other).unwrap();
    assert_eq!(disk.last_applied, Some(log_id(1)));
    assert_eq!(
        other
            .query_row("SELECT count(*) FROM budget_pools", [], |r| r
                .get::<_, u64>(0))
            .unwrap(),
        1
    );
}

#[test]
fn divergent_receipt_rolls_back_and_wakes_both_drain_and_capacity_waiters() {
    let (_dir, engine) = open();
    put(&engine, 1).unwrap();
    engine.wait_for_projection().unwrap();
    let p = engine.projector.as_ref().unwrap();
    let writer = p.disk.writer().unwrap();
    // The SQL command succeeds. Only comparison with its receipt reveals the fault.
    let wrong = Ok(CommandOutput::BudgetPoolCreated {
        pool_id: BudgetPoolId::new("different"),
    });
    p.enqueue(vec![(pool(2), 1000)], &[wrong], &position(2), None)
        .unwrap();
    for i in 3..=MAX_BATCHES + 1 {
        p.enqueue(vec![], &[], &position(i), None).unwrap();
    }

    let (tx, rx) = mpsc::channel();
    let gate = Arc::new(Barrier::new(3));
    let mut waiters = Vec::new();
    for producer in [false, true] {
        let (tx, gate, engine) = (tx.clone(), gate.clone(), engine.clone());
        waiters.push(thread::spawn(move || {
            gate.wait();
            let result = if producer {
                put(&engine, MAX_BATCHES + 2)
            } else {
                engine.wait_for_projection()
            };
            tx.send(result).unwrap();
        }));
    }
    gate.wait();
    assert!(matches!(
        rx.recv_timeout(Duration::from_millis(50)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    drop(writer);
    for _ in 0..2 {
        assert!(
            matches!(rx.recv_timeout(WAIT).unwrap(), Err(ControlError::InvalidState(message)) if message.contains("replay diverged"))
        );
    }
    for waiter in waiters {
        waiter.join().unwrap();
    }
    assert!(p.progress.lock().pending.is_empty());
    assert!(engine.raft_position().is_err());
    assert_eq!(
        p.disk.raft_position().unwrap().last_applied,
        Some(log_id(1))
    );
    assert_eq!(
        p.disk.get_raft_meta("projection_seq").unwrap().as_deref(),
        Some("1")
    );
    assert!(
        p.disk
            .get_budget_pool_state(&BudgetPoolId::new("pool-2"))
            .unwrap()
            .is_none()
    );
}

#[test]
fn local_key_changes_survive_projection_and_refresh_memory_once() {
    let (_dir, engine) = open();
    let disk = engine.projector.as_ref().unwrap().disk.clone();
    let auth = ApiKeyAuth::new(engine.clone());
    let projected = ApiKeyAuth::new(disk.clone());
    put(&engine, 1).unwrap();
    let (key, record) = auth
        .create_key(Namespace::new("memory"), "local", false, None)
        .unwrap();
    for reader in [&auth, &projected] {
        assert_eq!(reader.authenticate(&key).unwrap().key_id, record.key_id);
    }
    put(&engine, 2).unwrap();
    assert!(auth.revoke_key(&record.key_id).unwrap());
    for reader in [&auth, &projected] {
        assert!(matches!(
            reader.authenticate(&key),
            Err(ControlError::Unauthorized(_))
        ));
    }
    for db in [&engine, &disk] {
        assert_eq!(db.raft_position().unwrap().last_applied, Some(log_id(2)));
        assert_eq!(
            db.get_raft_meta("projection_seq").unwrap().as_deref(),
            Some("2")
        );
        assert!(
            db.get_budget_pool_state(&BudgetPoolId::new("pool-1"))
                .unwrap()
                .is_some()
        );
    }
}

#[test]
fn membership_ack_waits_for_all_prior_disk_writes() {
    let (_dir, engine) = open();
    let p = engine.projector.as_ref().unwrap();
    let writer = p.disk.writer().unwrap();
    for index in 1..=8 {
        put(&engine, index).unwrap();
    }
    let membership = StoredMembership::new(
        Some(log_id(9)),
        Membership::new(
            vec![BTreeSet::from([1])],
            BTreeMap::from([(1, RaftPeerNode::new("127.0.0.1:10001"))]),
        ),
    );
    let encoded = serde_json::to_string(&membership).unwrap();
    let state = engine.clone();
    let (tx, rx) = mpsc::channel();
    let apply = thread::spawn(move || {
        let result = state.apply_owned_batch(
            std::iter::empty(),
            Some(&position(9)),
            Some(&encoded),
            |_| {},
        );
        tx.send(result).unwrap();
    });
    let (q, _) = p
        .progress
        .changed
        .wait_timeout_while(p.progress.lock(), WAIT, |q| q.sent < 9)
        .unwrap();
    assert_eq!((q.sent, q.done), (9, 0));
    drop(q);
    assert!(matches!(
        rx.recv_timeout(Duration::from_millis(50)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    drop(writer);
    assert!(rx.recv_timeout(WAIT).unwrap().unwrap().is_empty());
    apply.join().unwrap();

    let disk = &p.disk;
    let pos = disk.raft_position().unwrap();
    assert_eq!(pos.last_applied, Some(log_id(9)));
    assert_eq!(pos.last_membership, membership);
    assert_eq!(
        disk.get_raft_meta("projection_seq").unwrap().as_deref(),
        Some("8")
    );
    assert_eq!(p.progress.lock().bytes, 0);
}

#[test]
fn concurrent_external_commit_invalidates_even_a_pinned_pool_read() {
    let (_dir, engine) = open();
    put(&engine, 1).unwrap();
    engine.wait_for_projection().unwrap();
    let other = Connection::open(&engine.durability_info().db_path).unwrap();
    let read = engine.with_pool_read(|db| {
        let value: u64 = db.query_row(
            "SELECT max_cost_micro_usd FROM budget_pools WHERE pool_id = 'pool-1'",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(value, 1);
        assert_eq!(
            other.execute(
                "UPDATE budget_pools SET max_cost_micro_usd = 99 WHERE pool_id = 'pool-1'",
                []
            )?,
            1
        );
        Ok(value)
    });
    assert!(
        matches!(read, Err(ControlError::InvalidState(message)) if message.contains("external write"))
    );
    assert!(engine.wait_for_projection().is_err());
    assert!(engine.export_zstd_snapshot().is_err());
}

#[test]
fn small_cutpoint_can_be_compacted_and_restored_without_sqlite_scratch() {
    let (dir, engine) = open();
    put(&engine, 1).unwrap();
    let mut compressed = Vec::new();
    let export = engine
        .export_backup_cutpoint_projection(&dir.path().join("absent"), &mut compressed)
        .unwrap();
    assert_eq!(export.position.last_applied, Some(log_id(1)));
    let bytes = zstd::stream::decode_all(&compressed[..]).unwrap();
    assert_eq!(&bytes[18..20], &[1, 1]);
    let (_target, restored) = open();
    restored.install_zstd_snapshot(&compressed).unwrap();
    assert_eq!(
        restored.raft_position().unwrap().last_applied,
        Some(log_id(1))
    );
    assert!(
        restored
            .get_budget_pool_state(&BudgetPoolId::new("pool-1"))
            .unwrap()
            .is_some()
    );
}

#[test]
fn small_cutpoint_rejects_corrupt_cas_then_scrubs_deleted_data_on_retry() {
    use sha2::Digest;

    let dir = tempfile::tempdir().unwrap();
    let engine =
        StateEngine::open(&dir.path().join("control.sqlite"), Arc::new(SystemClock)).unwrap();
    let scratch = dir.path().join("absent");
    engine
        .with_conn(|db| {
            db.execute_batch(
                "PRAGMA secure_delete=OFF;
             CREATE TABLE test_padding(payload);
             INSERT INTO test_padding VALUES ('obsolete-small-cutpoint');
             DELETE FROM test_padding;
             INSERT INTO cas_blob_locations (sha256, bytes, replicas_json, updated_at_ms)
             VALUES ('c',1,'[3]',0), ('a',1,'[1]',0), ('b',1,'[',0);
             INSERT INTO workspace_snapshots VALUES
               ('tenant','first','a','',1), ('tenant','last','c','',1);",
            )?;
            Ok(())
        })
        .unwrap();
    let mut compressed = Vec::new();
    assert!(matches!(
        engine.export_backup_cutpoint_projection(&scratch, &mut compressed),
        Err(ControlError::JsonMsg(_))
    ));
    assert!(compressed.is_empty());
    engine
        .with_conn(|db| {
            db.execute(
                "UPDATE cas_blob_locations SET replicas_json='[2]' WHERE sha256='b'",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let export = engine
        .export_backup_cutpoint_projection(&scratch, &mut compressed)
        .unwrap();
    assert_eq!(export.referenced_cas_digests, ["a", "c"]);
    assert_eq!(export.cas_blob_locations[1].replicas, [2]);
    let bytes = zstd::stream::decode_all(&compressed[..]).unwrap();
    let marker = b"obsolete-small-cutpoint";
    assert!(!bytes.windows(marker.len()).any(|part| part == marker));
    assert_eq!(export.projection_bytes, bytes.len() as u64);
    assert_eq!(
        export.projection_sha256,
        hex::encode(sha2::Sha256::digest(&bytes))
    );
}

#[test]
fn oversized_cutpoint_uses_staging_and_scrubs_deleted_values() {
    let dir = tempfile::tempdir().unwrap();
    let engine =
        StateEngine::open(&dir.path().join("control.sqlite"), Arc::new(SystemClock)).unwrap();
    engine
        .with_conn(|db| {
            db.execute_batch(
                "PRAGMA secure_delete=OFF;
            CREATE TABLE test_padding(payload);
            INSERT INTO test_padding VALUES (zeroblob(9437184)), ('unused-cutpoint-value');
            DELETE FROM test_padding WHERE typeof(payload)='text';",
            )?;
            Ok(())
        })
        .unwrap();
    let mut compressed = Vec::new();
    engine
        .export_backup_cutpoint_projection(dir.path(), &mut compressed)
        .unwrap();
    let bytes = std::fs::read(dir.path().join("cutpoint.sqlite")).unwrap();
    assert_eq!(bytes, zstd::stream::decode_all(&compressed[..]).unwrap());
    let marker = b"unused-cutpoint-value";
    assert!(!bytes.windows(marker.len()).any(|part| part == marker));
}

#[test]
fn damaged_snapshot_is_rejected_without_waiting_for_the_live_writer() {
    let (_dir, engine) = open();
    put(&engine, 1).unwrap();
    engine.wait_for_projection().unwrap();
    let writer = engine.writer().unwrap();
    let (tx, rx) = mpsc::channel();
    let worker = engine.clone();
    let task = std::thread::spawn(move || {
        tx.send(worker.install_zstd_snapshot(b"invalid zstd"))
            .unwrap();
    });
    let result = rx.recv_timeout(WAIT);
    drop(writer);
    task.join().unwrap();
    assert!(result.unwrap().is_err());
    assert_eq!(
        engine.raft_position().unwrap().last_applied,
        Some(log_id(1))
    );
}
