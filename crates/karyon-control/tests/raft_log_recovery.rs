use karyon_control::raft::{FileRaftLogStore, KaryonRaftTypeConfig};
use karyon_control::{
    ControlError, NetworkFaultController, RaftControlConfig, RaftControlNode, RaftPeerNode,
};
use karyon_schema::SystemClock;
use openraft::storage::{RaftLogReader, RaftLogStorage, RaftLogStorageExt};
use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId, Vote};
use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

fn frame(payload: &[u8]) -> Vec<u8> {
    let mut crc = flate2::Crc::new();
    crc.update(payload);
    let mut bytes = b"KRYW".to_vec();
    bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&crc.sum().to_le_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

fn blank_entry(index: u64) -> Entry<KaryonRaftTypeConfig> {
    Entry {
        log_id: LogId::new(CommittedLeaderId::new(1, 1), index),
        payload: EntryPayload::Blank,
    }
}

fn blank(index: u64) -> Vec<u8> {
    frame(&serde_json::to_vec(&blank_entry(index)).unwrap())
}

fn expect_corruption(dir: &Path) {
    let wal = dir.join("raft-wal.log");
    let meta = dir.join("raft-meta.json");
    let before = (fs::read(&wal).unwrap(), fs::read(&meta).unwrap());
    let Err(error) = FileRaftLogStore::open(dir) else {
        panic!("opened a damaged Raft store");
    };
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    assert_eq!(fs::read(wal).unwrap(), before.0);
    assert_eq!(fs::read(meta).unwrap(), before.1);
}

#[tokio::test]
async fn invalid_vote_metadata_must_not_reopen_as_empty() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let vote = Vote::new_committed(7, 1);
    let mut store = FileRaftLogStore::open(root).unwrap();
    assert_eq!(store.read_vote().await.unwrap(), None);
    store.save_vote(&vote).await.unwrap();
    drop(store);
    let mut reopened = FileRaftLogStore::open(root).unwrap();
    assert_eq!(reopened.read_vote().await.unwrap(), Some(vote));
    drop(reopened);

    fs::write(root.join("raft-wal.log"), blank(1)).unwrap();
    for bad in [
        "{",
        "{}",
        "null",
        r#"{"committed":null,"last_purged_log_id":null}"#,
    ] {
        fs::write(root.join("raft-meta.json"), bad).unwrap();
        expect_corruption(root);
    }
}

#[tokio::test]
async fn a_parseable_vote_change_also_requires_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let path = root.join("raft-meta.json");
    FileRaftLogStore::open(root)
        .unwrap()
        .save_vote(&Vote::new_committed(7, 1))
        .await
        .unwrap();
    let mut meta: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    meta["vote"] = serde_json::to_value(Vote::new_committed(8, 1_u64)).unwrap();
    fs::write(path, meta.to_string()).unwrap();
    expect_corruption(root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn populated_node_requires_its_vote_and_all_applied_frames() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = RaftControlConfig::single_node(dir.path().to_owned(), "127.0.0.1:0".parse().unwrap());
    let start = || {
        RaftControlNode::start(
            cfg.clone(),
            Arc::new(SystemClock),
            NetworkFaultController::new(),
        )
    };
    let node = start().await.unwrap();
    node.initialize_cluster(BTreeMap::from([(
        1,
        RaftPeerNode::new(node.bound_addr().to_string()),
    )]))
    .await
    .unwrap();
    node.wait_for_leader(Duration::from_secs(5)).await.unwrap();
    node.sync_linearizable_read().await.unwrap();
    node.shutdown().await;
    drop(node);

    let root = dir.path().join("raft-node-1/wal");
    let wal = active_wal(&root);
    let meta = root.join("raft-meta.json");
    let before = fs::read(&wal).unwrap();
    let original_meta = fs::read(&meta).unwrap();
    let frame_len = |b: &[u8]| u32::from_le_bytes(b[4..8].try_into().unwrap()) as usize + 12;
    let first_len = frame_len(&before);
    let mut end = first_len;
    while before[end..].starts_with(b"KRYW") {
        end += frame_len(&before[end..]);
    }
    assert!(end > first_len + 16 && end + 16 < before.len());

    // Preserve the physical length and aligned reserve pattern. Remove the
    // initial membership or tear the final payload before its 16-byte guard.
    // SQLite may have applied more than the last persisted commit hint.
    for (valid, expected) in [
        (&before[first_len..end], "starts after index zero"),
        (&before[..end - 17], "missing applied index"),
    ] {
        let mut broken = before.clone();
        for offset in (0..end).step_by(16) {
            broken.copy_within(before.len() - 16.., offset);
        }
        broken[..valid.len()].copy_from_slice(valid);
        fs::write(&wal, &broken).unwrap();
        match start().await {
            Ok(node) => {
                node.shutdown().await;
                panic!("restarted after losing part of the applied log");
            }
            Err(ControlError::IoMsg(reason)) => assert!(reason.contains(expected), "{reason}"),
            Err(error) => panic!("unexpected recovery error: {error}"),
        }
        assert_eq!(fs::read(&wal).unwrap(), broken);
        assert_eq!(fs::read(&meta).unwrap(), original_meta);
    }
    fs::write(&wal, &before).unwrap();
    fs::remove_file(&meta).unwrap();
    match start().await {
        Ok(node) => {
            node.shutdown().await;
            panic!("a populated node restarted without its vote");
        }
        Err(error) => assert!(matches!(error, ControlError::IoMsg(_))),
    }
    assert_eq!(fs::read(wal).unwrap(), before);
    assert!(!meta.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_prefilled_wal_rotates_after_crossing_capacity_and_recovers_applied_commands() {
    use karyon_control::ControlCommand;
    use karyon_schema::{BudgetPoolId, BudgetPoolSpec, Namespace};

    let dir = tempfile::tempdir().unwrap();
    let cfg = RaftControlConfig::single_node(dir.path().to_owned(), "127.0.0.1:0".parse().unwrap());
    let start = || {
        RaftControlNode::start(
            cfg.clone(),
            Arc::new(SystemClock),
            NetworkFaultController::new(),
        )
    };
    let node = start().await.unwrap();
    node.initialize_single_node().await.unwrap();
    node.wait_for_leader(Duration::from_secs(5)).await.unwrap();
    let root = dir.path().join("raft-node-1/wal");
    let first = active_wal(&root);
    let capacity = 8 * 1024 * 1024;
    assert_eq!(fs::metadata(&first).unwrap().len(), capacity as u64);

    // The first command overflows the reserve. The next append seals it.
    let pools = [("first", capacity), ("next", 41)];
    for (name, len) in pools {
        node.propose(ControlCommand::CreateBudgetPool {
            spec: BudgetPoolSpec {
                pool_id: BudgetPoolId::new(name),
                namespace: Namespace::new("wal"),
                max_cost_micro_usd: 1,
                pricing_version: "x".repeat(len),
            },
        })
        .await
        .unwrap();
    }
    assert!(fs::metadata(&first).unwrap().len() > capacity as u64);
    assert_ne!(active_wal(&root), first);
    node.shutdown().await;
    drop(node);

    let restarted = start().await.unwrap();
    restarted
        .wait_for_leader(Duration::from_secs(5))
        .await
        .unwrap();
    restarted.sync_linearizable_read().await.unwrap();
    for (name, len) in pools {
        let state = restarted
            .state_engine()
            .get_budget_pool_state(&BudgetPoolId::new(name))
            .unwrap()
            .unwrap();
        assert!(state.pricing_version == "x".repeat(len));
    }
    restarted.shutdown().await;
}

#[tokio::test]
async fn intact_legacy_store_reopens_and_middle_frame_damage_preserves_the_wal() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let wal = root.join("raft-wal.log");
    let vote = Vote::new_committed(7, 1);
    let meta = serde_json::json!({
        "vote": vote, "committed": null, "last_purged_log_id": null
    });
    fs::write(root.join("raft-meta.json"), meta.to_string()).unwrap();
    let data = [blank(1), blank(2), blank(3)].concat();
    fs::write(&wal, &data).unwrap();
    let mut store = FileRaftLogStore::open(root).unwrap();
    assert_eq!(store.read_vote().await.unwrap(), Some(vote));
    let entries = store.try_get_log_entries(1..4).await.unwrap();
    let indexes: Vec<_> = entries.iter().map(|e| e.log_id.index).collect();
    assert_eq!(indexes, [1, 2, 3]);
    drop(store);
    assert_eq!(fs::read(&wal).unwrap(), data);

    let mut damaged = data;
    damaged[blank(1).len() + 12] ^= 1;
    fs::write(wal, damaged).unwrap();
    expect_corruption(root);
}

#[tokio::test]
async fn corrupt_frame_lengths_are_not_torn_writes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let vote = Vote::new_committed(7, 1);
    FileRaftLogStore::open(root)
        .unwrap()
        .save_vote(&vote)
        .await
        .unwrap();
    let mut broken = blank(2);
    broken[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    for suffix in [blank(3), vec![]] {
        fs::write(
            root.join("raft-wal.log"),
            [blank(1), broken.clone(), suffix].concat(),
        )
        .unwrap();
        expect_corruption(root);
    }
}

#[tokio::test]
async fn a_missing_whole_frame_or_a_torn_committed_entry_is_not_repaired() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let wal = root.join("raft-wal.log");
    let mut store = FileRaftLogStore::open(root).unwrap();
    store.save_vote(&Vote::new_committed(7, 1)).await.unwrap();
    drop(store);
    fs::write(&wal, [blank(1), blank(3)].concat()).unwrap();
    expect_corruption(root);

    let intact = [blank(1), blank(2)].concat();
    fs::write(&wal, &intact).unwrap();
    let mut store = FileRaftLogStore::open(root).unwrap();
    store
        .save_committed(Some(LogId::new(CommittedLeaderId::new(1, 1), 2)))
        .await
        .unwrap();
    store.save_vote(&Vote::new_committed(8, 1)).await.unwrap();
    drop(store);
    fs::write(wal, &intact[..intact.len() - 1]).unwrap();
    expect_corruption(root);
}

#[tokio::test]
async fn malformed_tail_is_preserved_even_when_it_is_the_last_frame() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let vote = Vote::new_committed(7, 1);
    FileRaftLogStore::open(root)
        .unwrap()
        .save_vote(&vote)
        .await
        .unwrap();
    let mut crc_error = blank(2);
    crc_error[8] ^= 1;
    let mut wrong_magic = blank(2);
    wrong_magic[0] ^= 1;
    for tail in [
        crc_error,
        wrong_magic,
        frame(b"{}"),
        frame(b"{"),
        b"KR?".to_vec(),
    ] {
        fs::write(root.join("raft-wal.log"), [blank(1), tail].concat()).unwrap();
        expect_corruption(root);
    }
}

#[tokio::test]
async fn interrupted_last_frame_keeps_the_intact_prefix_across_reopens() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let wal = root.join("raft-wal.log");
    let vote = Vote::new_committed(7, 1);
    FileRaftLogStore::open(root)
        .unwrap()
        .save_vote(&vote)
        .await
        .unwrap();
    let first = blank(1);
    let second = blank(2);
    for cut in 1..second.len() {
        fs::write(&wal, [&first[..], &second[..cut]].concat()).unwrap();
        for _ in 0..2 {
            let mut store = FileRaftLogStore::open(root).unwrap();
            assert_eq!(store.read_vote().await.unwrap(), Some(vote));
            let entries = store.try_get_log_entries(1..4).await.unwrap();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].log_id.index, 1);
            assert_eq!(fs::read(&wal).unwrap(), first);
        }
    }
}

#[tokio::test]
async fn interleaved_purge_truncate_and_append_preserve_retained_frames_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let wal = root.join("raft-wal.log");
    let legacy = frame(&serde_json::to_vec_pretty(&blank_entry(2)).unwrap());
    fs::write(&wal, [blank(1), legacy.clone()].concat()).unwrap();
    let mut store = FileRaftLogStore::open(root).unwrap();
    store.save_vote(&Vote::new_committed(7, 1)).await.unwrap();
    store
        .blocking_append([blank_entry(3), blank_entry(4)])
        .await
        .unwrap();
    let before = fs::read(&wal).unwrap();
    store.purge(blank_entry(1).log_id).await.unwrap();
    let suffix = [legacy.clone(), blank(3), blank(4)].concat();
    assert_eq!(fs::read(&wal).unwrap(), suffix);
    drop(store);

    // Crash after the purge metadata reached disk but before the WAL rename.
    fs::write(&wal, before).unwrap();
    let mut store = FileRaftLogStore::open(root).unwrap();
    let mut reader = store.get_log_reader().await;
    assert_eq!(reader.try_get_log_entries(..).await.unwrap().len(), 3);
    store.purge(blank_entry(1).log_id).await.unwrap();
    assert_eq!(fs::read(&wal).unwrap(), suffix);
    store.truncate(blank_entry(4).log_id).await.unwrap();
    assert_eq!(fs::read(&wal).unwrap(), [legacy, blank(3)].concat());
    store
        .blocking_append([blank_entry(4), blank_entry(5)])
        .await
        .unwrap();
    store.purge(blank_entry(3).log_id).await.unwrap();
    store.blocking_append([blank_entry(6)]).await.unwrap();
    let ids = reader
        .try_get_log_entries(..)
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.log_id.index)
        .collect::<Vec<_>>();
    assert_eq!(ids, [4, 5, 6]);
    drop(reader);
    drop(store);
    let mut store = FileRaftLogStore::open(root).unwrap();
    let state = store.get_log_state().await.unwrap();
    assert_eq!(state.last_purged_log_id, Some(blank_entry(3).log_id));
    assert_eq!(state.last_log_id, Some(blank_entry(6).log_id));
    assert_eq!(
        fs::read(&wal).unwrap(),
        [blank(4), blank(5), blank(6)].concat()
    );
    store.purge(blank_entry(6).log_id).await.unwrap();
    store.blocking_append([blank_entry(7)]).await.unwrap();
    drop(store);
    assert_eq!(fs::read(&wal).unwrap(), blank(7));
    let mut reopened = FileRaftLogStore::open(root).unwrap();
    assert_eq!(
        reopened.get_log_state().await.unwrap().last_log_id,
        Some(blank_entry(7).log_id)
    );
}

#[tokio::test]
async fn retained_frame_changed_after_open_cannot_advance_purge_or_be_published() {
    for (damaged, short_read) in [
        ([blank(1), blank(3), blank(3)].concat(), false),
        (blank(1), true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let wal = root.join("raft-wal.log");
        let meta = root.join("raft-meta.json");
        let mut store = FileRaftLogStore::open(root).unwrap();
        store
            .blocking_append([blank_entry(1), blank_entry(2), blank_entry(3)])
            .await
            .unwrap();
        store
            .save_committed(Some(blank_entry(2).log_id))
            .await
            .unwrap();
        store.save_vote(&Vote::new_committed(7, 1)).await.unwrap();
        let mut peer = store.clone();
        let before = fs::read(&meta).unwrap();
        fs::write(&wal, &damaged).unwrap();
        if short_read {
            assert!(store.truncate(blank_entry(3).log_id).await.is_err());
        } else {
            assert!(store.purge(blank_entry(1).log_id).await.is_err());
        }
        assert!(peer.blocking_append([blank_entry(4)]).await.is_err());
        assert!(peer.save_vote(&Vote::new_committed(8, 1)).await.is_err());
        drop(peer);
        assert_eq!(
            store.get_log_state().await.unwrap().last_purged_log_id,
            None
        );
        assert_eq!(fs::read(&wal).unwrap(), damaged);
        assert_eq!(fs::read(&meta).unwrap(), before);
        drop(store);
        expect_corruption(root);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn short_wal_write_requires_reopen_before_any_writer_can_resume() {
    const CHILD: &str = "KARYON_RAFT_TEST_SHORT_WAL_WRITE";
    if std::env::var_os(CHILD).is_none() {
        // File size limits and SIGXFSZ affect every thread in the test process.
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "short_wal_write_requires_reopen_before_any_writer_can_resume",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let wal = root.join("raft-wal.log");
    let vote = Vote::new_committed(7, 1);
    let mut store = FileRaftLogStore::open(root).unwrap();
    store.save_vote(&vote).await.unwrap();
    store.blocking_append([blank_entry(1)]).await.unwrap();
    let mut peer = store.clone();

    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_FSIZE, &mut limit) },
        0
    );
    let partial = libc::rlimit {
        rlim_cur: (blank(1).len() + 3) as libc::rlim_t,
        rlim_max: limit.rlim_max,
    };
    assert_ne!(
        unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) },
        libc::SIG_ERR
    );
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &partial) }, 0);
    let failed = store.blocking_append([blank_entry(2)]).await;
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &limit) }, 0);
    assert!(failed.is_err());
    let torn = [blank(1), b"KRY".to_vec()].concat();
    assert_eq!(fs::read(&wal).unwrap(), torn);
    let last = blank_entry(1).log_id;
    assert_eq!(peer.get_log_state().await.unwrap().last_log_id, Some(last));
    assert!(peer.try_get_log_entries(2..).await.unwrap().is_empty());
    assert!(peer.blocking_append([blank_entry(2)]).await.is_err());
    assert!(peer.save_vote(&Vote::new_committed(8, 1)).await.is_err());
    assert!(peer.save_committed(Some(last)).await.is_err());
    assert!(peer.purge(last).await.is_err());
    assert!(store.truncate(last).await.is_err());
    assert_eq!(fs::read(&wal).unwrap(), torn);
    drop(peer);
    drop(store);

    let mut recovered = FileRaftLogStore::open(root).unwrap();
    assert_eq!(recovered.read_vote().await.unwrap(), Some(vote));
    assert_eq!(fs::read(&wal).unwrap(), blank(1));
    recovered.blocking_append([blank_entry(2)]).await.unwrap();
    assert_eq!(fs::read(&wal).unwrap(), [blank(1), blank(2)].concat());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn wal_sync_failure_neither_publishes_entries_nor_allows_a_new_vote() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // /dev/null accepts all writes but fails fdatasync.
    std::os::unix::fs::symlink("/dev/null", root.join("raft-wal.log")).unwrap();
    let mut store = FileRaftLogStore::open(root).unwrap();
    let vote = Vote::new_committed(7, 1);
    store.save_vote(&vote).await.unwrap();
    assert!(store.blocking_append([blank_entry(1)]).await.is_err());
    assert!(store.try_get_log_entries(..).await.unwrap().is_empty());
    assert!(store.save_vote(&Vote::new_committed(8, 1)).await.is_err());
    assert_eq!(store.read_vote().await.unwrap(), Some(vote));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn failed_wal_replacement_after_purge_cannot_write_to_the_displaced_file() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let wal = root.join("raft-wal.log");
    let old = root.join("displaced.log");
    let mut store = FileRaftLogStore::open(root).unwrap();
    store.save_vote(&Vote::new_committed(7, 1)).await.unwrap();
    store.blocking_append([blank_entry(1)]).await.unwrap();

    fs::rename(&wal, &old).unwrap();
    fs::create_dir(&wal).unwrap();
    let first = blank_entry(1).log_id;
    assert!(store.purge(first).await.is_err());
    assert_eq!(
        store.get_log_state().await.unwrap().last_purged_log_id,
        Some(first)
    );
    assert!(store.blocking_append([blank_entry(2)]).await.is_err());
    assert_eq!(fs::read(&old).unwrap(), blank(1));
    drop(store);

    fs::remove_dir(&wal).unwrap();
    fs::rename(&old, &wal).unwrap();
    let mut recovered = FileRaftLogStore::open(root).unwrap();
    assert_eq!(
        recovered.get_log_state().await.unwrap().last_purged_log_id,
        Some(first)
    );
    recovered.blocking_append([blank_entry(2)]).await.unwrap();
    assert_eq!(fs::read(wal).unwrap(), [blank(1), blank(2)].concat());
}

fn padded_frame(index: u64) -> Vec<u8> {
    let mut payload = serde_json::to_vec(&blank_entry(index)).unwrap();
    payload.resize(8 * 1024 * 1024, b' ');
    frame(&payload)
}

fn large_entry(index: u64) -> Entry<KaryonRaftTypeConfig> {
    use karyon_control::ControlCommand;
    use karyon_control::raft::{RaftBatchRequest, TimestampedCommand};
    use karyon_schema::{BudgetPoolId, BudgetPoolSpec, Namespace};
    Entry {
        log_id: blank_entry(index).log_id,
        payload: EntryPayload::Normal(RaftBatchRequest {
            commands: vec![TimestampedCommand {
                timestamp_ms: 0,
                command: ControlCommand::CreateBudgetPool {
                    spec: BudgetPoolSpec {
                        pool_id: BudgetPoolId::new("wal-test"),
                        namespace: Namespace::new("wal"),
                        max_cost_micro_usd: 1,
                        pricing_version: "x".repeat(8 * 1024 * 1024),
                    },
                },
            }],
        }),
    }
}

fn active_wal(root: &Path) -> std::path::PathBuf {
    let meta: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("raft-meta.json")).unwrap()).unwrap();
    let id = uuid::Uuid::parse_str(meta["segments"]["active"].as_str().unwrap()).unwrap();
    root.join(format!("raft-wal-{}.log", id.simple()))
}

async fn assert_range(root: &Path, range: std::ops::RangeInclusive<u64>) {
    let mut store = FileRaftLogStore::open(root).unwrap();
    let ids: Vec<_> = store
        .try_get_log_entries(..)
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.log_id.index)
        .collect();
    assert_eq!(ids, range.collect::<Vec<_>>());
}

#[cfg(unix)]
#[tokio::test]
async fn sealed_segments_survive_partial_purge_and_only_the_truncated_boundary_is_replaced() {
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let first = root.join("raft-wal.log");
    fs::write(&first, [blank(1), padded_frame(2)].concat()).unwrap();
    let first_id = fs::metadata(&first).unwrap().ino();
    let mut store = FileRaftLogStore::open(root).unwrap();
    store.save_vote(&Vote::new_committed(7, 1)).await.unwrap();
    store
        .blocking_append([blank_entry(3), large_entry(4)])
        .await
        .unwrap();
    let second = active_wal(root);
    let second_info = fs::metadata(&second).unwrap();
    store.blocking_append([blank_entry(5)]).await.unwrap();
    let active = active_wal(root);
    let second_bytes = fs::read(&second).unwrap();
    assert_ne!(second, active);
    let before = store.wal_bytes();
    assert_eq!(
        before,
        fs::metadata(&first).unwrap().len() + second_info.len() + blank(5).len() as u64
    );
    store.purge(blank_entry(1).log_id).await.unwrap();
    assert_eq!(store.wal_bytes(), before);
    assert_eq!(fs::metadata(&first).unwrap().ino(), first_id);
    drop(store);
    assert_range(root, 2..=5).await;
    let mut store = FileRaftLogStore::open(root).unwrap();
    // Cut through the second segment. The first segment retains its original inode.
    store.truncate(blank_entry(4).log_id).await.unwrap();
    assert_eq!(fs::metadata(&first).unwrap().ino(), first_id);
    assert!(!second.exists());
    assert!(!active.exists());
    assert_eq!(fs::read(active_wal(root)).unwrap(), blank(3));
    store
        .blocking_append([blank_entry(4), blank_entry(5), blank_entry(6)])
        .await
        .unwrap();
    drop(store);
    // An interrupted cleanup leaves obsolete generations. They cannot reappear after restart.
    fs::write(&second, second_bytes).unwrap();
    fs::write(&active, blank(5)).unwrap();
    assert_range(root, 2..=6).await;
    assert!(!second.exists());
    assert!(!active.exists());
    let mut store = FileRaftLogStore::open(root).unwrap();
    let tail = active_wal(root);
    let tail_id = fs::metadata(&tail).unwrap().ino();
    store.purge(blank_entry(2).log_id).await.unwrap();
    assert!(!first.exists());
    assert_eq!(fs::metadata(&tail).unwrap().ino(), tail_id);
    assert_eq!(store.wal_bytes(), fs::metadata(&tail).unwrap().len());
    drop(store);
    assert_range(root, 3..=6).await;
}

#[tokio::test]
async fn damaged_or_missing_sealed_file_cannot_be_repaired_as_a_torn_active_tail() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let first = root.join("raft-wal.log");
    let original = [blank(1), padded_frame(2)].concat();
    fs::write(&first, &original).unwrap();
    let mut store = FileRaftLogStore::open(root).unwrap();
    store.save_vote(&Vote::new_committed(7, 1)).await.unwrap();
    store.blocking_append([blank_entry(3)]).await.unwrap();
    let active = active_wal(root);
    let meta = root.join("raft-meta.json");
    let before = fs::read(&meta).unwrap();
    let mut damaged = original.clone();
    let end = damaged.len() - 1;
    damaged[end] ^= 1;
    fs::write(&first, &damaged).unwrap();
    assert!(store.purge(blank_entry(1).log_id).await.is_err());
    assert!(store.blocking_append([blank_entry(4)]).await.is_err());
    drop(store);
    assert_eq!(fs::read(&meta).unwrap(), before);
    expect_corruption(root);
    let torn = [blank(3), b"KRY".to_vec()].concat();
    fs::write(&active, &torn).unwrap();
    fs::write(&first, &original[..end]).unwrap();
    expect_corruption(root);
    assert_eq!(fs::read(&active).unwrap(), torn);
    fs::remove_file(&first).unwrap();
    assert!(FileRaftLogStore::open(root).is_err());
    assert!(!first.exists());
    fs::write(&first, &original).unwrap();
    fs::remove_file(&meta).unwrap();
    assert!(FileRaftLogStore::open(root).is_err());
    assert_eq!(fs::read(&active).unwrap(), torn);
    fs::write(&meta, before).unwrap();
    assert_range(root, 1..=3).await;
    assert_eq!(fs::read(&active).unwrap(), blank(3));
    fs::remove_file(&active).unwrap();
    assert!(FileRaftLogStore::open(root).is_err());
    assert!(!active.exists());
}

#[tokio::test]
async fn restart_on_either_side_of_first_segment_publication_keeps_the_synced_prefix() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut store = FileRaftLogStore::open(root).unwrap();
    store.save_vote(&Vote::new_committed(1, 1)).await.unwrap();
    store.blocking_append([large_entry(1)]).await.unwrap();
    let old_meta = fs::read(root.join("raft-meta.json")).unwrap();
    store.blocking_append([blank_entry(2)]).await.unwrap();
    drop(store);
    let candidate = active_wal(root);
    let new_meta = fs::read(root.join("raft-meta.json")).unwrap();
    fs::write(&candidate, []).unwrap();
    // Crash after syncing the empty generation but before committing the new metadata.
    fs::write(root.join("raft-meta.json"), old_meta).unwrap();
    assert_range(root, 1..=1).await;
    assert!(!candidate.exists());
    // Crash after the metadata commit but before appending the next entry.
    fs::write(&candidate, []).unwrap();
    fs::write(root.join("raft-meta.json"), new_meta).unwrap();
    let mut store = FileRaftLogStore::open(root).unwrap();
    store.blocking_append([blank_entry(2)]).await.unwrap();
    drop(store);
    assert_range(root, 1..=2).await;
}
#[tokio::test]
async fn rotation_cannot_seal_a_displaced_wal_or_acknowledge_its_successor() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let wal = root.join("raft-wal.log");
    fs::write(&wal, padded_frame(1)).unwrap();
    let mut store = FileRaftLogStore::open(root).unwrap();
    store.save_vote(&Vote::new_committed(3, 1)).await.unwrap();
    let meta = root.join("raft-meta.json");
    let before = fs::read(&meta).unwrap();
    fs::rename(&wal, root.join("displaced")).unwrap();
    assert!(store.blocking_append([blank_entry(2)]).await.is_err());
    assert!(store.try_get_log_entries(2..).await.unwrap().is_empty());
    assert_eq!(fs::read(&meta).unwrap(), before);
    fs::rename(root.join("displaced"), &wal).unwrap();
    assert!(store.save_vote(&Vote::new_committed(4, 1)).await.is_err());
    drop(store);
    assert_range(root, 1..=1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn duplicate_node_cannot_repair_a_live_wal_and_shutdown_releases_the_directory() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = RaftControlConfig::single_node(dir.path().to_owned(), "127.0.0.1:0".parse().unwrap());
    let start =
        |cfg| RaftControlNode::start(cfg, Arc::new(SystemClock), NetworkFaultController::new());
    let node = start(cfg.clone()).await.unwrap();
    node.initialize_cluster(BTreeMap::from([(
        1,
        RaftPeerNode::new(node.bound_addr().to_string()),
    )]))
    .await
    .unwrap();
    node.wait_for_leader(Duration::from_secs(5)).await.unwrap();
    node.sync_linearizable_read().await.unwrap();

    // A new, synced segment is invisible to the manifest until publication.
    // A competing startup must not collect it as an orphan even on a different port.
    let candidate = dir
        .path()
        .join("raft-node-1/wal")
        .join(format!("raft-wal-{}.log", uuid::Uuid::new_v4().simple()));
    fs::write(&candidate, []).unwrap();
    let stale = dir.path().join(".karyon-raft-cache-xu316N");
    fs::create_dir(&stale).unwrap();
    fs::write(stale.join("snapshot.sqlite"), b"partial").unwrap();
    let unrelated = dir.path().join(".tmpxu316N");
    fs::create_dir(&unrelated).unwrap();
    fs::write(unrelated.join("snapshot.sqlite"), b"other").unwrap();
    let snapshots = dir.path().join("raft-node-1/snapshots");
    let abandoned = snapshots.join(".karyon-raft-cache-MKb932");
    fs::create_dir(&abandoned).unwrap();
    for image in ["cutpoint.sqlite", "snapshot.sqlite"] {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            fs::write(abandoned.join(format!("{image}{suffix}")), b"partial").unwrap();
        }
    }
    let foreign = snapshots.join(".tmpMKb932");
    fs::create_dir(&foreign).unwrap();
    fs::write(foreign.join("cutpoint.sqlite"), b"other").unwrap();
    let mixed = snapshots.join(".karyon-raft-cache-LM9c1A");
    fs::create_dir(&mixed).unwrap();
    fs::write(mixed.join("snapshot.sqlite.bak"), b"keep").unwrap();
    std::os::unix::fs::symlink(&foreign, snapshots.join(".karyon-raft-cache-z9j5T6")).unwrap();
    std::os::unix::fs::symlink(
        foreign.join("cutpoint.sqlite"),
        mixed.join("cutpoint.sqlite"),
    )
    .unwrap();
    let mut other = cfg.clone();
    other.node_id += 1;
    for duplicate in [cfg.clone(), other] {
        match start(duplicate).await {
            Ok(second) => {
                second.shutdown().await;
                panic!("two Raft nodes opened the same state directory");
            }
            Err(error) => assert!(matches!(error, ControlError::Conflict(_)), "{error}"),
        }
        assert!(candidate.exists());
        assert!(stale.join("snapshot.sqlite").exists());
        assert!(abandoned.join("cutpoint.sqlite").exists());
    }
    assert!(!dir.path().join("raft-node-2").exists());
    node.sync_linearizable_read().await.unwrap();
    node.shutdown().await;
    // A handle retained for diagnostics must not keep the stopped runtime's lock.
    let restarted = start(cfg).await.unwrap();
    assert!(!candidate.exists());
    assert!(!stale.exists());
    assert!(!abandoned.exists());
    assert_eq!(fs::read(foreign.join("cutpoint.sqlite")).unwrap(), b"other");
    assert_eq!(
        fs::read(mixed.join("snapshot.sqlite.bak")).unwrap(),
        b"keep"
    );
    assert!(mixed.join("cutpoint.sqlite").is_symlink());
    assert!(unrelated.join("snapshot.sqlite").exists());
    restarted.shutdown().await;
}
