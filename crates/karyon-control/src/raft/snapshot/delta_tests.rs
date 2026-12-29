use super::*;
use std::cell::Cell;
use std::process::Command;

thread_local! {
    static CRASH_BEFORE_MANIFEST: Cell<bool> = const { Cell::new(false) };
}

pub(super) fn after_data_publication() {
    if CRASH_BEFORE_MANIFEST.get() {
        // No unwinding or destructors. Leave precisely the durable files that
        // were visible between the body and manifest directory barriers.
        std::process::exit(79);
    }
}

fn wire(mut seed: u64, version: u8) -> Vec<u8> {
    let mut input = Vec::with_capacity(1024 * 1024);
    for _ in 0..128 * 1024 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        input.extend_from_slice(&seed.to_le_bytes());
    }
    input[14] = version;
    input[450_000] = version;
    input.extend(std::iter::repeat_n(version, version as usize));
    zstd::encode_all(&input[..], 1).unwrap()
}

fn publish(store: &SnapshotDiskStore, image: &[u8], id: &str) -> io::Result<()> {
    let meta = SnapshotMeta {
        snapshot_id: id.into(),
        ..Default::default()
    };
    let mut generation = store.begin_generation()?;
    for part in image.chunks(87_201) {
        generation.write_all(part)?;
    }
    assert_eq!(store.finish_generation(&meta, generation)?, image);
    Ok(())
}

fn published(store: &SnapshotDiskStore, image: &[u8], id: &str) -> io::Result<()> {
    let (meta, data) = SnapshotDiskStore::open(&store.dir)?
        .load_current()?
        .unwrap();
    assert_eq!(meta.snapshot_id, id);
    assert_eq!(data, image);
    Ok(())
}

#[test]
fn restart_after_delta_sync_before_manifest_preserves_previous_generation() -> io::Result<()> {
    const CHILD: &str = "KARYON_SNAPSHOT_TEST_DIR";
    if let Some(directory) = std::env::var_os(CHILD) {
        let store = SnapshotDiskStore::open(Path::new(&directory))?;
        CRASH_BEFORE_MANIFEST.set(true);
        publish(&store, &wire(3, 2), "second")?;
        panic!("the publisher did not reach its crash point");
    }

    let root = tempfile::tempdir()?;
    let store = SnapshotDiskStore::open(root.path())?;
    let first = wire(3, 1);
    publish(&store, &first, "first")?;
    let status = Command::new(std::env::current_exe()?)
        .arg("--exact")
        .arg("raft::snapshot::delta_tests::restart_after_delta_sync_before_manifest_preserves_previous_generation")
        .env(CHILD, root.path())
        .status()?;
    assert_eq!(status.code(), Some(79));
    assert!(
        fs::read_dir(root.path())?
            .flatten()
            .any(|e| e.file_name().as_encoded_bytes().starts_with(b"delta-"))
    );
    published(&store, &first, "first")?;
    let second = wire(3, 2);
    publish(&store, &second, "second")?;
    published(&store, &second, "second")
}

#[test]
fn single_hop_deltas_survive_restart_pin_and_full_rebase() -> io::Result<()> {
    let root = tempfile::tempdir()?;
    let store = SnapshotDiskStore::open(root.path())?;
    let base = wire(3, 1);
    let second = wire(3, 2);
    let third = wire(3, 3);
    publish(&store, &base, "base")?;
    let baseline = store.current_manifest()?.unwrap().data_path(root.path());
    publish(&store, &second, "second")?;
    let manifest = store.current_manifest()?.unwrap();
    let patch = manifest.data_path(root.path());
    assert!(manifest.delta.is_some());
    assert!(fs::metadata(&patch)?.len() < second.len() as u64 / 4);
    let pinned = store.pin_current()?.unwrap();
    published(&store, &second, "second")?;

    publish(&store, &third, "third")?;
    let manifest = store.current_manifest()?.unwrap();
    assert_eq!(full_path(root.path(), manifest.base_digest()), baseline);
    assert!(!patch.exists());
    let latest_patch = manifest.data_path(root.path());
    assert!(latest_patch.exists());
    published(&store, &third, "third")?;

    let unrelated = root.path().join("delta-keep.bin");
    fs::write(&unrelated, b"test")?;
    let replacement = wire(7, 1);
    publish(&store, &replacement, "replacement")?;
    assert!(store.current_manifest()?.unwrap().delta.is_none());
    assert!(!baseline.exists() && !latest_patch.exists());
    assert!(unrelated.exists());
    published(&store, &replacement, "replacement")?;
    assert_eq!(store.load_pinned(pinned)?.1, second);
    Ok(())
}

#[test]
fn corrupted_delta_base_patch_or_manifest_never_returns_partial_bytes() -> io::Result<()> {
    let root = tempfile::tempdir()?;
    let store = SnapshotDiskStore::open(root.path())?;
    let base = wire(5, 1);
    let second = wire(5, 2);
    publish(&store, &base, "base")?;
    publish(&store, &second, "second")?;
    let mut manifest = store.current_manifest()?.unwrap();
    assert!(manifest.delta.is_some());
    let path = root.path().join("current.manifest.json");
    let good = fs::read(&path)?;
    for file in [
        manifest.data_path(root.path()),
        full_path(root.path(), manifest.base_digest()),
    ] {
        let bytes = fs::read(&file)?;
        fs::write(&file, b"corrupt")?;
        assert_eq!(
            store.load_current().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        fs::remove_file(&file)?;
        assert_eq!(
            store.load_current().unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        fs::write(file, bytes)?;
    }
    manifest.manifest_sha256 = None;
    fs::write(&path, serde_json::to_vec(&manifest)?)?;
    assert!(store.load_current().is_err());

    // A malformed source offset must fail even with a valid manifest digest.
    let mut document: serde_json::Value = serde_json::from_slice(&good)?;
    document["delta"]["copies"][0]["from"] = serde_json::json!(usize::MAX);
    fs::write(&path, serde_json::to_vec(&document)?)?;
    assert!(store.pin_current().is_err());
    let mut broken: Manifest = serde_json::from_value(document)?;
    broken.manifest_sha256 = Some(broken.checksum()?);
    fs::write(&path, serde_json::to_vec(&broken)?)?;
    assert_eq!(
        store.load_current().unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );

    fs::write(&path, good)?;
    published(&store, &second, "second")
}

#[tokio::test]
async fn published_delta_recovers_an_empty_projection_and_replicates_as_full_zstd() {
    use crate::{
        StateEngine,
        raft::{KaryonRaftTypeConfig, SqliteRaftStateMachine},
    };
    use karyon_schema::SystemClock;
    use openraft::storage::{RaftSnapshotBuilder, RaftStateMachine};
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    use std::sync::Arc;

    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("snapshots");
    let machine = |name: &str, snapshots: &Path| {
        let engine = StateEngine::open(&root.path().join(name), Arc::new(SystemClock)).unwrap();
        SqliteRaftStateMachine::open(Arc::new(engine), snapshots).unwrap()
    };
    let entry = |index| Entry::<KaryonRaftTypeConfig> {
        log_id: LogId::new(CommittedLeaderId::new(1, 1), index),
        payload: EntryPayload::Blank,
    };
    let mut source = machine("source.sqlite", &dir);
    rusqlite::Connection::open(root.path().join("source.sqlite"))
        .unwrap()
        .execute(
            "INSERT INTO raft_meta VALUES ('payload', hex(randomblob(786432)))",
            [],
        )
        .unwrap();
    let payload = source.engine().get_raft_meta("payload").unwrap();
    source.apply([entry(1)]).await.unwrap();
    source.build_snapshot().await.unwrap();
    source.apply([entry(2)]).await.unwrap();
    let generated = source.build_snapshot().await.unwrap();
    drop(source);

    let store = SnapshotDiskStore::open(&dir).unwrap();
    let manifest = store.current_manifest().unwrap().unwrap();
    assert!(manifest.delta.is_some());
    let patch = fs::metadata(manifest.data_path(&dir)).unwrap().len();
    let wire_bytes = generated.snapshot.get_ref().len() as u64;
    eprintln!("SQLite snapshot patch={patch} wire={wire_bytes}");
    assert!(patch < wire_bytes / 4);

    let mut recovered = machine("empty.sqlite", &dir);
    assert_eq!(
        recovered.applied_state().await.unwrap().0,
        Some(entry(2).log_id)
    );
    assert_eq!(
        recovered.engine().get_raft_meta("payload").unwrap(),
        payload
    );
    let wire = recovered.get_current_snapshot().await.unwrap().unwrap();
    assert_eq!(wire.meta, generated.meta);
    assert_eq!(wire.snapshot.get_ref(), generated.snapshot.get_ref());
    let mut follower = machine("replica.sqlite", &root.path().join("peer"));
    follower
        .install_snapshot(&wire.meta, wire.snapshot)
        .await
        .unwrap();
    assert_eq!(
        follower.applied_state().await.unwrap().0,
        Some(entry(2).log_id)
    );
    assert_eq!(follower.engine().get_raft_meta("payload").unwrap(), payload);
}

#[test]
fn shifted_stream_reuses_bytes_and_large_prune_releases_old_base() -> io::Result<()> {
    let root = tempfile::tempdir()?;
    let store = SnapshotDiskStore::open(root.path())?;
    let base = wire(9, 1);
    publish(&store, &base, "base")?;
    let baseline = store.current_manifest()?.unwrap().data_path(root.path());
    let mut shifted = zstd::encode_all(b"earlier frame".as_slice(), 1)?;
    shifted.extend_from_slice(&base);
    publish(&store, &shifted, "shifted")?;
    let manifest = store.current_manifest()?.unwrap();
    assert!(manifest.delta.is_some());
    assert!(fs::metadata(manifest.data_path(root.path()))?.len() < shifted.len() as u64 / 4);
    published(&store, &shifted, "shifted")?;

    // Retaining only a small unchanged range should release a large baseline.
    let short = &base[..base.len() / 3];
    assert!(short.len() >= delta::MIN_IMAGE);
    publish(&store, short, "pruned")?;
    assert!(store.current_manifest()?.unwrap().delta.is_none());
    assert!(!baseline.exists());
    published(&store, short, "pruned")
}
