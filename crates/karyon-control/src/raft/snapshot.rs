//! Zstd-compressed snapshot persistence helper for `OpenRaft` `RaftStateMachine`.

mod delta;
#[cfg(all(test, target_os = "linux"))]
mod delta_tests;

use self::delta::Delta;
use crate::raft::RaftPeerNode;
use openraft::SnapshotMeta;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Clone, Debug)]
pub struct StoredSnapshotFiles {
    pub meta: SnapshotMeta<u64, RaftPeerNode>,
    pub data_path: PathBuf,
}

pub struct SnapshotDiskStore {
    dir: PathBuf,
    // Keep a candidate baseline alive across comparison and publication.
    // Readers only acquire access while pinning immutable files.
    publisher: Mutex<()>,
    access: Mutex<()>,
}

pub type LoadedSnapshot = (SnapshotMeta<u64, RaftPeerNode>, Vec<u8>);

// The descriptor keeps this immutable generation alive even if publication
// unlinks its name before the body is read.
pub(super) struct PinnedSnapshot {
    pub(super) meta: SnapshotMeta<u64, RaftPeerNode>,
    generation: File,
    delta: Option<(Delta, File)>,
    sha256: Option<[u8; 32]>,
    verify_position: bool,
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    meta: SnapshotMeta<u64, RaftPeerNode>,
    sha256: [u8; 32],
    #[serde(default)]
    manifest_sha256: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    delta: Option<Delta>,
}

impl Manifest {
    fn new(meta: &SnapshotMeta<u64, RaftPeerNode>, sha256: [u8; 32]) -> io::Result<Self> {
        let mut manifest = Self {
            meta: meta.clone(),
            sha256,
            manifest_sha256: None,
            delta: None,
        };
        manifest.manifest_sha256 = Some(manifest.checksum()?);
        Ok(manifest)
    }

    fn checksum(&self) -> io::Result<[u8; 32]> {
        let encoded = match &self.delta {
            None => serde_json::to_vec(&(&self.meta, self.sha256))?,
            Some(delta) => serde_json::to_vec(&(&self.meta, self.sha256, delta))?,
        };
        Ok(Sha256::digest(encoded).into())
    }

    fn data_path(&self, dir: &Path) -> PathBuf {
        match &self.delta {
            None => full_path(dir, self.sha256),
            Some(delta) => dir.join(format!("delta-{}.bin", hex::encode(delta.patch_sha256))),
        }
    }

    fn base_digest(&self) -> [u8; 32] {
        self.delta.as_ref().map_or(self.sha256, |d| d.base_sha256)
    }
}

fn full_path(dir: &Path, digest: [u8; 32]) -> PathBuf {
    dir.join(format!("generation-{}.zst", hex::encode(digest)))
}

pub(crate) async fn run_snapshot_work<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> io::Result<T> {
    let (send, receive) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("karyon-snapshot".into())
        .spawn(move || {
            #[cfg(target_os = "linux")]
            {
                // Linux nice is per-thread. The default I/O class also derives
                // its best-effort level from nice where the scheduler supports it.
                // SAFETY: nice takes only a scalar increment. A denied hint is harmless.
                unsafe { libc::nice(10) };
            }
            let _ = send.send(work());
        })?;
    receive.await.map_err(io::Error::other)
}

pub(crate) struct StagedFile {
    file: tempfile::NamedTempFile,
    bytes: u64,
}

impl StagedFile {
    pub(crate) fn new(dir: &Path) -> io::Result<Self> {
        Ok(Self {
            file: tempfile::NamedTempFile::new_in(dir)?,
            bytes: 0,
        })
    }

    pub(crate) fn persist(self, path: &Path) -> io::Result<File> {
        self.file.persist(path).map_err(|e| e.error)
    }
}

impl Write for StagedFile {
    fn write(&mut self, chunk: &[u8]) -> io::Result<usize> {
        const RANGE: u64 = 256 * 1024;
        #[cfg(target_os = "linux")]
        if self.bytes != 0 && self.bytes % RANGE == 0 {
            use std::os::fd::AsRawFd;
            // SAFETY: the descriptor is live and the range was just written.
            // WRITE starts I/O without a durability guarantee. Unsupported
            // hints fall back to normal writeback. Propagate storage errors.
            let rc = unsafe {
                libc::sync_file_range(
                    self.file.as_raw_fd(),
                    (self.bytes - RANGE) as i64,
                    RANGE as i64,
                    libc::SYNC_FILE_RANGE_WRITE,
                )
            };
            if rc != 0 {
                let e = io::Error::last_os_error();
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EIO | libc::ENOSPC | libc::EDQUOT)
                ) {
                    return Err(e);
                }
            }
        }
        let remaining = (RANGE - self.bytes % RANGE) as usize;
        let n = self.file.write(&chunk[..chunk.len().min(remaining)])?;
        self.bytes += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

pub(crate) struct StagedImage {
    staged: StagedFile,
    digest: Sha256,
}

impl StagedImage {
    pub(crate) fn new(dir: &Path) -> io::Result<Self> {
        Ok(Self {
            staged: StagedFile::new(dir)?,
            digest: Sha256::new(),
        })
    }

    pub(crate) fn sha256(&self) -> [u8; 32] {
        self.digest.clone().finalize().into()
    }

    pub(crate) fn len(&self) -> u64 {
        self.staged.bytes
    }
}

impl Write for StagedImage {
    fn write(&mut self, chunk: &[u8]) -> io::Result<usize> {
        let n = self.staged.write(chunk)?;
        self.digest.update(&chunk[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.staged.flush()
    }
}

// OpenRaft needs the complete compressed bytes regardless of how much can
// be reused on disk. Defer staging until we know which bytes are new.
pub(super) struct SnapshotGeneration {
    staged: StagedFile,
    digest: Sha256,
    bytes: Vec<u8>,
}

impl Write for SnapshotGeneration {
    fn write(&mut self, chunk: &[u8]) -> io::Result<usize> {
        self.digest.update(chunk);
        self.bytes.extend_from_slice(chunk);
        Ok(chunk.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// Nothing references these private files until every sync succeeds. Submit
// the independent barriers together so they can share a journal commit.
// Callers hold one slot per export or snapshot writer. At most four extra
// syncs run per export, and one per snapshot. Always join before publication.
pub(crate) fn sync_staged(first: &File, others: &[&File]) -> io::Result<()> {
    std::thread::scope(|scope| {
        let mut workers = Vec::with_capacity(others.len());
        for &file in others {
            match std::thread::Builder::new().spawn_scoped(scope, move || file.sync_all()) {
                Ok(worker) => workers.push(worker),
                Err(_) => file.sync_all()?,
            }
        }
        first.sync_all()?;
        for worker in workers {
            worker
                .join()
                .map_err(|_| io::Error::other("staging sync panicked"))??;
        }
        Ok(())
    })
}

fn publish_synced(dir: &Path, dest: &Path, file: tempfile::NamedTempFile) -> io::Result<()> {
    file.persist(dest)?;
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}

impl SnapshotDiskStore {
    pub fn open(dir: &Path) -> Result<Self, io::Error> {
        fs::create_dir_all(dir)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            publisher: Mutex::new(()),
            access: Mutex::new(()),
        })
    }

    // Only the final rename of the private backup directory publishes these files.
    // Write everything before syncing so the filesystem can share a journal commit.
    pub(crate) fn stage_cutpoint(
        staging: &tempfile::TempDir,
        meta: &SnapshotMeta<u64, RaftPeerNode>,
        image: StagedImage,
    ) -> io::Result<(PathBuf, File, File)> {
        let dir = staging.path().join("snapshot");
        fs::create_dir(&dir)?;
        let manifest = Manifest::new(meta, image.sha256())?;
        let path = manifest.data_path(&dir);
        let mut index = tempfile::NamedTempFile::new_in(&dir)?;
        index.write_all(&serde_json::to_vec(&manifest)?)?;
        Ok((
            path.clone(),
            image.staged.persist(&path)?,
            index.persist(dir.join("current.manifest.json"))?,
        ))
    }

    pub(super) fn begin_generation(&self) -> io::Result<SnapshotGeneration> {
        Ok(SnapshotGeneration {
            staged: StagedFile::new(&self.dir)?,
            digest: Sha256::new(),
            bytes: Vec::new(),
        })
    }

    pub(super) fn finish_generation(
        &self,
        meta: &SnapshotMeta<u64, RaftPeerNode>,
        generation: SnapshotGeneration,
    ) -> io::Result<Vec<u8>> {
        let SnapshotGeneration {
            mut staged,
            digest,
            bytes,
        } = generation;
        let _publisher = self.publisher.lock().unwrap_or_else(|e| e.into_inner());
        let mut manifest = Manifest::new(meta, digest.finalize().into())?;
        let mut patch = None;
        if bytes.len() >= delta::MIN_IMAGE
            && let Some(current) = self.current_manifest()?
            && current.manifest_sha256.is_some()
        {
            let base = current.base_digest();
            let file = File::open(full_path(&self.dir, base))?;
            if let Some((delta, data)) = Delta::build(file, base, &bytes)? {
                manifest.delta = Some(delta);
                manifest.manifest_sha256 = Some(manifest.checksum()?);
                patch = Some(data);
            }
        }
        let data = patch.as_deref().unwrap_or(&bytes);
        const INTERVAL: usize = 1024 * 1024;
        for part in data.chunks(INTERVAL) {
            staged.write_all(part)?;
            if part.len() == INTERVAL {
                staged.file.as_file().sync_data()?;
            }
        }
        self.publish(&manifest, staged.file)?;
        tracing::info!(
            incremental = patch.is_some(),
            persisted_bytes = data.len(),
            wire_bytes = bytes.len(),
            "stored Raft snapshot generation"
        );
        Ok(bytes)
    }

    // Received snapshots and callers requesting a standalone data path
    // publish a full generation independent of all previous local files.
    pub fn save(
        &self,
        meta: &SnapshotMeta<u64, RaftPeerNode>,
        zstd_bytes: &[u8],
    ) -> io::Result<StoredSnapshotFiles> {
        let mut image = StagedImage::new(&self.dir)?;
        image.write_all(zstd_bytes)?;
        let hash = image.sha256();
        self.commit(meta, image.staged.file, hash)
    }

    fn commit(
        &self,
        meta: &SnapshotMeta<u64, RaftPeerNode>,
        staged: tempfile::NamedTempFile,
        sha256: [u8; 32],
    ) -> io::Result<StoredSnapshotFiles> {
        let _publisher = self.publisher.lock().unwrap_or_else(|e| e.into_inner());
        self.publish(&Manifest::new(meta, sha256)?, staged)
    }

    fn publish(
        &self,
        manifest: &Manifest,
        staged: tempfile::NamedTempFile,
    ) -> io::Result<StoredSnapshotFiles> {
        let path = manifest.data_path(&self.dir);
        let mut index = tempfile::NamedTempFile::new_in(&self.dir)?;
        index.write_all(&serde_json::to_vec(manifest)?)?;
        sync_staged(staged.as_file(), &[index.as_file()])?;

        // Keep the directory barriers ordered. The manifest can only point to
        // an already durable generation, even after an interrupted rename.
        let _guard = self.access.lock().unwrap_or_else(|e| e.into_inner());
        publish_synced(&self.dir, &path, staged)?;
        #[cfg(all(test, target_os = "linux"))]
        delta_tests::after_data_publication();
        publish_synced(&self.dir, &self.dir.join("current.manifest.json"), index)?;

        // Remove obsolete files only after the new manifest is durable.
        // A delta always names one full baseline, never another delta.
        let base_path = full_path(&self.dir, manifest.base_digest());
        if let Ok(entries) = fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                let obsolete = name
                    .strip_prefix("generation-")
                    .and_then(|s| s.strip_suffix(".zst"))
                    .or_else(|| {
                        name.strip_prefix("delta-")
                            .and_then(|s| s.strip_suffix(".bin"))
                    })
                    .is_some_and(|hash| {
                        hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())
                    });
                if obsolete && entry.path() != path && entry.path() != base_path {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
        Ok(StoredSnapshotFiles {
            meta: manifest.meta.clone(),
            data_path: path,
        })
    }

    pub fn load_current(&self) -> Result<Option<LoadedSnapshot>, io::Error> {
        self.pin_current()?
            .map(|pin| self.load_pinned(pin))
            .transpose()
    }

    fn current_manifest(&self) -> io::Result<Option<Manifest>> {
        let encoded = match fs::read(self.dir.join("current.manifest.json")) {
            Ok(encoded) => encoded,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let manifest: Manifest = serde_json::from_slice(&encoded)?;
        let valid = match manifest.manifest_sha256 {
            Some(expected) => manifest.checksum()? == expected,
            None => manifest.delta.is_none(),
        };
        if !valid {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "snapshot metadata checksum mismatch",
            ));
        }
        Ok(Some(manifest))
    }

    pub(super) fn pin_current(&self) -> io::Result<Option<PinnedSnapshot>> {
        let _guard = self.access.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(manifest) = self.current_manifest()? {
            let generation = File::open(manifest.data_path(&self.dir))?;
            let delta = match manifest.delta {
                Some(delta) => {
                    let base = File::open(full_path(&self.dir, delta.base_sha256))?;
                    Some((delta, base))
                }
                None => None,
            };
            return Ok(Some(PinnedSnapshot {
                generation,
                delta,
                meta: manifest.meta,
                sha256: Some(manifest.sha256),
                verify_position: manifest.manifest_sha256.is_none(),
            }));
        }

        // Older releases published the body and metadata with two renames.
        // A crash between them could leave different generations behind.
        let meta_bytes = match fs::read(self.dir.join("current.snapshot.meta.json")) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        Ok(Some(PinnedSnapshot {
            meta: serde_json::from_slice(&meta_bytes)?,
            generation: File::open(self.dir.join("current.snapshot.zst"))?,
            delta: None,
            sha256: None,
            verify_position: true,
        }))
    }

    pub(super) fn load_pinned(&self, mut pin: PinnedSnapshot) -> io::Result<LoadedSnapshot> {
        let mut data = Vec::new();
        pin.generation.read_to_end(&mut data)?;
        if let Some((delta, base)) = pin.delta {
            data = delta.restore(base, &data)?;
        }
        if let Some(expected) = pin.sha256 {
            let digest: [u8; 32] = Sha256::digest(&data).into();
            if digest != expected {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "snapshot checksum mismatch",
                ));
            }
        }
        if pin.verify_position {
            self.verify_legacy_position(&pin.meta, &data)?;
        }
        Ok((pin.meta, data))
    }

    fn verify_legacy_position(
        &self,
        meta: &SnapshotMeta<u64, RaftPeerNode>,
        data: &[u8],
    ) -> io::Result<()> {
        let staging = tempfile::tempdir_in(&self.dir)?;
        let path = staging.path().join("legacy.sqlite");
        zstd::stream::copy_decode(data, File::create(&path)?)?;
        let db =
            rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(io::Error::other)?;
        crate::raft::SnapshotPosition::read(&db)
            .and_then(|p| p.verify(meta))
            .map_err(io::Error::other)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn snapshot_work_progresses_with_tokio_blocking_pool_saturated() -> io::Result<()> {
        use crate::{ControlService, StateEngine, raft::SqliteRaftStateMachine};
        use karyon_broker::CapsuleTokenSigner;
        use karyon_schema::SystemClock;
        use openraft::storage::{RaftSnapshotBuilder, RaftStateMachine};
        use std::sync::Arc;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_time()
            .build()?;
        runtime.block_on(async {
            let dir = tempfile::tempdir()?;
            let engine = Arc::new(
                StateEngine::open(&dir.path().join("projection.sqlite"), Arc::new(SystemClock))
                    .unwrap(),
            );
            let mut sm =
                SqliteRaftStateMachine::open(engine.clone(), &dir.path().join("snapshots"))?;
            let control = ControlService::new(engine, CapsuleTokenSigner::generate());
            let (started, busy) = tokio::sync::oneshot::channel();
            let (release, wait) = std::sync::mpsc::channel::<()>();
            let occupied = tokio::task::spawn_blocking(move || {
                let _ = started.send(());
                let _ = wait.recv();
            });
            busy.await.map_err(io::Error::other)?;
            let result = tokio::time::timeout(std::time::Duration::from_secs(3), async {
                let manifest = control.export_backup_cutpoint().await.unwrap();
                assert!(manifest.snapshot_zst_bytes > 0);
                let mut builder = sm.get_snapshot_builder().await;
                let snap = builder.build_snapshot().await.unwrap();
                sm.install_snapshot(&snap.meta, snap.snapshot)
                    .await
                    .unwrap();
            })
            .await;
            drop(release);
            occupied.await.map_err(io::Error::other)?;
            result.map_err(io::Error::other)
        })
    }

    #[tokio::test]
    async fn cancellation_keeps_the_publication_slot_until_the_worker_finishes() {
        let slot = std::sync::Arc::new(tokio::sync::Mutex::new(()));
        let held = slot.clone().lock_owned().await;
        let (started, running) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let job = tokio::spawn(run_snapshot_work(move || {
            let _held = held;
            let _ = started.send(());
            let _ = wait.recv();
        }));
        running.await.unwrap();
        job.abort();
        assert!(job.await.unwrap_err().is_cancelled());
        assert!(slot.try_lock().is_err());
        drop(release);
        let _acquired = tokio::time::timeout(std::time::Duration::from_secs(3), slot.lock())
            .await
            .unwrap();
    }

    #[test]
    fn streamed_cutpoint_preserves_bytes_and_manifest_across_writeback_ranges() -> io::Result<()> {
        let staging = tempfile::tempdir()?;
        let meta = SnapshotMeta::default();
        let bytes: Vec<_> = (0..1_200_007).map(|i| (i % 251) as u8).collect();
        let mut stream = StagedImage::new(staging.path())?;
        for part in bytes.chunks(88_013) {
            stream.write_all(part)?;
        }
        assert_eq!(stream.len(), bytes.len() as u64);
        assert_eq!(stream.sha256(), <[u8; 32]>::from(Sha256::digest(&bytes)));
        let (_, data, index) = SnapshotDiskStore::stage_cutpoint(&staging, &meta, stream)?;
        sync_staged(&data, &[&index])?;
        let store = SnapshotDiskStore::open(&staging.path().join("snapshot"))?;
        assert_eq!(store.load_current()?, Some((meta, bytes)));
        Ok(())
    }

    #[test]
    fn failed_staged_generation_sync_keeps_previous_manifest_and_allows_retry() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let store = SnapshotDiskStore::open(dir.path())?;
        let meta = SnapshotMeta::default();
        store.save(&meta, b"old")?;

        // Keep the written staging path, but supply a descriptor that rejects fsync.
        let mut staged = tempfile::NamedTempFile::new_in(dir.path())?;
        staged.write_all(b"new")?;
        *staged.as_file_mut() = File::open("/dev/null")?;
        let error = store
            .commit(&meta, staged, Sha256::digest(b"new").into())
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(store.load_current()?.unwrap().1, b"old");

        store.save(&meta, b"new")?;
        assert_eq!(store.load_current()?.unwrap().1, b"new");
        Ok(())
    }

    #[test]
    fn failed_staged_secondary_sync_propagates_and_allows_retry() -> io::Result<()> {
        let data = tempfile::tempfile()?;
        let index = tempfile::tempfile()?;
        let invalid = File::open("/dev/null")?;
        let error = sync_staged(&data, &[&index, &invalid]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        sync_staged(&data, &[&index])
    }
}
