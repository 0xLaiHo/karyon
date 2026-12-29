//! Durable CRC32-framed file-backed `RaftLogStorage` (`openraft` storage-v2) with explicit
//! `fdatasync` (`File::sync_data`) on every log append and atomic temp+rename+fsync for votes.

#[cfg(all(test, target_os = "linux"))]
mod crash;
mod spare;
mod writer;
use crate::raft::KaryonRaftTypeConfig;
use openraft::storage::{LogFlushed, LogState, RaftLogReader, RaftLogStorage};
use openraft::{Entry, ErrorSubject, ErrorVerb, LogId, StorageError, StorageIOError, Vote};
use serde::{Deserialize, Serialize};
use spare::{Pending, Spare};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::ops::{Bound, RangeBounds};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;
use uuid::Uuid;

const WAL_MAGIC: [u8; 4] = *b"KRYW";
const WAL_HEADER: usize = 12;
const SEGMENT_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sealed {
    // The original single-file WAL becomes the first segment without copying.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    id: Option<Uuid>,
    last: u64,
    bytes: u64,
    crc32: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Segments {
    sealed: Vec<Sealed>,
    active: Uuid,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    prefilled: bool,
}

fn wal_path(dir: &Path, id: Option<Uuid>) -> PathBuf {
    match id {
        Some(id) => dir.join(format!("raft-wal-{}.log", id.simple())),
        None => dir.join(FileRaftLogStore::WAL_NAME),
    }
}

fn invalid(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

impl Segments {
    fn reserved(&self) -> Option<Uuid> {
        self.prefilled.then_some(self.active)
    }

    fn remove_orphans(&self, dir: &Path, pending: Option<&Pending>) -> io::Result<()> {
        for file in fs::read_dir(dir)? {
            let file = file?;
            let name = file.file_name();
            let name = name.to_string_lossy();
            let id = if name == FileRaftLogStore::WAL_NAME {
                None
            } else if let Some(id) = generation_id(&name) {
                Some(id)
            } else {
                continue;
            };
            // A background publisher may already have created the final name.
            if id != Some(self.active)
                && pending.is_none_or(|candidate| Some(candidate.id) != id)
                && !self.sealed.iter().any(|s| s.id == id)
            {
                fs::remove_file(file.path())?;
            }
        }
        Ok(())
    }
}

fn generation_id(name: &str) -> Option<Uuid> {
    let text = name.strip_prefix("raft-wal-")?.strip_suffix(".log")?;
    let id = Uuid::parse_str(text).ok()?;
    (text == id.simple().to_string()).then_some(id)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedLogMeta {
    // The original writer always emitted all three keys, including explicit nulls.
    // Plain Option fields would let serde accept {} as a fresh vote.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    vote: Option<Vote<u64>>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    committed: Option<LogId<u64>>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    last_purged_log_id: Option<LogId<u64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    crc32: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    segments: Option<Segments>,
    // Older binaries reject this key before they can resume an unsafe leader vote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parallel_leader: Option<u64>,
}

impl PersistedLogMeta {
    fn require_vote_for(&self, id: LogId<u64>) -> io::Result<()> {
        // Membership at index zero may be durable before the first election.
        if id.index == 0 {
            return Ok(());
        }
        let vote = self
            .vote
            .ok_or_else(|| invalid("missing vote for populated Raft log"))?;
        if vote.leader_id.term < id.leader_id.term {
            return Err(invalid("durable vote predates persisted Raft state"));
        }
        Ok(())
    }

    fn committed_leader(&self) -> Option<u64> {
        self.vote
            .filter(Vote::is_committed)
            .and_then(|v| v.leader_id.voted_for())
    }

    fn checksum(&self) -> io::Result<u32> {
        let fields = (self.vote, self.committed, self.last_purged_log_id);
        let bytes = match (&self.segments, self.parallel_leader) {
            (segments, Some(leader)) => serde_json::to_vec(&(fields, segments, leader)),
            (Some(segments), None) => serde_json::to_vec(&(fields, segments)),
            (None, None) => serde_json::to_vec(&fields),
        }
        .map_err(io::Error::other)?;
        Ok(ieee_crc32(&bytes))
    }

    fn load(path: &Path) -> io::Result<Option<Self>> {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut meta: Self = serde_json::from_slice(&bytes).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {e}", path.display()),
            )
        })?;
        if meta.parallel_leader.is_some()
            && (meta.crc32.is_none() || meta.parallel_leader != meta.committed_leader())
        {
            return Err(invalid("invalid parallel leader fence"));
        }
        if meta.segments.is_some() && meta.crc32.is_none() {
            return Err(invalid("missing segmented WAL metadata checksum"));
        }
        if let Some(expected) = meta.crc32.take()
            && meta.checksum()? != expected
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: metadata checksum mismatch", path.display()),
            ));
        }
        Ok(Some(meta))
    }
}

enum NextSegment {
    New(tempfile::NamedTempFile, flate2::Crc),
    Prefilled(Spare),
}

struct LogStoreInner {
    dir: PathBuf,
    wal_path: PathBuf,
    meta_path: PathBuf,
    wal_file: Option<File>,
    meta: PersistedLogMeta,
    node_id: Option<u64>,
    spare: Option<Pending>,
    wal_len: u64,
    wal_crc: flate2::Crc,
    recycling: Option<tokio::task::JoinHandle<()>>,
    // Blocking WAL operations may outlive the async task awaiting them.
    state_dir_lock: Option<Arc<File>>,
}

impl LogStoreInner {
    fn writer(&mut self) -> io::Result<&mut File> {
        self.wal_file
            .as_mut()
            .ok_or_else(|| io::Error::other("Raft storage requires reopening after a failed write"))
    }

    // A short write can move the cursor. Failed publication can leave the
    // active path or its durability uncertain. All clones must stop writing.
    fn require_recovery_on_error<T>(&mut self, result: io::Result<T>) -> io::Result<T> {
        result.inspect_err(|_| self.wal_file = None)
    }

    fn append(
        &mut self,
        wire: &[u8],
        #[cfg(test)] fail_sync: bool,
    ) -> io::Result<(Instant, Instant)> {
        let file = self.writer()?;
        let written = file.write_all(wire).and_then(|_| {
            #[cfg(test)]
            if fail_sync {
                return Err(io::Error::other("injected follower WAL sync failure"));
            }
            #[cfg(all(test, target_os = "linux"))]
            crash::at("written");
            let flushing = Instant::now();
            file.sync_data()?;
            #[cfg(all(test, target_os = "linux"))]
            crash::at("flushed");
            Ok((flushing, Instant::now()))
        });
        let boundaries = self.require_recovery_on_error(written)?;
        self.wal_len += wire.len() as u64;
        self.wal_crc.update(wire);
        Ok(boundaries)
    }

    fn persist_vote(&mut self, vote: Vote<u64>) -> io::Result<()> {
        let mut meta = self.meta.clone();
        meta.vote = Some(vote);
        meta.parallel_leader = self
            .node_id
            .or(meta.parallel_leader)
            .filter(|id| Some(*id) == meta.committed_leader());
        persist_meta_atomic(self, &meta)?;
        self.meta = meta;
        Ok(())
    }

    fn total_bytes(&self) -> u64 {
        self.wal_len
            + self
                .meta
                .segments
                .iter()
                .flat_map(|s| &s.sealed)
                .map(|s| s.bytes)
                .sum::<u64>()
    }

    fn switch(&mut self, sealed: Vec<Sealed>, next: NextSegment) -> io::Result<()> {
        let (active, file, bytes, crc, prefilled) = match next {
            NextSegment::New(tmp, crc) => {
                let bytes = tmp.as_file().metadata()?.len();
                tmp.as_file().sync_data()?;
                let active = Uuid::new_v4();
                let path = wal_path(&self.dir, Some(active));
                let file = tmp.persist_noclobber(path).map_err(|e| e.error)?;
                self.sync_dir()?;
                (active, file, bytes, crc, false)
            }
            NextSegment::Prefilled(spare) => {
                if spare.file.metadata()?.len() != SEGMENT_BYTES {
                    return self.require_recovery_on_error(Err(invalid("wrong WAL spare length")));
                }
                (spare.id, spare.file, 0, flate2::Crc::new(), true)
            }
        };
        let path = wal_path(&self.dir, Some(active));
        // A ready spare may have waited through multiple compactions. Never
        // acknowledge writes through a file descriptor detached from its path.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let disk = self.require_recovery_on_error(path.symlink_metadata())?;
            let writer = file.metadata()?;
            if (disk.dev(), disk.ino()) != (writer.dev(), writer.ino()) {
                return self.require_recovery_on_error(Err(invalid("displaced WAL segment")));
            }
        }
        let mut meta = self.meta.clone();
        meta.segments = Some(Segments {
            sealed,
            active,
            prefilled,
        });
        persist_meta_atomic(self, &meta)?;
        self.meta = meta;
        self.wal_path = path;
        self.wal_file = Some(file);
        self.wal_len = bytes;
        self.wal_crc = crc;
        Ok(())
    }

    fn verify_active(&mut self) -> io::Result<()> {
        self.require_recovery_on_error(verify_file(
            &self.wal_path,
            self.wal_len,
            self.wal_crc.sum(),
            self.meta.segments.as_ref().and_then(Segments::reserved),
        ))
    }

    fn verify_segments(&mut self, sealed: &[Sealed]) -> io::Result<()> {
        for segment in sealed {
            self.require_recovery_on_error(verify_file(
                &wal_path(&self.dir, segment.id),
                segment.bytes,
                segment.crc32,
                None,
            ))?;
        }
        Ok(())
    }

    fn ensure_manifest(&mut self) -> io::Result<()> {
        if self.meta.segments.is_none() && !self.meta_path.try_exists()? {
            // Even a store with no vote needs a durable old manifest to roll back to.
            if self.meta.vote.is_some() || self.meta.last_purged_log_id.is_some() {
                return self.require_recovery_on_error(Err(invalid("missing WAL metadata")));
            }
            persist_meta_atomic(self, &self.meta.clone())?;
        }
        Ok(())
    }

    fn prefill_first(&mut self) -> io::Result<()> {
        self.writer()?;
        self.verify_active()?;
        self.ensure_manifest()?;
        // A legacy manifest cannot distinguish a nonempty orphan from a lost
        // segmented manifest. Publish an empty generation first so a crash on
        // either side of the second switch always has a valid rollback point.
        let empty = tempfile::NamedTempFile::new_in(&self.dir)?;
        self.switch(Vec::new(), NextSegment::New(empty, flate2::Crc::new()))?;
        let id = Uuid::new_v4();
        match spare::prepare(&self.dir, id) {
            Ok(image) => {
                let spare = Spare::publish(&self.dir, id, image)?;
                self.switch(Vec::new(), NextSegment::Prefilled(spare))?;
            }
            // Only preparation is optional. Never ignore a failed publication.
            Err(error) => tracing::warn!(%error, "first WAL spare unavailable"),
        }
        Ok(())
    }

    fn rotate(&mut self, last: u64) -> io::Result<()> {
        self.writer()?;
        let started = Instant::now();
        self.verify_active()?;
        let verified = Instant::now();
        self.ensure_manifest()?;
        let mut sealed = self
            .meta
            .segments
            .as_ref()
            .map(|m| m.sealed.clone())
            .unwrap_or_default();
        sealed.push(Sealed {
            id: self.meta.segments.as_ref().map(|s| s.active),
            last,
            bytes: self.wal_len,
            crc32: self.wal_crc.sum(),
        });
        if let Some(pending) = &self.spare {
            match pending.rx.try_recv() {
                Ok(spare) => {
                    self.spare = None;
                    let spare = self.require_recovery_on_error(spare)?;
                    self.switch(sealed, NextSegment::Prefilled(spare))?;
                    tracing::info!(
                        last,
                        verify_us = (verified - started).as_micros() as u64,
                        switch_us = verified.elapsed().as_micros() as u64,
                        "activated prefilled WAL"
                    );
                    return Ok(());
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => self.spare = None,
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
        let tmp = tempfile::NamedTempFile::new_in(&self.dir)?;
        self.switch(sealed, NextSegment::New(tmp, flate2::Crc::new()))
    }

    fn sync_dir(&mut self) -> io::Result<()> {
        #[cfg(unix)]
        self.require_recovery_on_error(File::open(&self.dir).and_then(|dir| dir.sync_all()))?;
        Ok(())
    }
}

struct StoredEntry {
    entry: Entry<KaryonRaftTypeConfig>,
    offset: u64,
    len: usize,
    crc: u32,
}

#[cfg(test)]
pub(super) type CompletionPause =
    Arc<Mutex<Option<tokio::sync::oneshot::Sender<tokio::sync::oneshot::Sender<()>>>>>;

/// Durable file-backed `openraft` v2 log storage.
#[derive(Clone)]
pub struct FileRaftLogStore {
    #[cfg(test)]
    pub(super) parallel: Arc<Mutex<Option<std::sync::mpsc::Receiver<()>>>>,
    #[cfg(test)]
    pub(super) completion_pause: CompletionPause,
    writer: writer::Writer,
    inner: Arc<Mutex<LogStoreInner>>,
    bytes: Arc<AtomicU64>,
    entries: Arc<RwLock<BTreeMap<u64, StoredEntry>>>,
}

impl FileRaftLogStore {
    pub(super) const WAL_NAME: &'static str = "raft-wal.log";

    /// Encoded WAL bytes in live segments, excluding unused capacity.
    pub fn wal_bytes(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }

    pub fn open(dir: &Path) -> Result<Self, io::Error> {
        Self::recover(dir, None, None, |_, _| Ok(()))
    }

    /// A restored snapshot has a log term but no original vote file. A fresh
    /// election must advance beyond the snapshot even after a cold restart.
    pub(crate) fn seed_snapshot_term(dir: &Path, term: u64) -> io::Result<()> {
        std::fs::create_dir(dir)?;
        let store = Self::open(dir)?;
        let mut inner = store.inner.lock().unwrap_or_else(|e| e.into_inner());
        let floor = term
            .checked_add(1)
            .ok_or_else(|| invalid("snapshot term exhausted"))?;
        inner.persist_vote(Vote::new(floor, 0))
    }

    pub(super) fn open_for_node(
        dir: &Path,
        applied: Option<LogId<u64>>,
        snapshot_dir: &Path,
        state_dir_lock: Arc<File>,
        node_id: u64,
    ) -> io::Result<Self> {
        // A published snapshot can precede projection installation. Even with an
        // empty WAL and no SQLite progress, never recreate a fresh vote in place.
        let disk = super::snapshot::SnapshotDiskStore::open(snapshot_dir)?;
        let pin = disk.pin_current()?;
        let snapshot = pin.as_ref().and_then(|p| p.meta.last_log_id);
        let checkpoint = applied.max(snapshot);
        Self::recover(
            dir,
            Some((node_id, state_dir_lock)),
            checkpoint,
            |last, purged| {
                // save_committed is volatile. SQLite may already have applied a log that
                // is missing from the persisted commit hint. A snapshot can cover that
                // gap after installation, before OpenRaft finishes purging the old WAL.
                let missing = applied
                    .map(|id| id.index)
                    .filter(|index| Some(*index) > last);
                if let Some(required) = missing.or(purged) {
                    let snapshot = pin
                        .map(|p| disk.load_pinned(p))
                        .transpose()?
                        .and_then(|(meta, _)| meta.last_log_id);
                    if snapshot.is_none_or(|id| id.index < required) {
                        return Err(invalid(&format!(
                            "raft-wal.log missing applied index {required} without a covering snapshot"
                        )));
                    }
                }
                Ok(())
            },
        )
    }

    async fn compact(&self, remove: Remove) -> Result<(), StorageError<u64>> {
        let store = self.clone();
        self.writer
            .run(move || {
                let mut inner = store.inner.lock().unwrap_or_else(|e| e.into_inner());
                let start = std::time::Instant::now();
                compact(&mut inner, &store.entries, remove)?;
                tracing::info!(
                    compact_us = start.elapsed().as_micros(),
                    "compacted Raft WAL"
                );
                store.bytes.store(inner.total_bytes(), Ordering::Relaxed);
                Ok(())
            })
            .await
            .map_err(|e| map_io_err(ErrorSubject::Logs, ErrorVerb::Write, e))
    }

    fn recover(
        dir: &Path,
        node: Option<(u64, Arc<File>)>,
        checkpoint: Option<LogId<u64>>,
        check_tail: impl FnOnce(Option<u64>, Option<u64>) -> io::Result<()>,
    ) -> io::Result<Self> {
        let (node_id, state_dir_lock) = node.unzip();
        let for_node = node_id.is_some();
        let meta_path = dir.join("raft-meta.json");
        let meta = PersistedLogMeta::load(&meta_path)?;
        let create = meta.is_none();
        let meta = meta.unwrap_or_default();
        if for_node {
            for id in [checkpoint, meta.last_purged_log_id, meta.committed]
                .into_iter()
                .flatten()
            {
                meta.require_vote_for(id)?;
            }
        }
        fs::create_dir_all(dir)?;
        if meta.parallel_leader.is_some() && meta.parallel_leader != node_id {
            return Err(invalid("parallel leader fence belongs to another node"));
        }
        let mut entries = BTreeMap::new();
        let mut last = meta.last_purged_log_id.map(|id| id.index);
        let mut buf = Vec::new();
        if let Some(layout) = &meta.segments {
            for segment in &layout.sealed {
                if segment.id == Some(layout.active) || last.is_some_and(|i| i >= segment.last) {
                    return Err(invalid("invalid sealed WAL segment order"));
                }
                buf.clear();
                File::open(wal_path(dir, segment.id))?.read_to_end(&mut buf)?;
                if buf.len() as u64 != segment.bytes || ieee_crc32(&buf) != segment.crc32 {
                    return Err(invalid("sealed WAL segment length or checksum mismatch"));
                }
                let end =
                    restore_frames(&mut buf, &meta, for_node, &mut entries, &mut last, false)?;
                if end != buf.len() || last != Some(segment.last) {
                    return Err(invalid("sealed WAL segment is incomplete"));
                }
            }
        } else {
            // Before the first manifest switch, only an empty candidate can be orphaned.
            for file in fs::read_dir(dir)? {
                let file = file?;
                if generation_id(&file.file_name().to_string_lossy()).is_some() {
                    if create || file.metadata()?.len() != 0 {
                        return Err(invalid("missing segmented WAL manifest"));
                    }
                    fs::remove_file(file.path())?;
                }
            }
        }
        let wal_path = wal_path(dir, meta.segments.as_ref().map(|s| s.active));
        let mut wal_file = OpenOptions::new()
            .create(create)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&wal_path)?;
        buf.clear();
        wal_file.read_to_end(&mut buf)?;
        let reserved = meta.segments.as_ref().and_then(Segments::reserved);
        if let Some(id) = reserved {
            spare::trim(&mut buf, id)?;
        }
        let original_len = buf.len();
        let pos = restore_frames(
            &mut buf,
            &meta,
            for_node,
            &mut entries,
            &mut last,
            reserved.is_some(),
        )?;
        if let Some(committed) = meta.committed
            && Some(committed.index) > last
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("raft-wal.log missing committed index {}", committed.index),
            ));
        }
        check_tail(last, meta.last_purged_log_id.map(|id| id.index))?;
        if for_node && meta.segments.is_some() {
            spare::reap(dir)?;
        }
        if pos != original_len {
            if let Some(id) = reserved {
                wal_file = spare::repair(&wal_path, id, &buf[..pos])?;
            } else {
                wal_file.set_len(pos as u64)?;
            }
        }
        wal_file.seek(SeekFrom::Start(pos as u64))?;
        // A killed writer can leave complete frames in the page cache. A restarted
        // follower may acknowledge them without appending another entry.
        if pos != original_len || pos != 0 {
            wal_file.sync_data()?;
        }

        // A previous process may have stopped between metadata rename and directory sync.
        #[cfg(unix)]
        if (for_node && !create) || meta.segments.is_some() {
            File::open(dir)?.sync_all()?;
        }
        if let Some(layout) = &meta.segments {
            layout.remove_orphans(dir, None)?;
        }
        let mut wal_crc = flate2::Crc::new();
        wal_crc.update(&buf[..pos]);
        let mut inner = LogStoreInner {
            dir: dir.to_path_buf(),
            wal_path,
            meta_path,
            wal_file: Some(wal_file),
            meta,
            node_id,
            spare: None,
            wal_len: pos as u64,
            wal_crc,
            recycling: None,
            state_dir_lock,
        };
        // A new learner can install a snapshot and purge its prefix before
        // receiving its first entry. Prepare the empty store before advertising
        // readiness so neither catch-up nor an append has to allocate the WAL.
        if for_node && create && original_len == 0 {
            let start = std::time::Instant::now();
            inner.prefill_first()?;
            tracing::info!(
                prepare_us = start.elapsed().as_micros(),
                prefilled = inner.meta.segments.as_ref().is_some_and(|s| s.prefilled),
                "prepared initial Raft WAL"
            );
        }
        if for_node
            && inner.meta.committed_leader() == node_id
            && let Some(mut vote) = inner.meta.vote
        {
            // OpenRaft restores a committed self vote without an election. If a
            // peer could have a longer suffix, forbid reusing any ID in that term.
            // A legacy leader can resume once after durably arming its fence.
            if inner.meta.parallel_leader.is_some() {
                let term = vote
                    .leader_id
                    .term
                    .checked_add(1)
                    .ok_or_else(|| invalid("parallel leader term exhausted"))?;
                vote = Vote::new(term, 0);
            }
            inner.persist_vote(vote)?;
        }
        Ok(Self {
            #[cfg(test)]
            parallel: Default::default(),
            #[cfg(test)]
            completion_pause: Default::default(),
            writer: writer::Writer::start()?,
            bytes: Arc::new(AtomicU64::new(inner.total_bytes())),
            inner: Arc::new(Mutex::new(inner)),
            entries: Arc::new(RwLock::new(entries)),
        })
    }
}

fn restore_frames(
    buf: &mut Vec<u8>,
    meta: &PersistedLogMeta,
    for_node: bool,
    entries: &mut BTreeMap<u64, StoredEntry>,
    last: &mut Option<u64>,
    prefilled: bool,
) -> io::Result<usize> {
    let mut pos = 0;
    while pos < buf.len() {
        if prefilled {
            spare::complete_guard(buf, pos);
        }
        let Some(stored) = decode_frame(&buf[pos..], pos)? else {
            break;
        };
        if prefilled && !buf[pos..pos + stored.len].ends_with(&spare::GUARD) {
            return Err(invalid("missing reserved WAL guard"));
        }
        let index = stored.entry.log_id.index;
        pos += stored.len;
        if for_node {
            meta.require_vote_for(stored.entry.log_id)?;
        }
        if meta.last_purged_log_id.is_none_or(|p| index > p.index) {
            if for_node && last.is_none() && index != 0 {
                return Err(invalid(
                    "Raft WAL starts after index zero without a purge record",
                ));
            }
            if let Some(previous) = *last
                && previous.checked_add(1) != Some(index)
            {
                return Err(invalid(&format!(
                    "Raft WAL index {index} follows {previous}"
                )));
            }
            entries.insert(index, stored);
            *last = Some(index);
        }
    }
    Ok(pos)
}

// None is reserved for a partial write at EOF. No bytes are changed while validating frames.
fn decode_frame(bytes: &[u8], offset: usize) -> io::Result<Option<StoredEntry>> {
    let corrupt = |reason: &str| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("raft-wal.log at byte {offset}: {reason}"),
        )
    };
    let magic_len = bytes.len().min(WAL_MAGIC.len());
    if bytes[..magic_len] != WAL_MAGIC[..magic_len] {
        return Err(corrupt("invalid frame magic"));
    }
    let Some((header, rest)) = bytes.split_first_chunk::<WAL_HEADER>() else {
        return Ok(None);
    };
    let len = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
    let expected_crc = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
    let Some(payload) = rest.get(..len) else {
        // A damaged length can hide a complete entry and subsequent frames. A short
        // payload is recoverable only if the entry parser also runs out of input.
        if serde_json::from_slice::<Entry<KaryonRaftTypeConfig>>(rest).is_err_and(|e| e.is_eof()) {
            return Ok(None);
        }
        return Err(corrupt("invalid frame length"));
    };
    if ieee_crc32(payload) != expected_crc {
        return Err(corrupt("frame checksum mismatch"));
    }
    let entry =
        serde_json::from_slice(payload).map_err(|e| corrupt(&format!("invalid entry: {e}")))?;
    Ok(Some(StoredEntry {
        entry,
        offset: offset as u64,
        len: WAL_HEADER + len,
        crc: expected_crc,
    }))
}

fn persist_meta_atomic(
    inner: &mut LogStoreInner,
    meta: &PersistedLogMeta,
) -> Result<(), io::Error> {
    inner.writer()?;
    let tmp = inner
        .dir
        .join(format!("raft-meta.{}.tmp", uuid::Uuid::new_v4().simple()));
    let record = PersistedLogMeta {
        crc32: Some(meta.checksum()?),
        ..meta.clone()
    };
    let bytes = serde_json::to_vec_pretty(&record)
        .map_err(|e| io::Error::other(format!("serialize raft meta: {e}")))?;
    {
        let mut f = File::create(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_data()?;
    }
    #[cfg(all(test, target_os = "linux"))]
    crash::at("prepared");
    inner.require_recovery_on_error(fs::rename(&tmp, &inner.meta_path))?;
    #[cfg(all(test, target_os = "linux"))]
    crash::at("renamed");
    inner.sync_dir()?;
    #[cfg(all(test, target_os = "linux"))]
    crash::at("durable");
    Ok(())
}

fn encode_wal_frame(
    wire: &mut Vec<u8>,
    entry: Entry<KaryonRaftTypeConfig>,
    start: u64,
    prefilled: bool,
) -> io::Result<StoredEntry> {
    let at = wire.len();
    wire.resize(at + WAL_HEADER, 0);
    serde_json::to_writer(&mut *wire, &entry).map_err(io::Error::other)?;
    if prefilled {
        wire.extend_from_slice(&spare::GUARD);
    }
    let payload = &wire[at + WAL_HEADER..];
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::other("raft log entry exceeds u32 frame limit"))?;
    let crc = ieee_crc32(payload);
    wire[at..at + 4].copy_from_slice(&WAL_MAGIC);
    wire[at + 4..at + 8].copy_from_slice(&len.to_le_bytes());
    wire[at + 8..at + WAL_HEADER].copy_from_slice(&crc.to_le_bytes());
    Ok(StoredEntry {
        entry,
        offset: start + at as u64,
        len: WAL_HEADER + len as usize,
        crc,
    })
}

enum Remove {
    From(u64),
    Through(LogId<u64>),
}

fn verify_file(
    path: &Path,
    bytes: u64,
    expected_crc: u32,
    reserved: Option<Uuid>,
) -> io::Result<()> {
    let mut file = File::open(path)?;
    let mut crc = flate2::Crc::new();
    let mut buf = vec![0u8; 128 * 1024];
    let mut len = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let used = n.min(bytes.saturating_sub(len) as usize);
        crc.update(&buf[..used]);
        if let Some(id) = reserved
            && used < n
        {
            spare::check(id, len + used as u64, &buf[used..n])?;
        }
        len += n as u64;
    }
    let expected_len = if reserved.is_some() {
        bytes.max(SEGMENT_BYTES)
    } else {
        bytes
    };
    if len != expected_len || crc.sum() != expected_crc {
        return Err(invalid("retained WAL segment changed"));
    }
    Ok(())
}

fn compact(
    inner: &mut LogStoreInner,
    entries: &RwLock<BTreeMap<u64, StoredEntry>>,
    remove: Remove,
) -> io::Result<()> {
    inner.writer()?;
    if let Remove::From(index) = remove
        && inner.meta.committed.is_some_and(|id| index <= id.index)
    {
        return Err(invalid("cannot truncate a committed WAL entry"));
    }
    if let Remove::Through(id) = remove
        && inner
            .meta
            .last_purged_log_id
            .is_some_and(|p| p.index > id.index)
    {
        return Err(invalid("cannot move the WAL purge fence backwards"));
    }
    let mut source = inner.wal_path.clone();
    let mut keep_after = Bound::Unbounded;
    let mut prefix = None;
    if let Some(mut layout) = inner.meta.segments.clone() {
        match remove {
            Remove::Through(id) => {
                layout.sealed.retain(|segment| segment.last > id.index);
                inner.verify_segments(&layout.sealed)?;
                inner.verify_active()?;
                let mut meta = inner.meta.clone();
                meta.last_purged_log_id = Some(id);
                meta.segments = Some(layout.clone());
                persist_meta_atomic(inner, &meta)?;
                inner.meta = meta;
                discard_prefix(inner, entries, id.index);
                return inner.require_recovery_on_error(
                    layout.remove_orphans(&inner.dir, inner.spare.as_ref()),
                );
            }
            Remove::From(index) => {
                let first = layout.sealed.partition_point(|s| s.last < index);
                if let Some(boundary) = layout.sealed.get(first) {
                    source = wal_path(&inner.dir, boundary.id);
                }
                layout.sealed.truncate(first);
                inner.verify_segments(&layout.sealed)?;
                keep_after = layout
                    .sealed
                    .last()
                    .map_or(Bound::Unbounded, |s| Bound::Excluded(s.last));
                prefix = Some(layout.sealed);
            }
        }
    }
    let keep = match remove {
        Remove::From(i) => (keep_after, Bound::Excluded(i)),
        Remove::Through(id) => (Bound::Excluded(id.index), Bound::Unbounded),
    };
    let mut tmp = tempfile::NamedTempFile::new_in(&inner.dir)?;
    let mut crc = flate2::Crc::new();
    {
        let mut dest = BufWriter::with_capacity(128 * 1024, tmp.as_file_mut());
        let mut source = BufReader::with_capacity(
            128 * 1024,
            inner.require_recovery_on_error(File::open(source))?,
        );
        let mut frame = Vec::new();
        let mut pos = 0;
        for (_, item) in entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .range(keep)
        {
            if pos != item.offset {
                inner.require_recovery_on_error(source.seek(SeekFrom::Start(item.offset)))?;
            }
            frame.resize(item.len, 0);
            inner.require_recovery_on_error(source.read_exact(&mut frame))?;
            let payload = &frame[WAL_HEADER..];
            if frame[..4] != WAL_MAGIC
                || frame[4..8] != (payload.len() as u32).to_le_bytes()
                || frame[8..WAL_HEADER] != item.crc.to_le_bytes()
                || ieee_crc32(payload) != item.crc
            {
                return inner.require_recovery_on_error(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "raft-wal.log at byte {}: retained frame changed",
                        item.offset
                    ),
                )));
            }
            dest.write_all(&frame)?;
            crc.update(&frame);
            pos = item.offset + item.len as u64;
        }
        dest.flush()?;
    }
    if let Some(prefix) = prefix {
        inner.switch(prefix, NextSegment::New(tmp, crc))?;
    } else {
        tmp.as_file().sync_data()?;
        if let Remove::Through(id) = remove {
            let mut meta = inner.meta.clone();
            meta.last_purged_log_id = Some(id);
            persist_meta_atomic(inner, &meta)?;
            inner.meta = meta;
            discard_prefix(inner, entries, id.index);
        }
        let replacement = tmp.persist(&inner.wal_path).map_err(|e| e.error);
        inner.wal_file = Some(inner.require_recovery_on_error(replacement)?);
        inner.wal_crc = crc;
        inner.sync_dir()?;
    }
    let mut entries = entries.write().unwrap_or_else(|e| e.into_inner());
    if let Remove::From(i) = remove {
        entries.split_off(&i);
    }
    inner.wal_len = 0;
    for (_, item) in entries.range_mut((keep_after, Bound::Unbounded)) {
        item.offset = inner.wal_len;
        inner.wal_len += item.len as u64;
    }
    drop(entries);
    if let Some(layout) = &inner.meta.segments {
        inner.require_recovery_on_error(layout.remove_orphans(&inner.dir, inner.spare.as_ref()))?;
    }
    Ok(())
}

fn discard_prefix(
    inner: &mut LogStoreInner,
    entries: &RwLock<BTreeMap<u64, StoredEntry>>,
    through: u64,
) {
    let retired = {
        let mut index = entries.write().unwrap_or_else(|e| e.into_inner());
        let keep = through
            .checked_add(1)
            .map(|n| index.split_off(&n))
            .unwrap_or_default();
        std::mem::replace(&mut *index, keep)
    };
    // The manifest and in-memory index already exclude this prefix. Only
    // destructors remain. Bound delayed reclamation to one prefix per store.
    if !retired.is_empty()
        && inner
            .recycling
            .as_ref()
            .is_none_or(tokio::task::JoinHandle::is_finished)
    {
        inner.recycling = Some(tokio::task::spawn_blocking(move || drop(retired)));
    }
}

fn map_io_err(subject: ErrorSubject<u64>, verb: ErrorVerb, err: io::Error) -> StorageError<u64> {
    StorageError::IO {
        source: StorageIOError::new(subject, verb, openraft::AnyError::new(&err)),
    }
}

impl RaftLogReader<KaryonRaftTypeConfig> for FileRaftLogStore {
    async fn limited_get_log_entries(
        &mut self,
        start: u64,
        end: u64,
    ) -> Result<Vec<Entry<KaryonRaftTypeConfig>>, StorageError<u64>> {
        use super::network::{CATCHUP_BYTES, CATCHUP_ENTRIES, REPLICATION_WINDOW};
        if end.saturating_sub(start) <= REPLICATION_WINDOW as u64 {
            return self.try_get_log_entries(start..end).await;
        }
        // WAL frames contain the JSON entry plus a header. Check lengths
        // before cloning a longer suffix under the shared log reader lock.
        // Large entries retain the original window and always make progress.
        let entries = self.entries.read().unwrap_or_else(|e| e.into_inner());
        let mut bytes = 0usize;
        let mut result = Vec::new();
        for (_, item) in entries.range(start..end).take(CATCHUP_ENTRIES) {
            bytes = bytes.saturating_add(item.len);
            if result.len() >= REPLICATION_WINDOW && bytes > CATCHUP_BYTES {
                break;
            }
            result.push(item.entry.clone());
        }
        Ok(result)
    }

    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + std::fmt::Debug + Send>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<KaryonRaftTypeConfig>>, StorageError<u64>> {
        let start = match range.start_bound() {
            Bound::Included(s) => Bound::Included(*s),
            Bound::Excluded(s) => Bound::Excluded(*s),
            Bound::Unbounded => Bound::Unbounded,
        };
        let end = match range.end_bound() {
            Bound::Included(e) => Bound::Included(*e),
            Bound::Excluded(e) => Bound::Excluded(*e),
            Bound::Unbounded => Bound::Unbounded,
        };
        let out = self
            .entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .range((start, end))
            .map(|(_, item)| item.entry.clone())
            .collect();
        Ok(out)
    }
}

impl RaftLogStorage<KaryonRaftTypeConfig> for FileRaftLogStore {
    type LogReader = Self;

    async fn get_log_state(&mut self) -> Result<LogState<KaryonRaftTypeConfig>, StorageError<u64>> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let last_log_id = self
            .entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .next_back()
            .map(|(_, e)| e.entry.log_id)
            .or(g.meta.last_purged_log_id);
        Ok(LogState {
            last_purged_log_id: g.meta.last_purged_log_id,
            last_log_id,
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &Vote<u64>) -> Result<(), StorageError<u64>> {
        let inner = self.inner.clone();
        let vote = *vote;
        self.writer
            .run(move || {
                inner
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .persist_vote(vote)
            })
            .await
            .map_err(|e| map_io_err(ErrorSubject::Vote, ErrorVerb::Write, e))
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<u64>>, StorageError<u64>> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Ok(g.meta.vote)
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogId<u64>>,
    ) -> Result<(), StorageError<u64>> {
        // commitIndex is volatile. Votes and WAL appends remain durable. The
        // projected position commits with its rows and may trail memory. After
        // restart only Raft can establish commitment of the remaining suffix.
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.writer()
            .map_err(|e| map_io_err(ErrorSubject::Logs, ErrorVerb::Write, e))?;
        g.meta.committed = committed;
        if let Some(id) = committed {
            super::timing::record(
                id,
                "commit",
                std::time::Instant::now(),
                g.node_id.unwrap_or_default(),
            );
        }
        Ok(())
    }

    async fn read_committed(&mut self) -> Result<Option<LogId<u64>>, StorageError<u64>> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Ok(g.meta.committed)
    }

    fn clone_for_replication(
        &self,
        vote: &Vote<u64>,
        prev: &LogId<u64>,
        entry: &Entry<KaryonRaftTypeConfig>,
    ) -> Option<Entry<KaryonRaftTypeConfig>> {
        let g = self.inner.try_lock().ok()?;
        g.wal_file.as_ref()?;
        let local = g.node_id?;
        if g.meta.parallel_leader != Some(local)
            || g.meta.vote.as_ref() != Some(vote)
            || vote.leader_id.voted_for() != Some(local)
            || !vote.is_committed()
            || prev.leader_id != (*vote).into()
            || prev.leader_id != entry.log_id.leader_id
            || prev.index.checked_add(1) != Some(entry.log_id.index)
            || !matches!(
                entry.payload,
                openraft::EntryPayload::Normal(_) | openraft::EntryPayload::Membership(_)
            )
        {
            return None;
        }
        let last = self
            .entries
            .try_read()
            .ok()?
            .last_key_value()
            .map(|(_, item)| item.entry.log_id)
            .or(g.meta.last_purged_log_id);
        (last == Some(*prev)).then(|| entry.clone())
    }

    async fn append<I>(
        &mut self,
        entries: I,
        callback: LogFlushed<KaryonRaftTypeConfig>,
    ) -> Result<(), StorageError<u64>>
    where
        I: IntoIterator<Item = Entry<KaryonRaftTypeConfig>> + Send,
        I::IntoIter: Send,
    {
        let batch: Vec<Entry<KaryonRaftTypeConfig>> = entries.into_iter().collect();
        let inner = self.inner.clone();
        let bytes = self.bytes.clone();
        let entries = self.entries.clone();

        #[cfg(test)]
        let parallel = self.parallel.clone();
        let started = std::time::Instant::now();
        let io_res = self
            .writer
            .append(callback, move || {
                let dequeued = Instant::now();
                let mut g = inner.lock().unwrap_or_else(|e| e.into_inner());
                if g.wal_len >= SEGMENT_BYTES && !batch.is_empty() {
                    let last = entries
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .last_key_value()
                        .map(|(&i, _)| i);
                    if let Some(last) = last {
                        g.rotate(last)?;
                    }
                }
                let mut wire = Vec::new();
                let prefilled = g.meta.segments.as_ref().is_some_and(|s| s.prefilled);
                let pending = batch
                    .into_iter()
                    .map(|e| encode_wal_frame(&mut wire, e, g.wal_len, prefilled))
                    .collect::<io::Result<Vec<_>>>()?;
                g.writer()?;
                #[cfg(test)]
                let resume = parallel.lock().unwrap_or_else(|e| e.into_inner()).take();
                #[cfg(test)]
                let fail_sync = resume.is_some_and(|resume| {
                    matches!(
                        resume.recv_timeout(std::time::Duration::from_secs(8)),
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
                    )
                });
                let sync = std::time::Instant::now();
                let (flushing, durable) = g.append(
                    &wire,
                    #[cfg(test)]
                    fail_sync,
                )?;
                for item in &pending {
                    super::timing::record(item.entry.log_id, "sync", sync, wire.len() as u64);
                    super::timing::record(item.entry.log_id, "wal", started, pending.len() as u64);
                }
                if let Some(item) = pending.last() {
                    super::timing::record_wal(
                        item.entry.log_id,
                        [started, dequeued, sync, flushing, durable],
                        wire.len(),
                    );
                }
                // Before the first manifest switch, recovery accepts only empty orphans.
                if g.spare.is_none()
                    && g.meta.segments.is_some()
                    && g.wal_len >= SEGMENT_BYTES / 2
                    && let Some(lock) = &g.state_dir_lock
                {
                    g.spare = Some(Spare::start(&g.dir, lock.clone()));
                }
                bytes.fetch_add(wire.len() as u64, Ordering::Relaxed);
                let mut entries = entries.write().unwrap_or_else(|e| e.into_inner());
                for item in pending {
                    entries.insert(item.entry.log_id.index, item);
                }
                Ok(())
            })
            .await;

        #[cfg(test)]
        {
            let pause = self.completion_pause.lock().unwrap().take();
            if let Some(notify) = pause {
                let (resume, wait) = tokio::sync::oneshot::channel();
                if notify.send(resume).is_ok() {
                    let _ = wait.await;
                }
            }
        }

        io_res.map_err(|e| map_io_err(ErrorSubject::Logs, ErrorVerb::Write, e))
    }

    async fn truncate(&mut self, log_id: LogId<u64>) -> Result<(), StorageError<u64>> {
        self.compact(Remove::From(log_id.index)).await
    }

    async fn purge(&mut self, log_id: LogId<u64>) -> Result<(), StorageError<u64>> {
        self.compact(Remove::Through(log_id)).await
    }
}

fn ieee_crc32(bytes: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(bytes);
    crc.sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use openraft::EntryPayload;
    use openraft::storage::RaftLogStorageExt;

    pub(super) fn open(dir: &Path, node_id: u64) -> io::Result<FileRaftLogStore> {
        FileRaftLogStore::open_for_node(dir, None, dir, Arc::new(File::open(dir)?), node_id)
    }

    #[tokio::test]
    async fn snapshot_cannot_replace_a_missing_or_regressed_durable_vote() {
        use crate::raft::snapshot::SnapshotDiskStore;
        let tmp = tempfile::tempdir().unwrap();
        let wal = tmp.path().join("wal");
        let snapshots = tmp.path().join("snapshots");
        let lock = Arc::new(File::open(tmp.path()).unwrap());
        let reopen =
            |applied| FileRaftLogStore::open_for_node(&wal, applied, &snapshots, lock.clone(), 2);
        let last = blank(42).log_id;
        let disk = SnapshotDiskStore::open(&snapshots).unwrap();
        disk.save(
            &openraft::SnapshotMeta {
                last_log_id: Some(last),
                last_membership: Default::default(),
                snapshot_id: "verified".into(),
            },
            b"snapshot",
        )
        .unwrap();
        // Both a newly installed snapshot (before projection) and an up-to-date
        // projection must prevent a lost WAL from becoming a fresh voter.
        for applied in [None, Some(last)] {
            let err = reopen(applied).err().expect("restarted without vote");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(err.to_string().contains("vote"));
            assert!(!wal.exists());
        }
        FileRaftLogStore::seed_snapshot_term(&wal, last.leader_id.term).unwrap();
        let path = wal.join("raft-meta.json");
        let original = fs::read(&path).unwrap();
        let vote = Vote::new(8, 0);
        assert_eq!(
            reopen(Some(last)).unwrap().read_vote().await.unwrap(),
            Some(vote)
        );
        fs::remove_file(&path).unwrap();
        assert!(reopen(Some(last)).is_err());
        assert!(!path.exists());
        for bad_vote in [None, Some(Vote::new(6, 2))] {
            let mut meta = PersistedLogMeta {
                vote: bad_vote,
                ..Default::default()
            };
            meta.crc32 = Some(meta.checksum().unwrap());
            let bad = serde_json::to_vec(&meta).unwrap();
            fs::write(&path, &bad).unwrap();
            assert!(reopen(None).is_err());
            assert_eq!(fs::read(&path).unwrap(), bad);
        }
        fs::write(&path, original).unwrap();
        assert_eq!(reopen(None).unwrap().read_vote().await.unwrap(), Some(vote));
    }

    #[tokio::test]
    async fn vote_guard_preserves_initial_membership_and_legacy_vote() {
        let tmp = tempfile::tempdir().unwrap();
        let mut store = FileRaftLogStore::open(tmp.path()).unwrap();
        store.blocking_append([blank(0)]).await.unwrap();
        drop(store);
        let mut store = open(tmp.path(), 2).unwrap();
        assert!(store.read_vote().await.unwrap().is_none());
        let vote = Vote::new_committed(7, 1);
        store.save_vote(&vote).await.unwrap();
        store.blocking_append([blank(1)]).await.unwrap();
        drop(store);
        let path = tmp.path().join("raft-meta.json");
        let mut legacy = metadata(tmp.path());
        legacy.as_object_mut().unwrap().remove("crc32");
        fs::write(path, serde_json::to_vec(&legacy).unwrap()).unwrap();
        assert_eq!(
            open(tmp.path(), 2).unwrap().read_vote().await.unwrap(),
            Some(vote)
        );
    }

    fn metadata(dir: &Path) -> serde_json::Value {
        serde_json::from_slice(&fs::read(dir.join("raft-meta.json")).unwrap()).unwrap()
    }

    #[test]
    fn saturated_blocking_pool_does_not_block_durable_votes_and_appends() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let mut store = open(dir.path(), 2).unwrap();
            let (ready, busy) = tokio::sync::oneshot::channel();
            let (release, hold) = std::sync::mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || {
                ready.send(()).unwrap();
                let _ = hold.recv();
            });
            busy.await.unwrap();
            let vote = Vote::new_committed(7, 1);
            let result = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                store.save_vote(&vote).await.unwrap();
                store.blocking_append([blank(0), blank(1)]).await.unwrap();
            })
            .await;
            drop(release);
            blocker.await.unwrap();
            result.expect("WAL waited on unrelated blocking work");
            drop(store);
            let mut reopened = open(dir.path(), 2).unwrap();
            assert_eq!(reopened.read_vote().await.unwrap(), Some(vote));
            assert_eq!(
                reopened.get_log_state().await.unwrap().last_log_id,
                Some(blank(1).log_id)
            );
        });
    }

    #[tokio::test]
    async fn only_a_fenced_leader_with_a_durable_adjacent_prefix_may_pipeline() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = open(dir.path(), 1).unwrap();
        let vote = Vote::new_committed(7, 1);
        store.save_vote(&vote).await.unwrap();
        let prev = blank(1).log_id;
        let mut next = blank(2);
        next.payload = EntryPayload::Normal(crate::raft::RaftBatchRequest { commands: vec![] });
        assert!(store.clone_for_replication(&vote, &prev, &next).is_none());
        store.blocking_append([blank(0), blank(1)]).await.unwrap();
        assert_eq!(
            store.clone_for_replication(&vote, &prev, &next),
            Some(next.clone())
        );
        assert!(
            store
                .clone_for_replication(&vote, &prev, &blank(2))
                .is_none()
        );
        assert!(
            store
                .clone_for_replication(&Vote::new(7, 1), &prev, &next)
                .is_none()
        );
        assert!(
            store
                .clone_for_replication(&vote, &blank(0).log_id, &next)
                .is_none()
        );
        store.save_vote(&Vote::new_committed(8, 2)).await.unwrap();
        assert!(store.clone_for_replication(&vote, &prev, &next).is_none());
    }

    #[tokio::test]
    async fn membership_replication_requires_the_leader_fence_and_durable_prefix() {
        use std::collections::BTreeSet;

        let dir = tempfile::tempdir().unwrap();
        let mut store = open(dir.path(), 1).unwrap();
        let vote = Vote::new_committed(7, 1);
        store.save_vote(&vote).await.unwrap();
        let prev = blank(1).log_id;
        let mut next = blank(2);
        next.payload = EntryPayload::Membership(openraft::Membership::new(
            vec![BTreeSet::from([1, 2])],
            BTreeSet::from([1, 2, 3]),
        ));
        assert!(store.clone_for_replication(&vote, &prev, &next).is_none());
        store.blocking_append([blank(0), blank(1)]).await.unwrap();
        assert_eq!(
            store.clone_for_replication(&vote, &prev, &next),
            Some(next.clone())
        );
        assert!(
            store
                .clone_for_replication(&vote, &prev, &blank(2))
                .is_none()
        );

        // Isolate the fence check while keeping the committed vote and prefix intact.
        store.inner.lock().unwrap().meta.parallel_leader = None;
        assert!(store.clone_for_replication(&vote, &prev, &next).is_none());
    }

    #[tokio::test]
    async fn parallel_leader_cannot_reuse_its_vote_after_losing_an_unsynced_suffix() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let mut store = open(path, 9).unwrap();
        let vote = Vote::new_committed(7, 9);
        store.save_vote(&vote).await.unwrap();
        assert_eq!(metadata(path)["parallel_leader"], 9);
        drop(store);

        // A follower could have received an entry before any complete local frame.
        fs::write(path.join(FileRaftLogStore::WAL_NAME), &WAL_MAGIC[..2]).unwrap();
        let mut restarted = open(path, 9).unwrap();
        let floor = Vote::new(8, 0);
        assert_eq!(restarted.read_vote().await.unwrap(), Some(floor));
        assert!(metadata(path).get("parallel_leader").is_none());
        assert!(vote < floor && floor < Vote::new(8, 1));
        drop(restarted);
        let mut restarted = open(path, 9).unwrap();
        assert_eq!(restarted.read_vote().await.unwrap(), Some(floor));

        let successor = Vote::new_committed(8, 1);
        restarted.save_vote(&successor).await.unwrap();
        drop(restarted);
        assert_eq!(
            open(path, 9).unwrap().read_vote().await.unwrap(),
            Some(successor)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn former_leader_retained_as_learner_accepts_the_successors_suffix() {
        use crate::raft::{NetworkFaultController, RaftControlConfig, RaftControlNode};
        use karyon_schema::SystemClock;
        use openraft::raft::{AppendEntriesRequest, AppendEntriesResponse};
        use openraft::{CommittedLeaderId, Membership, ServerState};
        use std::collections::BTreeSet;

        let root = tempfile::tempdir().unwrap();
        let wal = root.path().join("raft-node-9/wal");
        fs::create_dir_all(&wal).unwrap();
        let mut store = open(&wal, 9).unwrap();
        let membership = Membership::new(vec![BTreeSet::from([1, 2])], BTreeSet::from([1, 2, 9]));
        store
            .blocking_append([Entry {
                log_id: LogId::default(),
                payload: EntryPayload::Membership(membership),
            }])
            .await
            .unwrap();
        store.save_vote(&Vote::new_committed(7, 9)).await.unwrap();
        drop(store);

        let mut cfg =
            RaftControlConfig::single_node(root.path().to_owned(), "127.0.0.1:0".parse().unwrap());
        cfg.node_id = 9;
        let node =
            RaftControlNode::start(cfg, Arc::new(SystemClock), NetworkFaultController::new())
                .await
                .unwrap();
        let raft = node.raft();
        let state = raft
            .with_raft_state(|s| (s.server_state, *s.vote_ref()))
            .await
            .unwrap();
        assert_eq!(state, (ServerState::Learner, Vote::new(8, 0)));
        let suffix = LogId::new(CommittedLeaderId::new(7, 9), 1);
        let response = raft
            .append_entries(AppendEntriesRequest {
                vote: Vote::new_committed(8, 1),
                prev_log_id: Some(LogId::default()),
                leader_commit: None,
                entries: vec![Entry {
                    log_id: suffix,
                    payload: EntryPayload::Blank,
                }],
            })
            .await
            .unwrap();
        assert!(matches!(response, AppendEntriesResponse::Success));
        node.shutdown().await;
        let mut store = open(&wal, 9).unwrap();
        assert_eq!(
            store.get_log_state().await.unwrap().last_log_id,
            Some(suffix)
        );
        assert_eq!(
            store.read_vote().await.unwrap(),
            Some(Vote::new_committed(8, 1))
        );
    }

    #[tokio::test]
    async fn legacy_self_vote_arms_once_and_survives_manifest_switches() {
        for segmented in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path();
            let vote = Vote::new_committed(7, 9);
            let mut legacy = FileRaftLogStore::open(path).unwrap();
            legacy.save_vote(&vote).await.unwrap();
            legacy
                .blocking_append([Entry {
                    log_id: LogId::default(),
                    payload: EntryPayload::Blank,
                }])
                .await
                .unwrap();
            if segmented {
                legacy.inner.lock().unwrap().rotate(0).unwrap();
            }
            drop(legacy);
            assert!(metadata(path).get("parallel_leader").is_none());
            let mut upgraded = open(path, 9).unwrap();
            assert_eq!(upgraded.read_vote().await.unwrap(), Some(vote));
            assert_eq!(metadata(path)["parallel_leader"], 9);
            if !segmented {
                upgraded.inner.lock().unwrap().rotate(0).unwrap();
            }
            upgraded.truncate(LogId::default()).await.unwrap();
            drop(upgraded);
            assert_eq!(metadata(path)["parallel_leader"], 9);
            assert_eq!(
                open(path, 9).unwrap().read_vote().await.unwrap(),
                Some(Vote::new(8, 0))
            );
        }
    }

    #[tokio::test]
    async fn new_vote_replaces_the_fence_in_the_same_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let mut store = open(path, 9).unwrap();
        for next in [Vote::new(8, 9), Vote::new_committed(10, 1)] {
            store
                .save_vote(&Vote::new_committed(next.leader_id.term - 1, 9))
                .await
                .unwrap();
            store.save_vote(&next).await.unwrap();
            drop(store);
            assert!(metadata(path).get("parallel_leader").is_none());
            store = open(path, 9).unwrap();
            assert_eq!(store.read_vote().await.unwrap(), Some(next));
        }
    }

    #[tokio::test]
    async fn damaged_or_exhausted_leader_fence_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        open(path, 9)
            .unwrap()
            .save_vote(&Vote::new_committed(7, 9))
            .await
            .unwrap();
        let file = path.join("raft-meta.json");
        let original = metadata(path);
        assert!(open(path, 1).is_err());
        assert!(FileRaftLogStore::open(path).is_err());
        for key in ["crc32", "parallel_leader"] {
            let mut changed = original.clone();
            changed.as_object_mut().unwrap().remove(key);
            fs::write(&file, changed.to_string()).unwrap();
            assert!(open(path, 9).is_err());
            assert_eq!(metadata(path), changed);
        }
        fs::write(&file, original.to_string()).unwrap();
        open(path, 9)
            .unwrap()
            .save_vote(&Vote::new_committed(u64::MAX, 9))
            .await
            .unwrap();
        let exhausted = metadata(path);
        assert!(open(path, 9).is_err());
        assert_eq!(metadata(path), exhausted);
    }
    pub(super) fn blank(index: u64) -> Entry<KaryonRaftTypeConfig> {
        Entry {
            log_id: if index == 0 {
                LogId::default()
            } else {
                LogId::new(openraft::CommittedLeaderId::new(7, 1), index)
            },
            payload: EntryPayload::Blank,
        }
    }

    #[tokio::test]
    async fn learner_log_reads_bound_materialization_without_limiting_full_reads() {
        use crate::raft::network::{CATCHUP_BYTES, CATCHUP_ENTRIES, REPLICATION_WINDOW};
        let dir = tempfile::tempdir().unwrap();
        let mut store = open(dir.path(), 9).unwrap();
        store.save_vote(&Vote::new_committed(7, 1)).await.unwrap();
        let mut entries: Vec<_> = (0..160).map(blank).collect();
        entries[1].payload = EntryPayload::Normal(crate::raft::RaftBatchRequest {
            commands: vec![crate::raft::TimestampedCommand {
                timestamp_ms: 0,
                command: crate::ControlCommand::AdvertiseCasPeer {
                    server_id: 1,
                    url: "x".repeat(CATCHUP_BYTES),
                },
            }],
        });
        store.blocking_append(entries).await.unwrap();
        let big = store.limited_get_log_entries(0, 160).await.unwrap();
        assert_eq!(big.len(), REPLICATION_WINDOW);
        let small = store.limited_get_log_entries(2, 160).await.unwrap();
        assert_eq!(small.len(), CATCHUP_ENTRIES);
        assert_eq!(small[0].log_id.index, 2);
        assert_eq!(store.try_get_log_entries(0..160).await.unwrap().len(), 160);
    }

    #[tokio::test]
    async fn blank_node_opens_with_one_reserve_and_keeps_the_vote_across_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let mut store = open(path, 9).unwrap();
        assert_eq!(
            fs::metadata(path.join(FileRaftLogStore::WAL_NAME))
                .unwrap()
                .len(),
            0
        );
        let first = store.inner.lock().unwrap().wal_path.clone();
        assert_eq!(fs::metadata(&first).unwrap().len(), SEGMENT_BYTES);
        assert_eq!(store.wal_bytes(), 0);
        let vote = Vote::new_committed(7, 1);
        store.save_vote(&vote).await.unwrap();
        store.blocking_append([blank(0), blank(1)]).await.unwrap();
        let (file, used) = {
            let inner = store.inner.lock().unwrap();
            let layout = inner.meta.segments.as_ref().unwrap();
            assert!(layout.prefilled && layout.sealed.is_empty());
            (inner.wal_path.clone(), inner.wal_len)
        };
        assert_eq!(first, file);
        assert!(used > 0 && used < SEGMENT_BYTES);
        assert_eq!(store.wal_bytes(), used);
        assert_eq!(fs::metadata(&file).unwrap().len(), SEGMENT_BYTES);
        drop(store);
        let mut store = open(path, 9).unwrap();
        assert_eq!(store.read_vote().await.unwrap(), Some(vote));
        assert_eq!(store.wal_bytes(), used);
        store.blocking_append([blank(2)]).await.unwrap();
        assert_eq!(store.inner.lock().unwrap().wal_path, file);
        assert_eq!(fs::metadata(&file).unwrap().len(), SEGMENT_BYTES);
        drop(store);
        assert_eq!(
            open(path, 9)
                .unwrap()
                .get_log_state()
                .await
                .unwrap()
                .last_log_id,
            Some(blank(2).log_id)
        );
    }

    fn ready_spare(path: &Path) -> Spare {
        let pending = Spare::start(path, Arc::new(File::open(path).unwrap()));
        let spare = pending
            .rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap()
            .unwrap();
        assert_eq!(pending.id, spare.id);
        spare
    }

    pub(super) fn staged(spare: Spare) -> Pending {
        let id = spare.id;
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(Ok(spare)).unwrap();
        Pending { id, rx }
    }

    #[tokio::test]
    async fn pending_segment_survives_purge_without_changing_the_active_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let mut store = FileRaftLogStore::open(path).unwrap();
        store.save_vote(&Vote::new_committed(7, 1)).await.unwrap();
        store.blocking_append([blank(0), blank(1)]).await.unwrap();
        store.inner.lock().unwrap().rotate(1).unwrap();
        store.blocking_append([blank(2)]).await.unwrap();
        let before = metadata(path);
        let spare = ready_spare(path);
        let candidate = wal_path(path, Some(spare.id));
        assert!(candidate.exists(), "missing prepublished WAL");
        assert_eq!(metadata(path), before);
        let pending = staged(spare);
        store.inner.lock().unwrap().spare = Some(pending);
        store.purge(blank(1).log_id).await.unwrap();
        assert!(candidate.exists());
        {
            let mut inner = store.inner.lock().unwrap();
            inner.rotate(2).unwrap();
            assert_eq!(inner.wal_path, candidate);
        }
        store.blocking_append([blank(3)]).await.unwrap();
        drop(store);
        let mut recovered = FileRaftLogStore::open(path).unwrap();
        assert_eq!(
            recovered.read_vote().await.unwrap(),
            Some(Vote::new_committed(7, 1))
        );
        let state = recovered.get_log_state().await.unwrap();
        assert_eq!(state.last_purged_log_id, Some(blank(1).log_id));
        assert_eq!(state.last_log_id, Some(blank(3).log_id));
    }

    #[tokio::test]
    async fn failed_manifest_rename_preserves_prefix_and_reaps_prepublication_on_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let mut store = FileRaftLogStore::open(path).unwrap();
        store.blocking_append([blank(0)]).await.unwrap();
        store.inner.lock().unwrap().rotate(0).unwrap();
        store.blocking_append([blank(1)]).await.unwrap();
        let spare = ready_spare(path);
        let candidate = wal_path(path, Some(spare.id));
        let vote = Vote::new_committed(7, 1);
        store.save_vote(&vote).await.unwrap();
        let before = metadata(path);
        {
            let mut inner = store.inner.lock().unwrap();
            inner.spare = Some(staged(spare));
            inner.meta_path = path.to_owned();
            assert!(inner.rotate(1).is_err());
        }
        assert_eq!(metadata(path), before);
        assert!(candidate.exists());
        assert!(store.blocking_append([blank(2)]).await.is_err());
        drop(store);
        let mut recovered = FileRaftLogStore::open(path).unwrap();
        assert!(!candidate.exists());
        assert_eq!(recovered.read_vote().await.unwrap(), Some(vote));
        assert_eq!(
            recovered.get_log_state().await.unwrap().last_log_id,
            Some(blank(1).log_id)
        );
        recovered.blocking_append([blank(2)]).await.unwrap();
        drop(recovered);
        let mut reopened = FileRaftLogStore::open(path).unwrap();
        assert_eq!(
            reopened.get_log_state().await.unwrap().last_log_id,
            Some(blank(2).log_id)
        );
    }

    #[tokio::test]
    async fn first_spare_orphan_is_discarded_without_losing_the_durable_vote() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let vote = Vote::new_committed(7, 1);
        let mut store = open(path, 9).unwrap();
        store.save_vote(&vote).await.unwrap();
        let empty = tempfile::NamedTempFile::new_in(path).unwrap();
        store
            .inner
            .lock()
            .unwrap()
            .switch(Vec::new(), NextSegment::New(empty, flate2::Crc::new()))
            .unwrap();
        let spare = ready_spare(path);
        let orphan = wal_path(path, Some(spare.id));
        assert!(orphan.exists());
        drop(spare);
        drop(store);
        let mut store = open(path, 9).unwrap();
        assert!(!orphan.exists());
        assert_eq!(store.read_vote().await.unwrap(), Some(vote));
        assert_eq!(store.wal_bytes(), 0);
        store.blocking_append([blank(0)]).await.unwrap();
        drop(store);
        assert_eq!(
            open(path, 9)
                .unwrap()
                .get_log_state()
                .await
                .unwrap()
                .last_log_id,
            Some(blank(0).log_id)
        );
    }

    async fn prefilled(path: &Path) -> (FileRaftLogStore, PathBuf) {
        let mut store = FileRaftLogStore::open(path).unwrap();
        store.blocking_append([blank(0)]).await.unwrap();
        store.save_vote(&Vote::new_committed(7, 1)).await.unwrap();
        store.inner.lock().unwrap().rotate(0).unwrap();
        store.blocking_append([blank(1)]).await.unwrap();
        let pending = staged(ready_spare(path));
        let file = {
            let mut inner = store.inner.lock().unwrap();
            inner.spare = Some(pending);
            inner.rotate(1).unwrap();
            inner.wal_path.clone()
        };
        store.blocking_append([blank(2)]).await.unwrap();
        assert_eq!(fs::metadata(&file).unwrap().len(), SEGMENT_BYTES);
        (store, file)
    }

    #[tokio::test]
    async fn resume_at_first_free_byte_and_replace_only_uncommitted_suffix() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path();
        let (mut store, file) = prefilled(path).await;
        store.purge(blank(0).log_id).await.unwrap();
        let bytes = store.wal_bytes();
        drop(store);
        assert!(open(path, 9).is_err()); // No snapshot covers the purge.
        let mut store = FileRaftLogStore::open(path).unwrap();
        assert_eq!(store.wal_bytes(), bytes);
        store.blocking_append([blank(3)]).await.unwrap();
        assert_eq!(fs::metadata(&file).unwrap().len(), SEGMENT_BYTES);
        drop(store);
        let mut store = FileRaftLogStore::open(path).unwrap();
        assert_eq!(
            store.get_log_state().await.unwrap().last_log_id,
            Some(blank(3).log_id)
        );
        store.truncate(blank(3).log_id).await.unwrap();
        assert!(!file.exists());
        drop(store);
        let mut store = FileRaftLogStore::open(path).unwrap();
        assert_eq!(
            store.get_log_state().await.unwrap().last_log_id,
            Some(blank(2).log_id)
        );
        store.blocking_append([blank(3)]).await.unwrap();
    }

    #[tokio::test]
    async fn reject_corrupt_frame_wrong_fill_and_truncated_reserve_without_trimming() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path();
        let (store, file) = prefilled(path).await;
        let end = store.inner.lock().unwrap().wal_len as usize;
        drop(store);
        let original = fs::read(&file).unwrap();
        for index in [0, end - 1, end, end + 1000, original.len() - 1] {
            let mut bad = original.clone();
            bad[index] ^= 1;
            fs::write(&file, &bad).unwrap();
            assert!(open(path, 9).is_err());
            assert_eq!(fs::read(&file).unwrap(), bad);
        }
        let mut torn = original;
        torn[end - spare::GUARD.len() - 1] ^= 1;
        fs::write(&file, &torn).unwrap();
        assert!(open(path, 9).is_err());
        assert_eq!(fs::read(&file).unwrap(), torn);
        fs::write(&file, &torn[..end]).unwrap();
        assert!(open(path, 9).is_err());
        assert_eq!(fs::read(&file).unwrap(), &torn[..end]);
    }
    #[tokio::test]
    async fn every_short_append_preserves_the_previous_frame_on_prefilled_disk() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path();
        let (store, file) = prefilled(path).await;
        let end = store.inner.lock().unwrap().wal_len as usize;
        drop(store);
        let mut frame = Vec::new();
        encode_wal_frame(&mut frame, blank(3), end as u64, true).unwrap();
        let original = fs::read(&file).unwrap();
        let stale = path.join("raft-spare-0123456789ABCDEF");
        let unrelated = path.join("raft-spare-not-mine");
        fs::write(&stale, []).unwrap();
        fs::write(&unrelated, []).unwrap();
        for cut in 0..=frame.len() {
            let mut buf = original[..end].to_vec();
            buf.extend_from_slice(&frame[..cut]);
            let mut last = Some(1);
            restore_frames(
                &mut buf,
                &PersistedLogMeta::default(),
                false,
                &mut BTreeMap::new(),
                &mut last,
                true,
            )
            .unwrap();
            assert_eq!(
                last,
                Some(if cut + spare::GUARD.len() >= frame.len() {
                    3
                } else {
                    2
                }),
                "cut {cut}"
            );
        }
        for cut in [
            2,
            4,
            WAL_HEADER + 7,
            frame.len() - spare::GUARD.len() - 1,
            frame.len() - 3,
        ] {
            let mut torn = original.clone();
            torn[end..end + cut].copy_from_slice(&frame[..cut]);
            fs::write(&file, &torn).unwrap();
            let mut store = open(path, 9).unwrap();
            assert!(!stale.exists() && unrelated.exists());
            let last = store
                .get_log_state()
                .await
                .unwrap()
                .last_log_id
                .unwrap()
                .index;
            assert_eq!(
                last,
                if cut + spare::GUARD.len() >= frame.len() {
                    3
                } else {
                    2
                }
            );
            store.blocking_append([blank(last + 1)]).await.unwrap();
            drop(store);
            assert_eq!(
                open(path, 9)
                    .unwrap()
                    .get_log_state()
                    .await
                    .unwrap()
                    .last_log_id,
                Some(blank(last + 1).log_id)
            );
        }
    }
    #[tokio::test]
    async fn displaced_spare_cannot_become_a_writable_segment() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path();
        let mut store = FileRaftLogStore::open(path).unwrap();
        store.blocking_append([blank(0)]).await.unwrap();
        store.save_vote(&Vote::new_committed(7, 1)).await.unwrap();
        store.inner.lock().unwrap().rotate(0).unwrap();
        store.blocking_append([blank(1)]).await.unwrap();
        let spare = ready_spare(path);
        let other = path.join("moved");
        let published = wal_path(path, Some(spare.id));
        fs::rename(&published, &other).unwrap();
        fs::copy(other, published).unwrap();
        let pending = staged(spare);
        {
            let mut inner = store.inner.lock().unwrap();
            inner.spare = Some(pending);
            assert!(inner.rotate(1).is_err());
        }
        assert!(store.blocking_append([blank(2)]).await.is_err());
        drop(store);
        assert_eq!(
            open(path, 9)
                .unwrap()
                .get_log_state()
                .await
                .unwrap()
                .last_log_id,
            Some(blank(1).log_id)
        );
    }
}
