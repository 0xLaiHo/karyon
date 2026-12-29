//! The Raft WAL is durable before apply. Keep the SQLite projection at NORMAL
//! and run its usual PASSIVE checkpoint on a separate connection.
use crate::{ControlError, raft::timing};
use rusqlite::{Connection, OpenFlags};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const TARGET_FRAMES: i64 = 1_000;
const RETRY: Duration = Duration::from_millis(250);
// About 515 MiB at 4 KiB per page. A single atomic apply or snapshot
// installation can cross this limit. Do not admit the next write until
// the WAL can restart.
const MAX_FRAMES: i64 = 128 * 1024;
const BUSY_RETRY: Duration = Duration::from_millis(2);

enum Request {
    Check,
    BeforeRead {
        threshold: i64,
        done: SyncSender<()>,
    },
    Pressure(SyncSender<bool>),
    #[cfg(test)]
    Pause(SyncSender<()>, Receiver<()>),
    Stop,
}

pub(super) struct Checkpoint {
    admissions: Arc<AtomicU32>,
    near_limit: AtomicBool,
    fallback: AtomicBool,
    stopping: AtomicBool,
    max_frames: i64,
    wake: SyncSender<Request>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

// Wait outside the application mutex. A pinned snapshot reader may need
// the connection to finish. Always recheck the WAL when the writer returns.
pub(super) enum Retry {
    Busy,
    Backfill(Receiver<bool>),
}

impl Retry {
    pub(super) fn wait(self) {
        // A slow disk must not prevent a shutdown request from being seen.
        if let Self::Backfill(done) = self
            && matches!(done.recv_timeout(Duration::from_millis(10)), Ok(true))
        {
            return;
        }
        thread::sleep(BUSY_RETRY);
    }
}

impl Checkpoint {
    pub(super) fn start(path: &Path, writer: &Connection) -> Option<Self> {
        Self::start_with_limit(path, writer, MAX_FRAMES)
    }

    fn start_with_limit(path: &Path, writer: &Connection, max_frames: i64) -> Option<Self> {
        // Older SQLite releases have a WAL-reset race between concurrent
        // writers and checkpointers. Keep SQLite's default policy on those.
        if rusqlite::version_number() < 3_051_003 {
            tracing::warn!("SQLite predates the WAL-reset fix, retaining automatic checkpoints");
            return None;
        }
        let (wake, rx) = mpsc::sync_channel(1);
        let admissions = Arc::new(AtomicU32::new(0));
        let worker = match Self::spawn(path, writer, &wake, rx, max_frames, admissions.clone()) {
            Ok(worker) => Some(worker),
            Err(error) => {
                tracing::warn!(%error, "retaining automatic SQLite checkpoints");
                None
            }
        };
        // Even without a worker, automatic PASSIVE checkpoints alone cannot
        // prevent a pinned reader from keeping every new frame in the log.
        Some(Self {
            admissions,
            near_limit: AtomicBool::new(false),
            fallback: AtomicBool::new(worker.is_none()),
            stopping: AtomicBool::new(false),
            max_frames,
            wake,
            worker: Mutex::new(worker),
        })
    }

    fn spawn(
        path: &Path,
        writer: &Connection,
        wake: &SyncSender<Request>,
        rx: Receiver<Request>,
        max_frames: i64,
        admissions: Arc<AtomicU32>,
    ) -> Result<JoinHandle<()>, ControlError> {
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.busy_timeout(Duration::ZERO)?;
        db.pragma_update(None, "synchronous", "NORMAL")?;
        // SQLite reuses a high-water allocation even after RESTART. Allow a
        // normal batch to cross the admission threshold without truncating it.
        let page_size: u64 = db.query_row("PRAGMA main.page_size", [], |r| r.get(0))?;
        let retain = 32 + (page_size + 24) * (max_frames + TARGET_FRAMES) as u64;
        let mut wal = path.as_os_str().to_owned();
        wal.push("-wal");
        let worker = thread::Builder::new()
            .name("raft-checkpoint".into())
            .spawn(move || {
                #[cfg(target_os = "linux")]
                {
                    // SAFETY: nice takes only a scalar increment; a denied hint is harmless.
                    unsafe { libc::nice(10) };
                }
                run(db, rx, Path::new(&wal), retain, admissions);
            })?;
        // Even a high threshold puts a full checkpoint in the foreground
        // when a snapshot installation crosses it in one transaction.
        if let Err(error) = writer.pragma_update(None, "wal_autocheckpoint", 0) {
            let _ = wake.send(Request::Stop);
            let _ = worker.join();
            return Err(error.into());
        }
        Ok(worker)
    }

    // Best effort only. Existing readers may still pin the WAL and a
    // delayed worker must never hold up snapshot creation indefinitely.
    pub(super) fn before_read(&self) {
        if self.fallback.load(Ordering::Relaxed) || self.stopping.load(Ordering::Acquire) {
            return;
        }
        let (done, rx) = mpsc::sync_channel(1);
        // At high occupancy, give an in-flight PASSIVE checkpoint one retry
        // interval. Pinning its old end mark can stall every subsequent write.
        // The hint only changes the budget. The worker checks live frames.
        let high = self.near_limit.load(Ordering::Relaxed);
        let budget = if high {
            RETRY
        } else {
            Duration::from_millis(25)
        };
        let start = Instant::now();
        let mut request = Request::BeforeRead {
            threshold: self.max_frames / 2,
            done,
        };
        loop {
            let remaining = budget.saturating_sub(start.elapsed());
            match self.wake.try_send(request) {
                Ok(()) => {
                    if rx.recv_timeout(remaining).is_ok() {
                        return;
                    }
                    break;
                }
                Err(mpsc::TrySendError::Full(req)) if high && remaining > BUSY_RETRY => {
                    request = req;
                    thread::sleep(BUSY_RETRY);
                }
                Err(_) => break,
            }
        }
        timing::record(
            Default::default(),
            "sqlite_reserve_skipped",
            start,
            u64::from(high),
        );
    }

    // Called with the writer mutex, before BEGIN. This also covers standalone
    // metadata writes to the projection and SQLite backup installs.
    pub(super) fn admit(&self, writer: &Connection) -> rusqlite::Result<Option<Retry>> {
        if !self.fallback.load(Ordering::Relaxed)
            && self.admissions.fetch_add(1, Ordering::Relaxed) % 64 == 63
            && let Err(mpsc::TrySendError::Disconnected(_)) = self.wake.try_send(Request::Check)
        {
            self.restore_auto_checkpoint(writer)?;
        }
        if self.stopping.load(Ordering::Acquire) {
            return Ok(None);
        }

        let (busy, frames, copied) = status(writer)?;
        if busy {
            return Ok(Some(Retry::Busy));
        }
        let high = frames >= self.max_frames / 2;
        if high != self.near_limit.load(Ordering::Relaxed) {
            self.near_limit.store(high, Ordering::Relaxed);
        }
        if frames < self.max_frames {
            return Ok(None);
        }

        // Even with a zero busy timeout, RESTART can synchronously backfill
        // the entire WAL. Only ask for its reader barrier after the worker
        // has copied all pages. A failed worker falls back to SQLite itself.
        if copied < frames && !self.fallback.load(Ordering::Relaxed) {
            let (reply, done) = mpsc::sync_channel(1);
            match self.wake.try_send(Request::Pressure(reply)) {
                Ok(()) => return Ok(Some(Retry::Backfill(done))),
                Err(mpsc::TrySendError::Full(_)) => return Ok(Some(Retry::Busy)),
                Err(mpsc::TrySendError::Disconnected(_)) => self.restore_auto_checkpoint(writer)?,
            }
        }
        let start = Instant::now();
        let ready = restart(writer)?;
        timing::record(
            Default::default(),
            "sqlite_checkpoint_pressure",
            start,
            frames as u64,
        );
        Ok((!ready).then_some(Retry::Busy))
    }

    fn restore_auto_checkpoint(&self, writer: &Connection) -> rusqlite::Result<()> {
        writer.pragma_update(None, "wal_autocheckpoint", TARGET_FRAMES)?;
        self.fallback.store(true, Ordering::Relaxed);
        tracing::warn!("SQLite checkpoint worker stopped, restored automatic checkpoints");
        Ok(())
    }

    pub(super) fn request_stop(&self) {
        self.stopping.store(true, Ordering::Release);
    }

    pub(super) fn stop(&self) {
        self.request_stop();
        // Only shutdown takes this lock. Concurrent callers must all wait
        // for the connection to close before releasing the directory.
        let mut handle = self.worker.lock().unwrap_or_else(|err| err.into_inner());
        if let Some(worker) = handle.take() {
            let _ = self.wake.send(Request::Stop);
            if worker.join().is_err() {
                tracing::warn!("SQLite checkpoint worker panicked");
            }
        }
    }
}

impl Drop for Checkpoint {
    fn drop(&mut self) {
        self.stop();
    }
}

// Only at the hard limit require proof that no reader still holds the
// current WAL, even if all frames are already backfilled. Don't sleep on
// readers while holding the application mutex. The normal timeout is
// restored on every SQLite result, including I/O errors.
fn restart(writer: &Connection) -> rusqlite::Result<bool> {
    let timeout: u64 = writer.query_row("PRAGMA busy_timeout", [], |r| r.get(0))?;
    writer.busy_timeout(Duration::ZERO)?;
    let result = writer.query_row("PRAGMA main.wal_checkpoint(RESTART)", [], |r| {
        Ok(!r.get::<_, bool>(0)?)
    });
    writer.busy_timeout(Duration::from_millis(timeout))?;
    result
}

// NOOP reads the actual WAL backlog. The file length includes reusable space.
fn status(db: &Connection) -> rusqlite::Result<(bool, i64, i64)> {
    db.prepare_cached("PRAGMA main.wal_checkpoint(NOOP)")?
        .query_row([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
}

fn run(db: Connection, rx: Receiver<Request>, wal: &Path, retain: u64, admissions: Arc<AtomicU32>) {
    let mut next = Instant::now();
    let mut next_probe = next;
    let mut errors = 0;
    let mut last_admissions = admissions.load(Ordering::Relaxed);
    loop {
        // The timeout also covers installs, sparse writes and the release of
        // a long-lived snapshot reader after the last notification.
        let (idle, pressure) = match rx.recv_timeout(RETRY) {
            #[cfg(test)]
            Ok(Request::Pause(ready, resume)) => {
                let _ = ready.send(());
                let _ = resume.recv_timeout(Duration::from_secs(8));
                continue;
            }
            Ok(Request::BeforeRead { threshold, done }) => {
                if let Err(error) = reserve_headroom(&db, threshold) {
                    tracing::warn!(%error, "could not reserve projection WAL space before read");
                }
                let _ = done.send(());
                continue;
            }
            Ok(Request::Check) => {
                last_admissions = admissions.load(Ordering::Relaxed);
                (false, None)
            }
            Ok(Request::Pressure(done)) => {
                last_admissions = admissions.load(Ordering::Relaxed);
                (true, Some(done))
            }
            Err(RecvTimeoutError::Timeout) => {
                // Only every 64th admission sends a Check, even during active writes.
                let now_admissions = admissions.load(Ordering::Relaxed);
                let idle = now_admissions == last_admissions;
                last_admissions = now_admissions;
                (idle, None)
            }
            Ok(Request::Stop) | Err(RecvTimeoutError::Disconnected) => return,
        };
        let start = Instant::now();
        if start < next && (pressure.is_none() || errors != 0) {
            continue;
        }
        let oversized = if start >= next_probe {
            next_probe = start + RETRY;
            wal.metadata().is_ok_and(|m| m.len() > retain)
        } else {
            false
        };
        let result = checkpoint(&db, idle || oversized, pressure.is_some(), start);
        if let Some(done) = pressure {
            let _ = done.send(matches!(result, Ok(true)));
        }
        match result {
            Ok(complete) => {
                errors = 0;
                if !complete {
                    next = Instant::now() + RETRY;
                } else if oversized {
                    // Only SQLite may discard WAL bytes. PASSIVE has already
                    // finished the backfill. Never wait for a reader or writer.
                    let started = Instant::now();
                    match db.query_row("PRAGMA main.wal_checkpoint(TRUNCATE)", [], |r| {
                        r.get::<_, bool>(0)
                    }) {
                        Ok(false) => timing::record(
                            Default::default(),
                            "sqlite_checkpoint_truncate",
                            started,
                            0,
                        ),
                        Ok(true) => {}
                        Err(error) => {
                            tracing::warn!(%error, "could not reclaim oversized projection WAL")
                        }
                    }
                }
            }
            Err(error) => {
                timing::record(Default::default(), "sqlite_checkpoint_error", start, 0);
                errors += 1;
                if errors == 3 {
                    tracing::error!(%error, "stopping failed SQLite checkpoint worker");
                    return;
                }
                tracing::warn!(%error, "SQLite checkpoint failed, retrying");
                next = Instant::now() + Duration::from_secs(1);
            }
        }
    }
}

// A long-lived reader opening near the limit can pin almost the entire
// WAL. Backfill on the worker before it pins. Only try the reader barrier
// with a short tail and a zero busy timeout, never under the writer mutex.
fn reserve_headroom(db: &Connection, threshold: i64) -> rusqlite::Result<()> {
    let start = Instant::now();
    let (busy, frames, done) = status(db)?;
    if busy || frames < threshold {
        return Ok(());
    }
    if frames != done {
        checkpoint(db, true, false, start)?;
    }
    let (busy, frames, done) = status(db)?;
    if !busy && frames >= threshold && frames - done < TARGET_FRAMES {
        let ready: bool = db.query_row("PRAGMA main.wal_checkpoint(RESTART)", [], |r| {
            Ok(!r.get::<_, bool>(0)?)
        })?;
        timing::record(
            Default::default(),
            if ready {
                "sqlite_checkpoint_reserve"
            } else {
                "sqlite_checkpoint_pinned"
            },
            start,
            frames as u64,
        );
    }
    Ok(())
}

fn checkpoint(
    db: &Connection,
    idle: bool,
    pressure: bool,
    start: Instant,
) -> rusqlite::Result<bool> {
    let read = |row: &rusqlite::Row<'_>| {
        Ok((
            row.get::<_, bool>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, i64>(2)?,
        ))
    };
    let (busy, frames, done) = status(db)?;
    if busy {
        return Ok(false);
    }
    if frames == done || (!idle && frames - done < TARGET_FRAMES) {
        return Ok(true);
    }
    let (busy, frames, done) = db.query_row("PRAGMA main.wal_checkpoint(PASSIVE)", [], read)?;
    if pressure {
        timing::record(
            Default::default(),
            "sqlite_checkpoint_pressure",
            start,
            frames.max(0) as u64,
        );
    }
    let complete = !busy && done == frames;
    let stage = if complete {
        "sqlite_checkpoint"
    } else {
        "sqlite_checkpoint_partial"
    };
    timing::record(Default::default(), stage, start, done.max(0) as u64);
    Ok(complete)
}

#[cfg(test)]
mod tests {
    use super::super::StateEngine;
    use karyon_schema::SystemClock;
    use rusqlite::Connection;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    fn position(db: &Connection) -> String {
        db.query_row(
            "SELECT meta_value FROM raft_meta WHERE meta_key='last_applied'",
            [],
            |row| row.get(0),
        )
        .unwrap()
    }

    fn pending(db: &Connection) -> i64 {
        db.query_row("PRAGMA main.wal_checkpoint(NOOP)", [], |row| {
            let busy: i64 = row.get(0)?;
            let frames: i64 = row.get(1)?;
            let copied: i64 = row.get(2)?;
            Ok(if busy != 0 { -1 } else { frames - copied })
        })
        .unwrap()
    }

    #[test]
    fn sparse_writes_below_target_only_checkpoint_when_idle() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("projection.sqlite");
        let engine = StateEngine::open_with_sync(&path, Arc::new(SystemClock), false).unwrap();
        let db = Connection::open(&path).unwrap();

        // Span two timeouts without a Check. Sample before the next write can
        // hide a premature checkpoint by starting a new WAL.
        for index in 1..=7 {
            engine
                .apply_batch_deterministic(&[], Some(&index.to_string()), None)
                .unwrap();
            std::thread::sleep(super::RETRY / 3);
            let deadline = Instant::now() + super::RETRY;
            let mut backlog = pending(&db);
            while backlog < 0 {
                assert!(Instant::now() < deadline, "WAL status stayed busy");
                std::thread::sleep(super::BUSY_RETRY);
                backlog = pending(&db);
            }
            assert!(
                (1..super::TARGET_FRAMES).contains(&backlog),
                "pending={backlog}"
            );
        }

        let deadline = Instant::now() + Duration::from_secs(4);
        while pending(&db) != 0 {
            assert!(Instant::now() < deadline, "idle WAL was not checkpointed");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn stalled_checkpointer_keeps_projection_readable_without_foreground_backfill() {
        use std::sync::mpsc;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("projection.sqlite");
        let mut engine = StateEngine::open_with_sync(&path, Arc::new(SystemClock), false).unwrap();
        let db = Connection::open(&path).unwrap();
        let (ready, started) = mpsc::sync_channel(1);
        let (resume, paused) = mpsc::sync_channel(1);
        let worker = engine.checkpoint.as_mut().unwrap();
        worker
            .wake
            .send(super::Request::Pause(ready, paused))
            .unwrap();
        let timeout = Duration::from_secs(4);
        started.recv_timeout(timeout).unwrap();

        // Below the cap, writes do not depend on a responsive checkpoint thread.
        for index in 1..=64 {
            engine
                .apply_batch_deterministic(&[], Some(&index.to_string()), None)
                .unwrap();
        }
        let backlog = pending(&db);
        assert!(backlog > 0);
        engine.checkpoint.as_mut().unwrap().max_frames = 1;
        let engine = Arc::new(engine);
        let apply = engine.clone();
        let (done, result) = mpsc::sync_channel(1);
        let writer = std::thread::spawn(move || {
            let r = apply.apply_batch_deterministic(&[], Some("65"), None);
            done.send(r).unwrap();
        });
        let deadline = Instant::now() + timeout;
        while engine
            .checkpoint
            .as_ref()
            .unwrap()
            .admissions
            .load(super::Ordering::Relaxed)
            < 66
        {
            assert!(Instant::now() < deadline, "writer never reached pressure");
            assert!(
                matches!(result.try_recv(), Err(mpsc::TryRecvError::Empty)),
                "writer performed foreground checkpoint"
            );
            std::thread::yield_now();
        }
        assert_eq!(
            engine.get_raft_meta("last_applied").unwrap().as_deref(),
            Some("64")
        );
        assert_eq!(pending(&db), backlog);
        resume.send(()).unwrap();
        result.recv_timeout(timeout).unwrap().unwrap();
        writer.join().unwrap();
        assert_eq!(position(&db), "65");
        assert!(super::status(&db).unwrap().1 <= 2);
    }

    #[test]
    fn snapshot_and_backup_leave_room_for_the_writer_under_a_pinned_cut() {
        for backup in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("projection.sqlite");
            let mut engine =
                StateEngine::open_with_sync(&path, Arc::new(SystemClock), false).unwrap();
            let mut reader = Connection::open(&path).unwrap();
            for i in 0..40 {
                engine
                    .apply_batch_deterministic(&[], Some(&i.to_string()), None)
                    .unwrap();
            }
            let (_, before, copied) = super::status(&reader).unwrap();
            assert!(before > copied);
            engine.checkpoint.as_mut().unwrap().max_frames = before + 3;
            engine
                .with_conn(|db| {
                    assert!(engine.checkpoint.as_ref().unwrap().admit(db)?.is_none());
                    Ok(())
                })
                .unwrap();
            let (ready, started) = std::sync::mpsc::sync_channel(1);
            let (resume, paused) = std::sync::mpsc::sync_channel(1);
            engine
                .checkpoint
                .as_ref()
                .unwrap()
                .wake
                .send(super::Request::Pause(ready, paused))
                .unwrap();
            started.recv_timeout(Duration::from_secs(4)).unwrap();
            let delayed = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(60));
                resume.send(()).unwrap();
            });
            if backup {
                assert!(engine.compact_backup_in_memory().unwrap().is_some());
            } else {
                engine
                    .vacuum_projection_into(&dir.path().join("snapshot.sqlite"))
                    .unwrap();
            }
            let cut = reader.transaction().unwrap();
            assert_eq!(position(&cut), "39");
            delayed.join().unwrap();
            engine
                .apply_batch_deterministic(&[], Some("40"), None)
                .unwrap();
            let frames = engine
                .with_conn(|writer| Ok(super::status(writer)?.1))
                .unwrap();
            assert_eq!(position(&cut), "39");
            cut.commit().unwrap();
            assert_eq!(position(&reader), "40");
            eprintln!("backup={backup} frames before={before} after={frames}");
            assert!(frames < before, "long read inherited almost-full WAL");
        }
    }

    #[test]
    fn continuous_writes_reuse_the_wal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("projection.sqlite");
        let mut engine = StateEngine::open_with_sync(&path, Arc::new(SystemClock), false).unwrap();
        // Exercise several cycles without allocating half a GiB in a unit test.
        let worker = engine.checkpoint.as_mut().unwrap();
        worker.max_frames = 2048;
        let db = Connection::open(&path).unwrap();
        let page_size: u64 = db.query_row("PRAGMA page_size", [], |r| r.get(0)).unwrap();
        let mut previous = 0;
        let mut resets = 0;
        for index in 1..=6000 {
            engine
                .apply_batch_deterministic(&[], Some(&index.to_string()), None)
                .unwrap();
            let (_, frames, _) = super::status(&db).unwrap();
            if frames < previous {
                resets += 1;
            }
            previous = frames;
        }
        assert!(resets >= 2, "WAL did not rewind under continuous load");
        let bytes = dir
            .path()
            .join("projection.sqlite-wal")
            .metadata()
            .unwrap()
            .len();
        assert!(
            bytes <= 32 + 2050 * (page_size + 24),
            "WAL grew to {bytes} bytes"
        );
        assert_eq!(position(&db), "6000");
    }

    // Keep a real pool read open while the blocked writer tries to advance.
    // The reader must still be able to take the application mutex to finish.
    fn pinned_apply(stop: Option<fn(&StateEngine)>) {
        use std::sync::mpsc;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("projection.sqlite");
        let mut engine = StateEngine::open_with_sync(&path, Arc::new(SystemClock), false).unwrap();
        engine
            .apply_batch_deterministic(&[], Some("0"), None)
            .unwrap();
        let mut reader = engine.pool_reader.take().unwrap().into_inner().unwrap();
        let pinned = reader.transaction().unwrap();
        assert_eq!(position(&pinned), "0");
        engine
            .apply_batch_deterministic(&[], Some("1"), None)
            .unwrap();
        engine.checkpoint.as_mut().unwrap().max_frames = 1;
        let engine = Arc::new(engine);
        let apply = engine.clone();
        let (tx, rx) = mpsc::channel();
        let writer = std::thread::spawn(move || {
            tx.send(apply.apply_batch_deterministic(&[], Some("2"), None))
                .unwrap();
        });
        let deadline = Instant::now() + Duration::from_secs(4);
        while engine
            .checkpoint
            .as_ref()
            .unwrap()
            .admissions
            .load(super::Ordering::Relaxed)
            < 4
        {
            assert!(Instant::now() < deadline, "writer did not retry");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
        {
            let db = loop {
                if let Ok(db) = engine.conn.try_lock() {
                    break db;
                }
                assert!(
                    Instant::now() < deadline,
                    "writer mutex held during backpressure"
                );
                std::thread::yield_now();
            };
            assert_eq!(position(&db), "1");
            let timeout: i64 = db
                .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
                .unwrap();
            assert_eq!(timeout, 5000);
        }
        if let Some(stop) = stop {
            stop(&engine);
            rx.recv_timeout(Duration::from_secs(4)).unwrap().unwrap();
            assert_eq!(position(&pinned), "0");
            pinned.commit().unwrap();
        } else {
            pinned.commit().unwrap();
            rx.recv_timeout(Duration::from_secs(4)).unwrap().unwrap();
            assert!(super::status(&reader).unwrap().1 <= 2);
        }
        writer.join().unwrap();
        assert_eq!(position(&reader), "2");
    }

    #[test]
    fn hard_limit_waits_for_reader_without_blocking_reads() {
        pinned_apply(None);
    }

    #[test]
    fn stop_releases_writer_even_before_projection_drop() {
        pinned_apply(Some(StateEngine::request_checkpoint_stop));
        pinned_apply(Some(StateEngine::stop_checkpoint));
    }

    #[test]
    fn unavailable_worker_keeps_the_admission_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("projection.sqlite");
        let writer = Connection::open(&path).unwrap();
        writer
            .execute_batch("PRAGMA journal_mode=WAL; PRAGMA user_version=1;")
            .unwrap();
        let mut worker = super::Checkpoint::start(&dir.path().join("missing"), &writer).unwrap();
        worker.max_frames = 1;
        let mut reader = Connection::open(&path).unwrap();
        let pinned = reader.transaction().unwrap();
        let version: i64 = pinned
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 1);
        writer.pragma_update(None, "user_version", 2).unwrap();
        assert!(worker.admit(&writer).unwrap().is_some());
        pinned.commit().unwrap();
        assert!(worker.admit(&writer).unwrap().is_none());
    }

    #[test]
    fn failed_worker_restores_automatic_checkpointing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("projection.sqlite");
        let engine = StateEngine::open_with_sync(&path, Arc::new(SystemClock), false).unwrap();
        let policy = || {
            engine
                .with_conn(|db| {
                    Ok(db.query_row("PRAGMA wal_autocheckpoint", [], |r| r.get::<_, i64>(0))?)
                })
                .unwrap()
        };
        assert_eq!(policy(), 0);
        // A disconnected worker must not leave the writer accumulating
        // frames forever. Its next wake-up restores SQLite's default.
        engine.stop_checkpoint();
        for index in 1..=64 {
            engine
                .apply_batch_deterministic(&[], Some(&index.to_string()), None)
                .unwrap();
        }
        assert_eq!(policy(), 1000);
        let reader = Connection::open(&path).unwrap();
        for index in 65..=1200 {
            engine
                .apply_batch_deterministic(&[], Some(&index.to_string()), None)
                .unwrap();
        }
        assert!(pending(&reader) < 1000);
        assert_eq!(position(&reader), "1200");
    }

    #[test]
    fn released_reader_allows_checkpoint_without_another_commit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("live.sqlite");
        let engine = StateEngine::open_with_sync(&path, Arc::new(SystemClock), false).unwrap();
        let mut reader = Connection::open(&path).unwrap();
        engine
            .apply_batch_deterministic(&[], Some("0"), None)
            .unwrap();
        let pinned = reader.transaction().unwrap();
        assert_eq!(position(&pinned), "0");
        for index in 1..=1400 {
            engine
                .apply_batch_deterministic(&[], Some(&index.to_string()), None)
                .unwrap();
        }
        assert_eq!(position(&pinned), "0");
        assert_eq!(
            engine.get_raft_meta("last_applied").unwrap().as_deref(),
            Some("1400")
        );
        pinned.commit().unwrap();
        let deadline = Instant::now() + Duration::from_secs(4);
        while pending(&reader) != 0 {
            assert!(
                Instant::now() < deadline,
                "reader released but WAL still pending"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(position(&reader), "1400");
        drop(reader);
        drop(engine);
        let reopened = Connection::open(&path).unwrap();
        assert_eq!(position(&reopened), "1400");
        assert_eq!(
            reopened
                .query_row("PRAGMA quick_check", [], |row| row.get::<_, String>(0))
                .unwrap(),
            "ok"
        );
    }

    #[test]
    fn oversized_snapshot_releases_wal_after_pinned_reader_without_a_new_write() {
        oversized_snapshot(512, 8 * 1024 * 1024, Duration::from_secs(4));
    }

    #[test]
    #[ignore = "requires 5 GiB of temporary disk for a full-size snapshot and two live installs"]
    fn oversized_snapshot_releases_wal_at_production_limit() {
        oversized_snapshot(
            super::MAX_FRAMES,
            576 * 1024 * 1024,
            Duration::from_secs(60),
        );
    }

    fn oversized_snapshot(limit: i64, payload: i64, timeout: Duration) {
        let dir = tempfile::tempdir().unwrap();
        let source =
            StateEngine::open(&dir.path().join("source.sqlite"), Arc::new(SystemClock)).unwrap();
        source
            .with_conn(|db| {
                db.execute_batch("CREATE TABLE snapshot_payload(data BLOB)")?;
                db.execute(
                    "INSERT INTO snapshot_payload VALUES(zeroblob(?))",
                    [payload],
                )?;
                Ok(())
            })
            .unwrap();
        let replacement = serde_json::to_string(&openraft::LogId::<u64>::default()).unwrap();
        source
            .apply_batch_deterministic(&[], Some(&replacement), None)
            .unwrap();
        let image = source.export_zstd_snapshot().unwrap();

        for restart in [false, true] {
            let path = dir.path().join(format!("live-{restart}.sqlite"));
            let wal = dir.path().join(format!("live-{restart}.sqlite-wal"));
            let open = || {
                let mut db =
                    StateEngine::open_with_sync(&path, Arc::new(SystemClock), false).unwrap();
                if limit != super::MAX_FRAMES {
                    db.stop_checkpoint();
                    db.checkpoint = db
                        .with_conn(|writer| {
                            Ok(super::Checkpoint::start_with_limit(&path, writer, limit))
                        })
                        .unwrap();
                }
                db
            };
            let mut live = open();
            live.apply_batch_deterministic(&[], Some("0"), None)
                .unwrap();
            let mut reader = Connection::open(&path).unwrap();
            let pinned = reader.transaction().unwrap();
            assert_eq!(position(&pinned), "0");
            live.install_zstd_snapshot(&image).unwrap();
            let bytes = || wal.metadata().unwrap().len();
            let peak = bytes();
            assert!(peak > payload as u64);
            // Give the worker a chance to attempt the checkpoint while the old
            // image is still visible. A reader must not be revoked for cleanup.
            let (reply, done) = std::sync::mpsc::sync_channel(1);
            live.checkpoint
                .as_ref()
                .unwrap()
                .wake
                .send(super::Request::Pressure(reply))
                .unwrap();
            assert!(!done.recv_timeout(timeout).unwrap());
            assert_eq!(position(&pinned), "0");
            assert_eq!(bytes(), peak);
            if restart {
                live.stop_checkpoint();
                drop(live);
                pinned.commit().unwrap();
                // Model a previously restarted WAL. The logical frame count no
                // longer carries any evidence of the disk space still in use.
                assert!(super::restart(&reader).unwrap());
                reader.pragma_update(None, "user_version", 1).unwrap();
                assert!(super::status(&reader).unwrap().1 < limit);
                assert_eq!(bytes(), peak);
                live = open();
            } else {
                pinned.commit().unwrap();
            }
            let start = Instant::now();
            while bytes() > 0 && start.elapsed() < timeout {
                std::thread::sleep(Duration::from_millis(10));
            }
            eprintln!(
                "restart={restart} snapshot WAL peak={peak} retained={} after {:?}",
                bytes(),
                start.elapsed()
            );
            assert_eq!(bytes(), 0, "backfill retained the oversized WAL allocation");
            assert_eq!(position(&reader), replacement);
            assert_eq!(
                reader
                    .query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0))
                    .unwrap(),
                "ok"
            );
            let restored: i64 = reader
                .query_row("SELECT length(data) FROM snapshot_payload", [], |r| {
                    r.get(0)
                })
                .unwrap();
            assert_eq!(restored, payload);
            live.apply_batch_deterministic(&[], Some("2"), None)
                .unwrap();
            assert_eq!(position(&reader), "2");
        }
    }

    #[test]
    fn snapshot_install_and_shutdown_preserve_a_pinned_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("live.sqlite");
        let source =
            StateEngine::open(&dir.path().join("source.sqlite"), Arc::new(SystemClock)).unwrap();
        let replacement = serde_json::to_string(&openraft::LogId::<u64>::default()).unwrap();
        source
            .apply_batch_deterministic(&[], Some(&replacement), None)
            .unwrap();
        let image = source.export_zstd_snapshot().unwrap();

        let live = StateEngine::open_with_sync(&path, Arc::new(SystemClock), false).unwrap();
        let mut reader = Connection::open(&path).unwrap();
        let pinned = reader.transaction().unwrap();
        let metadata_count = |db: &Connection| {
            db.query_row("SELECT COUNT(*) FROM raft_meta", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap()
        };
        assert_eq!(metadata_count(&pinned), 0);
        live.install_zstd_snapshot(&image).unwrap();
        assert_eq!(
            live.get_raft_meta("last_applied").unwrap(),
            Some(replacement.clone())
        );
        let sync = live
            .with_conn(|db| Ok(db.query_row("PRAGMA synchronous", [], |row| row.get::<_, i64>(0))?))
            .unwrap();
        assert_eq!(sync, 1);
        drop(live);
        assert_eq!(metadata_count(&pinned), 0);
        pinned.commit().unwrap();
        assert_eq!(position(&reader), replacement);
        drop(reader);
        let reopened = StateEngine::open_with_sync(&path, Arc::new(SystemClock), false).unwrap();
        assert_eq!(
            reopened.get_raft_meta("last_applied").unwrap(),
            Some(replacement)
        );
    }

    #[tokio::test]
    async fn stopped_node_does_not_checkpoint_its_successors_writes() {
        use crate::{NetworkFaultController, RaftControlConfig, RaftControlNode};

        let dir = tempfile::tempdir().unwrap();
        let cfg =
            RaftControlConfig::single_node(dir.path().to_owned(), "127.0.0.1:0".parse().unwrap());
        let node = RaftControlNode::start(
            cfg.clone(),
            Arc::new(SystemClock),
            NetworkFaultController::new(),
        )
        .await
        .unwrap();
        let diagnostic = node.state_engine().clone();
        node.shutdown().await;
        node.shutdown().await;

        let db = Connection::open(dir.path().join("control.sqlite")).unwrap();
        db.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
        db.pragma_update(None, "user_version", 42).unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(
            pending(&db) > 0,
            "an old worker checkpointed the new owner's WAL"
        );

        let next =
            RaftControlNode::start(cfg, Arc::new(SystemClock), NetworkFaultController::new())
                .await
                .unwrap();
        let limit = Instant::now() + Duration::from_secs(4);
        while pending(&db) != 0 {
            assert!(Instant::now() < limit, "new worker did not checkpoint");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        next.shutdown().await;
        drop(diagnostic);
    }
}
