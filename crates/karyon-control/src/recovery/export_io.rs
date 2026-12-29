//! Bound bursts of backup writeback on a busy control volume.
//!
//! The SQLite read transaction is released before either output stream is
//! written. Any wait takes place on the dedicated export thread. Log progress
//! is only a congestion hint, never the backup fence or a durability signal.
use openraft::LogId;
use openraft::metrics::RaftDataMetrics;
use std::io::{self, Write};
use std::path::Path;
use std::time::{Duration, Instant};
use tokio::sync::watch;

pub(super) type Progress = watch::Receiver<RaftDataMetrics<u64>>;

// Four slices per 256 KiB StagedFile writeback request. On a shared busy
// volume, spread those requests over ~16 ms instead of queuing a whole
// generation and its JSON manifest in a single burst.
const SLICE: usize = 64 * 1024;
const BYTES_PER_SECOND: u64 = 16 * 1024 * 1024;
const QUIET: Duration = Duration::from_millis(50);

pub(super) struct ExportIo {
    progress: Option<Progress>,
    tip: Option<LogId<u64>>,
    busy_until: Instant,
    next: Instant,
}

impl ExportIo {
    pub(super) fn new(root: &Path, db: &Path, progress: Option<Progress>) -> Self {
        #[cfg(unix)]
        let progress = progress.filter(|_| {
            use std::os::unix::fs::MetadataExt;
            match (root.metadata(), db.metadata()) {
                (Ok(dest), Ok(source)) => dest.dev() == source.dev(),
                _ => true,
            }
        });
        #[cfg(not(unix))]
        let _ = (root, db);
        let now = Instant::now();
        Self {
            tip: progress.as_ref().and_then(|p| p.borrow().last_log),
            progress,
            busy_until: now,
            next: now,
        }
    }

    pub(super) fn writer<'a>(&'a mut self, output: &'a mut impl Write) -> impl Write + 'a {
        ExportWriter { io: self, output }
    }

    fn active(&mut self, now: Instant) -> bool {
        let Some(progress) = &self.progress else {
            return false;
        };
        let tip = progress.borrow().last_log;
        if tip != self.tip {
            self.tip = tip;
            self.busy_until = now + QUIET;
        }
        now < self.busy_until
    }
}

struct ExportWriter<'a, W> {
    io: &'a mut ExportIo,
    output: &'a mut W,
}

impl<W: Write> Write for ExportWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let now = Instant::now();
        if bytes.is_empty() || !self.io.active(now) {
            return self.output.write(bytes);
        }
        // Never accumulate unused credits or catch up after an I/O stall.
        if self.io.next > now {
            std::thread::sleep(self.io.next - now);
        }
        let started = Instant::now();
        let n = self.output.write(&bytes[..bytes.len().min(SLICE)])?;
        self.io.next = started + Duration::from_nanos(n as u64 * 1_000_000_000 / BYTES_PER_SECOND);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_log_progress_throttles_shared_output_and_quiet_restores_full_speed() {
        let dir = tempfile::tempdir().unwrap();
        let (tx, progress) = watch::channel(RaftDataMetrics::default());
        let mut io = ExportIo::new(dir.path(), dir.path(), Some(progress));
        let now = Instant::now();
        assert!(!io.active(now));
        tx.send_modify(|m| m.millis_since_quorum_ack = Some(1));
        assert!(!io.active(now));
        tx.send_modify(|m| m.last_log = Some(LogId::default()));
        assert!(io.active(now));
        assert!(io.active(now + QUIET / 2));
        assert!(!io.active(now + QUIET));
        assert!(!ExportIo::new(dir.path(), dir.path(), None).active(now));
    }

    #[test]
    fn pacing_preserves_both_streams_and_surfaces_short_writes() {
        let dir = tempfile::tempdir().unwrap();
        let (tx, progress) = watch::channel(RaftDataMetrics::default());
        let mut io = ExportIo::new(dir.path(), dir.path(), Some(progress));
        tx.send_modify(|m| m.last_log = Some(LogId::default()));
        let input = vec![123; SLICE + 73];
        let mut image = Vec::new();
        let mut manifest = [0; 19];
        assert_eq!(io.writer(&mut image).write(&input).unwrap(), SLICE);
        io.writer(&mut image).write_all(&input[SLICE..]).unwrap();
        assert_eq!(image, input);
        let err = io
            .writer(&mut &mut manifest[..])
            .write_all(&input)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WriteZero);
        assert_eq!(manifest, [123; 19]);
    }
}
