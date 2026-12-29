//! Optional proposal trace. A slow or full trace sink never stalls replication.
use openraft::LogId;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct Event {
    end: u64,
    term: u64,
    leader: u64,
    index: u64,
    stage: &'static str,
    us: u64,
    value: u64,
}

static SINK: OnceLock<Option<SyncSender<Event>>> = OnceLock::new();
static LOST: AtomicU64 = AtomicU64::new(0);

pub(crate) fn micros() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros() as u64
}

pub(crate) struct GatewayTrace {
    pub(crate) submit_us: u64,
    pub(crate) rpc_id: OnceLock<uuid::Uuid>,
    pub(crate) receipt: OnceLock<(u64, u64, u64)>,
    pub(crate) applied_us: OnceLock<u64>,
}

impl GatewayTrace {
    pub(crate) fn start() -> Self {
        Self {
            submit_us: micros(),
            rpc_id: OnceLock::new(),
            receipt: OnceLock::new(),
            applied_us: OnceLock::new(),
        }
    }

    pub(super) fn received(&self, leader: u64, index: u64, direct: bool) {
        let at = micros();
        let _ = self.receipt.set((at, leader, index));
        if direct {
            let _ = self.applied_us.set(at);
        }
    }
}

pub(crate) trait TraceRow: Send + 'static {
    const PREFIX: &'static str;
    const LIMIT: usize;
    const HEADER: &'static str;
    fn write(self, out: &mut impl Write) -> io::Result<()>;
}

impl TraceRow for Event {
    const PREFIX: &'static str = "raft";
    const LIMIT: usize = 20_000_000;
    const HEADER: &'static str = "end_us,term,leader,index,stage,us,value,lost";

    fn write(self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{},{},{},{},{},{},{},{}",
            self.end,
            self.term,
            self.leader,
            self.index,
            self.stage,
            self.us,
            self.value,
            LOST.load(Ordering::Relaxed)
        )
    }
}

pub(crate) fn start<T: TraceRow>(dir: &Path) -> io::Result<SyncSender<T>> {
    let path = dir.join(format!(
        "{}-{}-{}.csv",
        T::PREFIX,
        std::process::id(),
        micros()
    ));
    let file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    let (tx, rx) = mpsc::sync_channel(16384);
    std::thread::Builder::new()
        .name(format!("{}-trace", T::PREFIX))
        .spawn(move || {
            if let Err(error) = write_events(file, rx) {
                tracing::warn!(%error, trace = T::PREFIX, "stopped writing proposal trace");
            }
        })?;
    Ok(tx)
}

fn write_events<T: TraceRow>(file: File, rx: Receiver<T>) -> io::Result<()> {
    let mut out = BufWriter::with_capacity(65536, file);
    writeln!(out, "{}", T::HEADER)?;
    let mut last = Instant::now();
    let mut remaining = T::LIMIT;
    while remaining > 0 {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(e) => e.write(&mut out)?,
            Err(mpsc::RecvTimeoutError::Disconnected) => return out.flush(),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                out.flush()?;
                last = Instant::now();
                continue;
            }
        }
        remaining -= 1;
        if last.elapsed() >= Duration::from_millis(100) {
            out.flush()?;
            last = Instant::now();
        }
    }
    tracing::warn!(trace = T::PREFIX, "proposal trace reached its record limit");
    out.flush()
}

pub(super) fn init() {
    let _ = sink();
}

fn sink() -> Option<&'static SyncSender<Event>> {
    SINK.get_or_init(|| {
        let dir = std::env::var_os("KARYON_RAFT_TRACE_DIR")?;
        match start(Path::new(&dir)) {
            Ok(tx) => Some(tx),
            Err(error) => {
                tracing::warn!(%error, "cannot start proposal trace");
                None
            }
        }
    })
    .as_ref()
}

fn send(tx: &SyncSender<Event>, event: Event) {
    if tx.try_send(event).is_err() {
        LOST.fetch_add(1, Ordering::Relaxed);
    }
}

// One SQLite transaction may cover several proposals. Capture monotonic
// boundaries under the writer lock and publish only once it has been released.
pub(super) struct ApplyTrace {
    node_id: Option<u64>,
    tx: &'static SyncSender<Event>,
    start: Instant,
    phases: Vec<(&'static str, Instant)>,
}

impl ApplyTrace {
    pub(super) fn start(node_id: Option<u64>) -> Option<Self> {
        let tx = sink()?;
        Some(Self {
            node_id,
            tx,
            phases: Vec::with_capacity(7),
            start: Instant::now(),
        })
    }

    pub(super) fn mark(&mut self, stage: &'static str) {
        self.phases.push((stage, Instant::now()));
    }

    pub(super) fn finish(self, entries: &[(LogId<u64>, usize)], commands: usize) {
        let done = Instant::now();
        let wall = micros();
        for &(id, count) in entries {
            let emit = |stage, start: Instant, end: Instant, value| {
                send(
                    self.tx,
                    Event {
                        end: wall.saturating_sub((done - end).as_micros() as u64),
                        term: id.leader_id.term,
                        leader: id.leader_id.node_id,
                        index: id.index,
                        stage,
                        us: (end - start).as_micros() as u64,
                        value,
                    },
                );
            };
            emit("apply", self.start, done, count as u64);
            // Several local voters can share a trace file. Attribute only the
            // originating replica's application to its client receipt.
            if self.node_id == Some(id.leader_id.node_id) {
                emit("origin_apply", self.start, done, count as u64);
            }
            let mut prev = self.start;
            for &(stage, end) in &self.phases {
                emit(stage, prev, end, commands as u64);
                prev = end;
            }
        }
    }
}

pub(crate) struct ProjectionTrace {
    id: LogId<u64>,
    lock: Duration,
    start: Instant,
}

impl ProjectionTrace {
    pub(crate) fn start(position: &str, since: Instant, bytes: usize) -> Option<Self> {
        sink()?;
        let id = serde_json::from_str(position).ok()?;
        record(id, "project_queue", since, bytes as u64);
        Some(Self {
            lock: Duration::ZERO,
            id,
            start: Instant::now(),
        })
    }

    pub(crate) fn locked(&mut self, elapsed: Duration) {
        self.lock += elapsed;
    }

    pub(crate) fn mark(&mut self, stage: &'static str) {
        let name = match stage {
            "sql_mutex" => {
                if let Some(tx) = sink() {
                    let end = micros();
                    let elapsed = self.start.elapsed();
                    let admit = elapsed.saturating_sub(self.lock);
                    for (stage, duration) in
                        [("project_mutex", self.lock), ("project_admit", admit)]
                    {
                        send(
                            tx,
                            Event {
                                end,
                                term: self.id.leader_id.term,
                                leader: self.id.leader_id.node_id,
                                index: self.id.index,
                                stage,
                                us: duration.as_micros() as u64,
                                value: 0,
                            },
                        );
                    }
                }
                self.start = Instant::now();
                return;
            }
            "sql_begin" => "project_begin",
            "sql_body" => "project_body",
            "sql_commit" => "project_commit",
            _ => return,
        };
        record(self.id, name, self.start, 0);
        self.start = Instant::now();
    }
}

// A physical write may contain multiple indices. Attribute it once, to
// the last index, and retain every slow write in addition to the samples.
pub(super) fn record_wal(id: LogId<u64>, times: [Instant; 5], bytes: usize) {
    let Some(tx) = sink() else { return };
    if id.index % 128 != 0 && times[4] - times[0] < Duration::from_millis(2) {
        return;
    }
    let now = Instant::now();
    let wall = micros();
    for (stage, pair) in ["wal_queue", "wal_prepare", "wal_write", "wal_barrier"]
        .into_iter()
        .zip(times.windows(2))
    {
        send(
            tx,
            Event {
                end: wall.saturating_sub((now - pair[1]).as_micros() as u64),
                term: id.leader_id.term,
                leader: id.leader_id.node_id,
                index: id.index,
                stage,
                us: (pair[1] - pair[0]).as_micros() as u64,
                value: bytes as u64,
            },
        );
    }
}

pub(crate) fn record(id: LogId<u64>, stage: &'static str, start: Instant, value: u64) {
    if let Some(tx) = sink() {
        send(
            tx,
            Event {
                end: micros(),
                term: id.leader_id.term,
                leader: id.leader_id.node_id,
                index: id.index,
                stage,
                us: start.elapsed().as_micros() as u64,
                value,
            },
        );
    }
}

// The forwarding protocol returns only a committed index, never a term.
pub(super) fn forwarded(index: u64, leader: u64, start: Instant, catchup: Instant) {
    if let Some(tx) = sink() {
        let now = Instant::now();
        send(
            tx,
            Event {
                end: micros(),
                term: 0,
                leader,
                index,
                stage: "gateway",
                us: (now - start).as_micros() as u64,
                value: (now - catchup).as_micros() as u64,
            },
        );
    }
}

// A proposal may time out before it has a visible LogId. Sequence numbers
// join its dispatch to the receipt (or error) inside this process only.
pub(super) fn submit(queued: Instant) -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    if sink().is_none() {
        return 0;
    }
    let seq = NEXT.fetch_add(1, Ordering::Relaxed);
    record(LogId::default(), "submit", queued, seq);
    seq
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proposal_rows_keep_their_full_id_and_flush_on_disconnect() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("proposal.csv");
        let (tx, rx) = mpsc::sync_channel(1);
        tx.send(Event {
            end: 1234,
            term: 7,
            leader: 2,
            index: 111,
            stage: "receipt",
            us: 88,
            value: 12,
        })
        .unwrap();
        drop(tx);
        write_events(File::create(&path).unwrap(), rx).unwrap();
        let text = std::fs::read_to_string(path).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(
            text.lines()
                .nth(1)
                .unwrap()
                .starts_with("1234,7,2,111,receipt,88,12,")
        );
    }

    #[tokio::test]
    async fn sqlite_writer_wait_is_attributed_to_begin_for_each_proposal() {
        use crate::raft::{RaftBatchRequest, SqliteRaftStateMachine, TimestampedCommand};
        use openraft::storage::RaftStateMachine;
        use openraft::{CommittedLeaderId, Entry, EntryPayload};
        use std::sync::Arc;

        // Isolate the once-per-process sink from other tests in the same binary.
        const CHILD: &str = "KARYON_TEST_APPLY_TIMING";
        if std::env::var_os(CHILD).is_none() {
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("raft::timing::tests::sqlite_writer_wait_is_attributed_to_begin_for_each_proposal")
                .arg("--exact")
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                child.status.success()
                    && String::from_utf8_lossy(&child.stdout).contains("1 passed"),
                "{child:?}"
            );
            return;
        }

        let (tx, rx) = mpsc::sync_channel(32);
        assert!(SINK.set(Some(tx)).is_ok());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sqlite");
        let db = crate::StateEngine::open(&path, Arc::new(karyon_schema::SystemClock)).unwrap();
        let mut sm = SqliteRaftStateMachine::open(Arc::new(db), &dir.path().join("snap")).unwrap();
        let writer = rusqlite::Connection::open(path).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        static BUSY: OnceLock<SyncSender<()>> = OnceLock::new();
        let (notify, waiting) = mpsc::sync_channel(1);
        BUSY.set(notify).unwrap();
        sm.engine()
            .with_conn(|conn| {
                conn.busy_handler(Some(|n| {
                    if n == 0 {
                        let _ = BUSY.get().unwrap().try_send(());
                    }
                    std::thread::sleep(Duration::from_millis(5));
                    n < 1_000
                }))?;
                Ok(())
            })
            .unwrap();
        let unlock = std::thread::spawn(move || {
            waiting.recv_timeout(Duration::from_secs(5)).unwrap();
            std::thread::sleep(Duration::from_millis(20));
            writer.execute_batch("ROLLBACK").unwrap();
        });
        let id = |index| LogId::new(CommittedLeaderId::new(7, 2), index);
        let entries = [
            Entry {
                log_id: id(10),
                payload: EntryPayload::Blank,
            },
            Entry {
                log_id: id(11),
                payload: EntryPayload::Normal(RaftBatchRequest {
                    commands: vec![TimestampedCommand {
                        timestamp_ms: 1,
                        command: crate::ControlCommand::RegisterNode {
                            node_id: karyon_schema::NodeId::new("probe"),
                            instance_id: "example".into(),
                        },
                    }],
                }),
            },
        ];
        let output = sm.apply(entries).await.unwrap();
        unlock.join().unwrap();
        assert!(output[0].results.is_empty());
        assert!(output[1].results[0].is_ok());
        let rows: Vec<_> = rx.try_iter().collect();
        assert_eq!(rows.len(), 16);
        for index in 10..=11 {
            let events = rows
                .iter()
                .filter(|row| row.index == index && row.term == 7 && row.leader == 2)
                .map(|row| (row.stage, row))
                .collect::<std::collections::BTreeMap<_, _>>();
            let total = events["apply"];
            assert_eq!(total.value, index - 10);
            assert!(events["sql_begin"].us >= 20_000);
            let mut sum = 0;
            for stage in [
                "apply_queue",
                "apply_prepare",
                "sql_mutex",
                "sql_begin",
                "sql_body",
                "sql_commit",
                "sql_track",
            ] {
                let row = events[stage];
                assert_eq!(row.value, 1);
                assert!(row.end <= total.end);
                sum += row.us;
            }
            assert!(sum <= total.us);
        }
    }
}
