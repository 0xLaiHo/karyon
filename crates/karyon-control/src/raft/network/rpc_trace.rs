//! Timings are local to one end of a forwarded RPC. The ID is never a Raft log field.
use crate::raft::timing::{self, TraceRow};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::SyncSender;
use std::time::Instant;
use tokio::net::TcpStream;
use uuid::Uuid;

static SINK: OnceLock<Option<SyncSender<Row>>> = OnceLock::new();
static LOST: AtomicU64 = AtomicU64::new(0);

pub(super) fn connection() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

#[derive(Default)]
struct Tcp {
    valid: bool,
    rtt: u32,
    retrans: u32,
}

#[cfg(target_os = "linux")]
fn sample(fd: &impl AsRawFd) -> Tcp {
    let mut info = std::mem::MaybeUninit::<libc::tcp_info>::zeroed();
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    // The kernel writes at most len bytes to the zeroed structure. The caller
    // keeps the socket alive for the duration of this synchronous call.
    let result = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            info.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if result != 0 || (len as usize) < std::mem::offset_of!(libc::tcp_info, tcpi_total_retrans) + 4
    {
        return Tcp::default();
    }
    // All fields are integer values, initialized above even on older kernels.
    let info = unsafe { info.assume_init() };
    Tcp {
        valid: true,
        rtt: info.tcpi_rtt,
        retrans: info.tcpi_total_retrans,
    }
}

#[cfg(not(target_os = "linux"))]
fn sample(_: &impl AsRawFd) -> Tcp {
    Tcp::default()
}

#[derive(Default)]
struct Row {
    id: Uuid,
    side: &'static str,
    connection: u64,
    reused: bool,
    peer: u64,
    index: u64,
    start_us: u64,
    acquired: u64,
    ready: u64,
    sent: u64,
    elapsed: u64,
    before: Tcp,
    after: Tcp,
    result: &'static str,
}

impl TraceRow for Row {
    const PREFIX: &'static str = "forward";
    const LIMIT: usize = 4_000_000;
    const HEADER: &'static str = "rpc_id,side,conn_id,reused,peer,idx,start_us,acquired_us,ready_us,sent_us,elapsed_us,tcp_ok,rtt_before_us,rtt_after_us,retrans_before,retrans_after,result,lost";
    fn write(self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
            self.id.simple(),
            self.side,
            self.connection,
            u8::from(self.reused),
            self.peer,
            self.index,
            self.start_us,
            self.acquired,
            self.ready,
            self.sent,
            self.elapsed,
            u8::from(self.before.valid && self.after.valid),
            self.before.rtt,
            self.after.rtt,
            self.before.retrans,
            self.after.retrans,
            self.result,
            LOST.load(Ordering::Relaxed)
        )
    }
}

pub(super) struct Span {
    start: Instant,
    row: Row,
    sink: &'static SyncSender<Row>,
}

impl Span {
    pub(super) fn start(id: Uuid, side: &'static str, peer: u64) -> Option<Self> {
        let sink = SINK
            .get_or_init(|| {
                let dir = std::env::var_os("KARYON_RAFT_TRACE_DIR")?;
                timing::start(Path::new(&dir))
                    .inspect_err(|err| tracing::warn!(%err,"cannot start forward trace"))
                    .ok()
            })
            .as_ref()?;
        Some(Self {
            start: Instant::now(),
            row: Row {
                id,
                side,
                peer,
                start_us: timing::micros(),
                result: "incomplete",
                ..Row::default()
            },
            sink,
        })
    }
    pub(super) fn acquired(&mut self, conn: u64, reused: bool, tcp: &TcpStream) {
        self.row.acquired = self.elapsed();
        self.row.connection = conn;
        self.row.reused = reused;
        self.row.before = sample(tcp);
    }
    fn elapsed(&self) -> u64 {
        self.start.elapsed().as_micros() as u64
    }
    pub(super) fn ready(&mut self) {
        self.row.ready = self.elapsed()
    }
    pub(super) fn sent(&mut self) {
        self.row.sent = self.elapsed()
    }
    pub(super) fn finish(&mut self, tcp: &TcpStream, index: u64, outcome: &'static str) {
        self.row.after = sample(tcp);
        self.row.index = index;
        self.row.result = outcome;
    }
}

impl Drop for Span {
    fn drop(&mut self) {
        self.row.elapsed = self.elapsed();
        if self.sink.try_send(std::mem::take(&mut self.row)).is_err() {
            LOST.fetch_add(1, Ordering::Relaxed);
        }
    }
}
