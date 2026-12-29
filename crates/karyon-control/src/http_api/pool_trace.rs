//! A request ID stays on the receiving node. The committed log index joins
//! local and forwarded requests to their proposal without changing the log.
use super::HttpAppState;
use crate::raft::timing::{self, GatewayTrace, TraceRow, micros};
use axum::extract::{Request, State};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::Response;
use axum::routing::MethodRouter;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex, OnceLock};

static LOST: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Default)]
pub(super) struct RequestTrace(Arc<Stages>);

#[derive(Default)]
struct Stages {
    queued_us: OnceLock<u64>,
    proposal: Mutex<Option<Arc<GatewayTrace>>>,
}

impl RequestTrace {
    pub(super) fn queued(&self) {
        let _ = self.0.queued_us.set(micros());
    }

    pub(super) fn submit<'a>(traces: impl Iterator<Item = &'a Self>) -> Option<Arc<GatewayTrace>> {
        let mut group = None;
        for trace in traces {
            let timing = group.get_or_insert_with(|| Arc::new(GatewayTrace::start()));
            // A rolled-back group may be resubmitted individually. Only the
            // final attempt can identify the log entry for the returned pool.
            *trace.0.proposal.lock().unwrap_or_else(|e| e.into_inner()) = Some(timing.clone());
        }
        group
    }
}

struct Row {
    id: u64,
    entry_us: u64,
    queued_us: u64,
    submit_us: u64,
    receipt_us: u64,
    applied_us: u64,
    ready_us: u64,
    leader: u64,
    index: u64,
    rpc_id: uuid::Uuid,
    status: u16,
}

impl TraceRow for Row {
    const PREFIX: &'static str = "request";
    const LIMIT: usize = 2_000_000;
    const HEADER: &'static str = "id,entry_us,queued_us,submit_us,receipt_us,applied_us,ready_us,leader,index,status,rpc_id,lost";

    fn write(self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{:016x},{},{},{},{},{},{},{},{},{},{},{}",
            self.id,
            self.entry_us,
            self.queued_us,
            self.submit_us,
            self.receipt_us,
            self.applied_us,
            self.ready_us,
            self.leader,
            self.index,
            self.status,
            self.rpc_id.simple(),
            LOST.load(Ordering::Relaxed)
        )
    }
}

pub(super) fn route(handler: MethodRouter<HttpAppState>) -> MethodRouter<HttpAppState> {
    static SINK: OnceLock<Option<SyncSender<Row>>> = OnceLock::new();
    let sink = SINK.get_or_init(|| {
        let dir = std::env::var_os("KARYON_RAFT_TRACE_DIR")?;
        timing::start(Path::new(&dir))
            .inspect_err(|err| tracing::warn!(%err, "cannot start request trace"))
            .ok()
    });
    match sink {
        Some(tx) => handler.layer(from_fn_with_state(tx.clone(), capture)),
        None => handler,
    }
}

async fn capture(State(tx): State<SyncSender<Row>>, mut req: Request, next: Next) -> Response {
    let mut ids = req.headers().get_all("x-karyon-trace-id").iter();
    let Some(id) = ids
        .next()
        .filter(|h| {
            ids.next().is_none() && h.len() == 16 && h.as_bytes().iter().all(u8::is_ascii_hexdigit)
        })
        .and_then(|h| u64::from_str_radix(h.to_str().ok()?, 16).ok())
    else {
        return next.run(req).await;
    };
    let entry_us = micros();
    let trace = RequestTrace::default();
    req.extensions_mut().insert(trace.clone());
    let response = next.run(req).await;
    let proposal = trace.0.proposal.lock().unwrap_or_else(|e| e.into_inner());
    let (receipt_us, leader, index) = proposal
        .as_ref()
        .and_then(|p| p.receipt.get().copied())
        .unwrap_or_default();
    let row = Row {
        id,
        entry_us,
        queued_us: trace.0.queued_us.get().copied().unwrap_or_default(),
        submit_us: proposal.as_ref().map_or(0, |p| p.submit_us),
        receipt_us,
        applied_us: proposal
            .as_ref()
            .and_then(|p| p.applied_us.get().copied())
            .unwrap_or_default(),
        ready_us: micros(),
        leader,
        index,
        rpc_id: proposal
            .as_ref()
            .and_then(|p| p.rpc_id.get().copied())
            .unwrap_or_default(),
        status: response.status().as_u16(),
    };
    if tx.try_send(row).is_err() {
        LOST.fetch_add(1, Ordering::Relaxed);
    }
    response
}
