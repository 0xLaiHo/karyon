//! Bounded-backpressure live push SSE, WebSocket binary PTY (`TIOCSWINSZ`), and bidirectional
//! TCP `port-forward` over Data-Plane Yamux streams & Follower-to-Node peer mesh relay (Ticket 09).

use crate::ControlError;
use crate::metrics::{ActiveStreamGuard, ControlMetrics, StreamKind};
use crate::service::ControlService;
use crate::tunnel_hub::{read_framed_envelope_bounded, write_framed_envelope_bounded};
use axum::extract::ws::{Message as AxumWsMessage, WebSocket};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use futures::{SinkExt, Stream, StreamExt};
use karyon_schema::{
    CapsuleId, DataPlaneMessage, DataStreamKind, MAX_DATA_FRAME_BYTES, NodeId, TRACEPARENT_HEADER,
    WireEnvelope,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::convert::Infallible;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message as TungMessage;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

/// Default bounded per-subscriber SSE channel capacity (Ticket 09).
pub const DEFAULT_SSE_SUBSCRIBER_CAPACITY: usize = 256;

/// Default SSE keep-alive heartbeat interval (`15s`).
pub const DEFAULT_SSE_KEEPALIVE: Duration = Duration::from_secs(15);

/// Maximum queued archive chunks between the node and a local HTTP or CAS consumer.
pub const ARCHIVE_STREAM_CHANNEL_CAPACITY: usize = 16;

/// Size of an archive chunk produced by a node or queued for a local consumer.
pub const ARCHIVE_CHUNK_BYTES: usize = 64 * 1024;

/// Non-blocking bounded SSE feeder enforcing strict $O(\text{capacity})$ server memory per client.
///
/// When a slow consumer fails to drain events and the bounded `mpsc` channel fills, excess events
/// are dropped without allocating unbounded queues and replaced by a single explicit `evictionGap`
/// frame carrying `dropped_before_seq` as soon as buffer capacity frees up.
pub struct BoundedSseFeeder {
    tx: mpsc::Sender<SseEvent>,
    metrics: Arc<ControlMetrics>,
    dropped_before_seq: Option<u64>,
    dropped_count: u64,
}

impl BoundedSseFeeder {
    /// Creates a `(BoundedSseFeeder, SseStream)` pair with capacity `cap` (clamped `1..=1024`).
    pub fn channel(
        cap: usize,
        metrics: Arc<ControlMetrics>,
    ) -> (Self, BoundedSseReceiverStream) {
        let bounded = cap.clamp(1, 1024);
        let (tx, rx) = mpsc::channel(bounded);
        let guard = metrics.track_stream(StreamKind::Sse);
        (
            Self {
                tx,
                metrics,
                dropped_before_seq: None,
                dropped_count: 0,
            },
            BoundedSseReceiverStream {
                rx,
                _guard: guard,
            },
        )
    }

    /// Returns `false` if the downstream HTTP/SSE subscriber disconnected.
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    /// Attempts to enqueue one SSE event without blocking or growing server RAM.
    ///
    /// Returns `false` if the receiver disconnected; returns `true` whether enqueued or coalesced
    /// into a pending `evictionGap` marker.
    pub fn try_push_event(
        &mut self,
        seq: u64,
        event_name: impl Into<String>,
        data_json: String,
    ) -> bool {
        if self.tx.is_closed() {
            return false;
        }
        // Flush any pending evictionGap marker first if capacity freed up.
        if !self.flush_pending_gap() {
            // Still full -> advance high-water dropped sequence without allocating.
            self.dropped_before_seq = Some(self.dropped_before_seq.map_or(seq, |p| p.max(seq)));
            self.dropped_count = self.dropped_count.saturating_add(1);
            return !self.tx.is_closed();
        }

        let frame = SseEvent::default()
            .id(seq.to_string())
            .event(event_name.into())
            .data(data_json);
        match self.tx.try_send(frame) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.dropped_before_seq = Some(self.dropped_before_seq.map_or(seq, |p| p.max(seq)));
                self.dropped_count = self.dropped_count.saturating_add(1);
                true
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }

    /// Attempts to emit a pending `evictionGap` frame if a slot is available.
    /// Returns `true` when no pending gap remains.
    pub fn flush_pending_gap(&mut self) -> bool {
        let Some(dropped_seq) = self.dropped_before_seq else {
            return true;
        };
        let payload = serde_json::json!({
            "seq": dropped_seq,
            "payload": {
                "type": "evictionGap",
                "dropped_before_seq": dropped_seq,
                "dropped_count": self.dropped_count,
            }
        });
        let frame = SseEvent::default()
            .id(dropped_seq.to_string())
            .event("evictionGap")
            .data(payload.to_string());
        match self.tx.try_send(frame) {
            Ok(()) => {
                self.dropped_before_seq = None;
                self.dropped_count = 0;
                self.metrics
                    .sse_eviction_gaps_total
                    .fetch_add(1, Ordering::Relaxed);
                true
            }
            Err(mpsc::error::TrySendError::Full(_)) => false,
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }

    /// Awaits capacity to emit any remaining `evictionGap` marker before ending the stream.
    pub async fn finish(mut self) {
        if let Some(dropped_seq) = self.dropped_before_seq.take() {
            let payload = serde_json::json!({
                "seq": dropped_seq,
                "payload": {
                    "type": "evictionGap",
                    "dropped_before_seq": dropped_seq,
                    "dropped_count": self.dropped_count,
                }
            });
            let frame = SseEvent::default()
                .id(dropped_seq.to_string())
                .event("evictionGap")
                .data(payload.to_string());
            if self.tx.send(frame).await.is_ok() {
                self.metrics
                    .sse_eviction_gaps_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Stream returned to Axum `Sse::new(...)` holding the RAII `ActiveStreamGuard`.
pub struct BoundedSseReceiverStream {
    rx: mpsc::Receiver<SseEvent>,
    _guard: ActiveStreamGuard,
}

impl Stream for BoundedSseReceiverStream {
    type Item = Result<SseEvent, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(ev)) => Poll::Ready(Some(Ok(ev))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Wraps a `BoundedSseReceiverStream` with standard `15s` keep-alive comments.
pub fn into_keepalive_sse(
    stream: BoundedSseReceiverStream,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    Sse::new(stream)
        .keep_alive(
            KeepAlive::new()
                .interval(DEFAULT_SSE_KEEPALIVE)
                .text("keepalive"),
        )
        .into_response()
}

/// Boxed bidirectional Data-Plane stream (either a Yamux `StreamHandle` or an in-process duplex).
pub trait BoxableDataStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> BoxableDataStream for T {}
pub type BoxedDataStream = Box<dyn BoxableDataStream>;

/// Callback allowing single-host in-process `karyon up` to serve Data-Plane streams directly
/// without a loopback TCP Yamux socket.
pub type LocalDataStreamOpener = Arc<dyn Fn() -> BoxedDataStream + Send + Sync>;

#[derive(Clone, Debug)]
pub struct DataStreamOpenParams {
    pub capsule_id: CapsuleId,
    pub node_id: NodeId,
    pub stream_kind: DataStreamKind,
    pub target_port: Option<u16>,
    pub pty_command: Vec<String>,
    pub pty_cols: Option<u16>,
    pub pty_rows: Option<u16>,
    pub traceparent: Option<String>,
}

/// JSON control message accepted on WebSocket text frames for PTY sessions (`TIOCSWINSZ`).
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
enum PtyControlFrame {
    Resize { cols: u16, rows: u16 },
    Stdin { data: String },
}

static STREAM_SEQ: AtomicU64 = AtomicU64::new(1);

/// Opens a local Data-Plane stream to `node_id` (preferring an attached Yamux `DataPlaneHandle`,
/// falling back to the in-process `LocalDataStreamOpener` in `karyon up`).
pub async fn open_local_node_data_stream(
    service: &ControlService,
    params: &DataStreamOpenParams,
) -> Result<BoxedDataStream, ControlError> {
    if service.engine().node_storage_lost(&params.node_id)? {
        return Err(ControlError::InvalidState("execution disk permanently lost".into()));
    }
    let mut stream: BoxedDataStream = if let Some(dp) = service.data_plane(&params.node_id) {
        let yamux = dp.open_stream().await?;
        Box::new(yamux)
    } else if let Some(opener) = service.local_data_plane_opener() {
        opener()
    } else {
        return Err(ControlError::NodeUnavailable(format!(
            "no active Data-Plane tunnel for node '{}'",
            params.node_id.0
        )));
    };

    let stream_id = format!(
        "ds_{}_{}",
        params.capsule_id.0,
        STREAM_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let header = DataPlaneMessage::StreamHeader {
        stream_id,
        stream_kind: params.stream_kind,
        capsule_id: Some(params.capsule_id.clone()),
        total_bytes: None,
        target_port: params.target_port,
        pty_command: params.pty_command.clone(),
        pty_cols: params.pty_cols,
        pty_rows: params.pty_rows,
        traceparent: params.traceparent.clone(),
    };
    write_framed_envelope_bounded(&mut stream, &header, MAX_DATA_FRAME_BYTES)
        .await
        .map_err(|e| ControlError::Transport(format!("send DataPlane StreamHeader: {e}")))?;
    Ok(stream)
}

/// Resolves whether `node_id` is hosted locally on this Server or on a peer Server replica
/// (enabling Follower -> Hosting-Server WebSocket relay for PTY & port-forward).
pub enum DataStreamRoute {
    Local,
    PeerServer { mesh_base_url: String },
}

pub fn resolve_data_stream_route(
    service: &ControlService,
    node_id: &NodeId,
) -> Result<DataStreamRoute, ControlError> {
    if service.engine().node_storage_lost(node_id)? {
        return Err(ControlError::InvalidState("execution disk permanently lost".into()));
    }
    if service.data_plane(node_id).is_some() || service.local_data_plane_opener().is_some() {
        return Ok(DataStreamRoute::Local);
    }
    if let Some(gw) = service.engine().get_node_gateway(node_id)? {
        let local_id = service.raft().map(|r| r.node_id());
        if Some(gw.hosting_server_id) != local_id && !gw.server_mesh_addr.is_empty() {
            return Ok(DataStreamRoute::PeerServer {
                mesh_base_url: gw.server_mesh_addr,
            });
        }
    }
    Err(ControlError::NodeUnavailable(format!(
        "node '{}' has no local or peer Data-Plane route",
        node_id.0
    )))
}

pub async fn resolve_data_stream_route_consistent(
    service: &ControlService,
    node_id: &NodeId,
) -> Result<DataStreamRoute, ControlError> {
    let route = resolve_data_stream_route(service, node_id);
    if matches!(route, Err(ControlError::NodeUnavailable(_)))
        && let Some(raft) = service.raft()
    {
        raft.sync_linearizable_read().await?;
        return resolve_data_stream_route(service, node_id);
    }
    route
}

/// A bounded archive body. Dropping it wakes the reader and releases the node stream.
pub struct DataPlaneArchiveStream {
    rx: mpsc::Receiver<Result<bytes::Bytes, io::Error>>,
    _cancel: oneshot::Sender<()>,
}

impl Stream for DataPlaneArchiveStream {
    type Item = Result<bytes::Bytes, io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

pub async fn open_local_export_archive_stream(
    service: &ControlService,
    capsule_id: CapsuleId,
    node_id: NodeId,
    traceparent: Option<String>,
) -> Result<DataPlaneArchiveStream, ControlError> {
    let stream = open_local_node_data_stream(
        service,
        &DataStreamOpenParams {
            capsule_id,
            node_id,
            stream_kind: DataStreamKind::ExportArchive,
            target_port: None,
            pty_command: Vec::new(),
            pty_cols: None,
            pty_rows: None,
            traceparent,
        },
    )
    .await?;
    read_archive_stream(stream).await
}

async fn read_raw_envelope_into<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    raw: &mut Vec<u8>,
) -> Result<bool, ControlError> {
    let len = match reader.read_u32().await {
        Ok(len) => len as usize,
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
        Err(err) => return Err(err.into()),
    };
    if len > max_bytes {
        return Err(ControlError::Transport(format!(
            "wire frame too large: {len} bytes (max {max_bytes})"
        )));
    }
    raw.resize(len, 0);
    reader.read_exact(raw).await?;
    Ok(true)
}

const ARCHIVE_MISMATCH: &str = "archive export checksum or byte count mismatch";
const ARCHIVE_TOO_LARGE: &str = "archive export exceeds the artifact limit";
const ARCHIVE_READ_BUFFER_BYTES: usize = 256 * 1024;

// Named MessagePack v1 envelope through the Chunk's data key, before its array header.
const CANONICAL_CHUNK_PREFIX: &[u8] =
    b"\x82\xb0protocol_version\x01\xa7payload\x82\xa4kind\xa5chunk\xa4data";

fn try_decode_canonical_chunk(raw: &[u8]) -> Option<Vec<u8>> {
    let rest = raw.strip_prefix(CANONICAL_CHUNK_PREFIX)?;
    let (elem_count, body) = match rest {
        [marker @ 0x90..=0x9f, body @ ..] => (usize::from(marker & 0x0f), body),
        [0xdc, a, b, body @ ..] => (usize::from(u16::from_be_bytes([*a, *b])), body),
        [0xdd, a, b, c, d, body @ ..] => (
            usize::try_from(u32::from_be_bytes([*a, *b, *c, *d])).ok()?,
            body,
        ),
        _ => return None,
    };
    let body_len = body.len();
    if elem_count > crate::MAX_SNAPSHOT_UPLOAD_BYTES
        || elem_count > body_len
        || body_len > elem_count.saturating_mul(2)
    {
        return None;
    }

    let mut out = vec![0u8; elem_count];
    let mut out_idx = 0;
    let mut i = 0;
    while out_idx < elem_count && i + 1 < body_len {
        let b0 = body[i];
        let b1 = body[i + 1];
        if b0 >= 0x80 && b0 != 0xcc {
            return None;
        }
        let is_ext = usize::from(b0 == 0xcc);
        out[out_idx] = if b0 == 0xcc { b1 } else { b0 };
        out_idx += 1;
        i += 1 + is_ext;
    }
    if out_idx < elem_count {
        if out_idx + 1 != elem_count || i + 1 != body_len || body[i] >= 0x80 {
            return None;
        }
        out[out_idx] = body[i];
        i += 1;
    }
    (i == body_len).then_some(out)
}

fn decode_archive_frame(raw: &[u8]) -> Result<DataPlaneMessage, ControlError> {
    if let Some(data) = try_decode_canonical_chunk(raw) {
        return Ok(DataPlaneMessage::Chunk { data });
    }
    WireEnvelope::<DataPlaneMessage>::decode_named(raw)
        .map(|env| env.payload)
        .map_err(|err| ControlError::Transport(err.to_string()))
}

enum ArchiveStart {
    Chunk(bytes::Bytes, Sha256),
    Empty,
    Skip,
}

fn decode_archive_start(raw: &[u8]) -> Result<ArchiveStart, ControlError> {
    match decode_archive_frame(raw)? {
        DataPlaneMessage::Chunk { data } => {
            if data.len() > crate::MAX_SNAPSHOT_UPLOAD_BYTES {
                return Err(ControlError::NodeExecutionFailed(ARCHIVE_TOO_LARGE.into()));
            }
            let mut hasher = Sha256::new();
            hasher.update(&data);
            Ok(ArchiveStart::Chunk(data.into(), hasher))
        }
        DataPlaneMessage::Error { message } => Err(if message.contains("not found") {
            ControlError::NotFound(message)
        } else if message.contains("admission") || message.contains("released") {
            ControlError::Conflict(message)
        } else {
            ControlError::NodeExecutionFailed(message)
        }),
        DataPlaneMessage::Eof {
            sha256,
            total_bytes,
        } => {
            let empty_hash = hex::encode(Sha256::digest([]));
            if total_bytes != 0
                || !sha256
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(&empty_hash))
            {
                return Err(ControlError::NodeExecutionFailed(ARCHIVE_MISMATCH.into()));
            }
            Ok(ArchiveStart::Empty)
        }
        _ => Ok(ArchiveStart::Skip),
    }
}

async fn read_archive_stream(
    stream: BoxedDataStream,
) -> Result<DataPlaneArchiveStream, ControlError> {
    let mut stream = tokio::io::BufReader::with_capacity(ARCHIVE_READ_BUFFER_BYTES, stream);
    let (tx, rx) = mpsc::channel(ARCHIVE_STREAM_CHANNEL_CAPACITY);
    let (cancel, cancelled) = oneshot::channel();
    let body = DataPlaneArchiveStream {
        rx,
        _cancel: cancel,
    };
    // Resolve admission before HTTP commits and before queueing frames for the decoder.
    let (mut pending, mut hasher) = loop {
        let mut raw = Vec::new();
        if !read_raw_envelope_into(&mut stream, MAX_DATA_FRAME_BYTES, &mut raw).await? {
            return Err(ControlError::Transport(
                "archive stream closed before EOF".into(),
            ));
        }
        match tokio::task::spawn_blocking(move || decode_archive_start(&raw))
            .await
            .map_err(|err| ControlError::Transport(format!("archive decoder failed: {err}")))??
        {
            ArchiveStart::Chunk(data, hasher) => break (data, hasher),
            ArchiveStart::Empty => return Ok(body),
            ArchiveStart::Skip => continue,
        }
    };
    let mut total_bytes = pending.len() as u64;
    let first = pending.split_to(pending.len().min(ARCHIVE_CHUNK_BYTES));
    tx.send(Ok(first))
        .await
        .map_err(|_| ControlError::Transport("archive stream closed".into()))?;
    let (raw_tx, mut raw_rx) = mpsc::channel(4);
    let (recycle_tx, mut recycle_rx) = mpsc::channel::<Vec<u8>>(6);
    tokio::spawn(async move {
        let read_frames = async {
            loop {
                // Reserve before reading so a full queue never holds an extra frame.
                let Ok(slot) = raw_tx.reserve().await else {
                    return;
                };
                let mut raw = recycle_rx.try_recv().unwrap_or_default();
                let result = read_raw_envelope_into(&mut stream, MAX_DATA_FRAME_BYTES, &mut raw)
                    .await
                    .map(|read| read.then_some(raw))
                    .map_err(io::Error::other);
                let done = !matches!(result, Ok(Some(_)));
                slot.send(result);
                if done {
                    return;
                }
            }
        };
        tokio::select! {
            biased;
            _ = cancelled => {}
            () = raw_tx.closed() => {}
            () = read_frames => {}
        }
    });

    tokio::task::spawn_blocking(move || {
        let error = loop {
            // A peer can use larger data frames than the current node. Split those
            // before queueing so backpressure still applies every 64 KiB.
            while !pending.is_empty() {
                let part = pending.split_to(pending.len().min(ARCHIVE_CHUNK_BYTES));
                if tx.blocking_send(Ok(part)).is_err() {
                    return;
                }
            }
            if tx.is_closed() {
                return;
            }
            let raw = match raw_rx.blocking_recv() {
                Some(Ok(Some(raw))) => raw,
                Some(Err(err)) => break err,
                Some(Ok(None)) | None => {
                    break io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "archive stream truncated before EOF",
                    );
                }
            };
            let message = decode_archive_frame(&raw);
            if raw.capacity() <= ARCHIVE_READ_BUFFER_BYTES {
                let _ = recycle_tx.try_send(raw);
            }
            match message {
                Ok(DataPlaneMessage::Chunk { data }) => {
                    if data.len() as u64 > crate::MAX_SNAPSHOT_UPLOAD_BYTES as u64 - total_bytes {
                        break io::Error::other(ARCHIVE_TOO_LARGE);
                    }
                    total_bytes += data.len() as u64;
                    hasher.update(&data);
                    pending = bytes::Bytes::from(data);
                }
                Ok(DataPlaneMessage::Eof {
                    sha256,
                    total_bytes: expected,
                }) => {
                    if expected == total_bytes
                        && sha256
                            .as_deref()
                            .is_none_or(|s| s.eq_ignore_ascii_case(&hex::encode(hasher.finalize())))
                    {
                        return;
                    }
                    break io::Error::other(ARCHIVE_MISMATCH);
                }
                Ok(DataPlaneMessage::Error { message }) => break io::Error::other(message),
                Ok(_) => continue,
                Err(err) => break io::Error::other(err),
            }
        };
        drop(raw_rx);
        let _ = tx.blocking_send(Err(error));
    });
    Ok(body)
}

/// Bridges an upgraded Axum WebSocket directly onto a Data-Plane stream speaking `DataPlaneMessage`
/// frames (supports both binary PTY with `TIOCSWINSZ` resize and binary TCP `port-forward`).
pub async fn bridge_ws_to_data_stream(
    ws: WebSocket,
    mut stream: BoxedDataStream,
    metrics: Arc<ControlMetrics>,
    kind: StreamKind,
) {
    let _guard = metrics.track_stream(kind);
    let (mut ws_tx, mut ws_rx) = ws.split();
    let (mut rd, mut wr) = tokio::io::split(&mut stream);

    let to_node = async {
        let mut total_bytes = 0u64;
        while let Some(msg_res) = ws_rx.next().await {
            let Ok(msg) = msg_res else {
                break;
            };
            let frame = match msg {
                AxumWsMessage::Binary(b) => {
                    total_bytes = total_bytes.saturating_add(b.len() as u64);
                    DataPlaneMessage::Chunk { data: b.to_vec() }
                }
                AxumWsMessage::Text(txt) => {
                    if let Ok(ctrl) = serde_json::from_str::<PtyControlFrame>(txt.as_str()) {
                        match ctrl {
                            PtyControlFrame::Resize { cols, rows } => {
                                DataPlaneMessage::PtyResize { cols, rows }
                            }
                            PtyControlFrame::Stdin { data } => {
                                let bytes = data.into_bytes();
                                total_bytes = total_bytes.saturating_add(bytes.len() as u64);
                                DataPlaneMessage::Chunk { data: bytes }
                            }
                        }
                    } else {
                        let bytes = txt.as_bytes().to_vec();
                        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
                        DataPlaneMessage::Chunk { data: bytes }
                    }
                }
                AxumWsMessage::Close(_) => break,
                AxumWsMessage::Ping(_) | AxumWsMessage::Pong(_) => continue,
            };
            if write_framed_envelope_bounded(&mut wr, &frame, MAX_DATA_FRAME_BYTES)
                .await
                .is_err()
            {
                break;
            }
        }
        let _ = write_framed_envelope_bounded(
            &mut wr,
            &DataPlaneMessage::Eof {
                sha256: None,
                total_bytes,
            },
            MAX_DATA_FRAME_BYTES,
        )
        .await;
    };

    let from_node = async {
        while let Ok(Some(msg)) =
            read_framed_envelope_bounded::<_, DataPlaneMessage>(&mut rd, MAX_DATA_FRAME_BYTES)
                .await
        {
            match msg {
                DataPlaneMessage::Chunk { data } => {
                    if ws_tx
                        .send(AxumWsMessage::Binary(data.into()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                DataPlaneMessage::Error { message } => {
                    let _ = ws_tx
                        .send(AxumWsMessage::Text(
                            serde_json::json!({ "type": "error", "message": message })
                                .to_string()
                                .into(),
                        ))
                        .await;
                    break;
                }
                DataPlaneMessage::Eof { .. } => {
                    let _ = ws_tx.send(AxumWsMessage::Close(None)).await;
                    break;
                }
                DataPlaneMessage::StreamHeader { .. } | DataPlaneMessage::PtyResize { .. } => {}
            }
        }
    };

    tokio::select! {
        _ = to_node => {},
        _ = from_node => {},
    }
}

/// Transparently relays a client WebSocket session from a Follower `karyon server` to the peer
/// `karyon server` currently terminating the target `NodeId`'s Data-Plane Yamux tunnel!
#[allow(clippy::too_many_arguments)]
pub async fn relay_ws_to_peer_server(
    ws: WebSocket,
    peer_http_base: &str,
    internal_path_and_query: &str,
    peer_token: Option<&str>,
    traceparent: Option<&str>,
    tls_connector: Option<tokio_tungstenite::Connector>,
    metrics: Arc<ControlMetrics>,
    kind: StreamKind,
) {
    let _guard = metrics.track_stream(kind);
    // Use the same URL parser as the transport policy, including its scheme normalization.
    let parsed = reqwest::Url::parse(peer_http_base).ok();
    let base = parsed
        .as_ref()
        .map_or(peer_http_base, reqwest::Url::as_str)
        .trim_end_matches('/');
    let ws_base = if let Some(rest) = base.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = base.strip_prefix("http://") {
        format!("ws://{rest}")
    } else if base.starts_with("wss://") || base.starts_with("ws://") {
        base.to_owned()
    } else {
        format!("ws://{base}")
    };
    let target_url = format!("{ws_base}{internal_path_and_query}");

    let Ok(mut req) = target_url.as_str().into_client_request() else {
        let mut s = ws;
        let _ = s
            .send(AxumWsMessage::Text(
                serde_json::json!({ "type": "error", "message": "invalid peer WebSocket URL" })
                    .to_string()
                    .into(),
            ))
            .await;
        return;
    };
    if let Some(tok) = peer_token
        && let Ok(hv) = format!("Bearer {tok}").parse()
    {
        req.headers_mut().insert("Authorization", hv);
    }
    if let Some(tp) = traceparent
        && let Ok(hv) = tp.parse()
    {
        req.headers_mut().insert(TRACEPARENT_HEADER, hv);
    }

    let secure = target_url.starts_with("wss://");
    let connection = if secure && tls_connector.is_none() {
        Err(ControlError::Tls(
            "internal peer cluster CA not configured".into(),
        ))
    } else {
        let connector = if secure { tls_connector } else { None };
        tokio_tungstenite::connect_async_tls_with_config(req, None, true, connector)
            .await
            .map_err(|e| ControlError::Transport(e.to_string()))
    };
    let (peer_ws, _) = match connection {
        Ok(pair) => pair,
        Err(err) => {
            tracing::warn!(%target_url, error = %err, "failed connecting to hosting server peer WebSocket");
            let mut s = ws;
            let _ = s
                .send(AxumWsMessage::Text(
                    serde_json::json!({ "type": "error", "message": "failed connecting to hosting server peer WebSocket" })
                        .to_string()
                        .into(),
                ))
                .await;
            return;
        }
    };

    let (mut c_tx, mut c_rx) = ws.split();
    let (mut p_tx, mut p_rx) = peer_ws.split();

    let c_to_p = async {
        while let Some(Ok(msg)) = c_rx.next().await {
            let mapped = match msg {
                AxumWsMessage::Binary(b) => TungMessage::Binary(b),
                AxumWsMessage::Text(t) => TungMessage::Text(t.as_str().into()),
                AxumWsMessage::Ping(p) => TungMessage::Ping(p),
                AxumWsMessage::Pong(p) => TungMessage::Pong(p),
                AxumWsMessage::Close(_) => {
                    let _ = p_tx.send(TungMessage::Close(None)).await;
                    break;
                }
            };
            if p_tx.send(mapped).await.is_err() {
                break;
            }
        }
    };

    let p_to_c = async {
        while let Some(Ok(msg)) = p_rx.next().await {
            let mapped = match msg {
                TungMessage::Binary(b) => AxumWsMessage::Binary(b),
                TungMessage::Text(t) => AxumWsMessage::Text(t.as_str().into()),
                TungMessage::Ping(p) => AxumWsMessage::Ping(p),
                TungMessage::Pong(p) => AxumWsMessage::Pong(p),
                TungMessage::Close(_) => {
                    let _ = c_tx.send(AxumWsMessage::Close(None)).await;
                    break;
                }
                TungMessage::Frame(_) => continue,
            };
            if c_tx.send(mapped).await.is_err() {
                break;
            }
        }
    };

    tokio::select! {
        _ = c_to_p => {},
        _ = p_to_c => {},
    }
}

#[cfg(test)]
mod archive_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
    use tokio::time::timeout;

    async fn send(peer: &mut DuplexStream, message: DataPlaneMessage) {
        write_framed_envelope_bounded(peer, &message, MAX_DATA_FRAME_BYTES)
            .await
            .unwrap();
    }

    fn eof(sha256: Option<String>, total_bytes: u64) -> DataPlaneMessage {
        DataPlaneMessage::Eof {
            sha256,
            total_bytes,
        }
    }

    #[test]
    fn canonical_chunk_fast_path_decodes_named_envelopes() {
        for len in [0, 1, 15, 16, 256, 65_535, 65_536] {
            let data: Vec<_> = (0..=u8::MAX).cycle().take(len).collect();
            let chunk = DataPlaneMessage::Chunk { data: data.clone() };
            let raw = WireEnvelope::v1(&chunk).encode_named().unwrap();
            assert_eq!(try_decode_canonical_chunk(&raw), Some(data), "len {len}");
            assert_eq!(decode_archive_frame(&raw).unwrap(), chunk);
        }
    }

    #[test]
    fn canonical_chunk_decodes_single_and_alternating_byte_widths() {
        for data in [
            &[0x7f][..],
            &[0x80],
            &[0x00, 0x80, 0x7f, 0xcc, 0x00, 0xff],
            &[0xff, 0x00, 0xcc, 0x7f, 0x80, 0x00],
        ] {
            let chunk = DataPlaneMessage::Chunk {
                data: data.to_vec(),
            };
            let raw = WireEnvelope::v1(chunk).encode_named().unwrap();
            assert_eq!(try_decode_canonical_chunk(&raw).as_deref(), Some(data));
        }
    }

    fn assert_archive_fallback(raw: &[u8]) {
        assert!(try_decode_canonical_chunk(raw).is_none());
        let expected = WireEnvelope::<DataPlaneMessage>::decode_named(raw)
            .map(|env| env.payload)
            .map_err(|err| ControlError::Transport(err.to_string()));
        assert_eq!(decode_archive_frame(raw), expected);
    }

    #[test]
    fn archive_fallback_preserves_message_and_version_semantics() {
        for message in [
            eof(Some("digest".into()), 123),
            DataPlaneMessage::Error {
                message: "packing failed".into(),
            },
        ] {
            assert_archive_fallback(&WireEnvelope::v1(message).encode_named().unwrap());
        }
        let wrong_version = WireEnvelope {
            protocol_version: 2,
            payload: DataPlaneMessage::Chunk { data: vec![1] },
        };
        assert_archive_fallback(&wrong_version.encode_named().unwrap());

        // Reverse the envelope fields, then the payload fields.
        assert_archive_fallback(
            b"\x82\xa7payload\x82\xa4kind\xa5chunk\xa4data\x91\x01\xb0protocol_version\x01",
        );
        assert_archive_fallback(
            b"\x82\xb0protocol_version\x01\xa7payload\x82\xa4data\x91\x01\xa4kind\xa5chunk",
        );
    }

    #[test]
    fn archive_fallback_preserves_invalid_and_alternate_array_semantics() {
        for suffix in [
            &b""[..],
            b"\xdc\x00",             // truncated array16 length
            b"\xdd\x00\x00\x00",     // truncated array32 length
            b"\xdd\xff\xff\xff\xff", // impossible element count
            b"\x92\x01",             // missing element
            b"\x91\xcc",             // missing uint8 value
            b"\x92\xcc\xff\xcc",     // truncated uint8 after a complete uint8
            b"\x91\xc0",             // nil element
            b"\x91\xcd\x00\x80",     // valid uint16 representation of 128
            b"\x90\x00",             // trailing byte
            b"\x91\x7f\x00",         // trailing byte after a complete fixint
        ] {
            assert_archive_fallback(&[CANONICAL_CHUNK_PREFIX, suffix].concat());
        }
    }

    async fn open_first_chunk() -> (DataPlaneArchiveStream, DuplexStream) {
        let (mut peer, reader) = duplex(1024);
        send(&mut peer, DataPlaneMessage::Chunk { data: vec![1] }).await;
        let mut body = read_archive_stream(Box::new(reader)).await.unwrap();
        assert_eq!(body.next().await.unwrap().unwrap().as_ref(), &[1]);
        (body, peer)
    }

    #[tokio::test]
    async fn archive_admission_handles_node_errors_and_empty_eof() {
        let (mut peer, reader) = duplex(1024);
        send(
            &mut peer,
            DataPlaneMessage::Error {
                message: "capsule released".into(),
            },
        )
        .await;
        assert!(matches!(
            read_archive_stream(Box::new(reader)).await,
            Err(ControlError::Conflict(_))
        ));

        for digest in [None, Some(hex::encode(Sha256::digest([])))] {
            let (mut peer, reader) = duplex(1024);
            send(&mut peer, eof(digest.clone(), 0)).await;
            let result = read_archive_stream(Box::new(reader)).await;
            if digest.is_some() {
                assert!(
                    timeout(Duration::from_secs(2), result.unwrap().next())
                        .await
                        .unwrap()
                        .is_none()
                );
            } else {
                assert!(matches!(result, Err(ControlError::NodeExecutionFailed(_))));
            }
        }
    }

    #[tokio::test]
    async fn archive_verifies_eof_and_finishes_while_peer_is_still_open() {
        let digest = hex::encode_upper(Sha256::digest([1]));
        for (end, valid) in [
            (eof(Some(digest.clone()), 1), true),
            (eof(None, 1), true),
            (eof(Some(digest), 2), false),
            (eof(Some("incorrect".into()), 1), false),
        ] {
            let (mut body, mut peer) = open_first_chunk().await;
            send(&mut peer, end).await;
            let item = timeout(Duration::from_secs(2), body.next()).await.unwrap();
            if valid {
                assert!(item.is_none());
            } else {
                assert!(
                    item.unwrap()
                        .unwrap_err()
                        .to_string()
                        .contains("checksum or byte count mismatch")
                );
            }
        }
    }

    #[tokio::test]
    async fn archive_distinguishes_partial_prefix_from_incomplete_payload() {
        for (suffix, truncated_prefix) in [(&[0, 0][..], true), (&[0, 0, 0, 2, 1][..], false)] {
            let (mut body, mut peer) = open_first_chunk().await;
            peer.write_all(suffix).await.unwrap();
            peer.shutdown().await.unwrap();
            let err = body.next().await.unwrap().unwrap_err();
            if truncated_prefix {
                assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
                assert_eq!(err.to_string(), "archive stream truncated before EOF");
            } else {
                assert!(err.to_string().contains("I/O error"));
            }
            assert!(body.next().await.is_none());
        }
    }

    #[tokio::test]
    async fn archive_reports_node_error_after_delivering_queued_data() {
        let (mut body, mut peer) = open_first_chunk().await;
        send(&mut peer, DataPlaneMessage::Chunk { data: vec![2] }).await;
        send(
            &mut peer,
            DataPlaneMessage::Error {
                message: "packing failed".into(),
            },
        )
        .await;
        assert_eq!(body.next().await.unwrap().unwrap().as_ref(), &[2]);
        assert_eq!(
            body.next().await.unwrap().unwrap_err().to_string(),
            "packing failed"
        );
        assert!(body.next().await.is_none());
    }

    #[tokio::test]
    async fn dropping_archive_body_closes_an_idle_peer() {
        let (body, mut peer) = open_first_chunk().await;
        drop(body);
        let mut byte = [0u8; 1];
        assert_eq!(
            timeout(Duration::from_secs(2), peer.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }
}
