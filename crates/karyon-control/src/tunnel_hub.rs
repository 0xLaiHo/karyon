use crate::ControlError;
use karyon_schema::{
    ControlToNodeFrame, DualPlaneHandshake, MAX_CONTROL_FRAME_BYTES, MAX_DATA_FRAME_BYTES, NodeId,
    NodeToControlFrame, TunnelPlane, WireEnvelope,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

pub const MAX_FRAME_BYTES: usize = 32 * 1024 * 1024;

/// Writes a length-prefixed named-field MessagePack `WireEnvelope<T>` frame over a stream with
/// an explicit maximum frame size limit.
pub async fn write_framed_envelope_bounded<W, T>(
    writer: &mut W,
    payload: &T,
    max_bytes: usize,
) -> Result<(), ControlError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let env = WireEnvelope::v1(payload);
    let bytes = env
        .encode_named()
        .map_err(|e| ControlError::Transport(e.to_string()))?;
    if bytes.len() > max_bytes {
        return Err(ControlError::Transport(format!(
            "wire frame {} bytes exceeds limit {} bytes",
            bytes.len(),
            max_bytes
        )));
    }
    write_encoded_frame(writer, &bytes).await
}

async fn write_encoded_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
) -> Result<(), ControlError> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| ControlError::Transport("wire frame exceeds u32 length".into()))?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(bytes).await?;
    writer.flush().await?;
    Ok(())
}

/// Report an oversized export as an RPC error over the still-live tunnel. The
/// complete MessagePack envelope must fit; a prefix can never be a successful archive.
pub async fn write_node_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &NodeToControlFrame,
    limit: usize,
) -> Result<(), ControlError> {
    if let NodeToControlFrame::ArchiveResult {
        request_id,
        ok: true,
        tar_gz,
        ..
    } = frame
    {
        if tar_gz.len() <= limit {
            let encoded = WireEnvelope::v1(frame)
                .encode_named()
                .map_err(|e| ControlError::Transport(e.to_string()))?;
            if encoded.len() <= limit {
                return write_encoded_frame(writer, &encoded).await;
            }
        }
        let failure = NodeToControlFrame::ArchiveResult {
            request_id: request_id.clone(),
            ok: false,
            tar_gz: Vec::new(),
            error: Some(format!(
                "complete archive exceeds the {limit}-byte encoded tunnel frame limit"
            )),
        };
        return write_framed_envelope_bounded(writer, &failure, limit).await;
    }
    write_framed_envelope_bounded(writer, frame, limit).await
}

/// Writes a length-prefixed named-field MessagePack `WireEnvelope<T>` frame over a Yamux stream.
pub async fn write_framed_envelope<W, T>(writer: &mut W, payload: &T) -> Result<(), ControlError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    write_framed_envelope_bounded(writer, payload, MAX_FRAME_BYTES).await
}

/// Writes a strict Control Plane frame (`<= 256 KiB`) on the dedicated `TCP_NODELAY` mTLS socket.
pub async fn write_control_frame<W, T>(writer: &mut W, payload: &T) -> Result<(), ControlError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    write_framed_envelope_bounded(writer, payload, MAX_CONTROL_FRAME_BYTES).await
}

/// Reads a length-prefixed named-field MessagePack `WireEnvelope<T>` frame with a strict byte cap.
/// Returns `Ok(None)` cleanly on EOF.
pub async fn read_framed_envelope_bounded<R, T>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<T>, ControlError>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(ControlError::from(e)),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > max_bytes {
        return Err(ControlError::Transport(format!(
            "wire frame too large: {len} bytes (max {max_bytes})"
        )));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    let env: WireEnvelope<T> =
        WireEnvelope::decode_named(&buf).map_err(|e| ControlError::Transport(e.to_string()))?;
    Ok(Some(env.payload))
}

/// Reads a length-prefixed named-field MessagePack `WireEnvelope<T>` frame from a Yamux stream.
/// Returns `Ok(None)` cleanly on EOF.
pub async fn read_framed_envelope<R, T>(reader: &mut R) -> Result<Option<T>, ControlError>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    read_framed_envelope_bounded(reader, MAX_FRAME_BYTES).await
}

/// Reads a strict Control Plane frame (`<= 256 KiB`) from the dedicated `TCP_NODELAY` mTLS socket.
pub async fn read_control_frame<R, T>(reader: &mut R) -> Result<Option<T>, ControlError>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    read_framed_envelope_bounded(reader, MAX_CONTROL_FRAME_BYTES).await
}

/// Bidirectional tunnel channel abstraction shared between Mode 4B (in-process `karyon up`)
/// and Mode 4C (separated `karyon server` <-> `karyon node` over mTLS + `tokio-yamux`).
pub struct TunnelPeerChannels {
    pub tx_to_node: mpsc::UnboundedSender<ControlToNodeFrame>,
    pub rx_from_node: mpsc::UnboundedReceiver<NodeToControlFrame>,
}

/// Handle to a connected Node's physically separate Data Plane `tokio-yamux` mTLS connection
/// (bulk `Snapshot` transfers, `ExportArchive`, PTY, and TCP `port-forward`).
#[derive(Clone)]
pub struct DataPlaneHandle {
    pub node_id: NodeId,
    pub conn_epoch: u64,
    open_tx:
        mpsc::UnboundedSender<oneshot::Sender<Result<tokio_yamux::StreamHandle, ControlError>>>,
}

impl DataPlaneHandle {
    /// Whether the Yamux session can still service stream-open requests.
    pub fn is_closed(&self) -> bool {
        self.open_tx.is_closed()
    }

    /// Opens a fresh independent Yamux stream on the Node's dedicated Data Plane TCP+mTLS socket.
    pub async fn open_stream(&self) -> Result<tokio_yamux::StreamHandle, ControlError> {
        let (tx, rx) = oneshot::channel();
        self.open_tx
            .send(tx)
            .map_err(|_| ControlError::NodeUnavailable(self.node_id.0.clone()))?;
        rx.await
            .map_err(|_| ControlError::NodeUnavailable(self.node_id.0.clone()))?
    }
}

/// Runs the server side of a real mTLS + `tokio-yamux` listener accepting outbound Node tunnels
/// (ADR-0002). Kept backwards-compatible for existing Mode 4C single-connection nodes.
/// Accepts outbound mTLS + Yamux connections from remote `karyon-node` processes (ADR-0002).
/// If the presented client certificate carries a bound `spiffe://karyon/node/<id>` URI SAN (`K09`),
/// enforces exact match with `RegisterNode.node_id`.
pub async fn serve_mtls_yamux_acceptor<F>(
    listener: tokio::net::TcpListener,
    tls_config: Arc<rustls::ServerConfig>,
    on_node_connected: F,
) where
    F: Fn(
            NodeId,
            String,
            mpsc::UnboundedSender<ControlToNodeFrame>,
            mpsc::UnboundedReceiver<NodeToControlFrame>,
        ) + Send
        + Sync
        + 'static,
{
    serve_mtls_yamux_acceptor_inner(listener, tls_config, false, on_node_connected).await;
}

/// Production mTLS + Yamux acceptor strictly requiring every connecting `karyon-node` to present
/// an individual CA-signed client certificate bound to its exact `NodeId` (`K09`).
pub async fn serve_mtls_yamux_acceptor_bound<F>(
    listener: tokio::net::TcpListener,
    tls_config: Arc<rustls::ServerConfig>,
    on_node_connected: F,
) where
    F: Fn(
            NodeId,
            String,
            mpsc::UnboundedSender<ControlToNodeFrame>,
            mpsc::UnboundedReceiver<NodeToControlFrame>,
        ) + Send
        + Sync
        + 'static,
{
    serve_mtls_yamux_acceptor_inner(listener, tls_config, true, on_node_connected).await;
}

async fn serve_mtls_yamux_acceptor_inner<F>(
    listener: tokio::net::TcpListener,
    tls_config: Arc<rustls::ServerConfig>,
    require_bound_cert: bool,
    on_node_connected: F,
) where
    F: Fn(
            NodeId,
            String,
            mpsc::UnboundedSender<ControlToNodeFrame>,
            mpsc::UnboundedReceiver<NodeToControlFrame>,
        ) + Send
        + Sync
        + 'static,
{
    use futures::StreamExt;
    use tokio_rustls::TlsAcceptor;
    use tokio_yamux::{Config, Session};

    let acceptor = TlsAcceptor::from(tls_config);
    let callback = Arc::new(on_node_connected);

    loop {
        let Ok((tcp, _peer)) = listener.accept().await else {
            break;
        };
        let _ = tcp.set_nodelay(true);
        let acceptor = acceptor.clone();
        let cb = callback.clone();
        tokio::spawn(async move {
            let Ok(tls_stream) = acceptor.accept(tcp).await else {
                return;
            };
            let cert_bound_node_id = tls_stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first())
                .and_then(|leaf| crate::extract_bound_node_id_from_cert_der(leaf.as_ref()));
            if require_bound_cert && cert_bound_node_id.is_none() {
                tracing::warn!(
                    "rejected node tunnel: client certificate lacks per-NodeId identity"
                );
                return;
            }
            let mut session = Session::new_server(tls_stream, Config::default());
            while let Some(Ok(mut stream)) = session.next().await {
                let cb = cb.clone();
                let cert_bound = cert_bound_node_id.clone();
                tokio::spawn(async move {
                    let Ok(Some(NodeToControlFrame::RegisterNode {
                        node_id,
                        instance_id,
                    })) = read_framed_envelope::<_, NodeToControlFrame>(&mut stream).await
                    else {
                        return;
                    };

                    if let Some(ref expected) = cert_bound
                        && expected != &node_id
                    {
                        tracing::warn!(
                            claimed = %node_id.0,
                            cert_node_id = %expected.0,
                            "rejected RegisterNode: NodeId does not match mTLS client certificate"
                        );
                        return;
                    }

                    let (tx_to_node, mut rx_to_node) =
                        mpsc::unbounded_channel::<ControlToNodeFrame>();
                    let (tx_from_node, rx_from_node) =
                        mpsc::unbounded_channel::<NodeToControlFrame>();

                    cb(node_id, instance_id, tx_to_node, rx_from_node);

                    let (mut rd, mut wr) = tokio::io::split(stream);
                    let write_task = tokio::spawn(async move {
                        while let Some(frame) = rx_to_node.recv().await {
                            if write_framed_envelope(&mut wr, &frame).await.is_err() {
                                break;
                            }
                        }
                    });
                    let read_task = tokio::spawn(async move {
                        while let Ok(Some(frame)) =
                            read_framed_envelope::<_, NodeToControlFrame>(&mut rd).await
                        {
                            if tx_from_node.send(frame).is_err() {
                                break;
                            }
                        }
                    });
                    tokio::select! {
                        _ = write_task => {},
                        _ = read_task => {},
                    }
                });
            }
        });
    }
}

/// Runs the Dual-Plane mTLS tunnel acceptor on ANY `karyon server` replica (Leader OR Follower,
/// Ticket 05).
///
/// Each connecting `karyon-node` opens TWO independent TCP+mTLS sockets:
/// - **Control Plane (`TunnelPlane::Control`)**: Dedicated `TCP_NODELAY` mTLS stream strictly
///   bounded to `<= 256 KiB` control frames (zero Yamux or bulk-transfer Head-of-Line blocking).
/// - **Data Plane (`TunnelPlane::Data`)**: Separate TCP+mTLS `tokio-yamux` session for bulk
///   `Snapshot`, `ExportArchive`, PTY, and TCP `port-forward` streams.
pub async fn serve_dual_plane_mtls_acceptor<FC, FD, FI>(
    listener: tokio::net::TcpListener,
    tls_config: Arc<rustls::ServerConfig>,
    on_control_connected: FC,
    on_data_connected: FD,
    on_inbound_data_stream: FI,
) where
    FC: Fn(
            NodeId,
            String,
            u64,
            mpsc::UnboundedSender<ControlToNodeFrame>,
            mpsc::UnboundedReceiver<NodeToControlFrame>,
        ) + Send
        + Sync
        + 'static,
    FD: Fn(DataPlaneHandle) + Send + Sync + 'static,
    FI: Fn(NodeId, u64, tokio_yamux::StreamHandle) + Send + Sync + 'static,
{
    serve_dual_plane_mtls_acceptor_inner(
        listener,
        tls_config,
        false,
        on_control_connected,
        on_data_connected,
        on_inbound_data_stream,
    )
    .await;
}

/// Accepts either plane only when its peer certificate binds the claimed NodeId (K09).
pub async fn serve_dual_plane_mtls_acceptor_bound<FC, FD, FI>(
    listener: tokio::net::TcpListener,
    tls_config: Arc<rustls::ServerConfig>,
    on_control_connected: FC,
    on_data_connected: FD,
    on_inbound_data_stream: FI,
) where
    FC: Fn(
            NodeId,
            String,
            u64,
            mpsc::UnboundedSender<ControlToNodeFrame>,
            mpsc::UnboundedReceiver<NodeToControlFrame>,
        ) + Send
        + Sync
        + 'static,
    FD: Fn(DataPlaneHandle) + Send + Sync + 'static,
    FI: Fn(NodeId, u64, tokio_yamux::StreamHandle) + Send + Sync + 'static,
{
    serve_dual_plane_mtls_acceptor_inner(
        listener,
        tls_config,
        true,
        on_control_connected,
        on_data_connected,
        on_inbound_data_stream,
    )
    .await;
}

async fn serve_dual_plane_mtls_acceptor_inner<FC, FD, FI>(
    listener: tokio::net::TcpListener,
    tls_config: Arc<rustls::ServerConfig>,
    require_bound_cert: bool,
    on_control_connected: FC,
    on_data_connected: FD,
    on_inbound_data_stream: FI,
) where
    FC: Fn(
            NodeId,
            String,
            u64,
            mpsc::UnboundedSender<ControlToNodeFrame>,
            mpsc::UnboundedReceiver<NodeToControlFrame>,
        ) + Send
        + Sync
        + 'static,
    FD: Fn(DataPlaneHandle) + Send + Sync + 'static,
    FI: Fn(NodeId, u64, tokio_yamux::StreamHandle) + Send + Sync + 'static,
{
    use futures::StreamExt;
    use tokio_rustls::TlsAcceptor;
    use tokio_yamux::{Config, Session};

    let acceptor = TlsAcceptor::from(tls_config);
    let cb_ctrl = Arc::new(on_control_connected);
    let cb_data = Arc::new(on_data_connected);
    let cb_inbound = Arc::new(on_inbound_data_stream);
    let mut connections = tokio::task::JoinSet::new();

    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            _ = connections.join_next(), if !connections.is_empty() => continue,
        };
        let Ok((tcp, _peer)) = accepted else {
            break;
        };
        let _ = tcp.set_nodelay(true);
        let acceptor = acceptor.clone();
        let cb_ctrl = cb_ctrl.clone();
        let cb_data = cb_data.clone();
        let cb_inbound = cb_inbound.clone();

        connections.spawn(async move {
            let Ok(mut tls_stream) = acceptor.accept(tcp).await else {
                return;
            };
            let cert_bound_node_id = tls_stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first())
                .and_then(|leaf| crate::extract_bound_node_id_from_cert_der(leaf.as_ref()));
            if require_bound_cert && cert_bound_node_id.is_none() {
                tracing::warn!(
                    "rejected dual-plane node tunnel: client certificate lacks per-NodeId identity"
                );
                return;
            }
            let Ok(Some(hs)) = read_control_frame::<_, DualPlaneHandshake>(&mut tls_stream).await
            else {
                return;
            };
            if let Some(ref expected) = cert_bound_node_id
                && expected != &hs.node_id
            {
                tracing::warn!(
                    claimed = %hs.node_id.0,
                    cert_node_id = %expected.0,
                    "rejected dual-plane tunnel: NodeId does not match mTLS client certificate"
                );
                return;
            }

            match hs.plane {
                TunnelPlane::Control => {
                    let (tx_to_node, mut rx_to_node) =
                        mpsc::unbounded_channel::<ControlToNodeFrame>();
                    let (tx_from_node, rx_from_node) =
                        mpsc::unbounded_channel::<NodeToControlFrame>();

                    cb_ctrl(
                        hs.node_id,
                        hs.instance_id,
                        hs.conn_epoch,
                        tx_to_node,
                        rx_from_node,
                    );

                    let (mut rd, mut wr) = tokio::io::split(tls_stream);
                    let write_task = async move {
                        while let Some(frame) = rx_to_node.recv().await {
                            if write_control_frame(&mut wr, &frame).await.is_err() {
                                break;
                            }
                        }
                    };
                    let read_task = async move {
                        while let Ok(Some(frame)) =
                            read_control_frame::<_, NodeToControlFrame>(&mut rd).await
                        {
                            if tx_from_node.send(frame).is_err() {
                                break;
                            }
                        }
                    };
                    tokio::select! {
                        _ = write_task => {},
                        _ = read_task => {},
                    }
                }
                TunnelPlane::Data => {
                    let _ = MAX_DATA_FRAME_BYTES;
                    let ycfg = Config {
                        max_stream_window_size: 4 * 1024 * 1024,
                        ..Config::default()
                    };
                    let mut session = Session::new_server(tls_stream, ycfg);
                    let (open_tx, mut open_rx) = mpsc::unbounded_channel::<
                        oneshot::Sender<Result<tokio_yamux::StreamHandle, ControlError>>,
                    >();
                    let handle = DataPlaneHandle {
                        node_id: hs.node_id.clone(),
                        conn_epoch: hs.conn_epoch,
                        open_tx,
                    };
                    cb_data(handle);

                    let mut open_rx_alive = true;
                    loop {
                        tokio::select! {
                            maybe_stream = session.next() => {
                                match maybe_stream {
                                    Some(Ok(stream)) => {
                                        cb_inbound(hs.node_id.clone(), hs.conn_epoch, stream);
                                    }
                                    Some(Err(_)) | None => break,
                                }
                            }
                            maybe_req = open_rx.recv(), if open_rx_alive => {
                                match maybe_req {
                                    Some(reply) => {
                                        let res = session
                                            .open_stream()
                                            .map_err(|e| ControlError::Transport(format!("yamux open data stream: {e}")));
                                        let _ = reply.send(res);
                                    }
                                    None => {
                                        // Caller dropped DataPlaneHandle; keep driving Yamux for inbound streams!
                                        open_rx_alive = false;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });
    }
}
