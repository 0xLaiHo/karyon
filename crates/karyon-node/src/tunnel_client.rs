use crate::NodeError;
use futures::StreamExt;
use karyon_control::mtls::resolve_tls_server_name;
use karyon_control::{
    read_control_frame, read_framed_envelope, write_control_frame, write_framed_envelope,
};
use karyon_schema::{
    ControlToNodeFrame, DualPlaneHandshake, NodeId, NodeToControlFrame, TunnelPlane,
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::TlsConnector;
use tokio_yamux::{Config, Session, StreamHandle};

pub struct MtlsTunnelHandle {
    pub tx_to_control: mpsc::UnboundedSender<NodeToControlFrame>,
    pub rx_from_control: mpsc::UnboundedReceiver<ControlToNodeFrame>,
    pub driver_task: tokio::task::JoinHandle<()>,
}

/// Client-side handle to the physically separate Data Plane `tokio-yamux` mTLS connection.
#[derive(Clone)]
pub struct DataPlaneClientHandle {
    open_tx: mpsc::UnboundedSender<oneshot::Sender<Result<StreamHandle, NodeError>>>,
}

impl DataPlaneClientHandle {
    /// Opens an outbound Yamux stream on the Data Plane connection (for streaming bulk archives,
    /// snapshots, PTY, or port-forward payloads without touching the Control Plane TCP socket).
    pub async fn open_stream(&self) -> Result<StreamHandle, NodeError> {
        let (tx, rx) = oneshot::channel();
        self.open_tx
            .send(tx)
            .map_err(|_| NodeError::Transport("data plane session closed".into()))?;
        rx.await
            .map_err(|_| NodeError::Transport("data plane session closed".into()))?
    }
}

/// Active Dual-Plane mTLS tunnel pairing a dedicated `TCP_NODELAY` Control Plane socket
/// (`<= 256 KiB` frames) with a separate `tokio-yamux` Data Plane socket (Ticket 05).
pub struct DualPlaneTunnelHandle {
    pub connected_server: SocketAddr,
    pub conn_epoch: u64,
    pub tx_to_control: mpsc::UnboundedSender<NodeToControlFrame>,
    pub rx_from_control: mpsc::UnboundedReceiver<ControlToNodeFrame>,
    pub data_plane: DataPlaneClientHandle,
    pub inbound_data_streams: mpsc::UnboundedReceiver<StreamHandle>,
    control_connected: Arc<AtomicBool>,
    data_connected: Arc<AtomicBool>,
    disconnect_count: Arc<AtomicU64>,
    control_task: tokio::task::JoinHandle<()>,
    data_task: tokio::task::JoinHandle<()>,
}

impl DualPlaneTunnelHandle {
    pub fn is_connected(&self) -> bool {
        self.control_connected.load(Ordering::SeqCst) && self.data_connected.load(Ordering::SeqCst)
    }

    /// Counts plane drivers that exited before an explicit shutdown.
    pub fn disconnect_count(&self) -> u64 {
        self.disconnect_count.load(Ordering::SeqCst)
    }

    pub fn disconnect_counter(&self) -> Arc<AtomicU64> {
        self.disconnect_count.clone()
    }

    pub fn shutdown(&self) {
        self.control_connected.store(false, Ordering::SeqCst);
        self.data_connected.store(false, Ordering::SeqCst);
        self.control_task.abort();
        self.data_task.abort();
    }

    /// Stops both drivers and waits until they have dropped their sockets and channels.
    pub async fn shutdown_and_join(mut self) {
        self.shutdown();
        let _ = tokio::join!(&mut self.control_task, &mut self.data_task);
    }

    /// Takes ownership of the control-frame and inbound Data-Plane Yamux receivers while keeping
    /// the background tunnel driver tasks alive until this `DualPlaneTunnelHandle` is dropped.
    pub fn take_receivers(
        &mut self,
    ) -> (
        mpsc::UnboundedReceiver<ControlToNodeFrame>,
        mpsc::UnboundedReceiver<StreamHandle>,
    ) {
        let (_tx1, dummy_ctrl) = mpsc::unbounded_channel();
        let (_tx2, dummy_data) = mpsc::unbounded_channel();
        (
            std::mem::replace(&mut self.rx_from_control, dummy_ctrl),
            std::mem::replace(&mut self.inbound_data_streams, dummy_data),
        )
    }
}

impl Drop for DualPlaneTunnelHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Dials a single outbound mutual-TLS TCP connection to `karyon server`, negotiates a
/// `tokio-yamux` session, opens the control stream, and registers this Node (ADR-0002).
pub async fn connect_outbound_mtls_yamux(
    server_addr: SocketAddr,
    server_name: &str,
    tls_client_config: Arc<rustls::ClientConfig>,
    node_id: NodeId,
    instance_id: String,
) -> Result<MtlsTunnelHandle, NodeError> {
    let tcp = TcpStream::connect(server_addr).await?;
    let _ = tcp.set_nodelay(true);
    let connector = TlsConnector::from(tls_client_config);
    let sni = resolve_tls_server_name(&server_addr.to_string(), Some(server_name))
        .map_err(|e| NodeError::Transport(format!("invalid TLS server name: {e}")))?;
    let tls_stream = connector
        .connect(sni, tcp)
        .await
        .map_err(|e| NodeError::Transport(format!("mTLS handshake failed: {e}")))?;

    let mut session = Session::new_client(tls_stream, Config::default());
    let mut control_stream = session
        .open_stream()
        .map_err(|e| NodeError::Transport(format!("yamux open_stream failed: {e}")))?;

    let session_task = tokio::spawn(async move {
        while let Some(res) = session.next().await {
            if res.is_err() {
                break;
            }
        }
    });

    write_framed_envelope(
        &mut control_stream,
        &NodeToControlFrame::RegisterNode {
            node_id,
            instance_id,
        },
    )
    .await
    .map_err(|e| NodeError::Transport(e.to_string()))?;

    let (tx_to_control, mut rx_to_control) = mpsc::unbounded_channel::<NodeToControlFrame>();
    let (tx_from_control, rx_from_control) = mpsc::unbounded_channel::<ControlToNodeFrame>();

    let driver_task = tokio::spawn(async move {
        let (mut rd, mut wr) = tokio::io::split(control_stream);
        let write_loop = tokio::spawn(async move {
            while let Some(frame) = rx_to_control.recv().await {
                if karyon_control::tunnel_hub::write_node_frame(
                    &mut wr,
                    &frame,
                    karyon_control::tunnel_hub::MAX_FRAME_BYTES,
                )
                .await
                .is_err()
                {
                    break;
                }
            }
        });
        let read_loop = tokio::spawn(async move {
            while let Ok(Some(frame)) = read_framed_envelope::<_, ControlToNodeFrame>(&mut rd).await
            {
                if tx_from_control.send(frame).is_err() {
                    break;
                }
            }
        });
        tokio::select! {
            _ = write_loop => {},
            _ = read_loop => {},
        }
        session_task.abort();
    });

    Ok(MtlsTunnelHandle {
        tx_to_control,
        rx_from_control,
        driver_task,
    })
}

/// Dials TWO physically independent outbound mTLS connections against the first reachable server
/// in `--server-addrs` (`server_addrs` seed list — works against BOTH Raft Leader and Followers!):
///
/// 1. **Control Plane Socket**: Dedicated `TCP_NODELAY = true` raw mTLS stream strictly enforcing
///    `<= 256 KiB` control frames (zero TCP HoL blocking from bulk transfers).
/// 2. **Data Plane Socket**: Separate TCP + mTLS + `tokio-yamux` session for bulk `Snapshot`,
///    `ExportArchive`, PTY, and TCP `port-forward` streams.
pub async fn connect_dual_plane_mtls(
    server_addrs: &[SocketAddr],
    server_name: &str,
    tls_client_config: Arc<rustls::ClientConfig>,
    node_id: NodeId,
    instance_id: String,
    conn_epoch: u64,
) -> Result<DualPlaneTunnelHandle, NodeError> {
    if server_addrs.is_empty() {
        return Err(NodeError::Transport(
            "server_addrs seed list cannot be empty".into(),
        ));
    }

    let mut last_err: Option<String> = None;
    for &addr in server_addrs {
        match dial_dual_plane_single(
            addr,
            server_name,
            tls_client_config.clone(),
            node_id.clone(),
            instance_id.clone(),
            conn_epoch,
        )
        .await
        {
            Ok(handle) => return Ok(handle),
            Err(e) => last_err = Some(format!("{addr}: {e}")),
        }
    }

    Err(NodeError::Transport(format!(
        "failed dialing any server in --server-addrs seed list ({})",
        last_err.unwrap_or_else(|| "unknown error".into())
    )))
}

async fn dial_dual_plane_single(
    server_addr: SocketAddr,
    server_name: &str,
    tls_client_config: Arc<rustls::ClientConfig>,
    node_id: NodeId,
    instance_id: String,
    conn_epoch: u64,
) -> Result<DualPlaneTunnelHandle, NodeError> {
    let connector = TlsConnector::from(tls_client_config);
    let sni = resolve_tls_server_name(&server_addr.to_string(), Some(server_name))
        .map_err(|e| NodeError::Transport(format!("invalid TLS server name: {e}")))?;

    // 1. Dedicated Control Plane TCP+mTLS connection (`TCP_NODELAY = true`, <= 256 KiB frames)
    let ctrl_tcp = TcpStream::connect(server_addr).await?;
    let _ = ctrl_tcp.set_nodelay(true);
    let mut ctrl_tls = connector
        .connect(sni.clone(), ctrl_tcp)
        .await
        .map_err(|e| NodeError::Transport(format!("control plane mTLS handshake: {e}")))?;
    write_control_frame(
        &mut ctrl_tls,
        &DualPlaneHandshake {
            plane: TunnelPlane::Control,
            node_id: node_id.clone(),
            instance_id: instance_id.clone(),
            conn_epoch,
        },
    )
    .await
    .map_err(|e| NodeError::Transport(e.to_string()))?;

    // 2. Physically Separate Data Plane TCP+mTLS+Yamux connection
    let data_tcp = TcpStream::connect(server_addr).await?;
    let _ = data_tcp.set_nodelay(true);
    let mut data_tls = connector
        .connect(sni, data_tcp)
        .await
        .map_err(|e| NodeError::Transport(format!("data plane mTLS handshake: {e}")))?;
    write_control_frame(
        &mut data_tls,
        &DualPlaneHandshake {
            plane: TunnelPlane::Data,
            node_id,
            instance_id,
            conn_epoch,
        },
    )
    .await
    .map_err(|e| NodeError::Transport(e.to_string()))?;

    let control_connected = Arc::new(AtomicBool::new(true));
    let data_connected = Arc::new(AtomicBool::new(true));
    let disconnect_count = Arc::new(AtomicU64::new(0));

    let (tx_to_control, mut rx_to_control) = mpsc::unbounded_channel::<NodeToControlFrame>();
    let (tx_from_control, rx_from_control) = mpsc::unbounded_channel::<ControlToNodeFrame>();

    let ctrl_conn_flag = control_connected.clone();
    let ctrl_disc = disconnect_count.clone();
    let control_task = tokio::spawn(async move {
        let (mut rd, mut wr) = tokio::io::split(ctrl_tls);
        let write_loop = async move {
            while let Some(frame) = rx_to_control.recv().await {
                if karyon_control::tunnel_hub::write_node_frame(
                    &mut wr,
                    &frame,
                    karyon_schema::MAX_CONTROL_FRAME_BYTES,
                )
                .await
                .is_err()
                {
                    break;
                }
            }
        };
        let read_loop = async move {
            while let Ok(Some(frame)) = read_control_frame::<_, ControlToNodeFrame>(&mut rd).await {
                if tx_from_control.send(frame).is_err() {
                    break;
                }
            }
        };
        tokio::select! {
            _ = write_loop => {},
            _ = read_loop => {},
        }
        if ctrl_conn_flag.swap(false, Ordering::SeqCst) {
            ctrl_disc.fetch_add(1, Ordering::SeqCst);
        }
    });

    let (open_tx, mut open_rx) =
        mpsc::unbounded_channel::<oneshot::Sender<Result<StreamHandle, NodeError>>>();
    let (inbound_tx, inbound_data_streams) = mpsc::unbounded_channel::<StreamHandle>();
    let data_conn_flag = data_connected.clone();
    let data_disc = disconnect_count.clone();
    let data_task = tokio::spawn(async move {
        let ycfg = Config {
            max_stream_window_size: 4 * 1024 * 1024,
            ..Config::default()
        };
        let mut session = Session::new_client(data_tls, ycfg);
        let mut open_rx_alive = true;
        loop {
            tokio::select! {
                maybe_stream = session.next() => {
                    match maybe_stream {
                        Some(Ok(stream)) => {
                            let _ = inbound_tx.send(stream);
                        }
                        Some(Err(_)) | None => break,
                    }
                }
                maybe_req = open_rx.recv(), if open_rx_alive => {
                    match maybe_req {
                        Some(reply) => {
                            let res = session
                                .open_stream()
                                .map_err(|e| NodeError::Transport(format!("yamux open data stream: {e}")));
                            let _ = reply.send(res);
                        }
                        None => {
                            open_rx_alive = false;
                        }
                    }
                }
            }
        }
        if data_conn_flag.swap(false, Ordering::SeqCst) {
            data_disc.fetch_add(1, Ordering::SeqCst);
        }
    });

    Ok(DualPlaneTunnelHandle {
        connected_server: server_addr,
        conn_epoch,
        tx_to_control,
        rx_from_control,
        data_plane: DataPlaneClientHandle { open_tx },
        inbound_data_streams,
        control_connected,
        data_connected,
        disconnect_count,
        control_task,
        data_task,
    })
}
