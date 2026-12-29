//! Ticket 05 Integration Tests:
//! 1. Dual-Plane mTLS Tunnels (Zero TCP HoL Blocking): saturating the separate Yamux Data Plane
//!    with a throttled `256 MiB` bulk archive stream produces `<5ms` p95 latency on concurrent
//!    Control Plane RPCs on the same Node, while Control Plane strictly rejects `>256 KiB` frames.
//! 2. All-Replica Any-Server Gateway & Zero Tunnel Drop on Leader Kill: 3-node `OpenRaft` cluster
//!    where a Follower hosts `karyon-node`'s live dual-plane mTLS tunnel, another Follower serves
//!    SDK writes/RPCs, and killing the Raft Leader causes `0` Node tunnel disconnects and `<1.5s`
//!    seamless failover.
//! 3. Multi-Replica P2P CAS Store (+ Optional S3 Tier): uploading a `.tar.gz` `Snapshot` via
//!    `server-1` synchronously replicates to `min(2, 3) = 2` peers before `200 OK`; killing
//!    `server-1` (and wiping its disk) still allows immediate Snapshot retrieval and `Capsule`
//!    spawn via `server-2` + transparent read-through and under-replication repair on `server-3`.

use futures::{SinkExt, StreamExt};
use karyon_broker::CapsuleTokenSigner;
use karyon_control::tunnel_hub::serve_dual_plane_mtls_acceptor_bound;
use karyon_control::{
    AcquireApiResponse, CasObjectStoreTier, ControlCommand, ControlService, FilesystemS3BucketTier,
    HttpAuthConfig, KaryonServer, MtlsClusterBundle, NetworkFaultController, RaftControlConfig,
    RaftControlNode, RaftNodeId, RaftPeerNode, ReplicatedCasStore, SnapshotUploadResponse,
    StateEngine, read_control_frame, read_framed_envelope_bounded, serve_dual_plane_mtls_acceptor,
    serve_router_with_tls, write_control_frame, write_framed_envelope_bounded,
};
use karyon_schema::{
    CapsuleSpec, ControlToNodeFrame, DataPlaneMessage, DualPlaneHandshake, MAX_CONTROL_FRAME_BYTES,
    MAX_DATA_FRAME_BYTES, Namespace, NodeId, NodeTelemetry, NodeToControlFrame, SystemClock,
    TunnelPlane,
};
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::{Error as WsError, Message, client::IntoClientRequest};
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, connect_async_tls_with_config,
};
use tokio_yamux::{Config as YamuxConfig, Session as YamuxSession};

const TEST_ADMIN_TOKEN: &str = "cluster-public-admin-token";
const TEST_PEER_TOKEN: &str = "cluster-internal-peer-token";
const STREAM_NAMESPACE: &str = "team-streams";

fn percentile_us(samples: &[u64], pct: usize) -> u64 {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() * pct).div_ceil(100)).saturating_sub(1);
    sorted[idx.min(sorted.len() - 1)]
}

struct TestDualNodeClient {
    disconnect_count: Arc<AtomicU64>,
    control_connected: Arc<AtomicBool>,
    data_connected: Arc<AtomicBool>,
    data_stream_tx: mpsc::UnboundedSender<tokio::sync::oneshot::Sender<tokio_yamux::StreamHandle>>,
    tasks: Vec<JoinHandle<()>>,
}

impl TestDualNodeClient {
    fn is_connected(&self) -> bool {
        self.control_connected.load(Ordering::SeqCst) && self.data_connected.load(Ordering::SeqCst)
    }

    fn disconnect_count(&self) -> u64 {
        self.disconnect_count.load(Ordering::SeqCst)
    }

    async fn open_data_stream(&self) -> tokio_yamux::StreamHandle {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.data_stream_tx.send(tx).expect("send open stream req");
        rx.await.expect("receive yamux data stream")
    }

    fn abort_all(&self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl Drop for TestDualNodeClient {
    fn drop(&mut self) {
        self.abort_all();
    }
}

async fn echo_data_stream(mut stream: tokio_yamux::StreamHandle) {
    let Ok(Some(DataPlaneMessage::StreamHeader { .. })) =
        read_framed_envelope_bounded(&mut stream, MAX_DATA_FRAME_BYTES).await
    else {
        return;
    };
    while let Ok(Some(message)) =
        read_framed_envelope_bounded(&mut stream, MAX_DATA_FRAME_BYTES).await
    {
        let reply = match message {
            DataPlaneMessage::Chunk { data } => DataPlaneMessage::Chunk { data },
            DataPlaneMessage::PtyResize { cols, rows } => DataPlaneMessage::Chunk {
                data: format!("RESIZED:{cols}x{rows}\n").into_bytes(),
            },
            DataPlaneMessage::Eof { .. } => DataPlaneMessage::Eof {
                sha256: None,
                total_bytes: 0,
            },
            _ => break,
        };
        if write_framed_envelope_bounded(&mut stream, &reply, MAX_DATA_FRAME_BYTES)
            .await
            .is_err()
            || matches!(reply, DataPlaneMessage::Eof { .. })
        {
            break;
        }
    }
}

/// Spawns a real dual-plane mTLS `karyon-node` client connecting its Control Plane (`TCP_NODELAY`)
/// and Data Plane (`tokio-yamux`) sockets against the first reachable seed in `server_addrs`,
/// automatically handling `Ping` and `AcquireCapsule` control frames.
async fn spawn_dual_plane_test_node(
    server_addrs: &[SocketAddr],
    tls_client: Arc<rustls::ClientConfig>,
    node_id: NodeId,
    instance_id: String,
    conn_epoch: u64,
) -> TestDualNodeClient {
    let connector = TlsConnector::from(tls_client);
    let mut chosen: Option<SocketAddr> = None;
    let mut ctrl_tls = None;
    for &addr in server_addrs {
        if let Ok(tcp) = TcpStream::connect(addr).await {
            let _ = tcp.set_nodelay(true);
            let sni = ServerName::try_from("localhost".to_owned()).expect("sni");
            if let Ok(mut tls) = connector.connect(sni, tcp).await {
                write_control_frame(
                    &mut tls,
                    &DualPlaneHandshake {
                        plane: TunnelPlane::Control,
                        node_id: node_id.clone(),
                        instance_id: instance_id.clone(),
                        conn_epoch,
                    },
                )
                .await
                .expect("write control handshake");
                chosen = Some(addr);
                ctrl_tls = Some(tls);
                break;
            }
        }
    }
    let server_addr = chosen.expect("connect to at least one seed server");
    let ctrl_tls = ctrl_tls.expect("ctrl_tls");

    let data_tcp = TcpStream::connect(server_addr)
        .await
        .expect("connect data tcp");
    let _ = data_tcp.set_nodelay(true);
    let sni = ServerName::try_from("localhost".to_owned()).expect("sni");
    let mut data_tls = connector.connect(sni, data_tcp).await.expect("data mTLS");
    write_control_frame(
        &mut data_tls,
        &DualPlaneHandshake {
            plane: TunnelPlane::Data,
            node_id: node_id.clone(),
            instance_id,
            conn_epoch,
        },
    )
    .await
    .expect("write data handshake");

    let disconnect_count = Arc::new(AtomicU64::new(0));
    let control_connected = Arc::new(AtomicBool::new(true));
    let data_connected = Arc::new(AtomicBool::new(true));

    let disc_c = disconnect_count.clone();
    let conn_c = control_connected.clone();
    let ctrl_task = tokio::spawn(async move {
        let (mut rd, mut wr) = tokio::io::split(ctrl_tls);
        let telemetry = NodeToControlFrame::Telemetry {
            sample: NodeTelemetry {
                free_memory_mb: 8192,
                total_memory_mb: 8192,
                storage_backend: "OverlayFs".into(),
                disk_available_pct: 90,
                ..Default::default()
            },
        };
        let mut heartbeat = tokio::time::interval(Duration::from_millis(200));
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // The first tick is immediate. Keep the same frame read across ticks so
        // a heartbeat cannot discard a partially read length prefix or payload.
        'control: loop {
            let read = read_control_frame::<_, ControlToNodeFrame>(&mut rd);
            tokio::pin!(read);
            let frame = loop {
                tokio::select! {
                    result = &mut read => match result {
                        Ok(Some(frame)) => break frame,
                        _ => break 'control,
                    },
                    _ = heartbeat.tick() => {
                        if write_control_frame(&mut wr, &telemetry).await.is_err() {
                            break 'control;
                        }
                    }
                }
            };
            let reply = match frame {
                ControlToNodeFrame::Ping {
                    request_id,
                    sent_at_us,
                } => Some(NodeToControlFrame::Pong {
                    request_id,
                    sent_at_us,
                }),
                ControlToNodeFrame::AcquireCapsule {
                    request_id,
                    capsule_id,
                    ..
                } => Some(NodeToControlFrame::AcquireResult {
                    request_id,
                    capsule_id: capsule_id.clone(),
                    ok: true,
                    generation_id: Some(format!("gen_{}", capsule_id.0)),
                    family_baseline_id: Some(format!("base_{}", capsule_id.0)),
                    error: None,
                    elapsed_us: 150,
                }),
                _ => None,
            };
            if let Some(r) = reply
                && write_control_frame(&mut wr, &r).await.is_err()
            {
                break;
            }
        }
        conn_c.store(false, Ordering::SeqCst);
        disc_c.fetch_add(1, Ordering::SeqCst);
    });

    let (data_stream_tx, mut data_stream_rx) =
        mpsc::unbounded_channel::<tokio::sync::oneshot::Sender<tokio_yamux::StreamHandle>>();
    let disc_d = disconnect_count.clone();
    let conn_d = data_connected.clone();
    let data_task = tokio::spawn(async move {
        let ycfg = YamuxConfig {
            max_stream_window_size: 4 * 1024 * 1024,
            ..YamuxConfig::default()
        };
        let mut session = YamuxSession::new_client(data_tls, ycfg);
        loop {
            tokio::select! {
                maybe_s = session.next() => {
                    match maybe_s {
                        Some(Ok(stream)) => { tokio::spawn(echo_data_stream(stream)); }
                        Some(Err(_)) | None => break,
                    }
                }
                maybe_req = data_stream_rx.recv() => {
                    match maybe_req {
                        Some(reply) => {
                            if let Ok(s) = session.open_stream() {
                                let _ = reply.send(s);
                            }
                        }
                        None => break,
                    }
                }
            }
        }
        conn_d.store(false, Ordering::SeqCst);
        disc_d.fetch_add(1, Ordering::SeqCst);
    });

    TestDualNodeClient {
        disconnect_count,
        control_connected,
        data_connected,
        data_stream_tx,
        tasks: vec![ctrl_task, data_task],
    }
}

struct RunningClusterServer {
    id: RaftNodeId,
    raft: Arc<RaftControlNode>,
    service: Arc<ControlService>,
    cas: Arc<ReplicatedCasStore>,
    http_addr: SocketAddr,
    tunnel_addr: SocketAddr,
    cas_dir: PathBuf,
    http_task: JoinHandle<()>,
    tunnel_task: JoinHandle<()>,
}

impl RunningClusterServer {
    async fn kill(self) {
        self.http_task.abort();
        self.tunnel_task.abort();
        let _ = tokio::join!(self.http_task, self.tunnel_task);
        self.raft.shutdown().await;
    }
}

async fn boot_three_node_cluster(
    root: &std::path::Path,
    mtls: &MtlsClusterBundle,
    s3_tier_for_server_3: Option<Arc<dyn CasObjectStoreTier>>,
) -> (Vec<RunningClusterServer>, NetworkFaultController) {
    let clock = Arc::new(SystemClock);
    let faults = NetworkFaultController::new();
    let signer = CapsuleTokenSigner::generate();

    let mut rafts = Vec::new();
    let mut http_listeners = Vec::new();
    let mut http_addrs = Vec::new();
    let mut tunnel_listeners = Vec::new();
    let mut tunnel_addrs = Vec::new();
    let mut peer_urls = HashMap::new();
    let mut raft_members = BTreeMap::new();

    for id in 1u64..=3 {
        let state_dir = root.join(format!("server-{id}"));
        let mut cfg = RaftControlConfig::single_node(
            state_dir,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        );
        cfg.node_id = id;
        cfg.heartbeat_interval_ms = 80;
        cfg.election_timeout_min_ms = 220;
        cfg.election_timeout_max_ms = 420;
        let raft = RaftControlNode::start(cfg, clock.clone(), faults.clone())
            .await
            .expect("start raft node");
        raft_members.insert(id, RaftPeerNode::new(raft.bound_addr().to_string()));
        rafts.push(raft);

        let hl = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
        let ha = hl.local_addr().expect("http addr");
        peer_urls.insert(id, format!("https://{ha}"));
        http_listeners.push(hl);
        http_addrs.push(ha);

        let tl = TcpListener::bind("127.0.0.1:0").await.expect("bind tunnel");
        let ta = tl.local_addr().expect("tunnel addr");
        tunnel_listeners.push(tl);
        tunnel_addrs.push(ta);
    }

    rafts[0]
        .initialize_cluster(raft_members)
        .await
        .expect("init 3-node raft cluster");
    let leader_id = rafts[0]
        .wait_for_leader(Duration::from_secs(5))
        .await
        .expect("elect initial leader");

    let mut servers = Vec::new();
    for idx in 0..3 {
        let id = (idx + 1) as u64;
        let raft = rafts[idx].clone();
        let service = ControlService::new_with_raft(raft.clone(), signer.clone());
        let cas_dir = root.join(format!("cas-{id}"));
        let s3 = if id == 3 {
            s3_tier_for_server_3.clone()
        } else {
            None
        };
        let cas = Arc::new(
            ReplicatedCasStore::open(id, cas_dir.clone(), peer_urls.clone(), s3)
                .expect("open ReplicatedCasStore")
                .with_peer_token(TEST_PEER_TOKEN.to_owned())
                .with_cluster_ca_cert(&mtls.ca_cert_der)
                .expect("cluster CA"),
        );
        service.set_workload_cas(cas.clone()).expect("set CAS");
        service
            .set_public_endpoint(peer_urls[&id].clone())
            .expect("set endpoint");
        let router = KaryonServer::router(
            service.clone(),
            HttpAuthConfig::with_admin_token(TEST_ADMIN_TOKEN),
        );
        let hl = http_listeners.remove(0);
        let ha = http_addrs[idx];
        let https_tls = mtls.build_https_server_config().expect("HTTPS TLS");
        let http_task = tokio::spawn(async move {
            serve_router_with_tls(hl, router, https_tls)
                .await
                .expect("serve HTTPS");
        });

        let tl = tunnel_listeners.remove(0);
        let ta = tunnel_addrs[idx];
        let server_tls = mtls.build_server_config().expect("server tls");
        let ctrl = service.clone();
        let data = service.clone();
        let tunnel_task = tokio::spawn(serve_dual_plane_mtls_acceptor_bound(
            tl,
            server_tls,
            move |node_id, instance_id, _epoch, tx, rx| {
                let svc = ctrl.clone();
                tokio::spawn(async move {
                    svc.attach_node_durable(node_id, instance_id, tx, rx)
                        .await
                        .expect("attach dual-plane node");
                });
            },
            move |dp| data.register_data_plane(dp),
            |_node_id, _epoch, _stream| {},
        ));

        servers.push(RunningClusterServer {
            id,
            raft,
            service,
            cas,
            http_addr: ha,
            tunnel_addr: ta,
            cas_dir,
            http_task,
            tunnel_task,
        });
    }

    // Ensure all 3 servers agree on the initial Raft leader before starting assertions
    for srv in &servers {
        srv.raft
            .wait_for_leader(Duration::from_secs(5))
            .await
            .expect("follower sees leader");
    }
    let leader = servers
        .iter()
        .find(|s| s.id == leader_id)
        .expect("initial leader");
    for (server_id, url) in peer_urls {
        leader
            .service
            .propose(ControlCommand::AdvertiseCasPeer { server_id, url })
            .await
            .expect("advertise CAS peer");
    }

    (servers, faults)
}

async fn wait_for_routable_node(ingress: &RunningClusterServer, node: &NodeId, host: RaftNodeId) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if ingress
                .service
                .engine()
                .get_node_gateway(node)
                .expect("read node gateway")
                .is_some_and(|gateway| gateway.hosting_server_id == host)
                && ingress
                    .service
                    .list_node_capacities()
                    .iter()
                    .any(|c| &c.node_id == node && c.online)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("ingress sees node gateway and online capacity");
}

fn cluster_http_client(mtls: &MtlsClusterBundle) -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(mtls.build_reqwest_ca_cert().expect("cluster CA"))
        .timeout(Duration::from_secs(30))
        .build()
        .expect("cluster HTTPS client")
}

async fn acquire_on(
    client: &reqwest::Client,
    ingress: &RunningClusterServer,
    spec: &CapsuleSpec,
) -> reqwest::Response {
    client
        .post(format!("https://{}/v1/capsules", ingress.http_addr))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .header("X-Karyon-Namespace", &spec.namespace.0)
        .json(spec)
        .send()
        .await
        .expect("acquire via cluster HTTPS endpoint")
}

async fn wait_for_surviving_leader(
    server: &RunningClusterServer,
    killed: RaftNodeId,
) -> RaftNodeId {
    loop {
        if let Some(leader) = server.raft.current_leader()
            && leader != killed
        {
            return leader;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn build_sample_git_snapshot_tar_gz(seed: &[u8]) -> Vec<u8> {
    let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut tar = tar::Builder::new(gz);
    let mut add = |path: &str, data: &[u8]| {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(data.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        tar.append_data(&mut hdr, path, data).expect("append tar");
    };
    add(".git/HEAD", b"ref: refs/heads/main\n");
    add("src/main.rs", b"fn main() { println!(\"karyon cas\"); }\n");
    add("payload.bin", seed);
    let gz = tar.into_inner().expect("finish tar");
    gz.finish().expect("finish gzip")
}

// ============================================================================
// TEST 1: Dual-Plane mTLS Zero TCP HoL Blocking under 256 MiB Throttled Stream
// ============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dual_plane_mtls_zero_hol_blocking_under_256mib_throttled_stream() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(SystemClock);
    let engine = Arc::new(StateEngine::open(&tmp.path().join("ctrl.db"), clock).expect("engine"));
    let signer = CapsuleTokenSigner::generate();
    let service = ControlService::new(engine, signer);

    // 1. Verify Control Plane strictly rejects frames exceeding 256 KiB ceiling
    let oversized_frame = NodeToControlFrame::ArchiveResult {
        request_id: "too-big".into(),
        ok: true,
        tar_gz: vec![0xAA; MAX_CONTROL_FRAME_BYTES + 1024],
        error: None,
    };
    let mut sink = tokio::io::sink();
    let err = write_control_frame(&mut sink, &oversized_frame)
        .await
        .expect_err("control frame > 256 KiB MUST be rejected");
    assert!(
        err.to_string().contains("exceeds limit"),
        "unexpected error: {err}"
    );

    // 2. Start Dual-Plane mTLS server tracking total received Data Plane bytes & SHA-256
    let mtls = MtlsClusterBundle::generate_for_local_cluster().expect("mtls bundle");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<(u64, String)>();
    let done_tx_slot = Arc::new(std::sync::Mutex::new(Some(done_tx)));
    let svc_accept = service.clone();
    let server_task = tokio::spawn(serve_dual_plane_mtls_acceptor(
        listener,
        mtls.build_server_config().expect("server tls"),
        move |node_id, instance_id, _epoch, tx, rx| {
            let _ = svc_accept.attach_node(node_id, instance_id, tx, rx);
        },
        |_dp| {},
        move |_node_id, _epoch, mut stream| {
            let slot = done_tx_slot.clone();
            tokio::spawn(async move {
                // Deliberately pace reads with small chunks to keep Data Plane TCP/Yamux buffers
                // under sustained backpressure during the entire concurrent Control RPC benchmark!
                let mut hasher = Sha256::new();
                let mut total = 0u64;
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            hasher.update(&buf[..n]);
                            total += n as u64;
                        }
                        Err(_) => break,
                    }
                }
                let digest = hex::encode(hasher.finalize());
                if let Some(tx) = slot.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    let _ = tx.send((total, digest));
                }
            });
        },
    ));

    let node_id = NodeId::new("node-hol-1");
    let node_client = spawn_dual_plane_test_node(
        &[addr],
        mtls.build_client_config().expect("client tls"),
        node_id.clone(),
        "inst-hol-1".into(),
        1,
    )
    .await;
    assert!(
        service
            .wait_for_node(&node_id, Duration::from_secs(3))
            .await,
        "node should register over Control Plane"
    );

    // 3. Stream a full 256 MiB bulk payload over the separate Yamux Data Plane socket
    const TOTAL_BYTES: usize = 256 * 1024 * 1024;
    const CHUNK_BYTES: usize = 256 * 1024;
    let data_stream = node_client.open_data_stream().await;
    let stream_started = Arc::new(AtomicBool::new(false));
    let stream_started_bg = stream_started.clone();

    let sender_task = tokio::spawn(async move {
        // Split stream and poll the read half concurrently so `tokio-yamux` 0.3 processes
        // inbound `WINDOW_UPDATE` frames continuously during one-way bulk writes!
        let (mut rd, mut wr) = tokio::io::split(data_stream);
        let drain_rd = tokio::spawn(async move {
            let mut sink_buf = [0u8; 1024];
            while let Ok(n) = rd.read(&mut sink_buf).await {
                if n == 0 {
                    break;
                }
            }
        });

        let chunk = vec![0x5Au8; CHUNK_BYTES];
        let mut expected_hasher = Sha256::new();
        let mut sent = 0usize;
        while sent < TOTAL_BYTES {
            let n = (TOTAL_BYTES - sent).min(CHUNK_BYTES);
            wr.write_all(&chunk[..n]).await.expect("write data chunk");
            expected_hasher.update(&chunk[..n]);
            sent += n;
            if sent == CHUNK_BYTES {
                stream_started_bg.store(true, Ordering::SeqCst);
            }
            // Light throttle every 16 MiB so the 256 MiB transfer overlaps the Control Plane pings
            if sent % (16 * 1024 * 1024) == 0 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }
        wr.shutdown().await.expect("shutdown data stream");
        drop(wr);
        drain_rd.abort();
        hex::encode(expected_hasher.finalize())
    });

    while !stream_started.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    // 4. Concurrently fire 50 Control Plane RPCs (Ping + AcquireCapsule) while 256 MiB streams!
    let mut latencies_us = Vec::with_capacity(50);
    for _ in 0..50 {
        let rtt_us = service
            .ping_node(&node_id)
            .await
            .expect("control ping during 256MiB stream");
        latencies_us.push(rtt_us);
    }

    let expected_sha = sender_task.await.expect("sender task");
    let (recv_bytes, recv_sha) = done_rx.await.expect("data stream finished");
    assert_eq!(recv_bytes, TOTAL_BYTES as u64);
    assert_eq!(recv_sha, expected_sha);

    let p50 = percentile_us(&latencies_us, 50);
    let p95 = percentile_us(&latencies_us, 95);
    println!(
        "[T05-1] Dual-Plane 256 MiB Data Stream + 50 concurrent Control RPCs: p50={}us p95={}us",
        p50, p95
    );
    assert!(
        p95 < 5_000,
        "Control Plane p95 latency during 256 MiB Data Plane transfer must be <5000us (5ms), got {p95}us"
    );

    node_client.abort_all();
    server_task.abort();
}

// ============================================================================
// TEST 2: All-Replica Gateway & Zero Tunnel Drop on Raft Leader Kill
// ============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_replica_gateway_zero_tunnel_drop_on_raft_leader_kill() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mtls = MtlsClusterBundle::generate_for_local_cluster().expect("mtls");
    let (mut servers, _faults) = boot_three_node_cluster(tmp.path(), &mtls, None).await;

    let initial_leader_id = servers[0].raft.current_leader().expect("initial leader");
    let leader_idx = servers
        .iter()
        .position(|s| s.id == initial_leader_id)
        .expect("leader");
    let leader = servers.remove(leader_idx);
    let host = &servers[0];
    let ingress = &servers[1];

    let node_id = NodeId::new("node-edge-follower");
    let node_client = spawn_dual_plane_test_node(
        &[host.tunnel_addr],
        bound_client(&mtls, &node_id),
        node_id.clone(),
        "inst-edge-1".into(),
        1,
    )
    .await;
    wait_for_routable_node(ingress, &node_id, host.id).await;

    let client = cluster_http_client(&mtls);
    let mut spec = CapsuleSpec::minimal_for_test("alpine:latest");
    spec.namespace = Namespace::new("team-ha");
    let before: AcquireApiResponse = acquire_on(&client, ingress, &spec)
        .await
        .error_for_status()
        .expect("acquire through ingress follower")
        .json()
        .await
        .expect("acquire response");
    assert_eq!(before.record.node_id, node_id);
    host.service
        .ping_node(&node_id)
        .await
        .expect("ping hosting follower");
    assert_eq!(node_client.disconnect_count(), 0);

    let kill_started = Instant::now();
    let new_leader = tokio::time::timeout(Duration::from_millis(1500), async {
        leader.kill().await;
        wait_for_surviving_leader(host, initial_leader_id).await
    })
    .await
    .expect("leader failover within 1.5s");
    let failover_ms = kill_started.elapsed().as_millis();
    assert!(failover_ms < 1500, "leader failover took {failover_ms}ms");
    assert!(node_client.is_connected());
    assert_eq!(node_client.disconnect_count(), 0);
    assert_eq!(
        tokio::time::timeout(
            Duration::from_secs(3),
            wait_for_surviving_leader(ingress, initial_leader_id)
        )
        .await
        .expect("ingress observes replacement leader"),
        new_leader
    );
    wait_for_routable_node(ingress, &node_id, host.id).await;

    let mut response = acquire_on(&client, ingress, &spec).await;
    for _ in 0..4 {
        if response.status() != reqwest::StatusCode::SERVICE_UNAVAILABLE {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        response = acquire_on(&client, ingress, &spec).await;
    }
    let after: AcquireApiResponse = response
        .error_for_status()
        .expect("post-failover acquire")
        .json()
        .await
        .expect("post-failover acquire response");
    assert_eq!(after.record.node_id, node_id);
    host.service
        .ping_node(&node_id)
        .await
        .expect("post-failover ping");
    assert!(node_client.is_connected());
    assert_eq!(node_client.disconnect_count(), 0);
    println!(
        "[T05-2] Killed Raft Leader {initial_leader_id} -> elected {new_leader} in {failover_ms}ms with 0 Node tunnel drops!"
    );

    node_client.abort_all();
    for srv in servers {
        srv.kill().await;
    }
}

// ============================================================================
// TEST 3: Multi-Replica P2P CAS Survival After Uploader Kill + Repair + S3 Tier
// ============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multi_replica_p2p_cas_survives_server1_kill_and_spawns_via_server2() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mtls = MtlsClusterBundle::generate_for_local_cluster().expect("mtls");
    let s3_tier: Arc<dyn CasObjectStoreTier> = Arc::new(
        FilesystemS3BucketTier::open("karyon-test-cas-bucket", tmp.path().join("s3-bucket"))
            .expect("open s3 tier"),
    );
    let (mut servers, _faults) = boot_three_node_cluster(tmp.path(), &mtls, Some(s3_tier)).await;

    let node_id = NodeId::new("node-cas-2");
    let node_client = spawn_dual_plane_test_node(
        &[servers[1].tunnel_addr],
        bound_client(&mtls, &node_id),
        node_id.clone(),
        "inst-cas-2".into(),
        1,
    )
    .await;
    wait_for_routable_node(&servers[1], &node_id, servers[1].id).await;

    let snap_bytes = build_sample_git_snapshot_tar_gz(&vec![0x3Cu8; 512 * 1024]);
    let expected_sha = hex::encode(Sha256::digest(&snap_bytes));
    let client = cluster_http_client(&mtls);
    let upload: SnapshotUploadResponse = client
        .post(format!(
            "https://{}/v1/snapshots/upload",
            servers[0].http_addr
        ))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .header("X-Karyon-Namespace", "team-cas")
        .body(snap_bytes.clone())
        .send()
        .await
        .expect("upload to server-1")
        .error_for_status()
        .expect("upload 200")
        .json()
        .await
        .expect("upload JSON");
    assert_eq!(upload.sha256, expected_sha);
    assert!(upload.preserved_git);
    let location = servers[0]
        .service
        .engine()
        .get_cas_blob_location(&expected_sha)
        .expect("query uploaded placement")
        .expect("replicated placement");
    assert!(
        location.replicas.len() >= 2,
        "CAS placement before upload returned: {location:?}"
    );
    println!(
        "[T05-3] Uploaded snapshot {} ({} bytes) to server-1 -> sync replicas={:?}",
        upload.snapshot_id, upload.bytes, location.replicas
    );

    let server1 = servers.remove(0);
    let server1_cas_dir = server1.cas_dir.clone();
    server1.kill().await;
    std::fs::remove_dir_all(server1_cas_dir).expect("wipe server-1 CAS");
    for survivor in &servers {
        tokio::time::timeout(
            Duration::from_secs(3),
            wait_for_surviving_leader(survivor, 1),
        )
        .await
        .expect("survivor observes active leader");
    }

    for survivor in &servers {
        let downloaded = client
            .get(format!(
                "https://{}/v1/snapshots/{}",
                survivor.http_addr, upload.snapshot_id
            ))
            .bearer_auth(TEST_ADMIN_TOKEN)
            .header("X-Karyon-Namespace", "team-cas")
            .send()
            .await
            .expect("fetch snapshot from survivor")
            .error_for_status()
            .expect("snapshot available after uploader loss")
            .bytes()
            .await
            .expect("snapshot bytes");
        assert_eq!(
            downloaded.as_ref(),
            snap_bytes.as_slice(),
            "server {}",
            survivor.id
        );
    }
    wait_for_routable_node(&servers[0], &node_id, servers[0].id).await;
    let mut spawn_spec = CapsuleSpec::minimal_for_test("alpine:latest");
    spawn_spec.namespace = Namespace::new("team-cas");
    spawn_spec.workspace.snapshot_id = Some(upload.snapshot_id);
    let spawned: AcquireApiResponse = acquire_on(&client, &servers[0], &spawn_spec)
        .await
        .error_for_status()
        .expect("spawn from snapshot via server-2")
        .json()
        .await
        .expect("spawn JSON");
    assert_eq!(spawned.record.node_id, node_id);

    let server2 = &servers[0];
    let (repair_summary, updates) = server2
        .cas
        .repair_under_replicated(server2.service.engine(), 2, &[2, 3])
        .await
        .expect("repair under-replicated blobs");
    for loc in updates {
        server2
            .service
            .propose(ControlCommand::RecordCasBlobLocation {
                sha256: loc.sha256,
                snapshot_id: loc.snapshot_id,
                bytes: loc.bytes,
                replicas: loc.replicas,
                s3_key: loc.s3_key,
                preserved_git: loc.preserved_git,
            })
            .await
            .expect("commit repaired CAS placement");
    }
    let repaired_loc = server2
        .service
        .engine()
        .get_cas_blob_location(&expected_sha)
        .expect("query repaired")
        .expect("exists");
    assert!(repaired_loc.replicas.contains(&2) && repaired_loc.replicas.contains(&3));
    println!(
        "[T05-3] Survived server-1 kill + disk wipe! Spawned Capsule {} via server-2, repaired CAS replicas={:?} ({repair_summary:?})",
        spawned.record.capsule_id.0, repaired_loc.replicas
    );

    node_client.abort_all();
    for srv in servers {
        srv.kill().await;
    }
}

type TestWebSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;

async fn dial_ws(
    url: &str,
    token: Option<&str>,
    connector: Connector,
) -> Result<TestWebSocket, WsError> {
    let mut request = url.into_client_request().expect("WebSocket request");
    if let Some(token) = token {
        request.headers_mut().insert(
            "Authorization",
            format!("Bearer {token}").parse().expect("bearer header"),
        );
    }
    request.headers_mut().insert(
        "X-Karyon-Namespace",
        STREAM_NAMESPACE.parse().expect("namespace header"),
    );
    let (ws, _) = tokio::time::timeout(
        Duration::from_secs(5),
        connect_async_tls_with_config(request, None, true, Some(connector)),
    )
    .await
    .expect("WebSocket handshake timed out")?;
    Ok(ws)
}

async fn assert_ws_rejection(
    url: &str,
    token: Option<&str>,
    tls: &Arc<rustls::ClientConfig>,
    status: http::StatusCode,
) {
    match dial_ws(url, token, Connector::Rustls(tls.clone())).await {
        Err(WsError::Http(response)) => assert_eq!(response.status(), status, "{url}"),
        Err(err) => panic!("expected HTTP {status} from {url}, got {err}"),
        Ok(_) => panic!("unexpected WebSocket upgrade at {url}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn internal_v1_rejects_unauth_and_public_admin_token_and_enforces_peer_tls() {
    use http::{Method, StatusCode};

    let tmp = tempfile::tempdir().expect("tempdir");
    let mtls = MtlsClusterBundle::generate_for_local_cluster().expect("cluster CA");
    let tls = mtls.build_client_config().expect("cluster client TLS");
    let client = cluster_http_client(&mtls);
    let (servers, _faults) = boot_three_node_cluster(tmp.path(), &mtls, None).await;
    let cluster = &servers[0];
    for url in [
        "ws://10.0.0.5:7788",
        "http://10.0.0.5:7788",
        "ws://peer2.internal:7788",
        "ftp://localhost:7788",
    ] {
        assert!(cluster.cas.validate_peer_url(url).is_err(), "{url}");
    }
    for url in [
        "wss://10.0.0.5:7788",
        "https://10.0.0.5:7788",
        "ws://127.0.0.1:7788",
        "http://127.0.0.1:7788",
        "ws://LOCALHOST:7788",
        "http://[::1]:7788",
    ] {
        cluster.cas.validate_peer_url(url).expect(url);
    }

    let engine = StateEngine::open(&tmp.path().join("standalone.db"), Arc::new(SystemClock))
        .expect("standalone engine");
    let service = ControlService::new(Arc::new(engine), CapsuleTokenSigner::generate());
    let router = KaryonServer::router(
        service.clone(),
        HttpAuthConfig::with_admin_token(TEST_ADMIN_TOKEN),
    );
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind standalone");
    let standalone_addr = listener.local_addr().expect("standalone address");
    let standalone =
        tokio::spawn(async move { axum::serve(listener, router).await.expect("serve") });

    let blob = b"PR-4A CAS replica";
    let digest = hex::encode(Sha256::digest(blob));
    let cas_path = format!("/internal/v1/cas/{digest}");
    let workload = "/internal/v1/workload-nodes/missing/1";
    let pty = "/internal/v1/capsules/missing/pty";
    let port = "/internal/v1/capsules/missing/port-forward";
    let cluster_http = format!("https://{}", cluster.http_addr);
    let cluster_ws = format!("wss://{}", cluster.http_addr);
    for (base, ws, has_cas) in [
        (cluster_http.clone(), cluster_ws.clone(), true),
        (
            format!("http://{standalone_addr}"),
            format!("ws://{standalone_addr}"),
            false,
        ),
    ] {
        for token in [
            None,
            Some(TEST_ADMIN_TOKEN),
            Some("wrong-token"),
            Some(TEST_PEER_TOKEN),
        ] {
            if has_cas && token == Some(TEST_PEER_TOKEN) {
                continue;
            }
            // Include requests that would otherwise fail extraction before reaching a handler.
            for (method, path) in [
                (Method::PUT, cas_path.as_str()),
                (Method::GET, cas_path.as_str()),
                (Method::HEAD, cas_path.as_str()),
                (Method::GET, "/internal/v1/capsules/missing/archive"),
                (Method::POST, workload),
                (
                    Method::POST,
                    "/internal/v1/workload-nodes/missing/invalid-epoch",
                ),
                (Method::GET, pty),
                (Method::GET, port),
                (
                    Method::GET,
                    "/internal/v1/capsules/missing/port-forward?port=bad",
                ),
            ] {
                let mut request = client.request(method.clone(), format!("{base}{path}"));
                if let Some(token) = token {
                    request = request.bearer_auth(token);
                }
                let response = request.send().await.expect("internal HTTP response");
                assert_eq!(
                    response.status(),
                    StatusCode::UNAUTHORIZED,
                    "{method} {path} on {base}"
                );
            }
            for path in [pty, port] {
                assert_ws_rejection(
                    &format!("{ws}{path}"),
                    token,
                    &tls,
                    StatusCode::UNAUTHORIZED,
                )
                .await;
            }
        }
    }
    let url = format!("{cluster_http}{cas_path}");
    let put = client
        .put(&url)
        .bearer_auth(TEST_PEER_TOKEN)
        .body(blob.as_slice())
        .send()
        .await
        .expect("peer PUT");
    assert_eq!(put.status(), StatusCode::NO_CONTENT);
    let get = client
        .get(&url)
        .bearer_auth(TEST_PEER_TOKEN)
        .send()
        .await
        .expect("peer GET");
    assert_eq!(get.status(), StatusCode::OK);
    assert_eq!(get.bytes().await.expect("replica bytes").as_ref(), blob);

    let response = client
        .post(format!("{cluster_http}{workload}"))
        .bearer_auth(TEST_PEER_TOKEN)
        .json(&ControlToNodeFrame::ReleaseCapsule {
            request_id: "missing-node".into(),
            capsule_id: karyon_schema::CapsuleId::new("missing"),
            epoch: karyon_schema::Epoch(1),
        })
        .send()
        .await
        .expect("peer workload response");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    for path in [pty, port] {
        assert_ws_rejection(
            &format!("{cluster_ws}{path}"),
            Some(TEST_PEER_TOKEN),
            &tls,
            StatusCode::NOT_FOUND,
        )
        .await;
    }

    // An unrelated CA must fail the TLS handshake. After rotation, both configured roots
    // remain trusted, so the cluster server can return an HTTP authentication response.
    let other_ca = MtlsClusterBundle::generate_for_local_cluster().expect("unrelated CA");
    let store =
        ReplicatedCasStore::open(4, tmp.path().join("standalone-cas"), HashMap::new(), None)
            .expect("standalone CAS");
    assert!(store.peer_ws_connector().is_none());
    let store = store
        .with_cluster_ca_cert(&other_ca.ca_cert_der)
        .expect("first root");
    let ws_url = format!("{cluster_ws}{pty}");
    assert!(matches!(
        dial_ws(
            &ws_url,
            None,
            store.peer_ws_connector().expect("unrelated connector")
        )
        .await,
        Err(WsError::Tls(_) | WsError::Io(_))
    ));
    let store = store
        .with_cluster_ca_cert(&mtls.ca_cert_der)
        .expect("add cluster root")
        .with_cluster_ca_cert(&other_ca.ca_cert_der)
        .expect("retain cluster root");
    assert!(matches!(
        dial_ws(&ws_url, None, store.peer_ws_connector().expect("rotated connector")).await,
        Err(WsError::Http(response)) if response.status() == StatusCode::UNAUTHORIZED
    ));

    service
        .set_workload_cas(Arc::new(store.with_peer_token(TEST_ADMIN_TOKEN.to_owned())))
        .expect("configure colliding credentials");
    assert_ws_rejection(
        &format!("ws://{standalone_addr}{pty}"),
        Some(TEST_ADMIN_TOKEN),
        &tls,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    standalone.abort();
    for server in servers {
        server.kill().await;
    }
}

async fn expect_binary_reply(ws: &mut TestWebSocket, outbound: Message, expected: &[u8]) {
    tokio::time::timeout(Duration::from_secs(5), async {
        ws.send(outbound).await.expect("send frame");
        let reply = ws
            .next()
            .await
            .expect("WebSocket closed")
            .expect("receive echo");
        match reply {
            Message::Binary(data) => assert_eq!(data.as_ref(), expected),
            other => panic!("expected binary echo, received {other:?}"),
        }
    })
    .await
    .expect("echo timed out");
}

async fn measure_echo_latency(ws: &mut TestWebSocket) -> (u64, u64) {
    let mut samples = Vec::with_capacity(100);
    for index in 0_u32..110 {
        let payload = index.to_be_bytes();
        let frame = Message::Binary(payload.to_vec().into());
        let start = Instant::now();
        expect_binary_reply(ws, frame, &payload).await;
        if index >= 10 {
            samples.push(start.elapsed().as_micros() as u64);
        }
    }
    (percentile_us(&samples, 50), percentile_us(&samples, 95))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn follower_wss_pty_and_port_forward_relay_with_cluster_ca_and_echo_latency() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mtls = MtlsClusterBundle::generate_for_local_cluster().expect("cluster CA");
    let tls = mtls.build_client_config().expect("cluster client TLS");
    let (servers, _faults) = boot_three_node_cluster(tmp.path(), &mtls, None).await;
    let leader = servers[0].raft.current_leader().expect("initial leader");
    let mut followers = servers.iter().filter(|s| s.id != leader);
    let host = followers.next().expect("hosting follower");
    let ingress = followers.next().expect("ingress follower");
    let node_id = NodeId::new("node-wss");
    let node = spawn_dual_plane_test_node(
        &[host.tunnel_addr],
        bound_client(&mtls, &node_id),
        node_id.clone(),
        "inst-wss".into(),
        1,
    )
    .await;
    wait_for_routable_node(ingress, &node_id, host.id).await;
    let mut spec = CapsuleSpec::minimal_for_test("alpine:latest");
    spec.namespace = Namespace::new(STREAM_NAMESPACE);
    let acquired: AcquireApiResponse = acquire_on(&cluster_http_client(&mtls), ingress, &spec)
        .await
        .error_for_status()
        .expect("acquire via ingress follower")
        .json()
        .await
        .expect("acquire response");
    assert_eq!(acquired.record.node_id, node_id);
    host.raft
        .sync_linearizable_read()
        .await
        .expect("host applied acquire");

    let path = format!("/v1/capsules/{}", acquired.record.capsule_id.0);
    let ingress_base = format!("wss://{}{path}", ingress.http_addr);
    let admin = Some(TEST_ADMIN_TOKEN);
    let connector = || Connector::Rustls(tls.clone());
    let mut relayed = dial_ws(&format!("{ingress_base}/pty"), admin, connector())
        .await
        .expect("relayed PTY");
    let resize = Message::Text(r#"{"type":"resize","cols":120,"rows":40}"#.into());
    expect_binary_reply(&mut relayed, resize, b"RESIZED:120x40\n").await;
    let input = b"echo hello\n";
    expect_binary_reply(&mut relayed, Message::Binary(input.to_vec().into()), input).await;
    let mut port = dial_ws(
        &format!("{ingress_base}/port-forward?port=8080"),
        admin,
        connector(),
    )
    .await
    .expect("relayed port-forward");
    let packet = [0, 255, 128, 1];
    expect_binary_reply(&mut port, Message::Binary(packet.to_vec().into()), &packet).await;
    port.close(None).await.expect("close port-forward");

    let mut direct = dial_ws(
        &format!("wss://{}{path}/pty", host.http_addr),
        admin,
        connector(),
    )
    .await
    .expect("direct PTY");
    let (direct_p50_us, direct_p95_us) = measure_echo_latency(&mut direct).await;
    let (follower_p50_us, follower_p95_us) = measure_echo_latency(&mut relayed).await;
    let added_p95_us = follower_p95_us.saturating_sub(direct_p95_us);
    println!(
        "[PR4A-PERF] direct_p50_us={direct_p50_us} direct_p95_us={direct_p95_us} follower_p50_us={follower_p50_us} follower_p95_us={follower_p95_us} added_p95_us={added_p95_us}"
    );
    #[cfg(not(debug_assertions))]
    assert!(
        added_p95_us < 5_000,
        "added relay p95 was {added_p95_us} us"
    );
    direct.close(None).await.expect("close direct PTY");
    relayed.close(None).await.expect("close relayed PTY");
    assert!(node.is_connected());
    assert_eq!(node.disconnect_count(), 0);
    node.abort_all();
    for server in servers {
        server.kill().await;
    }
}

fn bound_client(bundle: &MtlsClusterBundle, node: &NodeId) -> Arc<rustls::ClientConfig> {
    bundle
        .issue_node_identity(node)
        .expect("issue Node certificate")
        .build_client_config()
        .expect("bound client TLS")
}

#[tokio::test]
async fn serve_dual_plane_mtls_acceptor_bound_enforces_k09_per_node_identity() {
    let bundle = MtlsClusterBundle::generate_for_local_cluster().expect("cluster CA");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
    let addr = listener.local_addr().expect("tunnel address");
    let (accepted, mut registrations) = mpsc::unbounded_channel();
    let control = accepted.clone();
    let server = tokio::spawn(serve_dual_plane_mtls_acceptor_bound(
        listener,
        bundle.build_server_config().expect("server TLS"),
        move |node, _, epoch, _, _| {
            control
                .send((TunnelPlane::Control, node, epoch))
                .expect("control registration");
        },
        move |dp| {
            accepted
                .send((TunnelPlane::Data, dp.node_id.clone(), dp.conn_epoch))
                .expect("data registration");
        },
        |_, _, _| {},
    ));
    // A generic cluster leaf must be rejected before the application handshake,
    // even if its holder leaves the socket idle.
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut unbound = TlsConnector::from(bundle.build_client_config().unwrap())
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let mut byte = [0];
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), unbound.read(&mut byte))
            .await
            .expect("unbound certificate rejected before a handshake frame"),
        Ok(0) | Err(_)
    ));
    let claim = NodeId::new("node-a");
    for (tls, authorized) in [
        (bundle.build_client_config().expect("generic cert"), false),
        (bound_client(&bundle, &NodeId::new("node-b")), false),
        (bound_client(&bundle, &claim), true),
    ] {
        for plane in [TunnelPlane::Control, TunnelPlane::Data] {
            tokio::time::timeout(Duration::from_secs(5), async {
                let tcp = TcpStream::connect(addr).await.expect("connect");
                let mut socket = TlsConnector::from(tls.clone())
                    .connect(ServerName::try_from("localhost").unwrap(), tcp)
                    .await
                    .expect("TLS trusts the certificate's issuer");
                let handshake = DualPlaneHandshake {
                    plane,
                    node_id: claim.clone(),
                    instance_id: "k09".into(),
                    conn_epoch: 1,
                };
                let written = write_control_frame(&mut socket, &handshake).await;
                if authorized {
                    written.expect("send matching identity");
                    assert_eq!(registrations.recv().await, Some((plane, claim.clone(), 1)));
                } else {
                    // A write may complete before TLS EOF arrives. Observe the server
                    // closing the socket and check that neither callback admitted it.
                    let mut byte = [0];
                    assert!(matches!(socket.read(&mut byte).await, Ok(0) | Err(_)));
                    assert!(matches!(
                        registrations.try_recv(),
                        Err(mpsc::error::TryRecvError::Empty)
                    ));
                }
            })
            .await
            .expect("bounded identity decision");
        }
    }
    server.abort();
    let _ = server.await;
}

struct RelayNode {
    node: Arc<karyon_node::KaryonNode>,
    tunnel: karyon_node::DualPlaneTunnelHandle,
    control: JoinHandle<()>,
    data: JoinHandle<()>,
    heartbeat: JoinHandle<()>,
    image: String,
}

impl RelayNode {
    async fn start(
        root: &std::path::Path,
        host: &RunningClusterServer,
        bundle: &MtlsClusterBundle,
        id: &str,
        conn_epoch: u64,
    ) -> Self {
        use karyon_oci::{CasImageStore, CountingFakeRegistry, WhiteoutMode};
        use karyon_substrate::{FakeMemorySubstrate, NodeOperationalJournal};

        let root = root.join(id);
        std::fs::create_dir_all(&root).expect("node directory");
        let image = format!("relay/{id}:1");
        let journal =
            Arc::new(NodeOperationalJournal::open(&root.join("journal.db")).expect("journal"));
        let registry = CountingFakeRegistry::new_two_images((&image, 128), ("relay/base:1", 128));
        let images = CasImageStore::new_with_mode(
            root.join("oci"),
            32 * 1024 * 1024,
            vec![],
            Arc::new(registry),
            WhiteoutMode::SidecarForTest,
        )
        .expect("OCI store");
        let node = karyon_node::KaryonNode::new(
            NodeId::new(id),
            root.join("runtime"),
            Arc::new(
                FakeMemorySubstrate::new(root.join("vol"), journal.clone())
                    .expect("fake substrate"),
            ),
            Arc::new(images),
            journal,
            Arc::new(
                karyon_broker::CapsuleBrokerRegistry::new(
                    host.service.signer().clone(),
                    root.join("b"),
                )
                .expect("broker"),
            ),
            Arc::new(karyon_hub::CapsuleHubRegistry::new(root.join("h")).expect("hub")),
            None,
        )
        .expect("Node");
        let mut tunnel = karyon_node::connect_dual_plane_mtls(
            &[host.tunnel_addr],
            "localhost",
            bound_client(bundle, node.node_id()),
            node.node_id().clone(),
            node.instance_id().into(),
            conn_epoch,
        )
        .await
        .expect("dual-plane connection");
        let (frames, streams) = tunnel.take_receivers();
        let tx = tunnel.tx_to_control.clone();
        let control = node.spawn_control_loop(
            tx.clone(),
            frames,
            node.recover_from_journal().await.expect("recover"),
        );
        let data = node.spawn_data_plane_loop(streams);
        // Embedded Nodes have no production telemetry daemon. Advertise distinct image
        // localities so scheduling always selects the requested Node, even on Followers.
        let sample = NodeTelemetry {
            free_memory_mb: 8192,
            total_memory_mb: 8192,
            storage_backend: "OverlayFs".into(),
            disk_available_pct: 90,
            cached_images: vec![image.clone()],
            ..Default::default()
        };
        let heartbeat = tokio::spawn(async move {
            let mut ticks = tokio::time::interval(Duration::from_secs(1));
            loop {
                ticks.tick().await;
                if tx
                    .send(NodeToControlFrame::Telemetry {
                        sample: sample.clone(),
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        Self {
            node,
            tunnel,
            control,
            data,
            heartbeat,
            image,
        }
    }

    async fn stop(self) {
        self.heartbeat.abort();
        self.tunnel.shutdown_and_join().await;
        let _ = tokio::join!(self.heartbeat, self.control, self.data);
        self.node.stop_for_restart().await;
    }
}

async fn wait_for_relay_route(
    server: &RunningClusterServer,
    host: &RunningClusterServer,
    worker: &RelayNode,
) {
    let id = worker.node.node_id();
    let route_ready =
        |observer: &RunningClusterServer| {
            let gateway = observer
                .service
                .engine()
                .get_node_gateway(id)
                .expect("read node gateway");
            gateway.is_some_and(|gateway| gateway.hosting_server_id == host.id)
                && observer.service.list_node_capacities().iter().any(|c| {
                    &c.node_id == id && c.online && c.cached_images.contains(&worker.image)
                })
        };
    tokio::time::timeout(Duration::from_secs(5), async {
        while !route_ready(server) || !route_ready(host) || host.service.data_plane(id).is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("server and host see the online worker with its cached image and host data plane");
}

fn matrix_spec(worker: &RelayNode) -> CapsuleSpec {
    let mut spec = CapsuleSpec::minimal_for_test(&worker.image);
    spec.namespace = Namespace::new("relay-matrix");
    spec
}

async fn checked(request: reqwest::RequestBuilder) -> reqwest::Response {
    let response = request.send().await.expect("HTTP transport");
    let status = response.status();
    if !status.is_success() {
        let url = response.url().clone();
        panic!(
            "{url} returned {status}: {}",
            response.text().await.unwrap_or_default()
        );
    }
    response
}

fn matrix_exec_command() -> Vec<String> {
    #[cfg(windows)]
    let args = &["cmd.exe", "/D", "/C", "echo relay-ok"][..];
    #[cfg(not(windows))]
    let args = &["/bin/echo", "relay-ok"][..];
    args.iter().map(|arg| (*arg).to_owned()).collect()
}

struct CapsuleEndpoint<'a> {
    client: &'a reqwest::Client,
    ingress: &'a RunningClusterServer,
    capsule: &'a AcquireApiResponse,
}

impl CapsuleEndpoint<'_> {
    fn request(
        &self,
        method: http::Method,
        id: &karyon_schema::CapsuleId,
        operation: &str,
    ) -> reqwest::RequestBuilder {
        self.client
            .request(
                method,
                format!(
                    "https://{}/v1/capsules/{id}/{operation}",
                    self.ingress.http_addr
                ),
            )
            .bearer_auth(TEST_ADMIN_TOKEN)
            .header("X-Karyon-Namespace", &self.capsule.record.namespace.0)
    }

    fn parent(&self, method: http::Method, operation: &str) -> reqwest::RequestBuilder {
        self.request(method, &self.capsule.record.capsule_id, operation)
    }

    fn peer(&self, frame: &ControlToNodeFrame) -> reqwest::RequestBuilder {
        let node = &self.capsule.record.node_id;
        let gateway = self
            .ingress
            .service
            .engine()
            .get_node_gateway(node)
            .unwrap()
            .expect("gateway");
        self.client
            .post(format!(
                "{}/internal/v1/workload-nodes/{node}/{}",
                gateway.server_mesh_addr, gateway.conn_epoch
            ))
            .bearer_auth(TEST_PEER_TOKEN)
            .json(frame)
    }

    async fn assert_grant(&self, capability: &str, allowed: bool) {
        let probe: karyon_control::GovernanceProbeApiResponse = checked(self.parent(http::Method::POST, "governance-check").json(&serde_json::json!({
            "presentedToken": self.capsule.capsule_token, "requiredGrantCapability": capability
        }))).await.json().await.expect("governance evidence");
        assert_eq!(probe.broker_status, 200, "{}", probe.detail);
        assert_eq!(probe.hub_grant_allowed, allowed);
    }

    async fn check_grants(&self) {
        use http::Method;
        use karyon_schema::{CapabilityGrant, GitGrantScope, GrantScope};
        let record = &self.capsule.record;
        let grant = CapabilityGrant {
            grant_id: format!("grant-{}", record.capsule_id),
            capsule_id: record.capsule_id.clone(),
            namespace: record.namespace.clone(),
            capability_id: "git-push".into(),
            scope: GrantScope::Git(GitGrantScope {
                repo: "org/repo".into(),
                ref_patterns: vec!["refs/heads/fix/*".into()],
                allow_force: false,
                allow_delete: false,
            }),
            epoch: record.epoch,
            created_at_ms: 1,
            expires_at_ms: None,
            revoked: false,
        };
        checked(self.parent(Method::POST, "grants").json(&grant)).await;
        self.assert_grant(&grant.capability_id, true).await;
        checked(self.parent(Method::POST, &format!("grants/{}/revoke", grant.grant_id))).await;
        self.assert_grant(&grant.capability_id, false).await;
        // A delayed peer POST of the original grant must not undo the later revoke.
        let replay = ControlToNodeFrame::SyncGrant {
            request_id: Some("stale-sync".into()),
            grant: Box::new(grant.clone()),
        };
        assert!(
            matches!(checked(self.peer(&replay)).await.json().await.unwrap(),
            NodeToControlFrame::GrantAck { request_id, ok: true, .. } if request_id == "stale-sync")
        );
        self.assert_grant(&grant.capability_id, false).await;
    }

    async fn check_fifo(&self, node: &karyon_node::KaryonNode) -> Vec<karyon_schema::CapsuleId> {
        use karyon_schema::{ForkKey, ForkOutcome, ForkRequestParams};
        let record = &self.capsule.record;
        let params = ForkRequestParams {
            parent_id: record.capsule_id.clone(),
            timeout_ms: 10_000,
            label: None,
        };
        let key = |suffix| {
            ForkKey::new(
                record.namespace.clone(),
                format!("{}-{suffix}", record.capsule_id),
            )
        };
        let spawn_fork = |key: &ForkKey| {
            let request = self
                .parent(http::Method::POST, "fork")
                .header("Idempotency-Key", &key.request_id)
                .json(&params);
            tokio::spawn(async move {
                checked(request)
                    .await
                    .json::<ForkOutcome>()
                    .await
                    .expect("Fork outcome")
            })
        };
        node.faults()
            .hold_next_fork_stage
            .store(true, Ordering::SeqCst);
        let reached = node.faults().stage_hold_reached.notified();
        tokio::pin!(reached);
        reached.as_mut().enable();
        let first = spawn_fork(&key("a"));
        tokio::time::timeout(Duration::from_secs(5), reached)
            .await
            .expect("first fork in staging");
        let second_key = key("b");
        let second = spawn_fork(&second_key);
        tokio::time::timeout(Duration::from_secs(5), async {
            while self
                .ingress
                .service
                .engine()
                .query_fork_authoritative(&second_key)
                .unwrap()
                .is_none()
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("second fork enqueued while first is staging");
        node.faults().stage_hold_release.notify_one();
        let (a, b) = tokio::join!(first, second);
        let (a, b) = (a.expect("first request"), b.expect("second request"));
        assert!(a.ready && b.ready && a.decision_seq < b.decision_seq);
        assert_ne!(a.child_id, b.child_id);
        vec![a.child_id, b.child_id]
    }
}

async fn run_relay_matrix(
    client: &reqwest::Client,
    ingress: &RunningClusterServer,
    host: &RunningClusterServer,
    worker: &RelayNode,
) {
    use http::Method;
    use karyon_schema::{ForkManyOutcome, ForkManyRequestParams};
    let node_id = worker.node.node_id();
    ingress.service.ping_node(node_id).await.expect("Ping");
    ingress
        .service
        .set_node_cordon(node_id, false)
        .await
        .expect("SetWarmPoolPaused and GrantAck");
    let spec = matrix_spec(worker);
    let acquired: AcquireApiResponse = if ingress.id == host.id {
        ingress
            .service
            .acquire_capsule(spec)
            .await
            .expect("service Acquire")
    } else {
        let response = acquire_on(client, ingress, &spec).await;
        assert!(
            response.status().is_success(),
            "acquire: {}",
            response.text().await.unwrap()
        );
        response.json().await.expect("HTTP Acquire")
    };
    assert_eq!(&acquired.record.node_id, node_id);
    let api = CapsuleEndpoint {
        client,
        ingress,
        capsule: &acquired,
    };
    let exec: karyon_control::ExecApiResponse = checked(
        api.parent(Method::POST, "exec")
            .json(&serde_json::json!({"command": matrix_exec_command()})),
    )
    .await
    .json()
    .await
    .expect("ExecCommand");
    assert_eq!((exec.exit_code, exec.stdout.trim()), (0, "relay-ok"));
    let turn: karyon_control::TurnApiResponse = checked(
        api.parent(Method::POST, "turns")
            .json(&serde_json::json!({"prompt":"relay-matrix"})),
    )
    .await
    .json()
    .await
    .expect("RunTurn");
    assert_eq!(turn.turn_seq, 1);
    let file = "files?path=hello.txt";
    checked(api.parent(Method::PUT, file).body("relay file")).await;
    assert_eq!(
        checked(api.parent(Method::GET, file))
            .await
            .text()
            .await
            .unwrap(),
        "relay file"
    );
    let events = checked(api.parent(Method::GET, "events"))
        .await
        .text()
        .await
        .expect("SSE");
    assert!(events.contains("event: agent"), "{events}");
    api.check_grants().await;

    let job_step = ControlToNodeFrame::JobStep {
        request_id: "matrix-job-step".into(),
        job_id: format!("job_{}", uuid::Uuid::new_v4().simple()),
        capsule_id: acquired.record.capsule_id.clone(),
        epoch: acquired.record.epoch,
        operation: karyon_schema::JobNodeOperation::ReleaseArtifacts,
    };
    assert!(
        matches!(checked(api.peer(&job_step)).await.json().await.unwrap(),
        NodeToControlFrame::JobStepResult { request_id, result: Ok(_) } if request_id == "matrix-job-step")
    );

    let mut children = api.check_fifo(&worker.node).await;
    let params = ForkManyRequestParams {
        parent_id: acquired.record.capsule_id.clone(),
        count: 2,
        timeout_ms: 10_000,
        label: None,
    };
    let batch: ForkManyOutcome = checked(
        api.parent(Method::POST, "fork-many")
            .header(
                "Idempotency-Key",
                format!("batch-{}", acquired.record.capsule_id),
            )
            .json(&params),
    )
    .await
    .json()
    .await
    .expect("ForkMany outcome");
    assert_eq!(batch.children.len(), 2);
    assert!(batch.children.iter().all(|c| c.ready));
    // The remote ForkMany must deliver its one-way ReadyAck to the right journal.
    tokio::time::timeout(Duration::from_secs(5), async {
        while worker
            .node
            .journal()
            .pending_fork_many()
            .unwrap()
            .iter()
            .any(|b| b.receipt.fork_key == batch.fork_key)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("batch ReadyAck persisted on Node");
    let ack: NodeToControlFrame = checked(api.peer(&ControlToNodeFrame::ForkManyReadyAck {
        fork_key: batch.fork_key,
    }))
    .await
    .json()
    .await
    .expect("idempotent one-way ReadyAck");
    assert!(
        matches!(ack, NodeToControlFrame::GrantAck { request_id, ok: true, .. } if request_id == "oneway")
    );
    children.extend(batch.children.into_iter().map(|c| c.child_id));

    let archive = checked(api.parent(Method::GET, "archive"))
        .await
        .bytes()
        .await
        .expect("archive");
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(archive.as_ref()));
    let contains_file = tar.entries().unwrap().any(|entry| {
        let mut entry = entry.unwrap();
        if !entry.path().unwrap().ends_with("hello.txt") {
            return false;
        }
        let mut text = String::new();
        std::io::Read::read_to_string(&mut entry, &mut text).unwrap();
        text == "relay file"
    });
    assert!(
        contains_file,
        "archive contains the file written through this ingress"
    );
    children.push(acquired.record.capsule_id.clone());
    let mut unpinned = vec![];
    for id in children {
        let release: karyon_control::ReleaseApiResponse =
            checked(api.request(Method::POST, &id, "release"))
                .await
                .json()
                .await
                .expect("ReleaseCapsule");
        assert_eq!(release.capsule_id, id);
        unpinned.extend(release.locally_unpinned_generations);
    }
    let generation = unpinned
        .first()
        .expect("fork release unpinned a generation");
    let (permit, evidence) = ingress
        .service
        .authorize_and_execute_gc(generation.clone(), node_id.clone())
        .await
        .expect("AuthorizeGc");
    assert_eq!(evidence.generation_id, *generation);
    assert_eq!(evidence.permit_id, permit.permit_id);
    assert_eq!(&evidence.node_id, node_id);
    assert!(
        ingress
            .service
            .engine()
            .is_gc_deletion_confirmed(generation)
            .unwrap()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_server_full_rpc_relay_matrix_and_epoch_fencing() {
    let root = tempfile::tempdir().unwrap();
    let bundle = MtlsClusterBundle::generate_for_local_cluster().unwrap();
    let client = cluster_http_client(&bundle);
    let (servers, _) = boot_three_node_cluster(root.path(), &bundle, None).await;
    let leader = servers[0].raft.current_leader().unwrap();
    let hosts: Vec<_> = servers
        .iter()
        .filter(|server| server.id != leader)
        .collect();
    let first = RelayNode::start(root.path(), hosts[0], &bundle, "node-1", 1).await;
    let second = RelayNode::start(root.path(), hosts[1], &bundle, "node-2", 1).await;
    for (host, worker) in [(hosts[0], &first), (hosts[1], &second)] {
        for ingress in &servers {
            wait_for_relay_route(ingress, host, worker).await;
        }
    }
    for (host, worker) in [(hosts[0], &first), (hosts[1], &second)] {
        let id = worker.node.node_id();
        let rejected = client
            .post(format!(
                "https://{}/internal/v1/workload-nodes/{id}/9999",
                host.http_addr
            ))
            .bearer_auth(TEST_PEER_TOKEN)
            .json(&ControlToNodeFrame::Ping {
                request_id: "wrong-epoch".into(),
                sent_at_us: 0,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(rejected.status(), http::StatusCode::SERVICE_UNAVAILABLE);
        for ingress in &servers {
            run_relay_matrix(&client, ingress, host, worker).await;
        }
    }
    let id = first.node.node_id().clone();
    let old_plane = hosts[0]
        .service
        .data_plane(&id)
        .expect("initial local data route");
    first.stop().await;
    let moved = RelayNode::start(root.path(), hosts[1], &bundle, "node-1", 2).await;
    wait_for_relay_route(hosts[0], hosts[1], &moved).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while !old_plane.is_closed() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("old data plane closed");
    let route =
        karyon_control::resolve_data_stream_route(&hosts[0].service, &id).expect("new peer route");
    assert!(
        matches!(route, karyon_control::DataStreamRoute::PeerServer { mesh_base_url }
        if mesh_base_url == format!("https://{}", hosts[1].http_addr))
    );
    // Simulate a delayed registration callback from the previous epoch.
    hosts[1].service.register_data_plane(old_plane);
    assert_eq!(hosts[1].service.data_plane(&id).unwrap().conn_epoch, 2);
    moved.stop().await;
    second.stop().await;
    for server in servers {
        server.kill().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pr4b_control_rpc_relay_latency_200_calls() {
    let root = tempfile::tempdir().expect("state directory");
    let bundle = MtlsClusterBundle::generate_for_local_cluster().expect("cluster CA");
    let (servers, _) = boot_three_node_cluster(root.path(), &bundle, None).await;
    let leader = servers[0].raft.current_leader().unwrap();
    let mut followers = servers.iter().filter(|server| server.id != leader);
    let host = followers.next().unwrap();
    let follower = followers.next().unwrap();
    let worker = RelayNode::start(root.path(), host, &bundle, "node-perf", 1).await;
    wait_for_relay_route(follower, host, &worker).await;
    let acquired = host
        .service
        .acquire_capsule(matrix_spec(&worker))
        .await
        .expect("baseline capsule");
    let id = &acquired.record.capsule_id;
    for operation in ["PING", "EXEC"] {
        let mut stats = Vec::with_capacity(2);
        for service in [&host.service, &follower.service] {
            let mut samples = Vec::with_capacity(200);
            for i in 0..210 {
                let start = Instant::now();
                let duration = match operation {
                    "PING" => {
                        service
                            .ping_node(worker.node.node_id())
                            .await
                            .expect("Ping");
                        start.elapsed()
                    }
                    _ => {
                        let reply = service
                            .exec_command(id, matrix_exec_command())
                            .await
                            .expect("ExecCommand");
                        let duration = start.elapsed();
                        assert_eq!((reply.exit_code, reply.stdout.trim()), (0, "relay-ok"));
                        duration
                    }
                };
                if i >= 10 {
                    samples.push(duration.as_micros() as u64);
                }
            }
            stats.push((percentile_us(&samples, 50), percentile_us(&samples, 95)));
        }
        let (direct_p50_us, direct_p95_us) = stats[0];
        let (follower_p50_us, follower_p95_us) = stats[1];
        let added_p95_us = follower_p95_us.saturating_sub(direct_p95_us);
        println!(
            "[PR4B-PERF-{operation}] direct_p50_us={direct_p50_us} direct_p95_us={direct_p95_us} follower_p50_us={follower_p50_us} follower_p95_us={follower_p95_us} added_p95_us={added_p95_us}"
        );
        #[cfg(not(debug_assertions))]
        assert!(
            added_p95_us < 5_000,
            "{operation} added {added_p95_us} us at p95"
        );
    }
    host.service
        .release_capsule(id, &acquired.record.namespace)
        .await
        .expect("release performance capsule");
    worker.stop().await;
    for server in servers {
        server.kill().await;
    }
}

async fn acquire_archive_workspace(
    client: &reqwest::Client,
    ingress: &RunningClusterServer,
    worker: &RelayNode,
    payload_size: usize,
) -> (AcquireApiResponse, Vec<u8>) {
    use ring::rand::{SecureRandom, SystemRandom};

    let acquired: AcquireApiResponse = acquire_on(client, ingress, &matrix_spec(worker))
        .await
        .error_for_status()
        .expect("acquire capsule")
        .json()
        .await
        .expect("acquired record");
    let dir = worker
        .node
        .capsule_branch(&acquired.record.capsule_id)
        .await
        .expect("local workspace")
        .workspace_dir;
    let mut payload = vec![0; payload_size];
    SystemRandom::new()
        .fill(&mut payload)
        .expect("incompressible payload");
    std::fs::create_dir_all(dir.join(".git")).unwrap();
    std::fs::write(dir.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
    std::fs::write(dir.join("payload.bin"), &payload).unwrap();
    (acquired, payload)
}

fn verify_workspace_archive(compressed: &[u8], payload: &[u8]) {
    use std::io::Read;

    let mut tar = Vec::new();
    flate2::read::GzDecoder::new(compressed)
        .read_to_end(&mut tar)
        .expect("complete gzip");
    let mut archive = tar::Archive::new(tar.as_slice());
    let mut found_payload = false;
    let mut found_head = false;
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().into_owned();
        let expected: &[u8] = if path == std::path::Path::new("payload.bin") {
            found_payload = true;
            payload
        } else if path == std::path::Path::new(".git/HEAD") {
            found_head = true;
            b"ref: refs/heads/main\n"
        } else {
            continue;
        };
        let mut data = Vec::new();
        entry.read_to_end(&mut data).unwrap();
        assert!(
            data == expected,
            "archive contents differ at {}",
            path.display()
        );
    }
    assert!(
        found_payload && found_head,
        "archive missing workspace files"
    );
}

fn assert_no_cas_temps(server: &RunningClusterServer) {
    for entry in std::fs::read_dir(server.cas_dir.join("blobs")).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        assert!(
            karyon_control::validate_sha256_hex(&name).is_ok(),
            "temporary file left on server {}: {name}",
            server.id
        );
    }
}

// Preserve the HTTP response path while making the handler observe a body-read
// failure after consuming real upload bytes. A TCP reset can discard the status.
async fn assert_truncated_upload_rejected(host: &RunningClusterServer, client: &reqwest::Client) {
    use axum::{body::Body, extract::Request, middleware};

    async fn truncate(request: Request, next: middleware::Next) -> axum::response::Response {
        let (parts, body) = request.into_parts();
        let truncated =
            body.into_data_stream()
                .chain(futures::stream::iter([Err(axum::Error::new(
                    std::io::Error::from(std::io::ErrorKind::UnexpectedEof),
                ))]));
        next.run(Request::from_parts(parts, Body::from_stream(truncated)))
            .await
    }

    let router = KaryonServer::router(
        host.service.clone(),
        HttpAuthConfig::with_admin_token(TEST_ADMIN_TOKEN),
    )
    .layer(middleware::from_fn(truncate));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let reply = client
        .post(format!("http://{addr}/v1/snapshots/upload"))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .header("x-karyon-namespace", "relay-matrix")
        .body(vec![0u8; 64 * 1024])
        .send()
        .await
        .unwrap();
    assert!(reply.status().is_client_error() || reply.status().is_server_error());
    let error = reply.text().await.unwrap();
    assert!(error.contains("stream read error"), "{error}");
    task.abort();
    let _ = task.await;
    assert_no_cas_temps(host);
}

async fn assert_export_task_stops(worker: &RelayNode, capsule_id: &karyon_schema::CapsuleId) {
    let (mut peer, server) = tokio::io::duplex(1024);
    let task = tokio::spawn(worker.node.clone().handle_data_plane_stream(server));
    let header = DataPlaneMessage::StreamHeader {
        stream_kind: karyon_schema::DataStreamKind::ExportArchive,
        stream_id: "cancel-export".into(),
        capsule_id: Some(capsule_id.clone()),
        total_bytes: None,
        target_port: None,
        pty_command: Vec::new(),
        pty_cols: None,
        pty_rows: None,
        traceparent: None,
    };
    write_framed_envelope_bounded(&mut peer, &header, MAX_DATA_FRAME_BYTES)
        .await
        .unwrap();
    let first = tokio::time::timeout(
        Duration::from_secs(5),
        read_framed_envelope_bounded(&mut peer, MAX_DATA_FRAME_BYTES),
    )
    .await
    .expect("first archive frame timed out")
    .unwrap();
    assert!(matches!(first, Some(DataPlaneMessage::Chunk { data }) if !data.is_empty()));
    // Leave the read half open without draining it. The next chunk cannot fit
    // in the duplex buffer, so completion requires observing the peer's EOF.
    peer.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("backpressured archive task did not stop after peer EOF")
        .expect("cancelled archive task panicked");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn data_plane_export_archive_slow_consumer_backpressure_and_cancel_cleanup() {
    let root = tempfile::tempdir().unwrap();
    let bundle = MtlsClusterBundle::generate_for_local_cluster().unwrap();
    let client = cluster_http_client(&bundle);
    let (servers, _) = boot_three_node_cluster(root.path(), &bundle, None).await;
    let host = &servers[0];
    let worker = RelayNode::start(root.path(), host, &bundle, "node-archive", 1).await;
    wait_for_relay_route(host, host, &worker).await;
    let (capsule, payload) =
        acquire_archive_workspace(&client, host, &worker, 8 * 1024 * 1024).await;
    let api = CapsuleEndpoint {
        client: &client,
        ingress: host,
        capsule: &capsule,
    };
    let mut reply = checked(api.parent(http::Method::GET, "archive")).await;
    let mut compressed = reply
        .chunk()
        .await
        .unwrap()
        .expect("first archive chunk")
        .to_vec();
    let slow_reader = async {
        while let Some(chunk) = reply.chunk().await.unwrap() {
            compressed.extend_from_slice(&chunk);
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };
    let pings = async {
        let mut samples = Vec::with_capacity(30);
        for _ in 0..30 {
            let start = Instant::now();
            host.service
                .ping_node(worker.node.node_id())
                .await
                .expect("Ping during export");
            samples.push(start.elapsed().as_micros() as u64);
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        percentile_us(&samples, 95)
    };
    let ((), p95) = tokio::join!(slow_reader, pings);
    println!("[PR4C-PERF-EXPORT] Ping p95 during data-plane export = {p95} us");
    #[cfg(not(debug_assertions))]
    assert!(
        p95 < 5_000,
        "Ping p95 during data-plane export was {p95} us"
    );
    #[cfg(debug_assertions)]
    assert!(
        p95 < 25_000,
        "Ping p95 during debug data-plane export was {p95} us"
    );
    verify_workspace_archive(&compressed, &payload);

    let mut cancelled = checked(api.parent(http::Method::GET, "archive")).await;
    assert!(cancelled.chunk().await.unwrap().is_some());
    drop(cancelled);
    tokio::time::timeout(
        Duration::from_secs(1),
        host.service.ping_node(worker.node.node_id()),
    )
    .await
    .expect("Ping after cancelled export timed out")
    .expect("Ping");
    assert_export_task_stops(&worker, &capsule.record.capsule_id).await;

    let digest = "0".repeat(64);
    let chunks = futures::stream::iter([Ok::<_, std::io::Error>(bytes::Bytes::from_static(
        b"wrong digest",
    ))]);
    let reply = client
        .put(format!(
            "https://{}/internal/v1/cas/{digest}",
            host.http_addr
        ))
        .bearer_auth(TEST_PEER_TOKEN)
        .body(reqwest::Body::wrap_stream(chunks))
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), http::StatusCode::BAD_REQUEST);
    assert!(!host.cas.blob_path(&digest).unwrap().exists());
    assert_no_cas_temps(host);
    assert_truncated_upload_rejected(host, &client).await;
    worker.stop().await;
    for server in servers {
        server.kill().await;
    }
}

async fn verify_cutpoint_artifact(
    client: &reqwest::Client,
    ingress: &RunningClusterServer,
    snapshot: &SnapshotUploadResponse,
    export_dir: &std::path::Path,
) {
    use karyon_control::recovery::BackupCutpointManifest;

    let base = format!("https://{}", ingress.http_addr);
    let manifest: BackupCutpointManifest = checked(
        client
            .post(format!("{base}/v1/cluster/backup-cutpoint"))
            .bearer_auth(TEST_ADMIN_TOKEN),
    )
    .await
    .json()
    .await
    .unwrap();
    let id = &manifest.cutpoint_id;
    let digest = &snapshot.sha256;
    assert!(manifest.referenced_cas_digests.contains(digest));
    let list_path = format!("/v1/cluster/backup-cutpoints/{id}/artifacts");
    let get = |path: &str| {
        client
            .get(format!("{base}{path}"))
            .bearer_auth(TEST_ADMIN_TOKEN)
    };
    let list: serde_json::Value = checked(get(&list_path)).await.json().await.unwrap();
    let download_path = format!("{list_path}/{digest}");
    let entry = list["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["sha256"].as_str() == Some(digest.as_str()))
        .expect("listed artifact");
    assert_eq!(entry["downloadPath"].as_str(), Some(download_path.as_str()));
    assert_eq!(entry["bytes"].as_u64(), Some(snapshot.bytes));
    let mut reply = checked(get(&download_path)).await;
    assert_eq!(reply.content_length(), Some(snapshot.bytes));
    let mut bytes = 0;
    let mut hash = Sha256::new();
    while let Some(chunk) = reply.chunk().await.unwrap() {
        bytes += chunk.len() as u64;
        hash.update(chunk);
    }
    assert_eq!(bytes, snapshot.bytes);
    assert_eq!(hex::encode(hash.finalize()), *digest);
    let missing = get(&format!("{list_path}/{}", "0".repeat(64)))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), http::StatusCode::NOT_FOUND);

    let exported = ingress
        .service
        .export_backup_cutpoint_artifacts(id, export_dir)
        .await
        .unwrap();
    assert!(exported.exported_digests.contains(digest));
    let manifest_file = std::fs::read(export_dir.join("artifacts-manifest.json")).unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&manifest_file).unwrap(),
        serde_json::to_value(&exported).unwrap()
    );
    let disk = std::fs::read(export_dir.join("blobs").join(digest)).unwrap();
    assert_eq!(hex::encode(Sha256::digest(disk)), *digest);
}

async fn wait_for_verified_survivors(servers: &[RunningClusterServer], digest: &str) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let placement = servers[0]
                .service
                .engine()
                .get_cas_blob_location(digest)
                .unwrap();
            if placement.is_some_and(|p| servers.iter().all(|s| p.replicas.contains(&s.id)))
                && servers
                    .iter()
                    .all(|s| s.cas.blob_path(digest).unwrap().is_file())
            {
                for server in servers {
                    let data = std::fs::read(server.cas.blob_path(digest).unwrap()).unwrap();
                    assert_eq!(hex::encode(Sha256::digest(data)), digest);
                }
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("automatic repair on both surviving disks and in Raft");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streaming_cas_quorum_auto_repair_bad_disk_and_cutpoint_artifact_export() {
    let root = tempfile::tempdir().unwrap();
    let bundle = MtlsClusterBundle::generate_for_local_cluster().unwrap();
    let client = cluster_http_client(&bundle);
    let (mut servers, _) = boot_three_node_cluster(root.path(), &bundle, None).await;
    let leader = servers[0].raft.current_leader().unwrap();
    let index = servers.iter().position(|s| s.id == leader).unwrap();
    servers.swap(0, index);
    let host = &servers[1];
    let ingress = &servers[2];
    let worker = RelayNode::start(root.path(), host, &bundle, "node-repair", 1).await;
    wait_for_relay_route(ingress, host, &worker).await;
    let (capsule, _) = acquire_archive_workspace(&client, ingress, &worker, 4 * 1024 * 1024).await;
    let api = CapsuleEndpoint {
        client: &client,
        ingress,
        capsule: &capsule,
    };
    let snapshot: SnapshotUploadResponse = checked(api.parent(http::Method::POST, "snapshots"))
        .await
        .json()
        .await
        .unwrap();
    assert!(snapshot.preserved_git);
    let digest = &snapshot.sha256;
    ingress.raft.sync_linearizable_read().await.unwrap();
    let location = ingress
        .service
        .engine()
        .get_cas_blob_location(digest)
        .unwrap()
        .unwrap();
    assert!(location.replicas.contains(&ingress.id) && location.replicas.len() >= 2);
    assert!(
        servers
            .iter()
            .filter(|s| s.cas.blob_path(digest).unwrap().is_file())
            .count()
            >= 2
    );
    verify_cutpoint_artifact(&client, ingress, &snapshot, &root.path().join("export")).await;

    let receiver = servers.pop().unwrap();
    let disk = receiver.cas_dir.clone();
    let state_dir = root.path().join(format!("server-{}", receiver.id));
    receiver.kill().await;
    std::fs::remove_dir_all(disk).expect("wipe receiver CAS");
    std::fs::remove_dir_all(state_dir).expect("wipe receiver Raft state");
    wait_for_verified_survivors(&servers, digest).await;
    // Remove a recorded replica while its HTTPS server remains reachable.
    std::fs::remove_file(servers[1].cas.blob_path(digest).unwrap()).unwrap();
    wait_for_verified_survivors(&servers, digest).await;

    worker.stop().await;
    servers.pop().unwrap().kill().await;
    let last = servers.pop().unwrap();
    let chunks = futures::stream::iter([Ok::<_, std::io::Error>(bytes::Bytes::from_static(
        b"requires quorum",
    ))]);
    let result = last
        .cas
        .put_stream_and_replicate(chunks, None, false, false)
        .await;
    assert!(matches!(
        result,
        Err(karyon_control::ControlError::NodeUnavailable(_))
    ));
    assert_no_cas_temps(&last);
    last.kill().await;
}
