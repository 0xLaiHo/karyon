use karyon_broker::{CapsuleBrokerRegistry, CapsuleTokenSigner};
use karyon_control::{
    ControlService, HttpAuthConfig, KaryonServer, MtlsClusterBundle, NodeTaint,
    SnapshotUploadResponse, StateEngine, serve_mtls_yamux_acceptor,
};
use karyon_hub::CapsuleHubRegistry;
use karyon_node::{
    ActivityTracker, CgroupFreezer, DEFAULT_NODE_LEASE_TTL_MS, FenceState, KaryonNode,
    NodeLeaseFencer, ResourceUsageSample, WarmPool, WatermarkMonitor,
    connect_outbound_mtls_yamux, parse_cgroup_events_frozen,
};
use karyon_oci::{CasImageStore, CountingFakeRegistry, PreparedImage, WhiteoutMode};
use karyon_schema::{
    CapsuleId, CapsuleSpec, Epoch, ForkDecisionStatus, ForkOutcome, ForkRequestParams,
    ManualTestClock, Namespace, NodeId, SystemClock,
};
use karyon_substrate::{FakeMemorySubstrate, NodeOperationalJournal, Substrate};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn make_oci_tar_with_file(rel: &str, content: &[u8]) -> Vec<u8> {
    let enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut tar = tar::Builder::new(enc);
    let mut hdr = tar::Header::new_gnu();
    hdr.set_size(content.len() as u64);
    hdr.set_mode(0o644);
    hdr.set_cksum();
    tar.append_data(&mut hdr, rel, content).expect("append");
    tar.into_inner().expect("inner").finish().expect("gz")
}

struct RunningApiServer {
    http_addr: SocketAddr,
    tunnel_addr: SocketAddr,
    control: Arc<ControlService>,
    http_task: tokio::task::JoinHandle<()>,
    tunnel_task: tokio::task::JoinHandle<()>,
}

impl Drop for RunningApiServer {
    fn drop(&mut self) {
        self.http_task.abort();
        self.tunnel_task.abort();
    }
}

struct RunningTunnelNode {
    node: Arc<KaryonNode>,
    loop_task: tokio::task::JoinHandle<()>,
    driver_task: tokio::task::JoinHandle<()>,
}

impl Drop for RunningTunnelNode {
    fn drop(&mut self) {
        self.loop_task.abort();
        self.driver_task.abort();
    }
}

async fn start_server(
    control_db: &Path,
    snapshots_dir: PathBuf,
    bundle: &MtlsClusterBundle,
    signer: CapsuleTokenSigner,
) -> RunningApiServer {
    let engine = Arc::new(StateEngine::open(control_db, Arc::new(SystemClock)).expect("open db"));
    let control = ControlService::new(engine, signer);

    let tun_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tunnel");
    let tunnel_addr = tun_listener.local_addr().expect("tun addr");
    let tls_srv = bundle.build_server_config().expect("tls srv");
    let ctrl_tun = control.clone();
    let tunnel_task = tokio::spawn(async move {
        serve_mtls_yamux_acceptor(tun_listener, tls_srv, move |nid, inst, tx, rx| {
            let _ = ctrl_tun.attach_node(nid, inst, tx, rx);
        })
        .await;
    });

    let auth = HttpAuthConfig::with_durable_auth(control.api_keys().clone(), None);
    let app = KaryonServer::router_with_snapshots_dir(control.clone(), auth, snapshots_dir);
    let http_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind http");
    let http_addr = http_listener.local_addr().expect("http addr");
    let http_task = tokio::spawn(async move {
        let _ = axum::serve(http_listener, app).await;
    });

    RunningApiServer {
        http_addr,
        tunnel_addr,
        control,
        http_task,
        tunnel_task,
    }
}

async fn start_node(
    node_root: &Path,
    tunnel_addr: SocketAddr,
    bundle: &MtlsClusterBundle,
    signer: CapsuleTokenSigner,
    ring_capacity: usize,
) -> RunningTunnelNode {
    let journal =
        Arc::new(NodeOperationalJournal::open(&node_root.join("journal.sqlite")).expect("journal"));
    let substrate: Arc<dyn Substrate> = Arc::new(
        FakeMemorySubstrate::new(node_root.join("substrate"), journal.clone()).expect("sub"),
    );
    let mut fake_reg = CountingFakeRegistry::empty();
    let layer0 = karyon_oci::build_tar_with_entries(&[
        ("etc/os-release", b"NAME=KaryonM3\n".as_slice()),
        ("workspace/seed.txt", b"seed-m3".as_slice()),
    ]);
    let layer0_digest = karyon_oci::sha256_digest(&layer0);
    let mut img_env = std::collections::BTreeMap::new();
    img_env.insert("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into());
    fake_reg.insert_image(
        "karyon/m3-test:1",
        karyon_oci::FetchedImage {
            manifest_digest: "sha256:m3test".into(),
            layers_bottom_first: vec![karyon_oci::FetchedLayer {
                digest: layer0_digest,
                tar_bytes: layer0,
            }],
            image_env: img_env,
            working_dir: Some(PathBuf::from("/workspace")),
        },
    );
    let image_store = Arc::new(
        CasImageStore::new_with_mode(
            node_root.join("oci"),
            256 * 1024 * 1024,
            vec![],
            Arc::new(fake_reg),
            WhiteoutMode::SidecarForTest,
        )
        .expect("oci"),
    );

    let broker = Arc::new(
        CapsuleBrokerRegistry::new(signer, node_root.join("run/broker")).expect("broker"),
    );
    let hub = Arc::new(CapsuleHubRegistry::new(node_root.join("run/hub")).expect("hub"));
    let node = KaryonNode::new(
        NodeId::new("node-m3"),
        node_root.join("runtime"),
        substrate,
        image_store,
        journal,
        broker,
        hub,
        None,
    )
    .expect("node");
    node.set_event_ring_capacity(ring_capacity);
    let unresolved = node.recover_from_journal().await.expect("recover");

    let tls_cli = bundle.build_client_config().expect("tls cli");
    let tun = connect_outbound_mtls_yamux(
        tunnel_addr,
        "localhost",
        tls_cli,
        NodeId::new("node-m3"),
        node.instance_id().to_owned(),
    )
    .await
    .expect("connect yamux");

    let loop_task = node.spawn_control_loop(tun.tx_to_control, tun.rx_from_control, unresolved);
    RunningTunnelNode {
        node,
        loop_task,
        driver_task: tun.driver_task,
    }
}

#[tokio::test]
async fn public_api_retains_committed_child_after_parent_release_and_restart() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let control_db = tmp.path().join("control.sqlite");
    let snapshots_dir = tmp.path().join("snapshots");
    let node_root = tmp.path().join("node");
    let bundle = MtlsClusterBundle::load_or_create_in_dir(&tmp.path().join("tls")).expect("tls");
    let signer = CapsuleTokenSigner::generate();
    let ns = Namespace::new("team-m3");

    // 1. Start separate Server & Node connected over real mTLS + Yamux
    let server1 = start_server(&control_db, snapshots_dir.clone(), &bundle, signer.clone()).await;
    let (api_token, _) = server1
        .control
        .api_keys()
        .create_key(ns.clone(), "m3-e2e", false, None)
        .expect("create namespace token");
    let node1 = start_node(&node_root, server1.tunnel_addr, &bundle, signer.clone(), 3).await;
    assert!(
        server1
            .control
            .wait_for_node(&NodeId::new("node-m3"), Duration::from_secs(5))
            .await
    );

    let client = reqwest::Client::builder().no_proxy().build().expect("cli");
    let base1 = format!("http://{}", server1.http_addr);

    // Verify OpenAPI JSON & Auth enforcement (unauthenticated call rejected with 401!)
    let unauth = client
        .get(format!("{base1}/v1/capsules"))
        .send()
        .await
        .expect("unauth");
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    let oapi = client
        .get(format!("{base1}/v1/openapi.json"))
        .send()
        .await
        .expect("openapi")
        .text()
        .await
        .expect("oapi text");
    assert!(oapi.contains("/v1/capsules/{id}/fork"));

    // 2. Spawn parent via HTTP API, write `input = base`, fork with `Idempotency-Key: fork-1`
    let mut spec = CapsuleSpec::minimal_for_test("karyon/m3-test:1");
    spec.namespace = ns.clone();
    let parent_resp: karyon_control::AcquireApiResponse = client
        .post(format!("{base1}/v1/capsules"))
        .bearer_auth(&api_token)
        .header("X-Karyon-Namespace", &ns.0)
        .json(&spec)
        .send()
        .await
        .expect("spawn")
        .error_for_status()
        .expect("spawn 200")
        .json()
        .await
        .expect("spawn json");
    let parent_id = parent_resp.record.capsule_id;

    client
        .put(format!("{base1}/v1/capsules/{}/files?path=input", parent_id.0))
        .bearer_auth(&api_token)
        .body("base")
        .send()
        .await
        .expect("write base")
        .error_for_status()
        .expect("write 204");

    let fork_out: ForkOutcome = client
        .post(format!("{base1}/v1/capsules/{}/fork", parent_id.0))
        .bearer_auth(&api_token)
        .header("Idempotency-Key", "fork-1")
        .json(&ForkRequestParams {
            parent_id: parent_id.clone(),
            timeout_ms: 5_000,
            label: Some("m3-child".into()),
        })
        .send()
        .await
        .expect("fork")
        .error_for_status()
        .expect("fork 200")
        .json()
        .await
        .expect("fork json");
    assert_eq!(fork_out.status, ForkDecisionStatus::Committed);
    assert!(fork_out.ready);
    let child_id = fork_out.child_id;

    // 3. Verify CoW isolation: child sees `base`, writes `child-later`, parent still sees `base`
    let child_initial = client
        .get(format!("{base1}/v1/capsules/{}/files?path=input", child_id.0))
        .bearer_auth(&api_token)
        .send()
        .await
        .expect("read child")
        .bytes()
        .await
        .expect("bytes");
    assert_eq!(&child_initial[..], b"base");

    client
        .put(format!("{base1}/v1/capsules/{}/files?path=input", child_id.0))
        .bearer_auth(&api_token)
        .body("child-later")
        .send()
        .await
        .expect("write child")
        .error_for_status()
        .expect("204");

    let parent_still = client
        .get(format!("{base1}/v1/capsules/{}/files?path=input", parent_id.0))
        .bearer_auth(&api_token)
        .send()
        .await
        .expect("read parent")
        .bytes()
        .await
        .expect("bytes");
    assert_eq!(&parent_still[..], b"base");

    // 4. Release parent BEFORE restarting BOTH Server and Node!
    client
        .post(format!("{base1}/v1/capsules/{}/release", parent_id.0))
        .bearer_auth(&api_token)
        .send()
        .await
        .expect("release parent")
        .error_for_status()
        .expect("200");

    drop(node1);
    drop(server1);
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 5. Restart BOTH Server and Node from durable SQLite WAL FULL and reconnect mTLS/Yamux!
    let server2 = start_server(&control_db, snapshots_dir, &bundle, signer.clone()).await;
    let node2 = start_node(&node_root, server2.tunnel_addr, &bundle, signer, 3).await;
    assert!(
        server2
            .control
            .wait_for_node(&NodeId::new("node-m3"), Duration::from_secs(5))
            .await
    );
    let base2 = format!("http://{}", server2.http_addr);

    // Authenticated idempotent retry AFTER parent release + restart returns SAME committed child!
    let retried: ForkOutcome = client
        .post(format!("{base2}/v1/capsules/{}/fork", parent_id.0))
        .bearer_auth(&api_token)
        .header("Idempotency-Key", "fork-1")
        .json(&ForkRequestParams {
            parent_id: parent_id.clone(),
            timeout_ms: 5_000,
            label: Some("m3-child".into()),
        })
        .send()
        .await
        .expect("retry fork")
        .error_for_status()
        .expect("retry 200")
        .json()
        .await
        .expect("retry json");
    assert_eq!(retried.child_id, child_id);
    assert_eq!(retried.status, ForkDecisionStatus::Committed);

    tokio::time::timeout(Duration::from_secs(5), async {
        while server2.control.engine().workspace_confirmation_pending(&child_id).expect("read recovery status") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("retained child must finish disk recovery");
    // Child persisted write survived parent release & full restart!
    let child_after_restart = client
        .get(format!("{base2}/v1/capsules/{}/files?path=input", child_id.0))
        .bearer_auth(&api_token)
        .send()
        .await
        .expect("read child after restart")
        .bytes()
        .await
        .expect("bytes");
    assert_eq!(&child_after_restart[..], b"child-later");

    // 6. Verify `/exec`, `/archive`, and `/v1/snapshots/upload` (`.git`-preserving streaming!)
    #[cfg(windows)]
    let command = ["cmd.exe", "/d", "/c", "type input"].as_slice();
    #[cfg(not(windows))]
    let command = ["/bin/sh", "-c", "cat input"].as_slice();
    let exec_resp: karyon_control::ExecApiResponse = client
        .post(format!("{base2}/v1/capsules/{}/exec", child_id.0))
        .bearer_auth(&api_token)
        .json(&serde_json::json!({ "command": command }))
        .send()
        .await
        .expect("exec")
        .error_for_status()
        .expect("exec 200")
        .json()
        .await
        .expect("exec json");
    assert_eq!(exec_resp.exit_code, 0);
    assert_eq!(exec_resp.stdout, "child-later");

    let arch_bytes = client
        .get(format!("{base2}/v1/capsules/{}/archive", child_id.0))
        .bearer_auth(&api_token)
        .send()
        .await
        .expect("archive")
        .error_for_status()
        .expect("archive 200")
        .bytes()
        .await
        .expect("arch bytes");
    let dec = flate2::read::GzDecoder::new(&arch_bytes[..]);
    let mut tar_arch = tar::Archive::new(dec);
    let mut found_input = false;
    for entry in tar_arch.entries().expect("entries").flatten() {
        if entry
            .path()
            .ok()
            .is_some_and(|p| p.to_string_lossy().ends_with("input"))
        {
            found_input = true;
        }
    }
    assert!(found_input, "archive must contain child workspace `input`");

    let snap_tgz = make_oci_tar_with_file(".git/HEAD", b"ref: refs/heads/main\n");
    let snap_resp: SnapshotUploadResponse = client
        .post(format!("{base2}/v1/snapshots/upload"))
        .bearer_auth(&api_token)
        .body(snap_tgz)
        .send()
        .await
        .expect("upload snapshot")
        .error_for_status()
        .expect("upload 200")
        .json()
        .await
        .expect("snap json");
    assert!(snap_resp.preserved_git);
    assert!(snap_resp.bytes > 0);

    // 7. Verify SSE cursor resume AND explicit `evictionGap` on bounded ring eviction (cap = 3)!
    for i in 1..=5 {
        client
            .post(format!("{base2}/v1/capsules/{}/turns", child_id.0))
            .bearer_auth(&api_token)
            .json(&serde_json::json!({ "prompt": format!("turn-{i}") }))
            .send()
            .await
            .expect("turn")
            .error_for_status()
            .expect("turn 200");
    }

    // Cursor `afterSeq=0` fell behind dropped events -> MUST emit explicit `event: evictionGap`!
    let sse_evicted = client
        .get(format!("{base2}/v1/capsules/{}/events?afterSeq=0", child_id.0))
        .bearer_auth(&api_token)
        .send()
        .await
        .expect("sse evicted")
        .error_for_status()
        .expect("sse 200")
        .text()
        .await
        .expect("sse text");
    assert!(
        sse_evicted.contains("event: evictionGap"),
        "expected explicit evictionGap SSE event when cursor evicted, got:\n{sse_evicted}"
    );
    assert!(
        sse_evicted.contains("\"dropped_before_seq\":2"),
        "expected dropped_before_seq=2 in evictionGap payload, got:\n{sse_evicted}"
    );

    // Cursor resume with `Last-Event-ID: 3` -> strictly resumes seq 4, 5 WITHOUT evictionGap!
    let sse_resumed = client
        .get(format!("{base2}/v1/capsules/{}/events", child_id.0))
        .bearer_auth(&api_token)
        .header("Last-Event-ID", "3")
        .send()
        .await
        .expect("sse resume")
        .error_for_status()
        .expect("sse 200")
        .text()
        .await
        .expect("sse text");
    assert!(
        !sse_resumed.contains("evictionGap"),
        "fresh cursor should NOT emit evictionGap: {sse_resumed}"
    );
    assert!(sse_resumed.contains("id: 4"));
    assert!(sse_resumed.contains("id: 5"));
    assert!(!sse_resumed.contains("id: 3"));

    // 8. Release surviving child cleanly
    client
        .post(format!("{base2}/v1/capsules/{}/release", child_id.0))
        .bearer_auth(&api_token)
        .send()
        .await
        .expect("release child")
        .error_for_status()
        .expect("release 200");

    let _ = node2.node.node_id();
}

struct MockFreezer {
    freeze_requested: Mutex<HashMap<PathBuf, bool>>,
    frozen_confirmed: AtomicBool,
}

impl CgroupFreezer for MockFreezer {
    fn request_freeze(&self, cgroup_path: &Path) -> Result<(), std::io::Error> {
        self.freeze_requested
            .lock()
            .unwrap()
            .insert(cgroup_path.to_path_buf(), true);
        Ok(())
    }

    fn is_frozen_confirmed(&self, _cgroup_path: &Path) -> Result<bool, std::io::Error> {
        Ok(self.frozen_confirmed.load(Ordering::SeqCst))
    }
}

#[tokio::test]
async fn node_watermarks_fencer_warm_pool_and_activity_tracker() {
    // 1. WatermarkMonitor: 80% soft GC, 90% hard DiskPressure/MemoryPressure, 85% hysteresis
    let mut wm = WatermarkMonitor::default();
    let s1 = wm.evaluate(ResourceUsageSample {
        disk_used_bytes: 50,
        disk_total_bytes: 100,
        mem_used_mb: 400,
        mem_total_mb: 1000,
    });
    assert!(!s1.should_evict_cold_cache);
    assert!(s1.taints.is_empty());

    let s2 = wm.evaluate(ResourceUsageSample {
        disk_used_bytes: 82,
        disk_total_bytes: 100,
        mem_used_mb: 700,
        mem_total_mb: 1000,
    });
    assert!(s2.should_evict_cold_cache);
    assert!(s2.taints.is_empty());

    let s3 = wm.evaluate(ResourceUsageSample {
        disk_used_bytes: 91,
        disk_total_bytes: 100,
        mem_used_mb: 920,
        mem_total_mb: 1000,
    });
    assert!(s3.taints.contains(&NodeTaint::DiskPressure));
    assert!(s3.taints.contains(&NodeTaint::MemoryPressure));

    // At 87% (<90% but >=85% hysteresis), taints remain sticky
    let s4 = wm.evaluate(ResourceUsageSample {
        disk_used_bytes: 87,
        disk_total_bytes: 100,
        mem_used_mb: 870,
        mem_total_mb: 1000,
    });
    assert_eq!(s4.taints.len(), 2);

    // Below 85% hysteresis clears both taints
    let s5 = wm.evaluate(ResourceUsageSample {
        disk_used_bytes: 79,
        disk_total_bytes: 100,
        mem_used_mb: 700,
        mem_total_mb: 1000,
    });
    assert!(s5.taints.is_empty());

    // 2. NodeLeaseFencer + cgroup.events `frozen 1` parser
    assert!(parse_cgroup_events_frozen("populated 1\nfrozen 1\n"));
    assert!(!parse_cgroup_events_frozen("populated 1\nfrozen 0\n"));

    let clock = Arc::new(ManualTestClock::new(1_000_000));
    let freezer = Arc::new(MockFreezer {
        freeze_requested: Mutex::new(HashMap::new()),
        frozen_confirmed: AtomicBool::new(false),
    });
    let fencer = NodeLeaseFencer::new(
        clock.clone(),
        Epoch(1),
        DEFAULT_NODE_LEASE_TTL_MS,
        freezer.clone(),
    );
    fencer.track_cgroup(PathBuf::from("/sys/fs/cgroup/karyon/cap_1"));
    assert!(fencer.is_admission_open());
    assert!(matches!(fencer.poll(), FenceState::Healthy { .. }));

    // Advance past 20s lease deadline -> admission closes immediately, awaiting frozen=1!
    clock.advance_ms(DEFAULT_NODE_LEASE_TTL_MS + 1);
    let st_freezing = fencer.poll();
    assert!(!fencer.is_admission_open());
    assert!(matches!(
        st_freezing,
        FenceState::AdmissionClosedFreezing {
            pending_cgroups: 1,
            ..
        }
    ));

    // Once cgroup.events confirms `frozen 1`, fencer reports FrozenConfirmed!
    freezer.frozen_confirmed.store(true, Ordering::SeqCst);
    let st_frozen = fencer.poll();
    assert!(matches!(
        st_frozen,
        FenceState::FrozenConfirmed {
            frozen_cgroups: 1,
            ..
        }
    ));

    // 3. WarmPool prewarm, O(1) warm claim, and clean drain
    let tmp = tempfile::tempdir().expect("tempdir");
    let journal = Arc::new(NodeOperationalJournal::open(&tmp.path().join("j.sqlite")).expect("j"));
    let sub: Arc<dyn Substrate> =
        Arc::new(FakeMemorySubstrate::new(tmp.path().join("sub"), journal).expect("sub"));
    let prepared = PreparedImage {
        manifest_digest: "sha256:warm".into(),
        layer_digests: vec![],
        lower_dirs_top_first: vec![],
        image_env: Default::default(),
        working_dir: Some(PathBuf::from("/workspace")),
    };
    let pool = WarmPool::new(4);
    assert_eq!(
        pool.prewarm(&sub, "karyon/warm:1", &prepared, 2)
            .await
            .expect("prewarm"),
        2
    );
    assert_eq!(pool.standby_count("karyon/warm:1").await, 2);
    let claimed = pool.take_warm("karyon/warm:1").await.expect("warm hit");
    assert_eq!(claimed.image, "karyon/warm:1");
    assert_eq!(pool.standby_count("karyon/warm:1").await, 1);
    let _ = sub.release(&claimed.handle).await;
    assert_eq!(pool.drain_and_release(&sub).await, 1);
    assert_eq!(pool.total_standbys().await, 0);

    // 4. ActivityTracker protects active ops from idle expiry
    let act = ActivityTracker::new();
    let c_active = CapsuleId::new("cap_active");
    let c_idle = CapsuleId::new("cap_idle");
    act.register(c_active.clone(), 1_000);
    act.register(c_idle.clone(), 1_000);
    act.begin_op(&c_active, 1_500);
    let expired = act.find_idle_expired(5_000, 10_000);
    assert_eq!(expired, vec![c_idle.clone()]);
    act.remove(&c_idle);
    act.end_op(&c_active, true, 10_000);
    assert!(act.find_idle_expired(5_000, 12_000).is_empty());
    assert_eq!(act.find_idle_expired(5_000, 16_000), vec![c_active]);
}
