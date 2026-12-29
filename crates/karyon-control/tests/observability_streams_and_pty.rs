//! Task 09 Integration Tests:
//! 1. Prometheus `/metrics` on Control & Node, W3C `traceparent` propagation, and tamper-evident
//!    hash-chained governance audit logs (`/v1/audit`).
//! 2. Slow SSE consumer test (`10,000` events) proving bounded server memory + explicit `evictionGap`.
//! 3. Interactive WebSocket PTY (`TIOCSWINSZ` resize + stdin/stdout) and bidirectional TCP
//!    `port-forward` routed across **Follower Server -> Hosting Server -> Data-Plane Yamux -> Node**.

#[cfg(unix)]
use futures::SinkExt;
use futures::StreamExt;
use karyon_broker::CapsuleTokenSigner;
use karyon_control::audit::{GENESIS_AUDIT_HASH, verify_audit_chain};
use karyon_control::ws_pty::BoundedSseFeeder;
use karyon_control::{ControlCommand, ControlService, HttpAuthConfig, KaryonServer, StateEngine};
#[cfg(unix)]
use karyon_control::{
    MtlsClusterBundle, ReplicatedCasStore, serve_dual_plane_mtls_acceptor, serve_router_with_tls,
};
#[cfg(unix)]
use karyon_node::{KaryonNode, connect_dual_plane_mtls};
use karyon_node::{NodeMetrics, spawn_node_metrics_server};
#[cfg(unix)]
use karyon_oci::{CasImageStore, CountingFakeRegistry, WhiteoutMode};
#[cfg(unix)]
use karyon_schema::CapsuleSpec;
use karyon_schema::{
    AuditEventKind, AuditRecordInput, BudgetPoolId, BudgetPoolSpec, BudgetReservationRequest,
    BudgetSettlementRequest, CapsuleId, Epoch, GovernanceAuditEvent, KaryonAgentEvent, KaryonEvent,
    KaryonEventPayload, Namespace, NodeId, NodeTelemetry, OperationId, SystemClock,
    TRACEPARENT_HEADER, audit_secret_fingerprint,
};
#[cfg(unix)]
use karyon_substrate::{FakeMemorySubstrate, NodeOperationalJournal, Substrate};
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
#[cfg(target_os = "linux")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio_tungstenite::tungstenite::Message as WsMessage;
#[cfg(unix)]
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

#[tokio::test]
async fn prometheus_metrics_traceparent_and_hash_chained_audit() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let engine = Arc::new(
        StateEngine::open(&tmp.path().join("control.sqlite"), Arc::new(SystemClock))
            .expect("open db"),
    );
    let signer = CapsuleTokenSigner::generate();
    let control = ControlService::new(engine, signer);

    // Seed node telemetry + histogram samples so all Prometheus metric families are populated.
    control.metrics().set_raft_is_leader(true);
    control
        .metrics()
        .raft_commit_duration
        .observe(Duration::from_micros(420));
    control
        .metrics()
        .raft_apply_duration
        .observe(Duration::from_micros(180));
    control
        .metrics()
        .acquire_duration
        .observe(Duration::from_micros(4_500));
    control
        .metrics()
        .fork_duration
        .observe(Duration::from_micros(3_200));
    control
        .metrics()
        .mount_duration
        .observe(Duration::from_micros(350));
    control
        .metrics()
        .release_duration
        .observe(Duration::from_micros(900));
    control.metrics().record_node_telemetry(
        "node-obs-1",
        &NodeTelemetry {
            thin_data_available_pct: Some(58),     // 0.42 usage ratio
            thin_metadata_available_pct: Some(83), // 0.17 usage ratio
            warm_pool_available: 6,
            ebpf_drops_total: 13,
            active_capsules: 4,
            ..Default::default()
        },
    );

    // Trigger audited Raft/StateEngine operations: BudgetPool reserve + settle, Vault, GitPush, API key.
    let ns = Namespace::new("team-obs");
    let pool_id = BudgetPoolId::new("pool-obs-1");
    let cap_id = CapsuleId::new("cap_obs_1");
    control
        .propose(ControlCommand::CreateBudgetPool {
            spec: BudgetPoolSpec {
                pool_id: pool_id.clone(),
                namespace: ns.clone(),
                max_cost_micro_usd: 2_000_000,
                pricing_version: "v1".to_owned(),
            },
        })
        .await
        .expect("create budget pool");
    control
        .propose(ControlCommand::RegisterNode {
            node_id: NodeId::new("node-obs-1"),
            instance_id: "inst-obs-1".into(),
        })
        .await
        .expect("register node");
    control
        .propose(ControlCommand::RegisterCapsule {
            capsule_id: cap_id.clone(),
            namespace: ns.clone(),
            node_id: NodeId::new("node-obs-1"),
            budget_pool_id: pool_id.clone(),
            family_baseline_id: "base-obs".into(),
            initial_generation_id: "gen-obs".into(),
            epoch: Epoch(1),
        })
        .await
        .expect("register capsule");
    control
        .propose(ControlCommand::ReserveBudget {
            req: Box::new(BudgetReservationRequest {
                namespace: ns.clone(),
                operation_id: OperationId::new("op-obs-1"),
                pool_id: pool_id.clone(),
                capsule_id: cap_id.clone(),
                epoch: Epoch(1),
                pricing_version: "v1".to_owned(),
                conservative_max_micro_usd: 50_000,
            }),
        })
        .await
        .expect("reserve budget");
    control
        .propose(ControlCommand::SettleBudget {
            req: Box::new(BudgetSettlementRequest {
                namespace: ns.clone(),
                operation_id: OperationId::new("op-obs-1"),
                pool_id: pool_id.clone(),
                capsule_id: cap_id.clone(),
                actual_micro_usd: 12_500,
            }),
        })
        .await
        .expect("settle budget");
    control.metrics().add_budget_spent(12_500);

    let custom_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let fp = audit_secret_fingerprint("sk-live-super-secret-value");
    assert!(fp.starts_with("sha256:"));
    assert!(!fp.contains("super-secret"));

    control
        .propose(ControlCommand::RecordAuditEvent {
            input: Box::new(AuditRecordInput {
                namespace: ns.clone(),
                capsule_id: Some(cap_id.clone()),
                actor: "broker-proxy".to_owned(),
                kind: AuditEventKind::VaultCredentialUsed,
                traceparent: Some(custom_tp.to_owned()),
                subject_fingerprint: Some(fp.clone()),
                detail: serde_json::json!({ "provider": "anthropic" }),
            }),
        })
        .await
        .expect("record vault audit");
    control
        .propose(ControlCommand::RecordAuditEvent {
            input: Box::new(AuditRecordInput {
                namespace: ns.clone(),
                capsule_id: Some(cap_id),
                actor: "git-proxy".to_owned(),
                kind: AuditEventKind::GitPush,
                traceparent: Some(custom_tp.to_owned()),
                subject_fingerprint: None,
                detail: serde_json::json!({ "ref": "refs/heads/agent/fix-1" }),
            }),
        })
        .await
        .expect("record git push audit");

    let admin_key = "obs-admin-token-01";
    let auth =
        HttpAuthConfig::with_durable_auth(control.api_keys().clone(), Some(admin_key.to_owned()));
    let app = KaryonServer::router_with_snapshots_dir(
        control.clone(),
        auth,
        tmp.path().join("snapshots"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let http_addr = listener.local_addr().expect("addr");
    let srv_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Also boot real Node `/metrics` HTTP server.
    let node_metrics = Arc::new(NodeMetrics::new());
    node_metrics.set_warm_pool_available(5);
    node_metrics.set_ebpf_drops_total(9);
    node_metrics.set_dmthin_usage(31, 12);
    node_metrics
        .active_pty_streams
        .fetch_add(1, Ordering::Relaxed);
    let (node_metrics_addr, node_metrics_task) = spawn_node_metrics_server(
        "127.0.0.1:0".parse().expect("addr"),
        "node-obs-1".to_owned(),
        node_metrics,
    )
    .await
    .expect("node metrics server");

    let http = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("http client");

    // 1. Verify W3C traceparent echo & fresh generation.
    let health_with_tp = http
        .get(format!("http://{http_addr}/v1/health"))
        .header(TRACEPARENT_HEADER, custom_tp)
        .send()
        .await
        .expect("health with tp");
    assert_eq!(health_with_tp.status(), 200);
    assert_eq!(
        health_with_tp
            .headers()
            .get(TRACEPARENT_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some(custom_tp)
    );

    let health_auto_tp = http
        .get(format!("http://{http_addr}/v1/health"))
        .send()
        .await
        .expect("health auto tp");
    let generated_tp = health_auto_tp
        .headers()
        .get(TRACEPARENT_HEADER)
        .and_then(|v| v.to_str().ok())
        .expect("auto traceparent header");
    assert!(
        karyon_schema::TraceContext::parse(generated_tp).is_some(),
        "auto-generated traceparent must be valid W3C format, got {generated_tp}"
    );

    // 2. Create API key via REST (also audited automatically!).
    let tok_resp = http
        .post(format!("http://{http_addr}/v1/tokens"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .header(TRACEPARENT_HEADER, custom_tp)
        .json(&serde_json::json!({
            "namespace": "team-obs",
            "label": "obs-ci",
            "isAdmin": false
        }))
        .send()
        .await
        .expect("create token");
    assert!(
        tok_resp.status().is_success(),
        "create token status: {}",
        tok_resp.status()
    );

    // 3. Scrape Control `/metrics` and verify all Ticket 09 Prometheus families.
    let ctrl_metrics_text = http
        .get(format!("http://{http_addr}/metrics"))
        .send()
        .await
        .expect("scrape control metrics")
        .text()
        .await
        .expect("metrics text");
    for expected in [
        "karyon_raft_is_leader 1",
        "karyon_raft_commit_duration_seconds_bucket",
        "karyon_raft_apply_duration_seconds_bucket",
        "karyon_acquire_duration_seconds_bucket",
        "karyon_fork_duration_seconds_bucket",
        "karyon_mount_duration_seconds_bucket",
        "karyon_release_duration_seconds_bucket",
        "karyon_dmthin_data_usage_ratio{node_id=\"node-obs-1\"} 0.4200",
        "karyon_dmthin_metadata_usage_ratio{node_id=\"node-obs-1\"} 0.1700",
        "karyon_warm_pool_available{node_id=\"node-obs-1\"} 6",
        "karyon_ebpf_drops_total{node_id=\"node-obs-1\"} 13",
        "karyon_budget_spent_micro_usd_total",
        "karyon_active_streams{kind=\"sse\"}",
        "karyon_audit_events_total",
    ] {
        assert!(
            ctrl_metrics_text.contains(expected),
            "control /metrics missing '{expected}'; got:\n{ctrl_metrics_text}"
        );
    }

    // 4. Scrape Node `/metrics` and verify Node metrics exposition.
    let node_metrics_text = http
        .get(format!("http://{node_metrics_addr}/metrics"))
        .send()
        .await
        .expect("scrape node metrics")
        .text()
        .await
        .expect("node metrics text");
    for expected in [
        "karyon_dmthin_data_usage_ratio{node_id=\"node-obs-1\"} 0.3100",
        "karyon_dmthin_metadata_usage_ratio{node_id=\"node-obs-1\"} 0.1200",
        "karyon_warm_pool_available{node_id=\"node-obs-1\"} 5",
        "karyon_ebpf_drops_total{node_id=\"node-obs-1\"} 9",
        "karyon_active_streams{node_id=\"node-obs-1\",kind=\"pty\"} 1",
    ] {
        assert!(
            node_metrics_text.contains(expected),
            "node /metrics missing '{expected}'; got:\n{node_metrics_text}"
        );
    }

    // 5. Query `/v1/audit`, verify intact hash chain, traceparent, fingerprint, and tamper detection!
    let audit_resp: serde_json::Value = http
        .get(format!("http://{http_addr}/v1/audit"))
        .header("Authorization", format!("Bearer {admin_key}"))
        .header("X-Karyon-Namespace", "team-obs")
        .send()
        .await
        .expect("get audit")
        .json()
        .await
        .expect("parse audit json");
    assert_eq!(audit_resp["chainValid"], serde_json::Value::Bool(true));
    let events: Vec<GovernanceAuditEvent> =
        serde_json::from_value(audit_resp["events"].clone()).expect("decode audit events");
    assert!(
        events.len() >= 4,
        "expected >= 4 audited events (budget settle + vault + git push + api key), got {}",
        events.len()
    );
    assert!(events.iter().any(|e| {
        e.kind == AuditEventKind::VaultCredentialUsed
            && e.traceparent.as_deref() == Some(custom_tp)
            && e.subject_fingerprint.as_deref() == Some(fp.as_str())
    }));
    assert!(events.iter().any(|e| e.kind == AuditEventKind::GitPush));

    // Verify full chain starting at GENESIS_AUDIT_HASH, then prove tampering fails verification!
    let full_chain = control
        .engine()
        .list_audit_events(None, 100)
        .expect("full chain");
    verify_audit_chain(&full_chain, GENESIS_AUDIT_HASH).expect("intact chain must pass");
    let mut tampered = full_chain.clone();
    tampered[0].actor = "malicious-editor".to_owned();
    assert!(
        verify_audit_chain(&tampered, GENESIS_AUDIT_HASH).is_err(),
        "tampering with any audit field MUST break SHA-256 chain verification"
    );

    srv_task.abort();
    node_metrics_task.abort();
}

#[tokio::test]
async fn slow_sse_consumer_10000_events_bounded_memory_and_eviction_gap() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let engine = Arc::new(
        StateEngine::open(&tmp.path().join("control.sqlite"), Arc::new(SystemClock))
            .expect("open db"),
    );
    let signer = CapsuleTokenSigner::generate();
    let control = ControlService::new(engine, signer);

    // Part A: Direct BoundedSseFeeder burst of 10,000 events with capacity=32 while consumer is stalled.
    let (mut feeder, mut stream) = BoundedSseFeeder::channel(32, control.metrics().clone());
    assert_eq!(
        control.metrics().active_streams_sse.load(Ordering::Relaxed),
        1
    );
    for seq in 1..=10_000u64 {
        let payload = serde_json::json!({
            "seq": seq,
            "payload": { "type": "agent", "kind": "outputText", "text": format!("line-{seq}") }
        })
        .to_string();
        assert!(feeder.try_push_event(seq, "agent", payload));
    }
    let mut drained = 0usize;
    for _ in 0..32 {
        assert!(stream.next().await.is_some());
        drained += 1;
    }
    assert_eq!(drained, 32);
    assert!(feeder.flush_pending_gap());
    let gap_ev = stream.next().await.expect("evictionGap frame").expect("ok");
    let gap_dbg = format!("{gap_ev:?}");
    assert!(
        gap_dbg.contains("evictionGap") && gap_dbg.contains("10000"),
        "expected evictionGap covering seq 10000, got {gap_dbg}"
    );
    assert!(
        control
            .metrics()
            .sse_eviction_gaps_total
            .load(Ordering::Relaxed)
            >= 1
    );
    drop(stream);
    drop(feeder);
    assert_eq!(
        control.metrics().active_streams_sse.load(Ordering::Relaxed),
        0
    );

    // Part B: End-to-end live HTTP SSE (`?follow=true&queueCap=16`) with 10,000 rapid pushed events
    // while client stalls -> strictly bounded server RAM + explicit `event: evictionGap`.
    let cid = CapsuleId::new("cap_slow_sse_1");
    let ns = Namespace::new("team-sse");
    let pool_id = BudgetPoolId::new("pool-sse-1");
    control
        .propose(ControlCommand::CreateBudgetPool {
            spec: BudgetPoolSpec {
                pool_id: pool_id.clone(),
                namespace: ns.clone(),
                max_cost_micro_usd: 1_000_000,
                pricing_version: "v1".into(),
            },
        })
        .await
        .expect("pool");
    control
        .propose(ControlCommand::RegisterNode {
            node_id: NodeId::new("node-sse-1"),
            instance_id: "inst-sse-1".into(),
        })
        .await
        .expect("register node");
    control
        .propose(ControlCommand::RegisterCapsule {
            capsule_id: cid.clone(),
            namespace: ns.clone(),
            node_id: NodeId::new("node-sse-1"),
            budget_pool_id: pool_id,
            family_baseline_id: "base0".into(),
            initial_generation_id: "gen0".into(),
            epoch: Epoch(1),
        })
        .await
        .expect("register capsule");

    let admin_key = "sse-admin-key";
    // Attach an in-process mock Node responder that delivers a 10,000-event burst on ReadEvents,
    // followed by a trailing post-gap event #10,001 once the cursor advances.
    let (tx_to_node, mut rx_from_ctrl) = tokio::sync::mpsc::unbounded_channel();
    let (tx_to_ctrl, rx_from_node) = tokio::sync::mpsc::unbounded_channel();
    control
        .attach_node(
            NodeId::new("node-sse-1"),
            "inst-sse-1".into(),
            tx_to_node,
            rx_from_node,
        )
        .expect("attach mock sse node");
    let mock_node_task = tokio::spawn({
        let cid = cid.clone();
        let ns = ns.clone();
        async move {
            let mut sent_tail = false;
            while let Some(frame) = rx_from_ctrl.recv().await {
                if let karyon_schema::ControlToNodeFrame::ReadEvents {
                    request_id,
                    after_seq,
                    ..
                } = frame
                {
                    let events = if after_seq == 0 {
                        (1..=10_000u64)
                            .map(|seq| KaryonEvent {
                                seq,
                                namespace: ns.clone(),
                                capsule_id: cid.clone(),
                                epoch: Epoch(1),
                                timestamp_ms: seq as i64,
                                payload: KaryonEventPayload::Agent(KaryonAgentEvent::OutputText {
                                    text: format!("burst-{seq}"),
                                }),
                            })
                            .collect()
                    } else if after_seq >= 10_000 && !sent_tail {
                        sent_tail = true;
                        vec![KaryonEvent {
                            seq: 10_001,
                            namespace: ns.clone(),
                            capsule_id: cid.clone(),
                            epoch: Epoch(1),
                            timestamp_ms: 10_001,
                            payload: KaryonEventPayload::Agent(KaryonAgentEvent::OutputText {
                                text: "final-after-gap".into(),
                            }),
                        }]
                    } else {
                        Vec::new()
                    };
                    let _ = tx_to_ctrl.send(karyon_schema::NodeToControlFrame::EventsResult {
                        request_id,
                        ok: true,
                        events,
                        error: None,
                    });
                }
            }
        }
    });

    let auth =
        HttpAuthConfig::with_durable_auth(control.api_keys().clone(), Some(admin_key.to_owned()));
    let app = KaryonServer::router_with_snapshots_dir(
        control.clone(),
        auth,
        tmp.path().join("snapshots"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");
    let resp = client
        .get(format!(
            "http://{addr}/v1/capsules/{}/events?follow=true&queueCap=16",
            cid.0
        ))
        .header("Authorization", format!("Bearer {admin_key}"))
        .header("X-Karyon-Namespace", "team-sse")
        .header("Last-Event-ID", "0")
        .send()
        .await
        .expect("open live SSE");
    assert_eq!(resp.status(), 200);

    // Deliberately stall the client before reading so the server's 16-slot BoundedSseFeeder
    // absorbs the 10,000-event burst in O(16) memory and coalesces overflow into evictionGap.
    tokio::time::sleep(Duration::from_millis(120)).await;

    let mut body_stream = resp.bytes_stream();
    let mut accumulated = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut saw_eviction_gap = false;
    let mut saw_final = false;
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(Ok(chunk))) =
            tokio::time::timeout(Duration::from_millis(400), body_stream.next()).await
        {
            accumulated.push_str(&String::from_utf8_lossy(&chunk));
            if accumulated.contains("event: evictionGap")
                && accumulated.contains("\"type\":\"evictionGap\"")
            {
                saw_eviction_gap = true;
            }
            if accumulated.contains("final-after-gap") {
                saw_final = true;
            }
            if saw_eviction_gap && saw_final {
                break;
            }
        }
    }
    assert!(
        saw_eviction_gap,
        "slow live SSE consumer must receive explicit evictionGap after 10,000-event burst; captured {} bytes",
        accumulated.len()
    );
    assert!(
        saw_final,
        "live SSE stream must recover and deliver post-gap events without stalling"
    );
    assert!(
        accumulated.len() < 256 * 1024,
        "bounded SSE queue must NOT buffer all 10,000 events (got {} bytes)",
        accumulated.len()
    );

    mock_node_task.abort();
    srv.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn interactive_ws_pty_and_port_forward_across_follower_to_node() {
    exercise_followed_streams(false).await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resident_pty_disconnect_and_netns_port_forward_via_follower() {
    // SAFETY: geteuid queries the current process.
    if unsafe { libc::geteuid() } == 0 {
        exercise_followed_streams(true).await;
    }
}

#[cfg(unix)]
async fn pty_backend(
    node_root: &std::path::Path,
    journal: &Arc<NodeOperationalJournal>,
    contained: bool,
) -> (
    Arc<dyn Substrate>,
    Arc<CasImageStore>,
    Option<PathBuf>,
    &'static str,
) {
    #[cfg(target_os = "linux")]
    if contained {
        use daemon_cluster::{IMAGE, binary::karyon_binary, write_image};
        use karyon_substrate::{DEFAULT_CGROUP_SLICE, LinuxNamespaceAdapter, QuotaBackingMode};
        let binary = karyon_binary();
        let substrate = Arc::new(
            LinuxNamespaceAdapter::new_with_init_binary(
                node_root.join("volume"),
                journal.clone(),
                QuotaBackingMode::DirectoryTracked,
                DEFAULT_CGROUP_SLICE,
                Some(binary.clone()),
            )
            .expect("Linux containment"),
        );
        let archive = node_root.join("image.tar");
        write_image(&archive, &["/bin/sh", "/bin/stty", "/bin/sleep"]);
        let store = Arc::new(
            CasImageStore::new(
                node_root.join("oci"),
                128 * 1024 * 1024,
                vec![],
                Arc::new(CountingFakeRegistry::empty()),
            )
            .expect("image store"),
        );
        store
            .import_docker_archive_as(&archive, Some(IMAGE))
            .await
            .expect("import local shell image");
        return (substrate, store, Some(binary), IMAGE);
    }
    #[cfg(not(target_os = "linux"))]
    assert!(!contained);
    let substrate: Arc<dyn Substrate> = Arc::new(
        FakeMemorySubstrate::new(node_root.join("substrate"), journal.clone()).expect("substrate"),
    );
    let mut fake_reg = CountingFakeRegistry::empty();
    let layer =
        karyon_oci::build_tar_with_entries(&[("workspace/hello.txt", b"hello\n".as_slice())]);
    let layer_digest = karyon_oci::sha256_digest(&layer);
    let mut img_env = std::collections::BTreeMap::new();
    img_env.insert("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into());
    fake_reg.insert_image(
        "karyon/pty:1",
        karyon_oci::FetchedImage {
            manifest_digest: "sha256:pty1".into(),
            layers_bottom_first: vec![karyon_oci::FetchedLayer {
                digest: layer_digest,
                tar_bytes: layer,
            }],
            image_env: img_env,
            working_dir: Some(PathBuf::from("/workspace")),
        },
    );
    let image_store = Arc::new(
        CasImageStore::new_with_mode(
            node_root.join("oci"),
            128 * 1024 * 1024,
            vec![],
            Arc::new(fake_reg),
            WhiteoutMode::SidecarForTest,
        )
        .expect("image store"),
    );
    (substrate, image_store, None, "karyon/pty:1")
}

#[cfg(unix)]
fn attach_pty_cas(
    control: &ControlService,
    root: &std::path::Path,
    server_id: u64,
    bundle: &MtlsClusterBundle,
) {
    let peer_token = "follower-pty-internal-peer-token";
    let cas = ReplicatedCasStore::open(
        server_id,
        root.join(format!("cas-{server_id}")),
        Default::default(),
        None,
    )
    .expect("open CAS")
    .with_peer_token(peer_token.to_owned())
    .with_cluster_ca_cert(&bundle.ca_cert_der)
    .expect("trust cluster CA for peer relay");
    control.set_workload_cas(Arc::new(cas)).expect("attach CAS");
}

#[cfg(unix)]
async fn exercise_followed_streams(contained: bool) {
    let tmp = tempfile::tempdir_in("/tmp").expect("Linux-native test state");
    let bundle =
        MtlsClusterBundle::load_or_create_in_dir(&tmp.path().join("tls")).expect("mtls bundle");
    let signer = CapsuleTokenSigner::generate();
    let admin_key = "follower-pty-admin-key";

    // --- Server 1 (Hosting Server: holds Node-1 dual-plane mTLS + Data-Plane Yamux tunnel) ---
    let engine1 = Arc::new(
        StateEngine::open(&tmp.path().join("srv1.sqlite"), Arc::new(SystemClock)).expect("db1"),
    );
    let control1 = ControlService::new(engine1, signer.clone());
    attach_pty_cas(&control1, tmp.path(), 1, &bundle);
    let tun_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tunnel");
    let tunnel_addr = tun_listener.local_addr().expect("tunnel addr");
    let tls_srv = bundle.build_server_config().expect("tls srv");
    let c1_ctrl = control1.clone();
    let c1_data = control1.clone();
    let tunnel_task = tokio::spawn(async move {
        serve_dual_plane_mtls_acceptor(
            tun_listener,
            tls_srv,
            move |nid, inst, _epoch, tx, rx| {
                let _ = c1_ctrl.attach_node(nid, inst, tx, rx);
            },
            move |dp| {
                c1_data.register_data_plane(dp);
            },
            |_nid, _epoch, _stream| {},
        )
        .await;
    });

    let auth1 =
        HttpAuthConfig::with_durable_auth(control1.api_keys().clone(), Some(admin_key.to_owned()));
    let app1 =
        KaryonServer::router_with_snapshots_dir(control1.clone(), auth1, tmp.path().join("snaps1"));
    let http1_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http1");
    let http1_addr = http1_listener.local_addr().expect("http1 addr");
    let host_base = format!("https://localhost:{}", http1_addr.port());
    let https_tls = bundle.build_https_server_config().expect("host HTTPS");
    let srv1_task = tokio::spawn(async move {
        serve_router_with_tls(http1_listener, app1, https_tls)
            .await
            .expect("serve host HTTPS");
    });

    // --- Real KaryonNode connected to Server 1 over Dual-Plane mTLS ---
    let node_root = tmp.path().join("node1");
    let journal =
        Arc::new(NodeOperationalJournal::open(&node_root.join("journal.sqlite")).expect("journal"));
    let (substrate, image_store, init_binary, image_ref) =
        pty_backend(&node_root, &journal, contained).await;
    let broker_dir = if contained { "run/capsules" } else { "broker" };
    let broker = Arc::new(
        karyon_broker::CapsuleBrokerRegistry::new(signer, node_root.join(broker_dir))
            .expect("broker"),
    );
    let hub = if contained {
        KaryonNode::production_hub(&node_root).expect("production hub")
    } else {
        Arc::new(karyon_hub::CapsuleHubRegistry::new(node_root.join("hub")).expect("hub"))
    };
    let node_id = NodeId::new("node-pty-1");
    let node = KaryonNode::new(
        node_id.clone(),
        node_root.join("runtime"),
        substrate,
        image_store,
        journal,
        broker,
        hub,
        init_binary.clone(),
    )
    .expect("node");
    if let Some(binary) = init_binary {
        node.start_runtime(&node_root, [19; 32])
            .await
            .expect("start runtime");
        node.enable_detached_shims(karyon_node::DetachedShimRuntimeConfig {
            shim_bin: binary,
            drivers_root: node_root.join("drivers"),
            custom_manifest_dir: None,
        });
        node.set_isolation_ready(true);
    }
    let unresolved = node.recover_from_journal().await.expect("recover");

    let tls_cli = bundle
        .issue_node_identity(&node_id)
        .expect("node certificate")
        .build_client_config()
        .expect("node client TLS");
    let mut dual = connect_dual_plane_mtls(
        &[tunnel_addr],
        "localhost",
        tls_cli,
        node_id.clone(),
        node.instance_id().to_owned(),
        1,
    )
    .await
    .expect("connect dual plane");
    let (rx_from_ctrl, inbound_data_streams) = dual.take_receivers();
    let dp_loop = node.spawn_data_plane_loop(inbound_data_streams);
    let node_loop = node.spawn_control_loop(dual.tx_to_control.clone(), rx_from_ctrl, unresolved);

    // Wait until Server 1 has both control tunnel and Data-Plane Yamux handle for node-pty-1.
    for _ in 0..400 {
        if control1.connected_node_ids().contains(&node_id)
            && control1.data_plane(&node_id).is_some()
            && (!contained || node.readiness_snapshot().lease_valid)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(control1.data_plane(&node_id).is_some());
    assert!(
        !contained || node.readiness_snapshot().lease_valid,
        "acquire requires live node lease"
    );

    // Acquire a real Capsule on Server 1 -> Node 1.
    let mut spec = CapsuleSpec::minimal_for_test(image_ref);
    spec.namespace = Namespace::new("team-pty");
    spec.agent.driver = "exec".into();
    let acquired = control1
        .acquire_capsule(spec)
        .await
        .expect("acquire capsule on node-pty-1");
    let cid = acquired.record.capsule_id.clone();

    let (http2_addr, srv2_task) = start_pty_follower(
        tmp.path(),
        &acquired.record,
        node.instance_id(),
        &host_base,
        admin_key,
        &bundle,
    )
    .await;
    let base = format!(
        "wss://localhost:{}/v1/capsules/{}",
        http2_addr.port(),
        cid.0
    );
    let assertions = std::panic::AssertUnwindSafe(async {
        let http = reqwest::Client::builder()
            .no_proxy()
            .add_root_certificate(bundle.build_reqwest_ca_cert().expect("cluster CA"))
            .build()
            .expect("HTTPS client");
        for route in ["pty", "port-forward"] {
            for token in [None, Some(admin_key)] {
                let mut request = http.get(format!(
                    "{host_base}/internal/v1/capsules/{}/{route}",
                    cid.0
                ));
                if let Some(token) = token {
                    request = request.bearer_auth(token);
                }
                assert_eq!(
                    request.send().await.expect("internal route").status(),
                    reqwest::StatusCode::UNAUTHORIZED,
                    "{route} requires internal peer authentication before upgrade",
                );
            }
        }
        if contained {
            #[cfg(target_os = "linux")]
            check_resident_streams(&base, &acquired.record, admin_key, &bundle.ca_cert_der).await;
        } else {
            check_fake_streams(
                &base,
                &acquired.record.namespace,
                admin_key,
                &bundle.ca_cert_der,
            )
            .await;
        }
    });
    let outcome = futures::FutureExt::catch_unwind(assertions).await;
    control1
        .release_capsule(&cid, &acquired.record.namespace)
        .await
        .expect("release Capsule");
    dp_loop.abort();
    node_loop.abort();
    tunnel_task.abort();
    srv1_task.abort();
    srv2_task.abort();
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

#[cfg(unix)]
async fn check_fake_streams(
    base: &str,
    namespace: &Namespace,
    admin_key: &str,
    ca_cert_der: &[u8],
) {
    // === TEST A: Interactive WebSocket PTY + TIOCSWINSZ Resize routed via Follower Server 2 ===
    let pty_url = format!("{base}/pty?cols=80&rows=24");
    let mut ws_pty = follower_ws(&pty_url, namespace, admin_key, ca_cert_der).await;
    ws_pty
        .send(WsMessage::Text(
            serde_json::json!({ "type": "resize", "cols": 132, "rows": 42 })
                .to_string()
                .into(),
        ))
        .await
        .expect("send resize");
    tokio::time::sleep(Duration::from_millis(80)).await;
    ws_pty
        .send(WsMessage::Binary(
            b"stty size; echo PTY_FOLLOWER_RESIZE_OK\nexit\n"
                .to_vec()
                .into(),
        ))
        .await
        .expect("send pty stdin");

    let mut pty_out = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(400), ws_pty.next()).await {
            Ok(Some(Ok(WsMessage::Binary(b)))) => {
                pty_out.push_str(&String::from_utf8_lossy(&b));
                if pty_out.contains("42 132") && pty_out.contains("PTY_FOLLOWER_RESIZE_OK") {
                    break;
                }
            }
            Ok(Some(Ok(WsMessage::Text(t)))) => {
                pty_out.push_str(&t);
                if pty_out.contains("42 132") && pty_out.contains("PTY_FOLLOWER_RESIZE_OK") {
                    break;
                }
            }
            Ok(Some(Ok(WsMessage::Close(_)))) | Ok(None) => break,
            _ => {}
        }
    }
    let _ = ws_pty.close(None).await;
    assert!(
        pty_out.contains("PTY_FOLLOWER_RESIZE_OK"),
        "expected PTY bidirectional stdout via Follower->HostingServer->Yamux->Node, got:\n{pty_out}"
    );
    assert!(
        pty_out.contains("42 132"),
        "expected TIOCSWINSZ resize to apply rows=42 cols=132 in PTY, got:\n{pty_out}"
    );

    // A Node without a Capsule NetnsSlot must never reach a host listener.
    let host = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind host sentinel");
    let port = host.local_addr().expect("host port").port();
    let url = format!("{base}/port-forward?port={port}");
    let mut ws = follower_ws(&url, namespace, admin_key, ca_cert_der).await;
    let _ = ws
        .send(WsMessage::Binary(b"PORT_FWD_FOLLOWER_DATA".to_vec().into()))
        .await;
    tokio::time::timeout(Duration::from_secs(5), async {
    loop {
        tokio::select! {
            connected = host.accept() => panic!("port-forward reached host loopback: {connected:?}"),
            message = ws.next() => match message {
                Some(Ok(WsMessage::Text(msg))) => {
                    let error: serde_json::Value = serde_json::from_str(&msg).expect("error frame");
                    assert_eq!(error["type"], "error");
                    assert!(error["message"].as_str().is_some_and(|s| s.contains("NetnsSlot")), "{error}");
                    break;
                }
                None | Some(Err(_)) | Some(Ok(WsMessage::Close(_))) => break,
                Some(Ok(WsMessage::Binary(data))) => panic!("unexpected host data: {data:?}"),
                _ => {}
            }
        }
    }
}).await.expect("port-forward should fail promptly");
    assert!(
        tokio::time::timeout(Duration::from_millis(100), host.accept())
            .await
            .is_err()
    );
}

#[cfg(target_os = "linux")]
#[path = "support/daemon_cluster.rs"]
#[allow(dead_code)]
// Share the image and binary helpers without starting the single-plane CLI cluster.
mod daemon_cluster;

// The port-forward dialer execs current_exe with the netns and socket FDs.
// libtest owns main in this integration binary. Dispatch its re-exec before
// libtest parses those arguments or starts threads, as the production CLI does.
#[cfg(target_os = "linux")]
#[used]
#[unsafe(link_section = ".init_array")]
static DISPATCH_NETNS_DIAL: extern "C" fn() = {
    extern "C" fn dispatch() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::process::CommandExt;
        // Read argv from procfs independently of libc's constructor ordering.
        let Ok(command) = std::fs::read("/proc/self/cmdline") else {
            return;
        };
        let mut args = command.split(|b| *b == 0).skip(1);
        let enter = karyon_substrate::INTERNAL_CAPSULE_ENTER_ARG;
        if args.next() == Some(enter.as_bytes()) {
            // The netns dialer passes through the environment (including the test's
            // KARYON_RELEASE_BINARY) and its three explicitly inheritable FDs.
            let _ = std::process::Command::new(daemon_cluster::binary::karyon_binary())
                .arg(enter)
                .args(args.take_while(|s| !s.is_empty()).map(OsStr::from_bytes))
                .exec();
            // SAFETY: Only reached if replacing this dedicated helper failed.
            unsafe { libc::_exit(126) };
        }
    }
    dispatch
};

#[cfg(target_os = "linux")]
async fn check_resident_streams(
    base: &str,
    record: &karyon_schema::CapsuleRecord,
    admin_key: &str,
    ca_cert_der: &[u8],
) {
    use std::collections::BTreeSet;
    use std::fs;
    use std::os::fd::AsRawFd;
    let procs = std::path::Path::new("/sys/fs/cgroup")
        .join(karyon_substrate::DEFAULT_CGROUP_SLICE)
        .join(&record.capsule_id.0)
        .join("cgroup.procs");
    let members = || -> BTreeSet<u32> {
        fs::read_to_string(&procs)
            .expect("capsule cgroup")
            .split_whitespace()
            .map(|p| p.parse().expect("host PID"))
            .collect()
    };
    let baseline = members();
    let init = baseline
        .iter()
        .copied()
        .find(|pid| {
            fs::read_to_string(format!("/proc/{pid}/status")).is_ok_and(|status| {
                status
                    .lines()
                    .find_map(|line| line.strip_prefix("NSpid:"))
                    .is_some_and(|list| list.split_whitespace().next_back() == Some("1"))
            })
        })
        .expect("resident PID 1");
    assert!(
        baseline
            .iter()
            .any(|pid| fs::read(format!("/proc/{pid}/cmdline"))
                .is_ok_and(
                    |args| args.split(|b| *b == 0).nth(1) == Some(b"internal-shim".as_slice())
                )),
        "expected detached shim"
    );

    let script = r#"
        trap '' HUP
        IFS= read -r request && [ "$request" = fingerprint ] || exit 1
        while read -r key value rest; do
            case "$key" in Uid:) uid=$value;; Gid:) gid=$value;; Seccomp:) seccomp=$value;; esac
        done < /proc/self/status
        [ "$$" -gt 1 ] && [ -d /proc/1 ] || exit 2
        set -- $(/bin/stty size)
        /bin/sleep 60 & sleeper=$!
        printf 'PTY %s %s %s %s %s %s %s %s\n' "$uid" "$gid" "$seccomp" "$PWD" "$1" "$2" "$$" "$sleeper"
        wait "$sleeper"
    "#;
    let mut url = reqwest::Url::parse(&format!("{base}/pty")).expect("PTY URL");
    url.query_pairs_mut().append_pair(
        "cmd",
        &serde_json::json!(["/bin/sh", "-c", script]).to_string(),
    );
    let mut ws = follower_ws(url.as_str(), &record.namespace, admin_key, ca_cert_der).await;
    ws.send(WsMessage::Text(
        serde_json::json!({"type":"resize","cols":132,"rows":42})
            .to_string()
            .into(),
    ))
    .await
    .expect("resize through follower");
    ws.send(WsMessage::Binary(b"fingerprint\n".to_vec().into()))
        .await
        .expect("PTY stdin");
    let (shell, sleep) = tokio::time::timeout(Duration::from_secs(10), async {
        let mut output = String::new();
        loop {
            match ws.next().await.expect("PTY open").expect("PTY frame") {
                WsMessage::Binary(data) => output.push_str(&String::from_utf8_lossy(&data)),
                other => panic!("unexpected PTY frame: {other:?}, output: {output}"),
            }
            for line in output.split_inclusive('\n').filter(|l| l.ends_with('\n')) {
                if let Some(fields) = line.trim().strip_prefix("PTY ") {
                    let words: Vec<_> = fields.split_whitespace().collect();
                    assert_eq!(words.len(), 8, "{line}");
                    assert_eq!(
                        &words[..6],
                        ["1000", "1000", "2", "/workspace", "42", "132"]
                    );
                    return (
                        words[6].parse::<u32>().expect("guest shell PID"),
                        words[7].parse::<u32>().expect("sleep PID"),
                    );
                }
            }
        }
    })
    .await
    .expect("guest PTY fingerprint");
    assert!(shell > 1 && sleep > 1 && shell != sleep);
    assert!(members().len() >= baseline.len() + 2);
    ws.close(None).await.expect("disconnect PTY");
    drop(ws);
    tokio::time::timeout(Duration::from_secs(5), async {
        while members() != baseline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("disconnect must reap the HUP-trapping shell and its child");

    // Only this short-lived OS thread enters the pinned guest network namespace.
    // A socket bound there retains the namespace when returned to the test runtime.
    let netns = fs::File::open(format!("/proc/{init}/ns/net")).expect("resident network namespace");
    let host_port = tokio::net::TcpSocket::new_v4().expect("host TCP socket");
    host_port
        .bind(([127, 0, 0, 1], 0).into())
        .expect("reserve host port without listening");
    let guest_addr = host_port.local_addr().expect("port for guest listener");
    let listener = std::thread::spawn(move || {
        // SAFETY: This thread owns a live descriptor for the resident network namespace.
        assert_eq!(
            unsafe { libc::setns(netns.as_raw_fd(), libc::CLONE_NEWNET) },
            0
        );
        std::net::TcpListener::bind(guest_addr).expect("bind capsule loopback")
    })
    .join()
    .expect("listener thread");
    let host_probe = tokio::net::TcpStream::connect(guest_addr)
        .await
        .expect_err("host loopback must not reach guest listener");
    assert_eq!(host_probe.kind(), std::io::ErrorKind::ConnectionRefused);
    listener.set_nonblocking(true).expect("nonblocking");
    let listener = TcpListener::from_std(listener).expect("guest listener");
    let echo = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("accept guest loopback");
        let mut received = [0; 4];
        tcp.read_exact(&mut received)
            .await
            .expect("forwarded request");
        assert_eq!(&received, b"PING");
        tcp.write_all(b"ECHO:PING").await.expect("guest reply");
    });
    let url = format!("{base}/port-forward?port={}", guest_addr.port());
    let mut ws = follower_ws(&url, &record.namespace, admin_key, ca_cert_der).await;
    ws.send(WsMessage::Binary(b"PING".to_vec().into()))
        .await
        .expect("send over follower");
    tokio::time::timeout(Duration::from_secs(8), async {
        let mut data = Vec::new();
        while data.len() < b"ECHO:PING".len() {
            match ws.next().await.expect("port-forward open").expect("frame") {
                WsMessage::Binary(chunk) => data.extend_from_slice(&chunk),
                other => panic!("unexpected port-forward frame {other:?}"),
            }
        }
        assert_eq!(data, b"ECHO:PING");
        echo.await.expect("guest listener received data");
    })
    .await
    .expect("bidirectional guest TCP traffic");
    drop(ws);
}

#[cfg(unix)]
async fn start_pty_follower(
    root: &std::path::Path,
    record: &karyon_schema::CapsuleRecord,
    instance_id: &str,
    host_base: &str,
    admin_key: &str,
    bundle: &MtlsClusterBundle,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    // --- Server 2 (Follower Server: NO local tunnel to Node-1; routes via NodeGatewayRecord to Server 1) ---
    let engine2 =
        Arc::new(StateEngine::open(&root.join("srv2.sqlite"), Arc::new(SystemClock)).expect("db2"));
    let control2 = ControlService::new(engine2, CapsuleTokenSigner::generate());
    attach_pty_cas(&control2, root, 2, bundle);
    let auth2 =
        HttpAuthConfig::with_durable_auth(control2.api_keys().clone(), Some(admin_key.to_owned()));
    let app2 =
        KaryonServer::router_with_snapshots_dir(control2.clone(), auth2, root.join("snaps2"));
    let http2_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http2");
    let http2_addr = http2_listener.local_addr().expect("http2 addr");
    let https_tls = bundle.build_https_server_config().expect("follower HTTPS");
    let srv2_task = tokio::spawn(async move {
        serve_router_with_tls(http2_listener, app2, https_tls)
            .await
            .expect("serve follower HTTPS");
    });

    // Mirror CapsuleRecord + NodeGatewayRecord onto Follower Server 2 (as OpenRaft replication does).
    control2
        .propose(ControlCommand::CreateBudgetPool {
            spec: BudgetPoolSpec {
                pool_id: record.budget_pool_id.clone(),
                namespace: record.namespace.clone(),
                max_cost_micro_usd: 5_000_000,
                pricing_version: "v1".into(),
            },
        })
        .await
        .expect("replicate pool on follower");
    control2
        .propose(ControlCommand::RegisterNode {
            node_id: record.node_id.clone(),
            instance_id: instance_id.to_owned(),
        })
        .await
        .expect("replicate node on follower");
    control2
        .propose(ControlCommand::RegisterCapsule {
            capsule_id: record.capsule_id.clone(),
            namespace: record.namespace.clone(),
            node_id: record.node_id.clone(),
            budget_pool_id: record.budget_pool_id.clone(),
            family_baseline_id: record.family_baseline_id.clone(),
            initial_generation_id: record.current_generation_id.clone(),
            epoch: record.epoch,
        })
        .await
        .expect("replicate capsule record on follower");
    control2
        .propose(ControlCommand::RegisterNodeGateway {
            node_id: record.node_id.clone(),
            hosting_server_id: 1,
            conn_epoch: 1,
            server_mesh_addr: host_base.to_owned(),
        })
        .await
        .expect("replicate node gateway on follower");
    (http2_addr, srv2_task)
}

#[cfg(unix)]
async fn follower_ws(
    url: &str,
    namespace: &Namespace,
    key: &str,
    ca_cert_der: &[u8],
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>> {
    let mut request = url.into_client_request().expect("WebSocket request");
    request.headers_mut().insert(
        "Authorization",
        format!("Bearer {key}").parse().expect("auth"),
    );
    request.headers_mut().insert(
        "X-Karyon-Namespace",
        namespace.0.parse().expect("namespace"),
    );
    request.headers_mut().insert(
        TRACEPARENT_HEADER,
        "00-11111111111111111111111111111111-2222222222222222-01"
            .parse()
            .expect("traceparent"),
    );
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_cert_der.into()).expect("cluster CA");
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("TLS versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = tokio_tungstenite::Connector::Rustls(Arc::new(tls));
    tokio_tungstenite::connect_async_tls_with_config(request, None, true, Some(connector))
        .await
        .expect("connect via follower")
        .0
}
