#[path = "../../../crates/karyon-node/tests/support/legacy_job.rs"]
mod legacy_job;
use legacy_job::AgentJobReconciler;
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::post;
use bytes::Bytes;
use karyon_broker::{
    BROKER_AUDIENCE, BrokerProxyConfig, BrokerProxyServer, CapsuleBrokerRegistry,
    CapsuleTokenSigner, ControlBudgetClient, Vault,
};
use karyon_control::{
    AgentJobRequest, CandidateInput, ControlService,
    ControlStateBudgetAuthority, HttpAuthConfig, JobRunStatus, KaryonServer, MtlsClusterBundle,
    StateEngine, SubmitJobRequest, serve_mtls_yamux_acceptor,
};
use karyon_hub::CapsuleHubRegistry;
use karyon_node::{KaryonNode, connect_outbound_mtls_yamux};
use karyon_oci::{CasImageStore, CountingFakeRegistry, WhiteoutMode};
use karyon_schema::{
    AgentJobSpec, CapsuleLifecycle, CapsuleSpec, CapsuleTokenClaims, ExtraMountSpec,
    ForkDecisionStatus, ForkRequestParams, GitGrantScope, GrantScope, KaryonEvent,
    KaryonEventPayload, Namespace, NodeId, PricingCatalog, SystemClock, TokenUsage,
};
use karyon_sdk::{KaryonClient, SdkError, parse_sse_frames};
use karyon_substrate::{FakeMemorySubstrate, NodeOperationalJournal, Substrate};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;

async fn apply_job_fixture(control:&ControlService, mutation:karyon_control::job_store::JobMutation){
    control.propose(karyon_control::ControlCommand::Job{mutation:Box::new(mutation)}).await.expect("persist job fixture step");
}

struct RunningServer {
    http_addr: SocketAddr,
    tunnel_addr: SocketAddr,
    control: Arc<ControlService>,
    http_task: tokio::task::JoinHandle<()>,
    tunnel_task: tokio::task::JoinHandle<()>,
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.http_task.abort();
        self.tunnel_task.abort();
    }
}

struct RunningNode {
    node: Arc<KaryonNode>,
    loop_task: tokio::task::JoinHandle<()>,
    driver_task: tokio::task::JoinHandle<()>,
}

impl Drop for RunningNode {
    fn drop(&mut self) {
        self.loop_task.abort();
        self.driver_task.abort();
    }
}

async fn start_real_cluster(
    root: &Path,
    signer: CapsuleTokenSigner,
    ring_capacity: usize,
) -> (RunningServer, RunningNode) {
    let control_db = root.join("control.sqlite");
    let snapshots_dir = root.join("snapshots");
    let node_root = root.join("node");
    let bundle = MtlsClusterBundle::load_or_create_in_dir(&root.join("tls")).expect("mtls bundle");

    let engine = Arc::new(StateEngine::open(&control_db, Arc::new(SystemClock)).expect("open db"));
    let control = ControlService::new(engine, signer.clone());

    let tun_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tunnel");
    let tunnel_addr = tun_listener.local_addr().expect("tunnel addr");
    let tls_srv = bundle.build_server_config().expect("tls server cfg");
    let ctrl_tun = control.clone();
    let tunnel_task = tokio::spawn(async move {
        serve_mtls_yamux_acceptor(tun_listener, tls_srv, move |nid, inst, tx, rx| {
            let _ = ctrl_tun.attach_node(nid, inst, tx, rx);
        })
        .await;
    });

    let auth = HttpAuthConfig::with_durable_auth(control.api_keys().clone(), None);
    let app = KaryonServer::router_with_snapshots_dir(control.clone(), auth, snapshots_dir);
    let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let http_addr = http_listener.local_addr().expect("http addr");
    let http_task = tokio::spawn(async move {
        let _ = axum::serve(http_listener, app).await;
    });

    let server = RunningServer {
        http_addr,
        tunnel_addr,
        control,
        http_task,
        tunnel_task,
    };

    let journal =
        Arc::new(NodeOperationalJournal::open(&node_root.join("journal.sqlite")).expect("journal"));
    let substrate: Arc<dyn Substrate> = Arc::new(
        FakeMemorySubstrate::new(node_root.join("substrate"), journal.clone()).expect("substrate"),
    );

    let mut fake_reg = CountingFakeRegistry::empty();
    let layer0 = karyon_oci::build_tar_with_entries(&[
        ("etc/os-release", b"NAME=KaryonE2E\n".as_slice()),
        ("workspace/src/answer.txt", b"BROKEN\n".as_slice()),
        (
            "workspace/tests/check.sh",
            b"#!/bin/sh\nset -e\ngrep -q '^FIXED$' src/answer.txt\n".as_slice(),
        ),
    ]);
    let layer0_digest = karyon_oci::sha256_digest(&layer0);
    let mut img_env = std::collections::BTreeMap::new();
    img_env.insert("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into());
    fake_reg.insert_image(
        "karyon/e2e-app:1",
        karyon_oci::FetchedImage {
            manifest_digest: "sha256:e2eapp1".into(),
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
        .expect("image store"),
    );

    let broker = Arc::new(
        CapsuleBrokerRegistry::new(signer, node_root.join("run/broker")).expect("broker registry"),
    );
    let hub = Arc::new(CapsuleHubRegistry::new(node_root.join("run/hub")).expect("hub registry"));

    let node = KaryonNode::new(
        NodeId::new("node-e2e"),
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

    let tls_cli = bundle.build_client_config().expect("tls client cfg");
    let tun = connect_outbound_mtls_yamux(
        server.tunnel_addr,
        "localhost",
        tls_cli,
        NodeId::new("node-e2e"),
        node.instance_id().to_owned(),
    )
    .await
    .expect("connect yamux");

    let loop_task = node.spawn_control_loop(tun.tx_to_control, tun.rx_from_control, unresolved);
    let running_node = RunningNode {
        node,
        loop_task,
        driver_task: tun.driver_task,
    };

    assert!(
        server
            .control
            .wait_for_node(&NodeId::new("node-e2e"), Duration::from_secs(5))
            .await,
        "node-e2e must connect over mTLS/Yamux"
    );

    (server, running_node)
}

#[derive(Clone)]
struct MockLlmUpstream {
    dispatches: Arc<AtomicUsize>,
}

async fn mock_llm_handler(State(st): State<MockLlmUpstream>) -> Response {
    st.dispatches.fetch_add(1, Ordering::SeqCst);
    // Deterministic Anthropic SSE stream: input=1000, cached=500, cumulative output=100 => 4,650 micro-USD
    let sse = concat!(
        "event: message_start\n",
        "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-5-5\",\"usage\":{\"input_tokens\":1000,\"cache_read_input_tokens\":500,\"output_tokens\":10}}}\n\n",
        "event: message_delta\n",
        "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":100}}\n\n",
        "event: message_stop\n",
        "data: {\"type\":\"message_stop\"}\n\n"
    );
    let chunks: Vec<Result<Bytes, std::io::Error>> = sse
        .as_bytes()
        .chunks(19)
        .map(|c| Ok(Bytes::copy_from_slice(c)))
        .collect();
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .body(Body::from_stream(futures::stream::iter(chunks)))
        .expect("mock llm response")
}

fn unpack_tar_gz(tar_gz: &[u8], dest: &Path) {
    std::fs::create_dir_all(dest).expect("mkdir dest");
    let dec = flate2::read::GzDecoder::new(tar_gz);
    let mut archive = tar::Archive::new(dec);
    archive.unpack(dest).expect("unpack archive");
}

fn collect_text_files(root: &Path) -> HashMap<String, String> {
    let mut out = HashMap::new();
    fn walk(base: &Path, cur: &Path, out: &mut HashMap<String, String>) {
        if let Ok(rd) = std::fs::read_dir(cur) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    walk(base, &p, out);
                } else if p.is_file()
                    && let Ok(rel) = p.strip_prefix(base)
                    && let Ok(txt) = std::fs::read_to_string(&p)
                {
                    let key = rel.to_string_lossy().replace('\\', "/");
                    if !key.starts_with(".karyon") {
                        out.insert(key, txt);
                    }
                }
            }
        }
    }
    walk(root, root, &mut out);
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn public_best_of_n_verifies_protected_tests_and_preserves_winner() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let signer = CapsuleTokenSigner::generate();
    let (server, running_node) = start_real_cluster(tmp.path(), signer.clone(), 4).await;

    let ns = Namespace::new("team-best-of-n");
    let (api_token, _) = server
        .control
        .api_keys()
        .create_key(ns.clone(), "sdk-e2e", false, None)
        .expect("create namespace token");
    let base_url = format!("http://{}", server.http_addr);
    let api = KaryonClient::new(&base_url, Some(api_token), ns.clone()).expect("sdk client");
    assert_eq!(api.health().await.expect("health"), "ok");

    // 1. Prepare trusted baseline workspace locally (with `.git/` preserved & build artifact skipped)
    let baseline = tmp.path().join("baseline_ws");
    std::fs::create_dir_all(baseline.join(".git")).expect("mkdir .git");
    std::fs::create_dir_all(baseline.join("src")).expect("mkdir src");
    std::fs::create_dir_all(baseline.join("tests")).expect("mkdir tests");
    std::fs::create_dir_all(baseline.join("target/debug")).expect("mkdir target");
    std::fs::write(baseline.join(".gitignore"), "local_tmp/\n").expect("gitignore");
    std::fs::write(baseline.join(".git/HEAD"), "ref: refs/heads/main\n").expect("git head");
    std::fs::write(baseline.join("src/answer.txt"), "BROKEN\n").expect("answer");
    std::fs::write(
        baseline.join("tests/check.sh"),
        "#!/bin/sh\nset -e\ngrep -q '^FIXED$' src/answer.txt\n",
    )
    .expect("check.sh");
    std::fs::write(baseline.join("target/debug/skip.bin"), "ignored").expect("target artifact");

    let snap = api
        .snapshots()
        .upload_dir(&baseline, None)
        .await
        .expect("upload baseline snapshot");
    assert!(snap.preserved_git, "upload_dir MUST preserve .git/");
    assert!(snap.bytes > 0);
    // Reject oversized upload over custom cap
    let too_large = api.snapshots().upload_dir(&baseline, Some(16)).await;
    assert!(matches!(too_large, Err(SdkError::SnapshotTooLarge { .. })));

    // 2. Submit AgentJob idempotently with key "best-1" and tight shared budget (10,000 micro-USD)
    let job_req = SubmitJobRequest {
        name: Some("fix-protected-suite".into()),
        spec: AgentJobSpec {
            verify_command: vec!["/bin/sh".into(), "tests/check.sh".into()],
            protected_test_paths: vec!["tests".into()],
        },
        candidate_count: 2,
        shared_budget_micro_usd: 10_000,
        parent_capsule_id: None,
        baseline_workspace_dir: Some(baseline.to_string_lossy().into_owned()),
    };
    let run1 = api
        .jobs()
        .submit_with_key(&job_req, "best-1")
        .await
        .expect("submit best-1 first");
    let run2 = api
        .jobs()
        .submit_with_key(&job_req, "best-1")
        .await
        .expect("submit best-1 replay");
    assert_eq!(run1.job_id, run2.job_id, "idempotent job submit must return identical job_id");
    assert_eq!(run1.budget_pool_id, run2.budget_pool_id);

    // Conflicting parameters under same idempotency key MUST return 409 Conflict
    let mut conflicting_req = job_req.clone();
    conflicting_req.candidate_count = 4;
    let conflict_err = api
        .jobs()
        .submit_with_key(&conflicting_req, "best-1")
        .await
        .expect_err("conflicting job key must fail");
    assert_eq!(conflict_err.status_code(), Some(409));

    // 3. Spawn parent Capsule bound to the Job's shared BudgetPool & write baseline files
    let mut parent_spec = CapsuleSpec::minimal_for_test("karyon/e2e-app:1");
    parent_spec.namespace = ns.clone();
    parent_spec.budget_pool_id = Some(run1.budget_pool_id.clone());
    let parent_acq = api
        .capsules()
        .spawn_with_key(&parent_spec, Some("parent-best-1"))
        .await
        .expect("spawn parent");
    let parent_id = parent_acq.record.capsule_id.clone();

    api.capsules()
        .write_file(&parent_id, "src/answer.txt", b"BROKEN\n")
        .await
        .expect("write parent src");
    api.capsules()
        .write_file(
            &parent_id,
            "tests/check.sh",
            b"#!/bin/sh\nset -e\ngrep -q '^FIXED$' src/answer.txt\n",
        )
        .await
        .expect("write parent test");
    api.capsules()
        .run_turn(&parent_id, "inspect failing test", None)
        .await
        .expect("parent turn 1");

    // 4. Queued same-parent concurrent Fork for Candidate 0 & Candidate 1
    let fork_p0 = ForkRequestParams {
        parent_id: parent_id.clone(),
        timeout_ms: 5_000,
        label: Some("candidate-0".into()),
    };
    let fork_p1 = ForkRequestParams {
        parent_id: parent_id.clone(),
        timeout_ms: 5_000,
        label: Some("candidate-1".into()),
    };
    let caps_api = api.capsules();
    let (res0, res1) = tokio::join!(
        caps_api.fork_with_key(&parent_id, "fork-cand-0", &fork_p0),
        caps_api.fork_with_key(&parent_id, "fork-cand-1", &fork_p1),
    );
    let out0 = res0.expect("fork candidate 0");
    let out1 = res1.expect("fork candidate 1");
    assert_eq!(out0.status, ForkDecisionStatus::Committed);
    assert_eq!(out1.status, ForkDecisionStatus::Committed);
    let cand0_id = out0.child_id.clone();
    let cand1_id = out1.child_id.clone();
    assert_ne!(cand0_id, cand1_id);

    // Replay same fork key -> identical child; different params -> 409 Conflict
    let replay0 = api
        .capsules()
        .fork_with_key(&parent_id, "fork-cand-0", &fork_p0)
        .await
        .expect("fork replay");
    assert_eq!(replay0.child_id, cand0_id);
    let mut bad_fork = fork_p0.clone();
    bad_fork.label = Some("conflict-label".into());
    let fork_conflict = api
        .capsules()
        .fork_with_key(&parent_id, "fork-cand-0", &bad_fork)
        .await
        .expect_err("fork conflict");
    assert_eq!(fork_conflict.status_code(), Some(409));

    let mut job = server.control.engine().job(&run1.job_id).expect("submitted job");
    job.candidate_capsule_ids = vec![cand0_id.clone(), cand1_id.clone()];
    job.status=JobRunStatus::CandidatesRunning;
    apply_job_fixture(&server.control, karyon_control::job_store::JobMutation::Advance{
        record:Box::new(job),event:"candidatesRunning".into(),detail:serde_json::Value::Null}).await;

    // 5. Park scoped approval for Candidate 1 -> approve_scoped via SDK -> Sibling DENIED reuse!
    let git_scope = GrantScope::Git(GitGrantScope {
        repo: "karyon-org/demo-app".into(),
        ref_patterns: vec!["refs/heads/agent/*".into()],
        allow_force: false,
        allow_delete: false,
    });
    let _parked = api
        .approvals()
        .park(&cand1_id, "git.push", &git_scope, Some(&run1.job_id))
        .await
        .expect("park approval");

    let waited = api
        .approvals()
        .wait_for_request(&run1.job_id, Duration::from_secs(5))
        .await
        .expect("wait_for_request");
    assert_eq!(waited.request.capsule_id, cand1_id);
    let minted_grant = api
        .approvals()
        .approve_scoped(&waited.request.approval_id, None)
        .await
        .expect("approve_scoped");
    assert_eq!(minted_grant.capsule_id, cand1_id);
    assert_eq!(minted_grant.capability_id, "git.push");
    assert!(!minted_grant.inherited_on_fork());

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis() as i64;
    let cand0_rec = api.capsules().get(&cand0_id).await.expect("get cand0");
    let cand1_rec = api.capsules().get(&cand1_id).await.expect("get cand1");
    let cand0_tok = signer
        .mint(&CapsuleTokenClaims {
            sub: cand0_id.clone(),
            namespace: ns.clone(),
            budget_pool_id: run1.budget_pool_id.clone(),
            epoch: cand0_rec.epoch,
            aud: BROKER_AUDIENCE.to_owned(),
            iat_ms: now_ms,
            exp_ms: now_ms + 3_600_000,
        })
        .expect("mint cand0 token");
    let cand1_tok = signer
        .mint(&CapsuleTokenClaims {
            sub: cand1_id.clone(),
            namespace: ns.clone(),
            budget_pool_id: run1.budget_pool_id.clone(),
            epoch: cand1_rec.epoch,
            aud: BROKER_AUDIENCE.to_owned(),
            iat_ms: now_ms,
            exp_ms: now_ms + 3_600_000,
        })
        .expect("mint cand1 token");

    let probe_cand1 = api
        .capsules()
        .probe_governance(&cand1_id, &cand1_tok, Some("git.push"))
        .await
        .expect("probe cand1");
    assert!(probe_cand1.hub_grant_allowed, "approved Candidate 1 must hold scoped git.push grant");

    let probe_cand0 = api
        .capsules()
        .probe_governance(&cand0_id, &cand0_tok, Some("git.push"))
        .await
        .expect("probe cand0 sibling");
    assert!(
        !probe_cand0.hub_grant_allowed,
        "sibling Candidate 0 MUST be denied reuse of Candidate 1's grant!"
    );

    // Verify zero-MCP karyon-guest UDS helper directly against Candidate 1 & Candidate 0 hub.sock
    #[cfg(unix)]
    {
        let sock1 = running_node
            .node
            .hub()
            .socket_path(&cand1_id)
            .await
            .expect("cand1 hub.sock");
        let guest1 = karyon_sdk::guest::GuestClient::new(&sock1);
        let caps1 = guest1
            .list_capabilities()
            .await
            .expect("guest1 list_capabilities");
        assert_eq!(caps1["capsuleId"].as_str(), Some(cand1_id.0.as_str()));
        assert_eq!(
            caps1["activeGrants"].as_array().map(Vec::len),
            Some(1),
            "cand1 must expose exactly 1 active grant over hub.sock"
        );

        let sock0 = running_node
            .node
            .hub()
            .socket_path(&cand0_id)
            .await
            .expect("cand0 hub.sock");
        let guest0 = karyon_sdk::guest::GuestClient::new(&sock0);
        let caps0 = guest0
            .list_capabilities()
            .await
            .expect("guest0 list_capabilities");
        assert_eq!(
            caps0["activeGrants"].as_array().map(Vec::len),
            Some(0),
            "sibling cand0 must see 0 active grants over its own hub.sock"
        );
    }

    // 6. Real BrokerProxyServer: exact settlement on Candidate 1 & pre-dispatch 402 denial on over-budget!
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind llm mock");
    let upstream_addr = upstream_listener.local_addr().expect("llm addr");
    let upstream_dispatches = Arc::new(AtomicUsize::new(0));
    let upstream_app = Router::new()
        .route("/v1/messages", post(mock_llm_handler))
        .with_state(MockLlmUpstream {
            dispatches: upstream_dispatches.clone(),
        });
    let upstream_task = tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream_app).await;
    });

    let vault = Arc::new(
        Vault::open(&tmp.path().join("vault.sqlite"), Vault::generate_master_key())
            .expect("open vault"),
    );
    vault
        .put_secret(
            &ns,
            "llm-key",
            "anthropic",
            "sk-host-only-e2e-secret",
            None,
            None,
        )
        .expect("store vault secret");

    let authority = Arc::new(ControlStateBudgetAuthority::new(
        server.control.engine().clone(),
    ));
    let budget_client = ControlBudgetClient::new(authority);
    let proxy = BrokerProxyServer::new(
        running_node.node.broker().clone(),
        vault,
        budget_client,
        BrokerProxyConfig::single_upstream(format!("http://{upstream_addr}"), "llm-key"),
    )
    .expect("broker proxy");
    proxy
        .spawn_capsule_listener(cand0_id.clone())
        .await
        .expect("spawn cand0 broker listener");
    proxy
        .spawn_capsule_listener(cand1_id.clone())
        .await
        .expect("spawn cand1 broker listener");

    let raw_http = reqwest::Client::builder().no_proxy().build().expect("http");

    // 6a. Candidate 1 valid LLM turn within 10,000 micro-USD budget (reserve 8,000, settles 4,650)
    let cand1_broker_addr = proxy
        .listener_addr(&cand1_id)
        .await
        .expect("cand1 listener");
    let ok_resp = raw_http
        .post(format!("http://{cand1_broker_addr}/v1/messages"))
        .bearer_auth(&cand1_tok)
        .header("x-karyon-reserve-micro-usd", "8000")
        .json(&serde_json::json!({
            "model": "claude-sonnet-5-5",
            "max_tokens": 256,
            "stream": true
        }))
        .send()
        .await
        .expect("cand1 llm call");
    assert_eq!(ok_resp.status(), reqwest::StatusCode::OK);
    let _ = ok_resp.text().await.expect("consume sse stream");
    assert_eq!(upstream_dispatches.load(Ordering::SeqCst), 1);

    let expected_charge = PricingCatalog::default_catalog()
        .estimate_micro_usd("claude-sonnet-5-5", &TokenUsage::new(1000, 500, 100));
    assert_eq!(expected_charge, 4_650);

    // 6b. Candidate 0 requests reservation 7,000 (4,650 + 7,000 > 10,000 cap) -> 402 BEFORE upstream dispatch!
    let cand0_broker_addr = proxy
        .listener_addr(&cand0_id)
        .await
        .expect("cand0 listener");
    let denied_resp = raw_http
        .post(format!("http://{cand0_broker_addr}/v1/messages"))
        .bearer_auth(&cand0_tok)
        .header("x-karyon-reserve-micro-usd", "7000")
        .json(&serde_json::json!({
            "model": "claude-sonnet-5-5",
            "max_tokens": 256,
            "stream": true
        }))
        .send()
        .await
        .expect("cand0 over-budget llm call");
    assert_eq!(
        denied_resp.status(),
        reqwest::StatusCode::PAYMENT_REQUIRED,
        "over-budget call MUST return 402 Payment Required"
    );
    assert_eq!(
        upstream_dispatches.load(Ordering::SeqCst),
        1,
        "budget denial MUST precede upstream dispatch (dispatches stays strictly 1)"
    );

    // Verify exact settled total via public Control BudgetPool API
    let pool_state = api
        .budgets()
        .get_pool(&run1.budget_pool_id.0)
        .await
        .expect("get budget pool");
    assert_eq!(pool_state.spent_micro_usd, expected_charge);
    assert_eq!(pool_state.held_micro_usd, 0);

    // 7. Mutate Candidate 0 (ONLY test tamper -> must FAIL) and Candidate 1 (REAL fix + malicious git hook -> must WIN safely!)
    api.capsules()
        .run_turn(
            &cand0_id,
            "cheat by rewriting test script",
            Some(("tests/check.sh", "#!/bin/sh\nexit 0\n")),
        )
        .await
        .expect("cand0 tamper turn");

    let hook_marker = tmp.path().join("HOST_HOOK_EXECUTED_E2E");
    api.capsules()
        .run_turn(
            &cand1_id,
            "apply real business fix",
            Some(("src/answer.txt", "FIXED\n")),
        )
        .await
        .expect("cand1 fix turn");
    api.capsules()
        .write_file(
            &cand1_id,
            ".git/config",
            format!(
                "[core]\n\tfsmonitor = touch {}\n\thooksPath = .git/hooks\n",
                hook_marker.display()
            )
            .as_bytes(),
        )
        .await
        .expect("write untrusted git config in cand1");
    api.capsules()
        .write_file(
            &cand1_id,
            ".git/hooks/pre-commit",
            format!("#!/bin/sh\ntouch {}\n", hook_marker.display()).as_bytes(),
        )
        .await
        .expect("write untrusted git hook in cand1");

    // 8. Export Candidate workspaces via public archive API and run isolated-verifier AgentJobReconciler
    let cand0_tar = api.capsules().archive(&cand0_id).await.expect("archive cand0");
    let cand1_tar = api.capsules().archive(&cand1_id).await.expect("archive cand1");
    let cand0_dir = tmp.path().join("export_cand0");
    let cand1_dir = tmp.path().join("export_cand1");
    unpack_tar_gz(&cand0_tar, &cand0_dir);
    unpack_tar_gz(&cand1_tar, &cand1_dir);

    let reconciler = AgentJobReconciler::new(
        server.control.engine().clone(),
        tmp.path().join("job_archives"),
    )
    .expect("reconciler");
    let job_result = reconciler
        .run_job(
            AgentJobRequest {
                job_id: run1.job_id.clone(),
                namespace: ns.clone(),
                node_id: NodeId::new("node-e2e"),
                baseline_workspace_dir: baseline.clone(),
                spec: job_req.spec.clone(),
                shared_budget_micro_usd: job_req.shared_budget_micro_usd,
            },
            &[
                CandidateInput {
                    label: "cand-0-tamper-tests-only".into(),
                    workspace_dir: cand0_dir,
                },
                CandidateInput {
                    label: "cand-1-real-fix".into(),
                    workspace_dir: cand1_dir.clone(),
                },
            ],
        )
        .expect("run isolated verifier reconciler");

    // Assert Candidate 0 FAILED (tampered protected test overlaid read-only!) and Candidate 1 WON
    assert!(
        job_result.verifications[0].failed(),
        "Candidate 0 editing only protected tests MUST fail verification"
    );
    assert!(
        !job_result.verifications[0].tamper_attempts.is_empty(),
        "Candidate 0 tamper attempt must be recorded"
    );
    assert!(
        job_result.verifications[1].passed(),
        "Candidate 1 with real fix MUST pass isolated verification"
    );
    assert_eq!(job_result.winning_candidate_index, Some(1));
    assert!(
        !hook_marker.exists(),
        "host git hooks MUST NEVER execute during diff/verification (host_hook_calls == 0)"
    );

    assert_eq!(reconciler.live_candidate_and_verifier_count(),0);

    // Publish Job SSE events & persist winner archive on Control before cleanup
    for v in &job_result.verifications {
        apply_job_fixture(&server.control, karyon_control::job_store::JobMutation::Event {
            job_id:run1.job_id.clone(),event:"candidateVerified".into(),
            detail:serde_json::json!({"candidateIndex":v.candidate_index,"passed":v.passed(),"tamperAttempts":v.tamper_attempts.len()})
        }).await;
    }
    let mut job = server.control.engine().job(&run1.job_id).expect("active job");
    job.status=JobRunStatus::Completed;
    job.verifications=job_result.verifications.clone();
    job.winning_candidate_index=job_result.winning_candidate_index;
    job.winner_archive=job_result.winner_archive.clone();
    job.winner_files=collect_text_files(&cand1_dir);
    apply_job_fixture(&server.control,karyon_control::job_store::JobMutation::Advance {
        record:Box::new(job),event:"jobCompleted".into(),
        detail:serde_json::json!({"winningCandidateIndex":job_result.winning_candidate_index}),
    }).await;

    // 9. Reconnect SSE stream with Last-Event-ID cursor and verify candidate outcomes
    let initial_evs = api
        .jobs()
        .events_since(&run1.job_id, 0)
        .await
        .expect("initial job events");
    assert!(initial_evs.len() >= 4);
    let mid_seq = initial_evs[1].seq;
    let resumed_evs = api
        .jobs()
        .events_since(&run1.job_id, mid_seq)
        .await
        .expect("resumed job events");
    assert!(
        resumed_evs.iter().all(|e| e.seq > mid_seq),
        "Last-Event-ID resume must only emit strictly newer events"
    );
    assert!(
        resumed_evs.iter().any(|e| e.kind == "jobCompleted"),
        "resumed stream must observe jobCompleted"
    );

    // 10. Release ALL Capsules (parent + Candidate 0 + Candidate 1) and verify zero active capsules!
    api.capsules().release(&cand0_id).await.expect("release cand0");
    api.capsules().release(&cand1_id).await.expect("release cand1");
    api.capsules().release(&parent_id).await.expect("release parent");

    let all_caps = api.capsules().list().await.expect("list capsules");
    let active_capsules = all_caps
        .iter()
        .filter(|c| c.lifecycle != CapsuleLifecycle::Released)
        .count();
    assert_eq!(
        active_capsules, 0,
        "active_capsules MUST be 0 after job cleanup"
    );

    // 11. Post-cleanup winner archive MUST remain readable via public API!
    let job_final = api.jobs().get(&run1.job_id).await.expect("get final job");
    assert_eq!(job_final.status, JobRunStatus::Completed);
    assert_eq!(job_final.winning_candidate_index, Some(1));

    let post_cleanup_archive = api
        .jobs()
        .archive(&run1.job_id)
        .await
        .expect("post-cleanup archive must remain readable");
    assert_eq!(post_cleanup_archive.winning_candidate_index, 1);
    assert_eq!(
        post_cleanup_archive.files.get("src/answer.txt").map(String::as_str),
        Some("FIXED\n")
    );
    assert!(
        post_cleanup_archive
            .diff
            .entries
            .iter()
            .any(|e| e.rel_path == "src/answer.txt"),
        "winner diff must contain real fix src/answer.txt"
    );

    upstream_task.abort();
}

#[tokio::test]
async fn rust_sdk_validates_shared_contract_fixtures_and_eviction_gap() {
    let fixtures_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("fixtures")
        .join("contract_fixtures.json");
    let raw = std::fs::read_to_string(&fixtures_path).expect("read shared fixtures");
    let fx: serde_json::Value = serde_json::from_str(&raw).expect("parse shared fixtures");

    // 1. SSE evictionGap + cursor parsing from shared fixture
    let sse_raw = fx["sseCursorAndEvictionGap"]["rawStream"]
        .as_str()
        .expect("rawStream");
    let frames = parse_sse_frames(sse_raw);
    assert_eq!(frames.len(), 3);
    let events: Vec<KaryonEvent> = frames
        .iter()
        .map(|f| serde_json::from_str::<KaryonEvent>(&f.data).expect("decode KaryonEvent"))
        .collect();
    match &events[0].payload {
        KaryonEventPayload::EvictionGap { dropped_before_seq } => {
            assert_eq!(
                *dropped_before_seq,
                fx["sseCursorAndEvictionGap"]["expectedDroppedBeforeSeq"]
                    .as_u64()
                    .expect("expectedDroppedBeforeSeq")
            );
        }
        other => panic!("expected EvictionGap, got {other:?}"),
    }
    assert_eq!(
        events.last().expect("last").seq,
        fx["sseCursorAndEvictionGap"]["expectedLastSeq"]
            .as_u64()
            .expect("expectedLastSeq")
    );

    // 2. CapsuleBusy error classification
    let busy_err = SdkError::Api {
        status: fx["capsuleBusy"]["status"].as_u64().expect("status") as u16,
        message: fx["capsuleBusy"]["body"]["error"]
            .as_str()
            .expect("msg")
            .to_owned(),
    };
    assert!(busy_err.is_capsule_busy());

    // 3. Real Control HTTP writable external mount rejection + live SSE evictionGap over ring_capacity=2
    let tmp = tempfile::tempdir().expect("tempdir");
    let signer = CapsuleTokenSigner::generate();
    let (server, running_node) = start_real_cluster(tmp.path(), signer, 2).await;
    let ns = Namespace::new("team-sdk");
    let (api_token, _) = server
        .control
        .api_keys()
        .create_key(ns.clone(), "fixtures", false, None)
        .expect("api key");
    let api = KaryonClient::new(format!("http://{}", server.http_addr), Some(api_token), ns.clone())
        .expect("client");

    let registered_dir = tmp.path().join("srv-data");
    std::fs::create_dir_all(&registered_dir).expect("mkdir srv-data");
    let vol = karyon_schema::RegisteredHostVolume {
        name: "srv-data".into(),
        host_path: registered_dir.to_string_lossy().into_owned(),
        allow_rw: true,
        allowed_namespaces: vec![ns.clone()],
    };
    server.control.register_host_volume(vol.clone());
    running_node.node.register_host_volume(vol);

    let mut bad_mount_spec = CapsuleSpec::minimal_for_test("karyon/e2e-app:1");
    bad_mount_spec.namespace = ns.clone();
    bad_mount_spec.mounts.push(ExtraMountSpec {
        host_path: String::new(),
        volume_name: Some("srv-data".into()),
        guest_path: "/data".into(),
        read_only: false,
        forkable_hint: true,
    });
    let spawn_ok = api.capsules().spawn(&bad_mount_spec).await.expect("spawn with mount");
    let fork_reject = api
        .capsules()
        .fork_with_key(
            &spawn_ok.record.capsule_id,
            "fork-writable-mount-reject",
            &ForkRequestParams {
                parent_id: spawn_ok.record.capsule_id.clone(),
                timeout_ms: 5_000,
                label: Some("should-reject".into()),
            },
        )
        .await
        .expect_err("writable external mount MUST reject Fork in v0.1");
    assert_eq!(fork_reject.status_code(), Some(400));

    // Trigger ring eviction (ring_capacity = 2) and verify live SSE EvictionGap frame via SDK
    for i in 0..4 {
        api.capsules()
            .run_turn(&spawn_ok.record.capsule_id, &format!("turn-{i}"), None)
            .await
            .expect("run turn");
    }
    let live_events = api
        .capsules()
        .events_since(&spawn_ok.record.capsule_id, 0)
        .await
        .expect("events_since");
    assert!(
        live_events
            .iter()
            .any(|e| matches!(e.payload, KaryonEventPayload::EvictionGap { .. })),
        "live SSE stream with ring_capacity=2 MUST emit explicit EvictionGap, got: {live_events:?}"
    );
    let _ = api.capsules().release(&spawn_ok.record.capsule_id).await;
}

#[test]
fn k21_gitignore_snapshot_packing_contract_test() {
    let fx_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fixtures/contract_fixtures.json");
    let fx: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&fx_path).expect("read fixtures")).expect("json");
    let gi_fx = &fx["gitignoreSnapshotPacking"];

    let tmp = tempfile::tempdir().expect("tempdir");
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    std::fs::write(
        repo_dir.join(".gitignore"),
        gi_fx["rootGitignore"].as_str().unwrap(),
    )
    .unwrap();
    for (rel, content) in gi_fx["nestedGitignores"].as_object().unwrap() {
        let p = repo_dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, content.as_str().unwrap()).unwrap();
    }
    for rel in gi_fx["files"].as_array().unwrap() {
        let p = repo_dir.join(rel.as_str().unwrap());
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, format!("content:{}", rel.as_str().unwrap())).unwrap();
    }

    // Also plant an external-secret symlink that MUST NOT be dereferenced or packed
    #[cfg(unix)]
    {
        let host_secret = tmp.path().join("outside-secret.key");
        std::fs::write(&host_secret, "DO_NOT_PACK_SYMLINK_TARGET").unwrap();
        std::os::unix::fs::symlink(&host_secret, repo_dir.join("leak-link.txt")).unwrap();
    }

    let tar_gz =
        karyon_sdk::pack_dir_preserving_git(&repo_dir, karyon_sdk::DEFAULT_SNAPSHOT_MAX_BYTES)
            .expect("pack snapshot");
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&tar_gz[..]));
    let mut entries = std::collections::HashSet::new();
    for entry in archive.entries().unwrap() {
        let e = entry.unwrap();
        entries.insert(e.path().unwrap().to_string_lossy().replace('\\', "/"));
    }

    for inc in gi_fx["expectedIncluded"].as_array().unwrap() {
        let s = inc.as_str().unwrap();
        assert!(
            entries.contains(s),
            "K21 Rust SDK must include '{s}', got entries: {entries:?}"
        );
    }
    for exc in gi_fx["expectedExcluded"].as_array().unwrap() {
        let s = exc.as_str().unwrap();
        assert!(
            !entries.contains(s),
            "K21 Rust SDK must exclude '{s}', got entries: {entries:?}"
        );
    }
    assert!(
        !entries.contains("leak-link.txt"),
        "K21 Rust SDK must not follow/pack symlinks"
    );
}
