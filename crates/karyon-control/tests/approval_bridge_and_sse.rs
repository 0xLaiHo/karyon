//! Node and Control use their production in-process frame loops. Only image execution and
//! kernel containment are omitted: the guest talks HTTP through a real per-Capsule hub.sock.
#![cfg(target_os = "linux")]

use axum::{Json, Router, http::HeaderMap, routing::post};
use karyon_broker::{CapsuleBrokerRegistry, CapsuleTokenSigner, Vault};
use karyon_control::{
    ControlCommand, ControlService, GENESIS_AUDIT_HASH, NetworkFaultController, RaftControlConfig,
    RaftControlNode, RaftPeerNode, build_http_router, serve_router_with_tls, verify_audit_chain,
};
use karyon_hub::{CapsuleHubRegistry, git_proxy::now_ms, send_uds_http_request};
use karyon_node::KaryonNode;
use karyon_oci::{CasImageStore, CountingFakeRegistry};
use karyon_schema::{
    ApprovalEvent, ApprovalStatus, AuditEventKind, BudgetPoolId, CapabilityPolicy, CapsuleId,
    Epoch, GovernanceAuditEvent, Namespace, NodeId, NodeToControlFrame, SystemClock,
};
use karyon_substrate::{FakeMemorySubstrate, NodeOperationalJournal};
use reqwest::{Client, Response};
use rustls::pki_types::PrivatePkcs8KeyDer;
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    net::TcpListener,
    sync::mpsc,
    task::JoinHandle,
    time::{sleep, timeout},
};

const SECRET: &str = "vault-mcp-ops-credential";
const VAULT_KEY: [u8; 32] = [19; 32];
const WRITE: &str = "mcp:ops.ack";

fn ns() -> Namespace {
    Namespace::new("default")
}
fn owner() -> NodeId {
    NodeId::new("worker")
}
fn capsule() -> CapsuleId {
    CapsuleId::new("agent")
}

async fn mock_upstream(headers: HeaderMap, Json(req): Json<Value>) -> Json<Value> {
    assert_eq!(headers["authorization"], format!("Bearer {SECRET}"));
    assert_eq!(req["method"], "tools/call");
    assert_eq!(req["params"]["arguments"], json!({"incident":42}));
    Json(json!({"jsonrpc":"2.0","id":req["id"],
        "result":{"executed":req["params"]["name"], "echo":SECRET}}))
}

async fn configure_upstream(root: &Path) -> JoinHandle<()> {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let ca = root.join("upstream.der");
    fs::write(&ca, cert.cert.der()).unwrap();
    let tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/mcp", listener.local_addr().unwrap());
    let config = json!([{
        "name":"ops","url":url,"vaultCredentialId":"ops-key","caCertPath":ca,
        "allowPrivateNetwork":true,"authScheme":{"kind":"bearer"},
        "tools":[{"name":"read","mode":"on_demand"},{"name":"ack","mode":"approval_required"}]
    }]);
    fs::write(root.join("mcp-servers.json"), config.to_string()).unwrap();
    Vault::open(&root.join("vault.sqlite"), VAULT_KEY)
        .unwrap()
        .put_secret(&ns(), "ops-key", "token", SECRET, None, None)
        .unwrap();
    let router = Router::new().route("/mcp", post(mock_upstream));
    tokio::spawn(async move {
        serve_router_with_tls(listener, router, Arc::new(tls))
            .await
            .unwrap()
    })
}

struct Replica {
    raft: Arc<RaftControlNode>,
    service: Arc<ControlService>,
    url: String,
    http: JoinHandle<()>,
}

impl Replica {
    async fn start(
        root: &Path,
        id: u64,
        faults: NetworkFaultController,
        signer: CapsuleTokenSigner,
    ) -> Self {
        let mut cfg = RaftControlConfig::single_node(
            root.join(format!("replica-{id}")),
            "127.0.0.1:0".parse().unwrap(),
        );
        cfg.node_id = id;
        let raft = RaftControlNode::start(cfg, Arc::new(SystemClock), faults)
            .await
            .unwrap();
        let service = ControlService::new_with_raft(raft.clone(), signer);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let router = build_http_router(service.clone());
        let http = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        Self {
            raft,
            service,
            url,
            http,
        }
    }

    async fn stop(&self) {
        self.http.abort();
        self.raft.shutdown().await;
    }
}

async fn connect(
    node: &Arc<KaryonNode>,
    gateway: &Replica,
) -> (JoinHandle<()>, mpsc::UnboundedSender<NodeToControlFrame>) {
    let (control_tx, control_rx) = mpsc::unbounded_channel();
    let (node_tx, node_rx) = mpsc::unbounded_channel();
    gateway
        .service
        .attach_node_durable(owner(), node.instance_id().into(), control_tx, node_rx)
        .await
        .unwrap();
    let task = node.spawn_control_loop(node_tx.clone(), control_rx, vec![]);
    node_tx
        .send(NodeToControlFrame::Telemetry {
            sample: Default::default(),
        })
        .unwrap();
    timeout(Duration::from_secs(5), async {
        while !node.readiness_snapshot().lease_valid || !node.readiness_snapshot().connected {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("live Node lease");
    (task, node_tx)
}

struct Cluster {
    _root: tempfile::TempDir,
    replicas: Vec<Replica>,
    node: Arc<KaryonNode>,
    hub: Arc<CapsuleHubRegistry>,
    socket: PathBuf,
    worker: JoinHandle<()>,
    node_tx: mpsc::UnboundedSender<NodeToControlFrame>,
    upstream: JoinHandle<()>,
    client: Client,
}

impl Cluster {
    async fn start() -> Self {
        let root = tempfile::tempdir_in("/var/tmp").unwrap();
        let faults = NetworkFaultController::new();
        let signer = CapsuleTokenSigner::generate();
        let mut replicas = vec![];
        for id in 1..=3 {
            replicas.push(Replica::start(root.path(), id, faults.clone(), signer.clone()).await);
        }
        let members = replicas
            .iter()
            .map(|r| {
                (
                    r.raft.node_id(),
                    RaftPeerNode::new(r.raft.bound_addr().to_string()),
                )
            })
            .collect();
        replicas[0].raft.initialize_cluster(members).await.unwrap();
        for r in &replicas {
            r.raft
                .wait_for_leader(Duration::from_secs(5))
                .await
                .unwrap();
        }
        let leader = replicas.iter().position(|r| r.raft.is_leader()).unwrap();
        replicas.swap(0, leader);

        let state = root.path().join("node");
        fs::create_dir_all(&state).unwrap();
        let upstream = configure_upstream(&state).await;
        let journal =
            Arc::new(NodeOperationalJournal::open(&state.join("journal.sqlite")).unwrap());
        let substrate =
            Arc::new(FakeMemorySubstrate::new(state.join("vol"), journal.clone()).unwrap());
        let images = Arc::new(
            CasImageStore::new(
                state.join("oci"),
                64 * 1024 * 1024,
                vec![],
                Arc::new(CountingFakeRegistry::empty()),
            )
            .unwrap(),
        );
        let broker = Arc::new(CapsuleBrokerRegistry::new(signer, state.join("broker")).unwrap());
        let hub = KaryonNode::production_hub(&state).unwrap();
        let node = KaryonNode::new(
            owner(),
            state.join("runtime"),
            substrate,
            images,
            journal,
            broker,
            hub.clone(),
            None,
        )
        .unwrap();
        node.start_runtime(&state, VAULT_KEY).await.unwrap();
        let (worker, node_tx) = connect(&node, &replicas[0]).await;
        replicas[0]
            .service
            .propose(ControlCommand::RegisterCapsule {
                capsule_id: capsule(),
                namespace: ns(),
                node_id: owner(),
                budget_pool_id: BudgetPoolId::new("ops"),
                family_baseline_id: "base".into(),
                initial_generation_id: "generation".into(),
                epoch: Epoch(1),
            })
            .await
            .unwrap();
        let socket = hub
            .stage_capsule_hub_with_policy(
                capsule(),
                ns(),
                Epoch(1),
                true,
                CapabilityPolicy {
                    on_demand: vec!["mcp:ops.*".into()],
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let client = Client::builder().no_proxy().build().unwrap();
        Self {
            _root: root,
            replicas,
            node,
            hub,
            socket,
            worker,
            node_tx,
            upstream,
            client,
        }
    }

    async fn disconnect(&mut self) {
        self.worker.abort();
        let _ = (&mut self.worker).await;
        assert!(!self.node.readiness_snapshot().connected);
    }

    async fn kill_leader_and_reconnect(&mut self) {
        let old = self.replicas.remove(0);
        assert!(old.raft.is_leader());
        old.raft
            .faults()
            .isolate_node(old.raft.node_id(), &[1, 2, 3]);
        self.disconnect().await;
        old.stop().await;
        let leader = timeout(Duration::from_secs(8), async {
            loop {
                if let Some(i) = self.replicas.iter().position(|r| r.raft.is_leader())
                    && self
                        .replicas
                        .iter()
                        .all(|r| r.raft.current_leader() == Some(self.replicas[i].raft.node_id()))
                {
                    break i;
                }
                sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("surviving quorum elected a new leader");
        self.replicas.swap(0, leader);
        self.replicas[0]
            .raft
            .sync_linearizable_read()
            .await
            .unwrap();
        (self.worker, self.node_tx) = connect(&self.node, &self.replicas[0]).await;
    }

    async fn stop(mut self) {
        self.disconnect().await;
        self.node.graceful_shutdown().await;
        self.hub.release_capsule_hub(&capsule()).await;
        self.upstream.abort();
        for replica in self.replicas {
            replica.stop().await;
        }
    }

    async fn call(&self, tool: &str, expected: u16) -> Value {
        let req = json!({"jsonrpc":"2.0","id":17,"method":"tools/call",
            "params":{"name":format!("ops.{tool}"),"arguments":{"incident":42}}});
        let (status, _, body) = send_uds_http_request(
            &self.socket,
            "POST",
            "/v1/mcp",
            &[("content-type", "application/json")],
            &serde_json::to_vec(&req).unwrap(),
        )
        .await
        .unwrap();
        assert!(!String::from_utf8_lossy(&body).contains(SECRET));
        assert_eq!(status, expected, "{}", String::from_utf8_lossy(&body));
        let reply: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(reply["id"], 17);
        let result = reply["result"].clone();
        if expected == 200 {
            assert_eq!(result["executed"], tool);
        } else {
            assert_eq!(result["status"], "PENDING_APPROVAL");
            assert_eq!(result["capabilityId"], WRITE);
        }
        result
    }

    async fn subscribe(&self, index: usize, cursor: u64) -> Response {
        let url = &self.replicas[index].url;
        self.client
            .get(format!("{url}/v1/approvals/events?follow=true&queue_cap=4"))
            .header("Last-Event-ID", cursor)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
    }

    async fn approve(&self, id: &str) -> String {
        let base = &self.replicas[0].url;
        let body: Value = self
            .client
            .post(format!("{base}/v1/approvals/{id}/approve"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(body["approval"]["approvalId"], id);
        let grant_id = body["grant"]["grantId"].as_str().unwrap();
        assert!(
            self.hub
                .grants()
                .list_active_for_capsule(&capsule(), now_ms())
                .iter()
                .any(|g| g.grant_id == grant_id && g.capability_id == WRITE && g.epoch == Epoch(1))
        );
        grant_id.to_owned()
    }
}

// A response chunk can split a record or include multiple events.
struct Events {
    response: Response,
    buffered: Vec<u8>,
}

impl Events {
    fn new(response: Response) -> Self {
        Self {
            response,
            buffered: vec![],
        }
    }

    async fn next(&mut self) -> ApprovalEvent {
        timeout(Duration::from_secs(3), async {
            loop {
                if let Some(end) = self.buffered.windows(2).position(|w| w == b"\n\n") {
                    let block =
                        String::from_utf8(self.buffered.drain(..end + 2).collect()).unwrap();
                    if block.starts_with(':') {
                        continue;
                    }
                    assert!(!block.contains(SECRET));
                    let field = |name: &str| {
                        block
                            .lines()
                            .find_map(|line| line.strip_prefix(name))
                            .unwrap()
                            .trim()
                    };
                    let event: ApprovalEvent = serde_json::from_str(field("data:")).unwrap();
                    assert_eq!(field("id:"), event.seq.to_string());
                    assert_eq!(field("event:"), event.kind);
                    assert_eq!(event.namespace, ns());
                    assert_eq!(event.capsule_id, capsule());
                    assert_eq!(event.capability_id, WRITE);
                    return event;
                }
                let chunk = self.response.chunk().await.unwrap().expect("SSE closed");
                self.buffered.extend_from_slice(&chunk);
            }
        })
        .await
        .expect("missing approval event")
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn follower_sse_replays_after_leader_loss_and_grant_reaches_guest() {
    let mut c = Cluster::start().await;
    let mut events = Events::new(c.subscribe(1, 0).await);
    c.call("read", 200).await;
    let started = Instant::now();
    let result = c.call("ack", 202).await;
    let parked = events.next().await;
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(parked.approval_id, result["approvalId"]);
    assert_eq!(parked.kind, "approvalParked");
    assert_eq!(parked.status, ApprovalStatus::Pending);
    assert_eq!(parked.seq, 1);
    drop(events);

    c.kill_leader_and_reconnect().await;
    let mut resumed = Events::new(c.subscribe(0, parked.seq).await);
    let grant_id = c.approve(&parked.approval_id).await;
    let approved = resumed.next().await;
    assert_eq!(approved.kind, "approvalApproved");
    assert_eq!(approved.status, ApprovalStatus::Approved);
    assert_eq!(approved.seq, parked.seq + 1);
    assert_eq!(approved.approval_id, parked.approval_id);
    assert_eq!(approved.detail["grantId"], grant_id);
    c.call("ack", 200).await;
    drop(resumed);

    let follower = &c.replicas[1];
    follower.raft.sync_linearizable_read().await.unwrap();
    let url = format!(
        "{}/v1/approvals/events?after_seq={}",
        follower.url, parked.seq
    );
    let replay = c
        .client
        .get(&url)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(replay.matches("data:").count(), 1);
    assert!(replay.contains(&grant_id));
    let other = c
        .client
        .get(&url)
        .header("X-Karyon-Namespace", "other")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!other.contains("data:"));
    let audit: Value = c
        .client
        .get(format!("{}/v1/audit", follower.url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!audit.to_string().contains(SECRET));
    assert_eq!(audit["chainValid"], true);
    let records: Vec<GovernanceAuditEvent> =
        serde_json::from_value(audit["events"].clone()).unwrap();
    verify_audit_chain(&records, GENESIS_AUDIT_HASH).unwrap();
    assert!(
        records
            .iter()
            .any(|r| r.kind == AuditEventKind::GrantIssued && r.detail["grantId"] == grant_id)
    );
    c.replicas[0]
        .service
        .revoke_grant(ns(), capsule(), grant_id)
        .await
        .unwrap();
    assert!(
        !c.hub
            .grants()
            .has_active_grant(&capsule(), &ns(), WRITE, now_ms())
    );
    c.call("ack", 202).await;
    c.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn offline_approval_is_replayed_through_a_follower_without_reopening_denials() {
    let mut c = Cluster::start().await;
    let mut events = Events::new(c.subscribe(0, 0).await);
    c.call("ack", 202).await;
    let first = events.next().await;
    c.replicas[0]
        .service
        .deny_approval(first.approval_id.clone(), ns())
        .await
        .unwrap();
    let denied = events.next().await;
    assert_eq!(denied.kind, "approvalDenied");

    // The Node lease remains valid during a short interruption. A new request
    // stays local until the Node connects to a different Control replica.
    c.disconnect().await;
    let offline = c.call("ack", 202).await;
    assert_ne!(offline["approvalId"], first.approval_id);
    (c.worker, c.node_tx) = connect(&c.node, &c.replicas[1]).await;
    let replayed = events.next().await;
    assert_eq!(replayed.seq, denied.seq + 1);
    assert_eq!(replayed.kind, "approvalParked");
    assert_eq!(replayed.approval_id, offline["approvalId"]);
    let old = c.replicas[0]
        .service
        .workloads()
        .get_approval(&first.approval_id, &ns())
        .unwrap();
    assert_eq!(old.request.status, ApprovalStatus::Denied);
    drop(events);
    c.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn tunnel_only_accepts_the_hosting_node_and_namespace() {
    let c = Cluster::start().await;
    let service = &c.replicas[0].service;
    let foreign = CapsuleId::new("other-host");
    service
        .propose(ControlCommand::RegisterCapsule {
            capsule_id: foreign.clone(),
            namespace: ns(),
            node_id: NodeId::new("other-worker"),
            budget_pool_id: BudgetPoolId::new("ops"),
            family_baseline_id: "other-base".into(),
            initial_generation_id: "other-gen".into(),
            epoch: Epoch(2),
        })
        .await
        .unwrap();
    for (id, cid, namespace) in [
        ("foreign", foreign, ns()),
        ("namespace", capsule(), Namespace::new("other")),
        ("missing", CapsuleId::new("missing"), ns()),
    ] {
        c.node_tx
            .send(NodeToControlFrame::ParkApproval {
                approval: Box::new(karyon_schema::ApprovalRequest {
                    approval_id: id.into(),
                    capsule_id: cid,
                    namespace,
                    capability_id: WRITE.into(),
                    scope: karyon_schema::GrantScope::Generic {
                        resource: "ops.ack".into(),
                        actions: vec!["tools/call".into()],
                    },
                    status: ApprovalStatus::Pending,
                    created_at_ms: 0,
                }),
            })
            .unwrap();
    }
    // Same FIFO tunnel, so this real park is a barrier for the invalid frames.
    let mut events = Events::new(c.subscribe(0, 0).await);
    let valid = c.call("ack", 202).await;
    let event = events.next().await;
    assert_eq!(event.approval_id, valid["approvalId"]);
    assert_eq!(event.seq, 1);
    service
        .deny_approval(event.approval_id, ns())
        .await
        .unwrap();
    assert_eq!(events.next().await.status, ApprovalStatus::Denied);
    drop(events);
    c.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "run in release mode to enforce the 150 ms grant delivery budget"]
async fn approval_to_active_grant_latency() {
    let c = Cluster::start().await;
    let mut events = Events::new(c.subscribe(0, 0).await);
    let mut samples = Vec::new();
    for _ in 0..20 {
        let result = c.call("ack", 202).await;
        let parked = events.next().await;
        assert_eq!(parked.approval_id, result["approvalId"]);
        let start = Instant::now();
        let grant_id = c.approve(&parked.approval_id).await;
        samples.push(start.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(events.next().await.detail["grantId"], grant_id);
        c.replicas[0]
            .service
            .revoke_grant(ns(), capsule(), grant_id)
            .await
            .unwrap();
        assert!(
            !c.hub
                .grants()
                .has_active_grant(&capsule(), &ns(), WRITE, now_ms())
        );
    }
    drop(events);
    c.stop().await;
    samples.sort_by(f64::total_cmp);
    eprintln!(
        "Approval POST to active Hub grant (20 samples) p50={:.3} ms p95={:.3} ms",
        samples[9], samples[18]
    );
    if !cfg!(debug_assertions) {
        assert!(samples[18] <= 150.0);
    }
}
