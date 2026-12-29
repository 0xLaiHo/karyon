//! Three released server processes. No kernel privileges, real provider credentials,
//! execution Nodes, or pre-existing cluster are used by this control-plane gate.
//! KARYON_RELEASE_BINARY=/.../karyon cargo test -p karyon-control --test q1_server_quorum -- --ignored --nocapture

use karyon_control::{MtlsClusterBundle, write_secret_file_0600};
use karyon_node::{DualPlaneTunnelHandle, connect_dual_plane_mtls};
use karyon_schema::{
    BudgetPoolId, BudgetSliceId, BudgetSliceLease, BudgetSliceLeaseRequest,
    BudgetSliceReconcileRequest, ControlToNodeFrame, Namespace, NodeId, NodeToControlFrame,
    PricingCatalog, SliceRequest,
};
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::Write,
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    process::{Child, Command},
    time::{sleep, timeout},
};
use uuid::Uuid;

struct Server {
    id: usize,
    http: SocketAddr,
    raft: SocketAddr,
    tunnel: SocketAddr,
    process: Option<Child>,
}

impl Server {
    fn start(&mut self, bin: &Path, root: &Path, peers: &str, bearer: &str) {
        assert!(self.process.is_none());
        let log = File::options()
            .append(true)
            .create(true)
            .open(root.join(format!("server-{}.log", self.id)))
            .unwrap();
        self.process = Some(
            Command::new(bin)
                .arg("server")
                .args([
                    "--raft-id",
                    &self.id.to_string(),
                    "--raft-listen",
                    &self.raft.to_string(),
                    "--http-listen",
                    &self.http.to_string(),
                    "--tunnel-listen",
                    &self.tunnel.to_string(),
                    "--peers",
                    peers,
                    "--tls-dir",
                ])
                .arg(root.join("tls"))
                .arg("--state-dir")
                .arg(root.join(format!("server-{}", self.id)))
                .env("KARYON_API_KEY", bearer)
                .stdout(Stdio::from(log.try_clone().unwrap()))
                .stderr(Stdio::from(log))
                .kill_on_drop(true)
                .spawn()
                .expect("spawn released server"),
        );
    }
    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.http)
    }
}

fn authenticated_client(bearer: &str) -> Client {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::AUTHORIZATION,
        format!("Bearer {bearer}").parse().unwrap(),
    );
    Client::builder()
        .no_proxy()
        .default_headers(headers)
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap()
}

async fn ready(client: &Client, server: &Server) {
    timeout(Duration::from_secs(30), async {
        loop {
            if client
                .get(server.url("/v1/nodes"))
                .send()
                .await
                .is_ok_and(|r| r.status().is_success())
            {
                return;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("quorum-backed HTTP read");
}

async fn tunnel(server: &Server, tls: &Path, instance: &str) -> DualPlaneTunnelHandle {
    let node = NodeId::new("budget-witness");
    let id = MtlsClusterBundle::load_or_provision_node_identity(tls, &node).unwrap();
    static NEXT_CONNECTION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let mut handle = connect_dual_plane_mtls(
        &[server.tunnel],
        "localhost",
        id.build_client_config().unwrap(),
        node,
        instance.to_owned(),
        NEXT_CONNECTION.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
    )
    .await
    .unwrap();
    let ack = timeout(Duration::from_secs(10), handle.rx_from_control.recv())
        .await
        .unwrap();
    assert!(matches!(ack, Some(ControlToNodeFrame::RegisterAck { .. })));
    handle
}

async fn slice(handle: &mut DualPlaneTunnelHandle, request: SliceRequest) -> BudgetSliceLease {
    let id = Uuid::new_v4().to_string();
    handle
        .tx_to_control
        .send(NodeToControlFrame::BudgetSlice {
            request_id: id.clone(),
            request,
        })
        .unwrap();
    timeout(Duration::from_secs(10), async {
        while let Some(frame) = handle.rx_from_control.recv().await {
            if let ControlToNodeFrame::SliceDecision { request_id, result } = frame
                && request_id == id
            {
                return *result.expect("committed slice receipt").0;
            }
        }
        panic!("tunnel closed without acknowledgement")
    })
    .await
    .expect("slice reply deadline")
}

async fn webhook(
    client: &Client,
    server: &Server,
    service: &str,
    secret: &str,
    seq: u64,
    replay: bool,
) -> Value {
    let body = serde_json::to_vec(
        &json!({"eventId": format!("alert-{seq}"), "payload": {"incident":"one","n":seq}}),
    )
    .unwrap();
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
    let signature = hex::encode(ring::hmac::sign(&key, &body).as_ref());
    let res = client
        .post(server.url(&format!("/v1/services/{service}/events")))
        .header("X-Karyon-Signature", format!("sha256={signature}"))
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        if replay {
            StatusCode::OK
        } else {
            StatusCode::ACCEPTED
        }
    );
    let receipt: Value = res.json().await.unwrap();
    assert_eq!(receipt, json!({"seq": seq, "replay": replay}));
    receipt
}

async fn get(client: &Client, server: &Server, path: &str) -> Value {
    client
        .get(server.url(path))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap()
}

// Opening an expired election timer on resume must not disrupt the live majority.
async fn pause_follower(admin: &Client, client: &Client, servers: &[Server], leader: usize) {
    let path = "/v1/cluster/members";
    let before = get(admin, &servers[leader], path).await;
    assert_eq!(before["leaderId"], servers[leader].id);
    let term = before["currentTerm"].as_u64().unwrap();
    let follower = &servers[(leader + 1) % servers.len()];
    let pid = follower.process.as_ref().unwrap().id().unwrap().to_string();
    let signal = |name: &str| {
        assert!(
            std::process::Command::new("kill")
                .args([name, &pid])
                .status()
                .unwrap()
                .success()
        );
    };
    signal("-STOP");
    // Longer than the full election timeout, while the majority keeps committing.
    for n in 0..20 {
        client
            .post(servers[leader].url("/v1/budget-pools"))
            .json(
                &json!({"poolId": format!("resume-{n}"), "namespace":"default",
                          "maxCostMicroUsd":12121, "pricingVersion":"resume-v1"}),
            )
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        sleep(Duration::from_millis(250)).await;
    }
    signal("-CONT");
    ready(client, follower).await;
    sleep(Duration::from_secs(2)).await;
    for s in servers {
        let view = get(admin, s, path).await;
        assert_eq!(view["currentTerm"], term, "follower wakeup changed term");
        assert_eq!(view["leaderId"], servers[leader].id);
        assert_eq!(
            get(client, s, "/v1/budget-pools/resume-19").await["maxCostMicroUsd"],
            12121
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "release qualification; set KARYON_RELEASE_BINARY to the release executable"]
async fn quorum_preserves_acknowledged_service_inbox_and_budget_after_member_kill() {
    let bin =
        PathBuf::from(std::env::var_os("KARYON_RELEASE_BINARY").expect("set release binary path"))
            .canonicalize()
            .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let tls = root.join("tls");
    MtlsClusterBundle::load_or_create_in_dir(&tls).unwrap();
    let signer = karyon_broker::CapsuleTokenSigner::generate();
    write_secret_file_0600(
        &tls.join("capsule-token.ed25519.key"),
        &signer.secret_bytes(),
    )
    .unwrap();
    std::fs::write(
        tls.join("capsule-token.ed25519.pub"),
        signer.verifier().public_bytes(),
    )
    .unwrap();
    let ports: Vec<_> = (0..9)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let mut servers: Vec<_> = ports
        .chunks_exact(3)
        .enumerate()
        .map(|(i, p)| Server {
            id: i + 1,
            http: p[0].local_addr().unwrap(),
            raft: p[1].local_addr().unwrap(),
            tunnel: p[2].local_addr().unwrap(),
            process: None,
        })
        .collect();
    let peers = servers
        .iter()
        .map(|s| format!("{}={}", s.id, s.raft))
        .collect::<Vec<_>>()
        .join(",");
    drop(ports);
    let bearer = Uuid::new_v4().to_string();
    let admin = authenticated_client(&bearer);
    for s in &mut servers {
        s.start(&bin, root, &peers, &bearer);
    }
    // Static administrator credentials have no read-index barrier. Use a
    // replicated API key for every oracle read so followers prove catch-up.
    let key: Value = timeout(Duration::from_secs(30), async {
        loop {
            if let Ok(response) = admin
                .post(servers[0].url("/v1/tokens"))
                .json(&json!({"namespace":"default","label":"q1-witness"}))
                .send()
                .await
                && response.status().is_success()
            {
                return response.json().await.unwrap();
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("initial token quorum commit");
    let client = authenticated_client(key["token"].as_str().unwrap());
    for s in &servers {
        ready(&client, s).await;
    }
    let mut leaders = Vec::new();
    for (index, s) in servers.iter().enumerate() {
        let metrics = client
            .get(s.url("/metrics"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        if metrics.lines().any(|l| l == "karyon_raft_is_leader 1") {
            leaders.push(index);
        }
    }
    assert_eq!(leaders.len(), 1);
    let leader = leaders[0];
    pause_follower(&admin, &client, &servers, leader).await;
    let targets = [leader, (leader + 1) % 3, (leader + 2) % 3];
    let mut witness = File::create(root.join("client-receipts.jsonl")).unwrap();
    let instance = Uuid::new_v4().to_string();
    // Each pass removes just one member. Restore and verify its catch-up before the next pass.
    for failed in targets {
        let service = format!("pager-{failed}");
        let key = Uuid::new_v4().to_string();
        let origin = &servers[failed];
        let view: Value = client.post(origin.url("/v1/services")).json(&json!({
            "workloadId":service,"namespace":"default","template":{"image":"fixture:control-only","agent":{"driver":"exec","args":["-c","true"]}},
            "dedupKeyExpression":"payload.incident","webhookSecret":key, "maxCostMicroUsd":1000
        })).send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
        let pool = view["budgetPoolId"].as_str().unwrap();
        let pool_path = format!("/v1/budget-pools/{pool}");
        let service_path = format!("/v1/services/{service}");
        let mut conn = tunnel(origin, &tls, &instance).await;
        let sid = BudgetSliceId::new(format!("slice-{failed}"));
        let leased = slice(
            &mut conn,
            SliceRequest::Lease(BudgetSliceLeaseRequest {
                namespace: Namespace::new("default"),
                slice_id: sid.clone(),
                pool_id: BudgetPoolId::new(pool),
                node_id: NodeId::new("budget-witness"),
                capsule_id: None,
                requested_micro_usd: 300,
                ttl_ms: 600_000,
                pricing_version: PricingCatalog::default_catalog().version,
            }),
        )
        .await;
        assert_eq!(leased.granted_micro_usd, 300);
        let delta = SliceRequest::Reconcile(BudgetSliceReconcileRequest {
            namespace: Namespace::new("default"),
            slice_id: sid,
            seq: 1,
            spent_delta_micro_usd: 70,
            capsule_id: None,
            close_slice: false,
        });
        let settled = slice(&mut conn, delta.clone()).await;
        assert_eq!(settled.spent_micro_usd, 70);
        let mut receipts = Vec::new();
        for seq in 1..=8 {
            receipts.push(webhook(&client, origin, &service, &key, seq, false).await);
        }
        let evidence = json!({"member":origin.id,"service":service,"pool":pool,"sliceReceipt":settled,"inboxReceipts":receipts});
        writeln!(witness, "{evidence}").unwrap();
        witness.sync_all().unwrap();
        println!("external ACKs {evidence}");
        // No polling followers before the kill. Only requests acknowledged to the external client count.
        let mut victim = servers[failed].process.take().unwrap();
        victim.kill().await.unwrap();
        drop(conn);
        let survivor = (failed + 1) % 3;
        for (index, s) in servers.iter().enumerate() {
            if index != failed {
                ready(&client, s).await;
            }
        }
        for (index, s) in servers.iter().enumerate() {
            if index == failed {
                continue;
            }
            let p = get(&client, s, &pool_path).await;
            assert_eq!(p["spentMicroUsd"], 70);
            assert_eq!(p["heldMicroUsd"], 230);
            assert_eq!(p["maxCostMicroUsd"], 1000);
            let restored = get(&client, s, &service_path).await;
            assert_eq!(restored["budgetPoolId"], view["budgetPoolId"]);
            assert_eq!(restored["bindings"][0]["receivedSeq"], 8);
        }
        let live = &servers[survivor];
        let mut conn = tunnel(live, &tls, &instance).await;
        assert_eq!(slice(&mut conn, delta).await.spent_micro_usd, 70);
        for seq in 1..=8 {
            webhook(&client, live, &service, &key, seq, true).await;
        }
        webhook(&client, live, &service, &key, 9, false).await;
        drop(conn);
        servers[failed].start(&bin, root, &peers, &bearer);
        ready(&client, &servers[failed]).await;
        let caught_up = get(&client, &servers[failed], &service_path).await;
        assert_eq!(caught_up["bindings"][0]["receivedSeq"], 9);
        let budget = get(&client, &servers[failed], &pool_path).await;
        assert_eq!(budget["heldMicroUsd"], 230);
        assert_eq!(budget["spentMicroUsd"], 70);
    }
    for server in &mut servers {
        server.process.take().unwrap().kill().await.unwrap();
    }
}
