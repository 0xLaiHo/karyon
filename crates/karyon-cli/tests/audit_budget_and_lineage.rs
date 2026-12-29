//! Exercise the installed CLI protocol over loopback, including an actual Control/Node fork.
use karyon_broker::{CapsuleBrokerRegistry, CapsuleTokenSigner};
use karyon_control::{
    AcquireApiResponse, ControlCommand, ControlService, GENESIS_AUDIT_HASH, HttpAuthConfig,
    StateEngine, build_http_router_with_auth, command::ArchivePrunePolicy, seal_audit_event,
};
use karyon_hub::CapsuleHubRegistry;
use karyon_node::KaryonNode;
use karyon_oci::{CasImageStore, CountingFakeRegistry, WhiteoutMode};
use karyon_schema::{
    AuditEventKind, AuditRecordInput, CapsuleRecord, CapsuleSpec, ForkManyOutcome, ForkOutcome,
    GovernanceAuditEvent, Namespace, NodeId, SystemClock,
};
use karyon_substrate::{FakeMemorySubstrate, NodeOperationalJournal};
use reqwest::Client;
use serde_json::{Value, json};
use std::{
    error::Error,
    fs,
    path::Path,
    process::Output,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{net::TcpListener, process::Command, sync::mpsc, task::JoinHandle};

const KEY: &str = "test-admin";
const IMAGE: &str = "test/lineage:1";

struct Control {
    service: Arc<ControlService>,
    url: String,
    client: Client,
    server: JoinHandle<()>,
}

impl Drop for Control {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Control {
    async fn start(root: &Path, signer: CapsuleTokenSigner) -> Result<Self, Box<dyn Error>> {
        let engine = StateEngine::open(&root.join("control.sqlite"), Arc::new(SystemClock))?;
        let service = ControlService::new(Arc::new(engine), signer);
        let router =
            build_http_router_with_auth(service.clone(), HttpAuthConfig::with_admin_token(KEY));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}", listener.local_addr()?);
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(15))
            .build()?;
        Ok(Self {
            service,
            url,
            client,
            server,
        })
    }

    async fn cli(&self, args: &[&str]) -> Value {
        let output = cli()
            .args(args)
            .args(["--api-url", &self.url, "--api-key", KEY])
            .output()
            .await
            .unwrap();
        success(output)
    }

    async fn capsules(&self) -> Result<Vec<CapsuleRecord>, reqwest::Error> {
        self.client
            .get(format!("{}/v1/capsules", self.url))
            .bearer_auth(KEY)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await
    }
}

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_karyon"));
    command
        .env_remove("KARYON_CA_CERT")
        .env_remove("KARYON_API_KEY")
        .env_remove("KARYON_API_URL")
        .env_remove("RUST_LOG");
    command
}

fn success(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("CLI JSON")
}

async fn verify_file(file: &Path) -> Output {
    cli()
        .args(["audit", "verify", "--file"])
        .arg(file)
        .output()
        .await
        .unwrap()
}

fn audit_input() -> AuditRecordInput {
    AuditRecordInput {
        namespace: Namespace::default(),
        capsule_id: None,
        actor: "operator".into(),
        kind: AuditEventKind::NodeCordoned,
        traceparent: None,
        subject_fingerprint: None,
        detail: json!({"nodeId": "worker"}),
    }
}

fn audit_chain(count: u64) -> Vec<GovernanceAuditEvent> {
    let mut events: Vec<GovernanceAuditEvent> = Vec::new();
    for seq in 1..=count {
        let prev = events
            .last()
            .map_or(GENESIS_AUDIT_HASH, |e| e.entry_hash.as_str());
        events.push(seal_audit_event(seq, seq as i64, prev, audit_input()));
    }
    events
}

#[tokio::test]
async fn budget_and_paginated_audit_through_cli() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let control = Control::start(dir.path(), CapsuleTokenSigner::generate()).await?;
    let pool = control
        .cli(&[
            "budget",
            "create",
            "--pool-id",
            "pool#1",
            "--max-cost-micro-usd",
            "120000",
            "--namespace",
            "research",
            "--pricing-version",
            "v3",
        ])
        .await;
    assert_eq!(pool["poolId"], "pool#1");
    assert_eq!(pool["namespace"], "research");
    let detail = control.cli(&["budget", "get", "--pool-id", "pool#1"]).await;
    assert_eq!(detail["pricingVersion"], "v3");
    assert_eq!(detail["availableMicroUsd"], 120000);

    // Cross the verifier's 1,000-event page boundary.
    let commands: Vec<_> = (1..=1003)
        .map(|seq| {
            (
                ControlCommand::RecordAuditEvent {
                    input: Box::new(audit_input()),
                },
                seq,
            )
        })
        .collect();
    let engine = control.service.engine();
    for result in engine.apply_batch_deterministic(&commands, None, None)? {
        result?;
    }
    let (count, head) = engine.verify_audit_log()?;
    assert_eq!(count, 1003);
    let latest = control.cli(&["audit", "list", "--limit", "2"]).await;
    assert_eq!(latest["events"][0]["seq"], 1002);
    assert_eq!(latest["events"][1]["seq"], 1003);
    let page = control
        .cli(&[
            "audit",
            "list",
            "--after-seq",
            "997",
            "--limit",
            "2",
            "--json",
        ])
        .await;
    assert_eq!(page["events"].as_array().unwrap().len(), 2);
    assert_eq!(page["events"][0]["seq"], 998);
    assert_eq!(page["events"][1]["seq"], 999);
    assert_eq!(page.get("checkpoint"), Some(&Value::Null));
    assert_eq!(page["chainValid"], true);
    let end = control
        .cli(&["audit", "list", "--after-seq", &u64::MAX.to_string()])
        .await;
    assert_eq!(end["events"], json!([]));
    let expected = json!({"status": "VERIFIED", "eventCount": count, "headHash": head});
    assert_eq!(control.cli(&["audit", "verify"]).await, expected);

    let mut export = control
        .cli(&["audit", "list", "--limit", "2000", "--json"])
        .await;
    let file = dir.path().join("audit.json");
    fs::write(&file, serde_json::to_vec(&export)?)?;
    assert_eq!(success(verify_file(&file).await), expected);
    // The CLI must recompute hashes even if the server claimed the chain was valid.
    export["events"][2]["actor"] = json!("altered");
    fs::write(&file, serde_json::to_vec(&export)?)?;
    let invalid = verify_file(&file).await;
    assert!(!invalid.status.success());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("tampered"));

    engine.apply(ControlCommand::PruneArchivedHistory {
        policy: ArchivePrunePolicy {
            audit_keep_min_rows: 1002,
            ..ArchivePrunePolicy::default()
        },
    })?;
    let suffix = control.cli(&["audit", "verify"]).await;
    assert_eq!(
        suffix,
        json!({"status":"VERIFIED", "eventCount":1002, "headHash":head})
    );

    rusqlite::Connection::open(dir.path().join("control.sqlite"))?.execute(
        "UPDATE audit_events SET actor = 'altered' WHERE seq = 1002",
        [],
    )?;
    let live = cli()
        .args([
            "audit",
            "verify",
            "--api-url",
            &control.url,
            "--api-key",
            KEY,
        ])
        .output()
        .await?;
    assert!(!live.status.success());
    assert!(String::from_utf8_lossy(&live.stderr).contains("tampered"));
    Ok(())
}

#[tokio::test]
async fn offline_array_checkpoint_and_gap_checks() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("archive.json");
    let events = audit_chain(3);
    fs::write(&file, serde_json::to_vec(&events)?)?;
    let mut expected =
        json!({"status":"VERIFIED", "eventCount":3, "headHash":events[2].entry_hash});
    assert_eq!(success(verify_file(&file).await), expected);

    let mut suffix = json!({
        "checkpoint": {"archivedThroughSeq":1,"archivedAtMs":5,"checkpointHash":events[0].entry_hash},
        "events": &events[1..]
    });
    fs::write(&file, serde_json::to_vec(&suffix)?)?;
    expected["eventCount"] = 2.into();
    assert_eq!(success(verify_file(&file).await), expected);

    suffix["checkpoint"]["checkpointHash"] = json!("invalid");
    for invalid in [suffix, json!([events[0], events[2]]), json!(&events[1..])] {
        fs::write(&file, serde_json::to_vec(&invalid)?)?;
        let output = verify_file(&file).await;
        assert!(!output.status.success());
        assert!(!output.stderr.is_empty());
    }
    Ok(())
}

async fn attach_worker(
    root: &Path,
    signer: CapsuleTokenSigner,
    service: &Arc<ControlService>,
) -> Result<JoinHandle<()>, Box<dyn Error>> {
    let journal = Arc::new(NodeOperationalJournal::open(&root.join("journal.sqlite"))?);
    let images = CasImageStore::new_with_mode(
        root.join("oci"),
        64 * 1024 * 1024,
        vec![],
        Arc::new(CountingFakeRegistry::new_two_images(
            (IMAGE, 64),
            ("test/other:1", 64),
        )),
        WhiteoutMode::SidecarForTest,
    )?;
    let node = KaryonNode::new(
        NodeId::new("worker"),
        root.join("runtime"),
        Arc::new(FakeMemorySubstrate::new(
            root.join("substrate"),
            journal.clone(),
        )?),
        Arc::new(images),
        journal,
        Arc::new(CapsuleBrokerRegistry::new(signer, root.join("broker"))?),
        Arc::new(CapsuleHubRegistry::new(root.join("hub"))?),
        None,
    )?;
    let (control_tx, control_rx) = mpsc::unbounded_channel();
    let (node_tx, node_rx) = mpsc::unbounded_channel();
    service.attach_node(
        node.node_id().clone(),
        node.instance_id().to_owned(),
        control_tx,
        node_rx,
    )?;
    let worker = node.spawn_control_loop(node_tx, control_rx, vec![]);
    assert!(
        service
            .wait_for_node(node.node_id(), Duration::from_secs(5))
            .await
    );
    Ok(worker)
}

#[tokio::test]
async fn fork_and_fork_many_preserve_lineage_on_get_and_list() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let signer = CapsuleTokenSigner::generate();
    let control = Control::start(dir.path(), signer.clone()).await?;
    let worker = attach_worker(dir.path(), signer, &control.service).await?;
    let url = format!("{}/v1/capsules", control.url);
    let acquired: AcquireApiResponse = control
        .client
        .post(&url)
        .bearer_auth(KEY)
        .json(&CapsuleSpec::minimal_for_test(IMAGE))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let parent = acquired.record.capsule_id;
    assert!(acquired.record.branch_label.is_none());
    let fork = |route: &str, key: &str| {
        control
            .client
            .post(format!("{url}/{parent}/{route}"))
            .bearer_auth(KEY)
            .header("Idempotency-Key", key)
    };
    for route in ["fork", "fork-many"] {
        for label in ["   ", "bad\nlabel", &"x".repeat(129)] {
            let invalid = fork(route, "invalid")
                .json(&json!({"parentId":parent,"count":2,"timeoutMs":5000,"label":label}))
                .send()
                .await?;
            assert_eq!(invalid.status(), reqwest::StatusCode::BAD_REQUEST);
        }
    }
    let child: ForkOutcome = fork("fork", "single")
        .json(&json!({"parentId":parent,"timeoutMs":5000,"label":" trial "}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let params = json!({"parentId":parent,"count":2,"timeoutMs":5000,"label":"exp"});
    let batch: ForkManyOutcome = fork("fork-many", "batch")
        .json(&params)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(batch.children.len(), 2);
    let replay: ForkManyOutcome = fork("fork-many", "batch")
        .json(&params)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(batch.children, replay.children);

    let unlabeled: ForkManyOutcome = fork("fork-many", "unlabeled")
        .json(&json!({"parentId":parent,"count":1,"timeoutMs":5000}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let records = control.capsules().await?;
    assert_eq!(records.len(), 5);
    for (id, label) in [
        (&child.child_id, Some(" trial ")),
        (&batch.children[0].child_id, Some("exp-0")),
        (&batch.children[1].child_id, Some("exp-1")),
        (&unlabeled.children[0].child_id, None),
    ] {
        let record = records
            .iter()
            .find(|r| &r.capsule_id == id)
            .expect("branch");
        assert_eq!(record.parent_id.as_ref(), Some(&parent));
        assert_eq!(record.branch_label.as_deref(), label);
        assert!(record.created_at_ms > 0);
        let detail: CapsuleRecord = control
            .client
            .get(format!("{url}/{id}"))
            .bearer_auth(KEY)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        assert_eq!(&detail, record);
    }
    worker.abort();
    replay_lineage_after_upgrade(dir.path(), &records)?;
    Ok(())
}

// Replay the actual serialized commands on a second replica. Simulate an old
// projection with a live parent and a restart between enqueue and the receipt.
fn replay_lineage_after_upgrade(
    root: &Path,
    records: &[CapsuleRecord],
) -> Result<(), Box<dyn Error>> {
    let source = rusqlite::Connection::open(root.join("control.sqlite"))?;
    let mut stmt =
        source.prepare("SELECT command_json, created_at_ms FROM command_log ORDER BY seq")?;
    let mut rows = stmt.query([])?;
    let mut entries = Vec::new();
    while let Some(row) = rows.next()? {
        let cmd = serde_json::from_str::<ControlCommand>(&row.get::<_, String>(0)?)?;
        entries.push((cmd, row.get::<_, i64>(1)?));
    }
    let intent = entries
        .iter()
        .position(|(cmd, _)| matches!(cmd, ControlCommand::CommitForkIntent { .. }))
        .expect("labeled fork was logged");
    let path = root.join("replica.sqlite");
    let apply =
        |batch: &[(ControlCommand, i64)]| -> Result<StateEngine, karyon_control::ControlError> {
            let engine = StateEngine::open(&path, Arc::new(SystemClock))?;
            for result in engine.apply_batch_deterministic(batch, None, None)? {
                result?;
            }
            Ok(engine)
        };
    drop(apply(&entries[..intent])?);
    rusqlite::Connection::open(&path)?.execute_batch(
        "ALTER TABLE capsules DROP COLUMN branch_label;
         ALTER TABLE fork_operations DROP COLUMN branch_label;",
    )?;
    drop(apply(&entries[intent..=intent])?);
    let replica = apply(&entries[intent + 1..])?;
    assert_eq!(replica.list_capsules(None)?, records);
    Ok(())
}

#[tokio::test]
#[ignore = "wall-clock baseline; run with --ignored --nocapture"]
async fn audit_and_lineage_latency() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("audit.json");
    fs::write(&file, serde_json::to_vec(&audit_chain(10_000))?)?;
    let mut times = Vec::new();
    for _ in 0..5 {
        let start = Instant::now();
        let result = verify_file(&file).await;
        times.push(start.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(success(result)["eventCount"], 10_000);
    }
    times.sort_by(f64::total_cmp);
    println!(
        "10,000 events, 5 offline CLI runs: median {:.2} ms, max {:.2} ms",
        times[2], times[4]
    );
    let max = times[4];

    let control = Control::start(dir.path(), CapsuleTokenSigner::generate()).await?;
    rusqlite::Connection::open(dir.path().join("control.sqlite"))?.execute_batch(
        "WITH RECURSIVE ids(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM ids WHERE i<200)
         INSERT INTO capsules (capsule_id, namespace, node_id, parent_id, branch_label,
            family_baseline_id, generation, current_generation_id, epoch, budget_pool_id,
            lifecycle, created_at_ms, updated_at_ms)
         SELECT 'cap-'||i, 'default', 'worker', 'root', 'branch-'||i, 'base', 1,
            'gen-'||i, 1, 'pool', 'Ready', i, i FROM ids;",
    )?;
    times.clear();
    for _ in 0..50 {
        let start = Instant::now();
        let records = control.capsules().await?;
        times.push(start.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(records.len(), 200);
        assert_eq!(records[199].branch_label.as_deref(), Some("branch-200"));
    }
    times.sort_by(f64::total_cmp);
    println!(
        "200 capsules, 50 GETs: p50 {:.2} ms, p95 {:.2} ms",
        times[24], times[47]
    );
    assert!(max <= 500.0, "audit max {max:.2} ms exceeded 500 ms");
    assert!(times[47] <= 100.0, "capsule list p95 exceeded 100 ms");
    Ok(())
}
