#[cfg(target_os = "linux")]
#[path = "daemon_cluster.rs"]
pub(crate) mod daemon_cluster;

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_webhooks_survive_hosting_node_sigkill_and_keep_their_budget_pool() {
    use daemon_cluster::DaemonCluster;
    use serde_json::Value;
    let mut cluster = DaemonCluster::new().await;
    cluster.start_node("node-1", &[]).await;
    cluster.create_service("pager", 120_000).await;
    let mut stream = cluster
        .client
        .get(format!("{}/v1/services/pager/events", cluster.base))
        .send()
        .await
        .expect("service SSE");
    assert_eq!(stream.headers()["content-type"], "text/event-stream");
    let first = stream
        .chunk()
        .await
        .expect("SSE read")
        .expect("service created event");
    assert!(String::from_utf8_lossy(&first).contains("created"));
    drop(stream);
    let bad = cluster
        .client
        .post(format!("{}/v1/services/pager/events", cluster.base))
        .header("X-Karyon-Signature", "sha256=00")
        .body("{}")
        .send()
        .await
        .expect("bad signature");
    assert_eq!(bad.status(), 401);
    assert_eq!(cluster.alert("pager", "e1").await["seq"], 1);
    assert_eq!(
        cluster
            .signed_event(
                "pager",
                serde_json::json!({"eventId":"e1","payload":{"incident":"two"}})
            )
            .await
            .status(),
        409
    );
    let original = cluster
        .wait_binding("pager", |b| b["nodeId"] == "node-1" && b["ackSeq"] == 1)
        .await;
    let epoch = original["epoch"].as_u64().expect("first Epoch");
    let cap = original["capsuleId"].as_str().expect("first Capsule");
    let get_capsule = |id: &str| {
        cluster
            .client
            .get(format!("{}/v1/capsules/{id}", cluster.base))
    };
    let prior: Value = get_capsule(cap)
        .send()
        .await
        .expect("get")
        .json()
        .await
        .expect("capsule");
    cluster.start_node("node-2", &[]).await;
    cluster.stop_node("node-1");
    // The hosting Node cannot finish RunTurn while stopped, so these are proven unacknowledged.
    for n in 2..=20 {
        assert_eq!(cluster.alert("pager", &format!("e{n}")).await["seq"], n);
    }
    assert_eq!(cluster.alert("pager", "e7").await["replay"], true);
    cluster
        .wait_binding("pager", |b| b["ackSeq"] == 1 && b["receivedSeq"] == 20)
        .await;
    cluster.kill_node("node-1");
    let recovered = cluster
        .wait_binding("pager", |b| b["nodeId"] == "node-2" && b["ackSeq"] == 20)
        .await;
    assert!(recovered["epoch"].as_u64().expect("replacement Epoch") > epoch);
    assert_ne!(original["capsuleId"], recovered["capsuleId"]);
    let replacement: Value = cluster
        .client
        .get(format!(
            "{}/v1/capsules/{}",
            cluster.base,
            recovered["capsuleId"].as_str().expect("new Capsule")
        ))
        .send()
        .await
        .expect("get")
        .json()
        .await
        .expect("capsule");
    assert!(prior["budgetPoolId"].is_string());
    assert_eq!(prior["budgetPoolId"], replacement["budgetPoolId"]);
    assert!(
        replacement["epoch"].as_u64().expect("physical Epoch")
            > prior["epoch"].as_u64().expect("old physical Epoch")
    );
    let batches = cluster
        .client
        .get(format!(
            "{}/v1/capsules/{}/files",
            cluster.base,
            replacement["capsuleId"].as_str().expect("CapsuleId")
        ))
        .query(&[("path", "deliveries.jsonl")])
        .send()
        .await
        .expect("Driver output")
        .error_for_status()
        .expect("workspace file")
        .text()
        .await
        .expect("batches");
    let mut delivered = Vec::new();
    for line in batches.lines() {
        let envelope: Value = serde_json::from_str(line).expect("actual RunTurn batch");
        for alert in envelope["alerts"].as_array().expect("alerts") {
            delivered.push(alert["eventId"].as_str().expect("eventId").to_owned());
        }
    }
    assert_eq!(
        delivered,
        (2..=20).map(|n| format!("e{n}")).collect::<Vec<_>>()
    );
    // Rejoin the old Node and exercise release of its surviving detached shim.
    cluster.start_node("node-1", &[]).await;
    let deleted = cluster
        .client
        .delete(format!("{}/v1/services/pager", cluster.base))
        .send()
        .await
        .expect("delete");
    assert_eq!(deleted.status(), 204);
    assert_eq!(
        cluster
            .client
            .get(format!("{}/v1/services/pager", cluster.base))
            .send()
            .await
            .expect("get")
            .status(),
        404
    );
    let list: Value = cluster
        .client
        .get(format!("{}/v1/services", cluster.base))
        .send()
        .await
        .expect("list")
        .json()
        .await
        .expect("json");
    assert_eq!(list, serde_json::json!([]));
    for node in ["node-1", "node-2"] {
        cluster
            .client
            .post(format!("{}/v1/nodes/{node}/drain", cluster.base))
            .send()
            .await
            .expect("drain")
            .error_for_status()
            .expect("drain status");
    }
    cluster.assert_capsules_released().await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_release_deadline_latency() {
    use daemon_cluster::DaemonCluster;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    let mut cluster = DaemonCluster::new().await;
    cluster.start_node("node-1", &[]).await;
    cluster.create_service("idle", 100).await;
    let mut latency = Vec::new();
    for seq in 1..=20 {
        cluster.alert("idle", &format!("sample-{seq}")).await;
        let idle = cluster
            .wait_binding("idle", |b| b["ackSeq"] == seq && b["active"] == true)
            .await;
        let expiry = idle["updatedAtMs"].as_i64().expect("ack timestamp") + 100;
        let projection = cluster.dir.path().join("server/control.sqlite");
        // Read the live Raft projection through an independent WAL reader. This captures the
        // logical release at commit, including the timer and scheduler delay after idle TTL.
        let sample = tokio::task::spawn_blocking(move || {
            let db = rusqlite::Connection::open_with_flags(
                projection,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .expect("projection");
            let mut read = db
                .prepare(
                    "SELECT active, updated_at_ms FROM service_dedup_bindings
                 WHERE namespace='default' AND service_id='idle'",
                )
                .expect("statement");
            loop {
                let (active, stamp): (bool, i64) = read
                    .query_row([], |row| Ok((row.get(0)?, row.get(1)?)))
                    .expect("active");
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .expect("clock")
                    .as_micros() as i64;
                if !active {
                    break (now - expiry * 1000, stamp - expiry);
                }
                assert!(now < expiry * 1000 + 2_000_000, "idle release stalled");
                std::thread::sleep(Duration::from_micros(100));
            }
        })
        .await
        .expect("observe idle release");
        latency.push(sample.0);
        assert_eq!(
            sample.1, 0,
            "idle release must use its committed effective time"
        );
        assert!(
            sample.0 >= 0,
            "published an idle Release before its deadline"
        );
    }
    latency.sort_unstable();
    let p95 = latency[18];
    eprintln!("idle TTL to committed logical Release in microseconds: {latency:?}; p95={p95}");
    assert!(p95 < 5_000, "idle Release p95={p95} us");
    cluster
        .client
        .post(format!("{}/v1/nodes/node-1/drain", cluster.base))
        .send()
        .await
        .expect("drain")
        .error_for_status()
        .expect("drain status");
    cluster.assert_capsules_released().await;
}

#[tokio::test]
async fn committed_idle_cutoff_fences_the_epoch_across_snapshot_and_ingest() {
    use karyon_broker::CapsuleTokenSigner;
    use karyon_control::reconciler::service_ledger::{BindingKey, ServiceCommand, ServiceKey};
    use karyon_control::{
        CommandOutput, ControlCommand, ControlError, ControlService, StateEngine,
    };
    use karyon_schema::{
        AgentServiceSpec, BudgetPoolId, CapsuleId, CapsuleLifecycle, CapsuleSpec, Epoch,
        ManualTestClock, Namespace, NodeId, WorkloadId,
    };
    use std::sync::Arc;

    let dir = tempfile::tempdir().expect("state directory");
    let clock = Arc::new(ManualTestClock::new(1_000));
    let db = StateEngine::open(&dir.path().join("first.sqlite"), clock.clone()).expect("state");
    let key = BindingKey {
        owner: ServiceKey {
            namespace: Namespace::default(),
            service: WorkloadId::new("paging"),
        },
        dedup: "incident".into(),
    };
    let pool = BudgetPoolId::new("pool");
    let cap = CapsuleId::new("first");
    let node = NodeId::new("node");
    let service = |cmd| ControlCommand::Service(Box::new(cmd));
    let ingest = |id: &str| {
        service(ServiceCommand::Ingest {
            key: key.clone(),
            event_id: id.to_owned(),
            payload: serde_json::json!({"alert":"incident"}),
        })
    };
    let ack = |previous, through| {
        service(ServiceCommand::Ack {
            key: key.clone(),
            epoch: Epoch(1),
            previous,
            through,
        })
    };
    let seal = |ack, expires_at_ms| {
        service(ServiceCommand::SealIdle {
            key: key.clone(),
            epoch: Epoch(1),
            ack,
            expires_at_ms,
        })
    };
    db.apply(service(ServiceCommand::Create {
        spec: Box::new(AgentServiceSpec {
            workload_id: key.owner.service.clone(),
            namespace: key.owner.namespace.clone(),
            template: CapsuleSpec::minimal_for_test("fixture"),
            dedup_key_expression: "payload.alert".into(),
        }),
        pool: pool.clone(),
        max_cost: 100,
        idle_ttl_ms: 100,
        webhook_key: "test".into(),
    }))
    .expect("create");
    db.apply(ControlCommand::RegisterNode {
        node_id: node.clone(),
        instance_id: "one".into(),
    })
    .expect("node");
    db.apply(ingest("first")).expect("alert");
    db.apply(ControlCommand::RegisterCapsule {
        capsule_id: cap.clone(),
        namespace: key.owner.namespace.clone(),
        node_id: node.clone(),
        budget_pool_id: pool,
        family_baseline_id: "base".into(),
        initial_generation_id: "head".into(),
        epoch: Epoch(1),
    })
    .expect("Capsule");
    db.apply(service(ServiceCommand::Bind {
        key: key.clone(),
        epoch: Epoch(1),
        capsule: cap.clone(),
        node,
    }))
    .expect("bind");
    db.apply(ack(0, 1)).expect("arm deadline at 1100");
    clock.set_ms(1_025);
    db.apply(ingest("early"))
        .expect("early alert invalidates unsealed deadline");
    db.apply(seal(1, 1_100)).expect("obsolete seal is harmless");
    clock.set_ms(1_110);
    assert_eq!(
        db.get_capsule(&cap)
            .expect("Capsule")
            .expect("record")
            .lifecycle,
        CapsuleLifecycle::Ready
    );
    db.apply(ack(1, 2)).expect("arm new deadline at 1210");
    clock.set_ms(1_170);
    db.apply(seal(2, 1_210)).expect("commit irrevocable cutoff");
    assert!(matches!(
        db.apply(ingest("early")).expect("duplicate"),
        CommandOutput::ServiceEventAccepted {
            seq: 2,
            replay: true
        }
    ));
    assert!(matches!(
        db.apply(ingest("boundary"))
            .expect("unique during sealed window"),
        CommandOutput::ServiceRetryAfterIdle { until: 1_210 }
    ));

    let snapshot = db.export_zstd_snapshot().expect("snapshot");
    let restored_path = dir.path().join("restored.sqlite");
    let restored = Arc::new(StateEngine::open(&restored_path, clock.clone()).expect("state"));
    restored.install_zstd_snapshot(&snapshot).expect("restore");
    let observer = rusqlite::Connection::open(&restored_path).expect("independent reader");
    let outbox = || {
        observer
            .query_row("SELECT COUNT(*) FROM service_retired_capsules", [], |r| {
                r.get::<_, u64>(0)
            })
            .expect("retirement outbox")
    };
    for (time, active, lifecycle) in [
        (1_209, true, CapsuleLifecycle::Ready),
        (1_210, false, CapsuleLifecycle::Released),
    ] {
        clock.set_ms(time);
        let binding = &restored.service_view(&key.owner).expect("binding").bindings[0];
        assert_eq!(binding.active, active);
        assert_eq!(binding.epoch, Epoch(if active { 1 } else { 2 }));
        assert_eq!(
            restored
                .get_capsule(&cap)
                .expect("get")
                .expect("record")
                .lifecycle,
            lifecycle
        );
        assert_eq!(
            restored.list_capsules(None).expect("list")[0].lifecycle,
            lifecycle
        );
        assert_eq!(
            outbox(),
            0,
            "physical release requires replicated finalization"
        );
    }
    let controller = ControlService::new(restored.clone(), CapsuleTokenSigner::generate());
    assert!(matches!(
        controller.run_turn(&cap, "late".into(), None).await,
        Err(ControlError::Conflict(_))
    ));
    assert!(matches!(
        restored
            .apply(ingest("boundary"))
            .expect("post-deadline alert"),
        CommandOutput::ServiceEventAccepted {
            seq: 3,
            replay: false
        }
    ));
    assert_eq!(outbox(), 1);
    let binding = &restored
        .service_view(&key.owner)
        .expect("replacement binding")
        .bindings[0];
    assert!(binding.active && binding.capsule_id.is_none());
    assert_eq!(
        (binding.epoch, binding.ack_seq, binding.received_seq),
        (Epoch(2), 2, 3)
    );
    assert!(matches!(
        restored.apply(ack(2, 3)),
        Err(ControlError::Conflict(_))
    ));
}
