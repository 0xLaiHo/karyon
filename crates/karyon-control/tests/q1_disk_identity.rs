use karyon_broker::CapsuleTokenSigner;
use karyon_control::{ControlCommand, ControlService, StateEngine, recovery::RecoveryState};
use karyon_schema::{
    BudgetPoolId, CapsuleDiskRecovery, CapsuleId, Epoch, ManualTestClock, NODE_LEASE_TTL_MS,
    Namespace, NodeId, NodeTelemetry,
};
use std::sync::Arc;

#[tokio::test]
async fn disk_loss_http_requires_admin_and_returns_the_first_receipt_on_retry()
-> Result<(), Box<dyn std::error::Error>> {
    use karyon_control::{HttpAuthConfig, KaryonServer};
    use reqwest::StatusCode;
    let dir = tempfile::tempdir()?;
    let clock = Arc::new(ManualTestClock::new(1000));
    let engine = Arc::new(StateEngine::open(
        &dir.path().join("state.db"),
        clock.clone(),
    )?);
    let node = NodeId::new("http-worker");
    engine.apply(ControlCommand::RegisterNode {
        node_id: node.clone(),
        instance_id: "disk_v1_worker".into(),
    })?;
    let mut auth = HttpAuthConfig::with_admin_token("admin");
    auth.namespace_keys
        .insert("tenant".into(), Namespace::new("tenant"));
    let service = ControlService::new(engine, CapsuleTokenSigner::generate());
    let app = KaryonServer::router_with_snapshots_dir(service, auth, dir.path().join("snapshots"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let base = format!("http://{}/v1/nodes/{node}", listener.local_addr()?);
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let http = reqwest::Client::builder().no_proxy().build()?;
    let declare = |bearer: &str, reason: &str| {
        http.post(format!("{base}/disk-loss"))
            .bearer_auth(bearer)
            .json(&serde_json::json!({"expectedEpoch":1,"reason":reason}))
    };
    assert_eq!(
        declare("tenant", "disk destroyed").send().await?.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        declare("admin", "disk destroyed").send().await?.status(),
        StatusCode::CONFLICT
    );
    clock.advance_ms(NODE_LEASE_TTL_MS + 1);
    let receipt: serde_json::Value = declare("admin", "disk destroyed")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let replay: serde_json::Value = declare("admin", "second delivery")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(receipt, replay);
    let status: serde_json::Value = http
        .get(format!("{base}/recovery"))
        .bearer_auth("admin")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(status["state"], "permanentlyLost");
    assert_eq!(status["diskLoss"], receipt);
    server.abort();
    Ok(())
}

#[tokio::test]
async fn original_disk_requires_confirmation_and_only_explicit_retirement_marks_loss()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("control.db");
    let clock = Arc::new(ManualTestClock::new(1_000));
    let db = Arc::new(StateEngine::open(&path, clock.clone())?);
    let service = ControlService::new(db.clone(), CapsuleTokenSigner::generate());
    let node = NodeId::new("worker-a");
    let id = CapsuleId::new("branch");
    let ns = Namespace::new("team-a");
    let pool = BudgetPoolId::new("family");
    let register = |disk: &str| ControlCommand::RegisterNode {
        node_id: node.clone(),
        instance_id: disk.into(),
    };
    let heartbeat = |epoch| ControlCommand::RenewNodeLease {
        node_id: node.clone(),
        epoch: Epoch(epoch),
        sample: NodeTelemetry::default(),
    };
    let retire = |epoch| ControlCommand::DeclareNodeDiskLost {
        node_id: node.clone(),
        expected_epoch: Epoch(epoch),
        reason: "physical disk destroyed".into(),
    };

    db.apply(register("disk_v1_original"))?;
    db.apply(heartbeat(1))?;
    db.apply(ControlCommand::RegisterCapsule {
        capsule_id: id.clone(),
        namespace: ns.clone(),
        node_id: node.clone(),
        budget_pool_id: pool.clone(),
        family_baseline_id: "base".into(),
        initial_generation_id: "child-volume".into(),
        epoch: Epoch(1),
    })?;
    assert_eq!(
        service.capsule_recovery(&id, &ns).await?["workspaceState"],
        "available"
    );
    assert!(
        service
            .capsule_recovery(&id, &Namespace::new("other"))
            .await
            .is_err()
    );
    assert!(db.apply(retire(1)).is_err());

    clock.advance_ms(NODE_LEASE_TTL_MS + 1);
    assert_eq!(
        db.node_recovery(&node)?.state,
        RecoveryState::TemporarilyUnreachable
    );
    // Transport can survive a heartbeat stall. Renewing the Node does not unfreeze its branches.
    db.apply(heartbeat(1))?;
    assert_eq!(
        service.capsule_recovery(&id, &ns).await?["workspaceState"],
        "recovering"
    );
    assert!(
        matches!(service.exec_command(&id, vec!["unused".into()]).await,
        Err(karyon_control::ControlError::NodeUnavailable(message)) if message.contains("recovering"))
    );
    let fork = ControlCommand::EnqueueFork {
        fork_key: karyon_schema::ForkKey::new(ns.clone(), "pending-parent"),
        parent_id: id.clone(),
        params_digest: "pending-parent".into(),
        preallocated_child_id: CapsuleId::new("premature-child"),
        timeout_ms: 1000,
    };
    assert!(matches!(
        db.apply(fork),
        Err(karyon_control::ControlError::NodeUnavailable(_))
    ));
    assert!(db.apply(register("disk_v1_empty_replacement")).is_err());
    db.apply(register("disk_v1_original"))?;
    db.apply(heartbeat(2))?;
    assert_eq!(
        service.capsule_recovery(&id, &ns).await?["workspaceState"],
        "recovering"
    );
    let receipt = CapsuleDiskRecovery {
        disk_id: "disk_v1_original".into(),
        lease_epoch: Epoch(2),
        capsule_id: id.clone(),
        capsule_epoch: Epoch(1),
        generation_id: "child-volume".into(),
        namespace: ns.clone(),
        budget_pool_id: pool,
    };
    let confirm = |recovery| ControlCommand::ConfirmWorkspaceRecovered {
        node_id: node.clone(),
        recovery,
    };
    assert!(
        db.apply(confirm(CapsuleDiskRecovery {
            generation_id: "wrong-branch".into(),
            ..receipt.clone()
        }))
        .is_err()
    );
    assert!(
        db.apply(confirm(CapsuleDiskRecovery {
            lease_epoch: Epoch(1),
            ..receipt.clone()
        }))
        .is_err()
    );
    db.apply(confirm(receipt.clone()))?;
    assert_eq!(
        service.capsule_recovery(&id, &ns).await?["workspaceState"],
        "available"
    );

    clock.advance_ms(NODE_LEASE_TTL_MS + 1);
    assert!(db.apply(retire(1)).is_err());
    assert_eq!(db.apply(retire(2))?, db.apply(retire(2))?);
    assert_eq!(
        service.capsule_recovery(&id, &ns).await?["workspaceState"],
        "permanentlyLost"
    );
    assert!(db.apply(confirm(receipt)).is_err());
    assert!(db.apply(heartbeat(2)).is_err());
    assert!(db.apply(register("disk_v1_original")).is_err());
    drop(service);
    drop(db);
    let reopened = StateEngine::open(&path, clock)?;
    assert_eq!(
        reopened.node_recovery(&node)?.state,
        RecoveryState::PermanentlyLost
    );
    Ok(())
}
