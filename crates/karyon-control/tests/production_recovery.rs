use karyon_broker::CapsuleTokenSigner;
use karyon_control::recovery::restore_backup_cutpoint_to_state_dir;
use karyon_control::recovery::restore_raft_voter;
use karyon_control::{
    ApiKeyAuth, CommandOutput, ControlCommand, ControlError, ControlService,
    NetworkFaultController, RaftControlConfig, RaftControlNode, RaftPeerNode, ReplicatedCasStore,
    StateEngine,
};
use karyon_schema::{
    AuditEventKind, AuditRecordInput, BudgetPoolId, BudgetPoolSpec, GovernanceAuditEvent,
    Namespace, PricingCatalog, SystemClock,
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

const ELECTION_TIMEOUT: Duration = Duration::from_secs(12);

fn create(name: &str) -> ControlCommand {
    ControlCommand::CreateBudgetPool {
        spec: BudgetPoolSpec {
            pool_id: BudgetPoolId::new(name),
            namespace: Namespace::new("production"),
            max_cost_micro_usd: 120,
            pricing_version: PricingCatalog::default_catalog().version,
        },
    }
}

#[tokio::test]
async fn restore_refuses_occupied_or_locked_directory_without_touching_it() {
    let tmp = tempfile::tempdir().unwrap();
    let state = Arc::new(
        StateEngine::open(&tmp.path().join("control.sqlite"), Arc::new(SystemClock)).unwrap(),
    );
    let api = ControlService::new(state, CapsuleTokenSigner::generate());
    let cut = api.export_backup_cutpoint().await.unwrap();
    let dir = tmp.path().join("backup-cutpoints").join(cut.cutpoint_id);
    let dest = tmp.path().join("target");
    let lock = karyon_control::raft::lock_state_dir(&dest).unwrap();
    assert!(matches!(
        restore_backup_cutpoint_to_state_dir(&dir, &dest, None),
        Err(ControlError::Conflict(_))
    ));
    drop(lock);
    let wal = dest.join("raft-node-1/wal");
    fs::create_dir_all(&wal).unwrap();
    fs::write(wal.join("raft-wal.log"), b"other-generation").unwrap();
    assert!(matches!(
        restore_backup_cutpoint_to_state_dir(&dir, &dest, Some(1)),
        Err(ControlError::Conflict(_))
    ));
    assert_eq!(
        fs::read(wal.join("raft-wal.log")).unwrap(),
        b"other-generation"
    );
    assert!(!dest.join("control.sqlite").exists());
    let link = tmp.path().join("alias");
    let empty = tmp.path().join("empty");
    std::os::unix::fs::symlink(&empty, &link).unwrap();
    assert!(restore_backup_cutpoint_to_state_dir(&dir, &link, None).is_err());
    assert!(!empty.exists());
    fs::create_dir(&empty).unwrap();
    restore_backup_cutpoint_to_state_dir(&dir, &empty, None).unwrap();
    assert!(empty.join("control.sqlite").is_file());
}

async fn start_voter(dir: PathBuf, id: u64, addr: SocketAddr) -> Arc<RaftControlNode> {
    let mut cfg = RaftControlConfig::single_node(dir, addr);
    cfg.node_id = id;
    RaftControlNode::start(cfg, Arc::new(SystemClock), NetworkFaultController::new())
        .await
        .unwrap()
}

async fn start_live_cluster(root: &Path) -> Vec<Arc<RaftControlNode>> {
    let mut nodes = vec![];
    for id in 1..=3 {
        let dir = root.join(format!("live-{id}"));
        nodes.push(start_voter(dir, id, "127.0.0.1:0".parse().unwrap()).await);
    }
    let peers = nodes
        .iter()
        .map(|n| (n.node_id(), RaftPeerNode::new(n.bound_addr().to_string())))
        .collect();
    nodes[0].initialize_cluster(peers).await.unwrap();
    nodes
}

async fn wait_for_leader_after(nodes: &[Arc<RaftControlNode>], term: u64) -> u64 {
    let leader = nodes[0].wait_for_leader(ELECTION_TIMEOUT).await.unwrap();
    for node in nodes {
        node.raft()
            .wait(Some(ELECTION_TIMEOUT))
            .metrics(
                |m| m.current_leader == Some(leader) && m.current_term > term,
                "all voters agree on the newly elected leader",
            )
            .await
            .unwrap();
    }
    leader
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_three_voters_and_reconcile_acknowledged_suffix_after_failed_upgrade() {
    let tmp = tempfile::tempdir().unwrap();
    let mut nodes = start_live_cluster(tmp.path()).await;
    let old_leader = wait_for_leader_after(&nodes, 0).await;
    let next = &nodes[old_leader as usize % 3];
    let prior_term = next.raft().metrics().borrow().current_term;
    nodes[old_leader as usize - 1].shutdown().await;
    let leader = next
        .raft()
        .wait(Some(ELECTION_TIMEOUT))
        .metrics(
            |m| m.current_term > prior_term && m.current_leader.is_some_and(|id| id != old_leader),
            "leader replaced after shutdown",
        )
        .await
        .unwrap()
        .current_leader
        .unwrap();
    let api = ControlService::new_with_raft(
        nodes[leader as usize - 1].clone(),
        CapsuleTokenSigner::generate(),
    );
    api.propose(create("before")).await.unwrap();
    let cut = api.export_backup_cutpoint().await.unwrap();
    let dir = tmp
        .path()
        .join(format!("live-{leader}/backup-cutpoints"))
        .join(&cut.cutpoint_id);
    api.propose(create("after")).await.unwrap();
    let endpoints: Vec<_> = nodes
        .iter()
        .map(|n| (n.node_id(), n.bound_addr()))
        .collect();
    drop(api);
    for node in nodes.drain(..) {
        if node.node_id() != old_leader {
            node.shutdown().await;
        }
    }
    let pin = hex::encode(Sha256::digest(fs::read(dir.join("manifest.json")).unwrap()));
    let bad = tmp.path().join("invalid");
    for (id, cluster, pinned) in [
        (4, cut.cluster_id.as_str(), pin.as_str()),
        (1, "wrong", &pin),
        (1, &cut.cluster_id, "invalid"),
    ] {
        assert!(matches!(
            restore_raft_voter(&dir, &bad, id, cluster, pinned),
            Err(ControlError::InvalidState(_))
        ));
        assert!(!bad.exists());
    }
    for (id, addr) in endpoints {
        let dest = tmp.path().join(format!("fresh/generation/restored-{id}"));
        restore_raft_voter(&dir, &dest, id, &cut.cluster_id, &pin).unwrap();
        nodes.push(start_voter(dest, id, addr).await);
    }
    let term = cut.last_applied.unwrap().leader_id.term;
    assert!(term >= 2);
    let leader = wait_for_leader_after(&nodes, term).await;
    let api = ControlService::new_with_raft(
        nodes[leader as usize - 1].clone(),
        CapsuleTokenSigner::generate(),
    );
    api.propose(create("after")).await.unwrap();
    api.propose(create("after")).await.unwrap();
    for n in &nodes {
        n.sync_linearizable_read().await.unwrap();
        assert_eq!(n.cluster_id(), cut.cluster_id);
        for name in ["before", "after"] {
            assert!(
                n.state_engine()
                    .get_budget_pool_state(&BudgetPoolId::new(name))
                    .unwrap()
                    .is_some()
            );
        }
    }
    drop(api);
    for node in nodes {
        node.shutdown().await;
    }
}

fn open_cas(state_dir: &Path, id: u64) -> ReplicatedCasStore {
    ReplicatedCasStore::open(id, state_dir.join("cas"), Default::default(), None).unwrap()
}

async fn record_audit(api: &ControlService, phase: &str) -> GovernanceAuditEvent {
    let output = api
        .propose(ControlCommand::RecordAuditEvent {
            input: Box::new(AuditRecordInput {
                namespace: Namespace::new("production"),
                capsule_id: None,
                actor: "broker-proxy".into(),
                kind: AuditEventKind::VaultCredentialUsed,
                traceparent: None,
                subject_fingerprint: None,
                detail: serde_json::json!({ "phase": phase }),
            }),
        })
        .await
        .unwrap();
    let CommandOutput::AuditEventRecorded { event } = output else {
        panic!("unexpected audit response: {output:?}");
    };
    *event
}

fn assert_audit_chain(engine: &StateEngine, expected: &[GovernanceAuditEvent]) {
    // The full verifier also supplies chainValid and headHash for GET /v1/audit.
    let (count, head) = engine.verify_audit_log().unwrap();
    assert_eq!(count, expected.len());
    assert_eq!(head, expected.last().unwrap().entry_hash);
    assert_eq!(engine.list_audit_events(None, count).unwrap(), expected);
}

fn copy_cutpoint(source: &Path, dest: &Path) -> String {
    // Pin the original bytes independently, before transferring the backup.
    let manifest = source.join("manifest.json");
    let pin = hex::encode(Sha256::digest(fs::read(&manifest).unwrap()));
    let snapshot = dest.join("snapshot");
    fs::create_dir_all(&snapshot).unwrap();
    fs::copy(manifest, dest.join("manifest.json")).unwrap();
    for entry in fs::read_dir(source.join("snapshot")).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), snapshot.join(entry.file_name())).unwrap();
    }
    pin
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_three_node_disaster_rebuild_preserves_state_keys_audit_and_cas_artifacts() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let live = start_live_cluster(root).await;
    let leader = wait_for_leader_after(&live, 0).await;
    let endpoints: Vec<_> = live.iter().map(|n| (n.node_id(), n.bound_addr())).collect();
    let api = ControlService::new_with_raft(
        live[leader as usize - 1].clone(),
        CapsuleTokenSigner::generate(),
    );
    let namespace = Namespace::new("production");
    let (secret, key_id, key_prefix, key_hash) = ApiKeyAuth::generate_key_material();
    api.propose(ControlCommand::CreateApiKey {
        key_id: key_id.clone(),
        namespace: namespace.clone(),
        label: "tenant".into(),
        is_admin: false,
        key_prefix,
        key_hash,
        expires_at_ms: None,
    })
    .await
    .unwrap();
    let principal = api.api_keys().authenticate(&secret).unwrap();
    assert_eq!(principal.key_id, key_id);
    assert_eq!(principal.namespace, namespace);
    assert!(!principal.is_admin);

    let pool = |engine: &StateEngine, name: &str| {
        engine
            .get_budget_pool_state(&BudgetPoolId::new(name))
            .unwrap()
            .unwrap()
    };
    for name in ["build", "deploy"] {
        api.propose(create(name)).await.unwrap();
    }
    let pools = ["build", "deploy"].map(|name| pool(api.engine(), name));

    // Put real archive bytes on every advertised replica before publishing the reference.
    let workspace = root.join("live-1/workspace");
    fs::create_dir(&workspace).unwrap();
    fs::write(workspace.join("README.md"), b"workspace at the cutpoint\n").unwrap();
    let archive = karyon_node::pack_workspace_dir_no_follow(&workspace).unwrap();
    let digest = hex::encode(Sha256::digest(&archive));
    let snapshot_id = format!("snap_{}", &digest[..16]);
    for &(id, _) in &endpoints {
        let cas = open_cas(&root.join(format!("live-{id}")), id);
        cas.put_local_verified(Some(&digest), &archive)
            .await
            .unwrap();
        if id == leader {
            api.set_workload_cas(Arc::new(cas)).unwrap();
        }
    }
    let placement = api
        .propose(ControlCommand::RecordCasBlobLocation {
            sha256: digest.clone(),
            snapshot_id: Some(snapshot_id.clone()),
            bytes: archive.len() as u64,
            replicas: vec![1, 2, 3],
            s3_key: None,
            preserved_git: false,
        })
        .await
        .unwrap();
    let CommandOutput::CasBlobLocationRecorded { location } = placement else {
        panic!("unexpected placement response: {placement:?}");
    };
    api.propose(ControlCommand::RecordWorkspaceSnapshot {
        namespace: namespace.clone(),
        snapshot_id: snapshot_id.clone(),
        sha256: digest.clone(),
        source_capsule: None,
    })
    .await
    .unwrap();
    let before = record_audit(&api, "before").await;
    let mut audit = api.engine().list_audit_events(None, 2).unwrap();
    assert_eq!(audit[0].kind, AuditEventKind::ApiKeyCreated);
    assert_eq!(audit[1], before);
    assert_audit_chain(api.engine(), &audit);

    let cut = api.export_backup_cutpoint().await.unwrap();
    assert_eq!(cut.referenced_cas_digests, [digest.as_str()]);
    let source = root
        .join(format!("live-{leader}/backup-cutpoints"))
        .join(&cut.cutpoint_id);
    let offsite = root.join("offsite");
    let offsite_cutpoint = offsite.join(&cut.cutpoint_id);
    let manifest_pin = copy_cutpoint(&source, &offsite_cutpoint);
    let export = api
        .export_backup_cutpoint_artifacts(&cut.cutpoint_id, &offsite)
        .await
        .unwrap();
    assert_eq!(export.exported_digests, cut.referenced_cas_digests);
    drop(api);
    for node in live {
        node.shutdown().await;
    }
    for &(id, _) in &endpoints {
        let dir = root.join(format!("live-{id}"));
        fs::remove_dir_all(&dir).unwrap();
        assert!(!dir.try_exists().unwrap());
    }

    // Restore the entire voting set offline. No live SQLite, WAL or CAS path survives.
    for &(id, _) in &endpoints {
        let dest = root.join(format!("dr-{id}"));
        let restored =
            restore_raft_voter(&offsite_cutpoint, &dest, id, &cut.cluster_id, &manifest_pin)
                .unwrap();
        let cas = open_cas(&dest, id);
        for sha in &restored.referenced_cas_digests {
            let bytes = fs::read(offsite.join("blobs").join(sha)).unwrap();
            cas.put_local_verified(Some(sha), &bytes).await.unwrap();
        }
    }
    let mut rebuilt = vec![];
    for (id, addr) in endpoints {
        rebuilt.push(start_voter(root.join(format!("dr-{id}")), id, addr).await);
    }
    let leader = wait_for_leader_after(&rebuilt, cut.last_applied.unwrap().leader_id.term).await;
    for node in &rebuilt {
        node.sync_linearizable_read().await.unwrap();
        assert_eq!(node.cluster_id(), cut.cluster_id);
        assert_eq!(
            node.metrics()
                .membership_config
                .voter_ids()
                .collect::<Vec<_>>(),
            [1, 2, 3]
        );
        let engine = node.state_engine();
        assert_eq!(["build", "deploy"].map(|name| pool(engine, name)), pools);
        assert_eq!(
            ApiKeyAuth::new(engine.clone())
                .authenticate(&secret)
                .unwrap(),
            principal
        );
        assert_audit_chain(engine, &audit);
        assert_eq!(
            engine.get_cas_blob_location(&digest).unwrap().as_ref(),
            Some(&location)
        );
        let reference = engine
            .workspace_snapshot_reference(&namespace, &snapshot_id)
            .unwrap();
        assert_eq!(reference.sha256, digest);
        let id = node.node_id();
        let cas = open_cas(&root.join(format!("dr-{id}")), id);
        let bytes = cas.get_local(&reference.sha256).await.unwrap().unwrap();
        assert_eq!(hex::encode(Sha256::digest(&bytes)), digest);
        assert_eq!(bytes, archive);
    }

    let api = ControlService::new_with_raft(
        rebuilt[leader as usize - 1].clone(),
        CapsuleTokenSigner::generate(),
    );
    api.propose(create("after-dr")).await.unwrap();
    let new_pool = pool(api.engine(), "after-dr");
    let after = record_audit(&api, "after").await;
    assert_eq!(after.seq, before.seq + 1);
    assert_eq!(after.prev_hash, before.entry_hash);
    audit.push(after);
    for node in &rebuilt {
        node.sync_linearizable_read().await.unwrap();
        assert_eq!(pool(node.state_engine(), "after-dr"), new_pool);
        assert_audit_chain(node.state_engine(), &audit);
    }
    drop(api);
    for node in rebuilt {
        node.shutdown().await;
    }
}
