use karyon_control::{
    ApiKeyAuth, BlackboardEvent, BlackboardService, CommandOutput, ControlCommand, ControlError,
    LocalityScheduler, NodeCapacitySnapshot, NodeTaint, SchedulingRequest, StateEngine,
};
use karyon_schema::{
    BudgetPoolId, BudgetPoolSpec, CapsuleId, CapsuleLifecycle, Clock, DriverCheckpoint, Epoch,
    ForkDecisionStatus, ForkKey, ForkStageTimingsUs, ForkStorageReceipt, ManualTestClock,
    Namespace, NodeId, PricingCatalog,
};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

struct DurableControlFixture {
    _tmp: tempfile::TempDir,
    db_path: PathBuf,
    clock: Arc<ManualTestClock>,
    engine: Arc<StateEngine>,
}

struct PreparedReceiptHandle {
    fork_key: ForkKey,
    parent_id: CapsuleId,
    child_id: CapsuleId,
    node_id: NodeId,
    parent_generation: u64,
    parent_epoch: Epoch,
    sealed_gen: String,
    parent_next_gen: String,
    child_gen: String,
}

impl PreparedReceiptHandle {
    fn storage_receipt(&self) -> ForkStorageReceipt {
        let ckpt = DriverCheckpoint {
            driver_name: "karyon-pinned-session".into(),
            driver_version: "0.1.0".into(),
            binary_version: "karyon-0.1.0".into(),
            session_format_version: "karyon.session.v1".into(),
            session_id: Some(format!("sess_{}", self.parent_id.0)),
            turn_seq: 1,
            workspace_digest: "sha256:ws-cut".into(),
            checkpoint_path: Some(".karyon-state/session.json".into()),
            sessionless: false,
            saved_at_ms: 1_700_000_000_000,
        };
        let digest = ForkStorageReceipt::compute_digest(
            &self.fork_key,
            &self.parent_id,
            &self.child_id,
            self.parent_generation,
            self.parent_epoch,
            &self.sealed_gen,
            &self.parent_next_gen,
            &self.child_gen,
            &ckpt,
        );
        ForkStorageReceipt {
            fork_key: self.fork_key.clone(),
            parent_id: self.parent_id.clone(),
            child_id: self.child_id.clone(),
            parent_generation: self.parent_generation,
            parent_epoch: self.parent_epoch,
            node_id: self.node_id.clone(),
            sealed_generation_id: self.sealed_gen.clone(),
            parent_next_generation_id: self.parent_next_gen.clone(),
            child_generation_id: self.child_gen.clone(),
            family_baseline_id: format!("base_{}", self.parent_id.0),
            backend_kind: "overlayfs".into(),
            effective_mount_options: "index=off".into(),
            checkpoint: ckpt,
            receipt_digest: digest,
        }
    }
}

impl DurableControlFixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("control.sqlite");
        let clock = Arc::new(ManualTestClock::new(1_700_000_000_000));
        let engine = Arc::new(StateEngine::open(&db_path, clock.clone()).expect("open engine"));
        engine
            .apply(ControlCommand::RegisterNode {
                node_id: NodeId::new("node-1"),
                instance_id: "inst-1".into(),
            })
            .expect("register node");
        Self {
            _tmp: tmp,
            db_path,
            clock,
            engine,
        }
    }

    fn restart_control(&mut self) {
        self.engine =
            Arc::new(StateEngine::open(&self.db_path, self.clock.clone()).expect("reopen"));
    }

    fn register_parent(&self, ns: &str, name: &str) -> CapsuleId {
        let namespace = Namespace::new(ns);
        let pool_id = BudgetPoolId::new(format!("pool_{ns}_{name}"));
        self.engine
            .apply(ControlCommand::CreateBudgetPool {
                spec: BudgetPoolSpec {
                    pool_id: pool_id.clone(),
                    namespace: namespace.clone(),
                    max_cost_micro_usd: 10_000_000,
                    pricing_version: PricingCatalog::default_catalog().version,
                },
            })
            .expect("create pool");
        let cap_id = CapsuleId::new(format!("cap_{ns}_{name}"));
        self.engine
            .apply(ControlCommand::RegisterCapsule {
                capsule_id: cap_id.clone(),
                namespace,
                node_id: NodeId::new("node-1"),
                budget_pool_id: pool_id,
                family_baseline_id: format!("base_{}", cap_id.0),
                initial_generation_id: format!("gen0_{}", cap_id.0),
                epoch: Epoch(1),
            })
            .expect("register parent");
        cap_id
    }

    fn fork_key(&self, ns: &str, req: &str) -> ForkKey {
        ForkKey::new(Namespace::new(ns), req)
    }

    fn prepare(
        &self,
        key: &ForkKey,
        parent: &CapsuleId,
        digest: &str,
    ) -> Result<PreparedReceiptHandle, ControlError> {
        let pre_child = CapsuleId::new(format!("child_{}_{}", key.namespace.0, key.request_id));
        match self.engine.apply(ControlCommand::EnqueueFork {
            fork_key: key.clone(),
            parent_id: parent.clone(),
            params_digest: digest.to_owned(),
            preallocated_child_id: pre_child,
            timeout_ms: 5_000,
        })? {
            CommandOutput::ForkEnqueued {
                promoted_head: Some(head),
                ..
            } => Ok(PreparedReceiptHandle {
                fork_key: head.fork_key,
                parent_id: head.parent_id,
                child_id: head.child_id,
                node_id: head.node_id,
                parent_generation: head.parent_generation,
                parent_epoch: head.parent_epoch,
                sealed_gen: format!("sealed_{}_{}", key.namespace.0, key.request_id),
                parent_next_gen: format!("pnext_{}_{}", key.namespace.0, key.request_id),
                child_gen: format!("cgen_{}_{}", key.namespace.0, key.request_id),
            }),
            other => Err(ControlError::InvalidState(format!(
                "expected immediate promoted_head, got {other:?}"
            ))),
        }
    }
}

#[test]
fn control_replays_by_namespace_key_and_rejects_stale_receipts() {
    let mut h = DurableControlFixture::new();
    let a = h.register_parent("team-a", "parent");
    let b = h.register_parent("team-b", "parent");
    let key_a = h.fork_key("team-a", "req-1");
    let key_b = h.fork_key("team-b", "req-1");

    // Distinct parents in distinct namespaces advance in parallel!
    let prep_a = h.prepare(&key_a, &a, "digest-a").expect("prep a");
    let prep_b = h.prepare(&key_b, &b, "digest-b").expect("prep b");

    // Cross-namespace/wrong-key receipt MUST be rejected
    assert!(
        h.engine
            .apply(ControlCommand::CommitFork {
                fork_key: key_b.clone(),
                receipt: Box::new(prep_a.storage_receipt()),
            })
            .is_err()
    );

    // Stale parent Epoch receipt MUST be rejected
    let mut stale_receipt = prep_a.storage_receipt();
    stale_receipt.parent_epoch = Epoch(99);
    assert!(matches!(
        h.engine.apply(ControlCommand::CommitFork {
            fork_key: key_a.clone(),
            receipt: Box::new(stale_receipt),
        }),
        Err(ControlError::StaleReceipt(_))
    ));

    // Ordering 1: CommitFork wins for A -> GC of sealed generation is blocked while unresolved
    h.engine
        .apply(ControlCommand::CommitFork {
            fork_key: key_a.clone(),
            receipt: Box::new(prep_a.storage_receipt()),
        })
        .expect("commit a");
    assert!(matches!(
        h.engine.apply(ControlCommand::AuthorizeGc {
            generation_id: prep_a.sealed_gen.clone(),
            node_id: NodeId::new("node-1"),
            permit_id: "perm-1".into(),
        }),
        Err(ControlError::GcDenied(_))
    ));

    // Duplicate MarkForkReady is strictly idempotent
    let timings = ForkStageTimingsUs {
        queue_wait_us: 10,
        quiesce_us: 100,
        sync_seal_us: 200,
        stage_mount_us: 300,
        journal_us: 400,
        control_commit_rtt_us: 500,
        activate_us: 600,
        total_node_us: 2110,
    };
    for _ in 0..2 {
        let out = h
            .engine
            .apply(ControlCommand::MarkForkReady {
                fork_key: key_a.clone(),
                parent_id: a.clone(),
                child_id: prep_a.child_id.clone(),
                parent_epoch: Epoch(1),
                timings_us: timings.clone(),
            })
            .expect("mark ready idempotent");
        assert!(matches!(out, CommandOutput::ForkMarkedReady { .. }));
    }

    // Ordering 2: Release wins before CommitFork for B -> CommitFork is permanently rejected!
    h.engine
        .apply(ControlCommand::ReleaseCapsule {
            capsule_id: b.clone(),
            namespace: Namespace::new("team-b"),
        })
        .expect("release b");
    assert!(
        h.engine
            .apply(ControlCommand::CommitFork {
                fork_key: key_b.clone(),
                receipt: Box::new(prep_b.storage_receipt()),
            })
            .is_err()
    );

    // Same-parent FIFO serialization: enqueue two distinct forks + 1 duplicate key
    let key_a2 = h.fork_key("team-a", "req-2");
    let key_a3 = h.fork_key("team-a", "req-3");
    let q2 = match h
        .engine
        .apply(ControlCommand::EnqueueFork {
            fork_key: key_a2.clone(),
            parent_id: a.clone(),
            params_digest: "d2".into(),
            preallocated_child_id: CapsuleId::new("child_a2"),
            timeout_ms: 5_000,
        })
        .expect("enqueue a2")
    {
        CommandOutput::ForkEnqueued {
            queue_pos,
            promoted_head,
            ..
        } => {
            assert!(promoted_head.is_some());
            queue_pos
        }
        other => panic!("unexpected {other:?}"),
    };
    // Duplicate key joins original slot without consuming a new queue position!
    match h
        .engine
        .apply(ControlCommand::EnqueueFork {
            fork_key: key_a2.clone(),
            parent_id: a.clone(),
            params_digest: "d2".into(),
            preallocated_child_id: CapsuleId::new("child_ignored"),
            timeout_ms: 5_000,
        })
        .expect("dup enqueue a2")
    {
        CommandOutput::ForkEnqueued {
            is_replay,
            queue_pos,
            ..
        } => {
            assert!(is_replay);
            assert_eq!(queue_pos, q2);
        }
        other => panic!("unexpected {other:?}"),
    }
    // Distinct 3rd request queues behind req-2 (NOT promoted while req-2 is head)
    match h
        .engine
        .apply(ControlCommand::EnqueueFork {
            fork_key: key_a3.clone(),
            parent_id: a.clone(),
            params_digest: "d3".into(),
            preallocated_child_id: CapsuleId::new("child_a3"),
            timeout_ms: 5_000,
        })
        .expect("enqueue a3")
    {
        CommandOutput::ForkEnqueued {
            queue_pos,
            promoted_head,
            ..
        } => {
            assert_eq!(queue_pos, q2 + 1);
            assert!(promoted_head.is_none());
        }
        other => panic!("unexpected {other:?}"),
    }

    // Release parent A AFTER req-1 committed -> req-1's child survives; uncommitted req-2/req-3 abort!
    let aborted = match h
        .engine
        .apply(ControlCommand::ReleaseCapsule {
            capsule_id: a.clone(),
            namespace: Namespace::new("team-a"),
        })
        .expect("release a")
    {
        CommandOutput::CapsuleReleased { aborted_forks, .. } => aborted_forks,
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(aborted.len(), 2);
    assert_eq!(
        h.engine
            .get_capsule(&prep_a.child_id)
            .expect("get child")
            .expect("child survives")
            .lifecycle,
        CapsuleLifecycle::Ready
    );

    // Restart Control -> idempotent retry of key_a returns original child; conflicting params -> 409
    h.restart_control();
    match h
        .engine
        .apply(ControlCommand::EnqueueFork {
            fork_key: key_a.clone(),
            parent_id: a.clone(),
            params_digest: "digest-a".into(),
            preallocated_child_id: CapsuleId::new("unused"),
            timeout_ms: 5_000,
        })
        .expect("retry key_a after restart")
    {
        CommandOutput::ForkEnqueued {
            outcome, is_replay, ..
        } => {
            assert!(is_replay);
            assert_eq!(outcome.status, ForkDecisionStatus::Committed);
            assert_eq!(outcome.child_id, prep_a.child_id);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(matches!(
        h.engine.apply(ControlCommand::EnqueueFork {
            fork_key: key_a,
            parent_id: a,
            params_digest: "different-input".into(),
            preallocated_child_id: CapsuleId::new("unused2"),
            timeout_ms: 5_000,
        }),
        Err(ControlError::Conflict(_))
    ));
}

#[test]
fn api_key_auth_enforces_namespace_isolation_persistence_and_revocation() {
    let mut h = DurableControlFixture::new();
    let auth = ApiKeyAuth::new(h.engine.clone());

    let (raw_a, rec_a) = auth
        .create_key(Namespace::new("team-a"), "ci-a", false, None)
        .expect("create key a");
    let (raw_exp, _) = auth
        .create_key(
            Namespace::new("team-a"),
            "short-lived",
            false,
            Some(h.clock.now_ms() + 1_000),
        )
        .expect("create exp key");
    let (raw_admin, _) = auth
        .create_key(Namespace::new("default"), "root-admin", true, None)
        .expect("create admin key");

    // Plaintext API key MUST NEVER appear in SQLite file on disk
    for suffix in ["", "-wal"] {
        let p = PathBuf::from(format!("{}{suffix}", h.db_path.display()));
        if p.exists() {
            let bytes = std::fs::read(&p).expect("read db");
            assert!(
                !bytes.windows(raw_a.len()).any(|w| w == raw_a.as_bytes()),
                "raw API key leaked into {}",
                p.display()
            );
        }
    }

    // Restart Control -> keys remain valid
    h.restart_control();
    let auth = ApiKeyAuth::new(h.engine.clone());
    let pa = auth.authenticate(&raw_a).expect("auth a");
    assert_eq!(
        auth.authorize_namespace(&pa, None).expect("default ns"),
        Namespace::new("team-a")
    );
    assert!(matches!(
        auth.authorize_namespace(&pa, Some(&Namespace::new("team-b"))),
        Err(ControlError::Forbidden(_))
    ));

    let padm = auth.authenticate(&raw_admin).expect("auth admin");
    assert_eq!(
        auth.authorize_namespace(&padm, Some(&Namespace::new("team-b")))
            .expect("admin cross-ns"),
        Namespace::new("team-b")
    );

    // Expiry enforced via deterministic clock
    assert!(auth.authenticate(&raw_exp).is_ok());
    h.clock.advance_ms(2_000);
    assert!(matches!(
        auth.authenticate(&raw_exp),
        Err(ControlError::Unauthorized(_))
    ));

    // Revocation immediately blocks key
    assert!(auth.revoke_key(&rec_a.key_id).expect("revoke"));
    assert!(matches!(
        auth.authenticate(&raw_a),
        Err(ControlError::Unauthorized(_))
    ));
}

#[test]
fn locality_scheduler_scores_50_30_20_and_skips_pressure_tainted_nodes() {
    let sched = LocalityScheduler::new();
    let req = SchedulingRequest {
        image: "karyon/rust:1.85".into(),
        repo: Some("org/svc".into()),
        required_memory_mb: 1_024,
        require_hard_disk_quota: false,
    };

    let nodes = vec![
        // Tainted with DiskPressure even though it has both image & repo -> MUST skip!
        NodeCapacitySnapshot {
            node_id: NodeId::new("node-tainted-disk"),
            cached_images: HashSet::from(["karyon/rust:1.85".into()]),
            cached_repos: HashSet::from(["org/svc".into()]),
            free_memory_mb: 32_000,
            total_memory_mb: 32_000,
            active_capsules: 0,
            taints: vec![NodeTaint::DiskPressure],
            online: true,
            supports_hard_disk_quota: false,
        },
        // Tainted with MemoryPressure -> MUST skip!
        NodeCapacitySnapshot {
            node_id: NodeId::new("node-tainted-mem"),
            cached_images: HashSet::from(["karyon/rust:1.85".into()]),
            cached_repos: HashSet::from(["org/svc".into()]),
            free_memory_mb: 16_000,
            total_memory_mb: 32_000,
            active_capsules: 0,
            taints: vec![NodeTaint::MemoryPressure],
            online: true,
            supports_hard_disk_quota: false,
        },
        // Healthy, image only (50 + 0 + 20*0.5 = 60.0)
        NodeCapacitySnapshot {
            node_id: NodeId::new("node-img-only"),
            cached_images: HashSet::from(["karyon/rust:1.85".into()]),
            cached_repos: HashSet::new(),
            free_memory_mb: 8_000,
            total_memory_mb: 16_000,
            active_capsules: 1,
            taints: vec![],
            online: true,
            supports_hard_disk_quota: false,
        },
        // Healthy, image + repo + 25% free mem (50 + 30 + 20*0.25 = 85.0) -> WINNER!
        NodeCapacitySnapshot {
            node_id: NodeId::new("node-best"),
            cached_images: HashSet::from(["karyon/rust:1.85".into()]),
            cached_repos: HashSet::from(["org/svc".into()]),
            free_memory_mb: 4_000,
            total_memory_mb: 16_000,
            active_capsules: 2,
            taints: vec![],
            online: true,
            supports_hard_disk_quota: false,
        },
    ];

    let chosen = sched.select_node(&nodes, &req).expect("select best");
    assert_eq!(chosen.node_id, NodeId::new("node-best"));
    assert!((chosen.score - 85.0).abs() < 1e-6);
    assert!(chosen.image_hit && chosen.repo_hit);

    // If only tainted nodes remain -> NodeUnavailable
    let only_tainted = &nodes[..2];
    assert!(matches!(
        sched.select_node(only_tainted, &req),
        Err(ControlError::NodeUnavailable(_))
    ));
}

#[tokio::test]
async fn blackboard_enforces_namespace_isolation_epoch_fenced_leases_and_pubsub() {
    let mut h = DurableControlFixture::new();
    let cap_a1 = h.register_parent("team-a", "worker1");
    let cap_a2 = h.register_parent("team-a", "worker2");
    let cap_b1 = h.register_parent("team-b", "worker1");

    let bb = BlackboardService::new(h.engine.clone());
    let mut sub_a = bb.subscribe(Namespace::new("team-a"), Some("plan/".into()));
    let mut sub_b = bb.subscribe(Namespace::new("team-b"), None);

    // 1. Capsule A1 acquires lease -> fencing_token = 1
    let lease1 = bb
        .acquire_lease(&Namespace::new("team-a"), "plan/lock", &cap_a1, Epoch(1), 5_000)
        .expect("acquire lease 1");
    assert_eq!(lease1.fencing_token, 1);

    // Capsule A2 cannot steal live lease -> 409 Conflict
    assert!(matches!(
        bb.acquire_lease(&Namespace::new("team-a"), "plan/lock", &cap_a2, Epoch(1), 5_000),
        Err(ControlError::Conflict(_))
    ));

    // Capsule A1 writes fenced key -> subscriber in team-a receives event; team-b does NOT!
    let e1 = bb
        .put(
            &Namespace::new("team-a"),
            "plan/step1",
            serde_json::json!({"status": "running"}),
            &cap_a1,
            Epoch(1),
            Some(("plan/lock", lease1.fencing_token)),
        )
        .expect("put fenced");
    assert_eq!(e1.version, 1);
    assert_eq!(e1.last_fencing_token, 1);

    // Pub/sub receives LeaseAcquired + EntryUpdated for team-a
    let ev1 = sub_a.recv().await.expect("ev1");
    assert!(matches!(ev1, BlackboardEvent::LeaseAcquired { .. }));
    let ev2 = sub_a.recv().await.expect("ev2");
    assert!(matches!(ev2, BlackboardEvent::EntryUpdated { .. }));

    // Cross-namespace isolation: team-b cannot read or mutate team-a keys
    assert!(
        bb.get(&Namespace::new("team-b"), "plan/step1")
            .expect("get b")
            .is_none()
    );
    assert!(matches!(
        bb.put(
            &Namespace::new("team-a"),
            "plan/step1",
            serde_json::json!({"hijack": true}),
            &cap_b1,
            Epoch(1),
            None,
        ),
        Err(ControlError::Forbidden(_))
    ));

    // 2. Advance clock past TTL -> A2 takes over lease with strictly monotonic fencing_token = 2
    h.clock.advance_ms(6_000);
    let lease2 = bb
        .acquire_lease(&Namespace::new("team-a"), "plan/lock", &cap_a2, Epoch(1), 5_000)
        .expect("takeover lease 2");
    assert_eq!(lease2.fencing_token, 2);

    // Stale writer A1 with old fencing_token = 1 MUST be rejected atomically!
    assert!(matches!(
        bb.put(
            &Namespace::new("team-a"),
            "plan/step1",
            serde_json::json!({"stale": true}),
            &cap_a1,
            Epoch(1),
            Some(("plan/lock", 1)),
        ),
        Err(ControlError::StaleReceipt(_))
    ));

    // A2 writes cleanly with fencing_token = 2
    let e2 = bb
        .put(
            &Namespace::new("team-a"),
            "plan/step1",
            serde_json::json!({"status": "done-by-a2"}),
            &cap_a2,
            Epoch(1),
            Some(("plan/lock", 2)),
        )
        .expect("put by a2");
    assert_eq!(e2.version, 2);
    assert_eq!(e2.last_fencing_token, 2);

    // Even WITHOUT specifying a lease, a writer presenting lower fencing token 0 is fenced out!
    assert!(matches!(
        bb.put(
            &Namespace::new("team-a"),
            "plan/step1",
            serde_json::json!({"unleased_overwrite": true}),
            &cap_a1,
            Epoch(1),
            None,
        ),
        Err(ControlError::StaleReceipt(_))
    ));

    // 3. Node reconnect bumps authoritative node Epoch to 2 -> Epoch(1) writer is fenced!
    h.engine
        .apply(ControlCommand::RegisterNode {
            node_id: NodeId::new("node-1"),
            instance_id: "inst-restarted".into(),
        })
        .expect("node reconnect bumps epoch to 2");
    assert!(matches!(
        bb.acquire_lease(&Namespace::new("team-a"), "plan/other", &cap_a2, Epoch(1), 5_000),
        Err(ControlError::StaleReceipt(_))
    ));

    // Verify team-b pub/sub never saw any team-a event
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(25), sub_b.recv())
            .await
            .is_err(),
        "team-b subscriber must not observe team-a blackboard events"
    );
    let team_b_write = bb
        .put(
            &Namespace::new("team-b"),
            "own/key",
            serde_json::json!(42),
            &cap_b1,
            Epoch(1),
            None,
        );
    // cap_b1 is also on node-1 whose epoch advanced to 2, so Epoch(1) is properly fenced!
    assert!(matches!(team_b_write, Err(ControlError::StaleReceipt(_))));

    // 4. Restart Control -> Blackboard state & fencing watermark survive intact!
    h.restart_control();
    let bb2 = BlackboardService::new(h.engine.clone());
    let persisted = bb2
        .get(&Namespace::new("team-a"), "plan/step1")
        .expect("get after restart")
        .expect("entry exists");
    assert_eq!(persisted.version, 2);
    assert_eq!(persisted.last_fencing_token, 2);
    assert_eq!(persisted.value["status"], "done-by-a2");
}
