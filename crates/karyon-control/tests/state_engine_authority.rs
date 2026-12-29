use karyon_control::{CommandOutput, ControlCommand, ControlError, StateEngine};
use karyon_schema::{
    BudgetPoolId, BudgetPoolSpec, CapsuleId, CapsuleLifecycle, DriverCheckpoint, Epoch,
    ForkDecisionStatus, ForkKey, ForkStageTimingsUs, ForkStorageReceipt, GcCompletionEvidence,
    ManualTestClock, Namespace, NodeId,
};
use std::{error::Error, sync::Arc};

#[allow(clippy::too_many_arguments)]
fn mk_receipt(
    fk: &ForkKey,
    parent_id: &CapsuleId,
    child_id: &CapsuleId,
    node_id: &NodeId,
    parent_gen: u64,
    parent_epoch: Epoch,
    sealed_gen: &str,
    parent_next_gen: &str,
    child_gen: &str,
) -> ForkStorageReceipt {
    let ckpt = DriverCheckpoint {
        driver_name: "karyon-pinned-session".into(),
        driver_version: "0.1.0-m1".into(),
        binary_version: "karyon-0.1.0".into(),
        session_format_version: "karyon.session.v1".into(),
        session_id: Some("sess_p".into()),
        turn_seq: 1,
        workspace_digest: "sha256:1111".into(),
        checkpoint_path: Some(".karyon-state/session.json".into()),
        sessionless: false,
        saved_at_ms: 1_000,
    };
    let digest = ForkStorageReceipt::compute_digest(
        fk,
        parent_id,
        child_id,
        parent_gen,
        parent_epoch,
        sealed_gen,
        parent_next_gen,
        child_gen,
        &ckpt,
    );
    ForkStorageReceipt {
        fork_key: fk.clone(),
        parent_id: parent_id.clone(),
        child_id: child_id.clone(),
        parent_generation: parent_gen,
        parent_epoch,
        node_id: node_id.clone(),
        sealed_generation_id: sealed_gen.into(),
        parent_next_generation_id: parent_next_gen.into(),
        child_generation_id: child_gen.into(),
        family_baseline_id: "base_0".into(),
        backend_kind: "overlayfs".into(),
        effective_mount_options: "index=off".into(),
        checkpoint: ckpt,
        receipt_digest: digest,
    }
}

#[test]
fn control_replays_by_namespace_key_rejects_stale_receipts_and_orders_release_vs_commit() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("control.sqlite");
    let clock = Arc::new(ManualTestClock::new(1_000_000));
    let engine = StateEngine::open(&db_path, clock.clone()).unwrap();
    assert_eq!(engine.durability_info().journal_mode.to_lowercase(), "wal");
    assert!(engine.durability_info().synchronous >= 2);

    let node = NodeId::new("node-1");
    engine
        .apply(ControlCommand::RegisterNode {
            node_id: node.clone(),
            instance_id: "inst-1".into(),
        })
        .unwrap();

    // Register parents in two separate namespaces sharing the same text request_id
    for (ns, cid, pool, gen_id) in [
        ("team-a", "parent-a", "pool-a", "gen-a0"),
        ("team-b", "parent-b", "pool-b", "gen-b0"),
    ] {
        engine
            .apply(ControlCommand::CreateBudgetPool {
                spec: BudgetPoolSpec {
                    pool_id: BudgetPoolId::new(pool),
                    namespace: Namespace::new(ns),
                    max_cost_micro_usd: 1_000_000,
                    pricing_version: "2026-11-v1".into(),
                },
            })
            .unwrap();
        engine
            .apply(ControlCommand::RegisterCapsule {
                capsule_id: CapsuleId::new(cid),
                namespace: Namespace::new(ns),
                node_id: node.clone(),
                budget_pool_id: BudgetPoolId::new(pool),
                family_baseline_id: "base_0".into(),
                initial_generation_id: gen_id.into(),
                epoch: Epoch(1),
            })
            .unwrap();
    }

    let key_a = ForkKey::new(Namespace::new("team-a"), "req-1");
    let key_b = ForkKey::new(Namespace::new("team-b"), "req-1");
    let child_a = CapsuleId::new("child-a");
    let child_b = CapsuleId::new("child-b");

    let CommandOutput::ForkEnqueued {
        promoted_head: Some(head_a),
        ..
    } = engine
        .apply(ControlCommand::EnqueueFork {
            fork_key: key_a.clone(),
            parent_id: CapsuleId::new("parent-a"),
            params_digest: "digest-a".into(),
            preallocated_child_id: child_a.clone(),
            timeout_ms: 5_000,
        })
        .unwrap()
    else {
        panic!("expected promoted head for team-a");
    };
    let CommandOutput::ForkEnqueued {
        promoted_head: Some(head_b),
        ..
    } = engine
        .apply(ControlCommand::EnqueueFork {
            fork_key: key_b.clone(),
            parent_id: CapsuleId::new("parent-b"),
            params_digest: "digest-b".into(),
            preallocated_child_id: child_b.clone(),
            timeout_ms: 5_000,
        })
        .unwrap()
    else {
        panic!("expected promoted head for team-b");
    };

    let receipt_a = mk_receipt(
        &key_a,
        &head_a.parent_id,
        &head_a.child_id,
        &node,
        head_a.parent_generation,
        head_a.parent_epoch,
        "gen-a0",
        "gen-a1-p",
        "gen-a1-c",
    );
    let receipt_b = mk_receipt(
        &key_b,
        &head_b.parent_id,
        &head_b.child_id,
        &node,
        head_b.parent_generation,
        head_b.parent_epoch,
        "gen-b0",
        "gen-b1-p",
        "gen-b1-c",
    );

    // Cross-key / mismatched receipt MUST fail!
    assert!(engine
        .apply(ControlCommand::CommitFork {
            fork_key: key_b.clone(),
            receipt: Box::new(receipt_a.clone()),
        })
        .is_err());

    // Stale Epoch receipt MUST fail!
    let mut bad_epoch_receipt = receipt_a.clone();
    bad_epoch_receipt.parent_epoch = Epoch(99);
    assert!(matches!(
        engine.apply(ControlCommand::CommitFork {
            fork_key: key_a.clone(),
            receipt: Box::new(bad_epoch_receipt),
        }),
        Err(ControlError::StaleReceipt(_))
    ));

    // Valid commit for team-a succeeds; then mark READY
    engine
        .apply(ControlCommand::CommitFork {
            fork_key: key_a.clone(),
            receipt: Box::new(receipt_a),
        })
        .unwrap();
    engine
        .apply(ControlCommand::MarkForkReady {
            fork_key: key_a.clone(),
            parent_id: CapsuleId::new("parent-a"),
            child_id: child_a.clone(),
            parent_epoch: Epoch(1),
            timings_us: ForkStageTimingsUs {
                queue_wait_us: 0,
                quiesce_us: 100,
                sync_seal_us: 100,
                stage_mount_us: 100,
                journal_us: 100,
                control_commit_rtt_us: 100,
                activate_us: 100,
                total_node_us: 600,
            },
        })
        .unwrap();

    // Release wins race BEFORE CommitFork on team-b -> aborts key_b and rejects late CommitFork!
    let CommandOutput::CapsuleReleased { aborted_forks, .. } = engine
        .apply(ControlCommand::ReleaseCapsule {
            capsule_id: CapsuleId::new("parent-b"),
            namespace: Namespace::new("team-b"),
        })
        .unwrap()
    else {
        panic!("expected release output");
    };
    assert_eq!(aborted_forks, vec![key_b.clone()]);
    assert!(engine
        .apply(ControlCommand::CommitFork {
            fork_key: key_b.clone(),
            receipt: Box::new(receipt_b),
        })
        .is_err());

    // Release parent-a AFTER CommitFork -> child-a remains Ready and sealed generation gen-a0
    // CANNOT be authorized for GC while child-a is alive!
    engine
        .apply(ControlCommand::ReleaseCapsule {
            capsule_id: CapsuleId::new("parent-a"),
            namespace: Namespace::new("team-a"),
        })
        .unwrap();
    assert_eq!(
        engine.get_capsule(&child_a).unwrap().unwrap().lifecycle,
        CapsuleLifecycle::Ready
    );
    assert!(engine
        .apply(ControlCommand::AuthorizeGc {
            generation_id: "gen-a0".into(),
            node_id: node.clone(),
            permit_id: "p1".into(),
        })
        .is_err());

    // Restart Control StateEngine from SQLite WAL FULL on disk!
    drop(engine);
    let reopened = StateEngine::open(&db_path, clock).unwrap();

    // Same key + same digest replays exact original child_a even after parent-a released!
    let CommandOutput::ForkEnqueued {
        outcome, is_replay, ..
    } = reopened
        .apply(ControlCommand::EnqueueFork {
            fork_key: key_a.clone(),
            parent_id: CapsuleId::new("parent-a"),
            params_digest: "digest-a".into(),
            preallocated_child_id: CapsuleId::new("unused-new-id"),
            timeout_ms: 5_000,
        })
        .unwrap()
    else {
        panic!("expected replay");
    };
    assert!(is_replay);
    assert_eq!(outcome.status, ForkDecisionStatus::Committed);
    assert_eq!(outcome.child_id, child_a);
    assert_eq!(outcome.parent_lifecycle, CapsuleLifecycle::Released);

    // Same key + different parameters MUST return 409 Conflict!
    assert!(matches!(
        reopened.apply(ControlCommand::EnqueueFork {
            fork_key: key_a,
            parent_id: CapsuleId::new("parent-a"),
            params_digest: "different-digest".into(),
            preallocated_child_id: CapsuleId::new("unused"),
            timeout_ms: 9_999,
        }),
        Err(ControlError::Conflict(_))
    ));

    // Once child-a is released, Control can authorize GC and confirm deletion evidence!
    reopened
        .apply(ControlCommand::ReleaseCapsule {
            capsule_id: child_a,
            namespace: Namespace::new("team-a"),
        })
        .unwrap();
    let CommandOutput::GcAuthorized { permit } = reopened
        .apply(ControlCommand::AuthorizeGc {
            generation_id: "gen-a0".into(),
            node_id: node.clone(),
            permit_id: "permit-a0".into(),
        })
        .unwrap()
    else {
        panic!("expected GcAuthorized");
    };
    assert!(!reopened.is_gc_deletion_confirmed("gen-a0").unwrap());
    reopened
        .apply(ControlCommand::ConfirmGcDeletion {
            evidence: GcCompletionEvidence {
                permit_id: permit.permit_id,
                generation_id: "gen-a0".into(),
                node_id: node,
                completed_at_ms: 1_000_500,
            },
        })
        .unwrap();
    assert!(reopened.is_gc_deletion_confirmed("gen-a0").unwrap());
}

#[test]
fn abort_fork_persists_tombstone_for_unseen_key_blocking_late_enqueue_and_commit() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = Arc::new(ManualTestClock::new(2_000_000));
    let engine = StateEngine::open(&tmp.path().join("control.sqlite"), clock).unwrap();

    let node = NodeId::new("node-1");
    engine
        .apply(ControlCommand::RegisterNode {
            node_id: node.clone(),
            instance_id: "inst-1".into(),
        })
        .unwrap();
    engine
        .apply(ControlCommand::RegisterCapsule {
            capsule_id: CapsuleId::new("parent-1"),
            namespace: Namespace::new("team-tomb"),
            node_id: node.clone(),
            budget_pool_id: BudgetPoolId::new("pool-1"),
            family_baseline_id: "base-1".into(),
            initial_generation_id: "gen-1".into(),
            epoch: Epoch(1),
        })
        .unwrap();

    // Abort an UNSEEN ForkKey BEFORE EnqueueFork ever arrives -> persists ABORTED tombstone!
    let fk = ForkKey::new(Namespace::new("team-tomb"), "cancelled-before-arrival");
    let CommandOutput::ForkAborted { outcome, .. } = engine
        .apply(ControlCommand::AbortFork {
            fork_key: fk.clone(),
            parent_epoch: Epoch(1),
            reason: "caller cancelled early".into(),
            parent_recovered: true,
        })
        .unwrap()
    else {
        panic!("expected ForkAborted tombstone");
    };
    assert_eq!(outcome.status, ForkDecisionStatus::Aborted);

    // Late EnqueueFork with same (Namespace, request_id) MUST hit tombstone and NOT execute!
    let CommandOutput::ForkEnqueued {
        outcome: late_out,
        is_replay,
        promoted_head,
        ..
    } = engine
        .apply(ControlCommand::EnqueueFork {
            fork_key: fk.clone(),
            parent_id: CapsuleId::new("parent-1"),
            params_digest: "some-digest".into(),
            preallocated_child_id: CapsuleId::new("child-never"),
            timeout_ms: 5_000,
        })
        .unwrap()
    else {
        panic!("expected tombstone replay");
    };
    assert!(is_replay);
    assert!(promoted_head.is_none());
    assert_eq!(late_out.status, ForkDecisionStatus::Aborted);

    // Late CommitFork against tombstone MUST be rejected!
    let fake_receipt = mk_receipt(
        &fk,
        &CapsuleId::new("parent-1"),
        &CapsuleId::new("child-never"),
        &node,
        0,
        Epoch(1),
        "gen-1",
        "gen-2p",
        "gen-2c",
    );
    assert!(engine
        .apply(ControlCommand::CommitFork {
            fork_key: fk,
            receipt: Box::new(fake_receipt),
        })
        .is_err());
}

#[test]
fn authorize_gc_exact_receipt_matching_does_not_false_block_prefix_generation_ids() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = Arc::new(ManualTestClock::new(3_000_000));
    let engine = StateEngine::open(&tmp.path().join("control.sqlite"), clock).unwrap();

    let node = NodeId::new("node-1");
    engine
        .apply(ControlCommand::RegisterNode {
            node_id: node.clone(),
            instance_id: "inst-1".into(),
        })
        .unwrap();

    // Register & release a capsule holding "gen_1" so "gen_1" is eligible for GC
    engine
        .apply(ControlCommand::RegisterCapsule {
            capsule_id: CapsuleId::new("cap-old"),
            namespace: Namespace::new("ns"),
            node_id: node.clone(),
            budget_pool_id: BudgetPoolId::new("pool"),
            family_baseline_id: "base_old".into(),
            initial_generation_id: "gen_1".into(),
            epoch: Epoch(1),
        })
        .unwrap();
    engine
        .apply(ControlCommand::ReleaseCapsule {
            capsule_id: CapsuleId::new("cap-old"),
            namespace: Namespace::new("ns"),
        })
        .unwrap();

    // Create an unresolved COMMITTED (ready=0) fork whose receipt references "gen_10" (prefix "gen_1"!)
    engine
        .apply(ControlCommand::RegisterCapsule {
            capsule_id: CapsuleId::new("cap-live"),
            namespace: Namespace::new("ns"),
            node_id: node.clone(),
            budget_pool_id: BudgetPoolId::new("pool"),
            family_baseline_id: "base_live".into(),
            initial_generation_id: "gen_10".into(),
            epoch: Epoch(1),
        })
        .unwrap();
    let fk = ForkKey::new(Namespace::new("ns"), "prefix-test");
    engine
        .apply(ControlCommand::EnqueueFork {
            fork_key: fk.clone(),
            parent_id: CapsuleId::new("cap-live"),
            params_digest: "d".into(),
            preallocated_child_id: CapsuleId::new("cap-child"),
            timeout_ms: 5_000,
        })
        .unwrap();
    let receipt = mk_receipt(
        &fk,
        &CapsuleId::new("cap-live"),
        &CapsuleId::new("cap-child"),
        &node,
        0,
        Epoch(1),
        "gen_10",
        "gen_10_p",
        "gen_10_c",
    );
    engine
        .apply(ControlCommand::CommitFork {
            fork_key: fk,
            receipt: Box::new(receipt),
        })
        .unwrap();

    // "gen_10" MUST be denied GC, while "gen_1" MUST be authorized (no substring collision!)
    assert!(engine
        .apply(ControlCommand::AuthorizeGc {
            generation_id: "gen_10".into(),
            node_id: node.clone(),
            permit_id: "p-10".into(),
        })
        .is_err());
    let ok = engine.apply(ControlCommand::AuthorizeGc {
        generation_id: "gen_1".into(),
        node_id: node,
        permit_id: "p-1".into(),
    });
    assert!(
        ok.is_ok(),
        "gen_1 must NOT be falsely blocked by unresolved fork referencing gen_10: {ok:?}"
    );
}

#[test]
fn command_log_golden_json_deserialization_and_deterministic_replay() -> Result<(), Box<dyn Error>>
{
    use serde_json::{Value, json};

    let revoke = json!({"cmd": "revokeGrant", "grant_id": "grant-1"});
    let fixtures = [
        (
            100,
            json!({
                "cmd": "createBudgetPool",
                "spec": {"poolId": "pool-1", "namespace": "team-a", "maxCostMicroUsd": 5000, "pricingVersion": "v1"}
            }),
        ),
        (
            200,
            json!({"cmd": "registerNode", "node_id": "node-1", "instance_id": "instance-1"}),
        ),
        (
            300,
            json!({
                "cmd": "registerCapsule", "capsule_id": "cap-1", "namespace": "team-a",
                "node_id": "node-1", "budget_pool_id": "pool-1", "family_baseline_id": "base-1",
                "initial_generation_id": "gen-1", "epoch": 1
            }),
        ),
        (
            400,
            json!({
                "cmd": "issueGrant",
                "grant": {
                    "grantId": "grant-1", "capsuleId": "cap-1", "namespace": "team-a",
                    "capabilityId": "read-docs", "scope": {"kind": "generic", "resource": "docs", "actions": ["read"]},
                    "epoch": 1, "createdAtMs": 400, "expiresAtMs": null, "revoked": false
                }
            }),
        ),
        (500, revoke.clone()),
        (600, revoke),
        (
            700,
            json!({"cmd": "releaseCapsule", "capsule_id": "cap-1", "namespace": "team-a"}),
        ),
    ];

    let tmp = tempfile::tempdir()?;
    let source_path = tmp.path().join("source.sqlite");
    let clock = Arc::new(ManualTestClock::new(0));
    let source = StateEngine::open(&source_path, clock.clone())?;
    let capsule = CapsuleId::new("cap-1");
    let mut outputs = Vec::new();
    for (timestamp, fixture) in &fixtures {
        clock.set_ms(*timestamp);
        let command: ControlCommand = serde_json::from_value(fixture.clone())?;
        outputs.push(source.apply(command)?);
        match fixture["cmd"].as_str() {
            Some("issueGrant") => {
                let active = source.list_active_grants(&capsule)?;
                assert_eq!(active.len(), 1);
                assert_eq!(active[0].grant_id, "grant-1");
            }
            Some("revokeGrant") => assert!(source.list_active_grants(&capsule)?.is_empty()),
            _ => {}
        }
    }

    let db = rusqlite::Connection::open(&source_path)?;
    let mut stmt =
        db.prepare("SELECT command_json, created_at_ms FROM command_log ORDER BY seq")?;
    let recorded = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    assert_eq!(recorded.len(), fixtures.len());
    let mut entries = Vec::new();
    for ((payload, timestamp), (expected_time, fixture)) in recorded.iter().zip(&fixtures) {
        assert_eq!(timestamp, expected_time);
        assert_eq!(serde_json::from_str::<Value>(payload)?, *fixture);
        entries.push((serde_json::from_str(payload)?, *timestamp));
    }

    let replay = StateEngine::open(
        &tmp.path().join("replay.sqlite"),
        Arc::new(ManualTestClock::new(99_000)),
    )?;
    let replay_outputs = replay
        .apply_batch_deterministic(&entries, None, None)?
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(replay_outputs, outputs);

    let capsules = source.list_capsules(None)?;
    assert_eq!(capsules.len(), 1);
    assert_eq!(capsules[0].lifecycle, CapsuleLifecycle::Released);
    assert_eq!(replay.list_capsules(None)?, capsules);
    assert_eq!(
        replay.list_active_grants(&capsule)?,
        source.list_active_grants(&capsule)?
    );
    let pool = BudgetPoolId::new("pool-1");
    let budget = source.get_budget_pool_state(&pool)?.expect("created pool");
    assert_eq!(budget.max_cost_micro_usd, 5000);
    assert_eq!(replay.get_budget_pool_state(&pool)?, Some(budget));
    assert_eq!(replay.command_log_len()?, source.command_log_len()?);
    Ok(())
}
