use karyon_broker::CapsuleTokenSigner;
use karyon_control::{CommandOutput, ControlCommand, ControlService, JobRunStatus, StateEngine};
use karyon_schema::{
    BudgetPoolId, CapsuleDiskRecovery, CapsuleId, CapsuleLifecycle, Epoch, ForkDecisionStatus,
    ForkKey, ForkManyStorageReceipt, ManualTestClock, Namespace, NodeId,
};
use serde_json::json;
use std::{error::Error, sync::Arc};

#[tokio::test]
async fn only_the_committed_node_and_exact_batch_can_confirm_activation()
-> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let clock = Arc::new(ManualTestClock::new(1_000));
    let db = StateEngine::open(&dir.path().join("db"), clock.clone())?;
    let node = NodeId::new("holder");
    let parent = CapsuleId::new("parent");
    let key = ForkKey::new(Namespace::default(), "first");
    let ids = vec![CapsuleId::new("child0"), CapsuleId::new("child1")];
    db.apply(ControlCommand::RegisterNode {
        node_id: node.clone(),
        instance_id: "disk_v1_worker".into(),
    })?;
    db.apply(ControlCommand::RegisterCapsule {
        capsule_id: parent.clone(),
        namespace: key.namespace.clone(),
        node_id: node.clone(),
        budget_pool_id: BudgetPoolId::new("pool"),
        family_baseline_id: "base".into(),
        initial_generation_id: "initial".into(),
        epoch: Epoch(1),
    })?;
    let mut receipt: ForkManyStorageReceipt = serde_json::from_value(json!({
        "forkKey":key,"parentId":parent,"childIds":ids,"parentGeneration":0,
        "parentEpoch":1,"sealedGenerationId":"sealed","parentNextGenerationId":"next",
        "childGenerationIds":["c0gen","c1gen"],"ancestorGenerationIds":["sealed"],
        "effectiveMountOptions":"index=off",
        "checkpoint":{"driverName":"exec","driverVersion":"1","binaryVersion":"1","sessionFormatVersion":"1",
            "turnSeq":1,"workspaceDigest":"sha256:1","sessionless":true,"savedAtMs":1000},
        "timingsUs":{"queueWaitUs":0,"quiesceUs":0,"syncSealUs":0,"stageMountUs":0,"journalUs":0,
            "controlCommitRttUs":0,"activateUs":0,"totalNodeUs":0}
    }))?;
    let commit = |receipt: ForkManyStorageReceipt| ControlCommand::CommitForkMany {
        fork_key: receipt.fork_key.clone(),
        params_digest: "digest".into(),
        receipt: Box::new(receipt),
    };
    let mark = |node_id, child_ids| ControlCommand::MarkForkManyReady {
        node_id,
        fork_key: key.clone(),
        parent_id: parent.clone(),
        parent_epoch: Epoch(1),
        child_ids,
    };
    let recover = |disk: &str, lease_epoch, receipt: &ForkManyStorageReceipt| {
        ControlCommand::RecoverForkManyOnDisk {
            node_id: node.clone(),
            disk_id: disk.into(),
            lease_epoch,
            receipt: Box::new(receipt.clone()),
        }
    };
    let mut aborted = receipt.clone();
    aborted.fork_key = ForkKey::new(key.namespace.clone(), "interrupted");
    assert!(matches!(
        db.apply(ControlCommand::ResolveForkManyStage {
            node_id: node.clone(),
            fork_key: aborted.fork_key.clone(),
            parent_id: parent.clone(),
            parent_epoch: Epoch(1),
            child_ids: ids.clone(),
            receipt: Box::new(aborted.clone()),
        })?,
        CommandOutput::ForkManyStageAborted
    ));
    assert!(db.apply(commit(aborted.clone())).is_err());
    assert_eq!(
        db.get_capsule(&parent)?
            .expect("aborted parent")
            .current_generation_id,
        "next"
    );
    receipt.parent_generation = 1;
    receipt.parent_next_generation_id = "committed-head".into();
    assert!(db.apply(commit(receipt.clone())).is_err());
    db.apply(ControlCommand::RenewNodeLease {
        node_id: node.clone(),
        epoch: Epoch(1),
        sample: Default::default(),
    })?;
    assert!(matches!(
        db.apply(recover("disk_v1_worker", Epoch(1), &aborted))?,
        CommandOutput::ForkManyDiskDecision {
            outcome: None,
            reauthorize_pool: Some(_)
        }
    ));
    db.apply(ControlCommand::ConfirmWorkspaceRecovered {
        node_id: node.clone(),
        recovery: CapsuleDiskRecovery {
            disk_id: "disk_v1_worker".into(),
            lease_epoch: Epoch(1),
            capsule_id: parent.clone(),
            capsule_epoch: Epoch(1),
            generation_id: "next".into(),
            namespace: key.namespace.clone(),
            budget_pool_id: BudgetPoolId::new("pool"),
        },
    })?;
    db.apply(commit(receipt.clone()))?;
    assert!(db.apply(mark(NodeId::new("wrong"), ids.clone())).is_err());
    assert!(db.apply(mark(node.clone(), vec![ids[0].clone()])).is_err());
    let restored = StateEngine::open(&dir.path().join("restored"), clock.clone())?;
    restored.install_zstd_snapshot(&db.export_zstd_snapshot()?)?;
    let pending = restored
        .query_fork_many(&key, "digest")?
        .expect("committed");
    assert!(
        pending
            .children
            .iter()
            .all(|c| !c.ready && c.status == ForkDecisionStatus::Committed)
    );
    for cid in &ids {
        assert_eq!(
            restored.get_capsule(cid)?.expect("child").lifecycle,
            CapsuleLifecycle::Recovering
        );
    }
    // The original lease expires while Control has COMMITTED and has never observed Ready.
    clock.set_ms(100_000);
    assert!(
        restored
            .apply(recover("disk_v1_worker", Epoch(1), &receipt))
            .is_err()
    );
    restored.apply(ControlCommand::RegisterNode {
        node_id: node.clone(),
        instance_id: "disk_v1_worker".into(),
    })?;
    restored.apply(ControlCommand::RenewNodeLease {
        node_id: node.clone(),
        epoch: Epoch(2),
        sample: Default::default(),
    })?;
    assert!(
        restored
            .apply(recover("disk_v1_worker", Epoch(1), &receipt))
            .is_err()
    );
    assert!(
        restored
            .apply(recover("disk_v1_other", Epoch(2), &receipt))
            .is_err()
    );
    let mut different_child = receipt.clone();
    different_child.child_generation_ids.swap(0, 1);
    assert!(
        restored
            .apply(recover("disk_v1_worker", Epoch(2), &different_child))
            .is_err()
    );
    let mut different_parent = receipt.clone();
    different_parent.parent_next_generation_id = "not-the-committed-head".into();
    assert!(
        restored
            .apply(recover("disk_v1_worker", Epoch(2), &different_parent))
            .is_err()
    );
    assert!(
        matches!(restored.apply(recover("disk_v1_worker",Epoch(2),&receipt))?,
        CommandOutput::ForkManyDiskDecision {outcome: Some(batch), reauthorize_pool:Some(pool) }
          if pool == BudgetPoolId::new("pool") && batch.children.iter().all(|child| !child.ready))
    );
    // The same evidence for a workload-owned Capsule invokes the workload's handoff instead.
    let managed = Arc::new(StateEngine::open(
        &dir.path().join("managed"),
        clock.clone(),
    )?);
    managed.install_zstd_snapshot(&restored.export_zstd_snapshot()?)?;
    let ctl = ControlService::new(managed.clone(), CapsuleTokenSigner::generate());
    let job = ctl
        .submit_job(
            key.namespace.clone(),
            None,
            serde_json::from_value(json!({
                "parentCapsuleId":ids[0],"spec":{"verifyCommand":["true"]}
            }))?,
        )
        .await?;
    assert!(matches!(
        managed.apply(recover("disk_v1_worker", Epoch(2), &receipt))?,
        CommandOutput::ForkManyDiskDecision {
            outcome: Some(_),
            reauthorize_pool: None
        }
    ));
    assert_eq!(managed.job(&job.job_id)?.status, JobRunStatus::Archiving);
    assert!(restored.workspace_confirmation_pending(&parent)?);
    restored.apply(mark(node.clone(), ids.clone()))?;
    assert!(!restored.workspace_confirmation_pending(&parent)?);
    restored.apply(mark(node.clone(), ids.clone()))?;
    assert!(
        matches!(restored.apply(recover("disk_v1_worker",Epoch(2),&different_parent))?,
        CommandOutput::ForkManyDiskDecision {outcome:Some(batch), reauthorize_pool:None}
            if batch.children.iter().all(|c| c.ready))
    );
    assert!(
        restored
            .query_fork_many(&key, "digest")?
            .expect("batch")
            .children
            .iter()
            .all(|c| c.ready)
    );
    clock.set_ms(1_000_000);
    restored.apply(ControlCommand::DeclareNodeDiskLost {
        node_id: node.clone(),
        expected_epoch: Epoch(2),
        reason: "disk lost".into(),
    })?;
    assert!(
        restored
            .apply(recover("disk_v1_worker", Epoch(2), &receipt))
            .is_err()
    );
    let lost = restored
        .query_fork_many(&key, "digest")?
        .expect("historical decision");
    assert!(
        lost.children
            .iter()
            .all(|c| !c.ready && c.child_lifecycle == Some(CapsuleLifecycle::Faulted))
    );
    assert!(lost.children.iter().map(|c| &c.child_id).eq(&ids));
    Ok(())
}
