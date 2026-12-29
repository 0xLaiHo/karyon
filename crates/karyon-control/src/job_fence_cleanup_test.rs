use super::*;
use crate::StateEngine;
use karyon_broker::CapsuleTokenSigner;
use karyon_schema::{
    CapsuleDiskRecovery, ControlToNodeFrame, Epoch, ManualTestClock, NodeId, NodeToControlFrame,
};
use tokio::sync::mpsc::unbounded_channel;

#[tokio::test]
async fn fenced_job_cleanup_needs_only_release_receipts_before_explicit_retry() {
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(
        StateEngine::open(
            &dir.path().join("control"),
            Arc::new(ManualTestClock::new(1_000)),
        )
        .unwrap(),
    );
    let ctl = ControlService::new(db.clone(), CapsuleTokenSigner::generate());
    let node = NodeId::new("worker");
    let ns = Namespace::default();
    let disk = "disk_v1_original";
    let (requests, mut operations) = unbounded_channel();
    let (replies, results) = unbounded_channel();
    ctl.attach_node(node.clone(), disk.to_owned(), requests, results)
        .unwrap();
    db.apply(ControlCommand::RenewNodeLease {
        node_id: node.clone(),
        epoch: Epoch(1),
        sample: Default::default(),
    })
    .unwrap();
    let job = ctl
        .submit_job(
            ns.clone(),
            None,
            serde_json::from_value(json!({"spec":{"verifyCommand":["true"]}})).unwrap(),
        )
        .await
        .unwrap();
    let seed = CapsuleId::new("seed");
    db.apply(ControlCommand::BeginAcquireCapsule {
        idempotency_key: Some(format!("{}:seed", job.job_id)),
        params_digest: Some("digest".into()),
        capsule_id: seed.clone(),
        namespace: ns.clone(),
        node_id: node.clone(),
        budget_pool_id: job.budget_pool_id.clone(),
        epoch: Epoch(1),
    })
    .unwrap();
    db.apply(ControlCommand::CompleteAcquireCapsule {
        capsule_id: seed.clone(),
        family_baseline_id: "base".into(),
        initial_generation_id: "head".into(),
    })
    .unwrap();
    let proof = CapsuleDiskRecovery {
        disk_id: disk.into(),
        lease_epoch: Epoch(1),
        capsule_id: seed.clone(),
        capsule_epoch: Epoch(1),
        generation_id: "head".into(),
        namespace: ns.clone(),
        budget_pool_id: job.budget_pool_id.clone(),
    };
    assert!(ctl.resolve_frozen_workloads(&node, &proof).await.is_err());
    let responders = tokio::spawn(async move {
        let mut artifacts = false;
        while let Some(frame) = operations.recv().await {
            match frame {
                ControlToNodeFrame::RegisterAck { .. } => {}
                ControlToNodeFrame::JobStep {
                    request_id,
                    operation: JobNodeOperation::ReleaseArtifacts,
                    ..
                } => {
                    artifacts = true;
                    replies
                        .send(NodeToControlFrame::JobStepResult {
                            request_id,
                            result: Ok(vec![]),
                        })
                        .unwrap();
                }
                ControlToNodeFrame::ReleaseCapsule {
                    request_id,
                    capsule_id,
                    ..
                } => {
                    assert!(artifacts);
                    replies
                        .send(NodeToControlFrame::ReleaseResult {
                            request_id,
                            capsule_id,
                            ok: true,
                            locally_unpinned_generations: vec![],
                            elapsed_us: 1,
                            error: None,
                        })
                        .unwrap();
                    return;
                }
                _ => panic!("fenced attempt requested an operation other than cleanup"),
            }
        }
        panic!("control closed before cleanup finished")
    });
    tokio::time::timeout(
        Duration::from_secs(5),
        ctl.drive_job(db.job(&job.job_id).unwrap()),
    )
    .await
    .unwrap();
    responders.await.unwrap();
    let finished = db.job(&job.job_id).unwrap();
    assert_eq!(finished.status, JobRunStatus::Failed);
    assert_eq!(finished.execution.interrupted_on_node, Some(node));
    let retry = ctl.retry_lost_job(ns, job.job_id, None).await.unwrap();
    assert_eq!(retry.status, JobRunStatus::Submitted);
    assert_eq!(retry.budget_pool_id, job.budget_pool_id);
}
