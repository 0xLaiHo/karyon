use karyon_broker::CapsuleTokenSigner;
use karyon_control::job_store::{JobMutation, JobSubmission};
use karyon_control::reconciler::service_ledger::{BindingKey, ServiceCommand, ServiceKey};
use karyon_control::{
    ControlCommand, ControlService, JobRunRecord, JobRunStatus, StateEngine, build_http_router,
};
use karyon_schema::{
    AgentServiceSpec, BudgetPoolId, CapsuleId, CapsuleSpec, Epoch, ManualTestClock, Namespace,
    NodeId, WorkloadId,
};
use serde_json::json;
use std::{error::Error, sync::Arc};

type TestResult = Result<(), Box<dyn Error>>;

#[tokio::test]
async fn surviving_disk_fences_only_exact_workloads_including_unbound_acquires() -> TestResult {
    use karyon_schema::{CapsuleDiskRecovery, CapsuleLifecycle};
    use sha2::{Digest, Sha256};
    let dir = tempfile::tempdir()?;
    let db = Arc::new(StateEngine::open(
        &dir.path().join("state"),
        Arc::new(ManualTestClock::new(1_000)),
    )?);
    let ctl = ControlService::new(db.clone(), CapsuleTokenSigner::generate());
    let node = NodeId::new("worker");
    let ns = Namespace::default();
    let disk = "disk_v1_original";
    db.apply(ControlCommand::RegisterNode {
        node_id: node.clone(),
        instance_id: disk.into(),
    })?;
    db.apply(ControlCommand::RenewNodeLease {
        node_id: node.clone(),
        epoch: Epoch(1),
        sample: Default::default(),
    })?;
    let input = serde_json::from_value(
        json!({"spec":{"verifyCommand":["true"]},"baselineFiles":{"seed":"base"}}),
    )?;
    let job = ctl.submit_job(ns.clone(), None, input).await?;
    let acquire = |id: &str, key: String, pool: &BudgetPoolId| -> TestResult {
        db.apply(ControlCommand::BeginAcquireCapsule {
            idempotency_key: Some(key),
            params_digest: Some("digest".into()),
            capsule_id: CapsuleId::new(id),
            namespace: ns.clone(),
            node_id: node.clone(),
            budget_pool_id: pool.clone(),
            epoch: Epoch(1),
        })?;
        db.apply(ControlCommand::CompleteAcquireCapsule {
            capsule_id: CapsuleId::new(id),
            family_baseline_id: "base".into(),
            initial_generation_id: format!("gen-{id}"),
        })?;
        Ok(())
    };
    let frozen = |id: &str, pool: &BudgetPoolId| ControlCommand::ResolveFrozenWorkloads {
        node_id: node.clone(),
        recovery: CapsuleDiskRecovery {
            capsule_id: CapsuleId::new(id),
            capsule_epoch: Epoch(1),
            lease_epoch: Epoch(1),
            namespace: ns.clone(),
            disk_id: disk.into(),
            budget_pool_id: pool.clone(),
            generation_id: format!("gen-{id}"),
        },
    };
    acquire("foreign", "user-intent".into(), &job.budget_pool_id)?;
    acquire("seed", format!("{}:seed", job.job_id), &job.budget_pool_id)?;
    db.apply(frozen("foreign", &job.budget_pool_id))?;
    assert_eq!(db.job(&job.job_id)?.status, JobRunStatus::Submitted);
    db.apply(frozen("seed", &job.budget_pool_id))?;
    let interrupted = db.job(&job.job_id)?;
    assert_eq!(interrupted.status, JobRunStatus::Archiving);
    assert_eq!(
        interrupted.execution.parent_capsule_id,
        Some(CapsuleId::new("seed"))
    );
    assert_eq!(
        interrupted.execution.interrupted_on_node,
        Some(node.clone())
    );
    assert!(interrupted.execution.lost_node_id.is_none());
    db.apply(frozen("seed", &job.budget_pool_id))?;
    assert_eq!(db.job(&job.job_id)?.revision, interrupted.revision);
    let binding_key = BindingKey {
        owner: ServiceKey {
            namespace: ns.clone(),
            service: WorkloadId::new("pager"),
        },
        dedup: "incident".into(),
    };
    let apply = |op| db.apply(ControlCommand::Service(Box::new(op)));
    apply(ServiceCommand::Create {
        spec: Box::new(AgentServiceSpec {
            workload_id: binding_key.owner.service.clone(),
            namespace: ns.clone(),
            template: CapsuleSpec::minimal_for_test("fixture"),
            dedup_key_expression: "payload.alert".into(),
        }),
        pool: job.budget_pool_id.clone(),
        max_cost: 1_000,
        idle_ttl_ms: 5_000,
        webhook_key: "key".into(),
    })?;
    apply(ServiceCommand::Ingest {
        key: binding_key.clone(),
        event_id: "one".into(),
        payload: json!({"alert":"incident"}),
    })?;
    let key = format!(
        "service/{}",
        hex::encode(Sha256::digest(serde_json::to_vec(&(
            &binding_key,
            Epoch(1)
        ))?))
    );
    acquire("unbound-service", key, &job.budget_pool_id)?;
    db.apply(frozen("unbound-service", &job.budget_pool_id))?;
    let view = db.service_view(&binding_key.owner)?;
    assert_eq!(
        (
            view.bindings[0].epoch,
            view.bindings[0].ack_seq,
            view.bindings[0].received_seq
        ),
        (Epoch(2), 0, 1)
    );
    assert_eq!(
        db.get_capsule(&CapsuleId::new("unbound-service"))?
            .unwrap()
            .lifecycle,
        CapsuleLifecycle::Released
    );
    assert_eq!(
        db.get_capsule(&CapsuleId::new("foreign"))?
            .unwrap()
            .lifecycle,
        CapsuleLifecycle::Ready
    );
    // An older parent-based submission can be interrupted before parentBound is committed.
    let parent_job = ctl
        .submit_job(
            ns.clone(),
            None,
            serde_json::from_value(json!({
                "parentCapsuleId":"foreign","spec":{"verifyCommand":["true"]}
            }))?,
        )
        .await?;
    let legacy = rusqlite::Connection::open(dir.path().join("state"))?;
    legacy.execute(
        "UPDATE job_runs SET record=json_set(record,'$.execution.submission',
        json_object('request',json_extract(record,'$.execution.submission'))) WHERE id=?",
        [&parent_job.job_id],
    )?;
    db.apply(frozen("foreign", &parent_job.budget_pool_id))?;
    let attempt = db.job(&parent_job.job_id)?;
    assert_eq!(
        attempt.execution.parent_capsule_id,
        Some(CapsuleId::new("foreign"))
    );
    assert_eq!(attempt.status, JobRunStatus::Archiving);
    assert_eq!(
        attempt
            .execution
            .submission
            .unwrap()
            .request
            .parent_capsule_id,
        Some(CapsuleId::new("foreign"))
    );
    Ok(())
}

fn register(db: &StateEngine, node: &NodeId) -> TestResult {
    db.apply(ControlCommand::RegisterNode {
        node_id: node.clone(),
        instance_id: node.0.clone(),
    })?;
    Ok(())
}

fn attach(
    db: &StateEngine,
    node: &NodeId,
    pool: &BudgetPoolId,
    capsule: &CapsuleId,
    epoch: u64,
) -> TestResult {
    db.apply(ControlCommand::RegisterCapsule {
        capsule_id: capsule.clone(),
        namespace: Namespace::default(),
        node_id: node.clone(),
        budget_pool_id: pool.clone(),
        family_baseline_id: "base".into(),
        initial_generation_id: "head".into(),
        epoch: Epoch(epoch),
    })?;
    Ok(())
}

fn loss(node: &NodeId) -> ControlCommand {
    ControlCommand::DeclareNodeDiskLost {
        node_id: node.clone(),
        expected_epoch: Epoch(1),
        reason: "storage device physically removed".into(),
    }
}

#[tokio::test]
async fn lost_job_attempt_is_durable_and_explicit_retry_reuses_inputs_and_budget() -> TestResult {
    let dir = tempfile::tempdir()?;
    let clock = Arc::new(ManualTestClock::new(1000));
    let db = Arc::new(StateEngine::open(&dir.path().join("state"), clock.clone())?);
    let control = ControlService::new(db.clone(), CapsuleTokenSigner::generate());
    let ns = Namespace::default();
    let node = NodeId::new("lost-worker");
    register(&db, &node)?;
    let submission: JobSubmission = serde_json::from_value(json!({
        "spec":{"verifyCommand":["true"]},"baselineFiles":{"main.rs":"fn main() {}"}
    }))?;
    let mut job = control
        .submit_job(ns.clone(), None, submission.clone())
        .await?;
    let pool_before = db.get_budget_pool_state(&job.budget_pool_id)?;
    job.execution.node_id = Some(node.clone());
    job.status = JobRunStatus::CandidatesRunning;
    db.apply(ControlCommand::Job {
        mutation: Box::new(JobMutation::Advance {
            record: Box::new(job.clone()),
            event: "candidatesRunning".into(),
            detail: json!({}),
        }),
    })?;
    clock.set_ms(1_000_000);
    assert_eq!(db.job(&job.job_id)?.status, JobRunStatus::CandidatesRunning);
    assert!(
        control
            .retry_lost_job(ns.clone(), job.job_id.clone(), None)
            .await
            .is_err()
    );
    db.apply(loss(&node))?;
    let restored = Arc::new(StateEngine::open(&dir.path().join("restored"), clock)?);
    restored.install_zstd_snapshot(&db.export_zstd_snapshot()?)?;
    let service = ControlService::new(restored.clone(), CapsuleTokenSigner::generate());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let base = format!("http://{}", listener.local_addr()?);
    let router = build_http_router(service.clone());
    let server = tokio::spawn(async move { axum::serve(listener, router).await });
    let http = reqwest::Client::new();
    let url = format!("{base}/v1/jobs/{}", job.job_id);
    let lost: JobRunRecord = http
        .get(&url)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(lost.status, JobRunStatus::Failed);
    assert_eq!(lost.execution.lost_node_id, Some(node));
    assert!(
        service
            .retry_lost_job(Namespace::new("other"), job.job_id.clone(), None)
            .await
            .is_err()
    );
    let retry_url = format!("{url}/retry");
    let (reply1, reply2) = tokio::join!(http.post(&retry_url).send(), http.post(&retry_url).send());
    let first: JobRunRecord = reply1?.error_for_status()?.json().await?;
    let second: JobRunRecord = reply2?.error_for_status()?.json().await?;
    assert_eq!(first.job_id, second.job_id);
    assert_eq!(
        first.execution.retry_of.as_deref(),
        Some(job.job_id.as_str())
    );
    assert_eq!(first.execution.submission.as_deref(), Some(&submission));
    assert_eq!(first.budget_pool_id, job.budget_pool_id);
    assert_eq!(
        restored.get_budget_pool_state(&first.budget_pool_id)?,
        pool_before
    );
    assert_eq!(
        restored.job(&job.job_id)?.execution.retried_by,
        Some(first.job_id)
    );
    server.abort();
    Ok(())
}

#[test]
fn service_resumes_after_committed_cursor_and_rejects_lost_epoch() -> TestResult {
    let dir = tempfile::tempdir()?;
    let clock = Arc::new(ManualTestClock::new(1000));
    let db = StateEngine::open(&dir.path().join("state"), clock.clone())?;
    let old_node = NodeId::new("lost-worker");
    let new_node = NodeId::new("replacement");
    let pool = BudgetPoolId::new("service-pool");
    let key = BindingKey {
        owner: ServiceKey {
            namespace: Namespace::default(),
            service: WorkloadId::new("pager"),
        },
        dedup: "incident".into(),
    };
    let apply = |operation| db.apply(ControlCommand::Service(Box::new(operation)));
    apply(ServiceCommand::Create {
        spec: Box::new(AgentServiceSpec {
            workload_id: key.owner.service.clone(),
            namespace: key.owner.namespace.clone(),
            template: CapsuleSpec::minimal_for_test("fixture"),
            dedup_key_expression: "payload.alert".into(),
        }),
        pool: pool.clone(),
        max_cost: 10_000,
        idle_ttl_ms: 30_000_000,
        webhook_key: "key".into(),
    })?;
    register(&db, &old_node)?;
    for event in ["one", "two"] {
        apply(ServiceCommand::Ingest {
            key: key.clone(),
            event_id: event.into(),
            payload: json!({"alert":"incident"}),
        })?;
    }
    let bind = |id: &str, node: &NodeId, epoch| -> TestResult {
        let capsule = CapsuleId::new(id);
        attach(&db, node, &pool, &capsule, epoch)?;
        apply(ServiceCommand::Bind {
            key: key.clone(),
            epoch: Epoch(epoch),
            capsule,
            node: node.clone(),
        })?;
        Ok(())
    };
    let ack = |epoch, previous, through| ServiceCommand::Ack {
        key: key.clone(),
        epoch: Epoch(epoch),
        previous,
        through,
    };
    bind("old-cap", &old_node, 1)?;
    apply(ack(1, 0, 1))?;
    clock.set_ms(1_000_000);
    db.apply(loss(&old_node))?;
    let view = db.service_view(&key.owner)?;
    let binding = &view.bindings[0];
    assert_eq!(
        (binding.ack_seq, binding.received_seq, binding.epoch),
        (1, 2, Epoch(2))
    );
    assert!(binding.active && binding.node_id.is_none());
    assert_eq!(view.budget_pool_id, pool);
    assert!(apply(ack(1, 1, 2)).is_err());
    register(&db, &new_node)?;
    bind("new-cap", &new_node, 2)?;
    apply(ack(2, 1, 2))?;
    assert_eq!(db.service_view(&key.owner)?.bindings[0].ack_seq, 2);
    Ok(())
}
