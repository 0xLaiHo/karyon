use crate::{
    CandidateVerification, CommandOutput, ControlCommand, ControlError, ControlService,
    JobRunRecord, JobRunStatus, WinnerArchive,
    job_store::{CandidateTurn, JobExecution, JobMutation, JobSubmission},
    reconciler::job::{VERIFIER_SCORE_FILE, VerifiedWorkspace},
};
use futures::future::join_all;
use karyon_schema::{
    BudgetPoolId, CapsuleId, CapsuleSpec, ForkKey, ForkManyRequestParams, JobNodeOperation,
    Namespace,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
#[cfg(test)]
#[path = "job_fence_cleanup_test.rs"]
mod fence_cleanup_test;
use std::{
    collections::HashSet,
    path::{Component, Path},
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

fn validate_candidate_turn(index: usize, turn: &CandidateTurn) -> Result<(), ControlError> {
    let invalid =
        |field: &str| ControlError::BadRequest(format!("invalid candidateTurns[{index}].{field}"));
    if let Some(label) = &turn.label
        && (label.trim().is_empty()
            || label.trim().chars().count() > 128
            || label.chars().any(char::is_control))
    {
        return Err(invalid("label"));
    }
    // Custom manifests are resolved on the Node. Only accept a single driver name here.
    if let Some(driver) = &turn.driver
        && (driver.is_empty()
            || driver.len() > 255
            || driver == "."
            || driver.contains("..")
            || !driver
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')))
    {
        return Err(invalid("driver"));
    }
    if let Some(model) = &turn.model
        && (model.trim().is_empty()
            || model.chars().count() > 256
            || model.contains(['\0', '\n', '\r']))
    {
        return Err(invalid("model"));
    }
    if let Some(args) = &turn.args
        && (args.len() > 64
            || args
                .iter()
                .any(|arg| arg.len() > 4096 || arg.contains('\0')))
    {
        return Err(invalid("args"));
    }
    Ok(())
}

fn beats_current_winner(cand: &CandidateVerification, current: &CandidateVerification) -> bool {
    // Finite scores sort above unscored passes, even when the score is negative.
    cand.score > current.score
        || (cand.score == current.score && cand.candidate_index < current.candidate_index)
}

fn validate_rel_path(path: &str) -> Result<(), ControlError> {
    if path.is_empty()
        || path.contains(['\\', '\0'])
        || Path::new(path)
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        Err(ControlError::BadRequest(
            "expected a workspace-relative file path".into(),
        ))
    } else {
        Ok(())
    }
}

impl ControlService {
    pub(crate) async fn resolve_frozen_workloads(
        &self,
        node: &karyon_schema::NodeId,
        recovery: &karyon_schema::CapsuleDiskRecovery,
    ) -> Result<String, ControlError> {
        self.propose(ControlCommand::ResolveFrozenWorkloads {
            node_id: node.clone(),
            recovery: recovery.clone(),
        })
        .await?;
        self.authorize_disk_recovery(node, recovery).await
    }
    pub async fn retry_lost_job(
        &self,
        namespace: Namespace,
        original: String,
        replacement_parent: Option<CapsuleId>,
    ) -> Result<JobRunRecord, ControlError> {
        let out = self
            .propose(ControlCommand::Job {
                mutation: Box::new(JobMutation::Retry {
                    original,
                    namespace,
                    new_id: format!("job_{}", uuid::Uuid::new_v4().simple()),
                    replacement_parent,
                }),
            })
            .await?;
        let CommandOutput::JobApplied { job_id } = out else {
            return Err(ControlError::InvalidState(
                "unexpected Job retry reply".into(),
            ));
        };
        self.engine().job(&job_id)
    }

    pub async fn expire_jobs_on_node(
        &self,
        node: &karyon_schema::NodeId,
    ) -> Result<(), ControlError> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(35);
        loop {
            let jobs: Vec<_> = self
                .engine()
                .jobs(None, true)?
                .into_iter()
                .filter(|job| job.execution.node_id.as_ref() == Some(node))
                .collect();
            if jobs.is_empty() {
                return Ok(());
            }
            for mut job in jobs {
                if job.execution.failure.is_none() {
                    job.execution.failure = Some("Node drain grace period expired".into());
                    job.status = JobRunStatus::Archiving;
                    let result = self
                        .propose(ControlCommand::Job {
                            mutation: Box::new(JobMutation::Advance {
                                record: Box::new(job.clone()),
                                event: "jobCleanup".into(),
                                detail: json!({"node":node,"reason":"graceExpired"}),
                            }),
                        })
                        .await;
                    if matches!(result, Err(ControlError::Conflict(_))) {
                        continue;
                    }
                    result?;
                    // Interrupt work still running in the hosting cgroups. The Leader owns
                    // artifact cleanup and the terminal transition after every release receipt.
                    for id in job
                        .candidate_capsule_ids
                        .iter()
                        .chain(&job.execution.verifier_capsule_ids)
                    {
                        if self.engine().get_capsule(id)?.is_some_and(|r| {
                            r.lifecycle != karyon_schema::CapsuleLifecycle::Released
                        }) {
                            self.release_capsule(id, &job.namespace).await?;
                        }
                    }
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(ControlError::RpcTimeout(
                    "AgentJob cleanup after drain".into(),
                ));
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }

    pub async fn submit_job(
        &self,
        ns: Namespace,
        key: Option<String>,
        input: JobSubmission,
    ) -> Result<JobRunRecord, ControlError> {
        let req = &input.request;
        let protected =
            karyon_schema::validate_protected_test_paths(&req.spec.protected_test_paths)
                .map_err(|e| ControlError::BadRequest(e.to_string()))?;
        if protected
            .iter()
            .any(|path| Path::new(path).starts_with(VERIFIER_SCORE_FILE))
        {
            return Err(ControlError::BadRequest(format!(
                "{VERIFIER_SCORE_FILE} is reserved for verifier output"
            )));
        }
        if req.spec.verify_command.first().is_none_or(|s| s.is_empty())
            || !(1..=64).contains(&req.candidate_count)
            || (!input.candidate_turns.is_empty()
                && input.candidate_turns.len() != req.candidate_count)
        {
            return Err(ControlError::BadRequest("expected verifyCommand and 1..=64 candidates with a turn for each supplied candidate".into()));
        }
        if req.parent_capsule_id.is_some()
            && (!input.baseline_files.is_empty() || req.baseline_workspace_dir.is_some())
        {
            return Err(ControlError::BadRequest(
                "parentCapsuleId already supplies the baseline".into(),
            ));
        }
        for path in input.baseline_files.keys() {
            validate_rel_path(path)?
        }
        for (index, turn) in input.candidate_turns.iter().enumerate() {
            validate_candidate_turn(index, turn)?;
        }
        if let Some(template) = &input.template {
            karyon_schema::validate_capsule_spec(template)
                .map_err(|e| ControlError::BadRequest(e.to_string()))?;
        }
        let digest = hex::encode(Sha256::digest(serde_json::to_vec(&input)?));
        let id = format!("job_{}", uuid::Uuid::new_v4().simple());
        let pool = if let Some(parent) = &req.parent_capsule_id {
            self.verify_capsule_namespace(parent, &ns)?.budget_pool_id
        } else {
            BudgetPoolId::new(format!("pool_{id}"))
        };
        let budget = req.shared_budget_micro_usd;
        let record = JobRunRecord {
            job_id: id,
            revision: 0,
            namespace: ns,
            name: req.name.clone(),
            spec: req.spec.clone(),
            status: JobRunStatus::Submitted,
            budget_pool_id: pool,
            candidate_count: req.candidate_count,
            candidate_capsule_ids: vec![],
            verifications: vec![],
            winning_candidate_index: None,
            winner_archive: None,
            winner_files: Default::default(),
            created_at_ms: 0,
            updated_at_ms: 0,
            execution: JobExecution {
                submission: Some(Box::new(input)),
                ..Default::default()
            },
        };
        let out = self
            .propose(ControlCommand::Job {
                mutation: Box::new(JobMutation::Submit {
                    record: Box::new(record),
                    idempotency_key: key,
                    digest,
                    budget,
                }),
            })
            .await?;
        let CommandOutput::JobApplied { job_id } = out else {
            return Err(ControlError::InvalidState(
                "unexpected Job submit reply".into(),
            ));
        };
        self.engine().job(&job_id)
    }

    pub fn start_job_controller(self: &Arc<Self>) {
        if !self.has_workload_raft() || self.job_controller_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut running = HashSet::new();
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                while let Some(Ok(id)) = tasks.try_join_next() {
                    running.remove(&id);
                }
                let Some(service) = weak.upgrade() else { break };
                if service.is_workload_leader()
                    && let Ok(jobs) = service.engine().jobs(None, true)
                {
                    for job in jobs {
                        if running.insert(job.job_id.clone()) {
                            let s = service.clone();
                            tasks.spawn(async move {
                                let id = job.job_id.clone();
                                s.drive_job(job).await;
                                id
                            });
                        }
                    }
                }
                drop(service);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
    }

    async fn seed_job_file(
        &self,
        job: &JobRunRecord,
        parent: &CapsuleId,
        path: &str,
        data: &[u8],
    ) -> Result<(), ControlError> {
        let total = data.len() as u64;
        for (i, chunk) in data
            .chunks(32 * 1024)
            .chain(data.is_empty().then_some(&[][..]))
            .enumerate()
        {
            self.job_step(
                &job.job_id,
                parent,
                JobNodeOperation::SeedFile {
                    path: path.to_owned(),
                    offset: (i * 32 * 1024) as u64,
                    total,
                    data: chunk.to_vec(),
                },
            )
            .await?;
        }
        Ok(())
    }

    async fn read_job_artifact(
        &self,
        job: &JobRunRecord,
        cid: &CapsuleId,
        index: usize,
        report: bool,
    ) -> Result<Vec<u8>, ControlError> {
        let mut bytes = Vec::new();
        loop {
            let chunk = self
                .job_step(
                    &job.job_id,
                    cid,
                    JobNodeOperation::ReadArtifact {
                        report,
                        index,
                        offset: bytes.len() as u64,
                    },
                )
                .await?;
            if chunk.is_empty() {
                return Ok(bytes);
            }
            bytes.extend(chunk);
            if bytes.len() > crate::MAX_SNAPSHOT_UPLOAD_BYTES {
                return Err(ControlError::BadRequest(
                    "AgentJob artifact exceeds CAS upload limit".into(),
                ));
            }
        }
    }

    async fn save_job(
        &self,
        record: JobRunRecord,
        event: &str,
        detail: Value,
    ) -> Result<(), ControlError> {
        if !self.is_workload_leader() {
            return Err(ControlError::Conflict(
                "job controller lost leadership".into(),
            ));
        }
        self.propose(ControlCommand::Job {
            mutation: Box::new(JobMutation::Advance {
                record: Box::new(record),
                event: event.into(),
                detail,
            }),
        })
        .await?;
        Ok(())
    }

    async fn drive_job(&self, mut job: JobRunRecord) {
        loop {
            if !self.is_workload_leader() {
                return;
            }
            let id = job.job_id.clone();
            let outcome = self.step_job(&mut job).await;
            match outcome {
                Ok((event, detail)) => {
                    let terminal =
                        matches!(job.status, JobRunStatus::Completed | JobRunStatus::Failed);
                    if self.save_job(job, event, detail).await.is_err() || terminal {
                        return;
                    }
                }
                Err(e) => {
                    if matches!(
                        e,
                        ControlError::NodeUnavailable(_)
                            | ControlError::Transport(_)
                            | ControlError::RpcTimeout(_)
                            | ControlError::Conflict(_)
                    ) || job.execution.failure.is_some()
                    {
                        return;
                    }
                    job.execution.failure = Some(e.to_string());
                    job.status = JobRunStatus::Archiving;
                    if self
                        .save_job(job, "jobCleanup", json!({"error":e.to_string()}))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
            let Ok(next) = self.engine().job(&id) else {
                return;
            };
            job = next;
        }
    }

    async fn step_job(
        &self,
        job: &mut JobRunRecord,
    ) -> Result<(&'static str, Value), ControlError> {
        let input = job
            .execution
            .submission
            .as_ref()
            .ok_or_else(|| ControlError::InvalidState("missing job input".into()))?;
        if job.execution.parent_capsule_id.is_none() && job.execution.failure.is_none() {
            let parent = if let Some(cid) = &input.request.parent_capsule_id {
                self.verify_capsule_namespace(cid, &job.namespace)?
            } else {
                let mut spec = input
                    .template
                    .clone()
                    .unwrap_or_else(|| CapsuleSpec::minimal_for_test("alpine:latest"));
                spec.namespace = job.namespace.clone();
                spec.budget_pool_id = Some(job.budget_pool_id.clone());
                self.acquire_capsule_with_key(Some(format!("{}:seed", job.job_id)), spec)
                    .await?
                    .record
            };
            job.execution.node_id = Some(parent.node_id);
            job.execution.parent_capsule_id = Some(parent.capsule_id.clone());
            return Ok(("parentBound", json!({"capsuleId":parent.capsule_id})));
        }
        let parent = job.execution.parent_capsule_id.clone();
        if job.execution.failure.is_some()
            || (job.status == JobRunStatus::Archiving
                && (job.execution.snapshot_sha256.is_some()
                    || job.winning_candidate_index.is_none()))
        {
            if let Some(cid) = &parent {
                self.job_step(&job.job_id, cid, JobNodeOperation::ReleaseArtifacts)
                    .await?;
            }
            let mut owned = job.candidate_capsule_ids.clone();
            if owned.is_empty()
                && let Some(parent_id) = &parent
            {
                let params = ForkManyRequestParams {
                    parent_id: parent_id.clone(),
                    count: job.candidate_count as u32,
                    timeout_ms: 30_000,
                    label: Some(job.job_id.clone()),
                };
                if let Some(batch) = self.engine().query_fork_many(
                    &ForkKey::new(job.namespace.clone(), format!("{}:fork", job.job_id)),
                    &params.canonical_digest(),
                )? {
                    owned.extend(batch.children.into_iter().map(|child| child.child_id));
                }
            }

            for id in &job.execution.verifier_capsule_ids {
                if self
                    .engine()
                    .get_capsule(id)?
                    .is_some_and(|c| c.lifecycle != karyon_schema::CapsuleLifecycle::Released)
                {
                    owned.push(id.clone());
                }
            }
            if input.request.parent_capsule_id.is_none() {
                owned.extend(parent)
            }
            for cid in owned {
                self.release_capsule(&cid, &job.namespace).await?;
            }
            job.status = if job.execution.failure.is_none() && job.winning_candidate_index.is_some()
            {
                JobRunStatus::Completed
            } else {
                JobRunStatus::Failed
            };
            return Ok((
                if job.status == JobRunStatus::Completed {
                    "jobCompleted"
                } else {
                    "jobFailed"
                },
                json!({"reason":job.execution.failure,"winner":job.winning_candidate_index}),
            ));
        }
        let parent =
            parent.ok_or_else(|| ControlError::InvalidState("job has no bound parent".into()))?;
        match job.status {
            JobRunStatus::Submitted => {
                // Optional read-only imports are scoped to an operator-configured Namespace directory.
                if let Some(path) = &input.request.baseline_workspace_dir {
                    let root=std::env::var_os("KARYON_JOB_IMPORT_ROOT").ok_or_else(||ControlError::BadRequest("baselineWorkspaceDir requires a configured Namespace import root or use baselineFiles".into()))?;
                    validate_rel_path(&job.namespace.0)?;
                    let root = std::fs::canonicalize(Path::new(&root).join(&job.namespace.0))?;
                    let source = std::fs::canonicalize(root.join(path))?;
                    if !source.starts_with(&root) {
                        return Err(ControlError::Forbidden(
                            "baseline outside Namespace import root".into(),
                        ));
                    }
                    for (path, data) in import_files(&source)? {
                        self.seed_job_file(job, &parent, &path, data.as_slice())
                            .await?;
                    }
                }
                for (path, data) in &input.baseline_files {
                    self.seed_job_file(job, &parent, path, data.as_bytes())
                        .await?;
                }
                let bytes = self
                    .job_step(
                        &job.job_id,
                        &parent,
                        JobNodeOperation::PinBaseline {
                            protected_test_paths: job.spec.protected_test_paths.clone(),
                        },
                    )
                    .await?;
                let (digest, protected) = serde_json::from_slice(&bytes)?;
                job.execution.baseline_digest = Some(digest);
                job.execution.protected_digests = protected;
                job.status = JobRunStatus::BaselinePinned;
                Ok((
                    "baselinePinned",
                    json!({"digest":job.execution.baseline_digest,"protected":job.execution.protected_digests}),
                ))
            }
            JobRunStatus::BaselinePinned => {
                let fork = self
                    .fork_many_for_job(
                        ForkKey::new(job.namespace.clone(), format!("{}:fork", job.job_id)),
                        ForkManyRequestParams {
                            parent_id: parent,
                            count: job.candidate_count as u32,
                            timeout_ms: 30_000,
                            label: Some(job.job_id.clone()),
                        },
                        Some((&job.job_id, job.revision)),
                    )
                    .await?;
                job.candidate_capsule_ids = fork.children.into_iter().map(|c| c.child_id).collect();
                job.execution.verifier_capsule_ids = (0..job.candidate_count)
                    .map(|i| CapsuleId::new(format!("verifier_{}_{i}", job.job_id)))
                    .collect();
                job.status = JobRunStatus::CandidatesRunning;
                Ok((
                    "candidatesRunning",
                    json!({"candidates":job.candidate_capsule_ids}),
                ))
            }
            JobRunStatus::CandidatesRunning => {
                let results = join_all(job.candidate_capsule_ids.iter().enumerate().map(
                    |(index, cid)| {
                        let turn = input.candidate_turns.get(index);
                        self.job_step(
                            &job.job_id,
                            cid,
                            JobNodeOperation::RunCandidateTurn {
                                index,
                                prompt: turn.map(|t| t.prompt.clone()).unwrap_or_else(|| {
                                    input.request.name.clone().unwrap_or_else(|| {
                                        "Complete the job and pass its verification".into()
                                    })
                                }),
                                driver: turn.and_then(|t| t.driver.clone()),
                                model: turn.and_then(|t| t.model.clone()),
                                args: turn.and_then(|t| t.args.clone()),
                            },
                        )
                    },
                ))
                .await;
                for (index, result) in results.into_iter().enumerate() {
                    match result {
                        Ok(_) => (),
                        Err(ControlError::NodeExecutionFailed(reason)) => {
                            job.execution.candidate_errors.insert(index, reason);
                        }
                        Err(error) => return Err(error),
                    }
                }
                job.status = JobRunStatus::Verifying;
                Ok((
                    "verifying",
                    json!({"verifiers":job.execution.verifier_capsule_ids}),
                ))
            }
            JobRunStatus::Verifying => {
                let index = job.verifications.len();
                if index == job.candidate_count {
                    job.status = JobRunStatus::Archiving;
                    return Ok(("archiving", json!({"winner":job.winning_candidate_index})));
                }
                let cid = &job.candidate_capsule_ids[index];
                let verifier = &job.execution.verifier_capsule_ids[index];
                let out = self
                    .propose(ControlCommand::Job {
                        mutation: Box::new(JobMutation::BeginVerifier {
                            job_id: job.job_id.clone(),
                            revision: job.revision,
                            index,
                        }),
                    })
                    .await?;
                let CommandOutput::AcquireStarted { record, .. } = out else {
                    return Err(ControlError::InvalidState(
                        "unexpected Verifier acquire response".into(),
                    ));
                };
                if record.lifecycle == karyon_schema::CapsuleLifecycle::Acquiring {
                    let bytes = self
                        .job_step(
                            &job.job_id,
                            cid,
                            JobNodeOperation::PrepareVerifier {
                                verifier_id: verifier.clone(),
                            },
                        )
                        .await?;
                    let (family_baseline_id, initial_generation_id) =
                        serde_json::from_slice(&bytes)?;
                    self.propose(ControlCommand::CompleteAcquireCapsule {
                        capsule_id: verifier.clone(),
                        family_baseline_id,
                        initial_generation_id,
                    })
                    .await?;
                }
                self.job_step(
                    &job.job_id,
                    cid,
                    JobNodeOperation::RunIsolatedVerification {
                        candidate_index: index,
                        verifier_id: job.execution.verifier_capsule_ids[index].clone(),
                        spec: job.spec.clone(),
                        baseline_digest: job.execution.baseline_digest.clone().ok_or_else(
                            || ControlError::InvalidState("missing baseline digest".into()),
                        )?,
                    },
                )
                .await?;
                let bytes = self.read_job_artifact(job, cid, index, true).await?;
                let VerifiedWorkspace {
                    mut verification,
                    diff,
                } = serde_json::from_slice(&bytes)?;
                if verification.candidate_index != index
                    || verification.candidate_capsule_id != *cid
                    || verification.verifier_capsule_id != *verifier
                {
                    return Err(ControlError::InvalidState(
                        "mismatched candidate report".into(),
                    ));
                }
                verification.label = input
                    .candidate_turns
                    .get(index)
                    .and_then(|t| t.label.clone());
                verification.spent_micro_usd =
                    self.engine().capsule_spent_micro_usd(&job.namespace, cid)?;
                verification.passed &=
                    verification.exit_code == 0 && verification.tamper_attempts.is_empty();
                if let Some(error) = job.execution.candidate_errors.get(&index) {
                    verification.passed = false;
                    verification.stderr =
                        format!("candidate Driver: {error}\n{}", verification.stderr);
                }
                self.release_capsule(verifier, &job.namespace).await?;
                if verification.passed
                    && job.winning_candidate_index.is_none_or(|winner| {
                        beats_current_winner(&verification, &job.verifications[winner])
                    })
                {
                    job.winning_candidate_index = Some(index);
                    job.winner_archive = Some(WinnerArchive {
                        job_id: job.job_id.clone(),
                        winning_candidate_index: index,
                        snapshot_dir: Default::default(),
                        manifest_path: Default::default(),
                        diff_path: Default::default(),
                        workspace_digest: String::new(),
                        diff,
                    });
                }
                let detail = json!({
                    "candidateIndex": index,
                    "passed": verification.passed,
                    "tamperAttempts": verification.tamper_attempts,
                    "label": verification.label,
                    "score": verification.score,
                    "spentMicroUsd": verification.spent_micro_usd,
                });
                job.verifications.push(verification);
                Ok(("candidateVerified", detail))
            }
            JobRunStatus::Archiving => {
                let index = job
                    .winning_candidate_index
                    .ok_or_else(|| ControlError::InvalidState("missing winner".into()))?;
                let bytes = self.read_job_artifact(job, &parent, index, false).await?;
                let archive = job
                    .winner_archive
                    .as_mut()
                    .ok_or_else(|| ControlError::InvalidState("missing winner manifest".into()))?;
                let snap = self
                    .put_workload_blob(bytes, Some(format!("winner_{}", job.job_id)))
                    .await?;
                let diff = self
                    .put_workload_blob(serde_json::to_vec(&archive.diff)?, None)
                    .await?;
                archive.workspace_digest = format!("sha256:{}", snap.sha256);
                archive.snapshot_dir = format!("cas/{}", snap.sha256).into();
                archive.diff_path = format!("cas/{}", diff.sha256).into();
                let manifest = serde_json::json!({"jobId":job.job_id,"winningCandidateIndex":index,
                    "snapshotSha256":snap.sha256,"diffSha256":diff.sha256});
                let stored = self
                    .put_workload_blob(serde_json::to_vec(&manifest)?, None)
                    .await?;
                archive.manifest_path = format!("cas/{}", stored.sha256).into();
                job.execution.snapshot_sha256 = Some(snap.sha256);
                job.execution.diff_sha256 = Some(diff.sha256);
                Ok((
                    "winnerArchived",
                    json!({"snapshot":job.execution.snapshot_sha256,"diff":job.execution.diff_sha256,"replicas":snap.replicas}),
                ))
            }
            _ => Err(ControlError::InvalidState(
                "unsupported AgentJob phase".into(),
            )),
        }
    }
}

fn import_files(root: &Path) -> Result<Vec<(String, Vec<u8>)>, ControlError> {
    let mut pending = vec![root.to_owned()];
    let mut files = Vec::new();
    while let Some(dir) = pending.pop() {
        for item in std::fs::read_dir(dir)? {
            let entry = item?;
            let ty = entry.file_type()?;
            let path = entry.path();
            if ty.is_dir() {
                pending.push(path)
            } else if ty.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .map_err(|e| ControlError::BadRequest(e.to_string()))?;
                files.push((
                    rel.to_string_lossy().replace('\\', "/"),
                    std::fs::read(&path)?,
                ))
            } else {
                return Err(ControlError::BadRequest(
                    "local baseline import requires regular files".into(),
                ));
            }
        }
    }
    Ok(files)
}
