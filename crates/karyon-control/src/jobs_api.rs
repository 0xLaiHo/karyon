use crate::ControlError;
pub use crate::job_store::JobExecution;
use crate::reconciler::{CandidateVerification, WinnerArchive};
use karyon_schema::{
    AgentJobSpec, ApprovalEvent, ApprovalRequest, BudgetPoolId, CapsuleId, Epoch, Namespace,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum JobRunStatus {
    Submitted,
    BaselinePinned,
    CandidatesRunning,
    Verifying,
    Archiving,
    Pending,
    Running,
    Completed,
    Failed,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SubmitJobRequest {
    #[serde(default)]
    pub name: Option<String>,
    pub spec: AgentJobSpec,
    #[serde(default = "default_candidates")]
    pub candidate_count: usize,
    #[serde(default = "default_job_budget")]
    pub shared_budget_micro_usd: u64,
    #[serde(default)]
    pub parent_capsule_id: Option<CapsuleId>,
    #[serde(default)]
    pub baseline_workspace_dir: Option<String>,
}

fn default_candidates() -> usize {
    2
}

fn default_job_budget() -> u64 {
    5_000_000
}

impl SubmitJobRequest {
    pub fn canonical_digest(&self) -> String {
        let raw = serde_json::to_vec(self).unwrap_or_default();
        let mut h = Sha256::new();
        h.update(b"karyon-job-submit-v1\0");
        h.update(&raw);
        hex::encode(h.finalize())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct JobEvent {
    pub seq: u64,
    pub job_id: String,
    pub kind: String,
    pub detail: serde_json::Value,
    pub timestamp_ms: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct JobRunRecord {
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub execution: JobExecution,
    pub job_id: String,
    pub namespace: Namespace,
    pub name: Option<String>,
    pub status: JobRunStatus,
    pub budget_pool_id: BudgetPoolId,
    pub spec: AgentJobSpec,
    pub candidate_count: usize,
    pub candidate_capsule_ids: Vec<CapsuleId>,
    pub verifications: Vec<CandidateVerification>,
    pub winning_candidate_index: Option<usize>,
    pub winner_archive: Option<WinnerArchive>,
    pub winner_files: HashMap<String, String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct JobArchiveResponse {
    pub job_id: String,
    pub winning_candidate_index: usize,
    pub workspace_digest: String,
    pub diff: crate::reconciler::WorkspaceDiff,
    pub files: HashMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ParkedJobApproval {
    pub request: ApprovalRequest,
    pub job_id: Option<String>,
    pub epoch: Epoch,
}

/// Control-plane coordinator for idempotent `AgentJob` submissions, job SSE event logs,
/// post-cleanup winner archives, and parked `ApprovalRequest` lifecycle.
pub struct ControlWorkloadStore {
    engine: std::sync::Arc<crate::StateEngine>,
}

impl ControlWorkloadStore {
    pub fn new(engine: std::sync::Arc<crate::StateEngine>) -> Self {
        Self { engine }
    }

    pub fn get_job(&self, id: &str, ns: &Namespace) -> Result<JobRunRecord, ControlError> {
        let job = self.engine.job(id)?;
        if &job.namespace != ns {
            return Err(ControlError::Forbidden(
                "AgentJob belongs to another Namespace".into(),
            ));
        }
        Ok(job)
    }

    pub fn list_jobs(&self, ns: &Namespace) -> Result<Vec<JobRunRecord>, ControlError> {
        self.engine.jobs(Some(ns), false)
    }

    pub fn read_job_events(&self, id: &str, after: u64) -> Result<Vec<JobEvent>, ControlError> {
        self.engine.job_events(id, after)
    }

    pub fn read_approval_events(
        &self,
        ns: &Namespace,
        after_seq: u64,
    ) -> Result<Vec<ApprovalEvent>, ControlError> {
        self.engine.read_approval_events(ns, after_seq)
    }

    pub fn get_job_archive(
        &self,
        job_id: &str,
        caller_ns: &Namespace,
    ) -> Result<JobArchiveResponse, ControlError> {
        let job = self.get_job(job_id, caller_ns)?;
        let archive = job.winner_archive.ok_or_else(|| {
            ControlError::NotFound(format!("no winner archive for job '{job_id}'"))
        })?;
        Ok(JobArchiveResponse {
            job_id: job.job_id,
            winning_candidate_index: archive.winning_candidate_index,
            workspace_digest: archive.workspace_digest,
            diff: archive.diff,
            files: job.winner_files,
        })
    }

    pub fn list_approvals(
        &self,
        caller_ns: &Namespace,
        job_id: Option<&str>,
    ) -> Result<Vec<ParkedJobApproval>, ControlError> {
        self.engine.list_parked_approvals(caller_ns, job_id)
    }

    pub fn get_approval(
        &self,
        approval_id: &str,
        caller_ns: &Namespace,
    ) -> Result<ParkedJobApproval, ControlError> {
        self.engine.get_parked_approval(approval_id, caller_ns)
    }
}
