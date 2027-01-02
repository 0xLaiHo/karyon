//! The job projection and event log are updated by the same Raft state-machine transaction.
#[path = "job_fence.rs"]
mod fence;
use crate::{
    CommandOutput, ControlError, JobEvent, JobRunRecord, JobRunStatus, StateEngine,
    SubmitJobRequest,
};
pub(crate) use fence::{frozen_job_ids, interrupt_frozen_jobs};
use karyon_schema::{BudgetPoolSpec, CapsuleId, CapsuleSpec, Namespace, NodeId, PricingCatalog};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CandidateTurn {
    pub prompt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JobSubmission {
    #[serde(flatten)]
    pub request: SubmitJobRequest,
    #[serde(default)]
    pub template: Option<CapsuleSpec>,
    #[serde(default)]
    pub baseline_files: BTreeMap<String, String>,
    #[serde(default)]
    pub candidate_turns: Vec<CandidateTurn>,
}

#[derive(Default, Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct JobExecution {
    #[serde(deserialize_with = "read_persisted_submission")]
    pub submission: Option<Box<JobSubmission>>,
    pub parent_capsule_id: Option<CapsuleId>,
    pub node_id: Option<NodeId>,
    pub baseline_digest: Option<String>,
    pub protected_digests: BTreeMap<String, String>,
    pub verifier_capsule_ids: Vec<CapsuleId>,
    pub snapshot_sha256: Option<String>,
    pub diff_sha256: Option<String>,
    pub failure: Option<String>,
    #[serde(default, deserialize_with = "read_candidate_errors")]
    pub candidate_errors: BTreeMap<usize, String>,
    pub lost_node_id: Option<NodeId>,
    pub interrupted_on_node: Option<NodeId>,
    pub retry_of: Option<String>,
    pub retried_by: Option<String>,
}

// Internally tagged ControlCommand buffers JSON map keys as strings, bypassing
// serde_json's usual conversion of object keys to integers during WAL replay.
fn read_candidate_errors<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<BTreeMap<usize, String>, D::Error> {
    use serde::de::{Error, MapAccess, Visitor};

    #[derive(Deserialize)]
    #[serde(
        untagged,
        expecting = "a candidate index as a string or unsigned integer"
    )]
    enum CandidateIndex {
        Text(String),
        Integer(usize),
    }

    struct CandidateErrors;
    impl<'de> Visitor<'de> for CandidateErrors {
        type Value = BTreeMap<usize, String>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a map of candidate indices to error messages")
        }

        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut errors = BTreeMap::new();
            while let Some((key, reason)) = map.next_entry::<CandidateIndex, String>()? {
                let index = match key {
                    CandidateIndex::Text(s) => s.parse::<usize>().map_err(|e| {
                        M::Error::custom(format_args!("invalid candidate index: {e}"))
                    })?,
                    CandidateIndex::Integer(i) => i,
                };
                if errors.insert(index, reason).is_some() {
                    return Err(M::Error::custom(format_args!(
                        "duplicate candidate index {index}"
                    )));
                }
            }
            Ok(errors)
        }
    }
    d.deserialize_map(CandidateErrors)
}

// Early persisted Job records nested SubmitJobRequest inside "request". HTTP submissions
// and newly persisted records use the flattened shape.
fn read_persisted_submission<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Box<JobSubmission>>, D::Error> {
    use serde::de::Error;
    let Some(mut value) = Option::<serde_json::Value>::deserialize(d)? else {
        return Ok(None);
    };
    if let Some(obj) = value.as_object_mut()
        && !obj.contains_key("spec")
        && let Some(serde_json::Value::Object(request)) = obj.remove("request")
    {
        for (key, field) in request {
            if obj.insert(key, field).is_some() {
                return Err(D::Error::custom("ambiguous legacy Job submission"));
            }
        }
    }
    serde_json::from_value(value)
        .map(Some)
        .map_err(D::Error::custom)
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum JobMutation {
    Retry {
        original: String,
        namespace: Namespace,
        new_id: String,
        replacement_parent: Option<CapsuleId>,
    },
    CommitFork {
        job_id: String,
        revision: u64,
        key: karyon_schema::ForkKey,
        digest: String,
        receipt: Box<karyon_schema::ForkManyStorageReceipt>,
    },
    BeginVerifier {
        job_id: String,
        revision: u64,
        index: usize,
    },
    Submit {
        record: Box<JobRunRecord>,
        idempotency_key: Option<String>,
        digest: String,
        budget: u64,
    },
    Advance {
        record: Box<JobRunRecord>,
        event: String,
        detail: serde_json::Value,
    },
    Event {
        job_id: String,
        event: String,
        detail: serde_json::Value,
    },
}

pub(crate) fn apply(
    tx: &Connection,
    op: JobMutation,
    now: i64,
) -> Result<CommandOutput, ControlError> {
    let (id, event, detail) = match op {
        JobMutation::Retry {
            original,
            namespace,
            new_id,
            replacement_parent,
        } => {
            return retry(tx, &original, &namespace, new_id, replacement_parent, now);
        }
        JobMutation::CommitFork {
            job_id,
            revision,
            key,
            digest,
            receipt,
        } => {
            let active: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM job_runs WHERE id=? AND revision=? AND terminal=0)",
                params![job_id, revision],
                |r| r.get(0),
            )?;
            if !active {
                return Err(ControlError::Conflict(
                    "AgentJob was cancelled before Fork commit".into(),
                ));
            }
            return crate::store::apply_commit_fork_many(
                tx,
                crate::store::current_projection_seq(tx)?,
                key,
                digest,
                *receipt,
                now,
            );
        }
        JobMutation::BeginVerifier {
            job_id,
            revision,
            index,
        } => {
            let stored: Option<String> = tx
                .query_row(
                    "SELECT record FROM job_runs WHERE id=?1 AND revision=?2 AND terminal=0",
                    params![job_id, revision],
                    |r| r.get(0),
                )
                .optional()?;
            let job: JobRunRecord = serde_json::from_str(
                &stored.ok_or_else(|| ControlError::Conflict("stale Verifier admission".into()))?,
            )?;
            if job.status != JobRunStatus::Verifying || job.verifications.len() != index {
                return Err(ControlError::Conflict(
                    "job no longer requires this Verifier".into(),
                ));
            }
            let id = job
                .execution
                .verifier_capsule_ids
                .get(index)
                .ok_or_else(|| ControlError::InvalidState("missing Verifier".into()))?;
            let cid = job
                .candidate_capsule_ids
                .get(index)
                .ok_or_else(|| ControlError::InvalidState("missing candidate".into()))?;
            let (node, epoch): (String, u64) = tx.query_row(
                "SELECT node_id,epoch FROM capsules WHERE capsule_id=?1 AND namespace=?2",
                params![cid.0, job.namespace.0],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let key = format!("{job_id}:verify:{index}");
            return crate::store::apply_begin_acquire_capsule(
                tx,
                Some(key.clone()),
                Some(key),
                id.clone(),
                job.namespace,
                NodeId::new(node),
                job.budget_pool_id,
                karyon_schema::Epoch(epoch),
                now,
                true,
            );
        }
        JobMutation::Submit {
            mut record,
            idempotency_key,
            digest,
            budget,
        } => {
            if let Some(key) = &idempotency_key {
                let old: Option<(String, String)> = tx
                    .query_row(
                        "SELECT id,digest FROM job_runs WHERE namespace=?1 AND idempotency_key=?2
                         UNION ALL SELECT job_id,params_digest FROM job_idempotency_tombstones
                         WHERE namespace=?1 AND idempotency_key=?2 LIMIT 1",
                        params![record.namespace.0, key],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                if let Some((id, previous)) = old {
                    if previous != digest {
                        return Err(ControlError::Conflict(
                            "AgentJob idempotency key already used with different parameters"
                                .into(),
                        ));
                    }
                    return Ok(CommandOutput::JobApplied { job_id: id });
                }
            }
            if let Some(parent) = record
                .execution
                .submission
                .as_ref()
                .and_then(|s| s.request.parent_capsule_id.as_ref())
            {
                let lost: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM capsules c
                    JOIN node_storage_losses l USING(node_id) WHERE c.capsule_id=? AND c.namespace=?)",
                    params![parent.0,record.namespace.0], |r| r.get(0))?;
                if lost {
                    return Err(ControlError::Conflict(
                        "parent Capsule execution disk was permanently lost".into(),
                    ));
                }
            }
            crate::store::apply_create_budget_pool(
                tx,
                BudgetPoolSpec {
                    pool_id: record.budget_pool_id.clone(),
                    namespace: record.namespace.clone(),
                    max_cost_micro_usd: budget,
                    pricing_version: PricingCatalog::default_catalog().version,
                },
            )?;
            record.created_at_ms = now;
            record.updated_at_ms = now;
            tx.execute("INSERT INTO job_runs(id,namespace,idempotency_key,digest,revision,terminal,record) VALUES (?1,?2,?3,?4,0,0,?5)",
                params![record.job_id,record.namespace.0,idempotency_key,digest,serde_json::to_string(&record)?])?;
            (
                record.job_id,
                "jobSubmitted".into(),
                serde_json::json!({"status":"SUBMITTED"}),
            )
        }
        JobMutation::Advance {
            mut record,
            event,
            detail,
        } => {
            let expected = record.revision;
            record.revision += 1;
            record.updated_at_ms = now;
            let terminal = matches!(
                record.status,
                JobRunStatus::Completed | JobRunStatus::Failed
            );
            let changed=tx.execute("UPDATE job_runs SET revision=?1,terminal=?2,record=?3 WHERE id=?4 AND revision=?5 AND terminal=0",
                params![record.revision,terminal,serde_json::to_string(&record)?,record.job_id,expected])?;
            if changed != 1 {
                return Err(ControlError::Conflict("stale AgentJob revision".into()));
            }
            (record.job_id, event, detail)
        }
        JobMutation::Event {
            job_id,
            event,
            detail,
        } => (job_id, event, detail),
    };
    let seq = tx.query_row(
        "SELECT COALESCE(MAX(seq),0)+1 FROM job_events WHERE job_id=?1",
        [&id],
        |r| r.get(0),
    )?;
    let entry = JobEvent {
        seq,
        job_id: id.clone(),
        kind: event,
        detail,
        timestamp_ms: now,
    };
    tx.execute(
        "INSERT INTO job_events(job_id,seq,event) VALUES(?,?,?)",
        params![id, seq, serde_json::to_string(&entry)?],
    )?;
    Ok(CommandOutput::JobApplied { job_id: id })
}

pub(crate) fn prune_terminal_jobs(
    tx: &Connection,
    cutoff_ms: i64,
    now_ms: i64,
) -> Result<(u64, u64, u64, u64), ControlError> {
    // Finish the scan before deleting rows. Job records themselves can contain large workspaces.
    let ids = tx
        .prepare("SELECT id FROM job_runs WHERE terminal=1 ORDER BY namespace,id")?
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    let mut select =
        tx.prepare("SELECT namespace,idempotency_key,digest,record FROM job_runs WHERE id=?")?;
    let mut budget = tx.prepare(
        "WITH capsules(id) AS (SELECT value FROM json_each(?2))
         SELECT EXISTS(SELECT 1 FROM budget_pools WHERE pool_id=?1 AND held_micro_usd>0)
             OR EXISTS(SELECT 1 FROM budget_reservations WHERE status!='SETTLED'
                       AND (pool_id=?1 OR capsule_id IN (SELECT id FROM capsules)))
             OR EXISTS(SELECT 1 FROM budget_slices WHERE active=1
                       AND (pool_id=?1 OR capsule_id IN (SELECT id FROM capsules)))",
    )?;
    let mut cas =
        tx.prepare("SELECT EXISTS(SELECT 1 FROM cas_blob_locations WHERE sha256 IN (?,?,?))")?;
    let mut archive = tx.prepare(
        "INSERT OR IGNORE INTO job_idempotency_tombstones
         (namespace,idempotency_key,job_id,params_digest,terminal_status,winning_capsule_id,archived_at_ms)
         VALUES (?,?,?,?,?,?,?)",
    )?;
    let mut delete_events = tx.prepare("DELETE FROM job_events WHERE job_id=?")?;
    let mut delete_run = tx.prepare("DELETE FROM job_runs WHERE id=?")?;
    let (mut jobs, mut events, mut unsettled, mut cas_refs) = (0, 0, 0, 0);
    for id in ids {
        let (namespace, key, digest, raw): (String, Option<String>, String, String) =
            select.query_row([&id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
        let record: JobRunRecord = serde_json::from_str(&raw)?;
        if record.updated_at_ms > cutoff_ms {
            continue;
        }
        let status = match record.status {
            JobRunStatus::Completed => "COMPLETED",
            JobRunStatus::Failed => "FAILED",
            _ => continue,
        };
        let submitted_parent = record
            .execution
            .submission
            .as_ref()
            .and_then(|s| s.request.parent_capsule_id.as_ref());
        let capsules: Vec<_> = record
            .execution
            .parent_capsule_id
            .iter()
            .chain(submitted_parent)
            .chain(&record.candidate_capsule_ids)
            .chain(&record.execution.verifier_capsule_ids)
            .map(|c| &c.0)
            .collect();
        if budget.query_row(
            params![record.budget_pool_id.0, serde_json::to_string(&capsules)?],
            |r| r.get::<_, bool>(0),
        )? {
            unsettled += 1;
            continue;
        }
        let manifest = record
            .winner_archive
            .as_ref()
            .and_then(|w| w.manifest_path.to_str())
            .and_then(|s| s.strip_prefix("cas/"));
        if cas.query_row(
            params![
                record.execution.snapshot_sha256,
                record.execution.diff_sha256,
                manifest
            ],
            |r| r.get::<_, bool>(0),
        )? {
            cas_refs += 1;
            continue;
        }
        if let Some(key) = key {
            let winner = record
                .winning_candidate_index
                .and_then(|idx| record.candidate_capsule_ids.get(idx))
                .map(|c| &c.0);
            archive.execute(params![namespace, key, id, digest, status, winner, now_ms])?;
        }
        events += delete_events.execute([&id])? as u64;
        jobs += delete_run.execute([&id])? as u64;
    }
    Ok((jobs, events, unsettled, cas_refs))
}

fn read_job(tx: &Connection, id: &str) -> Result<JobRunRecord, ControlError> {
    let raw: String = tx
        .query_row("SELECT record FROM job_runs WHERE id=?", [id], |r| r.get(0))
        .optional()?
        .ok_or_else(|| ControlError::NotFound(format!("AgentJob '{id}'")))?;
    Ok(serde_json::from_str(&raw)?)
}

fn require_ready_parent(
    tx: &Connection,
    parent: &CapsuleId,
    ns: &Namespace,
    pool: &karyon_schema::BudgetPoolId,
    now: i64,
) -> Result<(), ControlError> {
    let ready: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM capsules c JOIN nodes n USING(node_id)
            LEFT JOIN node_leases lease ON lease.node_id=n.node_id AND lease.epoch=n.epoch
            WHERE c.capsule_id=? AND c.namespace=? AND c.budget_pool_id=? AND c.lifecycle='Ready'
            AND COALESCE(lease.expires_at_ms,n.updated_at_ms+?)>? AND NOT EXISTS
            (SELECT 1 FROM pending_workspace_recovery p WHERE p.capsule_id=c.capsule_id) AND NOT EXISTS
            (SELECT 1 FROM node_storage_losses l WHERE l.node_id=c.node_id))",
        params![parent.0, ns.0, pool.0, karyon_schema::NODE_LEASE_TTL_MS, now],
        |r| r.get(0),
    )?;
    if !ready {
        return Err(ControlError::Conflict(
            "expected a Ready parent Capsule in the same Namespace and Budget Pool".into(),
        ));
    }
    Ok(())
}

fn retry(
    tx: &Connection,
    original: &str,
    ns: &Namespace,
    new_id: String,
    replacement_parent: Option<CapsuleId>,
    now: i64,
) -> Result<CommandOutput, ControlError> {
    let mut old = read_job(tx, original)?;
    if old.namespace != *ns {
        return Err(ControlError::Forbidden(
            "AgentJob belongs to another Namespace".into(),
        ));
    }
    if old.status != JobRunStatus::Failed
        || (old.execution.lost_node_id.is_none() && old.execution.interrupted_on_node.is_none())
    {
        return Err(ControlError::Conflict(
            "only an attempt interrupted by a fenced execution or confirmed disk loss can be retried".into(),
        ));
    }
    let mut submission = old
        .execution
        .submission
        .clone()
        .ok_or_else(|| ControlError::Conflict("original Job inputs are unavailable".into()))?;
    let replacement_parent = if old.execution.lost_node_id.is_none() {
        replacement_parent.or_else(|| submission.request.parent_capsule_id.clone())
    } else {
        replacement_parent
    };
    if submission.request.parent_capsule_id.is_some() != replacement_parent.is_some() {
        return Err(ControlError::BadRequest(
            "a Job based on a lost parent requires a replacement parentCapsuleId; a Job with submitted inputs reuses those inputs".into()));
    }
    if let Some(id) = &old.execution.retried_by {
        let successor = read_job(tx, id)?;
        if successor
            .execution
            .submission
            .as_ref()
            .and_then(|s| s.request.parent_capsule_id.as_ref())
            != replacement_parent.as_ref()
        {
            return Err(ControlError::Conflict(
                "a retry already exists with different inputs".into(),
            ));
        }
        return Ok(CommandOutput::JobApplied { job_id: id.clone() });
    }
    if let Some(parent) = &replacement_parent {
        require_ready_parent(tx, parent, ns, &old.budget_pool_id, now)?;
    }
    submission.request.parent_capsule_id = replacement_parent;
    let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(serde_json::to_vec(
        &submission,
    )?));
    let fresh = JobRunRecord {
        job_id: new_id.clone(),
        revision: 0,
        namespace: ns.clone(),
        name: old.name.clone(),
        spec: old.spec.clone(),
        status: JobRunStatus::Submitted,
        budget_pool_id: old.budget_pool_id.clone(),
        candidate_count: old.candidate_count,
        candidate_capsule_ids: vec![],
        verifications: vec![],
        winning_candidate_index: None,
        winner_archive: None,
        winner_files: Default::default(),
        created_at_ms: now,
        updated_at_ms: now,
        execution: JobExecution {
            submission: Some(submission),
            retry_of: Some(original.to_owned()),
            ..Default::default()
        },
    };
    tx.execute(
        "INSERT INTO job_runs(id,namespace,digest,revision,terminal,record) VALUES(?,?,?,0,0,?)",
        params![new_id, ns.0, digest, serde_json::to_string(&fresh)?],
    )?;
    old.execution.retried_by = Some(new_id.clone());
    old.revision += 1;
    old.updated_at_ms = now;
    tx.execute(
        "UPDATE job_runs SET revision=?,record=? WHERE id=?",
        params![old.revision, serde_json::to_string(&old)?, original],
    )?;
    apply(
        tx,
        JobMutation::Event {
            job_id: original.to_owned(),
            event: "jobRetried".into(),
            detail: serde_json::json!({"retryJobId":new_id}),
        },
        now,
    )?;
    apply(
        tx,
        JobMutation::Event {
            job_id: new_id,
            event: "jobSubmitted".into(),
            detail: serde_json::json!({"status":"SUBMITTED","retryOf":original}),
        },
        now,
    )
}

/// Terminalize affected attempts in the same Raft transaction that retires their execution disk.
pub(crate) fn apply_node_disk_loss(
    tx: &Connection,
    node: &NodeId,
    now: i64,
) -> Result<(), ControlError> {
    let active = tx
        .prepare("SELECT record FROM job_runs WHERE terminal=0 ORDER BY id")?
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    for raw in active {
        let mut job: JobRunRecord = serde_json::from_str(&raw)?;
        // A crash between Acquire and parentBound leaves the seed intent as the placement authority.
        let parent = job
            .execution
            .submission
            .as_ref()
            .and_then(|s| s.request.parent_capsule_id.as_ref());
        let placed: bool = job.execution.node_id.as_ref() == Some(node)
            || tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM capsules c WHERE c.node_id=? AND c.namespace=? AND
               (c.capsule_id=? OR c.capsule_id=(SELECT capsule_id FROM acquire_requests
                   WHERE namespace=c.namespace AND request_id=?)))",
                params![
                    node.0,
                    job.namespace.0,
                    parent.map(|p| &p.0),
                    format!("{}:seed", job.job_id)
                ],
                |r| r.get(0),
            )?;
        if !placed {
            continue;
        }
        job.execution.lost_node_id = Some(node.clone());
        if job.execution.snapshot_sha256.is_some()
            && job.execution.diff_sha256.is_some()
            && job.winner_archive.is_some()
            && job.execution.failure.is_none()
        {
            job.status = JobRunStatus::Completed;
        } else {
            job.status = JobRunStatus::Failed;
            job.execution.failure = Some(format!(
                "execution disk on Node {node} was declared permanently lost"
            ));
            // An intended winner without committed CAS references was never published.
            job.winner_archive = None;
        }
        let detail = serde_json::json!({"nodeId":node,"status":job.status,"snapshotSha256":job.execution.snapshot_sha256});
        apply(
            tx,
            JobMutation::Advance {
                record: Box::new(job),
                event: "nodeStorageLost".into(),
                detail,
            },
            now,
        )?;
    }
    Ok(())
}

impl StateEngine {
    pub fn job(&self, id: &str) -> Result<JobRunRecord, ControlError> {
        self.with_conn(|c| read_job(c, id))
    }
    pub(crate) fn jobs(
        &self,
        ns: Option<&Namespace>,
        active_only: bool,
    ) -> Result<Vec<JobRunRecord>, ControlError> {
        self.with_conn(|c|{
            let mut stmt=c.prepare("SELECT record FROM job_runs WHERE (?1 IS NULL OR namespace=?1) AND (?2=0 OR terminal=0) ORDER BY rowid")?;
            stmt.query_map(params![ns.map(|n|&n.0), active_only],|r|r.get::<_,String>(0))?.map(|row|Ok(serde_json::from_str(&row?)?)).collect()
        })
    }
    pub fn job_capsules_on_node(&self, node: &NodeId) -> Result<Vec<CapsuleId>, ControlError> {
        Ok(self
            .jobs(None, true)?
            .into_iter()
            .filter(|r| r.execution.node_id.as_ref() == Some(node))
            .flat_map(|r| {
                r.execution
                    .parent_capsule_id
                    .into_iter()
                    .chain(r.candidate_capsule_ids)
                    .chain(r.execution.verifier_capsule_ids)
            })
            .collect())
    }
    pub(crate) fn job_events(&self, id: &str, after: u64) -> Result<Vec<JobEvent>, ControlError> {
        self.with_conn(|c| {
            let mut stmt =
                c.prepare("SELECT event FROM job_events WHERE job_id=?1 AND seq>?2 ORDER BY seq")?;
            stmt.query_map(params![id, after], |r| r.get::<_, String>(0))?
                .map(|row| Ok(serde_json::from_str(&row?)?))
                .collect()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::de::value::{Error, MapDeserializer};

    #[test]
    fn candidate_errors_accept_missing_field_and_native_integer_keys() {
        let legacy: JobExecution = serde_json::from_str("{}").unwrap();
        assert!(legacy.candidate_errors.is_empty());

        let map = MapDeserializer::<_, Error>::new([(3_usize, "timeout")].into_iter());
        assert_eq!(
            read_candidate_errors(map).unwrap(),
            [(3, "timeout".into())].into()
        );
        let negative = MapDeserializer::<_, Error>::new([(-1_i64, "timeout")].into_iter());
        assert!(read_candidate_errors(negative).is_err());
    }

    #[test]
    fn candidate_errors_reject_invalid_and_duplicate_indices() {
        for errors in [
            r#"{"bad":"error"}"#,
            r#"{"-1":"error"}"#,
            r#"{"18446744073709551616":"overflow"}"#,
            r#"{"3":"first","3":"second"}"#,
            r#"{"3":"first","03":"second"}"#,
        ] {
            let json = format!(r#"{{"candidateErrors":{errors}}}"#);
            assert!(
                serde_json::from_str::<JobExecution>(&json).is_err(),
                "{json}"
            );
        }
    }
}
