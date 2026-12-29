use super::*;
use karyon_schema::CapsuleDiskRecovery;

/// Ownership includes the short intervals between a seed Acquire / batch Commit and its
/// Job projection update. A shared budget never establishes Capsule ownership.
pub(crate) fn frozen_job_ids(
    db: &Connection,
    r: &CapsuleDiskRecovery,
) -> Result<Vec<String>, ControlError> {
    let mut query = db.prepare("SELECT j.id FROM job_runs j WHERE j.terminal=0 AND j.namespace=?1 AND (
        json_extract(j.record,'$.execution.parentCapsuleId')=?2 OR
        json_extract(j.record,'$.execution.submission.parentCapsuleId')=?2 OR
        json_extract(j.record,'$.execution.submission.request.parentCapsuleId')=?2 OR
        EXISTS(SELECT 1 FROM acquire_requests a WHERE a.namespace=j.namespace AND a.request_id=j.id||':seed' AND a.capsule_id=?2) OR
        EXISTS(SELECT 1 FROM json_each(j.record,'$.candidateCapsuleIds') WHERE value=?2) OR
        EXISTS(SELECT 1 FROM json_each(j.record,'$.execution.verifierCapsuleIds') WHERE value=?2) OR
        EXISTS(SELECT 1 FROM fork_many_batches f,json_each(f.outcome_json,'$.children') c
            WHERE f.namespace=j.namespace AND f.request_id=j.id||':fork' AND json_extract(c.value,'$.childId')=?2))
        ORDER BY j.id")?;
    Ok(query
        .query_map(params![r.namespace.0, r.capsule_id.0], |row| row.get(0))?
        .collect::<Result<_, _>>()?)
}

/// The disk survived but candidate effects may already have reached an external system.
/// The leader uses its ordinary cleanup path before enabling explicit retry.
pub(crate) fn interrupt_frozen_jobs(
    db: &Connection,
    node: &NodeId,
    r: &CapsuleDiskRecovery,
    now: i64,
) -> Result<(), ControlError> {
    for id in frozen_job_ids(db, r)? {
        let mut job = read_job(db, &id)?;
        if job.execution.interrupted_on_node.is_some() {
            continue;
        }
        if job.execution.parent_capsule_id.is_none() {
            job.execution.parent_capsule_id = match job.execution.submission.as_ref().and_then(|s|s.request.parent_capsule_id.clone()) {
                Some(parent) => Some(parent),
                None => db.query_row("SELECT capsule_id FROM acquire_requests WHERE namespace=? AND request_id=?",
                    params![r.namespace.0,format!("{id}:seed")], |row|row.get::<_,String>(0)).optional()?.map(CapsuleId::new),
            };
        }
        job.execution.node_id = Some(node.clone());
        job.execution.interrupted_on_node = Some(node.clone());
        if job.execution.snapshot_sha256.is_none()
            || job.execution.diff_sha256.is_none()
            || job.winner_archive.is_none()
        {
            job.execution.failure = Some("execution stopped after its lease expired; external effects may be incomplete; explicit retry required".into());
            job.winner_archive = None;
        }
        job.status = JobRunStatus::Archiving;
        apply(
            db,
            JobMutation::Advance {
                record: Box::new(job),
                event: "jobExecutionInterrupted".into(),
                detail: serde_json::json!({"nodeId":node,"reason":"leaseFenced","diskRetained":true}),
            },
            now,
        )?;
    }
    Ok(())
}
