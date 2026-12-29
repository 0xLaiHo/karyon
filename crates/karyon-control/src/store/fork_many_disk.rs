use super::*;
use crate::reconciler::service_ledger;
use karyon_schema::CapsuleDiskRecovery;

/// A fenced branch can be reconstructed only after the same disk obtains a new live lease.
/// The normal activation decision by itself never grants authority to reopen a fenced process.
pub(super) fn recover(
    db: &Connection,
    node: &NodeId,
    disk: &str,
    lease_epoch: Epoch,
    receipt: &ForkManyStorageReceipt,
    seq: u64,
    now: i64,
) -> Result<CommandOutput, ControlError> {
    let live: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM nodes n JOIN node_leases l
        ON n.node_id=l.node_id AND n.epoch=l.epoch WHERE n.node_id=? AND n.instance_id=? AND n.epoch=?
        AND l.expires_at_ms>? AND NOT EXISTS(SELECT 1 FROM node_storage_losses s WHERE s.node_id=n.node_id))",
        params![node.0, disk, lease_epoch.0, now], |row| row.get(0))?;
    if !live
        || !disk.starts_with("disk_v1_")
        || receipt.child_ids.len() != receipt.child_generation_ids.len()
    {
        return Err(ControlError::StaleReceipt(
            "batch disk identity, lease or child generations are invalid".into(),
        ));
    }

    let decision = resolve_batch(
        db,
        node,
        receipt.fork_key.clone(),
        receipt.parent_id.clone(),
        receipt.parent_epoch,
        receipt.child_ids.clone(),
        Some(receipt),
        now,
    )?;
    let outcome = match decision {
        CommandOutput::ForkManyCommitted { outcome, .. } => Some(outcome),
        CommandOutput::ForkManyStageAborted => None,
        _ => {
            return Err(ControlError::InvalidState(
                "unexpected recovered batch decision".into(),
            ));
        }
    };
    // The full original Ready receipt was already committed. A forgotten Node ACK can
    // be redelivered without granting execution or checking now-retired generations.
    if outcome
        .as_ref()
        .is_some_and(|batch| batch.children.iter().all(|c| c.ready))
    {
        return Ok(CommandOutput::ForkManyDiskDecision {
            outcome,
            reauthorize_pool: None,
        });
    }
    let parent = load_capsule(db, &receipt.parent_id)?
        .ok_or_else(|| ControlError::NotFound(receipt.parent_id.0.clone()))?;
    let pool = parent.budget_pool_id.clone();
    let generation = receipt
        .parent_generation
        .checked_add(1)
        .ok_or_else(|| ControlError::StaleReceipt("invalid batch generation".into()))?;
    let mut members = vec![(
        parent,
        receipt.parent_epoch,
        &receipt.parent_next_generation_id,
    )];
    if let Some(batch) = &outcome {
        if batch.budget_pool_id != pool {
            return Err(ControlError::StaleReceipt(
                "committed batch budget changed".into(),
            ));
        }
        for (id, head) in receipt.child_ids.iter().zip(&receipt.child_generation_ids) {
            let child =
                load_capsule(db, id)?.ok_or_else(|| ControlError::NotFound(id.0.clone()))?;
            if child.parent_id.as_ref() != Some(&receipt.parent_id) {
                return Err(ControlError::StaleReceipt(
                    "batch child has a different parent".into(),
                ));
            }
            members.push((child, Epoch(1), head));
        }
    }
    let mut proofs = Vec::with_capacity(members.len());
    for (branch, epoch, head) in members {
        if branch.node_id != *node
            || branch.namespace != receipt.fork_key.namespace
            || branch.budget_pool_id != pool
            || branch.epoch != epoch
            || branch.current_generation_id != *head
            || branch.generation != generation
            || !matches!(
                branch.lifecycle,
                CapsuleLifecycle::Ready | CapsuleLifecycle::Recovering
            )
        {
            return Err(ControlError::StaleReceipt(
                "batch branch identity or generation changed".into(),
            ));
        }
        proofs.push(CapsuleDiskRecovery {
            disk_id: disk.into(),
            lease_epoch,
            capsule_id: branch.capsule_id,
            capsule_epoch: epoch,
            generation_id: head.clone(),
            namespace: branch.namespace,
            budget_pool_id: branch.budget_pool_id,
        });
    }

    // Retired Service executions and interrupted Job candidates must stay fenced. Persist their
    // normal handoff in this transaction, including where the batch preceded the Job projection.
    let mut managed = false;
    for proof in &proofs {
        let retired: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM service_retired_capsules WHERE namespace=? AND capsule_id=?)",
            params![proof.namespace.0, proof.capsule_id.0], |row|row.get(0))?;
        if !crate::job_store::frozen_job_ids(db, proof)?.is_empty() {
            managed = true;
            crate::job_store::interrupt_frozen_jobs(db, node, proof, now)?;
        }
        if service_ledger::frozen_service_binding(db, proof)?.is_some() {
            managed = true;
            service_ledger::rotate_frozen_service(db, proof, now, seq)?;
        }
        managed |= retired;
    }
    Ok(CommandOutput::ForkManyDiskDecision {
        outcome,
        reauthorize_pool: (!managed).then_some(pool),
    })
}
