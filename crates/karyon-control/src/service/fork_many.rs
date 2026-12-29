use super::*;

impl ControlService {
    pub(super) fn replay_batch_activations(&self, node: &NodeId) {
        if let Ok(batches) = self.engine.pending_batch_activations(node) {
            for (batch, epoch) in batches {
                if let Ok(frame) = self.batch_decision(&batch, epoch) {
                    let _ = self.send_to_node(node, frame);
                }
            }
        }
    }
    pub(super) fn deliver_batch_reply(
        &self,
        node: &NodeId,
        key: String,
        frame: NodeToControlFrame,
    ) -> bool {
        let mut pending = self
            .pending_fork_many
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if pending.get(&key).is_some_and(|p| &p.node_id == node)
            && let Some(waiter) = pending.remove(&key)
        {
            return waiter.tx.send(frame).is_ok();
        }
        false
    }

    fn batch_decision(
        &self,
        outcome: &ForkManyOutcome,
        epoch: Epoch,
    ) -> Result<ControlToNodeFrame, ControlError> {
        let ids: Vec<_> = outcome
            .children
            .iter()
            .map(|child| child.child_id.clone())
            .collect();
        // CommitForkMany creates each new child at Capsule Epoch 1.
        let epochs = vec![Epoch(1); ids.len()];
        let tokens = ids
            .iter()
            .map(|id| {
                self.mint_capsule_token(
                    id,
                    &outcome.fork_key.namespace,
                    &outcome.budget_pool_id,
                    Epoch(1),
                )
            })
            .collect::<Result<_, _>>()?;
        Ok(ControlToNodeFrame::ForkManyDecision {
            fork_key: outcome.fork_key.clone(),
            parent_id: outcome.parent_id.clone(),
            parent_epoch: epoch,
            committed: true,
            child_ids: ids,
            child_epochs: epochs,
            child_tokens: tokens,
            error_reason: None,
            disk_recovery: None,
        })
    }

    pub(super) async fn recover_batch_decision(
        &self,
        node: &NodeId,
        fork_key: ForkKey,
        parent_id: CapsuleId,
        parent_epoch: Epoch,
        child_ids: Vec<CapsuleId>,
        child_epochs: Vec<Epoch>,
        receipt: Box<karyon_schema::ForkManyStorageReceipt>,
        disk_lease: Option<(String, Epoch)>,
    ) -> Result<(), ControlError> {
        if child_ids.len() != child_epochs.len()
            || child_epochs.iter().any(|e| *e != Epoch(1))
            || receipt.parent_epoch != parent_epoch
            || receipt.parent_id != parent_id
            || receipt.fork_key != fork_key
            || receipt.child_ids != child_ids
        {
            return Err(ControlError::StaleReceipt(
                "invalid recovered child epochs".into(),
            ));
        }
        let command = match &disk_lease {
            Some((disk_id, lease_epoch)) => ControlCommand::RecoverForkManyOnDisk {
                node_id: node.clone(),
                disk_id: disk_id.clone(),
                lease_epoch: *lease_epoch,
                receipt,
            },
            None => ControlCommand::ResolveForkManyStage {
                node_id: node.clone(),
                fork_key: fork_key.clone(),
                parent_id: parent_id.clone(),
                parent_epoch,
                child_ids: child_ids.clone(),
                receipt,
            },
        };
        let (outcome, pool) = match self.propose(command).await? {
            CommandOutput::ForkManyDiskDecision {
                outcome,
                reauthorize_pool,
            } => (outcome, reauthorize_pool),
            CommandOutput::ForkManyCommitted { outcome, .. } => (Some(outcome), None),
            CommandOutput::ForkManyStageAborted => (None, None),
            _ => {
                return Err(ControlError::InvalidState(
                    "unexpected batch recovery result".into(),
                ));
            }
        };
        if outcome
            .as_ref()
            .is_some_and(|batch| batch.children.iter().all(|c| c.ready))
        {
            return self.send_to_node(node, ControlToNodeFrame::ForkManyReadyAck { fork_key });
        }
        if disk_lease.is_some() && pool.is_none() {
            return Err(ControlError::Conflict(
                "workload controller owns batch recovery".into(),
            ));
        }
        let grant = if let (Some((disk_id, lease_epoch)), Some(pool)) = (disk_lease, pool) {
            let parent_token =
                self.mint_capsule_token(&parent_id, &fork_key.namespace, &pool, parent_epoch)?;
            Some(karyon_schema::ForkManyDiskRecovery {
                disk_id,
                lease_epoch,
                parent_token,
            })
        } else {
            None
        };
        let mut frame = match outcome {
            Some(outcome) => self.batch_decision(&outcome, parent_epoch)?,
            None => ControlToNodeFrame::ForkManyDecision {
                fork_key,
                parent_id,
                parent_epoch,
                committed: false,
                child_ids,
                child_epochs,
                child_tokens: vec![],
                error_reason: Some("no committed batch at recovery".into()),
                disk_recovery: None,
            },
        };
        if let ControlToNodeFrame::ForkManyDecision { disk_recovery, .. } = &mut frame {
            *disk_recovery = grant;
        }
        self.send_to_node(node, frame)
    }

    /// Called by the gateway that received the authenticated frame, including relayed client RPCs.
    pub(super) async fn commit_batch_ready_receipt(
        &self,
        node: &NodeId,
        frame: &NodeToControlFrame,
    ) -> Result<(), ControlError> {
        if let NodeToControlFrame::ForkManyReady {
            fork_key,
            parent_id,
            parent_epoch,
            child_ids,
            ..
        } = frame
        {
            self.propose(ControlCommand::MarkForkManyReady {
                node_id: node.clone(),
                fork_key: fork_key.clone(),
                parent_id: parent_id.clone(),
                parent_epoch: *parent_epoch,
                child_ids: child_ids.clone(),
            })
            .await?;
            self.send_to_node(
                node,
                ControlToNodeFrame::ForkManyReadyAck {
                    fork_key: fork_key.clone(),
                },
            )?;
        }
        Ok(())
    }

    pub(super) async fn activate_batch(
        &self,
        outcome: ForkManyOutcome,
    ) -> Result<ForkManyOutcome, ControlError> {
        if outcome.children.iter().all(|c| c.ready) {
            return Ok(outcome);
        }
        let parent = self
            .engine
            .get_capsule(&outcome.parent_id)?
            .ok_or_else(|| ControlError::NotFound(outcome.parent_id.0.clone()))?;
        if self.engine.node_storage_lost(&parent.node_id)? {
            return Err(ControlError::InvalidState(
                "the committed batch's execution disk was permanently lost".into(),
            ));
        }
        let key = format!("ready:{}", outcome.fork_key.canonical_key());
        let (tx, rx) = oneshot::channel();
        self.pending_fork_many
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                key.clone(),
                PendingRpc {
                    node_id: parent.node_id.clone(),
                    tx,
                },
            );
        let _guard = MapCleanupGuard {
            map: self.pending_fork_many.clone(),
            key,
        };
        self.send_to_node(
            &parent.node_id,
            self.batch_decision(&outcome, parent.epoch)?,
        )?;
        match self.await_rpc_with_timeout(rx, "fork_many_ready").await? {
            NodeToControlFrame::ForkManyReady {
                fork_key,
                parent_id,
                parent_epoch,
                child_ids,
                ..
            } if fork_key == outcome.fork_key
                && parent_id == outcome.parent_id
                && parent_epoch == parent.epoch
                && outcome.children.iter().map(|c| &c.child_id).eq(&child_ids) =>
            {
                let out = self
                    .propose(ControlCommand::MarkForkManyReady {
                        node_id: parent.node_id,
                        fork_key,
                        parent_id,
                        parent_epoch,
                        child_ids,
                    })
                    .await?;
                match out {
                    CommandOutput::ForkManyCommitted { outcome, .. } => Ok(outcome),
                    _ => Err(ControlError::InvalidState(
                        "unexpected batch activation result".into(),
                    )),
                }
            }
            NodeToControlFrame::ForkManyActivationFailed { reason, .. } => {
                Err(ControlError::Conflict(format!(
                    "committed batch activation is incomplete: {reason}"
                )))
            }
            _ => Err(ControlError::StaleReceipt(
                "incomplete or mismatched batch activation receipt".into(),
            )),
        }
    }
}
