use super::*;

impl KaryonNode {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_fork_many_decision(
        &self,
        key: ForkKey,
        parent: CapsuleId,
        epoch: Epoch,
        committed: bool,
        children: Vec<CapsuleId>,
        epochs: Vec<Epoch>,
        tokens: Vec<String>,
        disk_recovery: Option<karyon_schema::ForkManyDiskRecovery>,
        tx: &tokio::sync::mpsc::UnboundedSender<NodeToControlFrame>,
    ) {
        let lock = self
            .job_lock(format!("fork-many:{}", key.canonical_key()))
            .await;
        let _guard = lock.lock().await;
        let started = Instant::now();
        let result = async {
            let (batch, phase) = self.journal.fork_many_batch(&key)?.ok_or_else(|| {
                NodeError::Shim("fork-many has no durable local preparation".into())
            })?;
            let receipt = &batch.receipt;
            if receipt.parent_id != parent
                || receipt.parent_epoch != epoch
                || receipt.child_ids != children
                || batch.child_epochs != epochs
                || children.len() != receipt.child_generation_ids.len()
            {
                return Err(NodeError::Shim(
                    "fork-many decision disagrees with local preparation".into(),
                ));
            }
            if matches!(
                (phase, committed),
                (ForkManyPhase::Ready, false) | (ForkManyPhase::Aborted, true)
            ) {
                return Err(NodeError::Shim(
                    "fork-many decision conflicts with a completed decision".into(),
                ));
            }
            if let Some(grant) = disk_recovery.as_ref() {
                self.validate_batch_recovery_lease(grant)?;
                if committed && tokens.len() != children.len() {
                    return Err(NodeError::Shim("missing fork-many recovery tokens".into()));
                }
                self.restore_batch_fence(grant, &parent, epoch, &receipt.parent_next_generation_id,
                    &key.namespace, &grant.parent_token).await?;
                if committed {
                    for (i, id) in children.iter().enumerate() {
                        self.restore_batch_fence(grant, id, epochs[i], &receipt.child_generation_ids[i],
                            &key.namespace, &tokens[i]).await?;
                    }
                }
            } else if phase == ForkManyPhase::Prepared {
                for id in std::iter::once(&parent).chain(&children) {
                    if self.journal.runtime_fenced(id)? {
                        return Err(NodeError::AdmissionClosed(id.0.clone()));
                    }
                }
            }
            if phase == ForkManyPhase::Prepared || (phase == ForkManyPhase::Ready && disk_recovery.is_some()) {
                self.check_runtime_admission(&parent)?;
                if committed && tokens.len() != children.len() {
                    return Err(NodeError::Shim("missing fork-many child tokens".into()));
                }
                for (i, id) in children.iter().enumerate() {
                    if committed {
                        if self
                            .faults
                            .fail_fork_many_child
                            .compare_exchange(i + 1, 0, Ordering::SeqCst, Ordering::SeqCst)
                            .is_ok()
                        {
                            return Err(NodeError::Shim(format!(
                                "interrupted child activation at ordinal {}",
                                i + 1
                            )));
                        }
                        self.activate_fork_many_branch(
                            id,
                            epochs[i],
                            &receipt.child_generation_ids[i],
                            Some(tokens[i].as_str()),
                            receipt,
                        )
                        .await?;
                    } else {
                        self.do_release(id).await?;
                    }
                }
                self.activate_fork_many_branch(
                    &parent,
                    epoch,
                    &receipt.parent_next_generation_id,
                    disk_recovery.as_ref().map(|g| g.parent_token.as_str()),
                    receipt,
                )
                .await?;
            }
            if committed {
                // The original receipt may have been lost just before a reboot. The
                // durable decision alone says nothing about today's lease or processes.
                let members = std::iter::once((&parent, epoch, &receipt.parent_next_generation_id))
                    .chain(children.iter().zip(&epochs).zip(&receipt.child_generation_ids)
                        .map(|((id, epoch), generation)| (id, *epoch, generation)));
                for (id, branch_epoch, generation) in members {
                    let record = self.journal.get_capsule(id)?
                        .ok_or_else(|| NodeError::NotFound(id.0.clone()))?;
                    if record.epoch != branch_epoch || record.namespace != key.namespace
                        || record.branch.generation_id != *generation
                        || !self.disk_branch_is_ready(&record).await?
                    {
                        return Err(NodeError::AdmissionClosed(id.0.clone()));
                    }
                }
            }
            if phase == ForkManyPhase::Prepared {
                self.journal.finish_fork_many(receipt, committed)?;
            }
            Ok::<_, NodeError>(batch.receipt.timings_us)
        }
        .await;
        let completed = result.is_ok();
        let stage = if completed {
            self.batch_stage_timing.lock().await.remove(&key)
        } else {
            None
        };
        match result {
            Ok(mut timings_us) if committed => {
                timings_us.activate_us = started.elapsed().as_micros() as u64;
                if let Some((prepared_at, journal_us)) = stage {
                    timings_us.control_commit_rtt_us =
                        started.saturating_duration_since(prepared_at).as_micros() as u64;
                    timings_us.total_node_us += journal_us.saturating_sub(timings_us.journal_us)
                        + timings_us.control_commit_rtt_us;
                    timings_us.journal_us = journal_us;
                }
                timings_us.total_node_us += timings_us.activate_us;
                let _ = tx.send(NodeToControlFrame::ForkManyReady {
                    fork_key: key,
                    parent_id: parent,
                    child_ids: children,
                    parent_epoch: epoch,
                    timings_us,
                });
            }
            Ok(_) => {}
            Err(err) => {
                let _ = tx.send(NodeToControlFrame::ForkManyActivationFailed {
                    fork_key: key,
                    parent_id: parent,
                    parent_epoch: epoch,
                    reason: err.to_string(),
                });
            }
        }

    }

    async fn activate_fork_many_branch(
        &self,
        id: &CapsuleId,
        epoch: Epoch,
        generation: &str,
        token: Option<&str>,
        receipt: &ForkManyStorageReceipt,
    ) -> Result<(), NodeError> {
        // Serialize with release so that a replay cannot resurrect a deleted branch.
        let lock = self.job_lock(format!("release:{}", id.0)).await;
        let _guard = lock.lock().await;
        self.check_runtime_admission(id)?;
        if self.journal.runtime_fenced(id)? {
            return Err(NodeError::AdmissionClosed(id.0.clone()));
        }
        let mut record = self
            .journal
            .get_capsule(id)?
            .ok_or_else(|| NodeError::NotFound(id.0.clone()))?;
        if record.lifecycle == CapsuleLifecycle::Released {
            return Err(NodeError::AdmissionClosed(id.0.clone()));
        }
        if record.namespace != receipt.fork_key.namespace
            || record.epoch != epoch
            || record.branch.generation_id != generation
        {
            return Err(NodeError::Shim("fork-many branch identity mismatch".into()));
        }
        if let Some(token) = token {
            self.install_capsule_token(id, token)?;
        }
        let existing = self
            .capsules
            .read()
            .await
            .get(id)
            .map(|cap| (cap.shim.clone(), cap.admission_open));
        if record.lifecycle == CapsuleLifecycle::Ready
            && existing.as_ref().is_some_and(|(_, open)| *open)
        {
            return Ok(());
        }
        let branch = &record.branch;
        let handle = self.substrate.recover_branch(branch).await?;
        if !handle.branch.workspace_dir.is_dir() || !handle.branch.home_dir.is_dir() {
            return Err(NodeError::Shim(
                "fork-many branch filesystem unavailable".into(),
            ));
        }
        let spec = self
            .journal
            .runtime_spec(id)?
            .ok_or_else(|| NodeError::Shim("missing original CapsuleSpec".into()))?;
        let shim = match existing {
            Some((shim, _)) => shim,
            None => {
                let dir = self.runtime_dir.join("shims").join(&id.0);
                let shim = self
                    .start_or_attach_capsule_shim(
                        id.clone(),
                        record.namespace.clone(),
                        epoch,
                        &spec.agent.driver,
                        branch.workspace_dir.clone(),
                        branch.home_dir.clone(),
                        &dir,
                        true,
                    )
                    .await?;
                let pins = self
                    .image_store
                    .pin_layers_by_paths(&branch.lower_dirs_top_first);
                self.capsules.write().await.insert(
                    id.clone(),
                    LiveCapsuleState {
                        handle: handle.clone(),
                        spec,
                        namespace: record.namespace.clone(),
                        budget_pool_id: record.budget_pool_id.clone(),
                        epoch,
                        lifecycle: record.lifecycle,
                        admission_open: false,
                        in_flight_ops: 0,
                        shim: shim.clone(),
                        last_checkpoint: record.last_checkpoint.clone(),
                        pinned_layer_digests: pins,
                    },
                );
                shim
            }
        };
        shim.resume(
            &receipt.checkpoint,
            &BranchContext {
                capsule_id: id.clone(),
                epoch,
                workspace_dir: branch.workspace_dir.clone(),
                home_dir: branch.home_dir.clone(),
            },
        )
        .await?;
        let result = async {
            // The activation lease binds the resident container using the live handle.
            if let Some(cap) = self.capsules.write().await.get_mut(id) {
                cap.handle = handle;
            }
            let _lease = self.lock_activation_lease(id).await?;
            if shim.is_detached() {
                let target = self
                    .container_exec_target(id, self.runtime.get().is_some())
                    .await?;
                shim.set_container_target(target).await?;
            }
            self.broker.set_admission_open(id, true).await?;
            self.hub.set_admission_open(id, true).await?;
            if !tokio::time::timeout(Duration::from_secs(1), self.verify_child_broker_ready(id, token)).await.unwrap_or(false) {
                return Err(NodeError::Shim(
                    "fork-many child broker readiness probe failed".into(),
                ));
            }
            self.check_runtime_admission(id)?;
            record.lifecycle = CapsuleLifecycle::Ready;
            self.journal.upsert_capsule(&record)?;
            Ok::<(), NodeError>(())
        }
        .await;
        if let Err(e) = result {
            let _ = self.broker.set_admission_open(id, false).await;
            let _ = self.hub.set_admission_open(id, false).await;
            return Err(e);
        }
        if let Some(cap) = self.capsules.write().await.get_mut(id) {
            cap.lifecycle = CapsuleLifecycle::Ready;
            cap.admission_open = true;
        }
        self.activity.register(id.clone(), now_ms());
        if id != &receipt.parent_id {
            shim.push_event(KaryonEventPayload::ForkReady {
                fork_key: receipt.fork_key.clone(),
                child_id: id.clone(),
            });
        }
        Ok(())
    }
}
