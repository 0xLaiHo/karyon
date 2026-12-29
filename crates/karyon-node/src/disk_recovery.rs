use super::*;
use karyon_schema::CapsuleDiskRecovery;

impl KaryonNode {
    fn recovery_proof(
        &self,
        rec: &JournalCapsuleRecord,
        lease_epoch: Epoch,
    ) -> CapsuleDiskRecovery {
        CapsuleDiskRecovery {
            disk_id: self.instance_id.clone(),
            lease_epoch,
            capsule_id: rec.capsule_id.clone(),
            capsule_epoch: rec.epoch,
            generation_id: rec.branch.generation_id.clone(),
            namespace: rec.namespace.clone(),
            budget_pool_id: rec.budget_pool_id.clone(),
        }
    }

    pub(in crate::daemon) async fn publish_disk_recovery(
        &self,
        epoch: Epoch,
        tx: &UnboundedSender<NodeToControlFrame>,
        unconfirmed: &mut HashSet<CapsuleId>,
    ) -> Result<(), NodeError> {
        let mut requests = Vec::new();
        if let Some(rt) = self.runtime.get() {
            if !self.has_recovery_lease(rt, epoch)? {
                return Err(NodeError::Shim("no current disk recovery lease".into()));
            }
            let candidates = rt
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .boot_fenced
                .clone();
            for id in candidates {
                if let Some(rec) = self.journal.get_capsule(&id)?
                    && rec.lifecycle == CapsuleLifecycle::Ready
                {
                    requests.push(NodeToControlFrame::RequestCapsuleDiskRecovery {
                        recovery: self.recovery_proof(&rec, epoch),
                    });
                }
            }
        }
        for frame in requests {
            let _ = tx.send(frame);
        }
        for id in unconfirmed.clone() {
            let Some(rec) = self.journal.get_capsule(&id)? else {
                unconfirmed.remove(&id);
                continue;
            };
            if rec.lifecycle == CapsuleLifecycle::Released {
                unconfirmed.remove(&id);
                continue;
            }
            if !self.disk_branch_is_ready(&rec).await? {
                continue;
            }
            let _ = tx.send(NodeToControlFrame::CapsuleDiskReady {
                recovery: self.recovery_proof(&rec, epoch),
            });
        }
        Ok(())
    }

    pub(in crate::daemon) async fn disk_branch_is_ready(
        &self,
        rec: &JournalCapsuleRecord,
    ) -> Result<bool, NodeError> {
        if rec.lifecycle != CapsuleLifecycle::Ready
            || self.journal.runtime_fenced(&rec.capsule_id)?
            || self.check_runtime_admission(&rec.capsule_id).is_err()
        {
            return Ok(false);
        }
        if let Some(group) = self.substrate.capsule_cgroup(&rec.capsule_id)
            && !std::fs::read_to_string(group.join("cgroup.freeze")).is_ok_and(|v| v.trim() == "0")
        {
            return Ok(false);
        }
        let caps = self.capsules.read().await;
        let Some(cap) = caps.get(&rec.capsule_id) else { return Ok(false); };
        if cap.lifecycle != CapsuleLifecycle::Ready || !cap.admission_open
            || cap.epoch != rec.epoch || cap.handle.branch.generation_id != rec.branch.generation_id
            || !cap.handle.branch.workspace_dir.is_dir() || !cap.handle.branch.home_dir.is_dir()
        {
            return Ok(false);
        }
        #[cfg(unix)]
        {
            let shim = cap.shim.clone();
            drop(caps);
            if shim.detached_client().is_some() {
                return Ok(tokio::time::timeout(Duration::from_secs(1), shim.verify_shim_sock())
                    .await
                    .is_ok_and(|reply| reply.is_ok_and(|s| s.shim_instance_id == shim.shim_instance_id())));
            }
        }
        Ok(true)
    }

    fn has_recovery_lease(&self, rt: &NodeRuntime, epoch: Epoch) -> Result<bool, NodeError> {
        let state = rt.state.lock().unwrap_or_else(|e| e.into_inner());
        Ok(state.open
            && !state.drained
            && !rt.fencer.deadline_elapsed()
            && rt.fencer.is_admission_open()
            && self
                .journal
                .runtime_lease()?
                .is_some_and(|(e, deadline)| e == epoch && deadline > now_ms()))
    }

    pub(in crate::daemon) fn batch_disk_lease(
        &self,
        batch: &JournalForkManyRecord,
        epoch: Epoch,
    ) -> Result<Option<(String, Epoch)>, NodeError> {
        let Some(rt) = self.runtime.get() else { return Ok(None); };
        if !self.has_recovery_lease(rt, epoch)? {
            return Ok(None);
        }
        let r = &batch.receipt;
        let members = std::iter::once((&r.parent_id, r.parent_epoch, &r.parent_next_generation_id))
            .chain(r.child_ids.iter().zip(&batch.child_epochs).zip(&r.child_generation_ids)
                .map(|((id, epoch), generation)| (id, *epoch, generation)));
        let mut fenced = false;
        for (id, branch_epoch, generation) in members {
            let Some(rec) = self.journal.get_capsule(id)? else { return Ok(None); };
            if rec.epoch != branch_epoch || rec.namespace != r.fork_key.namespace ||
                rec.branch.generation_id != *generation {
                return Ok(None);
            }
            fenced |= self.journal.runtime_fenced(id)?;
        }
        Ok(fenced.then(|| (self.instance_id.clone(), epoch)))
    }

    pub(in crate::daemon) fn validate_batch_recovery_lease(
        &self,
        grant: &karyon_schema::ForkManyDiskRecovery,
    ) -> Result<(), NodeError> {
        let Some(rt) = self.runtime.get() else { return Err(NodeError::Shim("missing batch lease fencer".into())); };
        if self.instance_id != grant.disk_id || !self.has_recovery_lease(rt, grant.lease_epoch)? {
            return Err(NodeError::Shim("stale batch disk recovery lease".into()));
        }
        Ok(())
    }

    pub(in crate::daemon) async fn restore_batch_fence(
        &self,
        grant: &karyon_schema::ForkManyDiskRecovery,
        id: &CapsuleId,
        epoch: Epoch,
        generation: &str,
        namespace: &Namespace,
        token: &str,
    ) -> Result<(), NodeError> {
        if !self.journal.runtime_fenced(id)? {
            return Ok(());
        }
        let rec = self.journal.get_capsule(id)?.ok_or_else(|| NodeError::NotFound(id.0.clone()))?;
        if rec.epoch != epoch || rec.namespace != *namespace || rec.branch.generation_id != generation
            || self.instance_id != grant.disk_id {
            return Err(NodeError::AdmissionClosed(id.0.clone()));
        }
        self.restore_fenced_record(&self.recovery_proof(&rec, grant.lease_epoch), token, true).await
    }

    pub(in crate::daemon) async fn restore_fenced_capsule(
        &self,
        recovery: &CapsuleDiskRecovery,
        token: &str,
    ) -> Result<(), NodeError> {
        self.restore_fenced_record(recovery, token, false).await
    }

    async fn restore_fenced_record(
        &self,
        recovery: &CapsuleDiskRecovery,
        token: &str,
        staged_batch: bool,
    ) -> Result<(), NodeError> {
        let rt = self
            .runtime
            .get()
            .ok_or_else(|| NodeError::Shim("disk recovery requires the lease fencer".into()))?;
        let id = &recovery.capsule_id;
        let release = self.job_lock(format!("release:{}", id.0)).await;
        let _guard = release.lock().await;
        let rec = self
            .journal
            .get_capsule(id)?
            .ok_or_else(|| NodeError::NotFound(id.0.clone()))?;
        let eligible = if staged_batch {
            matches!(rec.lifecycle, CapsuleLifecycle::Ready | CapsuleLifecycle::Recovering | CapsuleLifecycle::Forking)
                && self.journal.runtime_fenced(id)?
        } else {
            rec.lifecycle == CapsuleLifecycle::Ready && rt.state.lock().unwrap_or_else(|e| e.into_inner()).boot_fenced.contains(id)
        };
        if !eligible
            || id.0.starts_with("verifier_job_")
            || self.recovery_proof(&rec, recovery.lease_epoch) != *recovery
            || !self.has_recovery_lease(rt, recovery.lease_epoch)?
        {
            return Err(NodeError::AdmissionClosed(id.0.clone()));
        }
        let claims = self.broker.verifier().verify(token, now_ms())?;
        if claims.sub != *id
            || claims.epoch != rec.epoch
            || claims.namespace != rec.namespace
            || claims.budget_pool_id != rec.budget_pool_id
        {
            return Err(NodeError::AdmissionClosed(id.0.clone()));
        }
        let spec = self
            .journal
            .runtime_spec(id)?
            .ok_or_else(|| NodeError::Shim("missing original runtime specification".into()))?;
        let cg = self
            .substrate
            .capsule_cgroup(id)
            .ok_or_else(|| NodeError::Shim("missing recovery cgroup".into()))?;
        self.substrate.restore_resource_limits(id, &spec)?;
        // A previous process may have been suspended halfway through a tool call. Retire the
        // entire old process tree while frozen. Only a new shim may use the recovered files.
        std::fs::write(cg.join("cgroup.kill"), "1")?;
        let until = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            let events = std::fs::read_to_string(cg.join("cgroup.events"))?;
            if events.lines().any(|line| line.trim() == "populated 0") {
                break;
            }
            if tokio::time::Instant::now() >= until {
                return Err(NodeError::Shim("old Capsule cgroup still populated".into()));
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Keep all admission closed while restoring. The lease is re-checked under the
        // fencer lock before making the newly built branch visible.
        std::fs::write(cg.join("cgroup.freeze"), "0")?;
        if let Some(previous) = self.capsules.write().await.remove(id) {
            self.image_store
                .release_layer_pin(&previous.pinned_layer_digests);
        }
        self.install_capsule_token(id, token)?;
        self.restore_capsule_record(rec, false, false).await?;
        let granted = async {
            let _transition = rt.lease_update.lock().await;
            if !self.has_recovery_lease(rt, recovery.lease_epoch)? {
                return Err(NodeError::AdmissionClosed(id.0.clone()));
            }
            if staged_batch {
                // Batch activation still owns the checkpoint resume, the Broker probe and
                // the all-members Ready receipt. Keep this replacement shim closed until then.
                self.journal.clear_runtime_fence(id)?;
                rt.forget_capsule(id);
                return Ok(());
            }
            self.broker.set_admission_open(id, true).await?;
            self.hub.set_admission_open(id, true).await?;
            if !tokio::time::timeout(
                Duration::from_secs(1),
                self.verify_child_broker_ready(id, Some(token)),
            )
            .await
            .unwrap_or(false)
            {
                return Err(NodeError::Shim("restored Broker failed probe".into()));
            }
            if !self.has_recovery_lease(rt, recovery.lease_epoch)? {
                return Err(NodeError::AdmissionClosed(id.0.clone()));
            }
            let mut caps = self.capsules.write().await;
            let cap = caps
                .get_mut(id)
                .ok_or_else(|| NodeError::NotFound(id.0.clone()))?;
            self.journal.clear_runtime_fence(id)?;
            rt.forget_capsule(id);
            cap.admission_open = true;
            Ok(())
        }
        .await;
        if granted.is_err() {
            self.broker.fence_capsule(id).await;
            self.hub.fence_capsule(id).await;
            let _ = std::fs::write(cg.join("cgroup.freeze"), "1");
        }
        granted
    }
}
