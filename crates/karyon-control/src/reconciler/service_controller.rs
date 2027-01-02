use super::service_ledger::{Binding, BindingKey, Retirement, ServiceCommand};
#[cfg(target_os = "linux")]
use crate::idle_timer;
use crate::{CommandOutput, ControlCommand, ControlError, ControlService};
use karyon_schema::{CapsuleId, CapsuleLifecycle, NodeId};
use rusqlite::{OptionalExtension, params};
use std::{
    collections::HashSet,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::task::JoinSet;

impl ControlService {
    pub(crate) async fn service_command(
        &self,
        cmd: ServiceCommand,
    ) -> Result<CommandOutput, ControlError> {
        self.propose(ControlCommand::Service(Box::new(cmd))).await
    }

    pub fn start_service_controller(self: &Arc<Self>) {
        if self.service_controller_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut in_flight = HashSet::new();
            let mut work = JoinSet::new();
            let mut releasing = HashSet::new();
            let mut cleanup = JoinSet::new();
            let mut next_scan = tokio::time::Instant::now();
            let wake = Arc::new(tokio::sync::Notify::new());
            #[cfg(target_os = "linux")]
            let timer = idle_timer::IdleTimer::new().ok();
            loop {
                let wait = async {
                    #[cfg(target_os = "linux")]
                    if let Some(timer) = &timer {
                        match timer.wait_until(next_scan).await {
                            Ok(()) => return,
                            Err(error) => {
                                tracing::warn!(%error, "AgentService deadline timer failed")
                            }
                        }
                    }
                    tokio::time::sleep_until(next_scan).await;
                };
                tokio::select! {
                    _ = wait => {},
                    _ = wake.notified() => {},
                }
                let scan_start = tokio::time::Instant::now();
                next_scan = scan_start + Duration::from_millis(20);
                let Some(svc) = weak.upgrade() else { break };
                while let Some(Ok(key)) = work.try_join_next() {
                    in_flight.remove(&key);
                }
                while let Some(Ok(cid)) = cleanup.try_join_next() {
                    releasing.remove(&cid);
                }
                if !svc.is_workload_leader() {
                    continue;
                }
                let now_us = svc.engine().clock().now_us();
                let now = now_us / 1_000;
                if let Ok(bindings) = svc.engine().service_work() {
                    for (key, binding, deleted, ttl) in bindings {
                        let expired = binding.node_id.as_ref().is_some_and(|n| {
                            !svc.node_lease_valid(n)
                                || svc
                                    .engine()
                                    .get_node_epoch(n)
                                    .is_ok_and(|current| current != binding.node_epoch)
                        });
                        let idle = now.saturating_sub(binding.updated_at_ms) >= ttl as i64;
                        if !deleted
                            && !expired
                            && !binding.migration_requested
                            && !idle
                            && binding.node_id.is_some()
                            && binding.ack_seq == binding.received_seq
                        {
                            let deadline = binding.updated_at_ms.saturating_add(ttl as i64);
                            let target = if binding.idle_expires_at_ms.is_some()
                                && !binding.idle_sealed
                            {
                                deadline.saturating_sub(super::service_ledger::IDLE_SEAL_LEAD_MS)
                            } else {
                                deadline
                            };
                            let remaining_us = target.saturating_mul(1_000).saturating_sub(now_us);
                            if remaining_us <= 0 {
                                let task_key = (key.clone(), binding.epoch, false);
                                if in_flight.insert(task_key.clone()) {
                                    let ctl = svc.clone();
                                    let wake = wake.clone();
                                    work.spawn(async move {
                                        let _ = ctl
                                            .service_command(ServiceCommand::SealIdle {
                                                key,
                                                epoch: binding.epoch,
                                                ack: binding.ack_seq,
                                                expires_at_ms: deadline,
                                            })
                                            .await;
                                        wake.notify_one();
                                        task_key
                                    });
                                }
                                continue;
                            }
                            next_scan = next_scan.min(
                                scan_start + Duration::from_micros(remaining_us.max(1) as u64),
                            );
                            continue;
                        }
                        if !expired
                            && !deleted
                            && binding
                                .node_id
                                .as_ref()
                                .is_some_and(|n| !svc.is_node_connected(n))
                        {
                            continue;
                        }
                        // A pending RunTurn from an expired Epoch must not hold up its replacement.
                        let task_key = (key.clone(), binding.epoch, expired);
                        if !in_flight.insert(task_key.clone()) {
                            continue;
                        }
                        let ctl = svc.clone();
                        let wake = wake.clone();
                        work.spawn(async move {
                            if let Err(error) = ctl
                                .reconcile_binding(key, binding, deleted, expired, idle)
                                .await
                            {
                                tracing::debug!(%error,"AgentService step will retry");
                            } else {
                                wake.notify_one();
                            }
                            task_key
                        });
                    }
                }
                if let Ok(retired) = svc.engine().retired_service_capsules() {
                    for (cid, node, ns) in retired {
                        if !svc.is_node_connected(&node) || !releasing.insert(cid.clone()) {
                            continue;
                        }
                        let ctl = svc.clone();
                        cleanup.spawn(async move {
                            if ctl.release_capsule(&cid, &ns).await.is_ok() {
                                let _ = ctl
                                    .service_command(ServiceCommand::Released {
                                        capsule: cid.clone(),
                                    })
                                    .await;
                            }
                            cid
                        });
                    }
                }
            }
        });
    }

    async fn reconcile_binding(
        &self,
        key: BindingKey,
        binding: Binding,
        deleted: bool,
        expired: bool,
        idle: bool,
    ) -> Result<(), ControlError> {
        let epoch = binding.epoch;
        let rotate = |reason| ServiceCommand::Rotate {
            key: key.clone(),
            epoch,
            reason,
        };
        if deleted || expired || binding.migration_requested {
            if binding.migration_requested && !expired && !deleted {
                // Keep the active Capsule until a healthy replacement is schedulable.
                let view = self.engine().service_view(&key.owner)?;
                self.pick_node_for_spec(&view.spec.template)?;
            }
            self.service_command(rotate(if deleted {
                Retirement::Delete
            } else {
                Retirement::Migrate
            }))
            .await?;
        } else if binding.node_id.is_none() {
            let request = key.acquire_key(epoch)?;
            let prior=self.engine().with_conn(|db|Ok(db.query_row("SELECT c.capsule_id,c.node_id,c.lifecycle,c.created_at_ms
                    FROM capsules c JOIN acquire_requests a USING(capsule_id) WHERE a.namespace=? AND a.request_id=?",
                params![key.owner.namespace.0,request],|r|Ok((CapsuleId::new(r.get::<_,String>(0)?),NodeId::new(r.get::<_,String>(1)?),r.get::<_,String>(2)?,r.get::<_,i64>(3)?))).optional()?))?;
            let (capsule, node) = if let Some((cid, node, life, created)) = prior {
                if life != "Ready" {
                    // Allow the previous leader's in-flight Acquire to complete; reclaim a failed or abandoned intent.
                    if life != "Acquiring"
                        || !self.node_lease_valid(&node)
                        || self.engine().clock().now_ms().saturating_sub(created) > 60_000
                    {
                        self.service_command(rotate(Retirement::Migrate)).await?;
                    }
                    return Ok(());
                }
                (cid, node)
            } else {
                let view = self.engine().service_view(&key.owner)?;
                let mut spec = view.spec.template;
                spec.budget_pool_id = Some(view.budget_pool_id);
                let cap = self
                    .acquire_with_epoch(Some(request), spec, epoch)
                    .await?
                    .record;
                if cap.lifecycle != CapsuleLifecycle::Ready {
                    return Err(ControlError::InvalidState(
                        "AgentService Acquire is not Ready".into(),
                    ));
                }
                (cap.capsule_id, cap.node_id)
            };
            self.service_command(ServiceCommand::Bind {
                key,
                epoch,
                capsule,
                node,
            })
            .await?;
        } else if binding.ack_seq < binding.received_seq {
            let capsule = binding.capsule_id.ok_or_else(|| {
                ControlError::InvalidState("bound AgentService has no Capsule".into())
            })?;
            // Linux limits a single execve argument to 128 KiB on the supported 4 KiB
            // page kernels. Leave room for the delivery envelope and the Dedup Key.
            let mut batch = Vec::new();
            let mut batch_bytes = 0;
            for alert in self.engine().service_alert_batch(&key, binding.ack_seq)? {
                let bytes = serde_json::to_vec(&alert)?.len() + 1;
                if !batch.is_empty() && batch_bytes + bytes > 64 * 1024 {
                    break;
                }
                batch.push(alert);
                batch_bytes += bytes;
            }
            let through = batch
                .last()
                .ok_or_else(|| ControlError::InvalidState("AgentService inbox cursor gap".into()))?
                .seq;
            let prompt = serde_json::to_string(
                &serde_json::json!({"serviceId":key.owner.service,"dedupKey":key.dedup,"epoch":epoch,"alerts":batch}),
            )?;
            let delivery = karyon_schema::ServiceDelivery { epoch, through };
            self.dispatch_turn(&capsule, prompt, None, Some(delivery), None)
                .await?;
            if !self.is_workload_leader()
                || !binding
                    .node_id
                    .as_ref()
                    .is_some_and(|node| self.node_lease_valid(node))
            {
                return Err(ControlError::Conflict(
                    "delivery authority expired during RunTurn".into(),
                ));
            }
            self.service_command(ServiceCommand::Ack {
                key,
                epoch,
                previous: binding.ack_seq,
                through,
            })
            .await?;
        } else if idle {
            let cmd = if binding.idle_expires_at_ms.is_some() {
                ServiceCommand::SweepIdle
            } else {
                // A drained binding written by a version predating committed idle deadlines.
                rotate(Retirement::Idle)
            };
            self.service_command(cmd).await?;
        }
        Ok(())
    }

    pub async fn migrate_services_from(&self, node: &NodeId) -> Result<(), ControlError> {
        let mut targets = Vec::new();
        for (key, binding, _, _) in self.engine().service_work()? {
            let acquiring_on_node = if binding.node_id.is_none() {
                self.engine().with_conn(|db| Ok(db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM acquire_requests a JOIN capsules c USING(capsule_id)
                     WHERE a.namespace=? AND a.request_id=? AND c.node_id=?)",
                    params![key.owner.namespace.0,key.acquire_key(binding.epoch)?,node.0], |r|r.get::<_,bool>(0)
                )?))?
            } else {
                false
            };
            if binding.node_id.as_ref() == Some(node) || acquiring_on_node {
                targets.push((key, binding.epoch));
            }
        }
        if !targets.is_empty() {
            self.service_command(ServiceCommand::RequestDrain { node: node.clone() })
                .await?;
        }
        loop {
            let work = self.engine().service_work()?;
            let waiting = targets.iter().any(|(key, epoch)| {
                work.iter().any(|(k, b, _, _)| {
                    k == key && (b.epoch <= *epoch || b.node_id.as_ref().is_none_or(|n| n == node))
                })
            });
            let retired = self.engine().retired_service_capsules()?;
            if !waiting && !retired.iter().any(|(_, n, _)| n == node) {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}
