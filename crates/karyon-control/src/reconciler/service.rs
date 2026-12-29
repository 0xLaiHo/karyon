use crate::ControlError;
use crate::command::ControlCommand;
use crate::service::ControlService;
use crate::store::StateEngine;
use async_trait::async_trait;
use karyon_schema::{
    AgentServiceSpec, BudgetPoolId, BudgetPoolSpec, CapsuleId, CapsuleSpec, Namespace,
    PricingCatalog, WorkloadId,
};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use std::sync::Arc;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ServiceAlertEvent {
    pub event_id: String,
    pub dedup_key: String,
    pub payload: Value,
    pub received_at_ms: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum CoalesceOutcome {
    /// No active Capsule existed for `(Namespace, service_id, dedup_key)`; elected & spawned one.
    SpawnedNew {
        capsule_id: CapsuleId,
        budget_pool_id: BudgetPoolId,
    },
    /// An active Capsule already owned `(Namespace, service_id, dedup_key)`; appended alert to its
    /// active inbox for follow-up coalescing without spawning a duplicate Capsule.
    CoalescedIntoActive {
        capsule_id: CapsuleId,
        budget_pool_id: BudgetPoolId,
        inbox_depth: usize,
        total_coalesced: u64,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ServiceBindingState {
    pub namespace: Namespace,
    pub service_id: WorkloadId,
    pub dedup_key: String,
    pub capsule_id: CapsuleId,
    pub budget_pool_id: BudgetPoolId,
    pub active: bool,
    pub coalesced_count: u64,
}

/// Pluggable execution runtime for spawning and releasing `AgentService` Capsules.
#[async_trait]
pub trait ServiceCapsuleRuntime: Send + Sync {
    async fn spawn_service_capsule(
        &self,
        capsule_id: CapsuleId,
        spec: CapsuleSpec,
        budget_pool_id: BudgetPoolId,
    ) -> Result<CapsuleId, ControlError>;

    async fn release_service_capsule(
        &self,
        capsule_id: &CapsuleId,
        namespace: &Namespace,
    ) -> Result<(), ControlError>;
}

/// Production adapter wiring `AgentServiceReconciler` directly to `ControlService`.
pub struct ControlServiceRuntime {
    service: Arc<ControlService>,
}

impl ControlServiceRuntime {
    pub fn new(service: Arc<ControlService>) -> Self {
        Self { service }
    }
}

#[async_trait]
impl ServiceCapsuleRuntime for ControlServiceRuntime {
    async fn spawn_service_capsule(
        &self,
        _capsule_id: CapsuleId,
        mut spec: CapsuleSpec,
        budget_pool_id: BudgetPoolId,
    ) -> Result<CapsuleId, ControlError> {
        spec.budget_pool_id = Some(budget_pool_id);
        let resp = self.service.acquire_capsule(spec).await?;
        Ok(resp.record.capsule_id)
    }

    async fn release_service_capsule(
        &self,
        capsule_id: &CapsuleId,
        namespace: &Namespace,
    ) -> Result<(), ControlError> {
        let _ = self.service.release_capsule(capsule_id, namespace).await?;
        Ok(())
    }
}

/// Reconciles `AgentService` events by atomically electing strictly ONE active Capsule per
/// `(Namespace, service_id, dedup_key)` in Control's `SQLite WAL FULL` `StateEngine`, coalescing
/// follow-up alerts into that Capsule's active inbox, and tracking cumulative spending under one
/// shared `BudgetPool` (Design Spec §4.7, Plan Task 10).
pub struct AgentServiceReconciler {
    engine: Arc<StateEngine>,
    runtime: Arc<dyn ServiceCapsuleRuntime>,
}

impl AgentServiceReconciler {
    pub fn new(engine: Arc<StateEngine>, runtime: Arc<dyn ServiceCapsuleRuntime>) -> Self {
        Self { engine, runtime }
    }

    /// Evaluates a simple template `dedup_key_expression` such as `payload.alertId` or
    /// `{{alert.fingerprint}}` against an incoming JSON payload.
    pub fn extract_dedup_key(expr: &str, payload: &Value) -> String {
        dedup_key(expr, payload).unwrap_or_else(|| expr.to_owned())
    }

    /// Atomically handles an incoming event for `(spec.namespace, spec.workload_id, dedup_key)`:
    /// - If no active Capsule holds the `(Namespace, service_id, dedup_key)` slot, atomically
    ///   claims the slot in SQLite `WAL FULL`, creates/reuses the cumulative `BudgetPool`, and
    ///   spawns strictly ONE Capsule.
    /// - If an active Capsule already owns the slot, coalesces the event into its active inbox
    ///   without spawning any additional Capsule (10-burst deduplication!).
    pub async fn ingest_event(
        &self,
        spec: &AgentServiceSpec,
        event: ServiceAlertEvent,
        cumulative_budget_micro_usd: u64,
    ) -> Result<CoalesceOutcome, ControlError> {
        let ns = &spec.namespace;
        let svc_id = &spec.workload_id;
        let dedup_key = event.dedup_key.clone();
        if dedup_key.trim().is_empty() {
            return Err(ControlError::BadRequest("empty dedup_key".into()));
        }

        let pool_id = spec
            .template
            .budget_pool_id
            .clone()
            .unwrap_or_else(|| BudgetPoolId::new(format!("svc_pool_{}_{}", ns.0, svc_id.0)));

        // Ensure cumulative shared BudgetPool exists durably in Control StateEngine
        let _ = self.engine.apply(ControlCommand::CreateBudgetPool {
            spec: BudgetPoolSpec {
                pool_id: pool_id.clone(),
                namespace: ns.clone(),
                max_cost_micro_usd: cumulative_budget_micro_usd,
                pricing_version: PricingCatalog::default_catalog().version,
            },
        })?;

        let preallocated_cap = CapsuleId::new(format!("cap_svc_{}", uuid::Uuid::new_v4().simple()));

        enum Election {
            Winner(CapsuleId, BudgetPoolId),
            Coalesced(CapsuleId, BudgetPoolId, u64),
        }

        // Single atomic SQLite IMMEDIATE transaction guarantees strictly ONE winner across
        // arbitrary concurrent bursts!
        let election = self.engine.with_tx(|tx, now_ms| {
            let existing: Option<(String, String, i64, i64)> = tx
                .query_row(
                    "SELECT capsule_id, budget_pool_id, active, coalesced_count
                     FROM service_binding_records
                     WHERE namespace = ?1 AND service_id = ?2 AND dedup_key = ?3",
                    params![ns.0, svc_id.0, dedup_key],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;

            let seq:u64=tx.query_row("SELECT COALESCE(MAX(seq),0)+1 FROM service_alert_inbox WHERE namespace=? AND service_id=? AND dedup_key=?",
                params![ns.0,svc_id.0,dedup_key],|r|r.get(0))?;
            tx.execute("INSERT INTO service_alert_inbox(namespace,service_id,dedup_key,seq,event_id,payload) VALUES(?,?,?,?,?,?)",
                params![ns.0,svc_id.0,dedup_key,seq,event.event_id,serde_json::to_string(&event)?])?;
            match existing {
                Some((cid, pid, active, count)) if active != 0 => {
                    let next_count = count.saturating_add(1);
                    tx.execute(
                        "UPDATE service_binding_records
                         SET coalesced_count = ?1, updated_at_ms = ?2
                         WHERE namespace = ?3 AND service_id = ?4 AND dedup_key = ?5",
                        params![next_count, now_ms, ns.0, svc_id.0, dedup_key],
                    )?;
                    Ok(Election::Coalesced(
                        CapsuleId::new(cid),
                        BudgetPoolId::new(pid),
                        next_count as u64,
                    ))
                }
                Some((_, pid, _, _)) => {
                    // Previously released -> re-activate with a fresh Capsule while keeping the
                    // SAME cumulative BudgetPool!
                    tx.execute(
                        "UPDATE service_binding_records
                         SET capsule_id = ?1, active = 1, coalesced_count = 1, updated_at_ms = ?2
                         WHERE namespace = ?3 AND service_id = ?4 AND dedup_key = ?5",
                        params![preallocated_cap.0, now_ms, ns.0, svc_id.0, dedup_key],
                    )?;
                    Ok(Election::Winner(preallocated_cap.clone(), BudgetPoolId::new(pid)))
                }
                None => {
                    tx.execute(
                        "INSERT INTO service_binding_records (
                            namespace, service_id, dedup_key, capsule_id, budget_pool_id,
                            active, coalesced_count, created_at_ms, updated_at_ms
                         ) VALUES (?1, ?2, ?3, ?4, ?5, 1, 1, ?6, ?6)",
                        params![
                            ns.0,
                            svc_id.0,
                            dedup_key,
                            preallocated_cap.0,
                            pool_id.0,
                            now_ms,
                        ],
                    )?;
                    Ok(Election::Winner(preallocated_cap.clone(), pool_id.clone()))
                }
            }
        })?;

        match election {
            Election::Coalesced(capsule_id, eff_pool, total_coalesced) => {
                let depth=self.engine.with_conn(|db| Ok(db.query_row("SELECT COUNT(*) FROM service_alert_inbox WHERE namespace=? AND service_id=? AND dedup_key=?",
                    params![ns.0,svc_id.0,dedup_key],|r|r.get(0))?))?;
                Ok(CoalesceOutcome::CoalescedIntoActive {
                    capsule_id,
                    budget_pool_id: eff_pool,
                    inbox_depth: depth,
                    total_coalesced,
                })
            }
            Election::Winner(chosen_cap_id, eff_pool) => {
                let mut cap_spec = spec.template.clone();
                cap_spec.namespace = ns.clone();
                cap_spec.budget_pool_id = Some(eff_pool.clone());

                match self
                    .runtime
                    .spawn_service_capsule(chosen_cap_id.clone(), cap_spec, eff_pool.clone())
                    .await
                {
                    Ok(actual_cap_id) => {
                        if actual_cap_id != chosen_cap_id {
                            let _ = self.engine.with_tx(|tx, now_ms| {
                                tx.execute(
                                    "UPDATE service_binding_records
                                     SET capsule_id = ?1, updated_at_ms = ?2
                                     WHERE namespace = ?3 AND service_id = ?4 AND dedup_key = ?5",
                                    params![actual_cap_id.0, now_ms, ns.0, svc_id.0, dedup_key],
                                )?;
                                Ok(())
                            });
                        }
                        Ok(CoalesceOutcome::SpawnedNew {
                            capsule_id: actual_cap_id,
                            budget_pool_id: eff_pool,
                        })
                    }
                    Err(err) => {
                        // Roll back active election slot so future retries can recover cleanly
                        let _ = self.engine.with_tx(|tx, now_ms| {
                            tx.execute(
                                "UPDATE service_binding_records
                                 SET active = 0, updated_at_ms = ?1
                                 WHERE namespace = ?2 AND service_id = ?3 AND dedup_key = ?4",
                                params![now_ms, ns.0, svc_id.0, dedup_key],
                            )?;
                            Ok(())
                        });
                        Err(err)
                    }
                }
            }
        }
    }

    /// Drains all queued inbox follow-up events for an active `(Namespace, service_id, dedup_key)`.
    pub fn drain_inbox(
        &self,
        namespace: &Namespace,
        service_id: &WorkloadId,
        dedup_key: &str,
    ) -> Vec<ServiceAlertEvent> {
        self.engine.with_tx(|tx,_| {
            let args=params![namespace.0,service_id.0,dedup_key];
            let mut stmt=tx.prepare("SELECT payload FROM service_alert_inbox WHERE namespace=? AND service_id=? AND dedup_key=? ORDER BY seq")?;
            let raw=stmt.query_map(args,|r|r.get::<_,String>(0))?.collect::<Result<Vec<_>,_>>()?;
            let events=raw.iter().map(|text|serde_json::from_str(text)).collect::<Result<Vec<_>,_>>()?;
            tx.execute("DELETE FROM service_alert_inbox WHERE namespace=? AND service_id=? AND dedup_key=?",args)?;
            Ok(events)
        }).unwrap_or_default()
    }

    /// Marks the active `(Namespace, service_id, dedup_key)` Capsule idle-released once its inbox
    /// is drained, logically releasing the Capsule and returning the service slot to `IdleZero`.
    pub async fn release_when_idle(
        &self,
        namespace: &Namespace,
        service_id: &WorkloadId,
        dedup_key: &str,
    ) -> Result<Option<CapsuleId>, ControlError> {
        let active_cap: Option<CapsuleId> = self.engine.with_tx(|tx, now_ms| {
            let pending:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM service_alert_inbox WHERE namespace=? AND service_id=? AND dedup_key=?)",
                params![namespace.0,service_id.0,dedup_key],|r|r.get(0))?;
            if pending {return Err(ControlError::Conflict("AgentService has pending follow-up events".into()));}
            let cid: Option<String> = tx
                .query_row(
                    "SELECT capsule_id FROM service_binding_records
                     WHERE namespace = ?1 AND service_id = ?2 AND dedup_key = ?3 AND active = 1",
                    params![namespace.0, service_id.0, dedup_key],
                    |r| r.get(0),
                )
                .optional()?;
            if cid.is_some() {
                tx.execute(
                    "UPDATE service_binding_records
                     SET active = 0, updated_at_ms = ?1
                     WHERE namespace = ?2 AND service_id = ?3 AND dedup_key = ?4",
                    params![now_ms, namespace.0, service_id.0, dedup_key],
                )?;
            }
            Ok(cid.map(CapsuleId::new))
        })?;

        if let Some(cid) = &active_cap {
            self.runtime.release_service_capsule(cid, namespace).await?;
            // Also release in StateEngine if registered there
            if self.engine.get_capsule(cid)?.is_some() {
                let _ = self.engine.apply(ControlCommand::ReleaseCapsule {
                    capsule_id: cid.clone(),
                    namespace: namespace.clone(),
                });
            }
        }
        Ok(active_cap)
    }

    pub fn get_binding(
        &self,
        namespace: &Namespace,
        service_id: &WorkloadId,
        dedup_key: &str,
    ) -> Result<Option<ServiceBindingState>, ControlError> {
        self.engine.with_conn(|conn| {
            let row: Option<(String, String, i64, i64)> = conn
                .query_row(
                    "SELECT capsule_id, budget_pool_id, active, coalesced_count
                     FROM service_binding_records
                     WHERE namespace = ?1 AND service_id = ?2 AND dedup_key = ?3",
                    params![namespace.0, service_id.0, dedup_key],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            Ok(row.map(|(cid, pid, act, cnt)| ServiceBindingState {
                namespace: namespace.clone(),
                service_id: service_id.clone(),
                dedup_key: dedup_key.to_owned(),
                capsule_id: CapsuleId::new(cid),
                budget_pool_id: BudgetPoolId::new(pid),
                active: act != 0,
                coalesced_count: cnt.max(0) as u64,
            }))
        })
    }

    pub fn cumulative_budget_spent_and_held(
        &self,
        pool_id: &BudgetPoolId,
    ) -> Result<(u64, u64), ControlError> {
        let st = self
            .engine
            .get_budget_pool_state(pool_id)?
            .ok_or_else(|| ControlError::NotFound(pool_id.0.clone()))?;
        Ok((st.spent_micro_usd, st.held_micro_usd))
    }
}

pub(crate) fn dedup_key(expr: &str, payload: &Value) -> Option<String> {
    let expression = expr
        .trim()
        .trim_start_matches("{{")
        .trim_end_matches("}}")
        .trim();
    let path = expression.strip_prefix("payload.").unwrap_or(expression);
    let value = path.split('.').try_fold(payload, |v, part| v.get(part))?;
    match value {
        Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}
