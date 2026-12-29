use crate::{
    CommandOutput, ControlCommand, ControlError, ControlService, NodeCapacitySnapshot, NodeTaint,
    StateEngine,
};
use karyon_schema::{CapsuleLifecycle, Epoch, NODE_LEASE_TTL_MS, NodeId, NodeTelemetry};
use rusqlite::{Connection, OptionalExtension, params};
use std::{collections::HashMap, time::Duration};

pub(crate) fn cordoned(conn: &Connection, node: &NodeId) -> Result<bool, ControlError> {
    Ok(conn
        .query_row(
            "SELECT cordoned FROM node_maintenance WHERE node_id=?1",
            [&node.0],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(false))
}

pub(crate) fn apply_cordon(
    conn: &Connection,
    node_id: NodeId,
    cordoned: bool,
) -> Result<CommandOutput, ControlError> {
    crate::recovery::require_live_storage(conn, &node_id)?;
    let count = conn.execute(
        "INSERT INTO node_maintenance(node_id,cordoned)
         SELECT node_id, ?2 FROM nodes WHERE node_id=?1
         ON CONFLICT(node_id) DO UPDATE SET cordoned=excluded.cordoned",
        params![node_id.0, cordoned],
    )?;
    if count == 0 {
        return Err(ControlError::NotFound(node_id.0));
    }
    if !cordoned {
        record_pool_state(conn, &node_id, false)?;
    }
    let warm_pool = read_pool_state(conn, &node_id)?;
    Ok(CommandOutput::NodeCordonSet {
        node_id,
        cordoned,
        warm_pool,
    })
}

fn record_pool_state(db: &Connection, id: &NodeId, paused: bool) -> Result<(), ControlError> {
    db.execute(
        "INSERT INTO node_warm_pool(node_id, revision, paused) VALUES(?1,1,?2)
         ON CONFLICT(node_id) DO UPDATE SET revision=revision+1,paused=excluded.paused
         WHERE node_warm_pool.paused!=excluded.paused",
        params![id.0, paused],
    )?;
    Ok(())
}

pub(crate) fn finish_drain(
    db: &Connection,
    node_id: NodeId,
) -> Result<CommandOutput, ControlError> {
    if !cordoned(db, &node_id)? {
        return Err(ControlError::Conflict(format!(
            "Node {node_id} was uncordoned during drain"
        )));
    }
    record_pool_state(db, &node_id, true)?;
    let warm_pool = read_pool_state(db, &node_id)?;
    Ok(CommandOutput::NodeCordonSet {
        node_id,
        cordoned: true,
        warm_pool,
    })
}

pub(crate) fn apply_renewal(
    conn: &Connection,
    node_id: NodeId,
    epoch: Epoch,
    sample: NodeTelemetry,
    now_ms: i64,
) -> Result<CommandOutput, ControlError> {
    crate::recovery::require_live_storage(conn, &node_id)?;
    let expires_at_ms = now_ms.saturating_add(NODE_LEASE_TTL_MS);
    let expired: bool = conn.query_row("SELECT EXISTS(SELECT 1 FROM node_leases WHERE node_id=? AND epoch=? AND expires_at_ms<=?)",
        params![node_id.0, epoch.0, now_ms], |row| row.get(0))?;
    if expired {
        crate::recovery::require_branch_confirmation(conn, &node_id)?;
    }
    let count = conn.execute("INSERT INTO node_leases(node_id,epoch,expires_at_ms,telemetry)
         SELECT node_id, epoch, ?3, ?4 FROM nodes WHERE node_id=?1 AND epoch=?2
         ON CONFLICT(node_id) DO UPDATE SET epoch=excluded.epoch, expires_at_ms=excluded.expires_at_ms,telemetry=excluded.telemetry",
         params![node_id.0,epoch.0,expires_at_ms,serde_json::to_string(&sample)?])?;
    if count == 0 {
        return Err(ControlError::StaleReceipt(format!(
            "Node {node_id} Lease {epoch}"
        )));
    }
    let warm_pool = read_pool_state(conn, &node_id)?;
    Ok(CommandOutput::NodeLeaseRenewed {
        expires_at_ms,
        warm_pool,
    })
}

fn read_pool_state(
    db: &Connection,
    node: &NodeId,
) -> Result<Option<karyon_schema::WarmPoolDirective>, ControlError> {
    Ok(db
        .query_row(
            "SELECT revision,paused FROM node_warm_pool WHERE node_id=?",
            [&node.0],
            |r| {
                Ok(karyon_schema::WarmPoolDirective {
                    revision: r.get(0)?,
                    paused: r.get(1)?,
                })
            },
        )
        .optional()?)
}

impl StateEngine {
    pub fn node_telemetry(&self) -> Result<HashMap<NodeId, NodeTelemetry>, ControlError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare("SELECT l.node_id, l.telemetry FROM node_leases l JOIN nodes n USING(node_id) WHERE l.epoch=n.epoch")?;
            let mut entries = HashMap::new();
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                entries.insert(NodeId::new(row.get::<_,String>(0)?), serde_json::from_str(&row.get::<_,String>(1)?)?);
            }
            Ok(entries)
        })
    }

    fn active_capsule_counts(&self) -> Result<HashMap<NodeId, usize>, ControlError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare("SELECT node_id,count(*) FROM capsules WHERE lifecycle != 'Released' GROUP BY node_id")?;
            Ok(stmt.query_map([],|r| Ok((NodeId::new(r.get::<_,String>(0)?),r.get(1)?)))?.collect::<Result<_,_>>()?)
        })
    }

    fn lease_deadline(&self, node: &NodeId) -> Result<Option<i64>, ControlError> {
        self.with_conn(|c| {
            Ok(c.query_row(
                "SELECT COALESCE(l.expires_at_ms,n.updated_at_ms+?2) FROM nodes n
             LEFT JOIN node_leases l ON l.node_id=n.node_id AND l.epoch=n.epoch WHERE n.node_id=?1
             AND NOT EXISTS (SELECT 1 FROM node_storage_losses x WHERE x.node_id=n.node_id)",
                params![node.0, NODE_LEASE_TTL_MS],
                |r| r.get(0),
            )
            .optional()?)
        })
    }
}

impl ControlService {
    pub fn node_lease_valid(&self, node: &NodeId) -> bool {
        self.engine()
            .lease_deadline(node)
            .ok()
            .flatten()
            .is_some_and(|end| self.engine().clock().now_ms() < end)
    }

    pub fn is_node_cordoned(&self, node: &NodeId) -> Result<bool, ControlError> {
        self.engine().with_conn(|c| cordoned(c, node))
    }

    pub fn list_node_capacities(&self) -> Vec<NodeCapacitySnapshot> {
        self.live_capacity_snapshots().unwrap_or_default()
    }

    pub(crate) fn live_capacity_snapshots(
        &self,
    ) -> Result<Vec<NodeCapacitySnapshot>, ControlError> {
        let mut configured: HashMap<_, _> = self
            .configured_node_capacities()
            .into_iter()
            .map(|s| (s.node_id.clone(), s))
            .collect();
        let mut samples = self.engine().node_telemetry()?;
        let counts = self.engine().active_capsule_counts()?;
        let mut nodes: std::collections::BTreeSet<_> =
            self.connected_node_ids().into_iter().collect();
        nodes.extend(
            samples
                .keys()
                .filter(|id| self.remote_gateway(id).is_some())
                .cloned(),
        );
        nodes
            .into_iter()
            .map(|id| {
                let sample = samples.remove(&id);
                let mut cap = configured
                    .remove(&id)
                    .unwrap_or_else(|| NodeCapacitySnapshot {
                        node_id: id.clone(),
                        cached_images: Default::default(),
                        cached_repos: Default::default(),
                        free_memory_mb: u64::MAX,
                        total_memory_mb: u64::MAX,
                        active_capsules: counts.get(&id).copied().unwrap_or(0),
                        taints: vec![],
                        online: !self.requires_node_telemetry() || sample.is_some(),
                        supports_hard_disk_quota: false,
                    });
                if let Some(t) = sample {
                    let pool_paused = t.warm_pool_paused;
                    cap.cached_images = t.cached_images.into_iter().collect();
                    cap.cached_repos = t.cached_repos.into_iter().collect();
                    cap.free_memory_mb = t.free_memory_mb;
                    cap.total_memory_mb = t.total_memory_mb;
                    cap.supports_hard_disk_quota = t.supports_hard_disk_quota;
                    cap.taints = t
                        .taints
                        .iter()
                        .filter_map(|s| match s.as_str() {
                            "MemoryPressure" => Some(NodeTaint::MemoryPressure),
                            "DiskPressure" => Some(NodeTaint::DiskPressure),
                            "ThinPoolMetadataPressure" => Some(NodeTaint::ThinPoolMetadataPressure),
                            _ => None,
                        })
                        .collect();
                    if pool_paused && !self.is_node_cordoned(&id)? {
                        cap.taints.push(NodeTaint::Cordoned);
                    }
                }
                cap.online &= self.node_lease_valid(&id);
                if self.is_node_cordoned(&id)? {
                    cap.taints.push(NodeTaint::Cordoned);
                }
                Ok(cap)
            })
            .collect()
    }

    pub async fn set_node_cordon(&self, node: &NodeId, cordoned: bool) -> Result<(), ControlError> {
        let response = self
            .propose(ControlCommand::SetNodeCordon {
                node_id: node.clone(),
                cordoned,
            })
            .await?;
        if !cordoned {
            self.sync_node_warm_pool(node, response).await?;
        }
        Ok(())
    }

    pub async fn drain_node(&self, node: &NodeId, grace: Duration) -> Result<(), ControlError> {
        self.set_node_cordon(node, true).await?;
        let deadline = tokio::time::Instant::now() + grace;
        // Never destroy the only live Service Capsule when replacement admission fails.
        tokio::time::timeout_at(deadline, self.migrate_services_from(node))
            .await
            .map_err(|_| {
                ControlError::RpcTimeout(format!("AgentService migration from {node} timed out"))
            })??;
        while !self.engine().job_capsules_on_node(node)?.is_empty()
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        if !self.engine().job_capsules_on_node(node)?.is_empty() {
            self.expire_jobs_on_node(node).await?;
        }
        for cap in self.engine().list_capsules(None)? {
            if &cap.node_id == node && cap.lifecycle != CapsuleLifecycle::Released {
                self.release_capsule(&cap.capsule_id, &cap.namespace)
                    .await?;
            }
        }
        let response = self
            .propose(ControlCommand::FinishNodeDrain {
                node_id: node.clone(),
            })
            .await?;
        self.sync_node_warm_pool(node, response).await
    }
}
