use crate::{CommandOutput, ControlError, StateEngine};
use karyon_schema::{
    AgentServiceSpec, BudgetPoolId, CapsuleId, Epoch, Namespace, NodeId, PricingCatalog, WorkloadId,
};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

// Reserve the last 50 ms to commit the idle decision ahead of its effective time.
// Only a sender targeting that same idle binding can be delayed by the seal.
pub(crate) const IDLE_SEAL_LEAD_MS: i64 = 50;
impl BindingKey {
    pub(crate) fn acquire_key(&self, epoch: Epoch) -> Result<String, ControlError> {
        Ok(format!(
            "service/{}",
            hex::encode(Sha256::digest(serde_json::to_vec(&(self, epoch))?))
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ServiceKey {
    pub namespace: Namespace,
    pub service: WorkloadId,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BindingKey {
    pub owner: ServiceKey,
    pub dedup: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ServiceCommand {
    Create {
        spec: Box<AgentServiceSpec>,
        pool: BudgetPoolId,
        max_cost: u64,
        idle_ttl_ms: u64,
        webhook_key: String,
    },
    Ingest {
        key: BindingKey,
        event_id: String,
        payload: Value,
    },
    Bind {
        key: BindingKey,
        epoch: Epoch,
        capsule: CapsuleId,
        node: NodeId,
    },
    Ack {
        key: BindingKey,
        epoch: Epoch,
        previous: u64,
        through: u64,
    },
    SealIdle {
        key: BindingKey,
        epoch: Epoch,
        ack: u64,
        expires_at_ms: i64,
    },
    SweepIdle,
    Rotate {
        key: BindingKey,
        epoch: Epoch,
        reason: Retirement,
    },
    RequestDrain {
        node: NodeId,
    },
    Delete {
        key: ServiceKey,
    },
    Released {
        capsule: CapsuleId,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub enum Retirement {
    Idle,
    Migrate,
    Delete,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Binding {
    pub dedup_key: String,
    pub capsule_id: Option<CapsuleId>,
    pub node_id: Option<NodeId>,
    pub epoch: Epoch,
    pub ack_seq: u64,
    pub received_seq: u64,
    pub active: bool,
    pub updated_at_ms: i64,
    #[serde(skip)]
    pub migration_requested: bool,
    #[serde(skip)]
    pub node_epoch: Epoch,
    #[serde(skip)]
    pub idle_expires_at_ms: Option<i64>,
    #[serde(skip)]
    pub idle_sealed: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceView {
    pub spec: AgentServiceSpec,
    pub budget_pool_id: BudgetPoolId,
    pub idle_ttl_ms: u64,
    pub bindings: Vec<Binding>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Alert {
    pub seq: u64,
    pub event_id: String,
    pub payload: Value,
}

pub(crate) fn initialize(db: &Connection) -> Result<(), ControlError> {
    let transaction = db.unchecked_transaction()?;
    let db = &transaction;
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='service_dedup_bindings' AND type='table')",
        [], |row| row.get::<_, bool>(0),
    )? {
        db.execute_batch("ALTER TABLE service_dedup_bindings RENAME TO service_binding_records")?;
    }
    db.execute_batch("
        CREATE TABLE IF NOT EXISTS service_specs (
            namespace TEXT NOT NULL, service_id TEXT NOT NULL, spec TEXT NOT NULL,
            pool_id TEXT NOT NULL, webhook_key TEXT NOT NULL, idle_ttl_ms INTEGER NOT NULL,
            deleted INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(namespace,service_id));
        CREATE TABLE IF NOT EXISTS service_alert_inbox (
            namespace TEXT NOT NULL, service_id TEXT NOT NULL, dedup_key TEXT NOT NULL,
            seq INTEGER NOT NULL, event_id TEXT NOT NULL, payload TEXT NOT NULL,
            PRIMARY KEY(namespace,service_id,event_id), UNIQUE(namespace,service_id,dedup_key,seq));
        CREATE INDEX IF NOT EXISTS idx_service_alert_inbox_binding_seq
            ON service_alert_inbox(namespace, service_id, dedup_key, seq);
        CREATE TABLE IF NOT EXISTS service_alert_tombstones (
            namespace TEXT NOT NULL, service_id TEXT NOT NULL, event_id TEXT NOT NULL,
            dedup_key TEXT NOT NULL, seq INTEGER NOT NULL, payload_digest BLOB NOT NULL,
            archived_at_ms INTEGER NOT NULL, PRIMARY KEY(namespace, service_id, event_id));
        CREATE TABLE IF NOT EXISTS service_events (
            seq INTEGER PRIMARY KEY, namespace TEXT NOT NULL, service_id TEXT NOT NULL, event TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS service_events_by_service ON service_events(namespace, service_id, seq);
        CREATE TABLE IF NOT EXISTS service_retired_capsules (
            capsule_id TEXT PRIMARY KEY, node_id TEXT NOT NULL, namespace TEXT NOT NULL);
    ")?;
    for (table, name, declaration) in [
        (
            "service_alert_inbox",
            "received_at_ms",
            "INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "service_events",
            "created_at_ms",
            "INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "service_binding_records",
            "epoch",
            "INTEGER NOT NULL DEFAULT 1",
        ),
        ("service_binding_records", "node_id", "TEXT"),
        (
            "service_binding_records",
            "ack_seq",
            "INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "service_binding_records",
            "migration_requested",
            "INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "service_binding_records",
            "node_epoch",
            "INTEGER NOT NULL DEFAULT 0",
        ),
        ("service_binding_records", "idle_expires_at_ms", "INTEGER"),
        (
            "service_binding_records",
            "idle_sealed",
            "INTEGER NOT NULL DEFAULT 0",
        ),
    ] {
        let exists: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?) WHERE name=?)",
            [table, name],
            |r| r.get(0),
        )?;
        if !exists {
            db.execute(
                &format!("ALTER TABLE {table} ADD COLUMN {name} {declaration}"),
                [],
            )?;
        }
    }
    // Read-only effective binding Lease. The seal is an irrevocable, committed decision.
    // Replicated mutations and snapshot replay always use the backing records + the log clock.
    db.execute_batch("
        CREATE INDEX IF NOT EXISTS service_idle_deadlines ON service_binding_records(idle_expires_at_ms)
          WHERE idle_expires_at_ms IS NOT NULL;
        CREATE INDEX IF NOT EXISTS service_runtime_capsule ON service_binding_records(capsule_id)
          WHERE idle_sealed = 1;")?;
    db.execute_batch(&format!(
        "CREATE VIEW IF NOT EXISTS service_dedup_bindings AS {}",
        binding_projection("CAST(ROUND(unixepoch('subsec') * 1000) AS INTEGER)"),
    ))?;
    transaction.commit()?;
    Ok(())
}

// Both the externally inspectable production view and the API use this expression. The API
// supplies its injected Clock, while other SQLite connections use their own UTC system clock.
fn binding_projection(clock: &str) -> String {
    format!("SELECT namespace, service_id, dedup_key,
          CASE WHEN expired THEN '' ELSE capsule_id END AS capsule_id, budget_pool_id,
          CASE WHEN expired THEN 0 ELSE active END AS active, coalesced_count, created_at_ms,
          CASE WHEN expired THEN idle_expires_at_ms ELSE updated_at_ms END AS updated_at_ms,
          epoch + expired AS epoch, CASE WHEN expired THEN NULL ELSE node_id END AS node_id, ack_seq,
          migration_requested, node_epoch, idle_expires_at_ms, idle_sealed
        FROM (SELECT *, COALESCE(idle_sealed = 1 AND idle_expires_at_ms <= {clock}, 0) AS expired
              FROM service_binding_records)")
}

fn event(db: &Connection, key: &ServiceKey, data: Value, now: i64) -> Result<(), ControlError> {
    db.execute(
        "INSERT INTO service_events(seq,namespace,service_id,event,created_at_ms)
         VALUES(MAX(COALESCE((SELECT MAX(seq) FROM service_events),0),
                    COALESCE((SELECT CAST(meta_value AS INTEGER) FROM raft_meta
                              WHERE meta_key='service_event_watermark'),0))+1, ?, ?, ?, ?)",
        params![key.namespace.0, key.service.0, data.to_string(), now],
    )?;
    Ok(())
}

pub(crate) fn prune_acknowledged_inbox(
    db: &Connection,
    cutoff_ms: i64,
    keep_min_per_binding: u64,
    now_ms: i64,
) -> Result<(u64, u64, u64), ControlError> {
    let skipped = db.query_row(
        "SELECT COUNT(*) FROM service_alert_inbox i
         LEFT JOIN service_binding_records b USING(namespace,service_id,dedup_key)
         WHERE i.seq > COALESCE(b.ack_seq,0)",
        [],
        |r| r.get(0),
    )?;
    let keep = i64::try_from(keep_min_per_binding).unwrap_or(i64::MAX);
    let eligible = "FROM service_alert_inbox i
        JOIN service_binding_records b USING(namespace,service_id,dedup_key)
        WHERE i.received_at_ms <= ?1 AND i.seq <= b.ack_seq - ?2";
    {
        let mut select = db.prepare(&format!(
            "SELECT i.namespace,i.service_id,i.event_id,i.dedup_key,i.seq,i.payload {eligible}
             ORDER BY i.namespace,i.service_id,i.dedup_key,i.seq"
        ))?;
        let mut insert = db.prepare(
            "INSERT OR IGNORE INTO service_alert_tombstones
             (namespace,service_id,event_id,dedup_key,seq,payload_digest,archived_at_ms)
             VALUES (?,?,?,?,?,?,?)",
        )?;
        let mut rows = select.query(params![cutoff_ms, keep])?;
        while let Some(row) = rows.next()? {
            let payload: String = row.get(5)?;
            let digest = Sha256::digest(payload.as_bytes());
            insert.execute(params![
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                &digest[..],
                now_ms
            ])?;
        }
    }
    let alerts = db.execute(
        &format!("DELETE FROM service_alert_inbox WHERE rowid IN (SELECT i.rowid {eligible})"),
        params![cutoff_ms, keep],
    )?;

    // Service SSE cursors outlive the events they refer to, including when the table is emptied.
    let head: Option<i64> =
        db.query_row("SELECT MAX(seq) FROM service_events", [], |r| r.get(0))?;
    let events = db.execute(
        "DELETE FROM service_events WHERE created_at_ms <= ? AND NOT (
             json_extract(event,'$.type') = 'received' AND EXISTS (
                 SELECT 1 FROM service_alert_inbox i WHERE i.namespace=service_events.namespace
                 AND i.service_id=service_events.service_id
                 AND i.event_id=json_extract(service_events.event,'$.eventId')))",
        [cutoff_ms],
    )?;
    if events > 0
        && let Some(head) = head
    {
        db.execute(
            "INSERT INTO raft_meta(meta_key,meta_value)
             SELECT 'service_event_watermark', ?1 WHERE NOT EXISTS(SELECT 1 FROM service_events WHERE seq=?1)
             ON CONFLICT(meta_key) DO UPDATE SET meta_value=excluded.meta_value
             WHERE CAST(raft_meta.meta_value AS INTEGER) < CAST(excluded.meta_value AS INTEGER)",
            [head],
        )?;
    }
    Ok((alerts as u64, events as u64, skipped))
}

fn read_binding(r: &Row<'_>) -> rusqlite::Result<Binding> {
    let cid: String = r.get(1)?;
    Ok(Binding {
        dedup_key: r.get(0)?,
        capsule_id: (!cid.is_empty()).then(|| CapsuleId::new(cid)),
        node_id: r.get::<_, Option<String>>(2)?.map(NodeId::new),
        epoch: Epoch(r.get(3)?),
        ack_seq: r.get(4)?,
        received_seq: r.get(5)?,
        active: r.get(6)?,
        updated_at_ms: r.get(7)?,
        migration_requested: r.get(8)?,
        node_epoch: Epoch(r.get(9)?),
        idle_expires_at_ms: r.get(10)?,
        idle_sealed: r.get(11)?,
    })
}

const BINDING_COLUMNS: &str = "dedup_key,capsule_id,node_id,epoch,ack_seq,coalesced_count,active,updated_at_ms,migration_requested,node_epoch,idle_expires_at_ms,idle_sealed";

pub(crate) fn frozen_service_binding(
    db: &Connection,
    r: &karyon_schema::CapsuleDiskRecovery,
) -> Result<Option<(BindingKey, Epoch)>, ControlError> {
    let intent: Option<String> = db
        .query_row(
            "SELECT request_id FROM acquire_requests WHERE namespace=? AND capsule_id=?",
            params![r.namespace.0, r.capsule_id.0],
            |row| row.get(0),
        )
        .optional()?;
    let mut query = db.prepare("SELECT service_id,dedup_key,epoch,capsule_id FROM service_binding_records
        WHERE namespace=? AND active=1 AND (capsule_id=? OR (capsule_id='' AND ? IS NOT NULL)) ORDER BY service_id,dedup_key")?;
    let rows = query.query_map(params![r.namespace.0, r.capsule_id.0, intent], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            Epoch(row.get(2)?),
            row.get::<_, String>(3)?,
        ))
    })?;
    for row in rows {
        let (service, dedup, epoch, bound) = row?;
        let key = BindingKey {
            owner: ServiceKey {
                namespace: r.namespace.clone(),
                service: WorkloadId::new(service),
            },
            dedup,
        };
        if bound == r.capsule_id.0 || intent.as_ref() == Some(&key.acquire_key(epoch)?) {
            return Ok(Some((key, epoch)));
        }
    }
    Ok(None)
}

pub(crate) fn rotate_frozen_service(
    db: &Connection,
    r: &karyon_schema::CapsuleDiskRecovery,
    now: i64,
    seq: u64,
) -> Result<(), ControlError> {
    if let Some((key, epoch)) = frozen_service_binding(db, r)? {
        apply(
            db,
            ServiceCommand::Rotate {
                key,
                epoch,
                reason: Retirement::Migrate,
            },
            now,
            seq,
        )?;
    }
    Ok(())
}

/// Transfer consumption authority without contacting an execution disk that no longer exists.
/// The inbox, acknowledgement cursor and Budget Pool belong to the durable Service.
pub(crate) fn apply_node_disk_loss(
    db: &Connection,
    node: &NodeId,
    now: i64,
) -> Result<(), ControlError> {
    let mut stmt = db.prepare(
        "SELECT b.namespace,b.service_id,b.dedup_key,b.node_id,b.epoch,b.ack_seq,s.deleted
           FROM service_binding_records b JOIN service_specs s USING(namespace,service_id)
          WHERE b.active=1 AND (b.node_id=? OR b.node_id IS NULL)
          ORDER BY b.namespace,b.service_id,b.dedup_key",
    )?;
    let rows = stmt
        .query_map([&node.0], |r| {
            Ok((
                BindingKey {
                    owner: ServiceKey {
                        namespace: Namespace::new(r.get::<_, String>(0)?),
                        service: WorkloadId::new(r.get::<_, String>(1)?),
                    },
                    dedup: r.get(2)?,
                },
                r.get::<_, Option<String>>(3)?,
                Epoch(r.get(4)?),
                r.get::<_, u64>(5)?,
                r.get::<_, bool>(6)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for (key, bound, epoch, ack, deleted) in rows {
        if bound.is_none() {
            let acquiring: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM acquire_requests a
                JOIN capsules c USING(capsule_id) WHERE a.namespace=? AND a.request_id=? AND c.node_id=?)",
                params![key.owner.namespace.0,key.acquire_key(epoch)?,node.0], |r| r.get(0))?;
            if !acquiring {
                continue;
            }
        }
        db.execute("UPDATE service_binding_records SET epoch=epoch+1,node_epoch=0,node_id=NULL,
            capsule_id='',active=?,migration_requested=0,idle_sealed=0,idle_expires_at_ms=NULL,updated_at_ms=?
            WHERE namespace=? AND service_id=? AND dedup_key=?",
            params![!deleted,now,key.owner.namespace.0,key.owner.service.0,key.dedup])?;
        event(
            db,
            &key.owner,
            json!({"type":"nodeStorageLost","nodeId":node,
            "dedupKey":key.dedup,"retiredEpoch":epoch,"ackSeq":ack}),
            now,
        )?;
    }
    db.execute(
        "DELETE FROM service_retired_capsules WHERE node_id=?",
        [&node.0],
    )?;
    Ok(())
}

pub(crate) fn apply(
    db: &Connection,
    cmd: ServiceCommand,
    now: i64,
    log_seq: u64,
) -> Result<CommandOutput, ControlError> {
    match cmd {
        ServiceCommand::Create {
            spec,
            pool,
            max_cost,
            idle_ttl_ms,
            webhook_key,
        } => {
            let key = ServiceKey {
                namespace: spec.namespace.clone(),
                service: spec.workload_id.clone(),
            };
            let existing: Option<String> = db
                .query_row(
                    "SELECT namespace FROM budget_pools WHERE pool_id=?",
                    [&pool.0],
                    |r| r.get(0),
                )
                .optional()?;
            if existing.is_some_and(|ns| ns != spec.namespace.0) {
                return Err(ControlError::Forbidden(
                    "Budget Pool belongs to a different Namespace".into(),
                ));
            }
            let inserted=db.execute("INSERT OR IGNORE INTO service_specs(namespace,service_id,spec,pool_id,webhook_key,idle_ttl_ms)
                VALUES(?,?,?,?,?,?)",params![spec.namespace.0,spec.workload_id.0,serde_json::to_string(&spec)?,pool.0,webhook_key,idle_ttl_ms])?;
            if inserted == 0 {
                return Err(ControlError::Conflict("AgentService already exists".into()));
            }
            db.execute("INSERT OR IGNORE INTO budget_pools(pool_id,namespace,max_cost_micro_usd,spent_micro_usd,held_micro_usd,pricing_version)
                VALUES(?,?,?,0,0,?)",params![pool.0,spec.namespace.0,max_cost,PricingCatalog::default_catalog().version])?;
            event(db, &key, json!({"type":"created"}), now)?;
        }
        ServiceCommand::Ingest {
            key,
            event_id,
            payload,
        } => {
            let ns = &key.owner.namespace.0;
            let svc = &key.owner.service.0;
            let pool:String=db.query_row("SELECT pool_id FROM service_specs WHERE namespace=? AND service_id=? AND deleted=0",
                params![ns,svc],|r|r.get(0)).optional()?.ok_or_else(||ControlError::NotFound(svc.clone()))?;
            let payload = serde_json::to_string(&payload)?;
            let prior:Option<(u64,String,String)>=db.query_row("SELECT seq,dedup_key,payload FROM service_alert_inbox WHERE namespace=? AND service_id=? AND event_id=?",
                params![ns,svc,event_id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
            if let Some((seq, dedup, stored)) = prior {
                if dedup != key.dedup || stored != payload {
                    return Err(ControlError::Conflict(
                        "eventId already identifies another alert".into(),
                    ));
                }
                return Ok(CommandOutput::ServiceEventAccepted { seq, replay: true });
            }
            let archived: Option<(u64, String, Vec<u8>)> = db
                .query_row(
                    "SELECT seq,dedup_key,payload_digest FROM service_alert_tombstones
                     WHERE namespace=? AND service_id=? AND event_id=?",
                    params![ns, svc, event_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            if let Some((seq, dedup, stored)) = archived {
                if dedup != key.dedup || stored[..] != Sha256::digest(payload.as_bytes())[..] {
                    return Err(ControlError::Conflict(
                        "eventId already identifies another alert".into(),
                    ));
                }
                return Ok(CommandOutput::ServiceEventAccepted { seq, replay: true });
            }
            let sealed: Option<i64> = db
                .query_row(
                    "SELECT idle_expires_at_ms FROM service_binding_records
                 WHERE namespace=? AND service_id=? AND dedup_key=? AND idle_sealed=1",
                    params![ns, svc, key.dedup],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(until) = sealed {
                return Ok(CommandOutput::ServiceRetryAfterIdle { until });
            }
            let seq:u64=db.query_row("INSERT INTO service_binding_records(namespace,service_id,dedup_key,capsule_id,budget_pool_id,
                active,coalesced_count,created_at_ms,updated_at_ms,epoch) VALUES(?,?,?,'',?,1,1,?,?,1)
                ON CONFLICT(namespace,service_id,dedup_key) DO UPDATE SET coalesced_count=coalesced_count+1,
                    active=1, updated_at_ms=excluded.updated_at_ms, idle_expires_at_ms=NULL, idle_sealed=0
                RETURNING coalesced_count",params![ns,svc,key.dedup,pool,now,now],|r|r.get(0))?;
            db.execute("INSERT INTO service_alert_inbox(namespace,service_id,dedup_key,seq,event_id,payload,received_at_ms) VALUES(?,?,?,?,?,?,?)",
                params![ns,svc,key.dedup,seq,event_id,payload,now])?;
            event(
                db,
                &key.owner,
                json!({"type":"received","eventId":event_id,"seq":seq,"dedupKey":key.dedup}),
                now,
            )?;
            return Ok(CommandOutput::ServiceEventAccepted { seq, replay: false });
        }
        ServiceCommand::Bind {
            key,
            epoch,
            capsule,
            node,
        } => {
            let actual_epoch:u64=db.query_row("SELECT epoch FROM capsules WHERE capsule_id=? AND namespace=? AND node_id=? AND lifecycle='Ready'",params![capsule.0,key.owner.namespace.0,node.0],|r|r.get(0))?;
            let changed=db.execute("UPDATE service_binding_records SET capsule_id=?, node_id=?, epoch=?, node_epoch=(SELECT epoch FROM nodes WHERE node_id=?),
                migration_requested=COALESCE((SELECT cordoned FROM node_maintenance WHERE node_id=?),0), updated_at_ms=? WHERE namespace=? AND service_id=? AND dedup_key=?
                AND epoch=? AND active=1 AND capsule_id=''",
                params![capsule.0,node.0,actual_epoch,node.0,node.0,now,key.owner.namespace.0,key.owner.service.0,key.dedup,epoch.0])?;
            if changed == 0 {
                return Err(ControlError::Conflict(
                    "AgentService placement changed".into(),
                ));
            }
            arm_if_drained(db, &key, now)?;
            event(
                db,
                &key.owner,
                json!({"type":"bound","dedupKey":key.dedup,"epoch":actual_epoch,"capsuleId":capsule,"nodeId":node}),
                now,
            )?;
        }
        ServiceCommand::Ack {
            key,
            epoch,
            previous,
            through,
        } => {
            let changed=db.execute("UPDATE service_binding_records SET ack_seq=?,updated_at_ms=? WHERE namespace=? AND service_id=? AND dedup_key=?
                AND epoch=? AND active=1 AND capsule_id!='' AND ack_seq=? AND ack_seq<? AND coalesced_count>=?
                AND EXISTS (SELECT 1 FROM nodes n LEFT JOIN node_leases l ON l.node_id=n.node_id AND l.epoch=n.epoch
                WHERE n.node_id=service_binding_records.node_id AND n.epoch=service_binding_records.node_epoch
                AND COALESCE(l.expires_at_ms,n.updated_at_ms+?)>?)",
                params![through,now,key.owner.namespace.0,key.owner.service.0,key.dedup,epoch.0,previous,through,through,karyon_schema::NODE_LEASE_TTL_MS,now])?;
            if changed == 0 {
                return Err(ControlError::Conflict(
                    "stale AgentService acknowledgement".into(),
                ));
            }
            arm_if_drained(db, &key, now)?;
            event(
                db,
                &key.owner,
                json!({"type":"acknowledged","dedupKey":key.dedup,"epoch":epoch,"ackSeq":through}),
                now,
            )?;
        }
        ServiceCommand::SweepIdle => {}
        ServiceCommand::SealIdle {
            key,
            epoch,
            ack,
            expires_at_ms,
        } => {
            db.execute(
                "UPDATE service_binding_records SET idle_sealed=1
                 WHERE namespace=? AND service_id=? AND dedup_key=? AND active=1 AND epoch=?
                 AND ack_seq=? AND coalesced_count=ack_seq AND idle_expires_at_ms=?",
                params![
                    key.owner.namespace.0,
                    key.owner.service.0,
                    key.dedup,
                    epoch.0,
                    ack,
                    expires_at_ms
                ],
            )?;
        }
        ServiceCommand::Rotate { key, epoch, reason } => {
            let args = params![key.owner.namespace.0, key.owner.service.0, key.dedup];
            let binding = db
                .query_row(&format!("SELECT {BINDING_COLUMNS} FROM service_binding_records WHERE namespace=? AND service_id=? AND dedup_key=?"), args, read_binding)
                .optional()?
                .ok_or_else(|| ControlError::NotFound(key.dedup.clone()))?;
            if binding.epoch != epoch || !binding.active {
                // A due deadline may have retired this Epoch at the start of this very
                // command. Keep that materialization and never touch the newer binding.
                return Ok(CommandOutput::ServiceChanged);
            }
            let (deleted, ttl): (bool, i64) = db.query_row(
                "SELECT deleted,idle_ttl_ms FROM service_specs WHERE namespace=? AND service_id=?",
                params![key.owner.namespace.0, key.owner.service.0],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if matches!(reason, Retirement::Idle)
                && (binding.ack_seq != binding.received_seq
                    || now.saturating_sub(binding.updated_at_ms) < ttl)
            {
                return Err(ControlError::Conflict(
                    "AgentService has pending work".into(),
                ));
            }
            if matches!(reason, Retirement::Delete) && !deleted {
                return Err(ControlError::Conflict(
                    "AgentService is still enabled".into(),
                ));
            }

            let retiring = match (binding.capsule_id, binding.node_id) {
                (Some(cid), Some(node)) => Some((cid,node)),
                _ => db.query_row("SELECT c.capsule_id,c.node_id FROM acquire_requests a JOIN capsules c USING(capsule_id)
                        WHERE a.namespace=? AND a.request_id=?", params![key.owner.namespace.0,key.acquire_key(epoch)?],
                        |r|Ok((CapsuleId::new(r.get::<_,String>(0)?),NodeId::new(r.get::<_,String>(1)?)))).optional()?,
            };
            if let Some((cid, node)) = retiring {
                db.execute(
                    "INSERT OR IGNORE INTO service_retired_capsules VALUES(?,?,?)",
                    params![cid.0, node.0, key.owner.namespace.0],
                )?;
                crate::store::apply_release_capsule(
                    db,
                    log_seq,
                    cid,
                    key.owner.namespace.clone(),
                    now,
                )?;
            }
            db.execute("UPDATE service_binding_records SET epoch=epoch+1,migration_requested=0,active=?,capsule_id='',node_id=NULL,updated_at_ms=?,idle_sealed=0,idle_expires_at_ms=NULL
                WHERE namespace=? AND service_id=? AND dedup_key=?",
                params![matches!(reason,Retirement::Migrate) && !deleted,now,key.owner.namespace.0,key.owner.service.0,key.dedup])?;
            event(
                db,
                &key.owner,
                json!({"type":"retired","epoch":epoch,"reason":reason,"dedupKey":key.dedup}),
                now,
            )?;
        }
        ServiceCommand::RequestDrain { node } => {
            db.execute("UPDATE service_binding_records SET migration_requested=1 WHERE node_id=? AND active=1",[node.0])?;
        }
        ServiceCommand::Delete { key } => {
            if db.execute("UPDATE service_specs SET deleted=1 WHERE namespace=? AND service_id=? AND deleted=0",
                params![key.namespace.0,key.service.0])?==0 {return Err(ControlError::NotFound(key.service.0));}
            event(db, &key, json!({"type":"deleted"}), now)?;
        }
        ServiceCommand::Released { capsule } => {
            db.execute(
                "DELETE FROM service_retired_capsules WHERE capsule_id=?",
                [&capsule.0],
            )?;
        }
    }
    Ok(CommandOutput::ServiceChanged)
}

fn arm_if_drained(db: &Connection, key: &BindingKey, now: i64) -> Result<(), ControlError> {
    let ttl: i64 = db.query_row(
        "SELECT idle_ttl_ms FROM service_specs WHERE namespace=? AND service_id=?",
        params![key.owner.namespace.0, key.owner.service.0],
        |row| row.get(0),
    )?;
    db.execute(
        "UPDATE service_binding_records SET idle_expires_at_ms=?, idle_sealed=?
         WHERE namespace=? AND service_id=? AND dedup_key=? AND coalesced_count=ack_seq",
        params![
            now.saturating_add(ttl),
            ttl <= IDLE_SEAL_LEAD_MS,
            key.owner.namespace.0,
            key.owner.service.0,
            key.dedup
        ],
    )?;
    Ok(())
}

/// Replay all due idle schedules in the same transaction as the next ordered command.
/// A sealed deadline immediately fences reads/admission. Physical release, grant revocation,
/// event insertion and cursor rotation are finalized exactly once using replicated time.
pub(crate) fn materialize_idle(
    db: &Connection,
    now: i64,
    log_seq: u64,
) -> Result<(), ControlError> {
    let mut stmt = db.prepare_cached(
        "SELECT namespace, service_id, dedup_key, epoch, idle_expires_at_ms
         FROM service_binding_records WHERE idle_expires_at_ms <= ?
         ORDER BY idle_expires_at_ms, namespace, service_id, dedup_key",
    )?;
    let due = stmt
        .query_map([now], |row| {
            let owner = ServiceKey {
                namespace: Namespace::new(row.get::<_, String>(0)?),
                service: WorkloadId::new(row.get::<_, String>(1)?),
            };
            let key = BindingKey {
                owner,
                dedup: row.get(2)?,
            };
            Ok((key, Epoch(row.get(3)?), row.get::<_, i64>(4)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);
    for (key, epoch, deadline) in due {
        apply(
            db,
            ServiceCommand::Rotate {
                key,
                epoch,
                reason: Retirement::Idle,
            },
            deadline,
            log_seq,
        )?;
    }
    Ok(())
}

impl StateEngine {
    pub fn service_capsules_on_node(&self, node: &NodeId) -> Result<Vec<CapsuleId>, ControlError> {
        self.with_conn(|db| {
            Ok(db
                .prepare(
                    "SELECT capsule_id FROM service_dedup_bindings WHERE node_id=? AND active=1",
                )?
                .query_map([&node.0], |r| Ok(CapsuleId::new(r.get::<_, String>(0)?)))?
                .collect::<Result<_, _>>()?)
        })
    }

    pub fn service_view(&self, key: &ServiceKey) -> Result<ServiceView, ControlError> {
        self.with_conn(|db|{
            let (spec,pool,ttl):(String,String,u64)=db.query_row("SELECT spec,pool_id,idle_ttl_ms FROM service_specs WHERE namespace=? AND service_id=? AND deleted=0",
                params![key.namespace.0,key.service.0],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?.ok_or_else(||ControlError::NotFound(key.service.0.clone()))?;
            let projection = binding_projection("?3");
            let bindings=db.prepare(&format!("SELECT {BINDING_COLUMNS} FROM ({projection}) WHERE namespace=?1 AND service_id=?2 ORDER BY dedup_key"))?.query_map(params![key.namespace.0,key.service.0,self.clock().now_ms()],read_binding)?.collect::<Result<_,_>>()?;
            Ok(ServiceView{spec:serde_json::from_str(&spec)?,budget_pool_id:BudgetPoolId::new(pool),idle_ttl_ms:ttl,bindings})
        })
    }

    pub(crate) fn service_ids(&self, ns: &Namespace) -> Result<Vec<WorkloadId>, ControlError> {
        self.with_conn(|db| Ok(db.prepare("SELECT service_id FROM service_specs WHERE namespace=? AND deleted=0 ORDER BY service_id")?
            .query_map([&ns.0],|r|Ok(WorkloadId::new(r.get::<_,String>(0)?)))?.collect::<Result<_,_>>()?))
    }

    pub(crate) fn service_webhook(
        &self,
        key: &ServiceKey,
    ) -> Result<(String, String), ControlError> {
        self.with_conn(|db| db.query_row("SELECT webhook_key,json_extract(spec,'$.dedupKeyExpression') FROM service_specs WHERE namespace=? AND service_id=? AND deleted=0",
            params![key.namespace.0,key.service.0],|r|Ok((r.get(0)?,r.get(1)?))).optional()?.ok_or_else(||ControlError::NotFound(key.service.0.clone())))
    }

    pub(crate) fn service_work(
        &self,
    ) -> Result<Vec<(BindingKey, Binding, bool, u64)>, ControlError> {
        self.with_conn(|db|Ok(db.prepare("SELECT b.dedup_key,b.capsule_id,b.node_id,b.epoch,b.ack_seq,b.coalesced_count,b.active,b.updated_at_ms,b.migration_requested,b.node_epoch,b.idle_expires_at_ms,b.idle_sealed,
            s.namespace,s.service_id,s.deleted,s.idle_ttl_ms FROM service_binding_records b JOIN service_specs s USING(namespace,service_id) WHERE active=1")?
            .query_map([],|r|{let binding=read_binding(r)?;
                let owner=ServiceKey{namespace:Namespace::new(r.get::<_,String>(12)?),service:WorkloadId::new(r.get::<_,String>(13)?)};
                Ok((BindingKey{owner,dedup:binding.dedup_key.clone()},binding,r.get(14)?,r.get(15)?))})?.collect::<Result<_,_>>()?))
    }

    pub(crate) fn retired_service_capsules(
        &self,
    ) -> Result<Vec<(CapsuleId, NodeId, Namespace)>, ControlError> {
        self.with_conn(|db| {
            Ok(db
                .prepare("SELECT capsule_id,node_id,namespace FROM service_retired_capsules")?
                .query_map([], |r| {
                    Ok((
                        CapsuleId::new(r.get::<_, String>(0)?),
                        NodeId::new(r.get::<_, String>(1)?),
                        Namespace::new(r.get::<_, String>(2)?),
                    ))
                })?
                .collect::<Result<_, _>>()?)
        })
    }

    pub(crate) fn service_alert_batch(
        &self,
        key: &BindingKey,
        after: u64,
    ) -> Result<Vec<Alert>, ControlError> {
        self.with_conn(|db|{
            let rows=db.prepare("SELECT seq,event_id,payload FROM service_alert_inbox WHERE namespace=? AND service_id=? AND dedup_key=? AND seq>? ORDER BY seq LIMIT 64")?
                .query_map(params![key.owner.namespace.0,key.owner.service.0,key.dedup,after],|r|Ok((r.get(0)?,r.get(1)?,r.get::<_,String>(2)?)))?.collect::<Result<Vec<_>,_>>()?;
            rows.into_iter().map(|(seq,event_id,s)|Ok(Alert{seq,event_id,payload:serde_json::from_str(&s)?})).collect()
        })
    }
    pub(crate) fn service_events(
        &self,
        key: &ServiceKey,
        after: u64,
    ) -> Result<Vec<(u64, String)>, ControlError> {
        self.with_conn(|db|Ok(db.prepare("SELECT seq,event FROM service_events WHERE namespace=? AND service_id=? AND seq>? ORDER BY seq LIMIT 128")?
            .query_map(params![key.namespace.0,key.service.0,after],|r|Ok((r.get(0)?,r.get(1)?)))?.collect::<Result<_,_>>()?))
    }
}
