use crate::ControlError;
use crate::store::StateEngine;
use karyon_schema::{CapsuleId, Epoch, Namespace};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
use tokio::sync::broadcast;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BlackboardLease {
    pub namespace: Namespace,
    pub lease_key: String,
    pub holder_capsule_id: CapsuleId,
    pub holder_epoch: Epoch,
    pub fencing_token: u64,
    pub expires_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct BlackboardEntry {
    pub namespace: Namespace,
    pub key: String,
    pub value: Value,
    pub version: u64,
    pub last_writer_capsule_id: CapsuleId,
    pub last_writer_epoch: Epoch,
    pub last_fencing_token: u64,
    pub updated_at_ms: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum BlackboardEvent {
    EntryUpdated { entry: BlackboardEntry },
    EntryDeleted {
        namespace: Namespace,
        key: String,
        writer_capsule_id: CapsuleId,
        writer_epoch: Epoch,
    },
    LeaseAcquired { lease: BlackboardLease },
    LeaseReleased {
        namespace: Namespace,
        lease_key: String,
        holder_capsule_id: CapsuleId,
        fencing_token: u64,
    },
}

impl BlackboardEvent {
    pub fn namespace(&self) -> &Namespace {
        match self {
            Self::EntryUpdated { entry } => &entry.namespace,
            Self::EntryDeleted { namespace, .. } => namespace,
            Self::LeaseAcquired { lease } => &lease.namespace,
            Self::LeaseReleased { namespace, .. } => namespace,
        }
    }

    pub fn key(&self) -> &str {
        match self {
            Self::EntryUpdated { entry } => &entry.key,
            Self::EntryDeleted { key, .. } => key,
            Self::LeaseAcquired { lease } => &lease.lease_key,
            Self::LeaseReleased { lease_key, .. } => lease_key,
        }
    }
}

/// Filtered async pub/sub receiver yielding only `BlackboardEvent`s within the caller's
/// `Namespace` (and optional key prefix).
pub struct BlackboardSubscription {
    namespace: Namespace,
    prefix: Option<String>,
    rx: broadcast::Receiver<BlackboardEvent>,
}

impl BlackboardSubscription {
    pub async fn recv(&mut self) -> Result<BlackboardEvent, broadcast::error::RecvError> {
        loop {
            let evt = self.rx.recv().await?;
            if evt.namespace() != &self.namespace {
                continue;
            }
            if let Some(p) = &self.prefix
                && !evt.key().starts_with(p)
            {
                continue;
            }
            return Ok(evt);
        }
    }
}

/// `Namespace`-scoped, `Epoch`-fenced shared Blackboard with monotonic fencing-token leases and
/// real-time pub/sub backed durably by Control's `StateEngine` (`SQLite WAL FULL`, ADR-0004).
#[derive(Clone)]
pub struct BlackboardService {
    engine: Arc<StateEngine>,
    events_tx: broadcast::Sender<BlackboardEvent>,
}

impl BlackboardService {
    pub fn new(engine: Arc<StateEngine>) -> Self {
        let (events_tx, _) = broadcast::channel(512);
        Self { engine, events_tx }
    }

    pub fn subscribe(&self, namespace: Namespace, prefix: Option<String>) -> BlackboardSubscription {
        BlackboardSubscription {
            namespace,
            prefix,
            rx: self.events_tx.subscribe(),
        }
    }

    /// Atomically acquires or renews a `Namespace`-scoped lease for `holder_capsule_id` after
    /// verifying live Capsule ownership and authoritative `Epoch` (ADR-0004).
    ///
    /// Expired leases advance `fencing_token` monotonically so any delayed writer carrying an old
    /// token or stale `Epoch` is rejected atomically at commit time.
    pub fn acquire_lease(
        &self,
        namespace: &Namespace,
        lease_key: &str,
        holder_capsule_id: &CapsuleId,
        holder_epoch: Epoch,
        ttl_ms: u64,
    ) -> Result<BlackboardLease, ControlError> {
        if lease_key.trim().is_empty() {
            return Err(ControlError::BadRequest("empty lease_key".into()));
        }
        if ttl_ms == 0 {
            return Err(ControlError::BadRequest("lease ttl_ms must be > 0".into()));
        }

        let lease = self.engine.with_tx(|tx, now_ms| {
            verify_writer_authority(tx, namespace, holder_capsule_id, holder_epoch)?;

            let existing: Option<(String, i64, i64, i64)> = tx
                .query_row(
                    "SELECT holder_capsule_id, holder_epoch, fencing_token, expires_at_ms
                     FROM blackboard_leases
                     WHERE namespace = ?1 AND lease_key = ?2",
                    params![namespace.0, lease_key],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;

            let expires_at_ms = now_ms.saturating_add(ttl_ms as i64);
            let next_token: u64 = match existing {
                Some((cur_holder, cur_epoch, cur_tok, cur_exp)) => {
                    let live = now_ms < cur_exp;
                    if live && cur_holder != holder_capsule_id.0 {
                        return Err(ControlError::Conflict(format!(
                            "lease '{}:{}' currently held by '{}' until {}",
                            namespace.0, lease_key, cur_holder, cur_exp
                        )));
                    }
                    if live
                        && cur_holder == holder_capsule_id.0
                        && cur_epoch as u64 == holder_epoch.0
                    {
                        cur_tok.max(1) as u64
                    } else {
                        (cur_tok.max(0) as u64).saturating_add(1)
                    }
                }
                None => 1,
            };

            tx.execute(
                "INSERT INTO blackboard_leases (
                    namespace, lease_key, holder_capsule_id, holder_epoch,
                    fencing_token, expires_at_ms, updated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(namespace, lease_key) DO UPDATE SET
                    holder_capsule_id = excluded.holder_capsule_id,
                    holder_epoch = excluded.holder_epoch,
                    fencing_token = excluded.fencing_token,
                    expires_at_ms = excluded.expires_at_ms,
                    updated_at_ms = excluded.updated_at_ms",
                params![
                    namespace.0,
                    lease_key,
                    holder_capsule_id.0,
                    holder_epoch.0 as i64,
                    next_token as i64,
                    expires_at_ms,
                    now_ms,
                ],
            )?;

            Ok(BlackboardLease {
                namespace: namespace.clone(),
                lease_key: lease_key.to_owned(),
                holder_capsule_id: holder_capsule_id.clone(),
                holder_epoch,
                fencing_token: next_token,
                expires_at_ms,
                updated_at_ms: now_ms,
            })
        })?;

        let _ = self.events_tx.send(BlackboardEvent::LeaseAcquired {
            lease: lease.clone(),
        });
        Ok(lease)
    }

    pub fn release_lease(
        &self,
        namespace: &Namespace,
        lease_key: &str,
        holder_capsule_id: &CapsuleId,
        holder_epoch: Epoch,
        fencing_token: u64,
    ) -> Result<(), ControlError> {
        self.engine.with_tx(|tx, now_ms| {
            let row: Option<(String, i64, i64)> = tx
                .query_row(
                    "SELECT holder_capsule_id, holder_epoch, fencing_token
                     FROM blackboard_leases
                     WHERE namespace = ?1 AND lease_key = ?2",
                    params![namespace.0, lease_key],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((cur_holder, cur_epoch, cur_tok)) = row else {
                return Err(ControlError::NotFound(format!(
                    "lease '{}:{}'",
                    namespace.0, lease_key
                )));
            };
            if cur_holder != holder_capsule_id.0
                || cur_epoch as u64 != holder_epoch.0
                || cur_tok as u64 != fencing_token
            {
                return Err(ControlError::StaleReceipt(format!(
                    "stale lease release for '{}:{}' (expected {}/{}/{}, got {}/{}/{})",
                    namespace.0,
                    lease_key,
                    cur_holder,
                    cur_epoch,
                    cur_tok,
                    holder_capsule_id.0,
                    holder_epoch.0,
                    fencing_token
                )));
            }
            // Expire immediately while preserving `fencing_token` watermark so the next acquirer
            // strictly receives `fencing_token + 1`!
            tx.execute(
                "UPDATE blackboard_leases
                 SET expires_at_ms = ?1, updated_at_ms = ?1
                 WHERE namespace = ?2 AND lease_key = ?3",
                params![now_ms, namespace.0, lease_key],
            )?;
            Ok(())
        })?;

        let _ = self.events_tx.send(BlackboardEvent::LeaseReleased {
            namespace: namespace.clone(),
            lease_key: lease_key.to_owned(),
            holder_capsule_id: holder_capsule_id.clone(),
            fencing_token,
        });
        Ok(())
    }

    /// Writes a key-value entry atomically fenced by writer Capsule `Epoch` and optional
    /// `(lease_key, fencing_token)`. Broadcasts `BlackboardEvent::EntryUpdated` on commit.
    pub fn put(
        &self,
        namespace: &Namespace,
        key: &str,
        value: Value,
        writer_capsule_id: &CapsuleId,
        writer_epoch: Epoch,
        required_lease: Option<(&str, u64)>,
    ) -> Result<BlackboardEntry, ControlError> {
        if key.trim().is_empty() {
            return Err(ControlError::BadRequest("empty blackboard key".into()));
        }

        let entry = self.engine.with_tx(|tx, now_ms| {
            verify_writer_authority(tx, namespace, writer_capsule_id, writer_epoch)?;

            let mut eff_fencing_token = 0u64;
            if let Some((lease_key, token)) = required_lease {
                let lease_row: Option<(String, i64, i64, i64)> = tx
                    .query_row(
                        "SELECT holder_capsule_id, holder_epoch, fencing_token, expires_at_ms
                         FROM blackboard_leases
                         WHERE namespace = ?1 AND lease_key = ?2",
                        params![namespace.0, lease_key],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )
                    .optional()?;
                let Some((holder, l_epoch, l_tok, l_exp)) = lease_row else {
                    return Err(ControlError::StaleReceipt(format!(
                        "required lease '{}:{}' does not exist",
                        namespace.0, lease_key
                    )));
                };
                if now_ms >= l_exp {
                    return Err(ControlError::StaleReceipt(format!(
                        "required lease '{}:{}' expired at {}",
                        namespace.0, lease_key, l_exp
                    )));
                }
                if holder != writer_capsule_id.0
                    || l_epoch as u64 != writer_epoch.0
                    || l_tok as u64 != token
                {
                    return Err(ControlError::StaleReceipt(format!(
                        "lease fencing check failed for '{}:{}' (active={}/{}/{}, presented={}/{}/{})",
                        namespace.0,
                        lease_key,
                        holder,
                        l_epoch,
                        l_tok,
                        writer_capsule_id.0,
                        writer_epoch.0,
                        token
                    )));
                }
                eff_fencing_token = token;
            }

            let existing: Option<(i64, i64)> = tx
                .query_row(
                    "SELECT version, last_fencing_token FROM blackboard_entries
                     WHERE namespace = ?1 AND entry_key = ?2",
                    params![namespace.0, key],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;

            let (next_version, next_fencing) = match existing {
                Some((ver, prev_tok)) => {
                    let prev_tok_u = prev_tok.max(0) as u64;
                    if prev_tok_u > 0 && eff_fencing_token < prev_tok_u {
                        return Err(ControlError::StaleReceipt(format!(
                            "blackboard key '{}:{}' fenced at token {}, rejecting token {}",
                            namespace.0, key, prev_tok_u, eff_fencing_token
                        )));
                    }
                    ((ver.max(0) as u64) + 1, eff_fencing_token.max(prev_tok_u))
                }
                None => (1, eff_fencing_token),
            };

            let value_json = serde_json::to_string(&value)?;
            tx.execute(
                "INSERT INTO blackboard_entries (
                    namespace, entry_key, value_json, version, last_writer_capsule_id,
                    last_writer_epoch, last_fencing_token, updated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(namespace, entry_key) DO UPDATE SET
                    value_json = excluded.value_json,
                    version = excluded.version,
                    last_writer_capsule_id = excluded.last_writer_capsule_id,
                    last_writer_epoch = excluded.last_writer_epoch,
                    last_fencing_token = excluded.last_fencing_token,
                    updated_at_ms = excluded.updated_at_ms",
                params![
                    namespace.0,
                    key,
                    value_json,
                    next_version as i64,
                    writer_capsule_id.0,
                    writer_epoch.0 as i64,
                    next_fencing as i64,
                    now_ms,
                ],
            )?;

            Ok(BlackboardEntry {
                namespace: namespace.clone(),
                key: key.to_owned(),
                value,
                version: next_version,
                last_writer_capsule_id: writer_capsule_id.clone(),
                last_writer_epoch: writer_epoch,
                last_fencing_token: next_fencing,
                updated_at_ms: now_ms,
            })
        })?;

        let _ = self.events_tx.send(BlackboardEvent::EntryUpdated {
            entry: entry.clone(),
        });
        Ok(entry)
    }

    pub fn get(
        &self,
        namespace: &Namespace,
        key: &str,
    ) -> Result<Option<BlackboardEntry>, ControlError> {
        self.engine.with_conn(|conn| {
            let row: Option<(String, i64, String, i64, i64, i64)> = conn
                .query_row(
                    "SELECT value_json, version, last_writer_capsule_id,
                            last_writer_epoch, last_fencing_token, updated_at_ms
                     FROM blackboard_entries
                     WHERE namespace = ?1 AND entry_key = ?2",
                    params![namespace.0, key],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                        ))
                    },
                )
                .optional()?;
            let Some((raw, ver, writer, epoch, tok, updated)) = row else {
                return Ok(None);
            };
            Ok(Some(BlackboardEntry {
                namespace: namespace.clone(),
                key: key.to_owned(),
                value: serde_json::from_str(&raw)?,
                version: ver.max(0) as u64,
                last_writer_capsule_id: CapsuleId::new(writer),
                last_writer_epoch: Epoch(epoch.max(0) as u64),
                last_fencing_token: tok.max(0) as u64,
                updated_at_ms: updated,
            }))
        })
    }

    pub fn list(
        &self,
        namespace: &Namespace,
        prefix: Option<&str>,
    ) -> Result<Vec<BlackboardEntry>, ControlError> {
        self.engine.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT entry_key, value_json, version, last_writer_capsule_id,
                        last_writer_epoch, last_fencing_token, updated_at_ms
                 FROM blackboard_entries
                 WHERE namespace = ?1
                 ORDER BY entry_key ASC",
            )?;
            let rows = stmt.query_map(params![namespace.0], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (k, raw, ver, writer, epoch, tok, updated) = row?;
                if let Some(p) = prefix
                    && !k.starts_with(p)
                {
                    continue;
                }
                out.push(BlackboardEntry {
                    namespace: namespace.clone(),
                    key: k,
                    value: serde_json::from_str(&raw)?,
                    version: ver.max(0) as u64,
                    last_writer_capsule_id: CapsuleId::new(writer),
                    last_writer_epoch: Epoch(epoch.max(0) as u64),
                    last_fencing_token: tok.max(0) as u64,
                    updated_at_ms: updated,
                });
            }
            Ok(out)
        })
    }
}

fn verify_writer_authority(
    tx: &Transaction<'_>,
    namespace: &Namespace,
    capsule_id: &CapsuleId,
    presented_epoch: Epoch,
) -> Result<(), ControlError> {
    let row: Option<(String, String, i64, String)> = tx
        .query_row(
            "SELECT namespace, node_id, epoch, lifecycle FROM capsules WHERE capsule_id = ?1",
            params![capsule_id.0],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((cap_ns, node_id, cap_epoch, lc)) = row else {
        return Err(ControlError::NotFound(format!(
            "capsule '{}'",
            capsule_id.0
        )));
    };
    if cap_ns != namespace.0 {
        return Err(ControlError::Forbidden(format!(
            "capsule '{}' belongs to namespace '{cap_ns}', cannot access blackboard '{}'",
            capsule_id.0, namespace.0
        )));
    }
    if lc == "Released" || lc == "Releasing" || lc == "Faulted" {
        return Err(ControlError::StaleReceipt(format!(
            "capsule '{}' is in lifecycle '{lc}' and cannot mutate blackboard",
            capsule_id.0
        )));
    }
    if cap_epoch as u64 != presented_epoch.0 {
        return Err(ControlError::StaleReceipt(format!(
            "stale capsule epoch for blackboard write: expected {cap_epoch}, got {}",
            presented_epoch.0
        )));
    }
    // Also check current node epoch so a reconnected node with a higher Epoch fences old writers!
    let node_epoch: Option<i64> = tx
        .query_row(
            "SELECT epoch FROM nodes WHERE node_id = ?1",
            params![node_id],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(ne) = node_epoch
        && (ne as u64) > presented_epoch.0
    {
        return Err(ControlError::StaleReceipt(format!(
            "node '{node_id}' advanced to epoch {ne}, fencing writer epoch {}",
            presented_epoch.0
        )));
    }
    Ok(())
}
