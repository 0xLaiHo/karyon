use crate::ControlError;
use crate::store::StateEngine;
use karyon_schema::Namespace;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;

pub const API_KEY_PREFIX: &str = "kry_api_";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ApiKeyRecord {
    pub key_id: String,
    pub namespace: Namespace,
    pub label: String,
    pub is_admin: bool,
    pub key_prefix: String,
    pub created_at_ms: i64,
    pub expires_at_ms: Option<i64>,
    pub revoked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedPrincipal {
    pub key_id: String,
    pub namespace: Namespace,
    pub is_admin: bool,
}

/// Durable, `Namespace`-scoped API key authenticator backed by Control's `StateEngine`
/// (`SQLite WAL FULL`). Raw keys are NEVER stored in plaintext — only salted SHA-256 digests are
/// persisted.
#[derive(Clone)]
pub struct ApiKeyAuth {
    engine: Arc<StateEngine>,
}

impl ApiKeyAuth {
    pub fn new(engine: Arc<StateEngine>) -> Self {
        Self { engine }
    }

    pub fn hash_key(raw_key: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"karyon-api-key-v1\0");
        hasher.update(raw_key.as_bytes());
        hex::encode(hasher.finalize())
    }

    /// Generates `(raw_secret, key_id, key_prefix, key_hash)` without mutating SQLite directly,
    /// so ControlService can commit the key through `OpenRaft` (`K08`).
    pub fn generate_key_material() -> (String, String, String, String) {
        let raw_secret = format!(
            "{API_KEY_PREFIX}{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let key_id = format!("key_{}", uuid::Uuid::new_v4().simple());
        let key_prefix = raw_secret.chars().take(16).collect::<String>();
        let key_hash = Self::hash_key(&raw_secret);
        (raw_secret, key_id, key_prefix, key_hash)
    }

    /// Generates and persists a new API key scoped strictly to `namespace` (or cluster admin when
    /// `is_admin == true`). Returns `(raw_plaintext_key, record)`.
    pub fn create_key(
        &self,
        namespace: Namespace,
        label: impl Into<String>,
        is_admin: bool,
        expires_at_ms: Option<i64>,
    ) -> Result<(String, ApiKeyRecord), ControlError> {
        let (raw_secret, key_id, key_prefix, key_hash) = Self::generate_key_material();
        let label = label.into();

        let rec = self.engine.with_tx(|tx, now_ms| {
            tx.execute(
                "INSERT INTO api_keys (
                    key_id, namespace, label, is_admin, key_prefix, key_hash,
                    created_at_ms, expires_at_ms, revoked
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0)",
                params![
                    key_id,
                    namespace.0,
                    label,
                    i64::from(is_admin),
                    key_prefix,
                    key_hash,
                    now_ms,
                    expires_at_ms,
                ],
            )?;
            Ok(ApiKeyRecord {
                key_id,
                namespace,
                label,
                is_admin,
                key_prefix,
                created_at_ms: now_ms,
                expires_at_ms,
                revoked: false,
            })
        })?;

        Ok((raw_secret, rec))
    }

    pub fn authenticate(&self, raw_token: &str) -> Result<AuthenticatedPrincipal, ControlError> {
        let trimmed = raw_token.trim();
        if trimmed.is_empty() {
            return Err(ControlError::Unauthorized("empty API key".into()));
        }
        self.authenticate_hash(&Self::hash_key(trimmed), None)
    }

    pub(crate) fn authenticate_hash(
        &self,
        hash: &str,
        projection: Option<(&StateEngine, &rusqlite::Connection)>,
    ) -> Result<AuthenticatedPrincipal, ControlError> {
        let now_ms = self.engine.clock().now_ms();
        let verify = |conn: &rusqlite::Connection| {
            let row: Option<(String, String, i64, Option<i64>, i64)> = conn
                .query_row(
                    "SELECT key_id, namespace, is_admin, expires_at_ms, revoked
                     FROM api_keys WHERE key_hash = ?1",
                    params![hash],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?;

            let Some((key_id, ns, is_admin_i, exp_opt, revoked_i)) = row else {
                return Err(ControlError::Unauthorized("invalid API key".into()));
            };
            if revoked_i != 0 {
                return Err(ControlError::Unauthorized(format!(
                    "API key '{key_id}' has been revoked"
                )));
            }
            if let Some(exp) = exp_opt
                && now_ms >= exp
            {
                return Err(ControlError::Unauthorized(format!(
                    "API key '{key_id}' expired"
                )));
            }
            Ok(AuthenticatedPrincipal {
                key_id,
                namespace: Namespace::new(ns),
                is_admin: is_admin_i != 0,
            })
        };
        // Some deployments supply an independent key store. Never substitute
        // API keys from the pool projection in that case.
        match projection {
            Some((engine, db)) if std::ptr::eq(engine, self.engine.as_ref()) => verify(db),
            _ => self.engine.with_conn(verify),
        }
    }

    /// Resolves effective caller `Namespace`, enforcing strict namespace binding for non-admin
    /// keys (`403 Forbidden` if requesting a foreign namespace).
    pub fn authorize_namespace(
        &self,
        principal: &AuthenticatedPrincipal,
        requested_ns: Option<&Namespace>,
    ) -> Result<Namespace, ControlError> {
        if principal.is_admin {
            return Ok(requested_ns
                .cloned()
                .unwrap_or_else(|| principal.namespace.clone()));
        }
        if let Some(req) = requested_ns
            && req != &principal.namespace
        {
            return Err(ControlError::Forbidden(format!(
                "API key '{}' is bound to namespace '{}', cannot act in '{}'",
                principal.key_id, principal.namespace.0, req.0
            )));
        }
        Ok(principal.namespace.clone())
    }

    pub fn revoke_key(&self, key_id: &str) -> Result<bool, ControlError> {
        self.engine.with_tx(|tx, _| {
            let changed = tx.execute(
                "UPDATE api_keys SET revoked = 1 WHERE key_id = ?1",
                params![key_id],
            )?;
            Ok(changed > 0)
        })
    }

    /// Revokes `key_id` inside one transaction enforcing `K07` tenant & admin role boundaries.
    pub fn revoke_key_scoped(
        &self,
        key_id: &str,
        actor_namespace: &Namespace,
        actor_is_admin: bool,
    ) -> Result<bool, ControlError> {
        self.engine.with_tx(|tx, _| {
            let target: Option<(String, i64)> = tx
                .query_row(
                    "SELECT namespace, is_admin FROM api_keys WHERE key_id = ?1",
                    params![key_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((target_ns, target_admin_i)) = target else {
                return Ok(false);
            };
            if !actor_is_admin && (target_admin_i != 0 || target_ns != actor_namespace.0) {
                return Err(ControlError::Forbidden(format!(
                    "caller in namespace '{}' cannot revoke key '{key_id}'",
                    actor_namespace.0
                )));
            }
            let changed = tx.execute(
                "UPDATE api_keys SET revoked = 1 WHERE key_id = ?1",
                params![key_id],
            )?;
            Ok(changed > 0)
        })
    }

    pub fn list_keys_for_caller(
        &self,
        namespace: &Namespace,
        caller_is_admin: bool,
    ) -> Result<Vec<ApiKeyRecord>, ControlError> {
        let mut keys = self.list_keys(Some(namespace))?;
        if !caller_is_admin {
            keys.retain(|k| !k.is_admin);
        }
        Ok(keys)
    }

    pub fn list_keys(
        &self,
        namespace: Option<&Namespace>,
    ) -> Result<Vec<ApiKeyRecord>, ControlError> {
        self.engine.with_conn(|conn| {
            let mut out = Vec::new();
            if let Some(ns) = namespace {
                let mut stmt = conn.prepare(
                    "SELECT key_id, namespace, label, is_admin, key_prefix,
                            created_at_ms, expires_at_ms, revoked
                     FROM api_keys WHERE namespace = ?1 ORDER BY created_at_ms ASC",
                )?;
                let rows = stmt.query_map(params![ns.0], map_key_row)?;
                for r in rows {
                    out.push(r?);
                }
            } else {
                let mut stmt = conn.prepare(
                    "SELECT key_id, namespace, label, is_admin, key_prefix,
                            created_at_ms, expires_at_ms, revoked
                     FROM api_keys ORDER BY created_at_ms ASC",
                )?;
                let rows = stmt.query_map([], map_key_row)?;
                for r in rows {
                    out.push(r?);
                }
            }
            Ok(out)
        })
    }

    pub fn has_any_active_keys(&self) -> Result<bool, ControlError> {
        let now_ms = self.engine.clock().now_ms();
        self.engine.with_conn(|conn| {
            let found: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM api_keys
                     WHERE revoked = 0 AND (expires_at_ms IS NULL OR expires_at_ms > ?1)
                     LIMIT 1",
                    params![now_ms],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(found.is_some())
        })
    }
}

fn map_key_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ApiKeyRecord> {
    Ok(ApiKeyRecord {
        key_id: r.get(0)?,
        namespace: Namespace::new(r.get::<_, String>(1)?),
        label: r.get(2)?,
        is_admin: r.get::<_, i64>(3)? != 0,
        key_prefix: r.get(4)?,
        created_at_ms: r.get(5)?,
        expires_at_ms: r.get(6)?,
        revoked: r.get::<_, i64>(7)? != 0,
    })
}
