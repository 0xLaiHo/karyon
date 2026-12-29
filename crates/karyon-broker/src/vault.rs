use crate::BrokerError;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use karyon_schema::Namespace;
use rand::RngCore;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

/// Deterministic, non-reversible audit fingerprint `"fp-<8hex>"` derived from a secret's SHA-256.
pub fn secret_fingerprint(secret: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"karyon-vault-fp-v1\0");
    hasher.update(secret.as_bytes());
    let digest = hasher.finalize();
    format!("fp-{}", hex::encode(&digest[..4]))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VaultEntryMeta {
    pub namespace: Namespace,
    pub credential_id: String,
    pub provider: String,
    pub fingerprint: String,
    pub expires_at_ms: Option<i64>,
    pub updated_at_ms: i64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredSecretMaterial {
    pub secret: String,
    pub refresh_token: Option<String>,
    pub provider: String,
    pub expires_at_ms: Option<i64>,
}

impl Drop for StoredSecretMaterial {
    fn drop(&mut self) {
        self.secret.zeroize();
        if let Some(rt) = &mut self.refresh_token {
            rt.zeroize();
        }
    }
}

/// Host-side encrypted credential Vault backed by SQLite `WAL FULL` and `ChaCha20-Poly1305` AEAD
/// (ADR-0003). Plaintext secrets stay strictly on the trusted host, wrapped in `Zeroizing`.
pub struct Vault {
    db_path: PathBuf,
    master_key: Zeroizing<[u8; 32]>,
    conn: Mutex<Connection>,
}

impl Vault {
    pub fn open(sqlite_path: &Path, master_key: [u8; 32]) -> Result<Self, BrokerError> {
        if let Some(parent) = sqlite_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(sqlite_path)
            .map_err(|e| BrokerError::Vault(format!("open vault sqlite: {e}")))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA busy_timeout = 5000;
            CREATE TABLE IF NOT EXISTS vault_secrets (
                namespace TEXT NOT NULL,
                credential_id TEXT NOT NULL,
                provider TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                expires_at_ms INTEGER,
                updated_at_ms INTEGER NOT NULL,
                PRIMARY KEY (namespace, credential_id)
            );
            ",
        )
        .map_err(|e| BrokerError::Vault(format!("init vault schema: {e}")))?;

        Ok(Self {
            db_path: sqlite_path.to_path_buf(),
            master_key: Zeroizing::new(master_key),
            conn: Mutex::new(conn),
        })
    }

    pub fn generate_master_key() -> [u8; 32] {
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        key
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn aad(namespace: &Namespace, credential_id: &str) -> Vec<u8> {
        let mut aad = Vec::with_capacity(namespace.0.len() + credential_id.len() + 16);
        aad.extend_from_slice(b"karyon-vault-v1:");
        aad.extend_from_slice(namespace.0.as_bytes());
        aad.push(b':');
        aad.extend_from_slice(credential_id.as_bytes());
        aad
    }

    pub fn put_secret(
        &self,
        namespace: &Namespace,
        credential_id: &str,
        provider: &str,
        secret: &str,
        refresh_token: Option<&str>,
        expires_at_ms: Option<i64>,
    ) -> Result<VaultEntryMeta, BrokerError> {
        let fingerprint = secret_fingerprint(secret);
        let material = StoredSecretMaterial {
            secret: secret.to_owned(),
            refresh_token: refresh_token.map(str::to_owned),
            provider: provider.to_owned(),
            expires_at_ms,
        };
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&material)
                .map_err(|e| BrokerError::Vault(format!("serialize secret: {e}")))?,
        );
        let cipher = ChaCha20Poly1305::new_from_slice(self.master_key.as_ref())
            .map_err(|e| BrokerError::Vault(format!("invalid master key: {e}")))?;
        let mut nonce_bytes = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let aad = Self::aad(namespace, credential_id);
        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext.as_ref(),
                    aad: &aad,
                },
            )
            .map_err(|_| BrokerError::Vault("AEAD encryption failed".into()))?;

        let now = now_ms();
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO vault_secrets (
                namespace, credential_id, provider, fingerprint, nonce, ciphertext,
                expires_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(namespace, credential_id) DO UPDATE SET
                provider = excluded.provider,
                fingerprint = excluded.fingerprint,
                nonce = excluded.nonce,
                ciphertext = excluded.ciphertext,
                expires_at_ms = excluded.expires_at_ms,
                updated_at_ms = excluded.updated_at_ms",
            params![
                namespace.0,
                credential_id,
                provider,
                fingerprint,
                nonce_bytes.as_slice(),
                ciphertext.as_slice(),
                expires_at_ms,
                now,
            ],
        )
        .map_err(|e| BrokerError::Vault(format!("persist encrypted secret: {e}")))?;

        Ok(VaultEntryMeta {
            namespace: namespace.clone(),
            credential_id: credential_id.to_owned(),
            provider: provider.to_owned(),
            fingerprint,
            expires_at_ms,
            updated_at_ms: now,
        })
    }

    pub fn get_secret(
        &self,
        namespace: &Namespace,
        credential_id: &str,
    ) -> Result<Option<(StoredSecretMaterial, VaultEntryMeta)>, BrokerError> {
        struct Row {
            provider: String,
            fingerprint: String,
            nonce: Vec<u8>,
            ciphertext: Vec<u8>,
            expires_at_ms: Option<i64>,
            updated_at_ms: i64,
        }
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let row: Option<Row> = conn
            .query_row(
                "SELECT provider, fingerprint, nonce, ciphertext, expires_at_ms, updated_at_ms
                 FROM vault_secrets
                 WHERE namespace = ?1 AND credential_id = ?2",
                params![namespace.0, credential_id],
                |r| {
                    Ok(Row {
                        provider: r.get(0)?,
                        fingerprint: r.get(1)?,
                        nonce: r.get(2)?,
                        ciphertext: r.get(3)?,
                        expires_at_ms: r.get(4)?,
                        updated_at_ms: r.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(|e| BrokerError::Vault(format!("query vault secret: {e}")))?;

        let Some(row) = row else {
            return Ok(None);
        };
        if row.nonce.len() != 12 {
            return Err(BrokerError::Vault("corrupt AEAD nonce length".into()));
        }
        let cipher = ChaCha20Poly1305::new_from_slice(self.master_key.as_ref())
            .map_err(|e| BrokerError::Vault(format!("invalid master key: {e}")))?;
        let nonce = Nonce::from_slice(&row.nonce);
        let aad = Self::aad(namespace, credential_id);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: row.ciphertext.as_ref(),
                        aad: &aad,
                    },
                )
                .map_err(|_| {
                    BrokerError::Vault("AEAD decryption failed (wrong key or tampered data)".into())
                })?,
        );
        let material: StoredSecretMaterial = serde_json::from_slice(plaintext.as_ref())
            .map_err(|e| BrokerError::Vault(format!("deserialize decrypted secret: {e}")))?;
        let meta = VaultEntryMeta {
            namespace: namespace.clone(),
            credential_id: credential_id.to_owned(),
            provider: row.provider,
            fingerprint: row.fingerprint,
            expires_at_ms: row.expires_at_ms,
            updated_at_ms: row.updated_at_ms,
        };
        Ok(Some((material, meta)))
    }

    pub fn get_api_key(
        &self,
        namespace: &Namespace,
        credential_id: &str,
    ) -> Result<Option<(Zeroizing<String>, String)>, BrokerError> {
        Ok(self
            .get_secret(namespace, credential_id)?
            .map(|(mat, meta)| (Zeroizing::new(mat.secret.clone()), meta.fingerprint)))
    }

    pub fn delete_secret(
        &self,
        namespace: &Namespace,
        credential_id: &str,
    ) -> Result<bool, BrokerError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let n = conn
            .execute(
                "DELETE FROM vault_secrets WHERE namespace = ?1 AND credential_id = ?2",
                params![namespace.0, credential_id],
            )
            .map_err(|e| BrokerError::Vault(format!("delete vault secret: {e}")))?;
        Ok(n > 0)
    }

    pub fn list_meta(&self, namespace: &Namespace) -> Result<Vec<VaultEntryMeta>, BrokerError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn
            .prepare(
                "SELECT credential_id, provider, fingerprint, expires_at_ms, updated_at_ms
                 FROM vault_secrets WHERE namespace = ?1 ORDER BY credential_id ASC",
            )
            .map_err(|e| BrokerError::Vault(format!("prepare list_meta: {e}")))?;
        let rows = stmt
            .query_map(params![namespace.0], |r| {
                Ok(VaultEntryMeta {
                    namespace: namespace.clone(),
                    credential_id: r.get(0)?,
                    provider: r.get(1)?,
                    fingerprint: r.get(2)?,
                    expires_at_ms: r.get(3)?,
                    updated_at_ms: r.get(4)?,
                })
            })
            .map_err(|e| BrokerError::Vault(format!("query list_meta: {e}")))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| BrokerError::Vault(e.to_string()))?);
        }
        Ok(out)
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
