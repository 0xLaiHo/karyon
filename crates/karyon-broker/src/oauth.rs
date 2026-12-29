use crate::BrokerError;
use crate::vault::Vault;
use async_trait::async_trait;
use karyon_schema::{Clock, Namespace};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::Mutex as AsyncMutex;
use zeroize::Zeroizing;

/// Per-key async lock ensuring N concurrent tasks racing on the same credential trigger strictly
/// ONE refresh operation (`single-flight`, ADR-0003).
#[derive(Default)]
pub struct KeyedMutex {
    locks: Mutex<HashMap<String, Arc<AsyncMutex<()>>>>,
}

impl KeyedMutex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn lock_for(&self, key: &str) -> Arc<AsyncMutex<()>> {
        let mut map = self.locks.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(key.to_owned())
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    }
}

#[derive(Clone, Debug)]
pub struct RefreshedOAuthTokens {
    pub access_token: Zeroizing<String>,
    pub refresh_token: Option<Zeroizing<String>>,
    pub expires_at_ms: i64,
}

#[async_trait]
pub trait OAuthRefresher: Send + Sync {
    async fn refresh(
        &self,
        provider: &str,
        refresh_token: &str,
    ) -> Result<RefreshedOAuthTokens, BrokerError>;
}

#[derive(Clone, Debug)]
pub struct ActiveOAuthAccess {
    pub access_token: Zeroizing<String>,
    pub fingerprint: String,
    pub expires_at_ms: i64,
}

/// Host-side single-flight OAuth token manager backed by the encrypted `Vault`.
/// Double-checks token expiry after acquiring the per-credential `KeyedMutex` so 20 concurrent
/// callers on an expired token perform strictly 1 upstream refresh.
pub struct OAuthTokenManager {
    vault: Arc<Vault>,
    refresher: Arc<dyn OAuthRefresher>,
    clock: Arc<dyn Clock>,
    keyed: KeyedMutex,
    /// Refresh proactively when within `refresh_skew_ms` of expiry.
    refresh_skew_ms: i64,
}

impl OAuthTokenManager {
    pub fn new(
        vault: Arc<Vault>,
        refresher: Arc<dyn OAuthRefresher>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            vault,
            refresher,
            clock,
            keyed: KeyedMutex::new(),
            refresh_skew_ms: 30_000,
        }
    }

    pub fn with_refresh_skew_ms(mut self, skew_ms: i64) -> Self {
        self.refresh_skew_ms = skew_ms.max(0);
        self
    }

    pub async fn get_valid_access_token(
        &self,
        namespace: &Namespace,
        credential_id: &str,
    ) -> Result<ActiveOAuthAccess, BrokerError> {
        let now = self.clock.now_ms();
        // Fast path: token still fresh without waiting on keyed refresh mutex
        if let Some((mat, meta)) = self.vault.get_secret(namespace, credential_id)?
            && let Some(exp) = meta.expires_at_ms
            && now + self.refresh_skew_ms < exp
        {
            return Ok(ActiveOAuthAccess {
                access_token: Zeroizing::new(mat.secret.clone()),
                fingerprint: meta.fingerprint,
                expires_at_ms: exp,
            });
        }

        let lock_key = format!("{}:{}", namespace.0, credential_id);
        let mutex = self.keyed.lock_for(&lock_key);
        let _guard = mutex.lock().await;

        // Re-check inside per-key critical section: if another racing caller just refreshed it,
        // return the freshly persisted token immediately without calling upstream again!
        let now_after = self.clock.now_ms();
        let (mat, meta) = self
            .vault
            .get_secret(namespace, credential_id)?
            .ok_or_else(|| {
                BrokerError::Vault(format!(
                    "OAuth credential '{}:{}' not found",
                    namespace.0, credential_id
                ))
            })?;
        if let Some(exp) = meta.expires_at_ms
            && now_after + self.refresh_skew_ms < exp
        {
            return Ok(ActiveOAuthAccess {
                access_token: Zeroizing::new(mat.secret.clone()),
                fingerprint: meta.fingerprint,
                expires_at_ms: exp,
            });
        }

        let rt = mat.refresh_token.clone().ok_or_else(|| {
            BrokerError::OAuth(format!(
                "credential '{}:{}' expired and has no refresh_token",
                namespace.0, credential_id
            ))
        })?;

        let refreshed = self.refresher.refresh(&meta.provider, &rt).await?;
        let new_rt = refreshed
            .refresh_token
            .as_ref()
            .map(|s| s.as_str())
            .or(Some(rt.as_str()));
        let saved_meta = self.vault.put_secret(
            namespace,
            credential_id,
            &meta.provider,
            refreshed.access_token.as_str(),
            new_rt,
            Some(refreshed.expires_at_ms),
        )?;

        Ok(ActiveOAuthAccess {
            access_token: refreshed.access_token,
            fingerprint: saved_meta.fingerprint,
            expires_at_ms: refreshed.expires_at_ms,
        })
    }
}
