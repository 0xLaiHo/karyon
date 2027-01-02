#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod budget;
pub mod egress_proxy;
pub mod jwt;
pub mod llm_proxy;
pub mod oauth;
pub mod origin;
pub mod quota_slice;
pub mod redact;
pub mod upstream_proxy;
pub mod vault;

pub use budget::{
    BudgetAuthority, BudgetError, BudgetReservationReceipt, BudgetSettlementReceipt,
    ControlBudgetClient,
};
pub use egress_proxy::{
    ConnectDialer, DirectTcpDialer, DnsResolver, EgressConnectProxy, EgressDenyReason,
    SystemDnsResolver, check_public_ip, validate_connect_destination, validate_connect_policy,
};
pub use jwt::{BROKER_AUDIENCE, CAPSULE_TOKEN_PREFIX, CapsuleTokenSigner, CapsuleTokenVerifier};
pub use llm_proxy::{
    BrokerProxyConfig, BrokerProxyServer, LLM_PROXY_PATHS, SseUsageMeter, UpstreamAuthScheme,
    UpstreamRoute, extract_usage_from_json,
};
pub use oauth::{ActiveOAuthAccess, KeyedMutex, OAuthRefresher, OAuthTokenManager, RefreshedOAuthTokens};
pub use origin::{
    BoundCapsuleOrigin, BrokerAuthSuccess, CapsuleBrokerRegistry, UdsBrokerProbeResponse,
};
pub use quota_slice::{
    InMemorySliceJournal, LocalSliceOpRecord, LocalSliceState, QuotaSliceConfig, QuotaSliceManager,
    SliceAuthority, SliceJournalStore, SqliteSliceJournal, read_persisted_slice_from_sqlite,
};
pub use redact::{redact_headers_and_json, redact_json_value, scrub_string};
pub use vault::{StoredSecretMaterial, Vault, VaultEntryMeta, secret_fingerprint};

use karyon_schema::Epoch;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum BrokerError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("token error: {0}")]
    Token(String),
    #[error("vault error: {0}")]
    Vault(String),
    #[error("oauth error: {0}")]
    OAuth(String),
    #[error("budget error: {0}")]
    Budget(#[from] BudgetError),
    #[error("capsule origin '{0}' not bound")]
    OriginNotBound(String),
    #[error("admission closed for capsule '{0}'")]
    AdmissionClosed(String),
    #[error("403 forbidden: token origin mismatch (socket={socket_capsule}, token={token_subject})")]
    OriginMismatch {
        socket_capsule: String,
        token_subject: String,
    },
    #[error("403 forbidden: stale epoch (expected {expected}, got {got})")]
    StaleEpoch { expected: Epoch, got: Epoch },
    #[error("upstream proxy error: {0}")]
    Upstream(String),
}
