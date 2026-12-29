use async_trait::async_trait;
use karyon_schema::{
    BudgetPoolId, BudgetReservationRequest, BudgetSettlementRequest, CapsuleId, Epoch, Namespace,
    OperationId,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum BudgetError {
    #[error("budget exceeded: {0}")]
    Exceeded(String),
    #[error("budget operation conflict: {0}")]
    Conflict(String),
    #[error("stale capsule epoch or unauthorized origin: {0}")]
    StaleEpoch(String),
    #[error("budget pool or capsule not found: {0}")]
    NotFound(String),
    #[error("control budget authority unavailable (failing closed): {0}")]
    AuthorityUnavailable(String),
    #[error("budget authority error: {0}")]
    Internal(String),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BudgetReservationReceipt {
    pub namespace: Namespace,
    pub operation_id: OperationId,
    pub pool_id: BudgetPoolId,
    pub capsule_id: CapsuleId,
    pub epoch: Epoch,
    pub pricing_version: String,
    pub reserved_micro_usd: u64,
    pub is_replay: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BudgetSettlementReceipt {
    pub namespace: Namespace,
    pub operation_id: OperationId,
    pub pool_id: BudgetPoolId,
    pub capsule_id: CapsuleId,
    pub reserved_micro_usd: u64,
    pub actual_micro_usd: u64,
    pub is_replay: bool,
}

/// Narrow async contract connecting every Node's `ControlBudgetClient` to the single authoritative
/// Control `StateEngine` budget ledger (ADR-0009).
#[async_trait]
pub trait BudgetAuthority: Send + Sync {
    async fn reserve_budget(
        &self,
        req: BudgetReservationRequest,
    ) -> Result<BudgetReservationReceipt, BudgetError>;

    async fn settle_budget(
        &self,
        req: BudgetSettlementRequest,
    ) -> Result<BudgetSettlementReceipt, BudgetError>;
}

/// Node-side budget client that delegates every reservation & settlement to the sole Control
/// `StateEngine` ledger. Fails closed when Control connectivity is lost — never mints local credit!
#[derive(Clone)]
pub struct ControlBudgetClient {
    authority: Arc<dyn BudgetAuthority>,
    online: Arc<AtomicBool>,
}

impl ControlBudgetClient {
    pub fn new(authority: Arc<dyn BudgetAuthority>) -> Self {
        Self {
            authority,
            online: Arc::new(AtomicBool::new(true)),
        }
    }

    pub fn set_online(&self, online: bool) {
        self.online.store(online, Ordering::SeqCst);
    }

    pub fn is_online(&self) -> bool {
        self.online.load(Ordering::SeqCst)
    }

    pub async fn reserve(
        &self,
        req: BudgetReservationRequest,
    ) -> Result<BudgetReservationReceipt, BudgetError> {
        if !self.is_online() {
            return Err(BudgetError::AuthorityUnavailable(
                "Control ledger disconnected; refusing to mint unbacked local budget".into(),
            ));
        }
        self.authority.reserve_budget(req).await
    }

    pub async fn settle(
        &self,
        req: BudgetSettlementRequest,
    ) -> Result<BudgetSettlementReceipt, BudgetError> {
        if !self.is_online() {
            return Err(BudgetError::AuthorityUnavailable(
                "Control ledger disconnected; reservation remains held until reconciled".into(),
            ));
        }
        self.authority.settle_budget(req).await
    }
}
