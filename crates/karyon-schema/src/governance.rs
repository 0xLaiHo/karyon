use crate::capsule::{
    BudgetPoolId, BudgetSliceId, CapsuleId, Epoch, Namespace, NodeId, OperationId,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BudgetPoolSpec {
    pub pool_id: BudgetPoolId,
    pub namespace: Namespace,
    /// Hard aggregate allowance denominated in micro-USD (1 USD = 1_000_000 micro-USD).
    pub max_cost_micro_usd: u64,
    pub pricing_version: String,
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BudgetPoolState {
    pub pool_id: BudgetPoolId,
    pub namespace: Namespace,
    pub max_cost_micro_usd: u64,
    pub spent_micro_usd: u64,
    pub held_micro_usd: u64,
    pub pricing_version: String,
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BudgetReservationRequest {
    pub namespace: Namespace,
    pub operation_id: OperationId,
    pub pool_id: BudgetPoolId,
    pub capsule_id: CapsuleId,
    pub epoch: Epoch,
    pub pricing_version: String,
    pub conservative_max_micro_usd: u64,
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BudgetSettlementRequest {
    pub namespace: Namespace,
    pub operation_id: OperationId,
    pub pool_id: BudgetPoolId,
    pub capsule_id: CapsuleId,
    pub actual_micro_usd: u64,
}

/// Request from a Node Broker to atomically lease a bounded micro-USD quota slice from Control's
/// authoritative `BudgetPool` ledger for sub-10us local admission and Raft failover continuity.
#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BudgetSliceLeaseRequest {
    pub namespace: Namespace,
    pub slice_id: BudgetSliceId,
    pub pool_id: BudgetPoolId,
    pub node_id: NodeId,
    #[serde(default)]
    pub capsule_id: Option<CapsuleId>,
    pub requested_micro_usd: u64,
    pub ttl_ms: u64,
    pub pricing_version: String,
}

/// Durable Control-debited bounded credit slice owned by one `NodeId` against a `BudgetPool`.
#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BudgetSliceLease {
    pub slice_id: BudgetSliceId,
    pub namespace: Namespace,
    pub pool_id: BudgetPoolId,
    pub node_id: NodeId,
    #[serde(default)]
    pub capsule_id: Option<CapsuleId>,
    pub granted_micro_usd: u64,
    pub spent_micro_usd: u64,
    pub returned_micro_usd: u64,
    pub pricing_version: String,
    pub leased_at_ms: i64,
    pub expires_at_ms: i64,
    pub active: bool,
}

/// Idempotent incremental settlement report from a Node Broker against a leased quota slice,
/// deduplicated by `(slice_id, seq)`.
#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BudgetSliceReconcileRequest {
    pub namespace: Namespace,
    pub slice_id: BudgetSliceId,
    pub seq: u64,
    pub spent_delta_micro_usd: u64,
    #[serde(default)]
    pub capsule_id: Option<CapsuleId>,
    /// Seals the slice for a subsequent return after the final delta is committed.
    #[serde(default)]
    pub close_slice: bool,
}

/// Returns unused credit to the pool. The final amount must match the spend already reconciled.
#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BudgetSliceReturnRequest {
    pub namespace: Namespace,
    pub slice_id: BudgetSliceId,
    pub final_spent_micro_usd: u64,
}

/// Identifies the existing reservation whose provider charge still needs confirmation.
#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BudgetUnknownSpendReportRequest {
    pub namespace: Namespace,
    pub operation_id: OperationId,
    pub pool_id: BudgetPoolId,
    pub capsule_id: CapsuleId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slice_id: Option<BudgetSliceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<NodeId>,
    pub reserved_micro_usd: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_digest_hex: Option<String>,
    pub reason: String,
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GitGrantScope {
    pub repo: String,
    pub ref_patterns: Vec<String>,
    pub allow_force: bool,
    pub allow_delete: bool,
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum GrantScope {
    Git(GitGrantScope),
    Generic {
        resource: String,
        actions: Vec<String>,
    },
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityGrant {
    pub grant_id: String,
    pub capsule_id: CapsuleId,
    pub namespace: Namespace,
    pub capability_id: String,
    pub scope: GrantScope,
    pub epoch: Epoch,
    pub created_at_ms: i64,
    pub expires_at_ms: Option<i64>,
    pub revoked: bool,
}

impl CapabilityGrant {
    /// Restricted Capability Grants are NEVER inherited across Fork (ADR-0006, ADR-0010).
    pub const fn inherited_on_fork(&self) -> bool {
        false
    }

    pub fn is_active(&self, now_ms: i64) -> bool {
        if self.revoked {
            return false;
        }
        match self.expires_at_ms {
            Some(exp) => now_ms < exp,
            None => true,
        }
    }
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    Cancelled,
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalRequest {
    pub approval_id: String,
    pub capsule_id: CapsuleId,
    pub namespace: Namespace,
    pub capability_id: String,
    pub scope: GrantScope,
    pub status: ApprovalStatus,
    pub created_at_ms: i64,
}

/// A committed approval transition. The sequence is global across namespaces.
#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalEvent {
    pub seq: u64,
    pub approval_id: String,
    pub capsule_id: CapsuleId,
    pub namespace: Namespace,
    pub capability_id: String,
    pub kind: String,
    pub status: ApprovalStatus,
    pub detail: serde_json::Value,
    pub timestamp_ms: i64,
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CapsuleTokenClaims {
    pub sub: CapsuleId,
    pub namespace: Namespace,
    pub budget_pool_id: BudgetPoolId,
    pub epoch: Epoch,
    pub aud: String,
    pub iat_ms: i64,
    pub exp_ms: i64,
}
