//! Node-local quota slices allow LLM admission from preallocated credit during leader elections.
//!
//! Safety invariant: A Node Broker may ONLY admit requests covered by micro-USD credit already
//! atomically debited from Control via `LeaseBudgetSlice`. When local slices are exhausted and
//! Control is unreachable, admission FAILS CLOSED — local credit is NEVER minted out of thin air.

use crate::budget::{
    BudgetAuthority, BudgetError, BudgetReservationReceipt, BudgetSettlementReceipt,
};
use async_trait::async_trait;
use karyon_schema::{
    BudgetPoolId, BudgetReservationRequest, BudgetSettlementRequest, BudgetSliceId,
    BudgetSliceLease, BudgetSliceLeaseRequest, BudgetSliceReconcileRequest,
    BudgetSliceReturnRequest, BudgetUnknownSpendReportRequest, CapsuleId, Namespace, NodeId,
    OperationId, PricingCatalog,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

/// Control-plane contract for leasing, reconciling, and returning bounded `BudgetPool` slices.
#[async_trait]
pub trait SliceAuthority: Send + Sync {
    async fn lease_slice(
        &self,
        req: BudgetSliceLeaseRequest,
    ) -> Result<BudgetSliceLease, BudgetError>;

    async fn reconcile_slice(
        &self,
        req: BudgetSliceReconcileRequest,
    ) -> Result<BudgetSliceLease, BudgetError>;

    async fn return_slice(
        &self,
        req: BudgetSliceReturnRequest,
    ) -> Result<(BudgetSliceLease, u64), BudgetError>;

    async fn report_unknown_spend(
        &self,
        _req: BudgetUnknownSpendReportRequest,
    ) -> Result<(), BudgetError> {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LocalOpDispatchState {
    #[default]
    Reserved,
    Settled,
    FailedAmbiguous,
}

fn is_default_dispatch_state(state: &LocalOpDispatchState) -> bool {
    *state == LocalOpDispatchState::Reserved
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalSliceState {
    pub lease: BudgetSliceLease,
    pub local_reserved_micro_usd: u64,
    pub local_spent_micro_usd: u64,
    pub reconciled_spent_micro_usd: u64,
    /// Attributable portions of the totals. Older pool-only receipts remain
    /// outside these maps when their capsule cannot be identified.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub local_spent_by_capsule: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub reconciled_spent_by_capsule: BTreeMap<String, u64>,
    pub next_reconcile_seq: u64,
    /// Exact delta sent under next_reconcile_seq, including when the reply was lost.
    #[serde(default)]
    pub pending_delta: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_capsule_id: Option<CapsuleId>,
    /// Set durably before requesting a return; a lost reply must never reopen admission.
    #[serde(default)]
    pub returning: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub control_returning_sealed: bool,
    /// Together with pending_delta, records the exact request to replay after a lost reply.
    #[serde(default, skip_serializing_if = "is_false")]
    pub pending_close: bool,
}

impl LocalSliceState {
    pub fn available_micro_usd(&self) -> u64 {
        if self.returning || !self.lease.active {
            return 0;
        }
        self.lease
            .granted_micro_usd
            .saturating_sub(self.local_spent_micro_usd)
            .saturating_sub(self.local_reserved_micro_usd)
            .saturating_sub(self.lease.returned_micro_usd)
    }

    pub fn unreconciled_spent_delta(&self) -> u64 {
        self.local_spent_micro_usd
            .saturating_sub(self.reconciled_spent_micro_usd)
    }

    // Old journals record aggregate receipts but no settlement order. Only attribute
    // missing operations when we know which spend is still free to send to Control.
    fn restore_attribution(
        &mut self,
        mut settled: BTreeMap<String, u64>,
    ) -> Result<(), BudgetError> {
        let inconsistent = || {
            BudgetError::Conflict(format!(
                "inconsistent attribution for slice '{}'; retaining Control hold",
                self.lease.slice_id.0
            ))
        };
        let mut anonymous = self.reconciled_spent_micro_usd;
        for (cid, &amount) in &self.reconciled_spent_by_capsule {
            if amount > *self.local_spent_by_capsule.get(cid).unwrap_or(&0) {
                return Err(inconsistent());
            }
            anonymous = anonymous.checked_sub(amount).ok_or_else(inconsistent)?;
        }
        if let Some(cid) = &self.pending_capsule_id {
            let local = self
                .local_spent_by_capsule
                .get(&cid.0)
                .ok_or_else(inconsistent)?;
            let paid = self.reconciled_spent_by_capsule.get(&cid.0).unwrap_or(&0);
            if self.pending_delta.is_none_or(|delta| delta > local - paid) {
                return Err(inconsistent());
            }
        } else {
            // A lost pre-upgrade reply must still replay the original pool-only delta.
            anonymous = anonymous
                .checked_add(self.pending_delta.unwrap_or_default())
                .ok_or_else(inconsistent)?;
        }
        let mut missing = self.local_spent_micro_usd;
        for (cid, &amount) in &self.local_spent_by_capsule {
            let actual = settled.get_mut(cid).ok_or_else(inconsistent)?;
            *actual = actual.checked_sub(amount).ok_or_else(inconsistent)?;
            missing = missing.checked_sub(amount).ok_or_else(inconsistent)?;
        }
        let residual = missing.checked_sub(anonymous).ok_or_else(inconsistent)?;
        if residual == 0 {
            return Ok(());
        }
        settled.retain(|_, amount| *amount != 0);
        // With multiple possible owners of an old aggregate receipt, keep
        // the remainder pool-only rather than charging an arbitrary capsule.
        if anonymous == 0 || settled.len() == 1 {
            for (cid, amount) in settled {
                *self.local_spent_by_capsule.entry(cid).or_default() += amount - anonymous;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalSliceOpRecord {
    pub namespace: Namespace,
    pub operation_id: OperationId,
    pub slice_id: BudgetSliceId,
    pub pool_id: BudgetPoolId,
    pub capsule_id: CapsuleId,
    pub pricing_version: String,
    pub reserved_micro_usd: u64,
    pub actual_micro_usd: Option<u64>,
    pub settled: bool,
    #[serde(default, skip_serializing_if = "is_default_dispatch_state")]
    pub dispatch_state: LocalOpDispatchState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_digest_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ambiguous_reason: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub unknown_spend_reported: bool,
}

/// Durable storage seam for Node-local slice state and per-operation reservations/settlements.
pub trait SliceJournalStore: Send + Sync {
    fn save_slice(
        &self,
        slice: &LocalSliceState,
        op: Option<&LocalSliceOpRecord>,
    ) -> Result<(), BudgetError>;
    fn load_active_slices(&self) -> Result<Vec<LocalSliceState>, BudgetError>;
    fn load_ops(&self) -> Result<Vec<LocalSliceOpRecord>, BudgetError>;
}

/// SQLite `WAL FULL` slice journal that can either open a dedicated file or share the Node's
/// `node-journal.sqlite` database.
pub struct SqliteSliceJournal {
    conn: Mutex<Connection>,
}

impl SqliteSliceJournal {
    pub fn open(sqlite_path: &Path) -> Result<Self, BudgetError> {
        if let Some(parent) = sqlite_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| BudgetError::Internal(format!("mkdir slice journal: {e}")))?;
        }
        let conn = Connection::open(sqlite_path)
            .map_err(|e| BudgetError::Internal(format!("open slice journal: {e}")))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS node_budget_slices (
                slice_id TEXT PRIMARY KEY,
                state_json TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS node_slice_ops (
                namespace TEXT NOT NULL,
                operation_id TEXT NOT NULL,
                op_json TEXT NOT NULL,
                PRIMARY KEY (namespace, operation_id)
            );
            ",
        )
        .map_err(|e| BudgetError::Internal(format!("init slice journal schema: {e}")))?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }
}

impl SliceJournalStore for SqliteSliceJournal {
    fn save_slice(
        &self,
        slice: &LocalSliceState,
        op: Option<&LocalSliceOpRecord>,
    ) -> Result<(), BudgetError> {
        let json = serde_json::to_string(slice)
            .map_err(|e| BudgetError::Internal(format!("serialize slice: {e}")))?;
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn
            .transaction()
            .map_err(|e| BudgetError::Internal(format!("begin slice update: {e}")))?;
        tx.prepare_cached(
            "INSERT INTO node_budget_slices (slice_id, state_json, active)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(slice_id) DO UPDATE SET
                state_json = excluded.state_json,
                active = excluded.active",
        )
        .and_then(|mut stmt| {
            stmt.execute(params![slice.lease.slice_id.0, json, slice.lease.active])
        })
        .map_err(|e| BudgetError::Internal(format!("save slice sqlite: {e}")))?;
        if let Some(op) = op {
            let op_json =
                serde_json::to_string(op).map_err(|e| BudgetError::Internal(e.to_string()))?;
            tx.prepare_cached(
                "INSERT INTO node_slice_ops (namespace, operation_id, op_json)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(namespace, operation_id) DO UPDATE SET op_json = excluded.op_json",
            )
            .and_then(|mut stmt| stmt.execute(params![op.namespace.0, op.operation_id.0, op_json]))
            .map_err(|e| BudgetError::Internal(format!("save slice operation: {e}")))?;
        }
        tx.commit()
            .map_err(|e| BudgetError::Internal(format!("commit slice update: {e}")))
    }

    fn load_active_slices(&self) -> Result<Vec<LocalSliceState>, BudgetError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn
            .prepare("SELECT state_json FROM node_budget_slices WHERE active = 1")
            .map_err(|e| BudgetError::Internal(format!("prepare load slices: {e}")))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| BudgetError::Internal(format!("query load slices: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let raw = row.map_err(|e| BudgetError::Internal(format!("read slice row: {e}")))?;
            let state: LocalSliceState = serde_json::from_str(&raw)
                .map_err(|e| BudgetError::Internal(format!("decode slice row: {e}")))?;
            out.push(state);
        }
        Ok(out)
    }

    fn load_ops(&self) -> Result<Vec<LocalSliceOpRecord>, BudgetError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn
            .prepare("SELECT op_json FROM node_slice_ops")
            .map_err(|e| BudgetError::Internal(format!("prepare load ops: {e}")))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| BudgetError::Internal(format!("query load ops: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let raw = row.map_err(|e| BudgetError::Internal(format!("read op row: {e}")))?;
            let op: LocalSliceOpRecord = serde_json::from_str(&raw)
                .map_err(|e| BudgetError::Internal(format!("decode op row: {e}")))?;
            out.push(op);
        }
        Ok(out)
    }
}

/// Fast in-memory journal store for deterministic unit testing.
#[derive(Default)]
pub struct InMemorySliceJournal {
    slices: Mutex<HashMap<String, LocalSliceState>>,
    ops: Mutex<HashMap<(String, String), LocalSliceOpRecord>>,
}

impl SliceJournalStore for InMemorySliceJournal {
    fn save_slice(
        &self,
        slice: &LocalSliceState,
        op: Option<&LocalSliceOpRecord>,
    ) -> Result<(), BudgetError> {
        if let Some(op) = op {
            self.ops.lock().unwrap_or_else(|e| e.into_inner()).insert(
                (op.namespace.0.clone(), op.operation_id.0.clone()),
                op.clone(),
            );
        }
        self.slices
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(slice.lease.slice_id.0.clone(), slice.clone());
        Ok(())
    }

    fn load_active_slices(&self) -> Result<Vec<LocalSliceState>, BudgetError> {
        Ok(self
            .slices
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|s| s.lease.active)
            .cloned()
            .collect())
    }

    fn load_ops(&self) -> Result<Vec<LocalSliceOpRecord>, BudgetError> {
        Ok(self
            .ops
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect())
    }
}

#[derive(Clone, Debug)]
pub struct QuotaSliceConfig {
    pub default_slice_micro_usd: u64,
    pub slice_ttl_ms: u64,
    /// Triggers async background replenishment when remaining slice falls below this percentage.
    pub replenish_watermark_pct: u64,
}

impl Default for QuotaSliceConfig {
    fn default() -> Self {
        Self {
            default_slice_micro_usd: 500_000, // $0.50 per slice
            slice_ttl_ms: 60_000,
            replenish_watermark_pct: 30,
        }
    }
}

struct QuotaSliceInner {
    slices: HashMap<String, LocalSliceState>,
    ops: HashMap<(String, String), LocalSliceOpRecord>,
    capsule_limits: HashMap<String, u64>,
    capsule_usage: HashMap<String, (u64, u64)>, // (spent, reserved)
}

impl QuotaSliceInner {
    fn can_return(&self, slice: &LocalSliceState) -> bool {
        slice.lease.active
            && slice.local_reserved_micro_usd == 0
            && !self.ops.values().any(|op| {
                op.slice_id == slice.lease.slice_id
                    && (!op.settled || op.dispatch_state == LocalOpDispatchState::FailedAmbiguous)
            })
    }
}

static SLICE_MANAGERS: OnceLock<Mutex<Vec<Weak<QuotaSliceManager>>>> = OnceLock::new();

pub(crate) fn find_slice_manager_for_op(
    namespace: &Namespace,
    operation_id: &OperationId,
) -> Option<Arc<QuotaSliceManager>> {
    let key = (namespace.0.clone(), operation_id.0.clone());
    find_slice_manager(|mgr| {
        mgr.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ops
            .contains_key(&key)
    })
}

fn find_slice_manager(
    matches: impl Fn(&QuotaSliceManager) -> bool,
) -> Option<Arc<QuotaSliceManager>> {
    SLICE_MANAGERS
        .get()?
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .rev()
        .filter_map(Weak::upgrade)
        .find(|mgr| matches(mgr))
}

/// Admits reservations from Control-debited slices after the Node journal commits the operation.
pub struct QuotaSliceManager {
    node_id: NodeId,
    authority: Arc<dyn SliceAuthority>,
    journal: Arc<dyn SliceJournalStore>,
    config: QuotaSliceConfig,
    online: AtomicBool,
    replenish_inflight: Mutex<HashMap<String, bool>>,
    inner: Mutex<QuotaSliceInner>,
    sync: tokio::sync::Mutex<()>,
}

impl QuotaSliceManager {
    /// Flush only the manager attached to this runtime's dedicated Control client.
    pub async fn reconcile_pending_for_authority(
        authority: Arc<dyn SliceAuthority>,
    ) -> Result<usize, BudgetError> {
        let manager = find_slice_manager(|mgr| Arc::ptr_eq(&mgr.authority, &authority))
            .ok_or_else(|| {
                BudgetError::NotFound("quota slice manager for Control client".into())
            })?;
        manager.reconcile_pending().await
    }

    pub fn open(
        node_id: NodeId,
        authority: Arc<dyn SliceAuthority>,
        journal: Arc<dyn SliceJournalStore>,
        config: QuotaSliceConfig,
    ) -> Result<Arc<Self>, BudgetError> {
        let active_slices = journal.load_active_slices()?;
        let saved_ops = journal.load_ops()?;

        let mut slices = HashMap::new();
        for s in active_slices {
            if s.lease.node_id != node_id {
                return Err(BudgetError::Conflict(format!(
                    "slice '{}' belongs to Node '{}'",
                    s.lease.slice_id.0, s.lease.node_id
                )));
            }
            slices.insert(s.lease.slice_id.0.clone(), s);
        }
        let mut ops = HashMap::new();
        let mut slice_usage: HashMap<String, (u64, u64)> = HashMap::new();
        let mut settled_by_slice: HashMap<String, BTreeMap<String, u64>> = HashMap::new();
        let mut capsule_usage: HashMap<String, (u64, u64)> = HashMap::new();
        for mut op in saved_ops {
            let entry = capsule_usage
                .entry(op.capsule_id.0.clone())
                .or_insert((0, 0));
            let slice_entry = slice_usage.entry(op.slice_id.0.clone()).or_default();
            if op.settled {
                if op.dispatch_state == LocalOpDispatchState::Reserved {
                    op.dispatch_state = LocalOpDispatchState::Settled;
                }
                let spent = op.actual_micro_usd.ok_or_else(|| {
                    BudgetError::Conflict("settled operation missing usage".into())
                })?;
                entry.0 = entry.0.saturating_add(spent);
                slice_entry.0 = slice_entry.0.saturating_add(spent);
                if slices.contains_key(&op.slice_id.0) {
                    let amounts = settled_by_slice.entry(op.slice_id.0.clone()).or_default();
                    let amount = amounts.entry(op.capsule_id.0.clone()).or_default();
                    *amount = amount.saturating_add(spent);
                }
            } else {
                entry.1 = entry.1.saturating_add(op.reserved_micro_usd);
                slice_entry.1 = slice_entry.1.saturating_add(op.reserved_micro_usd);
            }
            ops.insert((op.namespace.0.clone(), op.operation_id.0.clone()), op);
        }

        // Older journals wrote the slice and operation in separate transactions. A torn journal
        // cannot establish how much credit is safe to reuse after restart.
        for (sid, s) in &mut slices {
            let expected = slice_usage.get(sid).copied().unwrap_or_default();
            if (s.local_spent_micro_usd, s.local_reserved_micro_usd) != expected {
                return Err(BudgetError::Conflict(format!(
                    "inconsistent budget journal for slice '{sid}'; retaining Control hold"
                )));
            }
            s.restore_attribution(settled_by_slice.remove(sid).unwrap_or_default())?;
        }

        let manager = Arc::new(Self {
            node_id,
            authority,
            journal,
            config,
            online: AtomicBool::new(true),
            sync: tokio::sync::Mutex::new(()),
            replenish_inflight: Mutex::new(HashMap::new()),
            inner: Mutex::new(QuotaSliceInner {
                slices,
                ops,
                capsule_limits: HashMap::new(),
                capsule_usage,
            }),
        });
        let mut registry = SLICE_MANAGERS
            .get_or_init(Mutex::default)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        registry.retain(|w| w.strong_count() != 0);
        registry.push(Arc::downgrade(&manager));
        Ok(manager)
    }

    pub fn set_online(&self, online: bool) {
        self.online.store(online, Ordering::SeqCst);
    }

    pub fn is_online(&self) -> bool {
        self.online.load(Ordering::SeqCst)
    }

    pub fn lookup_op(
        &self,
        namespace: &Namespace,
        operation_id: &OperationId,
    ) -> Option<LocalSliceOpRecord> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ops
            .get(&(namespace.0.clone(), operation_id.0.clone()))
            .cloned()
    }

    pub fn pending_ambiguous_ops(&self) -> Vec<LocalSliceOpRecord> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ops
            .values()
            .filter(|op| {
                op.dispatch_state == LocalOpDispatchState::FailedAmbiguous
                    && !op.unknown_spend_reported
            })
            .cloned()
            .collect()
    }

    fn update_op(
        &self,
        namespace: &Namespace,
        operation_id: &OperationId,
        change: impl FnOnce(&mut LocalSliceOpRecord) -> Result<(), BudgetError>,
    ) -> Result<Option<LocalSliceOpRecord>, BudgetError> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let key = (namespace.0.clone(), operation_id.0.clone());
        let Some(current) = g.ops.get(&key) else {
            return Ok(None);
        };
        let mut next = current.clone();
        change(&mut next)?;
        if &next != current {
            let slice = g
                .slices
                .get(&next.slice_id.0)
                .ok_or_else(|| BudgetError::NotFound(next.slice_id.0.clone()))?;
            self.journal.save_slice(slice, Some(&next))?;
            g.ops.insert(key, next.clone());
        }
        Ok(Some(next))
    }

    pub fn mark_operation_ambiguous(
        &self,
        namespace: &Namespace,
        operation_id: &OperationId,
        request_digest: [u8; 32],
        reason: &str,
    ) -> Result<Option<LocalSliceOpRecord>, BudgetError> {
        self.update_op(namespace, operation_id, |op| {
            if op.settled {
                return Ok(());
            }
            let digest = hex::encode(request_digest);
            if op
                .request_digest_hex
                .as_ref()
                .is_some_and(|saved| saved != &digest)
            {
                return Err(BudgetError::Conflict(
                    "operation id was already used with a different request payload".into(),
                ));
            }
            op.dispatch_state = LocalOpDispatchState::FailedAmbiguous;
            op.request_digest_hex.get_or_insert(digest);
            op.ambiguous_reason.get_or_insert_with(|| reason.to_owned());
            op.actual_micro_usd = None;
            Ok(())
        })
    }

    pub async fn report_pending_unknown_spends(&self) -> Result<usize, BudgetError> {
        let _sync = self.sync.lock().await;
        self.report_pending_unknown_spends_locked().await
    }

    async fn report_pending_unknown_spends_locked(&self) -> Result<usize, BudgetError> {
        if !self.is_online() {
            return Err(BudgetError::AuthorityUnavailable(
                "Control offline during unknown spend reporting".into(),
            ));
        }
        let pending = self.pending_ambiguous_ops();
        let count = pending.len();
        for op in pending {
            self.authority
                .report_unknown_spend(BudgetUnknownSpendReportRequest {
                    namespace: op.namespace.clone(),
                    operation_id: op.operation_id.clone(),
                    pool_id: op.pool_id,
                    capsule_id: op.capsule_id,
                    slice_id: Some(op.slice_id),
                    node_id: Some(self.node_id.clone()),
                    reserved_micro_usd: op.reserved_micro_usd,
                    request_digest_hex: op.request_digest_hex,
                    reason: op
                        .ambiguous_reason
                        .unwrap_or_else(|| "ambiguous LLM dispatch outcome".into()),
                })
                .await?;
            self.update_op(&op.namespace, &op.operation_id, |record| {
                record.unknown_spend_reported = true;
                Ok(())
            })?;
        }
        Ok(count)
    }

    pub fn set_capsule_limit(&self, capsule_id: &CapsuleId, max_cost_micro_usd: Option<u64>) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match max_cost_micro_usd {
            Some(cap) => {
                g.capsule_limits.insert(capsule_id.0.clone(), cap);
            }
            None => {
                g.capsule_limits.remove(&capsule_id.0);
            }
        }
    }

    /// Pre-warms a bounded credit slice for `(namespace, pool_id)` from Control before traffic hits.
    pub async fn lease_pool_slice(
        &self,
        namespace: &Namespace,
        pool_id: &BudgetPoolId,
        requested_micro_usd: u64,
    ) -> Result<BudgetSliceLease, BudgetError> {
        if !self.is_online() {
            return Err(BudgetError::AuthorityUnavailable(
                "Control authority offline; cannot lease new budget slice".into(),
            ));
        }
        let req = BudgetSliceLeaseRequest {
            namespace: namespace.clone(),
            slice_id: BudgetSliceId::new(format!("slc_{}", uuid::Uuid::new_v4().simple())),
            pool_id: pool_id.clone(),
            node_id: self.node_id.clone(),
            capsule_id: None,
            requested_micro_usd: requested_micro_usd.max(1),
            ttl_ms: self.config.slice_ttl_ms,
            pricing_version: PricingCatalog::default_catalog().version,
        };
        let lease = self.authority.lease_slice(req).await?;
        let state = LocalSliceState {
            lease: lease.clone(),
            local_reserved_micro_usd: 0,
            local_spent_micro_usd: 0,
            reconciled_spent_micro_usd: 0,
            local_spent_by_capsule: BTreeMap::new(),
            reconciled_spent_by_capsule: BTreeMap::new(),
            next_reconcile_seq: 1,
            pending_delta: None,
            pending_capsule_id: None,
            returning: false,
            control_returning_sealed: false,
            pending_close: false,
        };
        self.journal.save_slice(&state, None)?;
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .slices
            .insert(lease.slice_id.0.clone(), state);
        Ok(lease)
    }

    pub fn local_available_for_pool(&self, namespace: &Namespace, pool_id: &BudgetPoolId) -> u64 {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.slices
            .values()
            .filter(|s| {
                s.lease.active && &s.lease.namespace == namespace && &s.lease.pool_id == pool_id
            })
            .map(LocalSliceState::available_micro_usd)
            .sum()
    }

    /// Pushes all pending local spent deltas to Control idempotently by `(slice_id, seq)`.
    pub async fn reconcile_pending(&self) -> Result<usize, BudgetError> {
        let _sync = self.sync.lock().await;
        self.report_pending_unknown_spends_locked().await?;
        let slices: Vec<_> = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.slices
                .values()
                .filter(|s| {
                    s.lease.active
                        && if s.returning {
                            g.can_return(s)
                        } else {
                            s.unreconciled_spent_delta() != 0 || s.pending_delta.is_some()
                        }
                })
                .cloned()
                .collect()
        };
        let mut reconciled = 0usize;
        for slice in slices {
            if slice.returning {
                self.finish_return(&slice).await?;
            } else {
                self.reconcile_slice_delta(&slice, false).await?;
                reconciled += 1;
            }
        }
        Ok(reconciled)
    }

    async fn reconcile_slice_delta(
        &self,
        slice: &LocalSliceState,
        close_slice: bool,
    ) -> Result<(), BudgetError> {
        // Replay before choosing a new owner or close flag for the next sequence.
        let replayed = if slice.pending_delta.is_some() {
            Some(self.send_pending(slice).await?)
        } else {
            None
        };
        let slice = replayed.as_ref().unwrap_or(slice);
        if slice.control_returning_sealed {
            return Ok(());
        }

        // Drain a bounded snapshot in capsule order. Settlements during the RPCs
        // remain in the live journal for the next flush. Returning slices are idle.
        let sid = &slice.lease.slice_id.0;
        let mut remaining = slice.unreconciled_spent_delta();
        for (cid, &spent) in &slice.local_spent_by_capsule {
            let paid = slice.reconciled_spent_by_capsule.get(cid).unwrap_or(&0);
            let delta = spent - paid;
            if delta == 0 {
                continue;
            }
            remaining -= delta;
            self.reconcile_one(
                sid,
                Some(CapsuleId::new(cid)),
                delta,
                close_slice && remaining == 0,
            )
            .await?;
            if remaining == 0 {
                return Ok(());
            }
        }
        // Pool-only legacy spend, or the zero-delta seal after an earlier flush.
        if remaining != 0 || close_slice {
            self.reconcile_one(sid, None, remaining, close_slice)
                .await?;
        }
        Ok(())
    }

    async fn reconcile_one(
        &self,
        sid: &str,
        capsule_id: Option<CapsuleId>,
        delta: u64,
        close_slice: bool,
    ) -> Result<(), BudgetError> {
        let slice = self.update_slice(sid, |s| {
            s.pending_delta = Some(delta);
            s.pending_capsule_id = capsule_id;
            s.pending_close = close_slice;
        })?;
        self.send_pending(&slice).await?;
        Ok(())
    }

    async fn send_pending(&self, slice: &LocalSliceState) -> Result<LocalSliceState, BudgetError> {
        let delta = slice.pending_delta.ok_or_else(|| {
            BudgetError::Internal("missing journaled reconciliation delta".into())
        })?;
        let lease = self
            .authority
            .reconcile_slice(BudgetSliceReconcileRequest {
                namespace: slice.lease.namespace.clone(),
                slice_id: slice.lease.slice_id.clone(),
                seq: slice.next_reconcile_seq,
                spent_delta_micro_usd: delta,
                capsule_id: slice
                    .pending_capsule_id
                    .clone()
                    .or_else(|| slice.lease.capsule_id.clone()),
                close_slice: slice.pending_close,
            })
            .await?;
        self.update_slice(&slice.lease.slice_id.0, |s| {
            s.lease = lease;
            s.reconciled_spent_micro_usd += delta;
            if let Some(cid) = s.pending_capsule_id.take() {
                *s.reconciled_spent_by_capsule.entry(cid.0).or_default() += delta;
            }
            s.next_reconcile_seq += 1;
            s.control_returning_sealed |= s.pending_close;
            s.pending_close = false;
            s.pending_delta = None;
        })
    }

    fn update_slice(
        &self,
        sid: &str,
        change: impl FnOnce(&mut LocalSliceState),
    ) -> Result<LocalSliceState, BudgetError> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let state = inner
            .slices
            .get_mut(sid)
            .ok_or_else(|| BudgetError::NotFound(sid.to_owned()))?;
        let mut next = state.clone();
        change(&mut next);
        if *state != next {
            self.journal.save_slice(&next, None)?;
            *state = next.clone();
        }
        Ok(next)
    }

    async fn finish_return(&self, slice: &LocalSliceState) -> Result<u64, BudgetError> {
        if !slice.returning
            || !self
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .can_return(slice)
        {
            return Err(BudgetError::Conflict(format!(
                "slice '{}' has outstanding operations or is not returning",
                slice.lease.slice_id.0
            )));
        }
        self.reconcile_slice_delta(slice, true).await?;
        let (closed, returned) = self
            .authority
            .return_slice(BudgetSliceReturnRequest {
                namespace: slice.lease.namespace.clone(),
                slice_id: slice.lease.slice_id.clone(),
                final_spent_micro_usd: slice.local_spent_micro_usd,
            })
            .await?;
        self.update_slice(&slice.lease.slice_id.0, |s| {
            s.lease = closed;
        })?;
        Ok(returned)
    }

    /// Finalizes and returns all unused micro-USD on active slices for `pool_id` back to Control.
    pub async fn return_unused_for_pool(
        &self,
        namespace: &Namespace,
        pool_id: &BudgetPoolId,
    ) -> Result<u64, BudgetError> {
        if !self.is_online() {
            return Err(BudgetError::AuthorityUnavailable(
                "Control offline during slice return".into(),
            ));
        }
        let _sync = self.sync.lock().await;
        self.return_matching_slices_locked(namespace, pool_id, |_| true)
            .await
    }

    async fn return_matching_slices_locked(
        &self,
        namespace: &Namespace,
        pool_id: &BudgetPoolId,
        matches: impl Fn(&LocalSliceState) -> bool,
    ) -> Result<u64, BudgetError> {
        let targets = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut targets: Vec<_> = g
                .slices
                .values()
                .filter(|s| {
                    &s.lease.namespace == namespace
                        && &s.lease.pool_id == pool_id
                        && matches(s)
                        && g.can_return(s)
                })
                .cloned()
                .collect();
            // Seal admission under the same lock used to choose and reserve a local slice.
            for slice in &mut targets {
                if !slice.returning {
                    slice.returning = true;
                    self.journal.save_slice(slice, None)?;
                    g.slices
                        .insert(slice.lease.slice_id.0.clone(), slice.clone());
                }
            }
            targets
        };

        let mut total_returned = 0u64;
        for slice in targets {
            total_returned = total_returned.saturating_add(self.finish_return(&slice).await?);
        }
        Ok(total_returned)
    }

    async fn reserve_with_control(
        &self,
        req: &BudgetReservationRequest,
    ) -> Result<(BudgetReservationReceipt, bool), BudgetError> {
        let offline = || {
            BudgetError::AuthorityUnavailable(
                "local budget slice exhausted while Control is offline (fail-closed)".into(),
            )
        };
        // An offline miss must not wait for an outstanding Control RPC.
        if !self.is_online() {
            return Err(offline());
        }
        let _sync = self.sync.lock().await;
        // A concurrent reservation or replenishment may have leased enough credit.
        if let Some(reservation) = self.try_reserve_from_local_slices(req)? {
            return Ok(reservation);
        }
        if !self.is_online() {
            return Err(offline());
        }

        // One operation must fit on one slice. Release idle fragments so Control
        // can include their unused credit in a single bounded grant.
        let required = req.conservative_max_micro_usd;
        self.return_matching_slices_locked(&req.namespace, &req.pool_id, |slice| {
            let available = slice.available_micro_usd();
            available > 0 && available < required
        })
        .await?;
        let ask = self.config.default_slice_micro_usd.max(required);
        self.lease_pool_slice(&req.namespace, &req.pool_id, ask)
            .await?;
        self.try_reserve_from_local_slices(req)?.ok_or_else(|| {
            BudgetError::Exceeded(format!(
                "budget pool '{}' remaining allowance cannot cover reservation of {} micro-USD",
                req.pool_id.0, required
            ))
        })
    }

    fn try_reserve_from_local_slices(
        &self,
        req: &BudgetReservationRequest,
    ) -> Result<Option<(BudgetReservationReceipt, bool)>, BudgetError> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let op_key = (req.namespace.0.clone(), req.operation_id.0.clone());

        if let Some(existing) = g.ops.get(&op_key) {
            if existing.pool_id != req.pool_id
                || existing.capsule_id != req.capsule_id
                || existing.pricing_version != req.pricing_version
                || existing.reserved_micro_usd != req.conservative_max_micro_usd
            {
                return Err(BudgetError::Conflict(format!(
                    "local slice op '{}:{}' reused with conflicting parameters",
                    req.namespace.0, req.operation_id.0
                )));
            }
            return Ok(Some((
                BudgetReservationReceipt {
                    namespace: existing.namespace.clone(),
                    operation_id: existing.operation_id.clone(),
                    pool_id: existing.pool_id.clone(),
                    capsule_id: existing.capsule_id.clone(),
                    epoch: req.epoch,
                    pricing_version: existing.pricing_version.clone(),
                    reserved_micro_usd: existing.reserved_micro_usd,
                    is_replay: true,
                },
                false,
            )));
        }

        // Enforce per-Capsule spending limit locally if configured
        if let Some(&cap_max) = g.capsule_limits.get(&req.capsule_id.0) {
            let (spent, held) = g
                .capsule_usage
                .get(&req.capsule_id.0)
                .copied()
                .unwrap_or((0, 0));
            if spent
                .saturating_add(held)
                .saturating_add(req.conservative_max_micro_usd)
                > cap_max
            {
                return Err(BudgetError::Exceeded(format!(
                    "capsule '{}' local budget cap exceeded ({} + {} + {} > {})",
                    req.capsule_id.0, spent, held, req.conservative_max_micro_usd, cap_max
                )));
            }
        }

        // Find an active slice for `(namespace, pool_id)` that covers the conservative reserve
        let chosen_sid = g
            .slices
            .values()
            .filter(|s| {
                s.lease.active
                    && !s.returning
                    && s.lease.namespace == req.namespace
                    && s.lease.pool_id == req.pool_id
                    && s.available_micro_usd() >= req.conservative_max_micro_usd
            })
            .max_by_key(|s| s.available_micro_usd())
            .map(|s| s.lease.slice_id.0.clone());

        let Some(sid) = chosen_sid else {
            return Ok(None);
        };

        let (slice_snap, needs_replenish) = {
            let mut st = g.slices.get(&sid).cloned().ok_or_else(|| {
                BudgetError::Internal("selected local slice missing under lock".into())
            })?;
            st.local_reserved_micro_usd = st
                .local_reserved_micro_usd
                .saturating_add(req.conservative_max_micro_usd);
            let avail = st.available_micro_usd();
            let granted = st.lease.granted_micro_usd.max(1);
            let pct_left = avail.saturating_mul(100) / granted;
            (st, pct_left <= self.config.replenish_watermark_pct)
        };

        let op_rec = LocalSliceOpRecord {
            namespace: req.namespace.clone(),
            operation_id: req.operation_id.clone(),
            slice_id: BudgetSliceId::new(sid.clone()),
            pool_id: req.pool_id.clone(),
            capsule_id: req.capsule_id.clone(),
            pricing_version: req.pricing_version.clone(),
            reserved_micro_usd: req.conservative_max_micro_usd,
            actual_micro_usd: None,
            settled: false,
            dispatch_state: LocalOpDispatchState::Reserved,
            request_digest_hex: None,
            ambiguous_reason: None,
            unknown_spend_reported: false,
        };
        self.journal.save_slice(&slice_snap, Some(&op_rec))?;
        g.slices.insert(sid, slice_snap);
        g.ops.insert(op_key, op_rec);
        let cap_entry = g
            .capsule_usage
            .entry(req.capsule_id.0.clone())
            .or_insert((0, 0));
        cap_entry.1 = cap_entry.1.saturating_add(req.conservative_max_micro_usd);
        Ok(Some((
            BudgetReservationReceipt {
                namespace: req.namespace.clone(),
                operation_id: req.operation_id.clone(),
                pool_id: req.pool_id.clone(),
                capsule_id: req.capsule_id.clone(),
                epoch: req.epoch,
                pricing_version: req.pricing_version.clone(),
                reserved_micro_usd: req.conservative_max_micro_usd,
                is_replay: false,
            },
            needs_replenish,
        )))
    }

    fn maybe_spawn_replenish(self: &Arc<Self>, namespace: Namespace, pool_id: BudgetPoolId) {
        if !self.is_online() {
            return;
        }
        let key = format!("{}:{}", namespace.0, pool_id.0);
        {
            let mut g = self
                .replenish_inflight
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if g.get(&key).copied().unwrap_or(false) {
                return;
            }
            g.insert(key.clone(), true);
        }
        let mgr = self.clone();
        tokio::spawn(async move {
            // Don't split freshly returned credit before the waiting request leases it.
            let _sync = mgr.sync.lock().await;
            let _ = mgr
                .lease_pool_slice(&namespace, &pool_id, mgr.config.default_slice_micro_usd)
                .await;
            mgr.replenish_inflight
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&key);
        });
    }
}

#[async_trait]
impl BudgetAuthority for Arc<QuotaSliceManager> {
    async fn reserve_budget(
        &self,
        req: BudgetReservationRequest,
    ) -> Result<BudgetReservationReceipt, BudgetError> {
        let (receipt, needs_replenish) = match self.try_reserve_from_local_slices(&req)? {
            Some(reservation) => reservation,
            None => self.reserve_with_control(&req).await?,
        };
        if needs_replenish {
            self.maybe_spawn_replenish(req.namespace, req.pool_id);
        }
        Ok(receipt)
    }

    async fn settle_budget(
        &self,
        req: BudgetSettlementRequest,
    ) -> Result<BudgetSettlementReceipt, BudgetError> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let op_key = (req.namespace.0.clone(), req.operation_id.0.clone());
        let Some(mut op) = g.ops.get(&op_key).cloned() else {
            return Err(BudgetError::NotFound(format!(
                "local slice operation '{}:{}' not found",
                req.namespace.0, req.operation_id.0
            )));
        };
        if op.capsule_id != req.capsule_id || op.pool_id != req.pool_id {
            return Err(BudgetError::Conflict(
                "settlement scope differs from reservation".into(),
            ));
        }
        if op.dispatch_state == LocalOpDispatchState::FailedAmbiguous {
            return Err(BudgetError::Conflict(
                "operation is marked FailedAmbiguous and awaits admin reconciliation".into(),
            ));
        }
        if req.actual_micro_usd > op.reserved_micro_usd {
            return Err(BudgetError::Exceeded(
                "settlement exceeds reservation; holding credit for reconciliation".into(),
            ));
        }
        if op.settled {
            if op.actual_micro_usd != Some(req.actual_micro_usd) {
                return Err(BudgetError::Conflict(format!(
                    "local slice op '{}:{}' already settled with different actual cost",
                    req.namespace.0, req.operation_id.0
                )));
            }
            return Ok(BudgetSettlementReceipt {
                namespace: op.namespace.clone(),
                operation_id: op.operation_id.clone(),
                pool_id: op.pool_id.clone(),
                capsule_id: op.capsule_id.clone(),
                reserved_micro_usd: op.reserved_micro_usd,
                actual_micro_usd: req.actual_micro_usd,
                is_replay: true,
            });
        }

        let sid = op.slice_id.0.clone();
        let reserved = op.reserved_micro_usd;
        let cap_id = op.capsule_id.0.clone();
        op.actual_micro_usd = Some(req.actual_micro_usd);
        op.settled = true;
        op.dispatch_state = LocalOpDispatchState::Settled;
        let slice_snap = {
            let mut st = g.slices.get(&sid).cloned().ok_or_else(|| {
                BudgetError::NotFound(format!("local slice '{sid}' missing on settle"))
            })?;
            st.local_reserved_micro_usd = st.local_reserved_micro_usd.saturating_sub(reserved);
            st.local_spent_micro_usd = st
                .local_spent_micro_usd
                .saturating_add(req.actual_micro_usd);
            let amount = st.local_spent_by_capsule.entry(cap_id.clone()).or_default();
            *amount = amount.saturating_add(req.actual_micro_usd);
            st
        };

        self.journal.save_slice(&slice_snap, Some(&op))?;
        g.slices.insert(sid, slice_snap);
        g.ops.insert(op_key, op);
        let cap_entry = g.capsule_usage.entry(cap_id).or_insert((0, 0));
        cap_entry.1 = cap_entry.1.saturating_sub(reserved);
        cap_entry.0 = cap_entry.0.saturating_add(req.actual_micro_usd);

        Ok(BudgetSettlementReceipt {
            namespace: req.namespace,
            operation_id: req.operation_id,
            pool_id: req.pool_id,
            capsule_id: req.capsule_id,
            reserved_micro_usd: reserved,
            actual_micro_usd: req.actual_micro_usd,
            is_replay: false,
        })
    }
}

/// Helper to query a slice directly from a `SqliteSliceJournal` DB for crash recovery verification.
pub fn read_persisted_slice_from_sqlite(
    sqlite_path: &Path,
    slice_id: &str,
) -> Result<Option<LocalSliceState>, BudgetError> {
    let conn = Connection::open(sqlite_path)
        .map_err(|e| BudgetError::Internal(format!("open sqlite slice inspect: {e}")))?;
    let raw: Option<String> = conn
        .query_row(
            "SELECT state_json FROM node_budget_slices WHERE slice_id = ?1",
            params![slice_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| BudgetError::Internal(format!("query sqlite slice inspect: {e}")))?;
    raw.map(|s| {
        serde_json::from_str(&s)
            .map_err(|e| BudgetError::Internal(format!("decode sqlite slice inspect: {e}")))
    })
    .transpose()
}
