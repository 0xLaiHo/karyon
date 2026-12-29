use crate::audit::AuditChainCheckpoint;
use crate::command::{
    ArchivePrunePolicy, ArchivePruneSummary, BudgetPoolDetailView, BudgetReservationRecord,
    BudgetReservationStatus, BudgetSliceHoldSummary, BudgetUnknownSpendRecord, CasBlobLocation,
    CommandOutput, ControlCommand, NodeGatewayRecord, PreparedHeadDispatch,
    ReconcileUnknownBudgetSpendRequest, UnknownSpendSource, UnknownSpendStatus,
};
use crate::{ControlError, JobRunRecord, JobRunStatus, ParkedJobApproval};
use karyon_schema::{
    ApprovalEvent, ApprovalRequest, ApprovalStatus, BudgetPoolId, BudgetPoolSpec, BudgetPoolState,
    BudgetReservationRequest, BudgetSettlementRequest, BudgetSliceId, BudgetSliceLease,
    BudgetSliceLeaseRequest, BudgetSliceReconcileRequest, BudgetSliceReturnRequest,
    BudgetUnknownSpendReportRequest, CapabilityGrant, CapsuleId, CapsuleLifecycle, CapsuleRecord,
    Clock, Epoch, ForkDecisionStatus, ForkKey, ForkManyOutcome, ForkManyStorageReceipt,
    ForkOutcome, ForkStageTimingsUs, ForkStorageReceipt, GcPermit, GrantScope, Namespace, NodeId,
    OperationId,
};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

mod checkpoint;
#[path = "store/fork_many_disk.rs"]
mod fork_many_disk;
#[path = "store/incremental.rs"]
pub(crate) mod incremental;
mod memory;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControlDurabilityInfo {
    pub sqlite_version: String,
    pub journal_mode: String,
    pub synchronous: i64,
    pub db_path: PathBuf,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BackupTableCounts {
    pub nodes: u64,
    pub capsules: u64,
    pub budget_pools: u64,
    pub budget_reservations: u64,
    pub budget_slices: u64,
    pub fork_operations: u64,
    pub job_runs: u64,
    pub workspace_snapshots: u64,
    pub cas_blob_locations: u64,
    pub audit_events: u64,
    pub api_keys: u64,
}

impl BackupTableCounts {
    fn read(db: &Connection) -> Result<Self, ControlError> {
        Ok(db.query_row(
            "SELECT (SELECT COUNT(*) FROM nodes), (SELECT COUNT(*) FROM capsules),
                    (SELECT COUNT(*) FROM budget_pools), (SELECT COUNT(*) FROM budget_reservations),
                    (SELECT COUNT(*) FROM budget_slices), (SELECT COUNT(*) FROM fork_operations),
                    (SELECT COUNT(*) FROM job_runs), (SELECT COUNT(*) FROM workspace_snapshots),
                    (SELECT COUNT(*) FROM cas_blob_locations), (SELECT COUNT(*) FROM audit_events),
                    (SELECT COUNT(*) FROM api_keys)",
            [],
            |row| {
                Ok(Self {
                    nodes: row.get(0)?,
                    capsules: row.get(1)?,
                    budget_pools: row.get(2)?,
                    budget_reservations: row.get(3)?,
                    budget_slices: row.get(4)?,
                    fork_operations: row.get(5)?,
                    job_runs: row.get(6)?,
                    workspace_snapshots: row.get(7)?,
                    cas_blob_locations: row.get(8)?,
                    audit_events: row.get(9)?,
                    api_keys: row.get(10)?,
                })
            },
        )?)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BackupWorkspaceSnapshotRef {
    pub namespace: Namespace,
    pub snapshot_id: String,
    pub sha256: String,
    pub source_capsule: Option<CapsuleId>,
    pub recorded_at_ms: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BackupJobWinnerRef {
    pub job_id: String,
    pub namespace: Namespace,
    pub status: JobRunStatus,
    pub winning_candidate_index: Option<usize>,
    pub winner_capsule_id: Option<CapsuleId>,
    pub workspace_digest: Option<String>,
    pub snapshot_sha256: Option<String>,
    pub diff_sha256: Option<String>,
    pub manifest_sha256: Option<String>,
    pub updated_at_ms: i64,
}

pub(crate) struct ExportedBackupProjection {
    pub(crate) position: crate::raft::SnapshotPosition,
    pub(crate) sqlite_version: String,
    pub(crate) projection_sha256: String,
    pub(crate) projection_bytes: u64,
    pub(crate) table_counts: BackupTableCounts,
    pub(crate) cas_blob_locations: Vec<CasBlobLocation>,
    pub(crate) workspace_snapshots: Vec<BackupWorkspaceSnapshotRef>,
    pub(crate) job_winners: Vec<BackupJobWinnerRef>,
    pub(crate) referenced_cas_digests: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OutboxIntent {
    pub intent_id: i64,
    #[serde(default)]
    pub operation_id: String,
    pub kind: String,
    pub target_node_id: NodeId,
    pub payload_json: String,
    pub created_at_ms: i64,
}

/// Authoritative command-sourced `StateEngine` backed by SQLite `WAL` (standalone `FULL` or
/// `OpenRaft`-driven derived projection where Raft WAL enforces quorum `fdatasync`).
pub struct StateEngine {
    durability: ControlDurabilityInfo,
    raft_snapshot_root: Option<PathBuf>,
    full_sync: bool,
    clock: Arc<dyn Clock>,
    checkpoint: Option<checkpoint::Checkpoint>,
    projector: Option<memory::Projector>,
    external_version: Option<i64>,
    conn: Mutex<Connection>,
    pool_reader: Option<Mutex<Connection>>,
    snapshot_changes: Mutex<incremental::Changes>,
    pub(crate) backup_export: Arc<tokio::sync::Mutex<()>>,
}

pub(crate) struct AuditPage {
    pub events: Vec<karyon_schema::GovernanceAuditEvent>,
    pub checkpoint: Option<AuditChainCheckpoint>,
    pub verification: Option<Result<String, ControlError>>,
}

impl StateEngine {
    pub fn open(sqlite_path: &Path, clock: Arc<dyn Clock>) -> Result<Self, ControlError> {
        Self::open_with_sync(sqlite_path, clock, true)
    }

    pub(crate) fn open_raft_projection(
        sqlite_path: &Path,
        snapshots: &Path,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ControlError> {
        std::fs::create_dir_all(snapshots)?;
        incremental::reap_abandoned(snapshots)?;
        let mut engine = Self::open_with_sync(sqlite_path, clock, false)?;
        engine.raft_snapshot_root = Some(snapshots.to_owned());
        Self::in_memory(engine)
    }

    pub fn open_with_sync(
        sqlite_path: &Path,
        clock: Arc<dyn Clock>,
        full_sync: bool,
    ) -> Result<Self, ControlError> {
        if let Some(parent) = sqlite_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(sqlite_path)?;
        let sync_pragma = if full_sync { "FULL" } else { "NORMAL" };
        conn.execute_batch(&format!(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = {sync_pragma};
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;
            "
        ))?;

        let sqlite_version: String = conn.query_row("SELECT sqlite_version()", [], |r| r.get(0))?;
        let journal_mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        let synchronous: i64 = conn.query_row("PRAGMA synchronous", [], |r| r.get(0))?;

        if !journal_mode.eq_ignore_ascii_case("wal") {
            return Err(ControlError::InvalidState(format!(
                "Control SQLite expected WAL journal_mode, got '{journal_mode}'"
            )));
        }
        if full_sync && synchronous < 2 {
            return Err(ControlError::InvalidState(format!(
                "Control SQLite expected synchronous >= FULL (2), got {synchronous}"
            )));
        }

        Self::initialize_schema(&conn)?;
        Ok(Self {
            durability: ControlDurabilityInfo {
                sqlite_version,
                journal_mode,
                synchronous,
                db_path: sqlite_path.to_path_buf(),
            },
            raft_snapshot_root: None,
            full_sync,
            clock,
            projector: None,
            external_version: None,
            checkpoint: if full_sync {
                None
            } else {
                checkpoint::Checkpoint::start(sqlite_path, &conn)
            },
            conn: Mutex::new(conn),
            // Pin a read-only handle to the same file for this engine's lifetime.
            // Snapshot installs use an in-place SQLite backup transaction. Never
            // reopen by path on a request or keep a read transaction across barriers.
            pool_reader: if !full_sync && sqlite_path.is_file() {
                Connection::open_with_flags(sqlite_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                    .ok()
                    .map(Mutex::new)
            } else {
                None
            },
            snapshot_changes: Mutex::default(),
            backup_export: Arc::default(),
        })
    }

    fn initialize_schema(conn: &Connection) -> Result<(), ControlError> {
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS job_runs (
                id TEXT PRIMARY KEY, namespace TEXT NOT NULL, idempotency_key TEXT, digest TEXT NOT NULL,
                revision INTEGER NOT NULL, terminal INTEGER NOT NULL, record TEXT NOT NULL,
                UNIQUE(namespace, idempotency_key)
            );
            CREATE INDEX IF NOT EXISTS job_reconciliation ON job_runs(terminal);
            CREATE TABLE IF NOT EXISTS job_events (
                job_id TEXT NOT NULL REFERENCES job_runs(id), seq INTEGER NOT NULL, event TEXT NOT NULL,
                PRIMARY KEY(job_id, seq)
            );
            CREATE TABLE IF NOT EXISTS command_log (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                command_json TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS nodes (
                node_id TEXT PRIMARY KEY,
                instance_id TEXT NOT NULL,
                epoch INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS cas_endpoints (server_id INTEGER PRIMARY KEY, url TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS node_storage_losses (
                node_id TEXT PRIMARY KEY, node_epoch INTEGER NOT NULL,
                confirmed_at_ms INTEGER NOT NULL, reason TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS pending_workspace_recovery (
                capsule_id TEXT PRIMARY KEY, node_id TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS node_maintenance (
                node_id TEXT PRIMARY KEY,
                cordoned INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS node_warm_pool (
                node_id TEXT PRIMARY KEY, revision INTEGER NOT NULL, paused INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS node_leases (
                node_id TEXT PRIMARY KEY,
                epoch INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL,
                telemetry TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS budget_pools (
                pool_id TEXT PRIMARY KEY,
                namespace TEXT NOT NULL,
                max_cost_micro_usd INTEGER NOT NULL,
                spent_micro_usd INTEGER NOT NULL DEFAULT 0,
                held_micro_usd INTEGER NOT NULL DEFAULT 0,
                pricing_version TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS capsule_budgets (
                capsule_id TEXT PRIMARY KEY,
                max_cost_micro_usd INTEGER,
                spent_micro_usd INTEGER NOT NULL DEFAULT 0,
                held_micro_usd INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS budget_reservations (
                namespace TEXT NOT NULL,
                operation_id TEXT NOT NULL,
                pool_id TEXT NOT NULL,
                capsule_id TEXT NOT NULL,
                epoch INTEGER NOT NULL,
                pricing_version TEXT NOT NULL,
                reserved_micro_usd INTEGER NOT NULL,
                actual_micro_usd INTEGER,
                status TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL,
                settled_at_ms INTEGER,
                PRIMARY KEY (namespace, operation_id)
            );

            CREATE TABLE IF NOT EXISTS capsules (
                capsule_id TEXT PRIMARY KEY,
                namespace TEXT NOT NULL,
                node_id TEXT NOT NULL,
                parent_id TEXT,
                family_baseline_id TEXT NOT NULL,
                generation INTEGER NOT NULL,
                current_generation_id TEXT NOT NULL,
                ancestor_generations_json TEXT NOT NULL DEFAULT '[]',
                epoch INTEGER NOT NULL,
                budget_pool_id TEXT NOT NULL,
                lifecycle TEXT NOT NULL,
                active_fork_key TEXT,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL,
                branch_label TEXT
            );

            CREATE TABLE IF NOT EXISTS fork_operations (
                namespace TEXT NOT NULL,
                request_id TEXT NOT NULL,
                parent_id TEXT NOT NULL,
                child_id TEXT NOT NULL,
                node_id TEXT NOT NULL,
                budget_pool_id TEXT NOT NULL,
                params_digest TEXT NOT NULL,
                queue_pos INTEGER NOT NULL,
                timeout_ms INTEGER NOT NULL,
                parent_generation INTEGER,
                parent_epoch INTEGER,
                child_epoch INTEGER,
                status TEXT NOT NULL,
                decision_seq INTEGER NOT NULL,
                ready INTEGER NOT NULL DEFAULT 0,
                error_reason TEXT,
                receipt_json TEXT,
                timings_json TEXT,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL,
                branch_label TEXT,
                PRIMARY KEY (namespace, request_id)
            );

            CREATE INDEX IF NOT EXISTS idx_fork_parent_queue
                ON fork_operations(parent_id, queue_pos);

            CREATE TABLE IF NOT EXISTS generation_refs (
                generation_id TEXT PRIMARY KEY,
                closed_for_new_refs INTEGER NOT NULL DEFAULT 0,
                gc_permit_id TEXT,
                deletion_confirmed INTEGER NOT NULL DEFAULT 0,
                confirmed_at_ms INTEGER
            );

            CREATE TABLE IF NOT EXISTS capability_grants (
                grant_id TEXT PRIMARY KEY,
                capsule_id TEXT NOT NULL,
                namespace TEXT NOT NULL,
                capability_id TEXT NOT NULL,
                grant_json TEXT NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS acquire_requests (
                namespace TEXT NOT NULL,
                request_id TEXT NOT NULL,
                params_digest TEXT NOT NULL,
                capsule_id TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL,
                PRIMARY KEY (namespace, request_id)
            );

            CREATE TABLE IF NOT EXISTS outbox_intents (
                intent_id INTEGER PRIMARY KEY AUTOINCREMENT,
                operation_id TEXT NOT NULL DEFAULT '',
                kind TEXT NOT NULL,
                target_node_id TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL,
                delivered INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS parked_approvals (
                approval_id TEXT PRIMARY KEY,
                capsule_id TEXT NOT NULL,
                namespace TEXT NOT NULL,
                epoch INTEGER NOT NULL,
                capability_id TEXT NOT NULL,
                job_id TEXT,
                status TEXT NOT NULL,
                request_json TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_parked_approvals_ns_created
                ON parked_approvals(namespace, created_at_ms, approval_id);
            CREATE INDEX IF NOT EXISTS idx_parked_approvals_capsule_status
                ON parked_approvals(capsule_id, status);

            CREATE TABLE IF NOT EXISTS approval_events (
                seq INTEGER PRIMARY KEY,
                namespace TEXT NOT NULL,
                approval_id TEXT NOT NULL,
                capsule_id TEXT NOT NULL,
                capability_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                status TEXT NOT NULL,
                detail_json TEXT NOT NULL,
                timestamp_ms INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_approval_events_ns_seq
                ON approval_events(namespace, seq);

            CREATE TABLE IF NOT EXISTS api_keys (
                key_id TEXT PRIMARY KEY,
                namespace TEXT NOT NULL,
                label TEXT NOT NULL,
                is_admin INTEGER NOT NULL DEFAULT 0,
                key_prefix TEXT NOT NULL,
                key_hash TEXT NOT NULL UNIQUE,
                created_at_ms INTEGER NOT NULL,
                expires_at_ms INTEGER,
                revoked INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS blackboard_leases (
                namespace TEXT NOT NULL,
                lease_key TEXT NOT NULL,
                holder_capsule_id TEXT NOT NULL,
                holder_epoch INTEGER NOT NULL,
                fencing_token INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL,
                PRIMARY KEY (namespace, lease_key)
            );

            CREATE TABLE IF NOT EXISTS blackboard_entries (
                namespace TEXT NOT NULL,
                entry_key TEXT NOT NULL,
                value_json TEXT NOT NULL,
                version INTEGER NOT NULL,
                last_writer_capsule_id TEXT NOT NULL,
                last_writer_epoch INTEGER NOT NULL,
                last_fencing_token INTEGER NOT NULL DEFAULT 0,
                updated_at_ms INTEGER NOT NULL,
                PRIMARY KEY (namespace, entry_key)
            );

            CREATE TABLE IF NOT EXISTS service_dedup_bindings (
                namespace TEXT NOT NULL,
                service_id TEXT NOT NULL,
                dedup_key TEXT NOT NULL,
                capsule_id TEXT NOT NULL,
                budget_pool_id TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1,
                coalesced_count INTEGER NOT NULL DEFAULT 1,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL,
                PRIMARY KEY (namespace, service_id, dedup_key)
            );

            CREATE TABLE IF NOT EXISTS budget_slices (
                slice_id TEXT PRIMARY KEY,
                namespace TEXT NOT NULL,
                pool_id TEXT NOT NULL,
                node_id TEXT NOT NULL,
                capsule_id TEXT,
                granted_micro_usd INTEGER NOT NULL,
                spent_micro_usd INTEGER NOT NULL DEFAULT 0,
                returned_micro_usd INTEGER NOT NULL DEFAULT 0,
                pricing_version TEXT NOT NULL,
                leased_at_ms INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL,
                active INTEGER NOT NULL DEFAULT 1,
                [returning] INTEGER NOT NULL DEFAULT 0,
                node_epoch INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS budget_unknown_spends (
                namespace TEXT NOT NULL, operation_id TEXT NOT NULL,
                pool_id TEXT NOT NULL, capsule_id TEXT, slice_id TEXT, node_id TEXT,
                source TEXT NOT NULL CHECK(source IN ('slice_op','reservation','node_disk_loss')),
                reserved_micro_usd INTEGER NOT NULL CHECK(reserved_micro_usd > 0),
                actual_micro_usd INTEGER, released_micro_usd INTEGER,
                status TEXT NOT NULL CHECK(status IN ('PENDING','RESOLVED')),
                request_digest_hex TEXT, reason TEXT NOT NULL, external_bill_ref TEXT,
                resolved_by TEXT, reported_at_ms INTEGER NOT NULL, resolved_at_ms INTEGER,
                PRIMARY KEY(namespace, operation_id)
            );
            CREATE INDEX IF NOT EXISTS idx_budget_unknown_spends_pool_status
                ON budget_unknown_spends(pool_id,status);
            CREATE INDEX IF NOT EXISTS idx_budget_unknown_spends_slice_status
                ON budget_unknown_spends(slice_id,status);

            CREATE TABLE IF NOT EXISTS budget_slice_reconciliations (
                slice_id TEXT NOT NULL,
                seq INTEGER NOT NULL,
                spent_delta_micro_usd INTEGER NOT NULL,
                applied_at_ms INTEGER NOT NULL,
                PRIMARY KEY (slice_id, seq)
            );

            CREATE TABLE IF NOT EXISTS raft_meta (
                meta_key TEXT PRIMARY KEY,
                meta_value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS fork_many_batches (
                namespace TEXT NOT NULL,
                request_id TEXT NOT NULL,
                parent_id TEXT NOT NULL,
                params_digest TEXT NOT NULL,
                outcome_json TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL,
                PRIMARY KEY (namespace, request_id)
            );
            CREATE TABLE IF NOT EXISTS fork_many_stage_aborts (
                namespace TEXT NOT NULL, request_id TEXT NOT NULL, parent_id TEXT NOT NULL,
                PRIMARY KEY(namespace, request_id)
            );
            CREATE TABLE IF NOT EXISTS fork_many_activations (
                namespace TEXT NOT NULL, request_id TEXT NOT NULL, activated_at_ms INTEGER NOT NULL,
                PRIMARY KEY(namespace, request_id)
            );

            CREATE TABLE IF NOT EXISTS node_gateways (
                node_id TEXT PRIMARY KEY,
                hosting_server_id INTEGER NOT NULL,
                conn_epoch INTEGER NOT NULL,
                server_mesh_addr TEXT NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS cas_blob_locations (
                sha256 TEXT PRIMARY KEY,
                snapshot_id TEXT,
                bytes INTEGER NOT NULL,
                replicas_json TEXT NOT NULL,
                s3_key TEXT,
                preserved_git INTEGER NOT NULL DEFAULT 0,
                updated_at_ms INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_cas_blob_snapshot_id ON cas_blob_locations(snapshot_id);
            CREATE TABLE IF NOT EXISTS workspace_snapshots (
                namespace TEXT NOT NULL,
                snapshot_id TEXT NOT NULL,
                sha256 TEXT NOT NULL REFERENCES cas_blob_locations(sha256),
                source_capsule TEXT NOT NULL,
                recorded_at_ms INTEGER NOT NULL,
                PRIMARY KEY(namespace,snapshot_id,source_capsule)
            );
            CREATE INDEX IF NOT EXISTS idx_workspace_snapshot_source
                ON workspace_snapshots(namespace,source_capsule);

            CREATE TABLE IF NOT EXISTS audit_events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_ms INTEGER NOT NULL,
                namespace TEXT NOT NULL,
                capsule_id TEXT,
                actor TEXT NOT NULL,
                kind TEXT NOT NULL,
                traceparent TEXT,
                subject_fingerprint TEXT,
                detail_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_audit_events_ns_seq ON audit_events(namespace, seq);
            CREATE TABLE IF NOT EXISTS audit_archive_checkpoints (
                id INTEGER PRIMARY KEY CHECK(id = 1),
                archived_through_seq INTEGER NOT NULL, checkpoint_hash TEXT NOT NULL,
                archived_at_ms INTEGER NOT NULL, archive_cutpoint_id TEXT
            );
            CREATE TABLE IF NOT EXISTS job_idempotency_tombstones (
                namespace TEXT NOT NULL, idempotency_key TEXT NOT NULL, job_id TEXT NOT NULL,
                params_digest TEXT NOT NULL, terminal_status TEXT NOT NULL, winning_capsule_id TEXT,
                archived_at_ms INTEGER NOT NULL, PRIMARY KEY(namespace, idempotency_key)
            );
            CREATE TABLE IF NOT EXISTS acquire_idempotency_tombstones (
                namespace TEXT NOT NULL, request_id TEXT NOT NULL, params_digest TEXT NOT NULL,
                capsule_id TEXT NOT NULL, terminal_lifecycle TEXT NOT NULL, node_id TEXT NOT NULL,
                budget_pool_id TEXT NOT NULL, epoch INTEGER NOT NULL, archived_at_ms INTEGER NOT NULL,
                PRIMARY KEY(namespace, request_id)
            );
            CREATE TABLE IF NOT EXISTS fork_idempotency_tombstones (
                namespace TEXT NOT NULL, request_id TEXT NOT NULL, params_digest TEXT NOT NULL,
                parent_id TEXT NOT NULL, child_id TEXT NOT NULL, node_id TEXT NOT NULL,
                budget_pool_id TEXT NOT NULL, status TEXT NOT NULL, decision_seq INTEGER NOT NULL,
                ready INTEGER NOT NULL, archived_at_ms INTEGER NOT NULL, PRIMARY KEY(namespace, request_id)
            );
            CREATE TABLE IF NOT EXISTS fork_queue_watermarks (
                parent_id TEXT PRIMARY KEY, max_queue_pos INTEGER NOT NULL
            );
            ",
        )?;

        crate::reconciler::service_ledger::initialize(conn)?;
        // A single Fork's request and storage receipt are separate Raft commands.
        // Keep the label in the queue until the child can be created atomically.
        for table in ["capsules", "fork_operations"] {
            let exists: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name='branch_label')",
                [table],
                |row| row.get(0),
            )?;
            if !exists {
                conn.execute(
                    &format!("ALTER TABLE {table} ADD COLUMN branch_label TEXT"),
                    [],
                )?;
            }
        }
        for column in ["returning", "node_epoch"] {
            let exists: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('budget_slices') WHERE name=?1)",
                [column],
                |row| row.get(0),
            )?;
            if !exists {
                conn.execute(
                    &format!(
                        "ALTER TABLE budget_slices ADD COLUMN [{column}] INTEGER NOT NULL DEFAULT 0"
                    ),
                    [],
                )?;
            }
        }
        let outbox_columns = {
            let mut stmt = conn.prepare("PRAGMA table_info(outbox_intents)")?;
            stmt.query_map([], |r| r.get::<_, String>(1))?
                .collect::<Result<Vec<_>, _>>()?
        };
        if !outbox_columns.iter().any(|c| c == "delivered") {
            conn.execute(
                "ALTER TABLE outbox_intents ADD COLUMN delivered INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
        }
        if !outbox_columns.iter().any(|c| c == "operation_id") {
            conn.execute(
                "ALTER TABLE outbox_intents ADD COLUMN operation_id TEXT NOT NULL DEFAULT ''",
                [],
            )?;
        }
        conn.execute_batch(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_outbox_intents_operation_id
                ON outbox_intents(operation_id) WHERE operation_id != '';
             UPDATE outbox_intents SET operation_id = 'outbox_' || intent_id WHERE operation_id = '';
             CREATE INDEX IF NOT EXISTS idx_pending_outbox_node
                ON outbox_intents(target_node_id, intent_id) WHERE delivered = 0;
             CREATE INDEX IF NOT EXISTS idx_pending_fork_outbox
                ON outbox_intents(json_extract(payload_json, '$.forkKey.namespace'),
                                  json_extract(payload_json, '$.forkKey.requestId'))
                WHERE delivered = 0 AND kind IN ('EnqueueForkNotice', 'ExecuteFork', 'ActivateFork');",
        )?;

        Ok(())
    }

    // A blocking apply can hold the last Projection reference during implicit
    // shutdown. Release backpressure before waiting for that reference to drop.
    pub(crate) fn request_checkpoint_stop(&self) {
        if let Some(p) = &self.projector {
            p.request_stop();
        }
        if let Some(worker) = &self.checkpoint {
            worker.request_stop();
        }
    }

    pub(crate) fn stop_checkpoint(&self) {
        if let Some(p) = &self.projector {
            p.request_stop();
            let _guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            p.stop();
        }
        if let Some(worker) = &self.checkpoint {
            worker.stop();
        }
    }

    pub(crate) fn check_projection_health(&self) -> Result<(), ControlError> {
        if let Some(p) = &self.projector {
            p.check()?;
        }
        Ok(())
    }

    /// Wait until an independent SQLite reader can open a transaction covering
    /// the applied prefix observed at entry. This does not perform a Raft ReadIndex.
    pub fn wait_for_projection(&self) -> Result<(), ControlError> {
        if let Some(p) = &self.projector {
            p.read(|_| Ok(()))?;
        }
        Ok(())
    }

    pub fn durability_info(&self) -> &ControlDurabilityInfo {
        &self.durability
    }

    pub(crate) fn with_conn<F, T>(&self, f: F) -> Result<T, ControlError>
    where
        F: FnOnce(&Connection) -> Result<T, ControlError>,
    {
        let conn = self.reader()?;
        f(&conn)
    }

    fn reader(&self) -> Result<std::sync::MutexGuard<'_, Connection>, ControlError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ControlError::InvalidState("state machine lock poisoned".into()))?;
        self.check_projection_health()?;
        Ok(conn)
    }

    fn writer(&self) -> Result<std::sync::MutexGuard<'_, Connection>, ControlError> {
        self.writer_traced(None)
    }

    fn writer_traced(
        &self,
        mut trace: Option<&mut crate::raft::timing::ProjectionTrace>,
    ) -> Result<std::sync::MutexGuard<'_, Connection>, ControlError> {
        loop {
            let start = trace.as_ref().map(|_| std::time::Instant::now());
            let writer = self.reader()?;
            if let (Some(trace), Some(start)) = (trace.as_deref_mut(), start) {
                trace.locked(start.elapsed());
            }
            if let Some(worker) = &self.checkpoint
                && let Some(retry) = worker.admit(&writer)?
            {
                // A snapshot reader may need this same mutex to finish.
                drop(writer);
                retry.wait();
                continue;
            }
            return Ok(writer);
        }
    }

    pub(crate) fn with_tx<F, T>(&self, f: F) -> Result<T, ControlError>
    where
        F: FnOnce(&Transaction<'_>, i64) -> Result<T, ControlError>,
    {
        if let Some(p) = &self.projector {
            return self.local_write(p, |disk| disk.with_tx(f));
        }
        let mut conn = self.writer()?;
        let now_ms = self.clock.now_ms();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let res = f(&tx, now_ms)?;
        tx.commit()?;
        Ok(res)
    }

    pub fn list_capsules(
        &self,
        namespace: Option<&Namespace>,
    ) -> Result<Vec<CapsuleRecord>, ControlError> {
        let conn = self.reader()?;
        // Project the whole tree and its effective idle deadlines in a single
        // snapshot, without two additional SQLite lookups per Capsule.
        let mut stmt = conn.prepare_cached(&visible_capsules_sql(
            "(?2 IS NULL OR namespace = ?2) ORDER BY created_at_ms",
        ))?;
        let rows = stmt.query_map(
            params![self.clock.now_ms(), namespace.map(Namespace::as_str)],
            read_visible_capsule,
        )?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    pub fn command_log_len(&self) -> Result<u64, ControlError> {
        let conn = self.reader()?;
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM command_log", [], |r| r.get(0))?;
        Ok(n.max(0) as u64)
    }

    /// Executes one `ControlCommand` deterministically inside a single SQLite `IMMEDIATE`
    /// WAL transaction, committing `command_log`, projections, and outbox atomically.
    pub fn apply(&self, cmd: ControlCommand) -> Result<CommandOutput, ControlError> {
        if let Some(p) = &self.projector {
            return self.local_write(p, |disk| disk.apply(cmd));
        }
        let now_ms = self.clock.now_ms();
        let mut conn = self.writer()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let seq = current_projection_seq(&tx)? + 1;
        let out = apply_single_in_tx(&tx, cmd, now_ms, true, seq)?;
        tx.commit()?;
        Ok(out)
    }

    /// Executes a Raft Group-Commit batch of `(ControlCommand, timestamp_ms)` pairs inside ONE
    /// atomic SQLite `IMMEDIATE` transaction (using per-command `SAVEPOINT`s so an individual
    /// domain rejection like `BudgetExceeded` or `Conflict` rolls back only that command without
    /// aborting valid peers in the batch), atomically updating `raft_meta` pointers.
    /// Local failures abort the entire batch so Raft can replay it from the previous position.
    /// A supplied applied position identifies OpenRaft as the durable command log.
    pub fn apply_batch_deterministic(
        &self,
        entries: &[(ControlCommand, i64)],
        last_applied_json: Option<&str>,
        last_membership_json: Option<&str>,
    ) -> Result<Vec<Result<CommandOutput, ControlError>>, ControlError> {
        if let Some(p) = &self.projector {
            return self.local_write(p, |disk| {
                disk.apply_batch_deterministic(entries, last_applied_json, last_membership_json)
            });
        }
        self.apply_owned_batch(
            entries.iter().cloned(),
            last_applied_json,
            last_membership_json,
            |_| {},
        )
    }

    pub(crate) fn apply_owned_batch(
        &self,
        entries: impl ExactSizeIterator<Item = (ControlCommand, i64)>,
        last_applied_json: Option<&str>,
        last_membership_json: Option<&str>,
        mut mark: impl FnMut(&'static str),
    ) -> Result<Vec<Result<CommandOutput, ControlError>>, ControlError> {
        let mut conn = self.writer()?;
        if let Some(p) = &self.projector {
            let position = last_applied_json
                .ok_or_else(|| ControlError::InvalidState("missing apply position".into()))?;
            let commands: memory::Commands = entries.collect();
            let results = self.execute_batch(
                &mut conn,
                commands.iter().cloned(),
                Some(position),
                last_membership_json,
                None,
                &mut mark,
            )?;
            p.enqueue(commands, &results, position, last_membership_json)?;
            mark("project_enqueue");
            return Ok(results);
        }
        self.execute_batch(
            &mut conn,
            entries,
            last_applied_json,
            last_membership_json,
            None,
            mark,
        )
    }

    fn execute_batch(
        &self,
        conn: &mut Connection,
        entries: impl ExactSizeIterator<Item = (ControlCommand, i64)>,
        last_applied_json: Option<&str>,
        last_membership_json: Option<&str>,
        expected: Option<&[memory::Outcome]>,
        mut mark: impl FnMut(&'static str),
    ) -> Result<Vec<memory::Outcome>, ControlError> {
        mark("sql_mutex");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        mark("sql_begin");
        self.verify_disk_owner(&tx)?;
        let before = tx.total_changes();
        let mut tracked = last_applied_json
            .map(|_| incremental::Batch::new(entries.len(), last_membership_json.is_some()));
        let mut results = Vec::with_capacity(entries.len());
        // IMMEDIATE excludes other writers. A rejected command rolls back its
        // sequence write, so only successful commands advance this cursor.
        let mut seq = if entries.len() == 0 {
            0
        } else {
            current_projection_seq(&tx)?
        };

        for (cmd, ts) in entries {
            tracked = tracked.and_then(|batch| batch.track(&cmd));
            tx.prepare_cached("SAVEPOINT apply_command")?.execute([])?;
            match apply_single_in_tx(&tx, cmd, ts, last_applied_json.is_none(), seq + 1) {
                Ok(out) => {
                    seq += 1;
                    results.push(Ok(out));
                }
                Err(err) if is_command_rejection(&err) => {
                    tracked = None;
                    tx.prepare_cached("ROLLBACK TO apply_command")?
                        .execute([])?;
                    results.push(Err(err));
                }
                Err(err) => return Err(err),
            }
            tx.prepare_cached("RELEASE apply_command")?.execute([])?;
        }

        write_raft_meta_pair(&tx, last_applied_json, last_membership_json)?;
        if expected.is_some_and(|values| values != results) {
            return Err(ControlError::InvalidState(
                "Raft projection replay diverged".into(),
            ));
        }
        mark("sql_body");
        tx.commit()?;
        mark("sql_commit");
        self.snapshot_changes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record(tracked, conn.total_changes() - before);
        mark("sql_track");
        Ok(results)
    }

    pub fn get_raft_meta(&self, key: &str) -> Result<Option<String>, ControlError> {
        let conn = self.reader()?;
        let val: Option<String> = conn
            .query_row(
                "SELECT meta_value FROM raft_meta WHERE meta_key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()?;
        Ok(val)
    }

    pub fn query_fork_many(
        &self,
        fork_key: &ForkKey,
        expected_digest: &str,
    ) -> Result<Option<ForkManyOutcome>, ControlError> {
        let conn = self.reader()?;
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT params_digest, outcome_json FROM fork_many_batches
                 WHERE namespace = ?1 AND request_id = ?2",
                params![fork_key.namespace.0, fork_key.request_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((stored_digest, outcome_json)) = row else {
            return Ok(None);
        };
        if stored_digest != expected_digest {
            return Err(ControlError::Conflict(format!(
                "fork-many Idempotency-Key '{}' already bound to different parameters",
                fork_key.canonical_key()
            )));
        }
        let mut outcome: ForkManyOutcome = serde_json::from_str(&outcome_json)?;
        if !batch_is_active(&conn, fork_key)? {
            set_batch_activation(&mut outcome, false);
        }
        let lost: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM capsules c JOIN node_storage_losses l
            USING(node_id) WHERE c.capsule_id=?)",
            [&outcome.parent_id.0],
            |r| r.get(0),
        )?;
        if lost {
            for child in &mut outcome.children {
                child.ready = false;
                child.parent_lifecycle = CapsuleLifecycle::Faulted;
                child.child_lifecycle = Some(CapsuleLifecycle::Faulted);
                child.error_reason = Some("execution disk permanently lost".into());
            }
        }
        Ok(Some(outcome))
    }

    pub(crate) fn fork_many_was_aborted(&self, key: &ForkKey) -> Result<bool, ControlError> {
        self.with_conn(|db| Ok(db.query_row("SELECT EXISTS(SELECT 1 FROM fork_many_stage_aborts WHERE namespace=? AND request_id=?)",
            params![key.namespace.0,key.request_id], |r|r.get(0))?))
    }

    pub(crate) fn pending_batch_activations(
        &self,
        node: &NodeId,
    ) -> Result<Vec<(ForkManyOutcome, Epoch)>, ControlError> {
        self.with_conn(|db| {
            let mut stmt = db.prepare("SELECT b.outcome_json,c.epoch FROM fork_many_batches b
                JOIN capsules c ON c.capsule_id=b.parent_id
                LEFT JOIN fork_many_activations a ON a.namespace=b.namespace AND a.request_id=b.request_id
                WHERE c.node_id=? AND c.lifecycle='Recovering' AND a.request_id IS NULL ORDER BY b.rowid")?;
            stmt.query_map([&node.0], |r| Ok((r.get::<_,String>(0)?,Epoch(r.get(1)?))))?
                .map(|row| { let (json,epoch) = row?; Ok((serde_json::from_str(&json)?,epoch)) }).collect()
        })
    }

    pub fn get_node_gateway(
        &self,
        node_id: &NodeId,
    ) -> Result<Option<NodeGatewayRecord>, ControlError> {
        let conn = self.reader()?;
        let row = conn
            .query_row(
                "SELECT node_id, hosting_server_id, conn_epoch, server_mesh_addr, updated_at_ms
                 FROM node_gateways WHERE node_id = ?1",
                params![node_id.0],
                |r| {
                    Ok(NodeGatewayRecord {
                        node_id: NodeId::new(r.get::<_, String>(0)?),
                        hosting_server_id: r.get::<_, i64>(1)?.max(0) as u64,
                        conn_epoch: r.get::<_, i64>(2)?.max(0) as u64,
                        server_mesh_addr: r.get(3)?,
                        updated_at_ms: r.get(4)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn list_node_gateways(&self) -> Result<Vec<NodeGatewayRecord>, ControlError> {
        let conn = self.reader()?;
        let mut stmt = conn.prepare(
            "SELECT node_id, hosting_server_id, conn_epoch, server_mesh_addr, updated_at_ms
             FROM node_gateways ORDER BY node_id ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(NodeGatewayRecord {
                    node_id: NodeId::new(r.get::<_, String>(0)?),
                    hosting_server_id: r.get::<_, i64>(1)?.max(0) as u64,
                    conn_epoch: r.get::<_, i64>(2)?.max(0) as u64,
                    server_mesh_addr: r.get(3)?,
                    updated_at_ms: r.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn list_audit_events(
        &self,
        namespace: Option<&Namespace>,
        limit: usize,
    ) -> Result<Vec<karyon_schema::GovernanceAuditEvent>, ControlError> {
        Ok(self.audit_page(namespace, None, limit, false)?.events)
    }

    /// Read the page and its anchor from one snapshot, even during archive pruning.
    pub(crate) fn audit_page(
        &self,
        namespace: Option<&Namespace>,
        after_seq: Option<u64>,
        limit: usize,
        verify: bool,
    ) -> Result<AuditPage, ControlError> {
        let mut conn = self.reader()?;
        let tx = conn.transaction()?;
        let checkpoint = read_audit_checkpoint(&tx)?;
        let cursor = after_seq.unwrap_or(0).min(i64::MAX as u64) as i64;
        let cap = limit.clamp(1, 5_000) as i64;
        let order = if after_seq.is_some() { "ASC" } else { "DESC" };
        let filter = if namespace.is_some() {
            "AND namespace = ?3"
        } else {
            ""
        };
        let mut events = Vec::new();
        {
            let mut stmt = tx.prepare(&format!(
                "SELECT seq, timestamp_ms, namespace, capsule_id, actor, kind,
                        traceparent, subject_fingerprint, detail_json, prev_hash, entry_hash
                 FROM audit_events WHERE seq > ?1 {filter} ORDER BY seq {order} LIMIT ?2"
            ))?;
            let mut rows = match namespace {
                Some(ns) => stmt.query(params![cursor, cap, ns.0])?,
                None => stmt.query(params![cursor, cap])?,
            };
            while let Some(row) = rows.next()? {
                events.push(read_audit_event(row)?);
            }
        }
        // With no cursor retain the original API's latest-N, oldest-first semantics.
        if after_seq.is_none() {
            events.reverse();
        }
        let verification =
            verify.then(|| verify_live_audit_through(&tx, i64::MAX).map(|(_, head)| head));
        tx.commit()?;
        Ok(AuditPage {
            events,
            checkpoint,
            verification,
        })
    }

    pub fn audit_archive_checkpoint(&self) -> Result<Option<AuditChainCheckpoint>, ControlError> {
        self.with_conn(read_audit_checkpoint)
    }

    /// Verifies the live suffix against its archive checkpoint or genesis, returning its length and head.
    pub fn verify_audit_log(&self) -> Result<(usize, String), ControlError> {
        let mut conn = self.reader()?;
        let tx = conn.transaction()?;
        let result = verify_live_audit_through(&tx, i64::MAX)?;
        tx.commit()?;
        Ok(result)
    }

    pub fn get_cas_blob_location(
        &self,
        sha256: &str,
    ) -> Result<Option<CasBlobLocation>, ControlError> {
        let conn = self.reader()?;
        let mut stmt = conn.prepare(
            "SELECT sha256, snapshot_id, bytes, replicas_json, s3_key, preserved_git, updated_at_ms
             FROM cas_blob_locations WHERE sha256 = ?1",
        )?;
        stmt.query_and_then([sha256], cas_blob_location_row)?
            .next()
            .transpose()
    }

    pub fn get_cas_blob_by_snapshot_id(
        &self,
        snapshot_id: &str,
    ) -> Result<Option<CasBlobLocation>, ControlError> {
        let conn = self.reader()?;
        let sha: Option<String> = conn
            .query_row(
                "SELECT sha256 FROM cas_blob_locations WHERE snapshot_id = ?1",
                params![snapshot_id],
                |r| r.get(0),
            )
            .optional()?;
        drop(conn);
        match sha {
            Some(s) => self.get_cas_blob_location(&s),
            None => Ok(None),
        }
    }

    pub fn list_under_replicated_cas_blobs(
        &self,
        min_replicas: usize,
        alive_servers: Option<&[u64]>,
    ) -> Result<Vec<CasBlobLocation>, ControlError> {
        let conn = self.reader()?;
        let mut stmt = conn.prepare(
            "SELECT sha256, snapshot_id, bytes, replicas_json, s3_key, preserved_git, updated_at_ms
             FROM cas_blob_locations ORDER BY updated_at_ms ASC",
        )?;
        let mut out = Vec::new();
        for row in stmt.query_and_then([], cas_blob_location_row)? {
            let blob = row?;
            let effective_count = if let Some(alive) = alive_servers {
                blob.replicas.iter().filter(|r| alive.contains(r)).count()
            } else {
                blob.replicas.len()
            };
            if effective_count < min_replicas {
                out.push(blob);
            }
        }
        Ok(out)
    }

    pub fn set_raft_meta_pair(
        &self,
        last_applied_json: Option<&str>,
        last_membership_json: Option<&str>,
    ) -> Result<(), ControlError> {
        if let Some(p) = &self.projector {
            return self.local_write(p, |disk| {
                disk.set_raft_meta_pair(last_applied_json, last_membership_json)
            });
        }
        let mut conn = self.writer()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        write_raft_meta_pair(&tx, last_applied_json, last_membership_json)?;
        tx.commit()?;
        Ok(())
    }

    fn snapshot_staging_dir(
        &self,
        standalone_prefix: &str,
    ) -> Result<tempfile::TempDir, ControlError> {
        let mut builder = tempfile::Builder::new();
        let root = match &self.raft_snapshot_root {
            Some(root) => {
                // Startup can reap interrupted SQLite images under the Raft directory lock.
                builder.prefix(incremental::CACHE_PREFIX);
                root.as_path()
            }
            None => {
                builder.prefix(standalone_prefix);
                self.durability
                    .db_path
                    .parent()
                    .filter(|dir| !dir.as_os_str().is_empty())
                    .unwrap_or(Path::new("."))
            }
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(std::fs::Permissions::from_mode(0o700));
        }
        Ok(builder.tempdir_in(root)?)
    }

    pub(crate) fn raft_position(&self) -> Result<crate::raft::SnapshotPosition, ControlError> {
        self.with_conn(crate::raft::SnapshotPosition::read)
    }

    fn prepare_snapshot_reader(&self) {
        if let Some(worker) = &self.checkpoint {
            worker.before_read();
        }
    }

    fn vacuum_projection_into(&self, dest: &Path) -> Result<(), ControlError> {
        let vacuum = |db: &Connection| {
            db.execute("VACUUM INTO ?1", [dest.to_string_lossy().as_ref()])?;
            Ok(())
        };
        let source = &self.durability.db_path;
        if source == Path::new(":memory:") || !source.is_file() {
            return self.with_conn(vacuum);
        }
        // A separate WAL reader pins its own snapshot without serializing Raft applies.
        let reader = Connection::open_with_flags(
            source,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        reader.busy_timeout(std::time::Duration::from_secs(5))?;
        // This read-only connection writes only the ephemeral VACUUM target.
        // SnapshotDiskStore syncs the generation before publishing its manifest.
        reader.pragma_update(None, "synchronous", "OFF")?;
        self.prepare_snapshot_reader();
        vacuum(&reader)
    }

    pub(crate) fn write_raft_snapshot(
        &self,
        output: impl std::io::Write,
    ) -> Result<crate::raft::SnapshotPosition, ControlError> {
        if let Some(p) = &self.projector {
            return p.read(|disk| disk.write_raft_snapshot(output));
        }
        let dir = self.snapshot_staging_dir(".tmp")?;
        let path = dir.path().join("snapshot.sqlite");
        self.vacuum_projection_into(&path)?;
        // Read the index and membership from the very image sent to the follower.
        // The live projection is already free to accept the next batch.
        let image = Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let position = crate::raft::SnapshotPosition::read(&image)?;
        zstd::stream::copy_encode(std::fs::File::open(&path)?, output, 1)?;
        Ok(position)
    }

    // Pin the same read transaction for sizing and copying. Release the live
    // WAL reader before compacting, checking or compressing the private copy.
    fn compact_backup_in_memory(&self) -> Result<Option<Connection>, ControlError> {
        const MAX_IMAGE: u64 = 8 * 1024 * 1024;
        let source = &self.durability.db_path;
        if source == Path::new(":memory:") || !source.is_file() {
            return Ok(None);
        }
        let mut reader = Connection::open_with_flags(
            source,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        reader.busy_timeout(std::time::Duration::from_secs(5))?;
        self.prepare_snapshot_reader();
        let tx = reader.transaction()?;
        let bytes = tx.query_row(
            "SELECT page_count * page_size FROM pragma_page_count, pragma_page_size",
            [],
            |row| row.get::<_, u64>(0),
        )?;
        if bytes > MAX_IMAGE {
            return Ok(None);
        }
        let mut image = Connection::open_in_memory()?;
        if rusqlite::backup::Backup::new(&tx, &mut image)?.step(-1)?
            != rusqlite::backup::StepResult::Done
        {
            return Err(ControlError::InvalidState(
                "incomplete cutpoint copy".into(),
            ));
        }
        tx.commit()?;
        // The copy can still carry a WAL header and deleted rows. Rebuild
        // it as a standalone SQLite image before deriving either digest.
        // Only this size-bounded, disposable connection uses in-memory
        // temporary B-trees. Keep VACUUM spills off the foreground WAL disk.
        image.execute_batch("PRAGMA temp_store=MEMORY; PRAGMA journal_mode=MEMORY; VACUUM;")?;
        Ok(Some(image))
    }

    pub(crate) fn export_backup_cutpoint_projection(
        &self,
        scratch: &Path,
        output: impl Write,
    ) -> Result<ExportedBackupProjection, ControlError> {
        if let Some(p) = &self.projector {
            return p.read(|disk| disk.export_backup_cutpoint_projection(scratch, output));
        }
        let path = scratch.join("cutpoint.sqlite");
        let copy = self.compact_backup_in_memory()?;
        let in_memory = copy.is_some();
        let mut image = match copy {
            Some(image) => image,
            None => {
                self.vacuum_projection_into(&path)?;
                Connection::open_with_flags(
                    &path,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )?
            }
        };
        let tx = image.transaction()?;
        check_sqlite_image(&tx, "PRAGMA quick_check")?;
        let sqlite_version = tx.query_row("SELECT sqlite_version()", [], |r| r.get(0))?;
        let position = crate::raft::SnapshotPosition::read(&tx)?;
        let table_counts = BackupTableCounts::read(&tx)?;
        // The manifest's binary SHA order doubles as a lookup index. Avoid
        // building and freeing a second tree containing every CAS location.
        let mut cas_blob_locations =
            Vec::with_capacity(table_counts.cas_blob_locations.min(65_536) as usize);
        {
            let mut stmt = tx.prepare(
                "SELECT sha256, snapshot_id, bytes, replicas_json, s3_key, preserved_git, updated_at_ms
                 FROM cas_blob_locations ORDER BY sha256 COLLATE BINARY",
            )?;
            for location in stmt.query_and_then([], cas_blob_location_row)? {
                cas_blob_locations.push(location?);
            }
        }
        let mut referenced = BTreeSet::new();
        let workspace_snapshots =
            read_backup_workspace_snapshots(&tx, &cas_blob_locations, &mut referenced)?;
        let job_winners = read_backup_job_winners(&tx, &cas_blob_locations, &mut referenced)?;
        tx.commit()?;

        let mut encoder = zstd::stream::write::Encoder::new(output, 1)?;
        let mut hasher = Sha256::new();
        let mut projection_bytes = 0;
        let mut encode = |chunk: &[u8]| {
            projection_bytes += chunk.len() as u64;
            hasher.update(chunk);
            encoder.write_all(chunk)
        };
        const CHUNK: usize = 64 * 1024;
        if in_memory {
            let serialized = image.serialize(rusqlite::MAIN_DB)?;
            for chunk in serialized.chunks(CHUNK) {
                encode(chunk)?;
            }
        } else {
            drop(image);
            let mut file = std::fs::File::open(&path)?;
            let mut buffer = vec![0; CHUNK];
            loop {
                let n = file.read(&mut buffer)?;
                if n == 0 {
                    break;
                }
                encode(&buffer[..n])?;
            }
        }
        encoder.finish()?;
        Ok(ExportedBackupProjection {
            position,
            sqlite_version,
            projection_sha256: hex::encode(hasher.finalize()),
            projection_bytes,
            table_counts,
            cas_blob_locations,
            workspace_snapshots,
            job_winners,
            referenced_cas_digests: referenced.into_iter().collect(),
        })
    }

    pub fn read_backup_table_counts(&self) -> Result<BackupTableCounts, ControlError> {
        self.with_conn(BackupTableCounts::read)
    }

    pub fn integrity_check(&self) -> Result<(), ControlError> {
        self.with_conn(|db| check_sqlite_image(db, "PRAGMA integrity_check"))
    }

    pub fn export_zstd_snapshot(&self) -> Result<Vec<u8>, ControlError> {
        let mut bytes = Vec::new();
        self.write_raft_snapshot(&mut bytes)?;
        Ok(bytes)
    }

    pub fn install_zstd_snapshot(&self, zstd_bytes: &[u8]) -> Result<(), ControlError> {
        self.install_snapshot_image(zstd_bytes, None, || Ok(()))
    }

    pub(crate) fn install_snapshot_image(
        &self,
        zstd_bytes: &[u8],
        expected: Option<&openraft::SnapshotMeta<u64, crate::RaftPeerNode>>,
        publish: impl FnOnce() -> Result<(), ControlError>,
    ) -> Result<(), ControlError> {
        let dir = self.snapshot_staging_dir(".tmp")?;
        let path = dir.path().join("snapshot.sqlite");
        {
            let mut out =
                std::io::BufWriter::with_capacity(256 * 1024, std::fs::File::create(&path)?);
            zstd::stream::copy_decode(zstd_bytes, &mut out)?;
            out.flush()?;
        }
        {
            let image =
                Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            check_sqlite_image(&image, "PRAGMA quick_check")?;
            if let Some(meta) = expected {
                crate::raft::SnapshotPosition::read(&image)?.verify(meta)?;
            }
        }
        // Migrate the private image in its original journal mode. Switching a
        // VACUUM image to WAL here would sync a throwaway journal. Backup uses
        // the live destination's WAL and commits its applied position at FULL.
        let src = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        src.execute_batch("PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;")?;
        Self::initialize_schema(&src)?;
        // Only publication and replacement require the live writer. Keep
        // them ordered with memory apply and the projector's reload.
        if let Some(p) = &self.projector {
            return self.local_write(p, |disk| disk.replace_projection(&src, publish));
        }
        self.replace_projection(&src, publish)
    }

    fn replace_projection(
        &self,
        src: &Connection,
        publish: impl FnOnce() -> Result<(), ControlError>,
    ) -> Result<(), ControlError> {
        // For a Raft install this durably publishes the verified generation. Startup
        // finishes the install if the process dies before the live database commits.
        publish()?;
        let mut dst = self.writer()?;
        self.snapshot_changes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .installs += 1;
        dst.pragma_update(None, "synchronous", "FULL")?;
        let result = (|| -> Result<(), ControlError> {
            use rusqlite::backup::StepResult;

            let backup = rusqlite::backup::Backup::new(src, &mut dst)?;
            loop {
                match backup.step(128)? {
                    StepResult::Done => return Ok(()),
                    StepResult::More => std::thread::yield_now(),
                    StepResult::Busy | StepResult::Locked => {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    status => {
                        return Err(ControlError::InvalidState(format!(
                            "snapshot install incomplete: {status:?}"
                        )));
                    }
                }
            }
        })();
        if !self.full_sync {
            dst.pragma_update(None, "synchronous", "NORMAL")?;
        }
        result
    }

    pub fn get_budget_slice(
        &self,
        slice_id: &BudgetSliceId,
    ) -> Result<Option<BudgetSliceLease>, ControlError> {
        let conn = self.reader()?;
        load_budget_slice(&conn, slice_id)
    }

    /// Current-authority read barrier for a Fork operation by `(Namespace, request_id)` (ADR-0013).
    pub fn query_fork_authoritative(
        &self,
        fork_key: &ForkKey,
    ) -> Result<Option<ForkOutcome>, ControlError> {
        let conn = self.reader()?;
        load_fork_outcome(&conn, fork_key)
    }

    pub fn get_capsule(
        &self,
        capsule_id: &CapsuleId,
    ) -> Result<Option<CapsuleRecord>, ControlError> {
        let conn = self.reader()?;
        visible_capsule(&conn, capsule_id, self.clock.now_ms())
    }

    pub fn list_active_grants(
        &self,
        capsule_id: &CapsuleId,
    ) -> Result<Vec<CapabilityGrant>, ControlError> {
        let conn = self.reader()?;
        if expired_service_cutoff(&conn, capsule_id, self.clock.now_ms())?.is_some() {
            return Ok(Vec::new());
        }
        let mut stmt = conn.prepare(
            "SELECT grant_json FROM capability_grants WHERE capsule_id = ?1 AND revoked = 0",
        )?;
        let rows = stmt.query_map(params![capsule_id.0], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            let json = r?;
            out.push(serde_json::from_str(&json)?);
        }
        Ok(out)
    }

    pub fn is_gc_deletion_confirmed(&self, generation_id: &str) -> Result<bool, ControlError> {
        let conn = self.reader()?;
        let confirmed: Option<i64> = conn
            .query_row(
                "SELECT deletion_confirmed FROM generation_refs WHERE generation_id = ?1",
                params![generation_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(confirmed == Some(1))
    }

    pub fn count_fork_operations(&self) -> Result<u64, ControlError> {
        let conn = self.reader()?;
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM fork_operations", [], |r| r.get(0))?;
        Ok(n.max(0) as u64)
    }

    pub fn get_node_epoch(&self, node_id: &NodeId) -> Result<Epoch, ControlError> {
        let conn = self.reader()?;
        let ep: Option<i64> = conn
            .query_row(
                "SELECT epoch FROM nodes WHERE node_id = ?1",
                params![node_id.0],
                |r| r.get(0),
            )
            .optional()?;
        Ok(Epoch(ep.unwrap_or(1).max(1) as u64))
    }

    /// Returns `(parent_epoch, child_epoch)` recorded authoritatively for a Fork operation.
    pub fn get_fork_epochs(
        &self,
        fork_key: &ForkKey,
    ) -> Result<Option<(Epoch, Epoch)>, ControlError> {
        let conn = self.reader()?;
        let row: Option<(Option<i64>, Option<i64>)> = conn
            .query_row(
                "SELECT parent_epoch, child_epoch FROM fork_operations
                 WHERE namespace = ?1 AND request_id = ?2",
                params![fork_key.namespace.0, fork_key.request_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(row.map(|(pe, ce)| {
            (
                Epoch(pe.unwrap_or(1).max(1) as u64),
                Epoch(ce.unwrap_or(1).max(1) as u64),
            )
        }))
    }

    pub fn get_prepared_head_dispatch(
        &self,
        fork_key: &ForkKey,
    ) -> Result<Option<PreparedHeadDispatch>, ControlError> {
        let conn = self.reader()?;
        struct Row {
            parent_id: String,
            child_id: String,
            node_id: String,
            parent_gen: Option<i64>,
            parent_epoch: Option<i64>,
            child_epoch: Option<i64>,
            pool_id: String,
            timeout_ms: i64,
            status: String,
        }
        let row: Option<Row> = conn
            .query_row(
                "SELECT parent_id, child_id, node_id, parent_generation, parent_epoch,
                        child_epoch, budget_pool_id, timeout_ms, status
                 FROM fork_operations
                 WHERE namespace = ?1 AND request_id = ?2",
                params![fork_key.namespace.0, fork_key.request_id],
                |r| {
                    Ok(Row {
                        parent_id: r.get(0)?,
                        child_id: r.get(1)?,
                        node_id: r.get(2)?,
                        parent_gen: r.get(3)?,
                        parent_epoch: r.get(4)?,
                        child_epoch: r.get(5)?,
                        pool_id: r.get(6)?,
                        timeout_ms: r.get(7)?,
                        status: r.get(8)?,
                    })
                },
            )
            .optional()?;
        let Some(r) = row else {
            return Ok(None);
        };
        if r.status != "PREPARED" {
            return Ok(None);
        }
        Ok(Some(PreparedHeadDispatch {
            fork_key: fork_key.clone(),
            parent_id: CapsuleId::new(r.parent_id),
            child_id: CapsuleId::new(r.child_id),
            node_id: NodeId::new(r.node_id),
            parent_generation: r.parent_gen.unwrap_or(0).max(0) as u64,
            parent_epoch: Epoch(r.parent_epoch.unwrap_or(1).max(1) as u64),
            child_epoch: Epoch(r.child_epoch.unwrap_or(1).max(1) as u64),
            budget_pool_id: BudgetPoolId::new(r.pool_id),
            timeout_ms: r.timeout_ms.max(100) as u64,
        }))
    }

    pub fn list_pending_outbox(
        &self,
        node_id: Option<&NodeId>,
    ) -> Result<Vec<OutboxIntent>, ControlError> {
        self.pending_outbox(node_id, false)
    }

    pub fn list_pending_grant_outbox(
        &self,
        node: &NodeId,
    ) -> Result<Vec<OutboxIntent>, ControlError> {
        self.pending_outbox(Some(node), true)
    }

    fn pending_outbox(
        &self,
        node_id: Option<&NodeId>,
        grants_only: bool,
    ) -> Result<Vec<OutboxIntent>, ControlError> {
        let mut sql = String::from(
            "SELECT intent_id, operation_id, kind, target_node_id, payload_json, created_at_ms
             FROM outbox_intents WHERE delivered = 0",
        );
        if node_id.is_some() {
            sql.push_str(" AND target_node_id = ?1");
        }
        if grants_only {
            sql.push_str(" AND kind IN ('SyncGrant', 'RevokeGrant')");
        }
        sql.push_str(" ORDER BY intent_id");
        self.with_conn(|conn| {
            let mut stmt = conn.prepare_cached(&sql)?;
            let params = rusqlite::params_from_iter(node_id.map(|id| &id.0));
            Ok(stmt
                .query_map(params, |row| {
                    Ok(OutboxIntent {
                        intent_id: row.get(0)?,
                        operation_id: row.get(1)?,
                        kind: row.get(2)?,
                        target_node_id: NodeId::new(row.get::<_, String>(3)?),
                        payload_json: row.get(4)?,
                        created_at_ms: row.get(5)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?)
        })
    }

    pub fn read_approval_events(
        &self,
        ns: &Namespace,
        after_seq: u64,
    ) -> Result<Vec<ApprovalEvent>, ControlError> {
        self.read_approval_events_page(ns, after_seq, i64::MAX)
    }

    pub(crate) fn read_approval_events_page(
        &self,
        ns: &Namespace,
        after_seq: u64,
        limit: i64,
    ) -> Result<Vec<ApprovalEvent>, ControlError> {
        let Ok(after) = i64::try_from(after_seq) else {
            return Ok(Vec::new());
        };
        self.with_conn(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT seq, approval_id, capsule_id, capability_id, kind, json_quote(status),
                        detail_json, timestamp_ms
                 FROM approval_events WHERE namespace = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3",
            )?;
            let mut rows = stmt.query(params![ns.0, after, limit])?;
            let mut events = Vec::new();
            while let Some(row) = rows.next()? {
                events.push(ApprovalEvent {
                    seq: row.get(0)?,
                    approval_id: row.get(1)?,
                    capsule_id: CapsuleId(row.get(2)?),
                    namespace: ns.clone(),
                    capability_id: row.get(3)?,
                    kind: row.get(4)?,
                    status: serde_json::from_str(&row.get::<_, String>(5)?)?,
                    detail: serde_json::from_str(&row.get::<_, String>(6)?)?,
                    timestamp_ms: row.get(7)?,
                });
            }
            Ok(events)
        })
    }

    pub fn list_parked_approvals(
        &self,
        caller_ns: &Namespace,
        job_id: Option<&str>,
    ) -> Result<Vec<ParkedJobApproval>, ControlError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT request_json, job_id, epoch FROM parked_approvals
                 WHERE namespace = ?1 AND (?2 IS NULL OR job_id = ?2)
                 ORDER BY created_at_ms, approval_id",
            )?;
            let rows = stmt.query_map(params![caller_ns.0, job_id], approval_row)?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        })
    }

    pub fn get_parked_approval(
        &self,
        approval_id: &str,
        caller_ns: &Namespace,
    ) -> Result<ParkedJobApproval, ControlError> {
        self.with_conn(|conn| load_approval(conn, approval_id, caller_ns))
    }

    pub fn list_active_grants_for_node(
        &self,
        node_id: &NodeId,
    ) -> Result<Vec<CapabilityGrant>, ControlError> {
        self.active_grants_for_node(node_id, false)
    }

    pub fn list_acknowledged_active_grants_for_node(
        &self,
        node_id: &NodeId,
    ) -> Result<Vec<CapabilityGrant>, ControlError> {
        self.active_grants_for_node(node_id, true)
    }

    fn active_grants_for_node(
        &self,
        node_id: &NodeId,
        acknowledged_only: bool,
    ) -> Result<Vec<CapabilityGrant>, ControlError> {
        let conn = self.reader()?;
        let mut stmt = conn.prepare(
            "SELECT g.grant_json
             FROM capability_grants g
             INNER JOIN capsules c ON c.capsule_id = g.capsule_id
             WHERE g.revoked = 0 AND c.node_id = ?1 AND c.lifecycle != ?2
               AND (NOT ?3 OR NOT EXISTS (
                   SELECT 1 FROM outbox_intents o WHERE o.delivered = 0 AND o.target_node_id = ?1
                     AND o.kind = 'SyncGrant' AND json_extract(o.payload_json, '$.grantId') = g.grant_id
               ))",
        )?;
        let rows = stmt.query_map(
            params![
                node_id.0,
                lifecycle_to_str(CapsuleLifecycle::Released),
                acknowledged_only
            ],
            |r| r.get::<_, String>(0),
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    pub fn list_unfinished_acquires_for_node(
        &self,
        node_id: &NodeId,
    ) -> Result<Vec<CapsuleRecord>, ControlError> {
        let conn = self.reader()?;
        let mut stmt =
            conn.prepare("SELECT capsule_id FROM capsules WHERE node_id = ?1 AND lifecycle = ?2")?;
        let ids: Vec<String> = stmt
            .query_map(
                params![node_id.0, lifecycle_to_str(CapsuleLifecycle::Acquiring)],
                |r| r.get(0),
            )?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);
        let mut out = Vec::with_capacity(ids.len());
        for cid in ids {
            if let Some(rec) = load_capsule(&conn, &CapsuleId::new(cid))? {
                out.push(rec);
            }
        }
        Ok(out)
    }

    pub fn get_budget_pool_state(
        &self,
        pool_id: &BudgetPoolId,
    ) -> Result<Option<BudgetPoolState>, ControlError> {
        self.with_conn(|db| load_budget_pool(db, pool_id))
    }

    pub fn get_budget_pool_detail(
        &self,
        pool_id: &BudgetPoolId,
    ) -> Result<Option<BudgetPoolDetailView>, ControlError> {
        self.with_conn(|db| Self::read_budget_pool_detail(db, pool_id))
    }

    /// Start after the local applied-index barrier. The key and all component
    /// queries for a single pool must see one committed version of the projection.
    pub(crate) fn with_pool_read<T>(
        &self,
        read: impl FnOnce(&Connection) -> Result<T, ControlError>,
    ) -> Result<T, ControlError> {
        if let Some(p) = &self.projector
            && p.caught_up()?
        {
            return p.read(|disk| disk.with_pool_read(read));
        }
        let mut db = match &self.pool_reader {
            Some(reader) => reader.lock().unwrap_or_else(|e| e.into_inner()),
            None => self.reader()?,
        };
        let tx = db.transaction()?;
        let value = read(&tx)?;
        tx.commit()?;
        Ok(value)
    }

    pub(crate) fn read_budget_pool_detail(
        db: &Connection,
        pool_id: &BudgetPoolId,
    ) -> Result<Option<BudgetPoolDetailView>, ControlError> {
        let Some(state) = load_budget_pool(db, pool_id)? else {
            return Ok(None);
        };
        let pending_unknown_spends = list_pending_unknown_spends(db, pool_id)?;
        let active_slices = db
            .prepare_cached(
                "SELECT slice_id, node_id, capsule_id, granted_micro_usd, spent_micro_usd,
                    returned_micro_usd, granted_micro_usd-spent_micro_usd-returned_micro_usd,
                    [returning], node_epoch,
                    (SELECT COALESCE(SUM(reserved_micro_usd),0) FROM budget_unknown_spends u
                     WHERE u.slice_id=s.slice_id AND u.status='PENDING')
             FROM budget_slices s WHERE pool_id=?1 AND active=1 ORDER BY slice_id",
            )?
            .query_map([&pool_id.0], |r| {
                Ok(BudgetSliceHoldSummary {
                    slice_id: BudgetSliceId::new(r.get::<_, String>(0)?),
                    node_id: NodeId::new(r.get::<_, String>(1)?),
                    capsule_id: r.get::<_, Option<String>>(2)?.map(CapsuleId::new),
                    granted_micro_usd: r.get(3)?,
                    spent_micro_usd: r.get(4)?,
                    returned_micro_usd: r.get(5)?,
                    held_micro_usd: r.get(6)?,
                    returning: r.get(7)?,
                    node_epoch: Epoch(r.get(8)?),
                    pending_unknown_micro_usd: r.get(9)?,
                    active: true,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Some(BudgetPoolDetailView {
            available_micro_usd: state
                .max_cost_micro_usd
                .saturating_sub(state.spent_micro_usd)
                .saturating_sub(state.held_micro_usd),
            pending_unknown_micro_usd: pending_unknown_spends
                .iter()
                .map(|r| r.reserved_micro_usd)
                .sum(),
            pending_unknown_spends,
            active_slices,
            state,
        }))
    }

    pub fn list_pending_unknown_spends(
        &self,
        pool_id: &BudgetPoolId,
    ) -> Result<Vec<BudgetUnknownSpendRecord>, ControlError> {
        self.with_conn(|db| list_pending_unknown_spends(db, pool_id))
    }

    pub fn get_unknown_spend(
        &self,
        namespace: &Namespace,
        operation_id: &OperationId,
    ) -> Result<Option<BudgetUnknownSpendRecord>, ControlError> {
        self.with_conn(|db| load_unknown_spend(db, namespace, operation_id))
    }

    /// Reservation settlements and attributed slice reconciliations both credit
    /// this counter. Summing their receipts again would double-count spend.
    pub fn capsule_spent_micro_usd(
        &self,
        namespace: &Namespace,
        capsule_id: &CapsuleId,
    ) -> Result<u64, ControlError> {
        let conn = self.reader()?;
        Ok(conn
            .query_row(
                "SELECT b.spent_micro_usd FROM capsule_budgets b
                 JOIN capsules c ON c.capsule_id = b.capsule_id
                 WHERE c.namespace = ?1 AND c.capsule_id = ?2",
                params![namespace.0, capsule_id.0],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_default())
    }

    /// Returns `(max_cost_micro_usd, spent_micro_usd, held_micro_usd)` for a single Capsule.
    pub fn get_capsule_budget_state(
        &self,
        capsule_id: &CapsuleId,
    ) -> Result<(Option<u64>, u64, u64), ControlError> {
        let conn = self.reader()?;
        let row: Option<(Option<i64>, i64, i64)> = conn
            .query_row(
                "SELECT max_cost_micro_usd, spent_micro_usd, held_micro_usd
                 FROM capsule_budgets WHERE capsule_id = ?1",
                params![capsule_id.0],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        Ok(match row {
            Some((max_opt, spent, held)) => (
                max_opt.map(|m| m.max(0) as u64),
                spent.max(0) as u64,
                held.max(0) as u64,
            ),
            None => (None, 0, 0),
        })
    }

    pub fn get_budget_reservation(
        &self,
        namespace: &Namespace,
        operation_id: &OperationId,
    ) -> Result<Option<BudgetReservationRecord>, ControlError> {
        let conn = self.reader()?;
        load_budget_reservation(&conn, namespace, operation_id)
    }

    pub fn list_unsettled_reservations(
        &self,
        pool_id: &BudgetPoolId,
    ) -> Result<Vec<BudgetReservationRecord>, ControlError> {
        let conn = self.reader()?;
        let mut stmt = conn.prepare(
            "SELECT namespace, operation_id FROM budget_reservations
             WHERE pool_id = ?1 AND status = 'RESERVED'
             ORDER BY created_at_ms ASC",
        )?;
        let keys: Vec<(String, String)> = stmt
            .query_map(params![pool_id.0], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);
        let mut out = Vec::with_capacity(keys.len());
        for (ns, op) in keys {
            if let Some(rec) =
                load_budget_reservation(&conn, &Namespace::new(ns), &OperationId::new(op))?
            {
                out.push(rec);
            }
        }
        Ok(out)
    }
}

fn cas_blob_location_row(row: &rusqlite::Row<'_>) -> Result<CasBlobLocation, ControlError> {
    Ok(CasBlobLocation {
        sha256: row.get(0)?,
        snapshot_id: row.get(1)?,
        bytes: row.get::<_, i64>(2)?.max(0) as u64,
        replicas: serde_json::from_str(row.get_ref(3)?.as_str().map_err(rusqlite::Error::from)?)?,
        s3_key: row.get(4)?,
        preserved_git: row.get(5)?,
        updated_at_ms: row.get(6)?,
    })
}

pub(crate) fn check_sqlite_image(db: &Connection, pragma: &str) -> Result<(), ControlError> {
    let integrity: String = db.query_row(pragma, [], |row| row.get(0))?;
    if integrity != "ok" {
        return Err(ControlError::InvalidState(format!(
            "invalid SQLite snapshot: {integrity}"
        )));
    }
    Ok(())
}

fn backup_has_cas(locations: &[CasBlobLocation], digest: &str) -> bool {
    locations
        .binary_search_by(|b| b.sha256.as_str().cmp(digest))
        .is_ok()
}

fn read_backup_workspace_snapshots(
    db: &Connection,
    known_cas: &[CasBlobLocation],
    referenced: &mut BTreeSet<String>,
) -> Result<Vec<BackupWorkspaceSnapshotRef>, ControlError> {
    let mut stmt = db.prepare(
        "SELECT namespace, snapshot_id, sha256, source_capsule, recorded_at_ms
         FROM workspace_snapshots ORDER BY namespace, snapshot_id, source_capsule",
    )?;
    stmt.query_and_then([], |row| {
        let sha256: String = row.get(2)?;
        if !backup_has_cas(known_cas, &sha256) {
            return Err(ControlError::InvalidState(format!(
                "dangling workspace snapshot CAS reference: {sha256}"
            )));
        }
        referenced.insert(sha256.clone());
        let source: String = row.get(3)?;
        Ok(BackupWorkspaceSnapshotRef {
            namespace: Namespace::new(row.get::<_, String>(0)?),
            snapshot_id: row.get(1)?,
            sha256,
            source_capsule: (!source.is_empty()).then(|| CapsuleId::new(source)),
            recorded_at_ms: row.get(4)?,
        })
    })?
    .collect()
}

fn read_backup_job_winners(
    db: &Connection,
    known_cas: &[CasBlobLocation],
    referenced: &mut BTreeSet<String>,
) -> Result<Vec<BackupJobWinnerRef>, ControlError> {
    let mut stmt =
        db.prepare("SELECT id, namespace, record FROM job_runs ORDER BY namespace, id")?;
    let mut rows = stmt.query([])?;
    let mut winners = Vec::new();
    while let Some(row) = rows.next()? {
        let rec: JobRunRecord = serde_json::from_str(&row.get::<_, String>(2)?)?;
        if rec.job_id != row.get::<_, String>(0)? || rec.namespace.0 != row.get::<_, String>(1)? {
            return Err(ControlError::InvalidState(format!(
                "job record identity differs from its row: {}",
                rec.job_id
            )));
        }
        let snapshot_sha256 = rec.execution.snapshot_sha256;
        let diff_sha256 = rec.execution.diff_sha256;
        if rec.winning_candidate_index.is_none()
            && snapshot_sha256.is_none()
            && diff_sha256.is_none()
            && rec.winner_archive.is_none()
        {
            continue;
        }
        let manifest_sha256 = rec
            .winner_archive
            .as_ref()
            .and_then(|w| w.manifest_path.to_str())
            .and_then(|p| p.strip_prefix("cas/"));
        for digest in [
            snapshot_sha256.as_deref(),
            diff_sha256.as_deref(),
            manifest_sha256,
        ]
        .into_iter()
        .flatten()
        {
            if !backup_has_cas(known_cas, digest) {
                return Err(ControlError::InvalidState(format!(
                    "dangling job winner CAS reference for job '{}': {digest}",
                    rec.job_id
                )));
            }
            referenced.insert(digest.to_owned());
        }
        if let Some(digest) = manifest_sha256 {
            crate::validate_sha256_hex(digest).map_err(|err| {
                ControlError::InvalidState(format!(
                    "invalid manifest reference for job '{}': {err}",
                    rec.job_id
                ))
            })?;
        }
        winners.push(BackupJobWinnerRef {
            job_id: rec.job_id,
            namespace: rec.namespace,
            status: rec.status,
            winning_candidate_index: rec.winning_candidate_index,
            winner_capsule_id: rec
                .winning_candidate_index
                .and_then(|index| rec.candidate_capsule_ids.get(index).cloned()),
            snapshot_sha256,
            diff_sha256,
            manifest_sha256: manifest_sha256.map(str::to_owned),
            workspace_digest: rec.winner_archive.map(|w| w.workspace_digest),
            updated_at_ms: rec.updated_at_ms,
        });
    }
    Ok(winners)
}

fn write_raft_meta_pair(
    tx: &Transaction<'_>,
    last_applied: Option<&str>,
    last_membership: Option<&str>,
) -> Result<(), ControlError> {
    for (key, value) in [
        ("last_applied", last_applied),
        ("last_membership", last_membership),
    ] {
        if let Some(value) = value {
            tx.prepare_cached(
                "INSERT INTO raft_meta (meta_key, meta_value) VALUES (?1, ?2)
                 ON CONFLICT(meta_key) DO UPDATE SET meta_value = excluded.meta_value",
            )?
            .execute([key, value])?;
        }
    }
    Ok(())
}

pub(crate) fn current_projection_seq(tx: &Connection) -> Result<u64, ControlError> {
    // Older snapshots carry their high-water mark in command_log. Both modes must
    // continue that sequence even when the engine switches between their writers.
    Ok(tx
        .prepare_cached(
            "SELECT MAX(COALESCE((SELECT MAX(seq) FROM command_log), 0),
                        COALESCE((SELECT CAST(meta_value AS INTEGER) FROM raft_meta
                                  WHERE meta_key='projection_seq'), 0))",
        )?
        .query_row([], |r| r.get(0))?)
}

fn is_command_rejection(error: &ControlError) -> bool {
    matches!(
        error,
        ControlError::BadRequest(_)
            | ControlError::NotFound(_)
            | ControlError::Unauthorized(_)
            | ControlError::BudgetExceeded(_)
            | ControlError::Forbidden(_)
            | ControlError::Conflict(_)
            | ControlError::CapsuleBusy(_)
            | ControlError::StaleReceipt(_)
            | ControlError::InvalidState(_)
            | ControlError::GcDenied(_)
            | ControlError::ForkAborted(_)
            | ControlError::NodeUnavailable(_)
    )
}

fn apply_single_in_tx(
    tx: &Connection,
    cmd: ControlCommand,
    now_ms: i64,
    record_command_log: bool,
    seq: u64,
) -> Result<CommandOutput, ControlError> {
    if record_command_log {
        tx.prepare_cached(
            "INSERT INTO command_log (seq, command_json, created_at_ms) VALUES (?1, ?2, ?3)",
        )?
        .execute(params![seq, serde_json::to_string(&cmd)?, now_ms])?;
    } else {
        tx.prepare_cached(
            "INSERT INTO raft_meta(meta_key, meta_value) VALUES ('projection_seq', ?1)
             ON CONFLICT(meta_key) DO UPDATE SET meta_value=excluded.meta_value",
        )?
        .execute([seq])?;
    }
    crate::reconciler::service_ledger::materialize_idle(tx, now_ms, seq)?;

    match cmd {
        ControlCommand::PruneArchivedHistory { policy } => {
            apply_prune_archived_history(tx, policy, now_ms)
        }
        ControlCommand::DeclareNodeDiskLost {
            node_id,
            expected_epoch,
            reason,
        } => {
            let out = crate::recovery::declare_loss(tx, &node_id, expected_epoch, &reason, now_ms)?;
            record_disk_loss_unknown_spends(tx, &node_id, expected_epoch, &reason, now_ms)?;
            Ok(out)
        }
        ControlCommand::ConfirmWorkspaceRecovered { node_id, recovery } => {
            crate::recovery::validate_branch(tx, &node_id, &recovery, now_ms, false)?;
            tx.execute(
                "DELETE FROM pending_workspace_recovery WHERE capsule_id=? AND node_id=?",
                params![recovery.capsule_id.0, node_id.0],
            )?;
            Ok(CommandOutput::WorkspaceRecovered)
        }
        ControlCommand::ResolveFrozenWorkloads { node_id, recovery } => {
            crate::recovery::validate_branch(tx, &node_id, &recovery, now_ms, false)?;
            crate::job_store::interrupt_frozen_jobs(tx, &node_id, &recovery, now_ms)?;
            crate::reconciler::service_ledger::rotate_frozen_service(tx, &recovery, now_ms, seq)?;
            Ok(CommandOutput::ServiceChanged)
        }
        ControlCommand::Job { mutation } => crate::job_store::apply(tx, *mutation, now_ms),
        ControlCommand::AdvertiseCasPeer { server_id, url } => {
            tx.execute("INSERT INTO cas_endpoints(server_id,url) VALUES(?1,?2) ON CONFLICT(server_id) DO UPDATE SET url=excluded.url",params![server_id,url])?;
            Ok(CommandOutput::CasPeerAdvertised)
        }
        ControlCommand::SetNodeCordon { node_id, cordoned } => {
            let out = crate::maintenance::apply_cordon(tx, node_id.clone(), cordoned)?;
            if cordoned {
                let _ = append_audit_in_tx(
                    tx,
                    now_ms,
                    karyon_schema::AuditRecordInput {
                        namespace: Namespace::new("system"),
                        capsule_id: None,
                        actor: "control".into(),
                        kind: karyon_schema::AuditEventKind::NodeCordoned,
                        traceparent: None,
                        subject_fingerprint: Some(node_id.0.clone()),
                        detail: serde_json::json!({ "nodeId": node_id.0, "cordoned": true }),
                    },
                )?;
            }
            Ok(out)
        }
        ControlCommand::FinishNodeDrain { node_id } => {
            let out = crate::maintenance::finish_drain(tx, node_id.clone())?;
            let _ = append_audit_in_tx(
                tx,
                now_ms,
                karyon_schema::AuditRecordInput {
                    namespace: Namespace::new("system"),
                    capsule_id: None,
                    actor: "control".into(),
                    kind: karyon_schema::AuditEventKind::NodeDrained,
                    traceparent: None,
                    subject_fingerprint: Some(node_id.0.clone()),
                    detail: serde_json::json!({ "nodeId": node_id.0 }),
                },
            )?;
            Ok(out)
        }
        ControlCommand::RenewNodeLease {
            node_id,
            epoch,
            sample,
        } => crate::maintenance::apply_renewal(tx, node_id, epoch, sample, now_ms),
        ControlCommand::Service(command) => {
            crate::reconciler::service_ledger::apply(tx, *command, now_ms, seq)
        }
        ControlCommand::RegisterNode {
            node_id,
            instance_id,
        } => apply_register_node(tx, node_id, instance_id, now_ms),
        ControlCommand::CreateBudgetPool { spec } => apply_create_budget_pool(tx, spec),
        ControlCommand::CreateBudgetPools { pools } => apply_create_budget_pools(tx, pools),
        ControlCommand::SetCapsuleBudgetLimit {
            capsule_id,
            max_cost_micro_usd,
        } => apply_set_capsule_budget_limit(tx, capsule_id, max_cost_micro_usd),
        ControlCommand::ReserveBudget { req } => apply_reserve_budget(tx, *req, now_ms),
        ControlCommand::SettleBudget { req } => {
            let ns = req.namespace.clone();
            let cid = req.capsule_id.clone();
            let pool_id = req.pool_id.0.clone();
            let op_id = req.operation_id.0.clone();
            let actual = req.actual_micro_usd;
            let out = apply_settle_budget(tx, *req, now_ms)?;
            if matches!(
                out,
                CommandOutput::BudgetSettled {
                    is_replay: false,
                    ..
                }
            ) {
                let _ = append_audit_in_tx(
                    tx,
                    now_ms,
                    karyon_schema::AuditRecordInput {
                        namespace: ns,
                        capsule_id: Some(cid),
                        actor: "broker".into(),
                        kind: karyon_schema::AuditEventKind::BudgetSettled,
                        traceparent: None,
                        subject_fingerprint: Some(op_id.clone()),
                        detail: serde_json::json!({
                            "poolId": pool_id,
                            "operationId": op_id,
                            "actualMicroUsd": actual,
                        }),
                    },
                )?;
            }
            Ok(out)
        }
        ControlCommand::LeaseBudgetSlice { req } => apply_lease_budget_slice(tx, *req, now_ms),
        ControlCommand::ReconcileBudgetSlice { req } => {
            let ns = req.namespace.clone();
            let cid = req.capsule_id.clone();
            let slice_id = req.slice_id.0.clone();
            let seq_n = req.seq;
            let delta = req.spent_delta_micro_usd;
            let out = apply_reconcile_budget_slice(tx, *req, now_ms)?;
            if matches!(
                out,
                CommandOutput::BudgetSliceReconciled {
                    is_replay: false,
                    ..
                }
            ) && delta > 0
            {
                let _ = append_audit_in_tx(
                    tx,
                    now_ms,
                    karyon_schema::AuditRecordInput {
                        namespace: ns,
                        capsule_id: cid,
                        actor: "node-quota-slice".into(),
                        kind: karyon_schema::AuditEventKind::BudgetSettled,
                        traceparent: None,
                        subject_fingerprint: Some(format!("{slice_id}:{seq_n}")),
                        detail: serde_json::json!({
                            "sliceId": slice_id,
                            "seq": seq_n,
                            "spentDeltaMicroUsd": delta,
                        }),
                    },
                )?;
            }
            Ok(out)
        }
        ControlCommand::ReturnBudgetSlice { req } => apply_return_budget_slice(tx, *req),
        ControlCommand::MarkBudgetSliceReturning {
            namespace,
            slice_id,
        } => apply_mark_budget_slice_returning(tx, &namespace, &slice_id),
        ControlCommand::ReportUnknownBudgetSpend { req } => {
            apply_report_unknown_budget_spend(tx, *req, now_ms)
        }
        ControlCommand::ReconcileUnknownBudgetSpend { req } => {
            apply_reconcile_unknown_budget_spend(tx, *req, now_ms)
        }
        ControlCommand::BeginAcquireCapsule {
            idempotency_key,
            params_digest,
            capsule_id,
            namespace,
            node_id,
            budget_pool_id,
            epoch,
        } => apply_begin_acquire_capsule(
            tx,
            idempotency_key,
            params_digest,
            capsule_id,
            namespace,
            node_id,
            budget_pool_id,
            epoch,
            now_ms,
            false,
        ),
        ControlCommand::CompleteAcquireCapsule {
            capsule_id,
            family_baseline_id,
            initial_generation_id,
        } => apply_complete_acquire_capsule(
            tx,
            capsule_id,
            family_baseline_id,
            initial_generation_id,
            now_ms,
        ),
        ControlCommand::FailAcquireCapsule { capsule_id, reason } => {
            apply_fail_acquire_capsule(tx, capsule_id, reason, now_ms)
        }
        ControlCommand::RegisterCapsule {
            capsule_id,
            namespace,
            node_id,
            budget_pool_id,
            family_baseline_id,
            initial_generation_id,
            epoch,
        } => apply_register_capsule(
            tx,
            capsule_id,
            namespace,
            node_id,
            budget_pool_id,
            family_baseline_id,
            initial_generation_id,
            epoch,
            now_ms,
        ),
        ControlCommand::EnqueueFork {
            fork_key,
            parent_id,
            params_digest,
            preallocated_child_id,
            timeout_ms,
        } => apply_enqueue_fork(
            tx,
            seq,
            fork_key,
            parent_id,
            params_digest,
            preallocated_child_id,
            timeout_ms,
            None,
            now_ms,
        ),
        ControlCommand::CommitForkIntent {
            fork_key,
            parent_id,
            params_digest,
            preallocated_child_id,
            timeout_ms,
            branch_label,
        } => apply_enqueue_fork(
            tx,
            seq,
            fork_key,
            parent_id,
            params_digest,
            preallocated_child_id,
            timeout_ms,
            branch_label,
            now_ms,
        ),
        ControlCommand::CommitFork { fork_key, receipt } => {
            apply_commit_fork(tx, seq, fork_key, *receipt, now_ms)
        }
        ControlCommand::CommitForkMany {
            fork_key,
            params_digest,
            receipt,
        } => apply_commit_fork_many(tx, seq, fork_key, params_digest, *receipt, now_ms),
        ControlCommand::CommitForkManyWithLabel {
            fork_key,
            params_digest,
            receipt,
            branch_label,
        } => commit_fork_many_with_label(
            tx, seq, fork_key, params_digest, *receipt, branch_label, now_ms,
        ),
        ControlCommand::ResolveForkManyStage {
            node_id,
            fork_key,
            parent_id,
            parent_epoch,
            child_ids,
            receipt,
        } => resolve_batch(
            tx,
            &node_id,
            fork_key,
            parent_id,
            parent_epoch,
            child_ids,
            Some(&receipt),
            now_ms,
        ),
        ControlCommand::RecoverForkManyOnDisk {
            node_id,
            disk_id,
            lease_epoch,
            receipt,
        } => fork_many_disk::recover(tx, &node_id, &disk_id, lease_epoch, &receipt, seq, now_ms),
        ControlCommand::MarkForkManyReady {
            node_id,
            fork_key,
            parent_id,
            parent_epoch,
            child_ids,
        } => resolve_batch(
            tx,
            &node_id,
            fork_key,
            parent_id,
            parent_epoch,
            child_ids,
            None,
            now_ms,
        ),
        ControlCommand::AbortFork {
            fork_key,
            parent_epoch,
            reason,
            parent_recovered,
        } => apply_abort_fork(
            tx,
            seq,
            fork_key,
            parent_epoch,
            reason,
            parent_recovered,
            now_ms,
        ),
        ControlCommand::MarkForkReady {
            fork_key,
            parent_id,
            child_id,
            parent_epoch,
            timings_us,
        } => apply_mark_fork_ready(
            tx,
            seq,
            fork_key,
            parent_id,
            child_id,
            parent_epoch,
            timings_us,
            now_ms,
        ),
        ControlCommand::MarkForkActivationFailed {
            fork_key,
            parent_id,
            child_id,
            parent_epoch,
            reason,
        } => apply_mark_fork_activation_failed(
            tx,
            seq,
            fork_key,
            parent_id,
            child_id,
            parent_epoch,
            reason,
            now_ms,
        ),
        ControlCommand::ReleaseCapsule {
            capsule_id,
            namespace,
        } => apply_release_capsule(tx, seq, capsule_id, namespace, now_ms),
        ControlCommand::IssueGrant { grant } => {
            let (node_id, outbox_intent_id, outbox_operation_id) =
                apply_issue_grant(tx, seq, &grant, now_ms)?;
            Ok(CommandOutput::GrantIssued {
                grant_id: grant.grant_id,
                node_id,
                outbox_intent_id,
                outbox_operation_id,
            })
        }
        ControlCommand::RevokeGrant {
            grant_id,
            namespace,
            capsule_id,
        } => apply_revoke_grant(tx, seq, grant_id, namespace, capsule_id, now_ms),
        ControlCommand::MarkOutboxDelivered {
            intent_id,
            operation_id,
        } => {
            let updated = if let Some(op) = operation_id.filter(|op| !op.is_empty()) {
                tx.execute("UPDATE outbox_intents SET delivered = 1 WHERE operation_id = ?1 AND operation_id != ''", [op])?
            } else if let Some(id) = intent_id {
                tx.execute(
                    "UPDATE outbox_intents SET delivered = 1 WHERE intent_id = ?1",
                    [id],
                )?
            } else {
                return Err(ControlError::BadRequest(
                    "markOutboxDelivered requires operation_id or intent_id".into(),
                ));
            };
            Ok(CommandOutput::OutboxDelivered {
                updated: updated as u64,
            })
        }
        ControlCommand::ParkApproval {
            approval_id,
            capsule_id,
            namespace,
            capability_id,
            scope,
            job_id,
        } => apply_park_approval(
            tx,
            approval_id,
            capsule_id,
            namespace,
            capability_id,
            scope,
            job_id,
            now_ms,
        ),
        ControlCommand::ApproveApproval {
            approval_id,
            namespace,
            grant_id,
            scope_override,
            expires_at_ms,
        } => apply_approve_approval(
            tx,
            seq,
            &approval_id,
            &namespace,
            grant_id,
            scope_override,
            expires_at_ms,
            now_ms,
        ),
        ControlCommand::DenyApproval {
            approval_id,
            namespace,
        } => {
            let approval =
                decide_approval(tx, &approval_id, &namespace, ApprovalStatus::Denied, now_ms)?;
            append_approval_event(
                tx,
                &approval_id,
                "approvalDenied",
                serde_json::json!({}),
                now_ms,
            )?;
            // The audit schema lacks a dedicated denial kind. Distinguish this
            // decision from revoking an issued grant by action and approval ID.
            append_audit_in_tx(
                tx,
                now_ms,
                karyon_schema::AuditRecordInput {
                    namespace,
                    capsule_id: Some(approval.request.capsule_id.clone()),
                    actor: "control".into(),
                    kind: karyon_schema::AuditEventKind::GrantRevoked,
                    traceparent: None,
                    subject_fingerprint: Some(approval_id.clone()),
                    detail: serde_json::json!({
                        "action": "approvalDenied",
                        "approvalId": approval_id,
                        "capabilityId": approval.request.capability_id,
                    }),
                },
            )?;
            Ok(CommandOutput::ApprovalDenied {
                approval: Box::new(approval),
            })
        }
        ControlCommand::AuthorizeGc {
            generation_id,
            node_id,
            permit_id,
        } => apply_authorize_gc(tx, generation_id, node_id, permit_id, now_ms),
        ControlCommand::ConfirmGcDeletion { evidence } => apply_confirm_gc_deletion(tx, evidence),
        ControlCommand::RegisterNodeGateway {
            node_id,
            hosting_server_id,
            conn_epoch,
            server_mesh_addr,
        } => apply_register_node_gateway(
            tx,
            node_id,
            hosting_server_id,
            conn_epoch,
            server_mesh_addr,
            now_ms,
        ),
        ControlCommand::RecordCasBlobLocation {
            sha256,
            snapshot_id,
            bytes,
            replicas,
            s3_key,
            preserved_git,
        } => apply_record_cas_blob_location(
            tx,
            sha256,
            snapshot_id,
            bytes,
            replicas,
            s3_key,
            preserved_git,
            now_ms,
        ),
        ControlCommand::RecordWorkspaceSnapshot {
            namespace,
            snapshot_id,
            sha256,
            source_capsule,
        } => {
            crate::workspace_snapshot::record_reference(
                tx,
                &namespace,
                &snapshot_id,
                &sha256,
                source_capsule.as_ref(),
                now_ms,
            )?;
            Ok(CommandOutput::WorkspaceSnapshotRecorded)
        }
        ControlCommand::CreateApiKey {
            key_id,
            namespace,
            label,
            is_admin,
            key_prefix,
            key_hash,
            expires_at_ms,
        } => {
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
            let _ = append_audit_in_tx(
                tx,
                now_ms,
                karyon_schema::AuditRecordInput {
                    namespace: namespace.clone(),
                    capsule_id: None,
                    actor: "control".into(),
                    kind: karyon_schema::AuditEventKind::ApiKeyCreated,
                    traceparent: None,
                    subject_fingerprint: Some(key_prefix.clone()),
                    detail: serde_json::json!({
                        "keyId": key_id,
                        "label": label,
                        "isAdmin": is_admin,
                    }),
                },
            )?;
            Ok(CommandOutput::ApiKeyCreated {
                record: crate::ApiKeyRecord {
                    key_id,
                    namespace,
                    label,
                    is_admin,
                    key_prefix,
                    created_at_ms: now_ms,
                    expires_at_ms,
                    revoked: false,
                },
            })
        }
        ControlCommand::RevokeApiKey {
            key_id,
            actor_namespace,
            actor_is_admin,
        } => {
            let target: Option<(String, i64)> = tx
                .query_row(
                    "SELECT namespace, is_admin FROM api_keys WHERE key_id = ?1",
                    params![key_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((target_ns, target_admin_i)) = target else {
                return Ok(CommandOutput::ApiKeyRevoked { revoked: false });
            };
            let target_is_admin = target_admin_i != 0;
            if !actor_is_admin && (target_is_admin || target_ns != actor_namespace.0) {
                return Err(ControlError::Forbidden(format!(
                    "caller in namespace '{}' cannot revoke key '{key_id}'",
                    actor_namespace.0
                )));
            }
            let changed = tx.execute(
                "UPDATE api_keys SET revoked = 1 WHERE key_id = ?1",
                params![key_id],
            )?;
            if changed > 0 {
                let _ = append_audit_in_tx(
                    tx,
                    now_ms,
                    karyon_schema::AuditRecordInput {
                        namespace: Namespace::new(target_ns),
                        capsule_id: None,
                        actor: actor_namespace.0,
                        kind: karyon_schema::AuditEventKind::ApiKeyRevoked,
                        traceparent: None,
                        subject_fingerprint: Some(key_id.clone()),
                        detail: serde_json::json!({ "keyId": key_id }),
                    },
                )?;
            }
            Ok(CommandOutput::ApiKeyRevoked {
                revoked: changed > 0,
            })
        }
        ControlCommand::RecordAuditEvent { input } => {
            let ev = append_audit_in_tx(tx, now_ms, *input)?;
            Ok(CommandOutput::AuditEventRecorded {
                event: Box::new(ev),
            })
        }
    }
}

fn read_audit_checkpoint(db: &Connection) -> Result<Option<AuditChainCheckpoint>, ControlError> {
    Ok(db
        .query_row(
            "SELECT archived_through_seq, checkpoint_hash, archived_at_ms, archive_cutpoint_id
         FROM audit_archive_checkpoints WHERE id=1",
            [],
            |r| {
                Ok(AuditChainCheckpoint {
                    archived_through_seq: r.get(0)?,
                    checkpoint_hash: r.get(1)?,
                    archived_at_ms: r.get(2)?,
                    archive_cutpoint_id: r.get(3)?,
                })
            },
        )
        .optional()?)
}

fn read_audit_event(
    r: &rusqlite::Row<'_>,
) -> Result<karyon_schema::GovernanceAuditEvent, ControlError> {
    Ok(karyon_schema::GovernanceAuditEvent {
        seq: r.get(0)?,
        timestamp_ms: r.get(1)?,
        namespace: Namespace(r.get(2)?),
        capsule_id: r.get::<_, Option<String>>(3)?.map(CapsuleId::new),
        actor: r.get(4)?,
        kind: serde_json::from_str(&r.get::<_, String>(5)?)?,
        traceparent: r.get(6)?,
        subject_fingerprint: r.get(7)?,
        detail: serde_json::from_str(&r.get::<_, String>(8)?)?,
        prev_hash: r.get(9)?,
        entry_hash: r.get(10)?,
    })
}

// Stream the prefix so verifying an archive never materializes all its payloads at once.
fn verify_live_audit_through(
    db: &Connection,
    through: i64,
) -> Result<(usize, String), ControlError> {
    let checkpoint = read_audit_checkpoint(db)?;
    let mut head: Option<(u64, String)> = None;
    let mut stmt = db.prepare(
        "SELECT seq, timestamp_ms, namespace, capsule_id, actor, kind, traceparent,
                subject_fingerprint, detail_json, prev_hash, entry_hash
         FROM audit_events WHERE seq <= ? ORDER BY seq",
    )?;
    let mut rows = stmt.query([through])?;
    let mut count = 0;
    while let Some(r) = rows.next()? {
        let event = read_audit_event(r)?;
        let events = std::slice::from_ref(&event);
        match &head {
            None => crate::audit::verify_audit_chain_from_checkpoint(events, checkpoint.as_ref()),
            Some((seq, hash)) if seq.checked_add(1) == Some(event.seq) => {
                crate::audit::verify_audit_chain(events, hash)
            }
            Some((seq, _)) => Err(format!("audit chain sequence gap after {seq}")),
        }
        .map_err(ControlError::InvalidState)?;
        head = Some((event.seq, event.entry_hash));
        count += 1;
    }
    if let Some((_, hash)) = head {
        return Ok((count, hash));
    }
    crate::audit::verify_audit_chain_from_checkpoint(&[], checkpoint.as_ref())
        .map_err(ControlError::InvalidState)?;
    Ok((
        0,
        checkpoint.map_or_else(
            || crate::audit::GENESIS_AUDIT_HASH.to_owned(),
            |cp| cp.checkpoint_hash,
        ),
    ))
}

fn prune_audit_prefix(
    tx: &Connection,
    cutoff_ms: i64,
    keep_rows: u64,
    cutpoint: Option<&str>,
    now_ms: i64,
) -> Result<u64, ControlError> {
    // A timestamp can move backwards between Raft entries. The first recent row
    // protects everything after it, including older timestamps in that suffix.
    let boundary: Option<i64> = tx
        .query_row(
            "WITH protected(seq) AS (
             SELECT MIN(seq) FROM audit_events WHERE timestamp_ms > ?1
             UNION ALL
             SELECT MIN(seq) FROM (SELECT seq FROM audit_events ORDER BY seq DESC LIMIT ?2)
         ), bound(seq) AS (SELECT MIN(seq) FROM protected)
         SELECT a.seq FROM audit_events a, bound
         WHERE a.timestamp_ms <= ?1 AND (bound.seq IS NULL OR a.seq < bound.seq)
         ORDER BY a.seq DESC LIMIT 1",
            params![cutoff_ms, keep_rows.min(i64::MAX as u64)],
            |r| r.get(0),
        )
        .optional()?;
    let Some(seq) = boundary else { return Ok(0) };
    // Never establish a new trusted anchor over a missing or corrupted event.
    let (_, hash) = verify_live_audit_through(tx, seq)?;
    tx.execute(
        "INSERT INTO audit_archive_checkpoints
             (id, archived_through_seq, checkpoint_hash, archived_at_ms, archive_cutpoint_id)
         VALUES (1, ?1, ?2, ?3, ?4) ON CONFLICT(id) DO UPDATE SET
             archived_through_seq=excluded.archived_through_seq, checkpoint_hash=excluded.checkpoint_hash,
             archived_at_ms=excluded.archived_at_ms, archive_cutpoint_id=excluded.archive_cutpoint_id",
        params![seq, hash, now_ms, cutpoint],
    )?;
    Ok(tx.execute("DELETE FROM audit_events WHERE seq <= ?1", [seq])? as u64)
}

fn apply_prune_archived_history(
    tx: &Connection,
    policy: ArchivePrunePolicy,
    now_ms: i64,
) -> Result<CommandOutput, ControlError> {
    let cutoff = |ms: u64| now_ms.saturating_sub(ms.min(i64::MAX as u64) as i64);
    let mut summary = ArchivePruneSummary::default();
    if let Some(ms) = policy.audit_retention_ms {
        summary.pruned_audit_events = prune_audit_prefix(
            tx,
            cutoff(ms),
            policy.audit_keep_min_rows,
            policy.archive_cutpoint_id.as_deref(),
            now_ms,
        )?;
    }
    if let Some(cp) = read_audit_checkpoint(tx)? {
        summary.audit_checkpoint_seq = Some(cp.archived_through_seq);
        summary.audit_checkpoint_hash = Some(cp.checkpoint_hash);
    }
    if let Some(ms) = policy.service_inbox_retention_ms {
        (
            summary.pruned_service_alerts,
            summary.pruned_service_events,
            summary.skipped_unacknowledged_service_alerts,
        ) = crate::reconciler::service_ledger::prune_acknowledged_inbox(
            tx,
            cutoff(ms),
            policy.service_inbox_keep_min_per_binding,
            now_ms,
        )?;
    }
    if let Some(ms) = policy.terminal_job_retention_ms {
        (
            summary.pruned_job_runs,
            summary.pruned_job_events,
            summary.skipped_jobs_with_unsettled_budget,
            summary.skipped_jobs_with_cas_refs,
        ) = crate::job_store::prune_terminal_jobs(tx, cutoff(ms), now_ms)?;
    }
    if let Some(ms) = policy.idempotency_retention_ms {
        prune_idempotency_history(tx, cutoff(ms), now_ms, &mut summary)?;
    }
    Ok(CommandOutput::HistoryPruned {
        summary: Box::new(summary),
    })
}

fn append_audit_in_tx(
    tx: &Connection,
    now_ms: i64,
    input: karyon_schema::AuditRecordInput,
) -> Result<karyon_schema::GovernanceAuditEvent, ControlError> {
    let prev: Option<(u64, String)> = tx
        .query_row(
            "SELECT seq, entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (prev_seq, prev_hash) = match prev {
        Some(head) => head,
        None => match read_audit_checkpoint(tx)? {
            Some(cp) => {
                crate::audit::verify_audit_chain_from_checkpoint(&[], Some(&cp))
                    .map_err(ControlError::InvalidState)?;
                (cp.archived_through_seq, cp.checkpoint_hash)
            }
            None => (0, crate::audit::GENESIS_AUDIT_HASH.to_owned()),
        },
    };
    let next_seq = prev_seq + 1;
    let ev = crate::audit::seal_audit_event(next_seq, now_ms, &prev_hash, input);
    let kind_json = serde_json::to_string(&ev.kind)?;
    let detail_json = serde_json::to_string(&ev.detail)?;
    tx.execute(
        "INSERT INTO audit_events (
            seq, timestamp_ms, namespace, capsule_id, actor, kind,
            traceparent, subject_fingerprint, detail_json, prev_hash, entry_hash
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            ev.seq,
            ev.timestamp_ms,
            ev.namespace.0,
            ev.capsule_id.as_ref().map(|c| c.0.as_str()),
            ev.actor,
            kind_json,
            ev.traceparent,
            ev.subject_fingerprint,
            detail_json,
            ev.prev_hash,
            ev.entry_hash,
        ],
    )?;
    Ok(ev)
}

fn apply_register_node_gateway(
    tx: &Connection,
    node_id: NodeId,
    hosting_server_id: u64,
    conn_epoch: u64,
    server_mesh_addr: String,
    now_ms: i64,
) -> Result<CommandOutput, ControlError> {
    crate::recovery::require_live_storage(tx, &node_id)?;
    let existing_epoch: Option<i64> = tx
        .query_row(
            "SELECT conn_epoch FROM node_gateways WHERE node_id = ?1",
            params![node_id.0],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(prev) = existing_epoch
        && conn_epoch < prev.max(0) as u64
    {
        return Err(ControlError::StaleReceipt(format!(
            "stale node gateway registration for '{}': conn_epoch {conn_epoch} < existing {prev}",
            node_id.0
        )));
    }
    tx.execute(
        "INSERT INTO node_gateways (node_id, hosting_server_id, conn_epoch, server_mesh_addr, updated_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(node_id) DO UPDATE SET
            hosting_server_id = excluded.hosting_server_id,
            conn_epoch = excluded.conn_epoch,
            server_mesh_addr = excluded.server_mesh_addr,
            updated_at_ms = excluded.updated_at_ms",
        params![
            node_id.0,
            hosting_server_id as i64,
            conn_epoch as i64,
            server_mesh_addr,
            now_ms,
        ],
    )?;
    Ok(CommandOutput::NodeGatewayRegistered {
        record: NodeGatewayRecord {
            node_id,
            hosting_server_id,
            conn_epoch,
            server_mesh_addr,
            updated_at_ms: now_ms,
        },
    })
}

#[allow(clippy::too_many_arguments)]
fn apply_record_cas_blob_location(
    tx: &Connection,
    sha256: String,
    snapshot_id: Option<String>,
    bytes: u64,
    replicas: Vec<u64>,
    s3_key: Option<String>,
    preserved_git: bool,
    now_ms: i64,
) -> Result<CommandOutput, ControlError> {
    let existing: Option<(Option<String>, String, Option<String>, i64)> = tx
        .query_row(
            "SELECT snapshot_id, replicas_json, s3_key, preserved_git
             FROM cas_blob_locations WHERE sha256 = ?1",
            params![sha256],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let mut merged_replicas: std::collections::BTreeSet<u64> = replicas.into_iter().collect();
    let mut eff_snap = snapshot_id;
    let mut eff_s3 = s3_key;
    let mut eff_git = preserved_git;
    if let Some((prev_snap, prev_rep_json, prev_s3, prev_git)) = existing {
        let prev_reps: Vec<u64> = serde_json::from_str(&prev_rep_json)?;
        merged_replicas.extend(prev_reps);
        if eff_snap.is_none() {
            eff_snap = prev_snap;
        }
        if eff_s3.is_none() {
            eff_s3 = prev_s3;
        }
        eff_git = eff_git || (prev_git != 0);
    }
    let final_replicas: Vec<u64> = merged_replicas.into_iter().collect();
    let rep_json = serde_json::to_string(&final_replicas)?;
    tx.execute(
        "INSERT INTO cas_blob_locations (
            sha256, snapshot_id, bytes, replicas_json, s3_key, preserved_git, updated_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(sha256) DO UPDATE SET
            snapshot_id = excluded.snapshot_id,
            bytes = excluded.bytes,
            replicas_json = excluded.replicas_json,
            s3_key = excluded.s3_key,
            preserved_git = excluded.preserved_git,
            updated_at_ms = excluded.updated_at_ms",
        params![
            sha256,
            eff_snap,
            bytes as i64,
            rep_json,
            eff_s3,
            i64::from(eff_git),
            now_ms,
        ],
    )?;
    Ok(CommandOutput::CasBlobLocationRecorded {
        location: CasBlobLocation {
            sha256,
            snapshot_id: eff_snap,
            bytes,
            replicas: final_replicas,
            s3_key: eff_s3,
            preserved_git: eff_git,
            updated_at_ms: now_ms,
        },
    })
}

fn batch_is_active(db: &Connection, key: &ForkKey) -> Result<bool, ControlError> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM fork_many_activations WHERE namespace=? AND request_id=?)",
        params![key.namespace.0, key.request_id],
        |r| r.get(0),
    )?)
}

fn set_batch_activation(outcome: &mut ForkManyOutcome, ready: bool) {
    let lifecycle = if ready {
        CapsuleLifecycle::Ready
    } else {
        CapsuleLifecycle::Recovering
    };
    for child in &mut outcome.children {
        child.ready = ready;
        child.child_lifecycle = Some(lifecycle);
        child.parent_lifecycle = lifecycle;
    }
}

/// Resolve the stage under Raft. An abort is durably ordered against a concurrent Commit.
fn resolve_batch(
    db: &Connection,
    node: &NodeId,
    key: ForkKey,
    parent_id: CapsuleId,
    epoch: Epoch,
    children: Vec<CapsuleId>,
    prepared: Option<&ForkManyStorageReceipt>,
    now: i64,
) -> Result<CommandOutput, ControlError> {
    let parent =
        load_capsule(db, &parent_id)?.ok_or_else(|| ControlError::NotFound(parent_id.0.clone()))?;
    if parent.node_id != *node
        || parent.epoch != epoch
        || parent.namespace != key.namespace
        || children.is_empty()
        || children.len() > 64
        || crate::recovery::node_loss(db, node)?.is_some()
    {
        return Err(ControlError::StaleReceipt(
            "batch receipt has stale ownership".into(),
        ));
    }
    let raw: Option<String> = db
        .query_row(
            "SELECT outcome_json FROM fork_many_batches WHERE namespace=? AND request_id=?",
            params![key.namespace.0, key.request_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(raw) = raw else {
        let receipt =
            prepared.ok_or_else(|| ControlError::Conflict("no committed batch".into()))?;
        if receipt.parent_epoch != epoch
            || receipt.fork_key != key
            || receipt.parent_id != parent_id
            || receipt.child_ids != children
            || receipt.child_generation_ids.len() != children.len()
        {
            return Err(ControlError::StaleReceipt(
                "recovery receipt does not match batch identities".into(),
            ));
        }
        let inserted = db.execute(
            "INSERT OR IGNORE INTO fork_many_stage_aborts VALUES(?,?,?)",
            params![key.namespace.0, key.request_id, parent_id.0],
        )?;
        if inserted == 0 {
            let same_parent: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM fork_many_stage_aborts
                WHERE namespace=? AND request_id=? AND parent_id=?)",
                params![key.namespace.0, key.request_id, parent_id.0],
                |row| row.get(0),
            )?;
            if !same_parent {
                return Err(ControlError::StaleReceipt(
                    "abort belongs to another batch parent".into(),
                ));
            }
        }
        if inserted != 0 {
            // Sealing already rotated the physical parent head, including on abort. Adopt only
            // that head and await ordinary disk confirmation. No child becomes authoritative.
            if parent.lifecycle != CapsuleLifecycle::Ready
                || parent.generation != receipt.parent_generation
            {
                return Err(ControlError::StaleReceipt(
                    "parent changed before the orphaned stage was resolved".into(),
                ));
            }
            ensure_gen_open(db, &receipt.parent_next_generation_id)?;
            for ancestor in &receipt.ancestor_generation_ids {
                ensure_gen_open(db, ancestor)?;
            }
            db.execute("UPDATE capsules SET generation=generation+1,current_generation_id=?,ancestor_generations_json=?,updated_at_ms=?
                WHERE capsule_id=?",params![receipt.parent_next_generation_id,serde_json::to_string(&receipt.ancestor_generation_ids)?,now,parent_id.0])?;
            db.execute(
                "INSERT OR IGNORE INTO pending_workspace_recovery(capsule_id,node_id) VALUES(?,?)",
                params![parent_id.0, node.0],
            )?;
        }
        return Ok(CommandOutput::ForkManyStageAborted);
    };
    let mut outcome: ForkManyOutcome = serde_json::from_str(&raw)?;
    if parent_id != outcome.parent_id || !outcome.children.iter().map(|c| &c.child_id).eq(&children)
    {
        return Err(ControlError::StaleReceipt(
            "batch receipt does not cover the committed identities".into(),
        ));
    }
    let active = batch_is_active(db, &key)?;
    set_batch_activation(&mut outcome, active);
    if !active && prepared.is_none() {
        for cid in std::iter::once(&parent_id).chain(&children) {
            let count = db.execute("UPDATE capsules SET lifecycle='Ready',updated_at_ms=?
                WHERE capsule_id=? AND node_id=? AND namespace=? AND lifecycle IN ('Recovering','Ready')",
                params![now,cid.0,node.0,key.namespace.0])?;
            if count != 1 {
                return Err(ControlError::Conflict(
                    "batch member is no longer eligible for activation".into(),
                ));
            }
            db.execute(
                "DELETE FROM pending_workspace_recovery WHERE capsule_id=?",
                [&cid.0],
            )?;
        }
        set_batch_activation(&mut outcome, true);
        db.execute(
            "INSERT INTO fork_many_activations VALUES(?,?,?)",
            params![key.namespace.0, key.request_id, now],
        )?;
        db.execute(
            "UPDATE fork_many_batches SET outcome_json=? WHERE namespace=? AND request_id=?",
            params![
                serde_json::to_string(&outcome)?,
                key.namespace.0,
                key.request_id
            ],
        )?;
    }
    Ok(CommandOutput::ForkManyCommitted {
        outcome,
        is_replay: true,
    })
}

pub(crate) fn apply_commit_fork_many(
    tx: &Connection,
    seq: u64,
    fork_key: ForkKey,
    params_digest: String,
    receipt: ForkManyStorageReceipt,
    now_ms: i64,
) -> Result<CommandOutput, ControlError> {
    commit_fork_many_with_label(tx, seq, fork_key, params_digest, receipt, None, now_ms)
}

fn commit_fork_many_with_label(
    tx: &Connection,
    seq: u64,
    fork_key: ForkKey,
    params_digest: String,
    receipt: ForkManyStorageReceipt,
    branch_label: Option<String>,
    now_ms: i64,
) -> Result<CommandOutput, ControlError> {
    if tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM fork_many_stage_aborts WHERE namespace=? AND request_id=?)",
        params![fork_key.namespace.0, fork_key.request_id],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(ControlError::ForkAborted(
            "the uncommitted batch was retired during recovery".into(),
        ));
    }
    let existing: Option<(String, String)> = tx
        .query_row(
            "SELECT params_digest, outcome_json FROM fork_many_batches
             WHERE namespace = ?1 AND request_id = ?2",
            params![fork_key.namespace.0, fork_key.request_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((stored_digest, outcome_json)) = existing {
        if stored_digest != params_digest {
            return Err(ControlError::Conflict(format!(
                "fork-many key '{}' already bound to different parameters",
                fork_key.canonical_key()
            )));
        }
        let mut outcome: ForkManyOutcome = serde_json::from_str(&outcome_json)?;
        if !batch_is_active(tx, &fork_key)? {
            set_batch_activation(&mut outcome, false);
        }
        return Ok(CommandOutput::ForkManyCommitted {
            outcome,
            is_replay: true,
        });
    }

    let parent = load_capsule(tx, &receipt.parent_id)?.ok_or_else(|| {
        ControlError::NotFound(format!("parent capsule '{}'", receipt.parent_id.0))
    })?;
    if parent.namespace != fork_key.namespace {
        return Err(ControlError::Forbidden(format!(
            "parent '{}' belongs to namespace '{}', not '{}'",
            parent.capsule_id.0, parent.namespace.0, fork_key.namespace.0
        )));
    }
    crate::recovery::require_confirmed_workspace(tx, &parent.capsule_id)?;
    if parent.lifecycle != CapsuleLifecycle::Ready
        || receipt.parent_generation != parent.generation
        || receipt.fork_key != fork_key
        || crate::recovery::node_loss(tx, &parent.node_id)?.is_some()
    {
        return Err(ControlError::InvalidState(format!(
            "parent '{}' in lifecycle {:?} cannot commit fork-many",
            parent.capsule_id.0, parent.lifecycle
        )));
    }
    if parent.epoch != receipt.parent_epoch {
        return Err(ControlError::StaleReceipt(format!(
            "stale parent epoch for fork-many: expected {}, got {}",
            parent.epoch, receipt.parent_epoch
        )));
    }
    if receipt.child_ids.len() != receipt.child_generation_ids.len() || receipt.child_ids.is_empty()
    {
        return Err(ControlError::BadRequest(
            "fork-many receipt child_ids / child_generation_ids mismatch".into(),
        ));
    }

    ensure_gen_open(tx, &receipt.sealed_generation_id)?;
    ensure_gen_open(tx, &receipt.parent_next_generation_id)?;
    for cg in &receipt.child_generation_ids {
        ensure_gen_open(tx, cg)?;
    }

    let ancestors_json = serde_json::to_string(&receipt.ancestor_generation_ids)?;
    let next_parent_gen_num = parent.generation.saturating_add(1);
    tx.execute(
        "UPDATE capsules
         SET generation = ?1,
             current_generation_id = ?2,
             ancestor_generations_json = ?3,
             lifecycle = ?4,
             updated_at_ms = ?5
         WHERE capsule_id = ?6",
        params![
            next_parent_gen_num as i64,
            receipt.parent_next_generation_id,
            ancestors_json,
            lifecycle_to_str(CapsuleLifecycle::Recovering),
            now_ms,
            parent.capsule_id.0,
        ],
    )?;

    let mut children = Vec::with_capacity(receipt.child_ids.len());
    for (idx, (child_id, child_gen_id)) in receipt
        .child_ids
        .iter()
        .zip(receipt.child_generation_ids.iter())
        .enumerate()
    {
        tx.execute(
            "INSERT INTO capsules (
                capsule_id, namespace, node_id, parent_id, family_baseline_id, generation,
                current_generation_id, ancestor_generations_json, epoch, budget_pool_id,
                lifecycle, active_fork_key, created_at_ms, updated_at_ms, branch_label
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9, ?10, NULL, ?11, ?11, ?12)",
            params![
                child_id.0,
                parent.namespace.0,
                parent.node_id.0,
                parent.capsule_id.0,
                parent.family_baseline_id,
                next_parent_gen_num as i64,
                child_gen_id,
                ancestors_json,
                parent.budget_pool_id.0,
                lifecycle_to_str(CapsuleLifecycle::Recovering),
                now_ms,
                branch_label.as_ref().map(|prefix| format!("{prefix}-{idx}")),
            ],
        )?;

        let child_fork_key = ForkKey::new(
            fork_key.namespace.clone(),
            format!("{}#{}", fork_key.request_id, idx),
        );
        children.push(ForkOutcome {
            fork_key: child_fork_key,
            status: ForkDecisionStatus::Committed,
            parent_id: parent.capsule_id.clone(),
            child_id: child_id.clone(),
            budget_pool_id: parent.budget_pool_id.clone(),
            decision_seq: seq,
            child_lifecycle: Some(CapsuleLifecycle::Recovering),
            parent_lifecycle: CapsuleLifecycle::Recovering,
            ready: false,
            error_reason: None,
            node_timings_us: Some(receipt.timings_us.clone()),
        });
    }

    let outcome = ForkManyOutcome {
        fork_key: fork_key.clone(),
        parent_id: parent.capsule_id.clone(),
        sealed_generation_id: receipt.sealed_generation_id,
        budget_pool_id: parent.budget_pool_id,
        children,
    };
    let outcome_json = serde_json::to_string(&outcome)?;
    tx.execute(
        "INSERT INTO fork_many_batches (
            namespace, request_id, parent_id, params_digest, outcome_json, created_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            fork_key.namespace.0,
            fork_key.request_id,
            parent.capsule_id.0,
            params_digest,
            outcome_json,
            now_ms,
        ],
    )?;

    Ok(CommandOutput::ForkManyCommitted {
        outcome,
        is_replay: false,
    })
}

fn load_budget_pool(
    db: &Connection,
    id: &BudgetPoolId,
) -> Result<Option<BudgetPoolState>, ControlError> {
    Ok(db
        .prepare_cached(
            "SELECT namespace, max_cost_micro_usd, spent_micro_usd, held_micro_usd, pricing_version
         FROM budget_pools WHERE pool_id=?1",
        )?
        .query_row([&id.0], |row| {
            Ok(BudgetPoolState {
                pool_id: id.clone(),
                namespace: Namespace::new(row.get::<_, String>(0)?),
                max_cost_micro_usd: row.get(1)?,
                spent_micro_usd: row.get(2)?,
                held_micro_usd: row.get(3)?,
                pricing_version: row.get(4)?,
            })
        })
        .optional()?)
}

const UNKNOWN_SPEND_COLUMNS: &str =
    "namespace, operation_id, pool_id, capsule_id, slice_id, node_id,
    source, reserved_micro_usd, actual_micro_usd, released_micro_usd, status, request_digest_hex,
    reason, external_bill_ref, resolved_by, reported_at_ms, resolved_at_ms";

fn unknown_spend_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<BudgetUnknownSpendRecord> {
    let source = match r.get_ref(6)?.as_str()? {
        "slice_op" => UnknownSpendSource::SliceOp,
        "reservation" => UnknownSpendSource::Reservation,
        "node_disk_loss" => UnknownSpendSource::NodeDiskLoss,
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    let status = match r.get_ref(10)?.as_str()? {
        "PENDING" => UnknownSpendStatus::Pending,
        "RESOLVED" => UnknownSpendStatus::Resolved,
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    Ok(BudgetUnknownSpendRecord {
        namespace: Namespace::new(r.get::<_, String>(0)?),
        operation_id: OperationId::new(r.get::<_, String>(1)?),
        pool_id: BudgetPoolId::new(r.get::<_, String>(2)?),
        capsule_id: r.get::<_, Option<String>>(3)?.map(CapsuleId::new),
        slice_id: r.get::<_, Option<String>>(4)?.map(BudgetSliceId::new),
        node_id: r.get::<_, Option<String>>(5)?.map(NodeId::new),
        source,
        reserved_micro_usd: r.get(7)?,
        actual_micro_usd: r.get(8)?,
        released_micro_usd: r.get(9)?,
        status,
        request_digest_hex: r.get(11)?,
        reason: r.get(12)?,
        external_bill_ref: r.get(13)?,
        resolved_by: r.get(14)?,
        reported_at_ms: r.get(15)?,
        resolved_at_ms: r.get(16)?,
    })
}

fn load_unknown_spend(
    db: &Connection,
    ns: &Namespace,
    op: &OperationId,
) -> Result<Option<BudgetUnknownSpendRecord>, ControlError> {
    Ok(db
        .query_row(
            &format!(
                "SELECT {UNKNOWN_SPEND_COLUMNS} FROM budget_unknown_spends
            WHERE namespace=?1 AND operation_id=?2"
            ),
            params![ns.0, op.0],
            unknown_spend_row,
        )
        .optional()?)
}

fn list_pending_unknown_spends(
    db: &Connection,
    pool: &BudgetPoolId,
) -> Result<Vec<BudgetUnknownSpendRecord>, ControlError> {
    Ok(db
        .prepare_cached(&format!(
            "SELECT {UNKNOWN_SPEND_COLUMNS} FROM budget_unknown_spends
            WHERE pool_id=?1 AND status='PENDING' ORDER BY reported_at_ms, operation_id"
        ))?
        .query_map([&pool.0], unknown_spend_row)?
        .collect::<Result<Vec<_>, _>>()?)
}

fn slice_held(lease: &BudgetSliceLease) -> u64 {
    lease
        .granted_micro_usd
        .saturating_sub(lease.spent_micro_usd)
        .saturating_sub(lease.returned_micro_usd)
}

fn pending_on_slice(db: &Connection, sid: &BudgetSliceId) -> Result<u64, ControlError> {
    Ok(db.query_row(
        "SELECT COALESCE(SUM(reserved_micro_usd), 0) FROM budget_unknown_spends
        WHERE slice_id=?1 AND status='PENDING'",
        [&sid.0],
        |row| row.get(0),
    )?)
}

fn apply_mark_budget_slice_returning(
    db: &Connection,
    ns: &Namespace,
    sid: &BudgetSliceId,
) -> Result<CommandOutput, ControlError> {
    let lease = load_budget_slice(db, sid)?.ok_or_else(|| ControlError::NotFound(sid.0.clone()))?;
    if &lease.namespace != ns {
        return Err(ControlError::Forbidden(
            "budget slice belongs to another namespace".into(),
        ));
    }
    crate::recovery::require_live_storage(db, &lease.node_id)?;
    let changed = db.execute(
        "UPDATE budget_slices SET [returning]=1 WHERE slice_id=?1 AND active=1 AND [returning]=0",
        [&sid.0],
    )?;
    Ok(CommandOutput::BudgetSliceMarkedReturning {
        lease,
        is_replay: changed == 0,
    })
}

struct UnknownSpendHold<'a> {
    namespace: &'a Namespace,
    operation_id: &'a OperationId,
    pool_id: &'a BudgetPoolId,
    capsule_id: Option<&'a CapsuleId>,
    slice_id: Option<&'a BudgetSliceId>,
    node_id: Option<&'a NodeId>,
    amount: u64,
    reason: &'a str,
    digest: Option<&'a str>,
    source: UnknownSpendSource,
}

fn insert_unknown_spend(
    tx: &Connection,
    hold: UnknownSpendHold<'_>,
    now_ms: i64,
) -> Result<BudgetUnknownSpendRecord, ControlError> {
    let (source, actor) = match hold.source {
        UnknownSpendSource::SliceOp => ("slice_op", "broker"),
        UnknownSpendSource::Reservation => ("reservation", "broker"),
        UnknownSpendSource::NodeDiskLoss => ("node_disk_loss", "control"),
    };
    let record = tx.query_row(&format!(
        "INSERT INTO budget_unknown_spends (namespace, operation_id, pool_id, capsule_id, slice_id, node_id,
            source, reserved_micro_usd, status, request_digest_hex, reason, reported_at_ms)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,'PENDING',?9,?10,?11)
         RETURNING {UNKNOWN_SPEND_COLUMNS}"),
        params![hold.namespace.0, hold.operation_id.0, hold.pool_id.0, hold.capsule_id.map(|id| &id.0),
            hold.slice_id.map(|id| &id.0), hold.node_id.map(|id| &id.0), source, hold.amount,
            hold.digest, hold.reason, now_ms], unknown_spend_row)?;
    append_audit_in_tx(
        tx,
        now_ms,
        karyon_schema::AuditRecordInput {
            namespace: record.namespace.clone(),
            capsule_id: record.capsule_id.clone(),
            actor: actor.into(),
            kind: karyon_schema::AuditEventKind::BudgetSettled,
            subject_fingerprint: Some(record.operation_id.0.clone()),
            traceparent: None,
            detail: serde_json::json!({
                "event":"unknownBudgetSpendReported", "operationId":record.operation_id, "poolId":record.pool_id,
                "sliceId":record.slice_id, "nodeId":record.node_id, "capsuleId":record.capsule_id,
                "reservedMicroUsd":record.reserved_micro_usd, "source":record.source, "reason":record.reason,
                "status":record.status
            }),
        },
    )?;
    Ok(record)
}

fn apply_report_unknown_budget_spend(
    tx: &Connection,
    req: BudgetUnknownSpendReportRequest,
    now_ms: i64,
) -> Result<CommandOutput, ControlError> {
    let load_lease = || {
        req.slice_id
            .as_ref()
            .map(|sid| {
                load_budget_slice(tx, sid)?.ok_or_else(|| ControlError::NotFound(sid.0.clone()))
            })
            .transpose()
    };
    let source = if req.slice_id.is_some() {
        UnknownSpendSource::SliceOp
    } else {
        UnknownSpendSource::Reservation
    };
    if let Some(record) = load_unknown_spend(tx, &req.namespace, &req.operation_id)? {
        if record.source != source
            || record.pool_id != req.pool_id
            || record.capsule_id.as_ref() != Some(&req.capsule_id)
            || record.slice_id != req.slice_id
            || record.node_id != req.node_id
            || record.reserved_micro_usd != req.reserved_micro_usd
            || record.request_digest_hex != req.request_digest_hex
            || record.reason != req.reason
        {
            return Err(ControlError::Conflict(format!(
                "unknown spend '{}' already reported with different parameters",
                req.operation_id.0
            )));
        }
        return Ok(CommandOutput::UnknownBudgetSpendReported {
            record: Box::new(record),
            slice_lease: load_lease()?,
            is_replay: true,
        });
    }
    if req.reason.trim().is_empty() || req.reason.len() > 1024 || req.reserved_micro_usd == 0 {
        return Err(ControlError::BadRequest(
            "unknown spend requires a positive reservation and a reason of 1..=1024 bytes".into(),
        ));
    }
    let pool = load_budget_pool(tx, &req.pool_id)?
        .ok_or_else(|| ControlError::NotFound(req.pool_id.0.clone()))?;
    if pool.namespace != req.namespace {
        return Err(ControlError::Forbidden(
            "budget pool belongs to another namespace".into(),
        ));
    }
    let reservation = load_budget_reservation(tx, &req.namespace, &req.operation_id)?;
    let slice_lease = load_lease()?;
    if let Some(lease) = &slice_lease {
        if lease.namespace != req.namespace
            || lease.pool_id != req.pool_id
            || req.node_id.as_ref().is_some_and(|n| n != &lease.node_id)
            || lease
                .capsule_id
                .as_ref()
                .is_some_and(|c| c != &req.capsule_id)
        {
            return Err(ControlError::Forbidden(
                "unknown spend does not match slice ownership".into(),
            ));
        }
        if !lease.active || reservation.is_some() {
            return Err(ControlError::Conflict(
                "slice is closed or operation already has a central reservation".into(),
            ));
        }
        let capsule_mismatch: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM capsules WHERE capsule_id=?1 AND (namespace!=?2 OR budget_pool_id!=?3))",
            params![req.capsule_id.0, req.namespace.0, req.pool_id.0], |r| r.get(0),
        )?;
        if capsule_mismatch {
            return Err(ControlError::Forbidden(
                "capsule belongs to a different namespace or pool".into(),
            ));
        }
        if req.reserved_micro_usd
            > slice_held(lease).saturating_sub(pending_on_slice(tx, &lease.slice_id)?)
        {
            return Err(ControlError::BudgetExceeded(
                "unknown spend exceeds available slice hold".into(),
            ));
        }
    } else {
        let reservation =
            reservation.ok_or_else(|| ControlError::NotFound(req.operation_id.0.clone()))?;
        if reservation.status != BudgetReservationStatus::Reserved
            || reservation.pool_id != req.pool_id
            || reservation.capsule_id != req.capsule_id
            || reservation.reserved_micro_usd != req.reserved_micro_usd
        {
            return Err(ControlError::Conflict(
                "unknown spend does not match an open reservation".into(),
            ));
        }
    }
    let record = insert_unknown_spend(
        tx,
        UnknownSpendHold {
            namespace: &req.namespace,
            operation_id: &req.operation_id,
            pool_id: &req.pool_id,
            capsule_id: Some(&req.capsule_id),
            slice_id: req.slice_id.as_ref(),
            node_id: req.node_id.as_ref(),
            amount: req.reserved_micro_usd,
            reason: &req.reason,
            digest: req.request_digest_hex.as_deref(),
            source,
        },
        now_ms,
    )?;
    Ok(CommandOutput::UnknownBudgetSpendReported {
        record: Box::new(record),
        slice_lease,
        is_replay: false,
    })
}

fn apply_reconcile_unknown_budget_spend(
    tx: &Connection,
    req: ReconcileUnknownBudgetSpendRequest,
    now_ms: i64,
) -> Result<CommandOutput, ControlError> {
    let mut record = load_unknown_spend(tx, &req.namespace, &req.operation_id)?
        .ok_or_else(|| ControlError::NotFound(req.operation_id.0.clone()))?;
    if record.pool_id != req.pool_id {
        return Err(ControlError::Conflict(
            "unknown spend belongs to another pool".into(),
        ));
    }
    let pool_state = || {
        load_budget_pool(tx, &req.pool_id)?
            .ok_or_else(|| ControlError::NotFound(req.pool_id.0.clone()))
    };
    if record.status == UnknownSpendStatus::Resolved {
        if record.actual_micro_usd != Some(req.actual_micro_usd) {
            return Err(ControlError::Conflict(
                "unknown spend already reconciled with a different actual amount".into(),
            ));
        }
        return Ok(CommandOutput::UnknownBudgetSpendReconciled {
            record: Box::new(record),
            pool_state: pool_state()?,
            is_replay: true,
        });
    }
    if req.actor.trim().is_empty() {
        return Err(ControlError::BadRequest(
            "a reconciliation actor is required".into(),
        ));
    }
    let actual = req.actual_micro_usd;
    let reserved = record.reserved_micro_usd;
    let released = reserved.checked_sub(actual).ok_or_else(|| {
        ControlError::BudgetExceeded("actual spend exceeds the reservation".into())
    })?;
    let (capsule, cap_held_release) = match record.source {
        UnknownSpendSource::Reservation => {
            let updated = tx.execute(
                "UPDATE budget_reservations SET status='SETTLED', actual_micro_usd=?1, settled_at_ms=?2
                 WHERE namespace=?3 AND operation_id=?4 AND status='RESERVED'",
                params![actual, now_ms, req.namespace.0, req.operation_id.0],
            )?;
            if updated != 1 {
                return Err(ControlError::Conflict(
                    "unknown spend no longer has an open reservation".into(),
                ));
            }
            (record.capsule_id.clone(), reserved)
        }
        UnknownSpendSource::SliceOp | UnknownSpendSource::NodeDiskLoss => {
            let sid = record.slice_id.as_ref().ok_or_else(|| {
                ControlError::InvalidState("unknown spend missing slice ID".into())
            })?;
            let lease =
                load_budget_slice(tx, sid)?.ok_or_else(|| ControlError::NotFound(sid.0.clone()))?;
            if !lease.active || reserved > slice_held(&lease) {
                return Err(ControlError::Conflict(
                    "insufficient slice hold for unknown spend".into(),
                ));
            }
            tx.execute(
                "UPDATE budget_slices SET
                spent_micro_usd=spent_micro_usd+?1, returned_micro_usd=returned_micro_usd+?2,
                active=(spent_micro_usd+returned_micro_usd+?3 < granted_micro_usd)
                WHERE slice_id=?4",
                params![actual, released, reserved, sid.0],
            )?;
            let cap_held_release = if lease.capsule_id.is_some() {
                reserved
            } else {
                0
            };
            (
                lease.capsule_id.or_else(|| record.capsule_id.clone()),
                cap_held_release,
            )
        }
    };
    tx.execute("UPDATE budget_pools SET spent_micro_usd=spent_micro_usd+?1, held_micro_usd=MAX(0,held_micro_usd-?2)
        WHERE pool_id=?3", params![actual, reserved, req.pool_id.0])?;
    if let Some(cid) = capsule {
        tx.execute("INSERT INTO capsule_budgets(capsule_id,spent_micro_usd,held_micro_usd) VALUES (?1,?2,0)
            ON CONFLICT(capsule_id) DO UPDATE SET spent_micro_usd=spent_micro_usd+excluded.spent_micro_usd,
                held_micro_usd=MAX(0,held_micro_usd-?3)", params![cid.0, actual, cap_held_release])?;
    }
    record = tx.query_row(
        &format!(
            "UPDATE budget_unknown_spends SET status='RESOLVED', actual_micro_usd=?1,
        released_micro_usd=?2, external_bill_ref=?3, resolved_by=?4, resolved_at_ms=?5
        WHERE namespace=?6 AND operation_id=?7 RETURNING {UNKNOWN_SPEND_COLUMNS}"
        ),
        params![
            actual,
            released,
            req.external_bill_ref,
            req.actor,
            now_ms,
            req.namespace.0,
            req.operation_id.0
        ],
        unknown_spend_row,
    )?;
    append_audit_in_tx(
        tx,
        now_ms,
        karyon_schema::AuditRecordInput {
            namespace: record.namespace.clone(),
            capsule_id: record.capsule_id.clone(),
            actor: req.actor,
            kind: karyon_schema::AuditEventKind::BudgetSettled,
            subject_fingerprint: Some(record.operation_id.0.clone()),
            traceparent: None,
            detail: serde_json::json!({
                "event":"unknownBudgetSpendReconciled", "operationId":record.operation_id, "poolId":record.pool_id,
                "sliceId":record.slice_id, "nodeId":record.node_id, "source":record.source, "reservedMicroUsd":reserved,
                "actualMicroUsd":actual, "releasedMicroUsd":released, "externalBillRef":record.external_bill_ref,
                "status":record.status
            }),
        },
    )?;
    Ok(CommandOutput::UnknownBudgetSpendReconciled {
        record: Box::new(record),
        pool_state: pool_state()?,
        is_replay: false,
    })
}

fn record_disk_loss_unknown_spends(
    tx: &Connection,
    node: &NodeId,
    epoch: Epoch,
    reason: &str,
    now_ms: i64,
) -> Result<(), ControlError> {
    // Stable order is essential: each audit hash depends on the previous event.
    let ids = tx
        .prepare(
              "SELECT slice_id FROM budget_slices WHERE node_id=?1 AND active=1 AND node_epoch<=?2 ORDER BY slice_id",
        )?
          .query_map(params![node.0, epoch.0], |r| r.get::<_, String>(0).map(BudgetSliceId::new))?
        .collect::<Result<Vec<_>, _>>()?;
    for sid in ids {
        let lease = load_budget_slice(tx, &sid)?
            .ok_or_else(|| ControlError::InvalidState(sid.0.clone()))?;
        let amount = slice_held(&lease).saturating_sub(pending_on_slice(tx, &sid)?);
        if amount == 0 {
            continue;
        }
        let base = format!("disk-loss:{}:{}", node.0, sid.0);
        let mut op = OperationId::new(&base);
        // Guest operation IDs share this namespace. Preserve a legitimate receipt if it
        // happens to use the synthetic ID (or if node/slice IDs contain separators).
        let mut suffix = 0_u64;
        while tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM budget_unknown_spends WHERE namespace=?1 AND operation_id=?2
                     UNION ALL SELECT 1 FROM budget_reservations WHERE namespace=?1 AND operation_id=?2)",
            params![lease.namespace.0, op.0], |r| r.get::<_, bool>(0),
        )? {
            suffix += 1;
            op = OperationId::new(format!("{base}:{suffix}"));
        }
        insert_unknown_spend(
            tx,
            UnknownSpendHold {
                namespace: &lease.namespace,
                operation_id: &op,
                pool_id: &lease.pool_id,
                capsule_id: lease.capsule_id.as_ref(),
                slice_id: Some(&sid),
                node_id: Some(node),
                amount,
                reason,
                digest: None,
                source: UnknownSpendSource::NodeDiskLoss,
            },
            now_ms,
        )?;
    }
    Ok(())
}

fn load_budget_slice(
    conn: &Connection,
    slice_id: &BudgetSliceId,
) -> Result<Option<BudgetSliceLease>, ControlError> {
    let row = conn
        .query_row(
            "SELECT slice_id, namespace, pool_id, node_id, capsule_id, granted_micro_usd,
                    spent_micro_usd, returned_micro_usd, pricing_version, leased_at_ms,
                    expires_at_ms, active
             FROM budget_slices WHERE slice_id = ?1",
            params![slice_id.0],
            |r| {
                let cap_opt: Option<String> = r.get(4)?;
                let active_i: i64 = r.get(11)?;
                Ok(BudgetSliceLease {
                    slice_id: BudgetSliceId::new(r.get::<_, String>(0)?),
                    namespace: Namespace::new(r.get::<_, String>(1)?),
                    pool_id: BudgetPoolId::new(r.get::<_, String>(2)?),
                    node_id: NodeId::new(r.get::<_, String>(3)?),
                    capsule_id: cap_opt.map(CapsuleId::new),
                    granted_micro_usd: r.get::<_, i64>(5)?.max(0) as u64,
                    spent_micro_usd: r.get::<_, i64>(6)?.max(0) as u64,
                    returned_micro_usd: r.get::<_, i64>(7)?.max(0) as u64,
                    pricing_version: r.get(8)?,
                    leased_at_ms: r.get(9)?,
                    expires_at_ms: r.get(10)?,
                    active: active_i != 0,
                })
            },
        )
        .optional()?;
    Ok(row)
}

fn apply_lease_budget_slice(
    tx: &Connection,
    req: BudgetSliceLeaseRequest,
    now_ms: i64,
) -> Result<CommandOutput, ControlError> {
    if req.requested_micro_usd == 0 {
        return Err(ControlError::BadRequest(
            "requested_micro_usd for budget slice must be > 0".into(),
        ));
    }

    crate::recovery::require_live_storage(tx, &req.node_id)?;
    if let Some(existing) = load_budget_slice(tx, &req.slice_id)? {
        if existing.namespace != req.namespace
            || existing.pool_id != req.pool_id
            || existing.node_id != req.node_id
        {
            return Err(ControlError::Conflict(format!(
                "budget slice '{}' already bound to different pool/node/namespace",
                req.slice_id.0
            )));
        }
        return Ok(CommandOutput::BudgetSliceLeased {
            lease: existing,
            is_replay: true,
        });
    }

    let pool_row: Option<(String, i64, i64, i64)> = tx
        .query_row(
            "SELECT namespace, max_cost_micro_usd, spent_micro_usd, held_micro_usd
             FROM budget_pools WHERE pool_id = ?1",
            params![req.pool_id.0],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let (pool_ns, pool_max_i, pool_spent_i, pool_held_i) = pool_row
        .ok_or_else(|| ControlError::NotFound(format!("budget pool '{}'", req.pool_id.0)))?;
    if pool_ns != req.namespace.0 {
        return Err(ControlError::Forbidden(format!(
            "budget pool '{}' belongs to namespace '{pool_ns}', not '{}'",
            req.pool_id.0, req.namespace.0
        )));
    }
    let pool_max = pool_max_i.max(0) as u64;
    let pool_spent = pool_spent_i.max(0) as u64;
    let pool_held = pool_held_i.max(0) as u64;
    let available = pool_max.saturating_sub(pool_spent.saturating_add(pool_held));
    if available == 0 {
        return Err(ControlError::BudgetExceeded(format!(
            "shared budget pool '{}' exhausted (spent={pool_spent}, held={pool_held}, max={pool_max})",
            req.pool_id.0
        )));
    }

    // Grant up to available bounded allowance (never overspending max_cost_micro_usd!)
    let mut granted = req.requested_micro_usd.min(available);

    // If scoped to a specific Capsule, also bound by Capsule's own remaining cap
    if let Some(ref cid) = req.capsule_id {
        let cap_row: Option<(Option<i64>, i64, i64)> = tx
            .query_row(
                "SELECT max_cost_micro_usd, spent_micro_usd, held_micro_usd
                 FROM capsule_budgets WHERE capsule_id = ?1",
                params![cid.0],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some((Some(cap_max_i), cap_spent_i, cap_held_i)) = cap_row {
            let cap_avail = (cap_max_i.max(0) as u64).saturating_sub(
                (cap_spent_i.max(0) as u64).saturating_add(cap_held_i.max(0) as u64),
            );
            if cap_avail == 0 {
                return Err(ControlError::BudgetExceeded(format!(
                    "capsule '{}' personal budget cap exhausted",
                    cid.0
                )));
            }
            granted = granted.min(cap_avail);
        }
        tx.execute(
            "INSERT INTO capsule_budgets (capsule_id, max_cost_micro_usd, spent_micro_usd, held_micro_usd)
             VALUES (?1, NULL, 0, ?2)
             ON CONFLICT(capsule_id) DO UPDATE SET held_micro_usd = held_micro_usd + excluded.held_micro_usd",
            params![cid.0, granted as i64],
        )?;
    }

    let next_held = pool_held.saturating_add(granted);
    tx.execute(
        "UPDATE budget_pools SET held_micro_usd = ?1 WHERE pool_id = ?2",
        params![next_held as i64, req.pool_id.0],
    )?;

    let expires_at_ms = now_ms.saturating_add(req.ttl_ms.max(1_000) as i64);
    let lease = BudgetSliceLease {
        slice_id: req.slice_id,
        namespace: req.namespace,
        pool_id: req.pool_id,
        node_id: req.node_id,
        capsule_id: req.capsule_id,
        granted_micro_usd: granted,
        spent_micro_usd: 0,
        returned_micro_usd: 0,
        pricing_version: req.pricing_version,
        leased_at_ms: now_ms,
        expires_at_ms,
        active: true,
    };

    tx.execute(
        "INSERT INTO budget_slices (
            slice_id, namespace, pool_id, node_id, capsule_id, granted_micro_usd,
            spent_micro_usd, returned_micro_usd, pricing_version, leased_at_ms,
            expires_at_ms, active, [returning], node_epoch
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, ?7, ?8, ?9, 1, 0,
            COALESCE((SELECT epoch FROM nodes WHERE node_id = ?4), 0))",
        params![
            lease.slice_id.0,
            lease.namespace.0,
            lease.pool_id.0,
            lease.node_id.0,
            lease.capsule_id.as_ref().map(|c| c.0.as_str()),
            lease.granted_micro_usd as i64,
            lease.pricing_version,
            lease.leased_at_ms,
            lease.expires_at_ms,
        ],
    )?;

    Ok(CommandOutput::BudgetSliceLeased {
        lease,
        is_replay: false,
    })
}

fn apply_reconcile_budget_slice(
    tx: &Connection,
    req: BudgetSliceReconcileRequest,
    now_ms: i64,
) -> Result<CommandOutput, ControlError> {
    let mut lease = load_budget_slice(tx, &req.slice_id)?
        .ok_or_else(|| ControlError::NotFound(format!("budget slice '{}'", req.slice_id.0)))?;
    if lease.namespace != req.namespace {
        return Err(ControlError::Forbidden(format!(
            "budget slice '{}' belongs to namespace '{}', not '{}'",
            lease.slice_id.0, lease.namespace.0, req.namespace.0
        )));
    }

    // Preserve confirmed receipts across failover, including after execution storage loss.
    let seen: Option<i64> = tx
        .query_row(
            "SELECT spent_delta_micro_usd FROM budget_slice_reconciliations
             WHERE slice_id = ?1 AND seq = ?2",
            params![req.slice_id.0, req.seq as i64],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(prev_delta) = seen {
        if prev_delta as u64 != req.spent_delta_micro_usd {
            return Err(ControlError::Conflict(format!(
                "slice reconciliation ({}, seq={}) already applied with different delta",
                req.slice_id.0, req.seq
            )));
        }
        return Ok(CommandOutput::BudgetSliceReconciled {
            lease,
            is_replay: true,
        });
    }

    crate::recovery::require_live_storage(tx, &lease.node_id)?;
    let remaining_held = slice_held(&lease).saturating_sub(pending_on_slice(tx, &lease.slice_id)?);
    if req.spent_delta_micro_usd > remaining_held {
        return Err(ControlError::BudgetExceeded(format!(
            "slice '{}' reconcile delta {} exceeds remaining bounded slice {}",
            lease.slice_id.0, req.spent_delta_micro_usd, remaining_held
        )));
    }

    lease.spent_micro_usd = lease
        .spent_micro_usd
        .saturating_add(req.spent_delta_micro_usd);
    let held_release = req.spent_delta_micro_usd;
    tx.execute(
        "UPDATE budget_pools
         SET spent_micro_usd = spent_micro_usd + ?1,
             held_micro_usd = MAX(0, held_micro_usd - ?2)
         WHERE pool_id = ?3",
        params![
            req.spent_delta_micro_usd as i64,
            held_release as i64,
            lease.pool_id.0
        ],
    )?;

    let effective_cap = lease.capsule_id.as_ref().or(req.capsule_id.as_ref());
    if let Some(cid) = effective_cap {
        let cap_held_release = if lease.capsule_id.is_some() {
            held_release
        } else {
            0
        };
        tx.execute(
            "INSERT INTO capsule_budgets (capsule_id, max_cost_micro_usd, spent_micro_usd, held_micro_usd)
             VALUES (?1, NULL, ?2, 0)
             ON CONFLICT(capsule_id) DO UPDATE SET
                spent_micro_usd = spent_micro_usd + excluded.spent_micro_usd,
                held_micro_usd = MAX(0, held_micro_usd - ?3)",
            params![cid.0, req.spent_delta_micro_usd as i64, cap_held_release as i64],
        )?;
    }

    tx.execute(
        "INSERT INTO budget_slice_reconciliations (slice_id, seq, spent_delta_micro_usd, applied_at_ms)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            req.slice_id.0,
            req.seq as i64,
            req.spent_delta_micro_usd as i64,
            now_ms
        ],
    )?;
    tx.execute(
        "UPDATE budget_slices
         SET spent_micro_usd = ?1, [returning] = MAX([returning], ?2)
         WHERE slice_id = ?3",
        params![
            lease.spent_micro_usd as i64,
            req.close_slice && lease.active,
            lease.slice_id.0,
        ],
    )?;

    Ok(CommandOutput::BudgetSliceReconciled {
        lease,
        is_replay: false,
    })
}

fn apply_return_budget_slice(
    tx: &Connection,
    req: BudgetSliceReturnRequest,
) -> Result<CommandOutput, ControlError> {
    let mut lease = load_budget_slice(tx, &req.slice_id)?
        .ok_or_else(|| ControlError::NotFound(format!("budget slice '{}'", req.slice_id.0)))?;
    if lease.namespace != req.namespace {
        return Err(ControlError::Forbidden(format!(
            "budget slice '{}' belongs to namespace '{}', not '{}'",
            lease.slice_id.0, lease.namespace.0, req.namespace.0
        )));
    }
    if !lease.active {
        if lease.spent_micro_usd != req.final_spent_micro_usd {
            return Err(ControlError::Conflict(format!(
                "budget slice '{}' already closed with final_spent={} != {}",
                lease.slice_id.0, lease.spent_micro_usd, req.final_spent_micro_usd
            )));
        }
        // The lease total includes credits already released against external bills. A retry
        // acknowledges only the unused balance returned by the original close.
        let released_by_reconciliation: u64 = tx.query_row(
            "SELECT COALESCE(SUM(released_micro_usd), 0) FROM budget_unknown_spends
             WHERE slice_id=?1 AND status='RESOLVED'",
            [&lease.slice_id.0],
            |row| row.get(0),
        )?;
        return Ok(CommandOutput::BudgetSliceReturned {
            returned_micro_usd: lease
                .returned_micro_usd
                .saturating_sub(released_by_reconciliation),
            lease,
            is_replay: true,
        });
    }
    let (returning, leased_epoch): (bool, u64) = tx.query_row(
        "SELECT [returning], node_epoch FROM budget_slices WHERE slice_id=?1",
        [&lease.slice_id.0],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let pending: u64 = tx.query_row(
        "SELECT COUNT(*) FROM budget_unknown_spends WHERE slice_id=?1 AND status='PENDING'",
        [&lease.slice_id.0],
        |row| row.get(0),
    )?;
    if pending != 0 {
        return Err(ControlError::Conflict(format!(
            "budget slice '{}' has {pending} pending unknown spend(s) awaiting reconciliation",
            lease.slice_id.0
        )));
    }
    let loss = crate::recovery::node_loss(tx, &lease.node_id)?;
    let unused_return = slice_held(&lease);
    if let Some(loss) = loss {
        // A pre-migration loss receipt may lack a matching unknown-spend record.
        // Reapplying DeclareNodeDiskLost materializes the hold before admin reconciliation.
        if loss.node_epoch.0 < leased_epoch || unused_return != 0 {
            return Err(ControlError::Conflict(format!(
                "disk loss for slice '{}' awaits reconciliation",
                lease.slice_id.0
            )));
        }
    } else if !returning {
        return Err(ControlError::Conflict(format!(
            "budget slice '{}' must be marked returning before unused credit can be recycled",
            lease.slice_id.0
        )));
    }
    if req.final_spent_micro_usd != lease.spent_micro_usd {
        return Err(ControlError::Conflict(format!(
            "budget slice '{}' must finish reconciling spent delta before returning unused credit (reconciled={}, final={})",
            lease.slice_id.0, lease.spent_micro_usd, req.final_spent_micro_usd
        )));
    }

    lease.returned_micro_usd = lease.returned_micro_usd.saturating_add(unused_return);
    lease.active = false;

    tx.execute(
        "UPDATE budget_pools
         SET held_micro_usd = held_micro_usd - ?1 WHERE pool_id = ?2",
        params![unused_return, lease.pool_id.0],
    )?;
    if let Some(ref cid) = lease.capsule_id {
        tx.execute(
            "UPDATE capsule_budgets
             SET held_micro_usd = held_micro_usd - ?1 WHERE capsule_id = ?2",
            params![unused_return, cid.0],
        )?;
    }
    tx.execute(
        "UPDATE budget_slices
         SET spent_micro_usd = ?1, returned_micro_usd = ?2, active = 0
         WHERE slice_id = ?3",
        params![
            lease.spent_micro_usd as i64,
            lease.returned_micro_usd as i64,
            lease.slice_id.0
        ],
    )?;

    Ok(CommandOutput::BudgetSliceReturned {
        returned_micro_usd: unused_return,
        lease,
        is_replay: false,
    })
}

fn apply_register_node(
    tx: &Connection,
    node_id: NodeId,
    instance_id: String,
    now_ms: i64,
) -> Result<CommandOutput, ControlError> {
    crate::recovery::require_live_storage(tx, &node_id)?;
    let previous = tx
        .query_row(
            "SELECT epoch,instance_id FROM nodes WHERE node_id=?",
            [&node_id.0],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()?;
    if let Some((_, old_id)) = &previous
        && old_id.starts_with("disk_v1_")
        && old_id != &instance_id
    {
        return Err(ControlError::Conflict(format!(
            "Node {node_id} execution disk identity changed; restore its original disk or use a new NodeId"
        )));
    }
    let next_epoch = previous.map_or(0, |(epoch, _)| epoch).saturating_add(1);
    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO nodes (node_id, instance_id, epoch, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(node_id) DO UPDATE SET
               instance_id = excluded.instance_id,
               epoch = excluded.epoch,
               updated_at_ms = excluded.updated_at_ms",
        )?;
        stmt.execute(params![node_id.0, instance_id, next_epoch, now_ms])?;
    }
    crate::recovery::require_branch_confirmation(tx, &node_id)?;
    Ok(CommandOutput::NodeRegistered {
        node_id,
        epoch: Epoch(next_epoch as u64),
    })
}

pub(crate) fn validate_pool_spec(spec: &BudgetPoolSpec) -> Result<(), ControlError> {
    if spec.pool_id.0.trim().is_empty() || matches!(spec.pool_id.0.as_str(), "." | "..") {
        return Err(ControlError::BadRequest("invalid poolId".into()));
    }
    if i64::try_from(spec.max_cost_micro_usd).is_err() {
        return Err(ControlError::BadRequest(
            "maxCostMicroUsd exceeds i64::MAX".into(),
        ));
    }

    Ok(())
}

pub(crate) fn validate_pool_batch(pools: &[BudgetPoolSpec]) -> Result<(), ControlError> {
    if !(1..=1024).contains(&pools.len()) {
        return Err(ControlError::BadRequest("expected 1 to 1024 pools".into()));
    }
    let mut seen = HashSet::with_capacity(pools.len());
    for spec in pools {
        validate_pool_spec(spec)?;
        if !seen.insert(&spec.pool_id) {
            return Err(ControlError::BadRequest("duplicate poolId".into()));
        }
    }
    Ok(())
}

pub(crate) fn verify_pool_spec(
    state: &BudgetPoolState,
    spec: &BudgetPoolSpec,
) -> Result<(), ControlError> {
    if state.namespace != spec.namespace {
        return Err(ControlError::Forbidden(
            "Budget Pool belongs to another Namespace".into(),
        ));
    }
    if state.max_cost_micro_usd != spec.max_cost_micro_usd
        || state.pricing_version != spec.pricing_version
    {
        return Err(ControlError::Conflict(
            "poolId already bound to different creation parameters".into(),
        ));
    }
    Ok(())
}

fn apply_create_budget_pools(
    tx: &Connection,
    pools: Vec<BudgetPoolSpec>,
) -> Result<CommandOutput, ControlError> {
    validate_pool_batch(&pools)?;
    let mut insert = tx.prepare_cached(
        "INSERT INTO budget_pools
         (pool_id, namespace, max_cost_micro_usd, spent_micro_usd, held_micro_usd, pricing_version)
         VALUES (?1, ?2, ?3, 0, 0, ?4) ON CONFLICT(pool_id) DO NOTHING",
    )?;
    let mut states = Vec::with_capacity(pools.len());
    for spec in pools {
        let inserted = insert.execute(params![
            spec.pool_id.0,
            spec.namespace.0,
            spec.max_cost_micro_usd,
            spec.pricing_version,
        ])?;
        if inserted == 0 {
            let state = load_budget_pool(tx, &spec.pool_id)?.ok_or_else(|| {
                ControlError::SqliteMsg("budget pool insert skipped without existing row".into())
            })?;
            verify_pool_spec(&state, &spec)?;
            states.push(state);
        } else {
            states.push(BudgetPoolState {
                pool_id: spec.pool_id,
                namespace: spec.namespace,
                max_cost_micro_usd: spec.max_cost_micro_usd,
                pricing_version: spec.pricing_version,
                spent_micro_usd: 0,
                held_micro_usd: 0,
            });
        }
    }
    Ok(CommandOutput::BudgetPoolsCreated { pools: states })
}

pub(crate) fn apply_create_budget_pool(
    tx: &Connection,
    spec: karyon_schema::BudgetPoolSpec,
) -> Result<CommandOutput, ControlError> {
    tx.execute(
        "INSERT OR IGNORE INTO budget_pools
         (pool_id, namespace, max_cost_micro_usd, spent_micro_usd, held_micro_usd, pricing_version)
         VALUES (?1, ?2, ?3, 0, 0, ?4)",
        params![
            spec.pool_id.0,
            spec.namespace.0,
            spec.max_cost_micro_usd as i64,
            spec.pricing_version
        ],
    )?;
    let owner: String = tx.query_row(
        "SELECT namespace FROM budget_pools WHERE pool_id=?1",
        [&spec.pool_id.0],
        |row| row.get(0),
    )?;
    if owner != spec.namespace.0 {
        return Err(ControlError::Forbidden(
            "Budget Pool belongs to another Namespace".into(),
        ));
    }
    Ok(CommandOutput::BudgetPoolCreated {
        pool_id: spec.pool_id,
    })
}

fn apply_set_capsule_budget_limit(
    tx: &Connection,
    capsule_id: CapsuleId,
    max_cost_micro_usd: Option<u64>,
) -> Result<CommandOutput, ControlError> {
    let max_i64 = max_cost_micro_usd.map(|v| v as i64);
    tx.execute(
        "INSERT INTO capsule_budgets (capsule_id, max_cost_micro_usd, spent_micro_usd, held_micro_usd)
         VALUES (?1, ?2, 0, 0)
         ON CONFLICT(capsule_id) DO UPDATE SET
            max_cost_micro_usd = excluded.max_cost_micro_usd",
        params![capsule_id.0, max_i64],
    )?;
    Ok(CommandOutput::CapsuleBudgetLimitSet {
        capsule_id,
        max_cost_micro_usd,
    })
}

fn apply_reserve_budget(
    tx: &Connection,
    req: BudgetReservationRequest,
    now_ms: i64,
) -> Result<CommandOutput, ControlError> {
    // 1. Idempotency check by `(Namespace, operation_id)` FIRST (ADR-0009)!
    if let Some(existing) = load_budget_reservation(tx, &req.namespace, &req.operation_id)? {
        if existing.pool_id != req.pool_id
            || existing.capsule_id != req.capsule_id
            || existing.pricing_version != req.pricing_version
            || existing.reserved_micro_usd != req.conservative_max_micro_usd
        {
            return Err(ControlError::Conflict(format!(
                "budget operation '{}:{}' already bound to different reservation parameters",
                req.namespace.0, req.operation_id.0
            )));
        }
        return Ok(CommandOutput::BudgetReserved {
            reservation: existing,
            is_replay: true,
        });
    }

    if load_unknown_spend(tx, &req.namespace, &req.operation_id)?.is_some() {
        return Err(ControlError::Conflict(
            "operation already bound to an unknown spend".into(),
        ));
    }

    // 2. Verify Capsule membership, active lifecycle, and Epoch authority
    let cap = load_capsule(tx, &req.capsule_id)?
        .ok_or_else(|| ControlError::NotFound(format!("capsule '{}'", req.capsule_id.0)))?;
    if cap.namespace != req.namespace {
        return Err(ControlError::Forbidden(format!(
            "capsule '{}' belongs to namespace '{}', not '{}'",
            cap.capsule_id.0, cap.namespace.0, req.namespace.0
        )));
    }
    if cap.budget_pool_id != req.pool_id {
        return Err(ControlError::Forbidden(format!(
            "capsule '{}' belongs to budget pool '{}', not '{}'",
            cap.capsule_id.0, cap.budget_pool_id.0, req.pool_id.0
        )));
    }
    if matches!(
        cap.lifecycle,
        CapsuleLifecycle::Released | CapsuleLifecycle::Releasing | CapsuleLifecycle::Faulted
    ) {
        return Err(ControlError::StaleReceipt(format!(
            "capsule '{}' is in lifecycle {:?} and cannot reserve budget",
            cap.capsule_id.0, cap.lifecycle
        )));
    }
    if cap.epoch != req.epoch {
        return Err(ControlError::StaleReceipt(format!(
            "stale capsule epoch for budget reserve: expected {}, got {}",
            cap.epoch, req.epoch
        )));
    }

    // 3. Load shared BudgetPool and verify aggregate allowance
    let pool_row: Option<(String, i64, i64, i64)> = tx
        .query_row(
            "SELECT namespace, max_cost_micro_usd, spent_micro_usd, held_micro_usd
             FROM budget_pools WHERE pool_id = ?1",
            params![req.pool_id.0],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let (pool_ns, pool_max_i, pool_spent_i, pool_held_i) = pool_row
        .ok_or_else(|| ControlError::NotFound(format!("budget pool '{}'", req.pool_id.0)))?;
    if pool_ns != req.namespace.0 {
        return Err(ControlError::Forbidden(format!(
            "budget pool '{}' belongs to namespace '{pool_ns}', not '{}'",
            req.pool_id.0, req.namespace.0
        )));
    }
    let pool_max = pool_max_i.max(0) as u64;
    let pool_spent = pool_spent_i.max(0) as u64;
    let pool_held = pool_held_i.max(0) as u64;
    let pool_after = pool_spent
        .saturating_add(pool_held)
        .saturating_add(req.conservative_max_micro_usd);
    if pool_after > pool_max {
        return Err(ControlError::BudgetExceeded(format!(
            "shared budget pool '{}' exceeded: spent={} held={} reserve={} > max={}",
            req.pool_id.0, pool_spent, pool_held, req.conservative_max_micro_usd, pool_max
        )));
    }

    // 4. Load per-Capsule budget row and verify individual Capsule cap (ADR-0009)
    let cap_row: Option<(Option<i64>, i64, i64)> = tx
        .query_row(
            "SELECT max_cost_micro_usd, spent_micro_usd, held_micro_usd
             FROM capsule_budgets WHERE capsule_id = ?1",
            params![req.capsule_id.0],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let (cap_max_opt, cap_spent, cap_held) = match cap_row {
        Some((m, s, h)) => (m.map(|v| v.max(0) as u64), s.max(0) as u64, h.max(0) as u64),
        None => (None, 0, 0),
    };
    if let Some(cap_max) = cap_max_opt {
        let cap_after = cap_spent
            .saturating_add(cap_held)
            .saturating_add(req.conservative_max_micro_usd);
        if cap_after > cap_max {
            return Err(ControlError::BudgetExceeded(format!(
                "capsule '{}' limit exceeded: spent={} held={} reserve={} > cap_max={}",
                req.capsule_id.0, cap_spent, cap_held, req.conservative_max_micro_usd, cap_max
            )));
        }
    }

    // 5. Atomically debit held credit on pool + capsule and persist reservation row
    tx.execute(
        "UPDATE budget_pools SET held_micro_usd = ?1 WHERE pool_id = ?2",
        params![
            pool_held.saturating_add(req.conservative_max_micro_usd) as i64,
            req.pool_id.0
        ],
    )?;
    tx.execute(
        "INSERT INTO capsule_budgets (capsule_id, max_cost_micro_usd, spent_micro_usd, held_micro_usd)
         VALUES (?1, NULL, 0, ?2)
         ON CONFLICT(capsule_id) DO UPDATE SET
            held_micro_usd = capsule_budgets.held_micro_usd + excluded.held_micro_usd",
        params![req.capsule_id.0, req.conservative_max_micro_usd as i64],
    )?;
    tx.execute(
        "INSERT INTO budget_reservations (
            namespace, operation_id, pool_id, capsule_id, epoch, pricing_version,
            reserved_micro_usd, actual_micro_usd, status, created_at_ms, settled_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, 'RESERVED', ?8, NULL)",
        params![
            req.namespace.0,
            req.operation_id.0,
            req.pool_id.0,
            req.capsule_id.0,
            req.epoch.0 as i64,
            req.pricing_version,
            req.conservative_max_micro_usd as i64,
            now_ms,
        ],
    )?;

    let reservation = load_budget_reservation(tx, &req.namespace, &req.operation_id)?
        .ok_or_else(|| ControlError::NotFound(req.operation_id.0.clone()))?;
    Ok(CommandOutput::BudgetReserved {
        reservation,
        is_replay: false,
    })
}

fn apply_settle_budget(
    tx: &Connection,
    req: BudgetSettlementRequest,
    now_ms: i64,
) -> Result<CommandOutput, ControlError> {
    let existing =
        load_budget_reservation(tx, &req.namespace, &req.operation_id)?.ok_or_else(|| {
            ControlError::NotFound(format!(
                "budget reservation '{}:{}'",
                req.namespace.0, req.operation_id.0
            ))
        })?;
    if existing.pool_id != req.pool_id || existing.capsule_id != req.capsule_id {
        return Err(ControlError::Conflict(format!(
            "budget settlement '{}:{}' does not match reserved pool/capsule",
            req.namespace.0, req.operation_id.0
        )));
    }
    if existing.status == BudgetReservationStatus::Settled {
        if existing.actual_micro_usd == Some(req.actual_micro_usd) {
            return Ok(CommandOutput::BudgetSettled {
                reservation: existing,
                is_replay: true,
            });
        }
        return Err(ControlError::Conflict(format!(
            "budget settlement '{}:{}' already settled with actual {:?}, cannot re-settle with {}",
            req.namespace.0, req.operation_id.0, existing.actual_micro_usd, req.actual_micro_usd
        )));
    }

    if load_unknown_spend(tx, &req.namespace, &req.operation_id)?.is_some() {
        return Err(ControlError::Conflict(
            "unknown spend awaits admin reconciliation".into(),
        ));
    }
    tx.execute(
        "UPDATE budget_reservations
         SET status = 'SETTLED', actual_micro_usd = ?1, settled_at_ms = ?2
         WHERE namespace = ?3 AND operation_id = ?4",
        params![
            req.actual_micro_usd as i64,
            now_ms,
            req.namespace.0,
            req.operation_id.0,
        ],
    )?;
    tx.execute(
        "UPDATE budget_pools
         SET held_micro_usd = MAX(0, held_micro_usd - ?1),
             spent_micro_usd = spent_micro_usd + ?2
         WHERE pool_id = ?3",
        params![
            existing.reserved_micro_usd as i64,
            req.actual_micro_usd as i64,
            req.pool_id.0,
        ],
    )?;
    tx.execute(
        "INSERT INTO capsule_budgets (capsule_id, max_cost_micro_usd, spent_micro_usd, held_micro_usd)
         VALUES (?1, NULL, ?2, 0)
         ON CONFLICT(capsule_id) DO UPDATE SET
            held_micro_usd = MAX(0, capsule_budgets.held_micro_usd - ?3),
            spent_micro_usd = capsule_budgets.spent_micro_usd + ?2",
        params![
            req.capsule_id.0,
            req.actual_micro_usd as i64,
            existing.reserved_micro_usd as i64,
        ],
    )?;

    let settled = load_budget_reservation(tx, &req.namespace, &req.operation_id)?
        .ok_or_else(|| ControlError::NotFound(req.operation_id.0.clone()))?;
    Ok(CommandOutput::BudgetSettled {
        reservation: settled,
        is_replay: false,
    })
}

fn load_budget_reservation(
    conn: &Connection,
    namespace: &Namespace,
    operation_id: &OperationId,
) -> Result<Option<BudgetReservationRecord>, ControlError> {
    let row = conn
        .query_row(
            "SELECT namespace, operation_id, pool_id, capsule_id, epoch, pricing_version,
                    reserved_micro_usd, actual_micro_usd, status, created_at_ms, settled_at_ms
             FROM budget_reservations
             WHERE namespace = ?1 AND operation_id = ?2",
            params![namespace.0, operation_id.0],
            |r| {
                let status_s: String = r.get(8)?;
                let status = if status_s == "SETTLED" {
                    BudgetReservationStatus::Settled
                } else {
                    BudgetReservationStatus::Reserved
                };
                Ok(BudgetReservationRecord {
                    namespace: Namespace::new(r.get::<_, String>(0)?),
                    operation_id: OperationId::new(r.get::<_, String>(1)?),
                    pool_id: BudgetPoolId::new(r.get::<_, String>(2)?),
                    capsule_id: CapsuleId::new(r.get::<_, String>(3)?),
                    epoch: Epoch(r.get::<_, i64>(4)?.max(0) as u64),
                    pricing_version: r.get(5)?,
                    reserved_micro_usd: r.get::<_, i64>(6)?.max(0) as u64,
                    actual_micro_usd: r.get::<_, Option<i64>>(7)?.map(|v| v.max(0) as u64),
                    status,
                    created_at_ms: r.get(9)?,
                    settled_at_ms: r.get(10)?,
                })
            },
        )
        .optional()?;
    Ok(row)
}

fn prune_idempotency_history(
    tx: &Connection,
    cutoff_ms: i64,
    now_ms: i64,
    summary: &mut ArchivePruneSummary,
) -> Result<(), ControlError> {
    // Some jobs still use their seed acquire to identify their parent during recovery.
    tx.execute(
        "INSERT OR IGNORE INTO acquire_idempotency_tombstones
             (namespace, request_id, params_digest, capsule_id, terminal_lifecycle,
              node_id, budget_pool_id, epoch, archived_at_ms)
         SELECT a.namespace, a.request_id, a.params_digest, a.capsule_id,
                COALESCE(c.lifecycle, 'Released'), COALESCE(c.node_id, ''),
                COALESCE(c.budget_pool_id, ''), COALESCE(c.epoch, 0), ?2
         FROM acquire_requests a LEFT JOIN capsules c USING(capsule_id)
         WHERE a.created_at_ms <= ?1 AND (c.lifecycle IS NULL OR c.lifecycle IN ('Released','Faulted'))
           AND NOT EXISTS (SELECT 1 FROM budget_reservations
                           WHERE capsule_id=a.capsule_id AND status!='SETTLED')
           AND NOT EXISTS (SELECT 1 FROM budget_slices WHERE capsule_id=a.capsule_id AND active=1)
           AND NOT EXISTS (SELECT 1 FROM budget_unknown_spends WHERE capsule_id=a.capsule_id AND status='PENDING')
           AND NOT EXISTS (SELECT 1 FROM capsule_budgets WHERE capsule_id=a.capsule_id AND held_micro_usd>0)
           AND NOT EXISTS (SELECT 1 FROM pending_workspace_recovery WHERE capsule_id=a.capsule_id)
           AND NOT EXISTS (SELECT 1 FROM service_binding_records WHERE capsule_id=a.capsule_id AND active=1)
           AND NOT EXISTS (SELECT 1 FROM job_runs j WHERE substr(a.request_id, -5)=':seed'
                           AND j.id=substr(a.request_id, 1, length(a.request_id)-5)
                           AND j.namespace=a.namespace AND j.terminal=0)
         ORDER BY a.namespace, a.request_id",
        params![cutoff_ms, now_ms],
    )?;
    summary.pruned_acquire_requests = tx.execute(
        "DELETE FROM acquire_requests AS a WHERE a.created_at_ms <= ?1 AND EXISTS (
             SELECT 1 FROM acquire_idempotency_tombstones t
             WHERE t.namespace=a.namespace AND t.request_id=a.request_id)",
        [cutoff_ms],
    )? as u64;
    summary.skipped_acquires_active_or_unsettled = tx.query_row(
        "SELECT COUNT(*) FROM acquire_requests WHERE created_at_ms <= ?1",
        [cutoff_ms],
        |r| r.get(0),
    )?;

    // An aborted head can still own the maintenance slot until its parent reports recovery.
    tx.execute(
        "INSERT OR IGNORE INTO fork_idempotency_tombstones
             (namespace, request_id, params_digest, parent_id, child_id, node_id,
              budget_pool_id, status, decision_seq, ready, archived_at_ms)
         SELECT f.namespace, f.request_id, f.params_digest, f.parent_id, f.child_id, f.node_id,
                f.budget_pool_id, f.status, f.decision_seq, f.ready, ?2
         FROM fork_operations f WHERE f.updated_at_ms <= ?1
           AND (f.status='ABORTED' OR (f.status='COMMITTED' AND f.ready!=0))
           AND NOT EXISTS (SELECT 1 FROM capsules WHERE capsule_id=f.parent_id
                           AND active_fork_key=f.namespace||':'||f.request_id)
           AND (f.child_id='' OR (
                NOT EXISTS (SELECT 1 FROM budget_reservations WHERE capsule_id=f.child_id AND status!='SETTLED')
            AND NOT EXISTS (SELECT 1 FROM budget_slices WHERE capsule_id=f.child_id AND active=1)
            AND NOT EXISTS (SELECT 1 FROM budget_unknown_spends WHERE capsule_id=f.child_id AND status='PENDING')
            AND NOT EXISTS (SELECT 1 FROM capsule_budgets WHERE capsule_id=f.child_id AND held_micro_usd>0)))
         ORDER BY f.namespace, f.request_id",
        params![cutoff_ms, now_ms],
    )?;
    tx.execute(
        "INSERT INTO fork_queue_watermarks(parent_id, max_queue_pos)
         SELECT f.parent_id, MAX(f.queue_pos) FROM fork_operations f
         JOIN fork_idempotency_tombstones t USING(namespace,request_id)
         WHERE f.updated_at_ms <= ?1 AND f.parent_id!='' GROUP BY f.parent_id ORDER BY f.parent_id
         ON CONFLICT(parent_id) DO UPDATE SET max_queue_pos=MAX(max_queue_pos, excluded.max_queue_pos)",
        [cutoff_ms],
    )?;
    summary.compacted_fork_operations = tx.execute(
        "DELETE FROM fork_operations AS f WHERE f.updated_at_ms <= ?1 AND EXISTS (
             SELECT 1 FROM fork_idempotency_tombstones t
             WHERE t.namespace=f.namespace AND t.request_id=f.request_id)",
        [cutoff_ms],
    )? as u64;
    summary.skipped_forks_active_or_unsettled = tx.query_row(
        "SELECT COUNT(*) FROM fork_operations WHERE updated_at_ms <= ?1",
        [cutoff_ms],
        |r| r.get(0),
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_begin_acquire_capsule(
    tx: &Connection,
    idempotency_key: Option<String>,
    params_digest: Option<String>,
    capsule_id: CapsuleId,
    namespace: Namespace,
    node_id: NodeId,
    budget_pool_id: BudgetPoolId,
    epoch: Epoch,
    now_ms: i64,
    existing_job: bool,
) -> Result<CommandOutput, ControlError> {
    if let Some(req_id) = &idempotency_key {
        let digest = params_digest.as_deref().unwrap_or("");
        let existing: Option<(String, String)> = tx
            .query_row(
                "SELECT params_digest, capsule_id FROM acquire_requests
                 WHERE namespace = ?1 AND request_id = ?2
                 UNION ALL
                 SELECT params_digest, capsule_id FROM acquire_idempotency_tombstones
                 WHERE namespace = ?1 AND request_id = ?2 LIMIT 1",
                params![namespace.0, req_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((stored_digest, existing_cid)) = existing {
            if stored_digest != digest {
                return Err(ControlError::Conflict(format!(
                    "acquire Idempotency-Key '{}:{}' bound to different parameters",
                    namespace.0, req_id
                )));
            }
            let existing_id = CapsuleId::new(existing_cid);
            let record = match load_capsule(tx, &existing_id)? {
                Some(record) => record,
                None => tx
                    .query_row(
                        "SELECT terminal_lifecycle, node_id, budget_pool_id, epoch, archived_at_ms
                     FROM acquire_idempotency_tombstones WHERE namespace=?1 AND request_id=?2",
                        params![namespace.0, req_id],
                        |r| {
                            Ok(CapsuleRecord {
                                capsule_id: existing_id,
                                namespace: namespace.clone(),
                                node_id: NodeId::new(r.get::<_, String>(1)?),
                                parent_id: None,
                                branch_label: None,
                                family_baseline_id: String::new(),
                                generation: 0,
                                current_generation_id: String::new(),
                                epoch: Epoch(r.get(3)?),
                                budget_pool_id: BudgetPoolId::new(r.get::<_, String>(2)?),
                                lifecycle: str_to_lifecycle(&r.get::<_, String>(0)?),
                                created_at_ms: r.get(4)?,
                                updated_at_ms: r.get(4)?,
                            })
                        },
                    )
                    .optional()?
                    .ok_or_else(|| ControlError::NotFound(req_id.clone()))?,
            };
            return Ok(CommandOutput::AcquireStarted {
                record,
                is_replay: true,
            });
        }
        tx.execute(
            "INSERT INTO acquire_requests (namespace, request_id, params_digest, capsule_id, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![namespace.0, req_id, digest, capsule_id.0, now_ms],
        )?;
    }

    crate::recovery::require_live_storage(tx, &node_id)?;
    if !existing_job && crate::maintenance::cordoned(tx, &node_id)? {
        return Err(ControlError::NodeUnavailable(format!(
            "Node {node_id} is cordoned"
        )));
    }
    let lc = lifecycle_to_str(CapsuleLifecycle::Acquiring);
    tx.execute(
        "INSERT INTO capsules (
            capsule_id, namespace, node_id, parent_id, family_baseline_id, generation,
            current_generation_id, ancestor_generations_json, epoch, budget_pool_id,
            lifecycle, active_fork_key, created_at_ms, updated_at_ms
         ) VALUES (?1, ?2, ?3, NULL, '', 0, '', '[]', ?4, ?5, ?6, NULL, ?7, ?7)",
        params![
            capsule_id.0,
            namespace.0,
            node_id.0,
            epoch.0 as i64,
            budget_pool_id.0,
            lc,
            now_ms,
        ],
    )?;
    let record = load_capsule(tx, &capsule_id)?
        .ok_or_else(|| ControlError::NotFound(capsule_id.0.clone()))?;
    Ok(CommandOutput::AcquireStarted {
        record,
        is_replay: false,
    })
}

fn apply_complete_acquire_capsule(
    tx: &Connection,
    capsule_id: CapsuleId,
    family_baseline_id: String,
    initial_generation_id: String,
    now_ms: i64,
) -> Result<CommandOutput, ControlError> {
    let cap = load_capsule(tx, &capsule_id)?
        .ok_or_else(|| ControlError::NotFound(capsule_id.0.clone()))?;
    if cap.lifecycle == CapsuleLifecycle::Ready {
        return Ok(CommandOutput::CapsuleRegistered { record: cap });
    }
    if cap.lifecycle != CapsuleLifecycle::Acquiring {
        return Err(ControlError::InvalidState(format!(
            "cannot complete acquire for capsule '{}' in lifecycle {:?}",
            capsule_id.0, cap.lifecycle
        )));
    }
    ensure_gen_open(tx, &family_baseline_id)?;
    ensure_gen_open(tx, &initial_generation_id)?;
    tx.execute(
        "UPDATE capsules
         SET family_baseline_id = ?1,
             current_generation_id = ?2,
             lifecycle = ?3,
             updated_at_ms = ?4
         WHERE capsule_id = ?5",
        params![
            family_baseline_id,
            initial_generation_id,
            lifecycle_to_str(CapsuleLifecycle::Ready),
            now_ms,
            capsule_id.0,
        ],
    )?;
    let record = load_capsule(tx, &capsule_id)?
        .ok_or_else(|| ControlError::NotFound(capsule_id.0.clone()))?;
    Ok(CommandOutput::CapsuleRegistered { record })
}

fn apply_fail_acquire_capsule(
    tx: &Connection,
    capsule_id: CapsuleId,
    _reason: String,
    now_ms: i64,
) -> Result<CommandOutput, ControlError> {
    tx.execute(
        "UPDATE capsules SET lifecycle = ?1, updated_at_ms = ?2
         WHERE capsule_id = ?3 AND lifecycle = ?4",
        params![
            lifecycle_to_str(CapsuleLifecycle::Released),
            now_ms,
            capsule_id.0,
            lifecycle_to_str(CapsuleLifecycle::Acquiring),
        ],
    )?;
    tx.execute(
        "DELETE FROM acquire_requests WHERE capsule_id = ?1",
        params![capsule_id.0],
    )?;
    Ok(CommandOutput::AcquireFailed { capsule_id })
}

#[allow(clippy::too_many_arguments)]
fn apply_register_capsule(
    tx: &Connection,
    capsule_id: CapsuleId,
    namespace: Namespace,
    node_id: NodeId,
    budget_pool_id: BudgetPoolId,
    family_baseline_id: String,
    initial_generation_id: String,
    epoch: Epoch,
    now_ms: i64,
) -> Result<CommandOutput, ControlError> {
    crate::recovery::require_live_storage(tx, &node_id)?;
    ensure_gen_open(tx, &family_baseline_id)?;
    ensure_gen_open(tx, &initial_generation_id)?;
    let lc = lifecycle_to_str(CapsuleLifecycle::Ready);
    tx.execute(
        "INSERT INTO capsules (
            capsule_id, namespace, node_id, parent_id, family_baseline_id, generation,
            current_generation_id, ancestor_generations_json, epoch, budget_pool_id,
            lifecycle, active_fork_key, created_at_ms, updated_at_ms
         ) VALUES (?1, ?2, ?3, NULL, ?4, 0, ?5, '[]', ?6, ?7, ?8, NULL, ?9, ?9)",
        params![
            capsule_id.0,
            namespace.0,
            node_id.0,
            family_baseline_id,
            initial_generation_id,
            epoch.0 as i64,
            budget_pool_id.0,
            lc,
            now_ms,
        ],
    )?;
    let record = load_capsule(tx, &capsule_id)?
        .ok_or_else(|| ControlError::NotFound(capsule_id.0.clone()))?;
    Ok(CommandOutput::CapsuleRegistered { record })
}

#[allow(clippy::too_many_arguments)]
fn apply_enqueue_fork(
    tx: &Connection,
    seq: u64,
    fork_key: ForkKey,
    parent_id: CapsuleId,
    params_digest: String,
    preallocated_child_id: CapsuleId,
    timeout_ms: u64,
    branch_label: Option<String>,
    now_ms: i64,
) -> Result<CommandOutput, ControlError> {
    // 1. Check compound idempotency key `(Namespace, request_id)` FIRST!
    let existing: Option<(String, String, u64, String)> = tx
        .query_row(
            "SELECT params_digest, node_id, queue_pos, status FROM fork_operations
             WHERE namespace = ?1 AND request_id = ?2
             UNION ALL
             SELECT params_digest, node_id, 0, status FROM fork_idempotency_tombstones
             WHERE namespace = ?1 AND request_id = ?2 LIMIT 1",
            params![fork_key.namespace.0, fork_key.request_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? as u64, r.get(3)?)),
        )
        .optional()?;

    if let Some((stored_digest, node_id, queue_pos, status)) = existing {
        // Cancellation tombstone written by a pre-emptive AbortFork before EnqueueFork arrived
        let preemptively_aborted = status == "ABORTED" && stored_digest.is_empty();
        if !preemptively_aborted && stored_digest != params_digest {
            return Err(ControlError::Conflict(format!(
                "fork key '{}' already bound to different canonical parameters",
                fork_key.canonical_key()
            )));
        }
        let outcome = load_fork_outcome(tx, &fork_key)?
            .ok_or_else(|| ControlError::NotFound(fork_key.canonical_key()))?;
        return Ok(CommandOutput::ForkEnqueued {
            outcome,
            node_id: NodeId::new(node_id),
            is_replay: true,
            queue_pos,
            promoted_head: None,
            outbox_intent_ids: Vec::new(),
        });
    }

    // 2. Verify parent exists in same Namespace and is NOT released!
    let parent = load_capsule(tx, &parent_id)?
        .ok_or_else(|| ControlError::NotFound(format!("parent capsule '{}'", parent_id.0)))?;
    if parent.namespace != fork_key.namespace {
        return Err(ControlError::Forbidden(format!(
            "parent '{}' belongs to namespace '{}', not '{}'",
            parent_id.0, parent.namespace.0, fork_key.namespace.0
        )));
    }
    if matches!(
        parent.lifecycle,
        CapsuleLifecycle::Released
            | CapsuleLifecycle::Releasing
            | CapsuleLifecycle::Faulted
            | CapsuleLifecycle::Acquiring
    ) {
        return Err(ControlError::InvalidState(format!(
            "parent '{}' is in lifecycle {:?} and cannot accept new Forks",
            parent_id.0, parent.lifecycle
        )));
    }

    crate::recovery::require_confirmed_workspace(tx, &parent_id)?;
    // 3. Assign durable FIFO queue position under this parent
    let max_pos: i64 = tx.query_row(
        "SELECT MAX(COALESCE((SELECT MAX(queue_pos) FROM fork_operations WHERE parent_id=?1), 0),
                    COALESCE((SELECT max_queue_pos FROM fork_queue_watermarks WHERE parent_id=?1), 0))",
        params![parent_id.0],
        |r| r.get(0),
    )?;
    let queue_pos = max_pos
        .checked_add(1)
        .ok_or_else(|| ControlError::InvalidState("fork queue position exhausted".into()))?
        as u64;

    tx.execute(
        "INSERT INTO fork_operations (
            namespace, request_id, parent_id, child_id, node_id, budget_pool_id,
            params_digest, queue_pos, timeout_ms, parent_generation, parent_epoch,
            child_epoch, status, decision_seq, ready, error_reason, receipt_json,
            timings_json, created_at_ms, updated_at_ms, branch_label
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, NULL, NULL, 'QUEUED', ?10, 0, NULL, NULL, NULL, ?11, ?11, ?12)",
        params![
            fork_key.namespace.0,
            fork_key.request_id,
            parent_id.0,
            preallocated_child_id.0,
            parent.node_id.0,
            parent.budget_pool_id.0,
            params_digest,
            queue_pos as i64,
            timeout_ms as i64,
            seq as i64,
            now_ms,
            branch_label,
        ],
    )?;

    // Record outbox enqueue notice immediately (even if a predecessor Fork is active!)
    let notice = serde_json::json!({
        "forkKey": fork_key, "parentId": parent_id, "queuePos": queue_pos,
    });
    let (notice_id, _) = insert_outbox_intent(
        tx,
        seq,
        0,
        "EnqueueForkNotice",
        &parent.node_id,
        &notice.to_string(),
        now_ms,
    )?;
    let mut outbox_intent_ids = vec![notice_id];

    // 4. If parent currently has no active head Fork, immediately promote head to PREPARED!
    let promoted = try_promote_next_head(tx, &parent_id, seq, now_ms)?;
    let promoted_head = match promoted {
        Some((head, exec_intent_id)) => {
            outbox_intent_ids.push(exec_intent_id);
            Some(head)
        }
        None => None,
    };
    let outcome = load_fork_outcome(tx, &fork_key)?
        .ok_or_else(|| ControlError::NotFound(fork_key.canonical_key()))?;

    Ok(CommandOutput::ForkEnqueued {
        outcome,
        node_id: parent.node_id,
        is_replay: false,
        queue_pos,
        promoted_head,
        outbox_intent_ids,
    })
}

fn try_promote_next_head(
    tx: &Connection,
    parent_id: &CapsuleId,
    seq: u64,
    now_ms: i64,
) -> Result<Option<(PreparedHeadDispatch, i64)>, ControlError> {
    let active_head: Option<String> = tx
        .query_row(
            "SELECT active_fork_key FROM capsules WHERE capsule_id = ?1",
            params![parent_id.0],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    if active_head.is_some() {
        return Ok(None);
    }

    let Some(parent) = load_capsule(tx, parent_id)? else {
        return Ok(None);
    };
    if matches!(
        parent.lifecycle,
        CapsuleLifecycle::Released
            | CapsuleLifecycle::Releasing
            | CapsuleLifecycle::Faulted
            | CapsuleLifecycle::Acquiring
    ) {
        return Ok(None);
    }

    // Pick lowest queue_pos in QUEUED state for this parent
    let next_row: Option<(String, String, String, i64)> = tx
        .query_row(
            "SELECT namespace, request_id, child_id, timeout_ms
             FROM fork_operations
             WHERE parent_id = ?1 AND status = 'QUEUED'
             ORDER BY queue_pos ASC
             LIMIT 1",
            params![parent_id.0],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((ns, req_id, child_id, timeout_ms)) = next_row else {
        return Ok(None);
    };

    // Ensure parent's current generation & baseline are NOT closed for GC!
    ensure_gen_open(tx, &parent.current_generation_id)?;
    ensure_gen_open(tx, &parent.family_baseline_id)?;

    // Authoritative child epoch derived from the hosting node's current epoch (never hardcoded!)
    let node_epoch: i64 = tx
        .query_row(
            "SELECT epoch FROM nodes WHERE node_id = ?1",
            params![parent.node_id.0],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(parent.epoch.0 as i64);
    let fk = ForkKey::new(Namespace::new(ns), req_id);
    let child_epoch = Epoch(node_epoch.max(1) as u64);
    tx.execute(
        "UPDATE fork_operations
         SET status = 'PREPARED',
             parent_generation = ?1,
             parent_epoch = ?2,
             child_epoch = ?3,
             decision_seq = ?4,
             updated_at_ms = ?5
         WHERE namespace = ?6 AND request_id = ?7",
        params![
            parent.generation as i64,
            parent.epoch.0 as i64,
            child_epoch.0 as i64,
            seq as i64,
            now_ms,
            fk.namespace.0,
            fk.request_id,
        ],
    )?;
    tx.execute(
        "UPDATE capsules
         SET lifecycle = ?1, active_fork_key = ?2, updated_at_ms = ?3
         WHERE capsule_id = ?4",
        params![
            lifecycle_to_str(CapsuleLifecycle::Forking),
            fk.canonical_key(),
            now_ms,
            parent_id.0,
        ],
    )?;

    let payload = serde_json::json!({
        "forkKey": fk, "parentId": parent.capsule_id, "childId": child_id,
    });
    let (exec_intent_id, _) = insert_outbox_intent(
        tx,
        seq,
        1,
        "ExecuteFork",
        &parent.node_id,
        &payload.to_string(),
        now_ms,
    )?;

    Ok(Some((
        PreparedHeadDispatch {
            fork_key: fk,
            parent_id: parent.capsule_id,
            child_id: CapsuleId::new(child_id),
            node_id: parent.node_id,
            parent_generation: parent.generation,
            parent_epoch: parent.epoch,
            child_epoch,
            budget_pool_id: parent.budget_pool_id,
            timeout_ms: timeout_ms.max(100) as u64,
        },
        exec_intent_id,
    )))
}

fn apply_commit_fork(
    tx: &Connection,
    seq: u64,
    fork_key: ForkKey,
    receipt: ForkStorageReceipt,
    now_ms: i64,
) -> Result<CommandOutput, ControlError> {
    if receipt.fork_key != fork_key {
        return Err(ControlError::Conflict(format!(
            "receipt fork_key '{}' does not match commit key '{}'",
            receipt.fork_key.canonical_key(),
            fork_key.canonical_key()
        )));
    }

    struct PreparedForkRow {
        parent_id: String,
        child_id: String,
        node_id: String,
        pool_id: String,
        prep_gen: Option<i64>,
        prep_epoch: Option<i64>,
        child_epoch: Option<i64>,
        status: String,
        branch_label: Option<String>,
    }

    let row: Option<PreparedForkRow> = tx
        .query_row(
            "SELECT parent_id, child_id, node_id, budget_pool_id,
                    parent_generation, parent_epoch, child_epoch, status, branch_label
             FROM fork_operations WHERE namespace = ?1 AND request_id = ?2
             UNION ALL
             SELECT parent_id, child_id, node_id, budget_pool_id, NULL, NULL, NULL, status, NULL
             FROM fork_idempotency_tombstones WHERE namespace = ?1 AND request_id = ?2 LIMIT 1",
            params![fork_key.namespace.0, fork_key.request_id],
            |r| {
                Ok(PreparedForkRow {
                    parent_id: r.get(0)?,
                    child_id: r.get(1)?,
                    node_id: r.get(2)?,
                    pool_id: r.get(3)?,
                    prep_gen: r.get(4)?,
                    prep_epoch: r.get(5)?,
                    child_epoch: r.get(6)?,
                    status: r.get(7)?,
                    branch_label: r.get(8)?,
                })
            },
        )
        .optional()?;

    let PreparedForkRow {
        parent_id: parent_id_s,
        child_id: child_id_s,
        node_id: node_id_s,
        pool_id: pool_id_s,
        prep_gen,
        prep_epoch,
        child_epoch,
        status,
        branch_label,
    } = row.ok_or_else(|| ControlError::NotFound(fork_key.canonical_key()))?;

    complete_fork_intents(tx, &fork_key, false)?;
    // Terminal decision immutability (ADR-0013)
    if status == "COMMITTED" {
        let outcome = load_fork_outcome(tx, &fork_key)?
            .ok_or_else(|| ControlError::NotFound(fork_key.canonical_key()))?;
        let child_rec = load_capsule(tx, &CapsuleId::new(child_id_s))?;
        return Ok(CommandOutput::ForkCommitted {
            outcome,
            child_record: child_rec,
            node_id: NodeId::new(node_id_s),
            outbox_intent_id: None,
        });
    }
    if status == "ABORTED" {
        return Err(ControlError::InvalidState(format!(
            "fork '{}' already ABORTED (e.g. parent Release won race); cannot COMMIT",
            fork_key.canonical_key()
        )));
    }
    if status != "PREPARED" {
        return Err(ControlError::InvalidState(format!(
            "fork '{}' is in state '{status}', expected PREPARED",
            fork_key.canonical_key()
        )));
    }

    // Strictly verify storage receipt against the exact PREPARED identity bundle!
    let expected_gen = prep_gen.unwrap_or(-1) as u64;
    let expected_epoch = Epoch(prep_epoch.unwrap_or(-1).max(0) as u64);
    let expected_digest = ForkStorageReceipt::compute_digest(
        &receipt.fork_key,
        &receipt.parent_id,
        &receipt.child_id,
        receipt.parent_generation,
        receipt.parent_epoch,
        &receipt.sealed_generation_id,
        &receipt.parent_next_generation_id,
        &receipt.child_generation_id,
        &receipt.checkpoint,
    );
    if receipt.parent_id.0 != parent_id_s
        || receipt.child_id.0 != child_id_s
        || receipt.node_id.0 != node_id_s
        || receipt.parent_generation != expected_gen
        || receipt.parent_epoch != expected_epoch
        || receipt.receipt_digest != expected_digest
    {
        return Err(ControlError::StaleReceipt(format!(
            "receipt mismatch for fork '{}'",
            fork_key.canonical_key()
        )));
    }

    let parent_id = CapsuleId::new(parent_id_s);
    let child_id = CapsuleId::new(child_id_s);
    let node_id = NodeId::new(node_id_s);
    let parent =
        load_capsule(tx, &parent_id)?.ok_or_else(|| ControlError::NotFound(parent_id.0.clone()))?;
    if matches!(
        parent.lifecycle,
        CapsuleLifecycle::Released | CapsuleLifecycle::Releasing
    ) {
        return Err(ControlError::InvalidState(format!(
            "parent '{}' released before commit",
            parent_id.0
        )));
    }

    // Load parent's ancestor generations and add sealed generation
    let parent_anc_json: String = tx.query_row(
        "SELECT ancestor_generations_json FROM capsules WHERE capsule_id = ?1",
        params![parent_id.0],
        |r| r.get(0),
    )?;
    let mut ancestors: Vec<String> = serde_json::from_str(&parent_anc_json)?;
    if !ancestors.contains(&receipt.sealed_generation_id) {
        ancestors.push(receipt.sealed_generation_id.clone());
    }
    let ancestors_json = serde_json::to_string(&ancestors)?;

    // Register all new generation refs and verify none are GC-closed
    ensure_gen_open(tx, &receipt.sealed_generation_id)?;
    ensure_gen_open(tx, &receipt.family_baseline_id)?;
    ensure_gen_open(tx, &receipt.parent_next_generation_id)?;
    ensure_gen_open(tx, &receipt.child_generation_id)?;

    // 1. Insert child Capsule sharing original Budget Pool, with ZERO inherited restricted grants!
    tx.execute(
        "INSERT INTO capsules (
            capsule_id, namespace, node_id, parent_id, family_baseline_id, generation,
            current_generation_id, ancestor_generations_json, epoch, budget_pool_id,
            lifecycle, active_fork_key, created_at_ms, updated_at_ms, branch_label
         ) VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?7, ?8, ?9, ?10, NULL, ?11, ?11, ?12)",
        params![
            child_id.0,
            fork_key.namespace.0,
            node_id.0,
            parent_id.0,
            receipt.family_baseline_id,
            receipt.child_generation_id,
            ancestors_json,
            child_epoch.unwrap_or(1),
            pool_id_s,
            lifecycle_to_str(CapsuleLifecycle::Recovering),
            now_ms,
            branch_label,
        ],
    )?;

    // 2. Advance parent's generation & current_generation_id (keep active_fork_key until READY!)
    tx.execute(
        "UPDATE capsules
         SET generation = generation + 1,
             current_generation_id = ?1,
             ancestor_generations_json = ?2,
             updated_at_ms = ?3
         WHERE capsule_id = ?4",
        params![
            receipt.parent_next_generation_id,
            ancestors_json,
            now_ms,
            parent_id.0,
        ],
    )?;

    // 3. Mark Fork operation durably COMMITTED
    let receipt_json = serde_json::to_string(&receipt)?;
    tx.execute(
        "UPDATE fork_operations
         SET status = 'COMMITTED',
             decision_seq = ?1,
             receipt_json = ?2,
             updated_at_ms = ?3
         WHERE namespace = ?4 AND request_id = ?5",
        params![
            seq as i64,
            receipt_json,
            now_ms,
            fork_key.namespace.0,
            fork_key.request_id,
        ],
    )?;

    // 4. Persist activation intent in outbox in the exact same SQLite transaction
    let payload = serde_json::json!({
        "forkKey": fork_key, "childId": child_id, "decisionSeq": seq,
    });
    let (outbox_intent_id, _) = insert_outbox_intent(
        tx,
        seq,
        0,
        "ActivateFork",
        &node_id,
        &payload.to_string(),
        now_ms,
    )?;

    let outcome = load_fork_outcome(tx, &fork_key)?
        .ok_or_else(|| ControlError::NotFound(fork_key.canonical_key()))?;
    let child_record = load_capsule(tx, &child_id)?;

    Ok(CommandOutput::ForkCommitted {
        outcome,
        child_record,
        node_id,
        outbox_intent_id: Some(outbox_intent_id),
    })
}

fn apply_abort_fork(
    tx: &Connection,
    seq: u64,
    fork_key: ForkKey,
    parent_epoch: Epoch,
    reason: String,
    parent_recovered: bool,
    now_ms: i64,
) -> Result<CommandOutput, ControlError> {
    let row: Option<(String, Option<i64>, String)> = tx
        .query_row(
            "SELECT parent_id, parent_epoch, status FROM fork_operations
             WHERE namespace = ?1 AND request_id = ?2",
            params![fork_key.namespace.0, fork_key.request_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;

    let Some((parent_id_s, prep_epoch, status)) = row else {
        if let Some(outcome) = load_fork_outcome(tx, &fork_key)? {
            return Ok(CommandOutput::ForkAborted {
                outcome,
                next_head: None,
                next_head_outbox_id: None,
            });
        }
        // Persist an authoritative ABORTED cancellation tombstone for unseen keys so any late
        // EnqueueFork / CommitFork for `(Namespace, request_id)` is permanently blocked!
        tx.execute(
            "INSERT INTO fork_operations (
                namespace, request_id, parent_id, child_id, node_id, budget_pool_id,
                params_digest, queue_pos, timeout_ms, parent_generation, parent_epoch,
                child_epoch, status, decision_seq, ready, error_reason, receipt_json,
                timings_json, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, '', '', '', '', '', 0, 0, NULL, ?3, NULL, 'ABORTED', ?4, 0, ?5, NULL, NULL, ?6, ?6)",
            params![
                fork_key.namespace.0,
                fork_key.request_id,
                parent_epoch.0 as i64,
                seq as i64,
                reason,
                now_ms,
            ],
        )?;
        let outcome = load_fork_outcome(tx, &fork_key)?
            .ok_or_else(|| ControlError::NotFound(fork_key.canonical_key()))?;
        return Ok(CommandOutput::ForkAborted {
            outcome,
            next_head: None,
            next_head_outbox_id: None,
        });
    };

    // COMMITTED is terminal and can NEVER be reversed to ABORTED!
    if status == "COMMITTED" {
        let outcome = load_fork_outcome(tx, &fork_key)?
            .ok_or_else(|| ControlError::NotFound(fork_key.canonical_key()))?;
        return Ok(CommandOutput::ForkAborted {
            outcome,
            next_head: None,
            next_head_outbox_id: None,
        });
    }
    complete_fork_intents(tx, &fork_key, true)?;
    if let Some(pe) = prep_epoch
        && pe as u64 != parent_epoch.0
    {
        return Err(ControlError::StaleReceipt(format!(
            "abort epoch mismatch: expected {pe}, got {}",
            parent_epoch.0
        )));
    }

    let parent_id = CapsuleId::new(parent_id_s);
    if status != "ABORTED" {
        tx.execute(
            "UPDATE fork_operations
             SET status = 'ABORTED', decision_seq = ?1, error_reason = ?2, updated_at_ms = ?3
             WHERE namespace = ?4 AND request_id = ?5",
            params![
                seq as i64,
                reason,
                now_ms,
                fork_key.namespace.0,
                fork_key.request_id,
            ],
        )?;
    }

    // ADR-0013 搂6.2: Only release parent's maintenance slot if parent has been safely recovered
    // (or is already Released). Never reopen a Released parent!
    let mut next_head = None;
    let mut next_head_outbox_id = None;
    if let Some(parent) = load_capsule(tx, &parent_id)? {
        let matches_head: Option<String> = tx
            .query_row(
                "SELECT active_fork_key FROM capsules WHERE capsule_id = ?1",
                params![parent_id.0],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        if matches_head.as_deref() == Some(fork_key.canonical_key().as_str()) {
            if parent.lifecycle == CapsuleLifecycle::Released {
                tx.execute(
                    "UPDATE capsules SET active_fork_key = NULL, updated_at_ms = ?1 WHERE capsule_id = ?2",
                    params![now_ms, parent_id.0],
                )?;
            } else if parent_recovered {
                tx.execute(
                    "UPDATE capsules SET lifecycle = ?1, active_fork_key = NULL, updated_at_ms = ?2 WHERE capsule_id = ?3",
                    params![
                        lifecycle_to_str(CapsuleLifecycle::Ready),
                        now_ms,
                        parent_id.0,
                    ],
                )?;
                if let Some((head, oid)) = try_promote_next_head(tx, &parent_id, seq, now_ms)? {
                    next_head = Some(head);
                    next_head_outbox_id = Some(oid);
                }
            } else {
                tx.execute(
                    "UPDATE capsules SET lifecycle = ?1, updated_at_ms = ?2 WHERE capsule_id = ?3",
                    params![
                        lifecycle_to_str(CapsuleLifecycle::Faulted),
                        now_ms,
                        parent_id.0,
                    ],
                )?;
            }
        }
    }

    let outcome = load_fork_outcome(tx, &fork_key)?
        .ok_or_else(|| ControlError::NotFound(fork_key.canonical_key()))?;
    Ok(CommandOutput::ForkAborted {
        outcome,
        next_head,
        next_head_outbox_id,
    })
}

fn apply_mark_fork_ready(
    tx: &Connection,
    seq: u64,
    fork_key: ForkKey,
    parent_id: CapsuleId,
    child_id: CapsuleId,
    parent_epoch: Epoch,
    timings_us: ForkStageTimingsUs,
    now_ms: i64,
) -> Result<CommandOutput, ControlError> {
    let row: Option<(String, Option<i64>, bool)> = tx
        .query_row(
            "SELECT status, parent_epoch, ready FROM fork_operations
             WHERE namespace = ?1 AND request_id = ?2 AND parent_id = ?3 AND child_id = ?4",
            params![
                fork_key.namespace.0,
                fork_key.request_id,
                parent_id.0,
                child_id.0
            ],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((status, prep_epoch, already_ready)) = row else {
        let outcome = load_fork_outcome(tx, &fork_key)?
            .filter(|o| o.parent_id == parent_id && o.child_id == child_id)
            .ok_or_else(|| ControlError::NotFound(fork_key.canonical_key()))?;
        if outcome.status != ForkDecisionStatus::Committed || !outcome.ready {
            return Err(ControlError::InvalidState(format!(
                "cannot mark archived fork '{}' READY",
                fork_key.canonical_key()
            )));
        }
        return Ok(CommandOutput::ForkMarkedReady {
            outcome,
            next_head: None,
            next_head_outbox_id: None,
        });
    };
    let parent =
        load_capsule(tx, &parent_id)?.ok_or_else(|| ControlError::NotFound(parent_id.0.clone()))?;
    crate::recovery::require_live_storage(tx, &parent.node_id)?;
    if status != "COMMITTED" {
        return Err(ControlError::InvalidState(format!(
            "cannot mark READY for non-COMMITTED fork '{}' (status={status})",
            fork_key.canonical_key()
        )));
    }
    if prep_epoch.map(|v| v as u64) != Some(parent_epoch.0) {
        return Err(ControlError::StaleReceipt(format!(
            "stale epoch on MarkForkReady for '{}'",
            fork_key.canonical_key()
        )));
    }

    complete_fork_intents(tx, &fork_key, true)?;
    if already_ready {
        let outcome = load_fork_outcome(tx, &fork_key)?
            .ok_or_else(|| ControlError::NotFound(fork_key.canonical_key()))?;
        return Ok(CommandOutput::ForkMarkedReady {
            outcome,
            next_head: None,
            next_head_outbox_id: None,
        });
    }
    let timings_json = serde_json::to_string(&timings_us)?;
    tx.execute(
        "UPDATE fork_operations
         SET ready = 1, timings_json = ?1, updated_at_ms = ?2
         WHERE namespace = ?3 AND request_id = ?4",
        params![
            timings_json,
            now_ms,
            fork_key.namespace.0,
            fork_key.request_id
        ],
    )?;

    // Open child ONLY if child has not been Released!
    tx.execute(
        "UPDATE capsules
         SET lifecycle = ?1, updated_at_ms = ?2
         WHERE capsule_id = ?3 AND lifecycle != ?4",
        params![
            lifecycle_to_str(CapsuleLifecycle::Ready),
            now_ms,
            child_id.0,
            lifecycle_to_str(CapsuleLifecycle::Released),
        ],
    )?;

    // Open parent & release its fork head slot ONLY if parent has not been Released!
    tx.execute(
        "UPDATE capsules
         SET lifecycle = CASE WHEN lifecycle = ?1 THEN lifecycle ELSE ?2 END,
             active_fork_key = CASE WHEN active_fork_key = ?3 THEN NULL ELSE active_fork_key END,
             updated_at_ms = ?4
         WHERE capsule_id = ?5",
        params![
            lifecycle_to_str(CapsuleLifecycle::Released),
            lifecycle_to_str(CapsuleLifecycle::Ready),
            fork_key.canonical_key(),
            now_ms,
            parent_id.0,
        ],
    )?;

    let (next_head, next_head_outbox_id) = match try_promote_next_head(tx, &parent_id, seq, now_ms)?
    {
        Some((h, oid)) => (Some(h), Some(oid)),
        None => (None, None),
    };
    let outcome = load_fork_outcome(tx, &fork_key)?
        .ok_or_else(|| ControlError::NotFound(fork_key.canonical_key()))?;
    Ok(CommandOutput::ForkMarkedReady {
        outcome,
        next_head,
        next_head_outbox_id,
    })
}

#[allow(clippy::too_many_arguments)]
fn apply_mark_fork_activation_failed(
    tx: &Connection,
    seq: u64,
    fork_key: ForkKey,
    parent_id: CapsuleId,
    child_id: CapsuleId,
    parent_epoch: Epoch,
    reason: String,
    now_ms: i64,
) -> Result<CommandOutput, ControlError> {
    let parent =
        load_capsule(tx, &parent_id)?.ok_or_else(|| ControlError::NotFound(parent_id.0.clone()))?;
    crate::recovery::require_live_storage(tx, &parent.node_id)?;
    let row: Option<(String, Option<i64>)> = tx
        .query_row(
            "SELECT status, parent_epoch FROM fork_operations
             WHERE namespace = ?1 AND request_id = ?2 AND parent_id = ?3 AND child_id = ?4 AND ready = 0",
            params![fork_key.namespace.0, fork_key.request_id, parent_id.0, child_id.0],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((status, prep_epoch)) = row else {
        return Err(ControlError::NotFound(fork_key.canonical_key()));
    };
    if status != "COMMITTED" {
        return Err(ControlError::InvalidState(format!(
            "cannot mark activation failed for non-COMMITTED fork '{}' (status={status})",
            fork_key.canonical_key()
        )));
    }
    if prep_epoch.map(|v| v as u64) != Some(parent_epoch.0) {
        return Err(ControlError::StaleReceipt(format!(
            "stale epoch on MarkForkActivationFailed for '{}'",
            fork_key.canonical_key()
        )));
    }

    complete_fork_intents(tx, &fork_key, true)?;
    // Preserve terminal COMMITTED immutability while recording the activation fault reason and
    // moving the child Capsule to Faulted (never silently hanging callers!).
    tx.execute(
        "UPDATE fork_operations
         SET error_reason = ?1, updated_at_ms = ?2
         WHERE namespace = ?3 AND request_id = ?4",
        params![reason, now_ms, fork_key.namespace.0, fork_key.request_id],
    )?;
    tx.execute(
        "UPDATE capsules
         SET lifecycle = ?1, updated_at_ms = ?2
         WHERE capsule_id = ?3 AND lifecycle != ?4",
        params![
            lifecycle_to_str(CapsuleLifecycle::Faulted),
            now_ms,
            child_id.0,
            lifecycle_to_str(CapsuleLifecycle::Released),
        ],
    )?;
    tx.execute(
        "UPDATE capsules
         SET lifecycle = CASE WHEN lifecycle = ?1 THEN lifecycle ELSE ?2 END,
             active_fork_key = CASE WHEN active_fork_key = ?3 THEN NULL ELSE active_fork_key END,
             updated_at_ms = ?4
         WHERE capsule_id = ?5",
        params![
            lifecycle_to_str(CapsuleLifecycle::Released),
            lifecycle_to_str(CapsuleLifecycle::Ready),
            fork_key.canonical_key(),
            now_ms,
            parent_id.0,
        ],
    )?;

    let (next_head, next_head_outbox_id) = match try_promote_next_head(tx, &parent_id, seq, now_ms)?
    {
        Some((h, oid)) => (Some(h), Some(oid)),
        None => (None, None),
    };
    let outcome = load_fork_outcome(tx, &fork_key)?
        .ok_or_else(|| ControlError::NotFound(fork_key.canonical_key()))?;
    Ok(CommandOutput::ForkActivationMarkedFailed {
        outcome,
        next_head,
        next_head_outbox_id,
    })
}

pub(crate) fn apply_release_capsule(
    tx: &Connection,
    seq: u64,
    capsule_id: CapsuleId,
    namespace: Namespace,
    now_ms: i64,
) -> Result<CommandOutput, ControlError> {
    let cap = load_capsule(tx, &capsule_id)?
        .ok_or_else(|| ControlError::NotFound(capsule_id.0.clone()))?;
    if cap.namespace != namespace {
        return Err(ControlError::Forbidden(format!(
            "capsule '{}' is not in namespace '{}'",
            capsule_id.0, namespace.0
        )));
    }

    // Mark Released and revoke all restricted Capability Grants for this Capsule
    tx.execute(
        "UPDATE capsules
         SET lifecycle = ?1, active_fork_key = NULL, updated_at_ms = ?2
         WHERE capsule_id = ?3",
        params![
            lifecycle_to_str(CapsuleLifecycle::Released),
            now_ms,
            capsule_id.0,
        ],
    )?;
    tx.execute(
        "UPDATE capability_grants SET revoked = 1 WHERE capsule_id = ?1",
        params![capsule_id.0],
    )?;

    // SQLite does not guarantee the order of RETURNING rows. Sort the IDs
    // before assigning global event sequences so all replicas agree.
    let mut cancelled = tx
        .prepare(
            "UPDATE parked_approvals SET status = 'CANCELLED',
                request_json = json_set(request_json, '$.status', 'CANCELLED'), updated_at_ms = ?2
         WHERE capsule_id = ?1 AND status = 'PENDING' RETURNING approval_id",
        )?
        .query_map(params![capsule_id.0, now_ms], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    cancelled.sort_unstable();
    for id in cancelled {
        append_approval_event(tx, &id, "approvalCancelled", serde_json::json!({}), now_ms)?;
    }

    // Abort any uncommitted (QUEUED or PREPARED) Fork operations for this released parent;
    // already-COMMITTED children remain preserved and independent!
    let mut stmt = tx.prepare(
        "SELECT namespace, request_id FROM fork_operations
         WHERE parent_id = ?1 AND status IN ('QUEUED', 'PREPARED')",
    )?;
    let pending: Vec<ForkKey> = stmt
        .query_map(params![capsule_id.0], |r| {
            Ok(ForkKey::new(
                Namespace::new(r.get::<_, String>(0)?),
                r.get::<_, String>(1)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);

    for fk in &pending {
        complete_fork_intents(tx, fk, true)?;
        tx.execute(
            "UPDATE fork_operations
             SET status = 'ABORTED',
                 decision_seq = ?1,
                 error_reason = 'parent released before commit',
                 updated_at_ms = ?2
             WHERE namespace = ?3 AND request_id = ?4",
            params![seq as i64, now_ms, fk.namespace.0, fk.request_id],
        )?;
    }

    Ok(CommandOutput::CapsuleReleased {
        capsule_id,
        aborted_forks: pending,
    })
}

fn append_approval_event(
    tx: &Connection,
    approval_id: &str,
    kind: &str,
    detail: serde_json::Value,
    now_ms: i64,
) -> Result<(), ControlError> {
    tx.prepare_cached(
        "INSERT INTO approval_events (seq, namespace, approval_id, capsule_id, capability_id,
             kind, status, detail_json, timestamp_ms)
         SELECT (SELECT COALESCE(MAX(seq), 0) + 1 FROM approval_events),
                namespace, approval_id, capsule_id, capability_id, ?2, status, ?3, ?4
         FROM parked_approvals WHERE approval_id = ?1",
    )?
    .execute(params![
        approval_id,
        kind,
        serde_json::to_string(&detail)?,
        now_ms
    ])?;
    Ok(())
}

fn approval_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ParkedJobApproval> {
    let json: String = row.get(0)?;
    let request = serde_json::from_str(&json).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(err))
    })?;
    Ok(ParkedJobApproval {
        request,
        job_id: row.get(1)?,
        epoch: Epoch(row.get(2)?),
    })
}

fn load_approval(
    db: &Connection,
    approval_id: &str,
    namespace: &Namespace,
) -> Result<ParkedJobApproval, ControlError> {
    let approval = db
        .query_row(
            "SELECT request_json, job_id, epoch FROM parked_approvals WHERE approval_id = ?1",
            [approval_id],
            approval_row,
        )
        .optional()?
        .ok_or_else(|| ControlError::NotFound(format!("approval '{approval_id}'")))?;
    if approval.request.namespace != *namespace {
        return Err(ControlError::Forbidden(format!(
            "approval '{approval_id}' does not belong to namespace '{}'",
            namespace.0
        )));
    }
    Ok(approval)
}

fn approval_capsule(
    db: &Connection,
    capsule_id: &CapsuleId,
    namespace: &Namespace,
) -> Result<CapsuleRecord, ControlError> {
    let cap = load_capsule(db, capsule_id)?
        .ok_or_else(|| ControlError::NotFound(capsule_id.0.clone()))?;
    if cap.namespace != *namespace {
        return Err(ControlError::Forbidden(format!(
            "capsule '{}' does not belong to namespace '{}'",
            capsule_id.0, namespace.0
        )));
    }
    if cap.lifecycle == CapsuleLifecycle::Released {
        return Err(ControlError::Conflict(format!(
            "capsule '{}' already released",
            capsule_id.0
        )));
    }
    Ok(cap)
}

fn apply_park_approval(
    tx: &Connection,
    approval_id: String,
    capsule_id: CapsuleId,
    namespace: Namespace,
    capability_id: String,
    scope: GrantScope,
    job_id: Option<String>,
    now_ms: i64,
) -> Result<CommandOutput, ControlError> {
    let cap = approval_capsule(tx, &capsule_id, &namespace)?;
    if let Some(id) = &job_id {
        let owner: String = tx
            .query_row(
                "SELECT namespace FROM job_runs WHERE id = ?1",
                [id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| ControlError::NotFound(format!("job '{id}'")))?;
        if owner != namespace.0 {
            return Err(ControlError::Forbidden(format!(
                "job '{id}' does not belong to namespace '{}'",
                namespace.0
            )));
        }
        crate::job_store::apply(
            tx,
            crate::job_store::JobMutation::Event {
                job_id: id.clone(),
                event: "approvalRequested".into(),
                detail: serde_json::json!({ "approvalId": approval_id }),
            },
            now_ms,
        )?;
    }
    let request = ApprovalRequest {
        approval_id,
        capsule_id,
        namespace,
        capability_id,
        scope,
        status: ApprovalStatus::Pending,
        created_at_ms: now_ms,
    };
    let inserted = tx.execute(
        "INSERT INTO parked_approvals (approval_id, capsule_id, namespace, epoch, capability_id,
             job_id, status, request_json, created_at_ms, updated_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'PENDING', ?7, ?8, ?8)
         ON CONFLICT(approval_id) DO NOTHING",
        params![
            request.approval_id,
            request.capsule_id.0,
            request.namespace.0,
            cap.epoch.0,
            request.capability_id,
            job_id,
            serde_json::to_string(&request)?,
            now_ms
        ],
    )?;
    if inserted == 0 {
        return Err(ControlError::Conflict(format!(
            "approval '{}' already exists",
            request.approval_id
        )));
    }
    append_approval_event(
        tx,
        &request.approval_id,
        "approvalParked",
        serde_json::json!({ "jobId": job_id }),
        now_ms,
    )?;
    Ok(CommandOutput::ApprovalParked {
        approval: Box::new(ParkedJobApproval {
            request,
            job_id,
            epoch: cap.epoch,
        }),
    })
}

fn decide_approval(
    tx: &Connection,
    approval_id: &str,
    namespace: &Namespace,
    status: ApprovalStatus,
    now_ms: i64,
) -> Result<ParkedJobApproval, ControlError> {
    let mut approval = load_approval(tx, approval_id, namespace)?;
    approval.request.status = status;
    let updated = tx.execute(
        "UPDATE parked_approvals SET status = json_extract(?1, '$.status'), request_json = ?1, updated_at_ms = ?2
         WHERE approval_id = ?3 AND status = 'PENDING'",
        params![serde_json::to_string(&approval.request)?, now_ms, approval_id],
    )?;
    if updated == 0 {
        return Err(ControlError::Conflict(format!(
            "approval '{approval_id}' is no longer pending"
        )));
    }
    Ok(approval)
}

fn apply_approve_approval(
    tx: &Connection,
    seq: u64,
    approval_id: &str,
    namespace: &Namespace,
    grant_id: String,
    scope_override: Option<GrantScope>,
    expires_at_ms: Option<i64>,
    now_ms: i64,
) -> Result<CommandOutput, ControlError> {
    let approval = decide_approval(tx, approval_id, namespace, ApprovalStatus::Approved, now_ms)?;
    let req = &approval.request;
    let cap = approval_capsule(tx, &req.capsule_id, namespace)?;
    let grant = CapabilityGrant {
        grant_id,
        capsule_id: req.capsule_id.clone(),
        namespace: namespace.clone(),
        capability_id: req.capability_id.clone(),
        scope: scope_override.unwrap_or_else(|| req.scope.clone()),
        epoch: cap.epoch,
        created_at_ms: now_ms,
        expires_at_ms,
        revoked: false,
    };
    let (node_id, outbox_intent_id, outbox_operation_id) =
        apply_issue_grant(tx, seq, &grant, now_ms)?;
    append_approval_event(
        tx,
        approval_id,
        "approvalApproved",
        serde_json::json!({ "grantId": grant.grant_id }),
        now_ms,
    )?;
    Ok(CommandOutput::ApprovalApproved {
        approval: Box::new(approval),
        grant: Box::new(grant),
        node_id,
        outbox_intent_id,
        outbox_operation_id,
    })
}

fn apply_issue_grant(
    tx: &Connection,
    seq: u64,
    grant: &CapabilityGrant,
    now_ms: i64,
) -> Result<(NodeId, i64, String), ControlError> {
    let cap = load_capsule(tx, &grant.capsule_id)?
        .ok_or_else(|| ControlError::NotFound(grant.capsule_id.0.clone()))?;
    if cap.namespace != grant.namespace {
        return Err(ControlError::Forbidden(format!(
            "grant namespace '{}' does not match capsule '{}' namespace '{}'",
            grant.namespace.0, cap.capsule_id.0, cap.namespace.0
        )));
    }
    if cap.lifecycle == CapsuleLifecycle::Released {
        return Err(ControlError::InvalidState(format!(
            "cannot issue grant to released capsule '{}'",
            grant.capsule_id.0
        )));
    }
    let grant_json = serde_json::to_string(grant)?;
    // A client may update its own active grant. A reused id must never transfer ownership
    // or reactivate a revoked grant when an old issue request arrives late.
    let changed = tx.execute(
        "INSERT INTO capability_grants (grant_id, capsule_id, namespace, capability_id, grant_json, revoked)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(grant_id) DO UPDATE SET capability_id = excluded.capability_id,
             grant_json = excluded.grant_json, revoked = excluded.revoked
         WHERE capability_grants.capsule_id = excluded.capsule_id
           AND capability_grants.namespace = excluded.namespace
           AND (capability_grants.revoked = 0 OR excluded.revoked = 1)",
        params![grant.grant_id, grant.capsule_id.0, grant.namespace.0, grant.capability_id,
                grant_json, grant.revoked],
    )?;
    if changed == 0 {
        return Err(ControlError::Conflict(format!(
            "grant '{}' already exists with another owner or was revoked",
            grant.grant_id
        )));
    }
    let (id, op) =
        insert_outbox_intent(tx, seq, 0, "SyncGrant", &cap.node_id, &grant_json, now_ms)?;
    append_audit_in_tx(
        tx,
        now_ms,
        karyon_schema::AuditRecordInput {
            namespace: grant.namespace.clone(),
            capsule_id: Some(grant.capsule_id.clone()),
            actor: "control".into(),
            kind: karyon_schema::AuditEventKind::GrantIssued,
            traceparent: None,
            subject_fingerprint: Some(grant.grant_id.clone()),
            detail: serde_json::json!({ "grantId": grant.grant_id, "capabilityId": grant.capability_id }),
        },
    )?;
    Ok((cap.node_id, id, op))
}

fn apply_revoke_grant(
    tx: &Connection,
    seq: u64,
    grant_id: String,
    namespace: Option<Namespace>,
    capsule_id: Option<CapsuleId>,
    now_ms: i64,
) -> Result<CommandOutput, ControlError> {
    if namespace.is_some() != capsule_id.is_some() {
        return Err(ControlError::BadRequest(
            "revokeGrant requires both namespace and capsule_id when scoped".into(),
        ));
    }
    let stored: Option<(String, String, bool)> = tx
        .query_row(
            "SELECT namespace, capsule_id, revoked FROM capability_grants WHERE grant_id = ?1",
            [&grant_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((stored_ns, stored_cid, _revoked)) = stored else {
        if namespace.is_some() {
            return Err(ControlError::NotFound(format!("grant '{grant_id}'")));
        }
        return Ok(CommandOutput::GrantRevoked {
            grant_id,
            node_id: None,
            outbox_intent_id: None,
            outbox_operation_id: None,
        });
    };
    let stored_cid = CapsuleId::new(stored_cid);
    let cap = load_capsule(tx, &stored_cid)?;
    if let (Some(ns), Some(cid)) = (&namespace, &capsule_id) {
        if stored_ns != ns.0 {
            return Err(ControlError::Forbidden(format!(
                "grant '{grant_id}' does not belong to namespace '{}'",
                ns.0
            )));
        }
        if &stored_cid != cid {
            return Err(ControlError::Forbidden(format!(
                "grant '{grant_id}' does not belong to capsule '{}'",
                cid.0
            )));
        }
        let owner = cap
            .as_ref()
            .ok_or_else(|| ControlError::NotFound(cid.0.clone()))?;
        if &owner.namespace != ns {
            return Err(ControlError::Forbidden(format!(
                "capsule '{}' does not belong to namespace '{}'",
                cid.0, ns.0
            )));
        }
        tx.execute(
            "UPDATE capability_grants SET revoked = 1 WHERE grant_id = ?1 AND capsule_id = ?2 AND namespace = ?3",
            params![grant_id, cid.0, ns.0],
        )?;
    } else {
        // Historical logs wrote only the grant id.
        tx.execute(
            "UPDATE capability_grants SET revoked = 1 WHERE grant_id = ?1",
            [&grant_id],
        )?;
    }
    let detail = serde_json::json!({ "grantId": grant_id });
    let node_id = cap.map(|cap| cap.node_id);
    let delivery = node_id
        .as_ref()
        .map(|node| {
            insert_outbox_intent(tx, seq, 0, "RevokeGrant", node, &detail.to_string(), now_ms)
        })
        .transpose()?;
    let (outbox_intent_id, outbox_operation_id) = delivery.unzip();
    append_audit_in_tx(
        tx,
        now_ms,
        karyon_schema::AuditRecordInput {
            namespace: Namespace::new(stored_ns),
            capsule_id: Some(stored_cid),
            actor: "control".into(),
            kind: karyon_schema::AuditEventKind::GrantRevoked,
            traceparent: None,
            subject_fingerprint: Some(grant_id.clone()),
            detail,
        },
    )?;
    Ok(CommandOutput::GrantRevoked {
        grant_id,
        node_id,
        outbox_intent_id,
        outbox_operation_id,
    })
}

fn insert_outbox_intent(
    tx: &Connection,
    seq: u64,
    ordinal: u32,
    kind: &str,
    node: &NodeId,
    payload_json: &str,
    now_ms: i64,
) -> Result<(i64, String), ControlError> {
    let operation_id = format!("outbox_{seq}_{ordinal}_{kind}");
    tx.execute(
        "INSERT INTO outbox_intents (operation_id, kind, target_node_id, payload_json, created_at_ms, delivered)
         VALUES (?1, ?2, ?3, ?4, ?5, 0)",
        params![operation_id, kind, node.0, payload_json, now_ms],
    )?;
    Ok((tx.last_insert_rowid(), operation_id))
}

fn complete_fork_intents(
    tx: &Connection,
    key: &ForkKey,
    include_activation: bool,
) -> Result<(), ControlError> {
    tx.execute(
        "UPDATE outbox_intents SET delivered = 1 WHERE delivered = 0
         AND kind IN ('EnqueueForkNotice', 'ExecuteFork', 'ActivateFork') AND (?3 OR kind != 'ActivateFork')
         AND json_extract(payload_json, '$.forkKey.namespace') = ?1
         AND json_extract(payload_json, '$.forkKey.requestId') = ?2",
        params![key.namespace.0, key.request_id, include_activation],
    )?;
    Ok(())
}

fn apply_authorize_gc(
    tx: &Connection,
    generation_id: String,
    node_id: NodeId,
    permit_id: String,
    now_ms: i64,
) -> Result<CommandOutput, ControlError> {
    // 1. Check live (non-Released) capsules referencing generation_id as current, baseline, or ancestor
    let mut stmt = tx.prepare(
        "SELECT capsule_id, family_baseline_id, current_generation_id, ancestor_generations_json
         FROM capsules WHERE lifecycle != ?1",
    )?;
    let live_caps = stmt.query_map(params![lifecycle_to_str(CapsuleLifecycle::Released)], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
        ))
    })?;
    for row in live_caps {
        let (cid, base_id, curr_id, anc_json) = row?;
        let ancs: Vec<String> = serde_json::from_str(&anc_json)?;
        if base_id == generation_id || curr_id == generation_id || ancs.contains(&generation_id) {
            return Err(ControlError::GcDenied(format!(
                "generation '{generation_id}' still referenced by live capsule '{cid}'"
            )));
        }
    }
    drop(stmt);

    // 2. Check unresolved (QUEUED / PREPARED / COMMITTED-not-READY) fork operations
    let mut fstmt = tx.prepare(
        "SELECT namespace, request_id, parent_id, receipt_json FROM fork_operations
         WHERE status IN ('QUEUED', 'PREPARED') OR (status = 'COMMITTED' AND ready = 0)",
    )?;
    let unresolved = fstmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, Option<String>>(3)?,
        ))
    })?;
    for row in unresolved {
        let (ns, req, parent_id, receipt_opt) = row?;
        if let Some(raw) = receipt_opt {
            let receipt: ForkStorageReceipt = serde_json::from_str(&raw)?;
            if receipt.sealed_generation_id == generation_id
                || receipt.parent_next_generation_id == generation_id
                || receipt.child_generation_id == generation_id
                || receipt.family_baseline_id == generation_id
            {
                return Err(ControlError::GcDenied(format!(
                    "generation '{generation_id}' pinned by unresolved fork '{ns}:{req}'"
                )));
            }
        }
        // Also check parent's current, baseline, AND ancestor generations for QUEUED/PREPARED forks
        let parent_row: Option<(String, String, String)> = tx
            .query_row(
                "SELECT current_generation_id, family_baseline_id, ancestor_generations_json
                 FROM capsules WHERE capsule_id = ?1",
                params![parent_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some((curr_id, base_id, anc_json)) = parent_row {
            let ancs: Vec<String> = serde_json::from_str(&anc_json)?;
            if curr_id == generation_id || base_id == generation_id || ancs.contains(&generation_id)
            {
                return Err(ControlError::GcDenied(format!(
                    "generation '{generation_id}' pinned by pending fork '{ns}:{req}'"
                )));
            }
        }
    }
    drop(fstmt);

    // 3. Atomically close generation to new references and persist GC permit
    let node_epoch: i64 = tx
        .query_row(
            "SELECT epoch FROM nodes WHERE node_id = ?1",
            params![node_id.0],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(1);

    tx.execute(
        "INSERT INTO generation_refs (generation_id, closed_for_new_refs, gc_permit_id, deletion_confirmed, confirmed_at_ms)
         VALUES (?1, 1, ?2, 0, NULL)
         ON CONFLICT(generation_id) DO UPDATE SET
           closed_for_new_refs = 1,
           gc_permit_id = COALESCE(generation_refs.gc_permit_id, excluded.gc_permit_id)",
        params![generation_id, permit_id],
    )?;

    let effective_permit_id: String = tx.query_row(
        "SELECT gc_permit_id FROM generation_refs WHERE generation_id = ?1",
        params![generation_id],
        |r| r.get(0),
    )?;

    Ok(CommandOutput::GcAuthorized {
        permit: GcPermit {
            permit_id: effective_permit_id,
            generation_id,
            node_id,
            control_epoch: Epoch(node_epoch.max(1) as u64),
            issued_at_ms: now_ms,
        },
    })
}

fn apply_confirm_gc_deletion(
    tx: &Connection,
    evidence: karyon_schema::GcCompletionEvidence,
) -> Result<CommandOutput, ControlError> {
    let existing_permit: Option<String> = tx
        .query_row(
            "SELECT gc_permit_id FROM generation_refs WHERE generation_id = ?1",
            params![evidence.generation_id],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    if existing_permit.as_deref() != Some(evidence.permit_id.as_str()) {
        return Err(ControlError::GcDenied(format!(
            "deletion evidence permit '{}' does not match authoritative permit '{existing_permit:?}'",
            evidence.permit_id
        )));
    }
    tx.execute(
        "UPDATE generation_refs SET deletion_confirmed = 1, confirmed_at_ms = ?1 WHERE generation_id = ?2",
        params![evidence.completed_at_ms, evidence.generation_id],
    )?;
    Ok(CommandOutput::GcDeletionConfirmed {
        generation_id: evidence.generation_id,
    })
}

fn ensure_gen_open(tx: &Connection, generation_id: &str) -> Result<(), ControlError> {
    let closed: Option<i64> = tx
        .query_row(
            "SELECT closed_for_new_refs FROM generation_refs WHERE generation_id = ?1",
            params![generation_id],
            |r| r.get(0),
        )
        .optional()?;
    if closed == Some(1) {
        return Err(ControlError::GcDenied(format!(
            "generation '{generation_id}' is closed for new references"
        )));
    }
    tx.execute(
        "INSERT OR IGNORE INTO generation_refs (generation_id, closed_for_new_refs, deletion_confirmed)
         VALUES (?1, 0, 0)",
        params![generation_id],
    )?;
    Ok(())
}

// The final idle decision is durable before its effective instant. A read can see a
// Released Capsule even while physical cleanup is waiting for the next Raft apply.
fn expired_service_cutoff(
    conn: &Connection,
    id: &CapsuleId,
    now: i64,
) -> Result<Option<i64>, ControlError> {
    Ok(conn
        .query_row(
            "SELECT idle_expires_at_ms FROM service_binding_records
         WHERE capsule_id=?1 AND active=1 AND idle_sealed=1 AND idle_expires_at_ms<=?2",
            params![id.0, now],
            |row| row.get(0),
        )
        .optional()?)
}

const CAPSULE_COLUMNS: &str = "capsule_id, namespace, node_id, parent_id, family_baseline_id,
    generation, current_generation_id, epoch, budget_pool_id, lifecycle, created_at_ms,
    updated_at_ms, branch_label";

fn read_capsule(r: &rusqlite::Row<'_>) -> rusqlite::Result<CapsuleRecord> {
    Ok(CapsuleRecord {
        capsule_id: CapsuleId(r.get(0)?),
        namespace: Namespace(r.get(1)?),
        node_id: NodeId(r.get(2)?),
        parent_id: r.get::<_, Option<String>>(3)?.map(CapsuleId),
        branch_label: r.get(12)?,
        family_baseline_id: r.get(4)?,
        generation: r.get::<_, i64>(5)?.max(0) as u64,
        current_generation_id: r.get(6)?,
        epoch: Epoch(r.get::<_, i64>(7)?.max(0) as u64),
        budget_pool_id: BudgetPoolId(r.get(8)?),
        lifecycle: str_to_lifecycle(&r.get::<_, String>(9)?),
        created_at_ms: r.get(10)?,
        updated_at_ms: r.get(11)?,
    })
}

// Only public reads apply clock-based visibility. State machine decisions use
// the persisted lifecycle from load_capsule.
fn visible_capsules_sql(predicate: &'static str) -> String {
    format!(
        "SELECT {CAPSULE_COLUMNS},
            (SELECT idle_expires_at_ms FROM service_binding_records
             WHERE capsule_id = capsules.capsule_id AND active=1 AND idle_sealed=1
               AND idle_expires_at_ms <= ?1)
         FROM capsules WHERE {predicate}"
    )
}

fn read_visible_capsule(r: &rusqlite::Row<'_>) -> rusqlite::Result<CapsuleRecord> {
    let mut record = read_capsule(r)?;
    if record.lifecycle != CapsuleLifecycle::Released
        && let Some(deadline) = r.get(13)?
    {
        record.lifecycle = CapsuleLifecycle::Released;
        record.updated_at_ms = deadline;
    }
    Ok(record)
}

pub(crate) fn visible_capsule(
    conn: &Connection,
    id: &CapsuleId,
    now: i64,
) -> Result<Option<CapsuleRecord>, ControlError> {
    Ok(conn
        .prepare_cached(&visible_capsules_sql("capsule_id = ?2"))?
        .query_row(params![now, id.0], read_visible_capsule)
        .optional()?)
}

fn load_capsule(
    conn: &Connection,
    capsule_id: &CapsuleId,
) -> Result<Option<CapsuleRecord>, ControlError> {
    Ok(conn
        .prepare_cached(&format!(
            "SELECT {CAPSULE_COLUMNS} FROM capsules WHERE capsule_id = ?1"
        ))?
        .query_row(params![capsule_id.0], read_capsule)
        .optional()?)
}

fn load_fork_outcome(
    conn: &Connection,
    fork_key: &ForkKey,
) -> Result<Option<ForkOutcome>, ControlError> {
    struct OutcomeRow {
        parent_id: String,
        child_id: String,
        pool_id: String,
        status: String,
        seq: i64,
        ready_i: i64,
        error_reason: Option<String>,
        timings_raw: Option<String>,
    }

    let row: Option<OutcomeRow> = conn
        .query_row(
            "SELECT parent_id, child_id, budget_pool_id, status, decision_seq, ready, error_reason, timings_json
             FROM fork_operations WHERE namespace = ?1 AND request_id = ?2
             UNION ALL
               SELECT parent_id, child_id, budget_pool_id, status, decision_seq,
                      ready AND NOT EXISTS (SELECT 1 FROM node_storage_losses l WHERE l.node_id=t.node_id),
                      NULL, NULL
               FROM fork_idempotency_tombstones t WHERE namespace = ?1 AND request_id = ?2 LIMIT 1",
            params![fork_key.namespace.0, fork_key.request_id],
            |r| {
                Ok(OutcomeRow {
                    parent_id: r.get(0)?,
                    child_id: r.get(1)?,
                    pool_id: r.get(2)?,
                    status: r.get(3)?,
                    seq: r.get(4)?,
                    ready_i: r.get(5)?,
                    error_reason: r.get(6)?,
                    timings_raw: r.get(7)?,
                })
            },
        )
        .optional()?;

    let Some(OutcomeRow {
        parent_id: parent_id_s,
        child_id: child_id_s,
        pool_id: pool_id_s,
        status: status_s,
        seq,
        ready_i,
        error_reason,
        timings_raw,
    }) = row
    else {
        return Ok(None);
    };

    let parent_id = CapsuleId::new(parent_id_s);
    let child_id = CapsuleId::new(child_id_s);
    let parent_lc = load_capsule(conn, &parent_id)?
        .map(|c| c.lifecycle)
        .unwrap_or(CapsuleLifecycle::Released);
    let child_lc = load_capsule(conn, &child_id)?.map(|c| c.lifecycle);
    let timings: Option<ForkStageTimingsUs> = timings_raw
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?;

    Ok(Some(ForkOutcome {
        fork_key: fork_key.clone(),
        status: str_to_fork_status(&status_s),
        parent_id,
        child_id,
        budget_pool_id: BudgetPoolId::new(pool_id_s),
        decision_seq: seq.max(0) as u64,
        child_lifecycle: child_lc,
        parent_lifecycle: parent_lc,
        ready: ready_i != 0,
        error_reason,
        node_timings_us: timings,
    }))
}

fn lifecycle_to_str(lc: CapsuleLifecycle) -> &'static str {
    match lc {
        CapsuleLifecycle::Acquiring => "Acquiring",
        CapsuleLifecycle::Ready => "Ready",
        CapsuleLifecycle::Forking => "Forking",
        CapsuleLifecycle::Recovering => "Recovering",
        CapsuleLifecycle::Releasing => "Releasing",
        CapsuleLifecycle::Released => "Released",
        CapsuleLifecycle::Faulted => "Faulted",
    }
}

fn str_to_lifecycle(s: &str) -> CapsuleLifecycle {
    match s {
        "Acquiring" => CapsuleLifecycle::Acquiring,
        "Ready" => CapsuleLifecycle::Ready,
        "Forking" => CapsuleLifecycle::Forking,
        "Recovering" => CapsuleLifecycle::Recovering,
        "Releasing" => CapsuleLifecycle::Releasing,
        "Released" => CapsuleLifecycle::Released,
        _ => CapsuleLifecycle::Faulted,
    }
}

fn str_to_fork_status(s: &str) -> ForkDecisionStatus {
    match s {
        "QUEUED" => ForkDecisionStatus::Queued,
        "PREPARED" => ForkDecisionStatus::Prepared,
        "COMMITTED" => ForkDecisionStatus::Committed,
        _ => ForkDecisionStatus::Aborted,
    }
}

#[cfg(test)]
mod approval_projection_tests {
    use super::*;

    #[test]
    fn approval_events_are_transactional_ordered_and_snapshotted() -> Result<(), ControlError> {
        let dir = tempfile::tempdir()?;
        let clock = Arc::new(karyon_schema::ManualTestClock::new(99_999));
        let db = StateEngine::open(&dir.path().join("db"), clock.clone())?;
        let ns = Namespace::new("ops");
        let capsule = CapsuleId::new("guest");
        db.apply(ControlCommand::RegisterCapsule {
            capsule_id: capsule.clone(),
            namespace: ns.clone(),
            node_id: NodeId::new("node"),
            budget_pool_id: BudgetPoolId::new("pool"),
            family_baseline_id: "base".into(),
            initial_generation_id: "gen".into(),
            epoch: Epoch(1),
        })?;
        let park = |id: &str| ControlCommand::ParkApproval {
            approval_id: id.into(),
            capsule_id: capsule.clone(),
            namespace: ns.clone(),
            capability_id: "mcp:ops.alert".into(),
            scope: GrantScope::Generic {
                resource: "ops.alert".into(),
                actions: vec!["tools/call".into()],
            },
            job_id: None,
        };
        let deny = ControlCommand::DenyApproval {
            approval_id: "b".into(),
            namespace: ns.clone(),
        };
        let release = ControlCommand::ReleaseCapsule {
            capsule_id: capsule.clone(),
            namespace: ns.clone(),
        };
        let entries = [
            (park("c"), 10),
            (park("b"), 11),
            (park("b"), 12),
            (park("a"), 13),
            (deny.clone(), 14),
            (deny, 15),
            (release.clone(), 16),
            (release, 17),
        ];
        let results = db.apply_batch_deterministic(&entries, None, None)?;
        for (index, result) in results.into_iter().enumerate() {
            if matches!(index, 2 | 5) {
                assert!(matches!(result, Err(ControlError::Conflict(_))));
            } else {
                result?;
            }
        }

        let events = db.read_approval_events(&ns, 0)?;
        assert_eq!(
            events
                .iter()
                .map(|ev| (
                    ev.seq,
                    ev.approval_id.as_str(),
                    ev.kind.as_str(),
                    ev.timestamp_ms
                ))
                .collect::<Vec<_>>(),
            [
                (1, "c", "approvalParked", 10),
                (2, "b", "approvalParked", 11),
                (3, "a", "approvalParked", 13),
                (4, "b", "approvalDenied", 14),
                (5, "a", "approvalCancelled", 16),
                (6, "c", "approvalCancelled", 16),
            ]
        );
        assert_eq!(events[3].status, ApprovalStatus::Denied);
        assert_eq!(events[4].status, ApprovalStatus::Cancelled);
        assert!(
            db.read_approval_events(&Namespace::new("other"), 0)?
                .is_empty()
        );
        let restored = StateEngine::open(&dir.path().join("restored"), clock)?;
        restored.install_zstd_snapshot(&db.export_zstd_snapshot()?)?;
        assert_eq!(restored.read_approval_events(&ns, 3)?, events[3..]);
        let audit = restored.list_audit_events(Some(&ns), 10)?;
        assert_eq!(audit[0].detail["action"], "approvalDenied");
        assert_eq!(audit[0].detail["approvalId"], "b");
        assert_eq!(restored.verify_audit_log()?.0, 1);
        Ok(())
    }
}
