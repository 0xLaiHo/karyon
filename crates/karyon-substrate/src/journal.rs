use crate::SubstrateError;
use crate::backend::{BranchStorageInfo, GcState};
use karyon_schema::{
    BudgetPoolId, CapsuleId, CapsuleLifecycle, DriverCheckpoint, Epoch, ForkKey,
    GcCompletionEvidence, GcPermit, Namespace,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DmThinVolumeRecord {
    pub pool_name: String,
    pub thin_id: u32,
    pub dm_device_name: String,
    pub pool_tx_id: u64,
    pub sectors: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct PendingOverlayCut {
    pub sealed_generation: String,
    pub next_generation: String,
    pub children: Vec<(CapsuleId, String)>,
}

#[cfg(test)]
#[path = "overlay_cut_tests.rs"]
mod overlay_cut_tests;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct JournalDurabilityInfo {
    pub sqlite_version: String,
    pub journal_mode: String,
    pub synchronous: i64,
    pub db_path: PathBuf,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GenerationRecord {
    pub generation_id: String,
    pub parent_generation_id: Option<String>,
    pub family_baseline_id: String,
    pub storage_path: PathBuf,
    pub local_ref_count: u64,
    pub gc_state: GcState,
    pub closed_for_new_refs: bool,
    pub effective_mount_options: String,
    pub permit_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct JournalCapsuleRecord {
    pub capsule_id: CapsuleId,
    pub namespace: Namespace,
    pub epoch: Epoch,
    pub budget_pool_id: BudgetPoolId,
    pub lifecycle: CapsuleLifecycle,
    pub branch: BranchStorageInfo,
    pub last_checkpoint: Option<DriverCheckpoint>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct JournalForkRecord {
    pub fork_key: ForkKey,
    pub parent_id: CapsuleId,
    pub child_id: CapsuleId,
    pub parent_epoch: Epoch,
    pub sealed_generation_id: Option<String>,
    pub parent_next_generation_id: Option<String>,
    pub child_generation_id: Option<String>,
    pub stage: String,
    pub receipt_json: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JournalForkManyRecord {
    pub receipt: karyon_schema::ForkManyStorageReceipt,
    pub child_epochs: Vec<Epoch>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForkManyPhase {
    Prepared,
    Ready,
    Aborted,
}

/// Node-local SQLite operational journal (`WAL` + `synchronous=FULL`) stored outside guest
/// writable volumes (ADR-0011, ADR-0013). Tracks local physical references, active mounts,
/// staged Fork operations, and GC deletion completions without becoming a second control authority.
pub struct NodeOperationalJournal {
    db_path: PathBuf,
    durability: JournalDurabilityInfo,
    conn: Mutex<Connection>,
}

impl NodeOperationalJournal {
    pub fn open(sqlite_path: &Path) -> Result<Self, SubstrateError> {
        if let Some(parent) = sqlite_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(sqlite_path)?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;
            ",
        )?;

        let sqlite_version: String =
            conn.query_row("SELECT sqlite_version()", [], |r| r.get(0))?;
        let journal_mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        let synchronous: i64 = conn.query_row("PRAGMA synchronous", [], |r| r.get(0))?;

        if !journal_mode.eq_ignore_ascii_case("wal") {
            return Err(SubstrateError::Journal(format!(
                "expected SQLite WAL journal_mode, got '{journal_mode}'"
            )));
        }
        // SQLite synchronous=FULL corresponds to integer 2 (EXTRA=3 is also >= FULL).
        if synchronous < 2 {
            return Err(SubstrateError::Journal(format!(
                "expected SQLite synchronous >= FULL (2), got {synchronous}"
            )));
        }

        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS execution_disk_identity (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                disk_id TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS runtime_lease (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1), epoch INTEGER NOT NULL, deadline_ms INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS runtime_fenced_capsules (capsule_id TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS runtime_warm_pool (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1), revision INTEGER NOT NULL, paused INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS runtime_capsule_specs (
                capsule_id TEXT PRIMARY KEY, spec_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS generations (
                generation_id TEXT PRIMARY KEY,
                parent_generation_id TEXT,
                family_baseline_id TEXT NOT NULL,
                storage_path TEXT NOT NULL,
                local_ref_count INTEGER NOT NULL,
                gc_state TEXT NOT NULL,
                closed_for_new_refs INTEGER NOT NULL DEFAULT 0,
                effective_mount_options TEXT NOT NULL,
                permit_id TEXT,
                created_at_ms INTEGER NOT NULL,
                deleted_at_ms INTEGER
            );

            CREATE TABLE IF NOT EXISTS capsules (
                capsule_id TEXT PRIMARY KEY,
                namespace TEXT NOT NULL,
                epoch INTEGER NOT NULL,
                budget_pool_id TEXT NOT NULL,
                lifecycle TEXT NOT NULL,
                branch_json TEXT NOT NULL,
                checkpoint_json TEXT,
                updated_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS active_mounts (
                mount_id TEXT PRIMARY KEY,
                capsule_id TEXT NOT NULL,
                generation_id TEXT NOT NULL,
                mount_point TEXT NOT NULL,
                mount_options TEXT NOT NULL,
                read_only INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS fork_many_batches (
                namespace TEXT NOT NULL, request_id TEXT NOT NULL,
                batch_json TEXT NOT NULL, phase TEXT NOT NULL
                CHECK(phase IN ('prepared','ready','aborted')),
                PRIMARY KEY(namespace, request_id)
            );
            CREATE TABLE IF NOT EXISTS fork_many_ready_acks (
                namespace TEXT NOT NULL, request_id TEXT NOT NULL,
                PRIMARY KEY(namespace, request_id)
            );
            CREATE TABLE IF NOT EXISTS fork_ops (
                namespace TEXT NOT NULL,
                request_id TEXT NOT NULL,
                parent_id TEXT NOT NULL,
                child_id TEXT NOT NULL,
                parent_epoch INTEGER NOT NULL,
                sealed_generation_id TEXT,
                parent_next_generation_id TEXT,
                child_generation_id TEXT,
                stage TEXT NOT NULL,
                receipt_json TEXT,
                updated_at_ms INTEGER NOT NULL,
                PRIMARY KEY (namespace, request_id)
            );

            CREATE TABLE IF NOT EXISTS deletion_completions (
                generation_id TEXT PRIMARY KEY,
                permit_id TEXT NOT NULL,
                node_id TEXT NOT NULL,
                completed_at_ms INTEGER NOT NULL,
                reported_to_control INTEGER NOT NULL DEFAULT 0
            );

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

            CREATE TABLE IF NOT EXISTS dm_thin_volumes (
                generation_id TEXT PRIMARY KEY,
                pool_name TEXT NOT NULL,
                thin_id INTEGER NOT NULL,
                dm_device_name TEXT NOT NULL,
                pool_tx_id INTEGER NOT NULL,
                sectors INTEGER NOT NULL,
                created_at_ms INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS overlay_cut_intents (
                parent_id TEXT PRIMARY KEY,
                cut_json TEXT NOT NULL
            );
            ",
        )?;

        Ok(Self {
            db_path: sqlite_path.to_path_buf(),
            durability: JournalDurabilityInfo {
                sqlite_version,
                journal_mode,
                synchronous,
                db_path: sqlite_path.to_path_buf(),
            },
            conn: Mutex::new(conn),
        })
    }

    pub fn durability_info(&self) -> &JournalDurabilityInfo {
        &self.durability
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub(crate) fn begin_overlay_cut(&self, parent: &CapsuleId, cut: &PendingOverlayCut) -> Result<(), SubstrateError> {
        let json = serde_json::to_string(cut).map_err(|e| SubstrateError::Journal(e.to_string()))?;
        self.conn.lock().unwrap_or_else(|e| e.into_inner()).execute(
            "INSERT INTO overlay_cut_intents (parent_id,cut_json) VALUES (?1,?2)", params![parent.0,json],
        )?;
        Ok(())
    }

    pub(crate) fn pending_overlay_cut(&self, parent: &CapsuleId) -> Result<Option<PendingOverlayCut>, SubstrateError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let json: Option<String> = conn.query_row("SELECT cut_json FROM overlay_cut_intents WHERE parent_id=?1",
            params![parent.0], |r| r.get(0)).optional()?;
        json.map(|s| serde_json::from_str(&s).map_err(|e| SubstrateError::Journal(e.to_string()))).transpose()
    }

    pub(crate) fn finish_overlay_rollback(&self, parent: &CapsuleId) -> Result<(), SubstrateError> {
        self.conn.lock().unwrap_or_else(|e|e.into_inner()).execute(
            "DELETE FROM overlay_cut_intents WHERE parent_id=?1", params![parent.0])?;
        Ok(())
    }

    pub fn runtime_lease(&self) -> Result<Option<(Epoch,i64)>,SubstrateError> {
        Self::lease_from(&self.conn.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// A detached supervisor must never create, initialize or migrate a lost Node journal.
    #[cfg(target_os = "linux")]
    pub fn read_runtime_lease(path: &Path) -> Result<Option<(Epoch, i64)>, SubstrateError> {
        let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.busy_timeout(std::time::Duration::from_millis(100))?;
        Self::lease_from(&conn)
    }

    fn lease_from(conn: &Connection) -> Result<Option<(Epoch, i64)>, SubstrateError> {
        Ok(conn.query_row(
            "SELECT epoch,deadline_ms FROM runtime_lease WHERE singleton=1",[],
            |r| Ok((Epoch(r.get(0)?),r.get(1)?))
        ).optional()?)
    }

    pub fn fence_live_capsules(&self) -> Result<Vec<CapsuleId>,SubstrateError> {
        let db = self.conn.lock().unwrap_or_else(|e|e.into_inner());
        let released=serde_json::to_string(&CapsuleLifecycle::Released).map_err(|e|SubstrateError::Journal(e.to_string()))?;
        db.execute("INSERT OR IGNORE INTO runtime_fenced_capsules SELECT capsule_id FROM capsules WHERE lifecycle!=?",[&released])?;
        let mut query=db.prepare("SELECT c.capsule_id FROM capsules c JOIN runtime_fenced_capsules f USING(capsule_id) WHERE c.lifecycle!=?")?;
        Ok(query.query_map([&released],|r| Ok(CapsuleId::new(r.get::<_,String>(0)?)))?.collect::<Result<_,_>>()?)
    }

    pub fn runtime_fenced(&self,id:&CapsuleId) -> Result<bool,SubstrateError> {
        Ok(self.conn.lock().unwrap_or_else(|e|e.into_inner()).query_row(
            "SELECT EXISTS(SELECT 1 FROM runtime_fenced_capsules WHERE capsule_id=?)",[&id.0],|r| r.get(0))?)
    }

    pub fn clear_runtime_fence(&self, id: &CapsuleId) -> Result<(),SubstrateError> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner()).execute(
            "DELETE FROM runtime_fenced_capsules WHERE capsule_id=?1", [&id.0])?;
        Ok(())
    }

    pub fn save_runtime_lease(&self, epoch:Epoch, deadline:i64) -> Result<(),SubstrateError> {
        self.conn.lock().unwrap_or_else(|e|e.into_inner()).execute(
            "INSERT OR REPLACE INTO runtime_lease VALUES(1,?,?)", params![epoch.0,deadline])?;
        Ok(())
    }

    pub fn runtime_warm_pool(&self) -> Result<Option<karyon_schema::WarmPoolDirective>,SubstrateError> {
        Ok(self.conn.lock().unwrap_or_else(|e|e.into_inner()).query_row(
            "SELECT revision,paused FROM runtime_warm_pool WHERE singleton=1",[],
            |r| Ok(karyon_schema::WarmPoolDirective { revision:r.get(0)?,paused:r.get(1)? })
        ).optional()?)
    }

    pub fn save_runtime_warm_pool(&self, state:karyon_schema::WarmPoolDirective) -> Result<(),SubstrateError> {
        self.conn.lock().unwrap_or_else(|e|e.into_inner()).execute(
            "INSERT OR REPLACE INTO runtime_warm_pool VALUES(1,?,?)", params![state.revision,state.paused])?;
        Ok(())
    }

    pub fn execution_disk_id(&self) -> Result<String, SubstrateError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute("INSERT OR IGNORE INTO execution_disk_identity VALUES(1,?1)",
            [format!("disk_v1_{}",uuid::Uuid::new_v4().simple())])?;
        Ok(conn.query_row("SELECT disk_id FROM execution_disk_identity WHERE singleton=1", [], |r| r.get(0))?)
    }

    fn write_runtime_spec(
        conn: &Connection,
        id: &CapsuleId,
        spec: &karyon_schema::CapsuleSpec,
    ) -> Result<(), SubstrateError> {
        let json = serde_json::to_string(spec).map_err(|e| SubstrateError::Journal(e.to_string()))?;
        conn.execute(
            "INSERT INTO runtime_capsule_specs(capsule_id, spec_json) VALUES (?1, ?2)
             ON CONFLICT(capsule_id) DO UPDATE SET spec_json = excluded.spec_json",
            params![id.0, json],
        )?;
        Ok(())
    }

    pub fn runtime_spec(&self, id: &CapsuleId) -> Result<Option<karyon_schema::CapsuleSpec>, SubstrateError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let json: Option<String> = conn.query_row(
            "SELECT spec_json FROM runtime_capsule_specs WHERE capsule_id = ?1",
            [&id.0],
            |row| row.get(0),
        ).optional()?;
        json.map(|s| serde_json::from_str(&s).map_err(|e| SubstrateError::Journal(e.to_string()))).transpose()
    }

    pub fn unpinned_generations(&self) -> Result<Vec<String>, SubstrateError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut q = conn.prepare("SELECT generation_id FROM generations WHERE gc_state='LocallyUnpinned' AND local_ref_count=0 ORDER BY generation_id LIMIT 32")?;
        Ok(q.query_map([], |r| r.get(0))?.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn register_generation(
        &self,
        generation_id: &str,
        parent_generation_id: Option<&str>,
        family_baseline_id: &str,
        storage_path: &Path,
        initial_refs: u64,
        effective_mount_options: &str,
    ) -> Result<(), SubstrateError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let state = if initial_refs > 0 {
            GcState::Active
        } else {
            GcState::LocallyUnpinned
        };
        conn.execute(
            "INSERT INTO generations (
                generation_id, parent_generation_id, family_baseline_id, storage_path,
                local_ref_count, gc_state, closed_for_new_refs, effective_mount_options,
                permit_id, created_at_ms, deleted_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, NULL, ?8, NULL)
             ON CONFLICT(generation_id) DO UPDATE SET
                storage_path = excluded.storage_path,
                effective_mount_options = excluded.effective_mount_options",
            params![
                generation_id,
                parent_generation_id,
                family_baseline_id,
                storage_path.to_string_lossy().as_ref(),
                initial_refs as i64,
                state.as_str(),
                effective_mount_options,
                now_ms(),
            ],
        )?;
        Ok(())
    }

    pub fn increment_generation_ref(&self, generation_id: &str) -> Result<u64, SubstrateError> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        let row: Option<(i64, i64, String)> = tx
            .query_row(
                "SELECT local_ref_count, closed_for_new_refs, gc_state FROM generations WHERE generation_id = ?1",
                params![generation_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let (refs, closed, gc_state) = row.ok_or_else(|| {
            SubstrateError::NotFound(format!("generation '{generation_id}' not in journal"))
        })?;
        if closed != 0 || gc_state == GcState::Draining.as_str() || gc_state == GcState::Deleted.as_str() {
            return Err(SubstrateError::GenerationClosed(generation_id.to_owned()));
        }
        let next = refs.saturating_add(1);
        tx.execute(
            "UPDATE generations SET local_ref_count = ?1, gc_state = ?2 WHERE generation_id = ?3",
            params![next, GcState::Active.as_str(), generation_id],
        )?;
        tx.commit()?;
        Ok(next as u64)
    }

    /// Decrements local reference count. When hitting 0, transitions strictly to
    /// `GcState::LocallyUnpinned` and NEVER physically deletes storage without a Control permit.
    pub fn decrement_generation_ref(&self, generation_id: &str) -> Result<GcState, SubstrateError> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        let row: Option<(i64, String)> = tx
            .query_row(
                "SELECT local_ref_count, gc_state FROM generations WHERE generation_id = ?1",
                params![generation_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((refs, current_state)) = row else {
            return Ok(GcState::Deleted);
        };
        if current_state == GcState::Deleted.as_str() {
            return Ok(GcState::Deleted);
        }
        let next = refs.saturating_sub(1);
        let next_state = if next == 0 {
            if current_state == GcState::Draining.as_str() {
                GcState::Draining
            } else {
                GcState::LocallyUnpinned
            }
        } else {
            GcState::Active
        };
        tx.execute(
            "UPDATE generations SET local_ref_count = ?1, gc_state = ?2 WHERE generation_id = ?3",
            params![next, next_state.as_str(), generation_id],
        )?;
        tx.commit()?;
        Ok(next_state)
    }

    pub fn get_generation(&self, generation_id: &str) -> Result<Option<GenerationRecord>, SubstrateError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let row = conn
            .query_row(
                "SELECT generation_id, parent_generation_id, family_baseline_id, storage_path,
                        local_ref_count, gc_state, closed_for_new_refs, effective_mount_options, permit_id
                 FROM generations WHERE generation_id = ?1",
                params![generation_id],
                |r| {
                    let state_str: String = r.get(5)?;
                    let closed: i64 = r.get(6)?;
                    Ok(GenerationRecord {
                        generation_id: r.get(0)?,
                        parent_generation_id: r.get(1)?,
                        family_baseline_id: r.get(2)?,
                        storage_path: PathBuf::from(r.get::<_, String>(3)?),
                        local_ref_count: r.get::<_, i64>(4)?.max(0) as u64,
                        gc_state: GcState::parse(&state_str).unwrap_or(GcState::Active),
                        closed_for_new_refs: closed != 0,
                        effective_mount_options: r.get(7)?,
                        permit_id: r.get(8)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn record_active_mount(
        &self,
        mount_id: &str,
        capsule_id: &CapsuleId,
        generation_id: &str,
        mount_point: &Path,
        mount_options: &str,
        read_only: bool,
    ) -> Result<(), SubstrateError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT OR REPLACE INTO active_mounts
             (mount_id, capsule_id, generation_id, mount_point, mount_options, read_only)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                mount_id,
                capsule_id.0,
                generation_id,
                mount_point.to_string_lossy().as_ref(),
                mount_options,
                i64::from(read_only),
            ],
        )?;
        Ok(())
    }

    pub fn remove_active_mounts_for_capsule(&self, capsule_id: &CapsuleId) -> Result<(), SubstrateError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "DELETE FROM active_mounts WHERE capsule_id = ?1",
            params![capsule_id.0],
        )?;
        Ok(())
    }

    pub fn upsert_capsule(&self, rec: &JournalCapsuleRecord) -> Result<(), SubstrateError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        Self::write_capsule(&conn, rec, now_ms())
    }

    /// Atomically register a new branch and the exact policy, image and Driver needed to resume it.
    pub fn upsert_capsule_with_spec(
        &self,
        rec: &JournalCapsuleRecord,
        spec: &karyon_schema::CapsuleSpec,
    ) -> Result<(), SubstrateError> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        Self::write_capsule(&tx, rec, now_ms())?;
        Self::write_runtime_spec(&tx, &rec.capsule_id, spec)?;
        tx.commit()?;
        Ok(())
    }

    fn write_capsule(conn: &Connection, rec: &JournalCapsuleRecord, ts: i64) -> Result<(), SubstrateError> {
        let branch_json = serde_json::to_string(&rec.branch)
            .map_err(|e| SubstrateError::Journal(e.to_string()))?;
        let ckpt_json = rec
            .last_checkpoint
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| SubstrateError::Journal(e.to_string()))?;
        let lc_json = serde_json::to_string(&rec.lifecycle)
            .map_err(|e| SubstrateError::Journal(e.to_string()))?;
        conn.execute(
            "INSERT INTO capsules (
                capsule_id, namespace, epoch, budget_pool_id, lifecycle,
                branch_json, checkpoint_json, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(capsule_id) DO UPDATE SET
                epoch = excluded.epoch,
                lifecycle = excluded.lifecycle,
                branch_json = excluded.branch_json,
                checkpoint_json = excluded.checkpoint_json,
                updated_at_ms = excluded.updated_at_ms",
            params![
                rec.capsule_id.0,
                rec.namespace.0,
                rec.epoch.0 as i64,
                rec.budget_pool_id.0,
                lc_json,
                branch_json,
                ckpt_json,
                ts,
            ],
        )?;
        Ok(())
    }

    pub fn load_capsules(&self) -> Result<Vec<JournalCapsuleRecord>, SubstrateError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT capsule_id, namespace, epoch, budget_pool_id, lifecycle, branch_json, checkpoint_json
             FROM capsules",
        )?;
        let rows = stmt.query_map([], |r| {
            let cid: String = r.get(0)?;
            let ns: String = r.get(1)?;
            let epoch: i64 = r.get(2)?;
            let pool: String = r.get(3)?;
            let lc_raw: String = r.get(4)?;
            let branch_raw: String = r.get(5)?;
            let ckpt_raw: Option<String> = r.get(6)?;
            Ok((cid, ns, epoch, pool, lc_raw, branch_raw, ckpt_raw))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (cid, ns, epoch, pool, lc_raw, branch_raw, ckpt_raw) = row?;
            let lifecycle: CapsuleLifecycle = serde_json::from_str(&lc_raw)
                .map_err(|e| SubstrateError::Journal(e.to_string()))?;
            let branch: BranchStorageInfo = serde_json::from_str(&branch_raw)
                .map_err(|e| SubstrateError::Journal(e.to_string()))?;
            let last_checkpoint: Option<DriverCheckpoint> = ckpt_raw
                .as_deref()
                .map(serde_json::from_str)
                .transpose()
                .map_err(|e| SubstrateError::Journal(e.to_string()))?;
            out.push(JournalCapsuleRecord {
                capsule_id: CapsuleId::new(cid),
                namespace: Namespace::new(ns),
                epoch: Epoch(epoch.max(0) as u64),
                budget_pool_id: BudgetPoolId::new(pool),
                lifecycle,
                branch,
                last_checkpoint,
            });
        }
        Ok(out)
    }

    pub fn get_capsule(
        &self,
        capsule_id: &CapsuleId,
    ) -> Result<Option<JournalCapsuleRecord>, SubstrateError> {
        struct CapsuleRow {
            cid: String,
            ns: String,
            epoch: i64,
            pool: String,
            lc_raw: String,
            branch_raw: String,
            ckpt_raw: Option<String>,
        }
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let row: Option<CapsuleRow> = conn
            .query_row(
                "SELECT capsule_id, namespace, epoch, budget_pool_id, lifecycle, branch_json, checkpoint_json
                 FROM capsules WHERE capsule_id = ?1",
                params![capsule_id.0],
                |r| {
                    Ok(CapsuleRow {
                        cid: r.get(0)?,
                        ns: r.get(1)?,
                        epoch: r.get(2)?,
                        pool: r.get(3)?,
                        lc_raw: r.get(4)?,
                        branch_raw: r.get(5)?,
                        ckpt_raw: r.get(6)?,
                    })
                },
            )
            .optional()?;
        let Some(r) = row else {
            return Ok(None);
        };
        let lifecycle: CapsuleLifecycle = serde_json::from_str(&r.lc_raw)
            .map_err(|e| SubstrateError::Journal(e.to_string()))?;
        let branch: BranchStorageInfo = serde_json::from_str(&r.branch_raw)
            .map_err(|e| SubstrateError::Journal(e.to_string()))?;
        let last_checkpoint: Option<DriverCheckpoint> = r
            .ckpt_raw
            .as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(|e| SubstrateError::Journal(e.to_string()))?;
        Ok(Some(JournalCapsuleRecord {
            capsule_id: CapsuleId::new(r.cid),
            namespace: Namespace::new(r.ns),
            epoch: Epoch(r.epoch.max(0) as u64),
            budget_pool_id: BudgetPoolId::new(r.pool),
            lifecycle,
            branch,
            last_checkpoint,
        }))
    }

    pub fn prepare_fork_many(
        &self,
        batch: &JournalForkManyRecord,
        branches: &[JournalCapsuleRecord],
        spec: &karyon_schema::CapsuleSpec,
    ) -> Result<(), SubstrateError> {
        let key = &batch.receipt.fork_key;
        let json = serde_json::to_string(batch).map_err(|e| SubstrateError::Journal(e.to_string()))?;
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        tx.execute("INSERT INTO fork_many_batches VALUES (?1,?2,?3,'prepared')",
            params![key.namespace.0, key.request_id, json])?;
        let ts = now_ms();
        for rec in branches {
            Self::write_capsule(&tx, rec, ts)?;
            Self::write_runtime_spec(&tx, &rec.capsule_id, spec)?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn fork_many_batch(&self, key: &ForkKey) -> Result<Option<(JournalForkManyRecord, ForkManyPhase)>, SubstrateError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let row: Option<(String, String)> = conn.query_row(
            "SELECT batch_json,phase FROM fork_many_batches WHERE namespace=?1 AND request_id=?2",
            params![key.namespace.0, key.request_id], |r| Ok((r.get(0)?,r.get(1)?))).optional()?;
        row.map(|(json, phase)| {
            let batch = serde_json::from_str(&json).map_err(|e| SubstrateError::Journal(e.to_string()))?;
            let phase = match phase.as_str() {
                "prepared" => ForkManyPhase::Prepared,
                "ready" => ForkManyPhase::Ready,
                "aborted" => ForkManyPhase::Aborted,
                _ => return Err(SubstrateError::Journal("invalid fork-many phase".into())),
            };
            Ok((batch,phase))
        }).transpose()
    }

    pub fn pending_fork_many(&self) -> Result<Vec<JournalForkManyRecord>, SubstrateError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT batch_json FROM fork_many_batches b WHERE phase IN ('prepared','ready')
            AND NOT EXISTS (SELECT 1 FROM fork_many_ready_acks a WHERE a.namespace=b.namespace AND a.request_id=b.request_id)")?;
        stmt.query_map([], |r| r.get::<_, String>(0))?.map(|row| {
            serde_json::from_str(&row?).map_err(|e| SubstrateError::Journal(e.to_string()))
        }).collect()
    }

    pub fn acknowledge_fork_many(&self, key: &ForkKey) -> Result<(), SubstrateError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute("INSERT OR IGNORE INTO fork_many_ready_acks(namespace,request_id)
            SELECT namespace,request_id FROM fork_many_batches WHERE namespace=? AND request_id=? AND phase='ready'",
            params![key.namespace.0,key.request_id])?;
        Ok(())
    }

    pub fn finish_fork_many(&self, receipt: &karyon_schema::ForkManyStorageReceipt, committed: bool) -> Result<(), SubstrateError> {
        let key = &receipt.fork_key;
        let phase = if committed { "ready" } else { "aborted" };
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        let required = if committed { CapsuleLifecycle::Ready } else { CapsuleLifecycle::Released };
        let lifecycle = serde_json::to_string(&required).map_err(|e| SubstrateError::Journal(e.to_string()))?;
        for id in &receipt.child_ids {
            let matches: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM capsules WHERE capsule_id=?1 AND namespace=?2 AND lifecycle=?3)",
                params![id.0,key.namespace.0,lifecycle], |r|r.get(0))?;
            if !matches { return Err(SubstrateError::Journal(format!("fork-many child {id} changed before {phase}"))); }
        }
        let updated = tx.execute(
            "UPDATE fork_many_batches SET phase=?3 WHERE namespace=?1 AND request_id=?2 AND phase='prepared'",
            params![key.namespace.0,key.request_id,phase])?;
        if updated != 1 {
            return Err(SubstrateError::Journal("no prepared fork-many batch to finish".into()));
        }
        tx.commit()?;
        Ok(())
    }

    pub fn upsert_fork_op(&self, rec: &JournalForkRecord) -> Result<(), SubstrateError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO fork_ops (
                namespace, request_id, parent_id, child_id, parent_epoch,
                sealed_generation_id, parent_next_generation_id, child_generation_id,
                stage, receipt_json, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(namespace, request_id) DO UPDATE SET
                sealed_generation_id = COALESCE(excluded.sealed_generation_id, fork_ops.sealed_generation_id),
                parent_next_generation_id = COALESCE(excluded.parent_next_generation_id, fork_ops.parent_next_generation_id),
                child_generation_id = COALESCE(excluded.child_generation_id, fork_ops.child_generation_id),
                stage = excluded.stage,
                receipt_json = COALESCE(excluded.receipt_json, fork_ops.receipt_json),
                updated_at_ms = excluded.updated_at_ms",
            params![
                rec.fork_key.namespace.0,
                rec.fork_key.request_id,
                rec.parent_id.0,
                rec.child_id.0,
                rec.parent_epoch.0 as i64,
                rec.sealed_generation_id,
                rec.parent_next_generation_id,
                rec.child_generation_id,
                rec.stage,
                rec.receipt_json,
                now_ms(),
            ],
        )?;
        Ok(())
    }

    pub fn list_unresolved_fork_ops(&self) -> Result<Vec<JournalForkRecord>, SubstrateError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT namespace, request_id, parent_id, child_id, parent_epoch,
                    sealed_generation_id, parent_next_generation_id, child_generation_id,
                    stage, receipt_json
             FROM fork_ops
             WHERE stage NOT IN ('READY', 'ABORTED', 'FAULTED')",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(JournalForkRecord {
                fork_key: ForkKey::new(Namespace::new(r.get::<_, String>(0)?), r.get::<_, String>(1)?),
                parent_id: CapsuleId::new(r.get::<_, String>(2)?),
                child_id: CapsuleId::new(r.get::<_, String>(3)?),
                parent_epoch: Epoch(r.get::<_, i64>(4)?.max(0) as u64),
                sealed_generation_id: r.get(5)?,
                parent_next_generation_id: r.get(6)?,
                child_generation_id: r.get(7)?,
                stage: r.get(8)?,
                receipt_json: r.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_fork_op(
        &self,
        fork_key: &ForkKey,
    ) -> Result<Option<JournalForkRecord>, SubstrateError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let row = conn
            .query_row(
                "SELECT namespace, request_id, parent_id, child_id, parent_epoch,
                        sealed_generation_id, parent_next_generation_id, child_generation_id,
                        stage, receipt_json
                 FROM fork_ops
                 WHERE namespace = ?1 AND request_id = ?2",
                params![fork_key.namespace.0, fork_key.request_id],
                |r| {
                    Ok(JournalForkRecord {
                        fork_key: ForkKey::new(
                            Namespace::new(r.get::<_, String>(0)?),
                            r.get::<_, String>(1)?,
                        ),
                        parent_id: CapsuleId::new(r.get::<_, String>(2)?),
                        child_id: CapsuleId::new(r.get::<_, String>(3)?),
                        parent_epoch: Epoch(r.get::<_, i64>(4)?.max(0) as u64),
                        sealed_generation_id: r.get(5)?,
                        parent_next_generation_id: r.get(6)?,
                        child_generation_id: r.get(7)?,
                        stage: r.get(8)?,
                        receipt_json: r.get(9)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    /// Validates a Control GC permit against local refs, active mounts, and unresolved forks;
    /// atomically closes the generation to new local pins and moves it to `GcState::Draining`.
    /// Returns `Ok(Some(storage_path))` if deletion should proceed, or `Ok(None)` if already
    /// deleted under the same permit (idempotent replay).
    pub fn begin_gc_drain(&self, permit: &GcPermit) -> Result<Option<PathBuf>, SubstrateError> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;

        // Check idempotent replay if deletion already completed
        let done_permit: Option<String> = tx
            .query_row(
                "SELECT permit_id FROM deletion_completions WHERE generation_id = ?1",
                params![permit.generation_id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(existing) = done_permit {
            if existing == permit.permit_id {
                return Ok(None);
            }
            return Err(SubstrateError::GcDenied(format!(
                "generation '{}' already deleted under different permit '{existing}'",
                permit.generation_id
            )));
        }

        let row: Option<(String, i64, String)> = tx
            .query_row(
                "SELECT storage_path, local_ref_count, gc_state FROM generations WHERE generation_id = ?1",
                params![permit.generation_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let (storage_path, refs, gc_state) = row.ok_or_else(|| {
            SubstrateError::NotFound(format!("generation '{}' not found", permit.generation_id))
        })?;

        if gc_state == GcState::Deleted.as_str() {
            return Ok(None);
        }
        if refs > 0 {
            return Err(SubstrateError::GcDenied(format!(
                "generation '{}' still has {refs} local reference(s)",
                permit.generation_id
            )));
        }

        let active_mounts: i64 = tx.query_row(
            "SELECT COUNT(*) FROM active_mounts WHERE generation_id = ?1",
            params![permit.generation_id],
            |r| r.get(0),
        )?;
        if active_mounts > 0 {
            return Err(SubstrateError::GcDenied(format!(
                "generation '{}' still has {active_mounts} active mount(s)",
                permit.generation_id
            )));
        }

        let unresolved_forks: i64 = tx.query_row(
            "SELECT COUNT(*) FROM fork_ops
             WHERE stage NOT IN ('READY', 'ABORTED', 'FAULTED')
               AND (sealed_generation_id = ?1 OR parent_next_generation_id = ?1 OR child_generation_id = ?1)",
            params![permit.generation_id],
            |r| r.get(0),
        )?;
        if unresolved_forks > 0 {
            return Err(SubstrateError::GcDenied(format!(
                "generation '{}' still referenced by {unresolved_forks} unresolved fork(s)",
                permit.generation_id
            )));
        }

        tx.execute(
            "UPDATE generations
             SET closed_for_new_refs = 1, gc_state = ?1, permit_id = ?2
             WHERE generation_id = ?3",
            params![GcState::Draining.as_str(), permit.permit_id, permit.generation_id],
        )?;
        tx.commit()?;
        Ok(Some(PathBuf::from(storage_path)))
    }

    pub fn record_deletion_complete(
        &self,
        permit: &GcPermit,
    ) -> Result<GcCompletionEvidence, SubstrateError> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        let ts = now_ms();
        tx.execute(
            "UPDATE generations
             SET gc_state = ?1, closed_for_new_refs = 1, deleted_at_ms = COALESCE(deleted_at_ms, ?2), permit_id = ?3
             WHERE generation_id = ?4",
            params![GcState::Deleted.as_str(), ts, permit.permit_id, permit.generation_id],
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO deletion_completions
             (generation_id, permit_id, node_id, completed_at_ms, reported_to_control)
             VALUES (?1, ?2, ?3, ?4, 0)",
            params![permit.generation_id, permit.permit_id, permit.node_id.0, ts],
        )?;
        let completed_at_ms: i64 = tx.query_row(
            "SELECT completed_at_ms FROM deletion_completions WHERE generation_id = ?1",
            params![permit.generation_id],
            |r| r.get(0),
        )?;
        tx.commit()?;

        Ok(GcCompletionEvidence {
            permit_id: permit.permit_id.clone(),
            generation_id: permit.generation_id.clone(),
            node_id: permit.node_id.clone(),
            completed_at_ms,
        })
    }

    pub fn list_pending_draining_permits(&self) -> Result<Vec<GcPermit>, SubstrateError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT generation_id, permit_id FROM generations WHERE gc_state = 'Draining' AND permit_id IS NOT NULL",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (generation_id, permit_id) = r?;
            out.push(GcPermit {
                permit_id,
                generation_id,
                node_id: karyon_schema::NodeId::new("local"),
                control_epoch: Epoch(0),
                issued_at_ms: 0,
            });
        }
        Ok(out)
    }

    pub fn mark_deletion_reported(&self, generation_id: &str) -> Result<(), SubstrateError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "UPDATE deletion_completions SET reported_to_control = 1 WHERE generation_id = ?1",
            params![generation_id],
        )?;
        Ok(())
    }

    /// Atomically records initial root acquisition (baseline generation, branch generation,
    /// and active mount) in ONE SQLite WAL FULL transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn record_root_prepared(
        &self,
        capsule_id: &CapsuleId,
        baseline_id: &str,
        baseline_path: &Path,
        gen_id: &str,
        gen_dir: &Path,
        merged_root: &Path,
        effective_mount_options: &str,
    ) -> Result<(), SubstrateError> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        let ts = now_ms();
        tx.execute(
            "INSERT INTO generations (
                generation_id, parent_generation_id, family_baseline_id, storage_path,
                local_ref_count, gc_state, closed_for_new_refs, effective_mount_options,
                permit_id, created_at_ms, deleted_at_ms
             ) VALUES (?1, NULL, ?2, ?3, 1, 'Active', 0, 'baseline-ro', NULL, ?4, NULL)",
            params![baseline_id, baseline_id, baseline_path.to_string_lossy().as_ref(), ts],
        )?;
        tx.execute(
            "INSERT INTO generations (
                generation_id, parent_generation_id, family_baseline_id, storage_path,
                local_ref_count, gc_state, closed_for_new_refs, effective_mount_options,
                permit_id, created_at_ms, deleted_at_ms
             ) VALUES (?1, NULL, ?2, ?3, 1, 'Active', 0, ?4, NULL, ?5, NULL)",
            params![
                gen_id,
                baseline_id,
                gen_dir.to_string_lossy().as_ref(),
                effective_mount_options,
                ts,
            ],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO active_mounts
             (mount_id, capsule_id, generation_id, mount_point, mount_options, read_only)
             VALUES (?1, ?2, ?3, ?4, ?5, 0)",
            params![
                format!("mnt_{}", capsule_id.0),
                capsule_id.0,
                gen_id,
                merged_root.to_string_lossy().as_ref(),
                effective_mount_options,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically updates all generation references, child/parent next generations, and active
    /// mounts for a Fork cut in ONE SQLite WAL FULL transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn record_fork_branched(
        &self,
        parent_id: &CapsuleId,
        child_id: &CapsuleId,
        sealed_gen_id: &str,
        family_baseline_id: &str,
        ancestor_gen_ids: &[String],
        parent_next_gen: &str,
        parent_gen_dir: &Path,
        parent_merged: &Path,
        parent_opts: &str,
        child_gen: &str,
        child_gen_dir: &Path,
        child_merged: &Path,
        child_opts: &str,
    ) -> Result<(), SubstrateError> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        let ts = now_ms();

        let inc_ref = |tx: &rusqlite::Transaction<'_>, gid: &str| -> Result<(), SubstrateError> {
            let row: Option<(i64, i64, String)> = tx
                .query_row(
                    "SELECT local_ref_count, closed_for_new_refs, gc_state FROM generations WHERE generation_id = ?1",
                    params![gid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let (refs, closed, gc_state) = row.ok_or_else(|| {
                SubstrateError::NotFound(format!("generation '{gid}' not in journal"))
            })?;
            if closed != 0
                || gc_state == GcState::Draining.as_str()
                || gc_state == GcState::Deleted.as_str()
            {
                return Err(SubstrateError::GenerationClosed(gid.to_owned()));
            }
            tx.execute(
                "UPDATE generations SET local_ref_count = ?1, gc_state = 'Active' WHERE generation_id = ?2",
                params![refs.saturating_add(1), gid],
            )?;
            Ok(())
        };

        inc_ref(&tx, sealed_gen_id)?;
        inc_ref(&tx, family_baseline_id)?;
        for anc in ancestor_gen_ids {
            inc_ref(&tx, anc)?;
        }

        tx.execute(
            "INSERT INTO generations (
                generation_id, parent_generation_id, family_baseline_id, storage_path,
                local_ref_count, gc_state, closed_for_new_refs, effective_mount_options,
                permit_id, created_at_ms, deleted_at_ms
             ) VALUES (?1, ?2, ?3, ?4, 1, 'Active', 0, ?5, NULL, ?6, NULL)",
            params![
                parent_next_gen,
                sealed_gen_id,
                family_baseline_id,
                parent_gen_dir.to_string_lossy().as_ref(),
                parent_opts,
                ts,
            ],
        )?;
        tx.execute(
            "INSERT INTO generations (
                generation_id, parent_generation_id, family_baseline_id, storage_path,
                local_ref_count, gc_state, closed_for_new_refs, effective_mount_options,
                permit_id, created_at_ms, deleted_at_ms
             ) VALUES (?1, ?2, ?3, ?4, 1, 'Active', 0, ?5, NULL, ?6, NULL)",
            params![
                child_gen,
                sealed_gen_id,
                family_baseline_id,
                child_gen_dir.to_string_lossy().as_ref(),
                child_opts,
                ts,
            ],
        )?;

        tx.execute(
            "DELETE FROM active_mounts WHERE capsule_id = ?1",
            params![parent_id.0],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO active_mounts
             (mount_id, capsule_id, generation_id, mount_point, mount_options, read_only)
             VALUES (?1, ?2, ?3, ?4, ?5, 0)",
            params![
                format!("mnt_{}", parent_id.0),
                parent_id.0,
                parent_next_gen,
                parent_merged.to_string_lossy().as_ref(),
                parent_opts,
            ],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO active_mounts
             (mount_id, capsule_id, generation_id, mount_point, mount_options, read_only)
             VALUES (?1, ?2, ?3, ?4, ?5, 0)",
            params![
                format!("mnt_{}", child_id.0),
                child_id.0,
                child_gen,
                child_merged.to_string_lossy().as_ref(),
                child_opts,
            ],
        )?;

        tx.commit()?;
        Ok(())
    }

    /// Atomically updates generation refcounts, parent next generation, and `N` child generations
    /// & mounts for a native single-seal `fork_many(N)` cut in ONE SQLite WAL FULL transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn record_fork_many_branched(
        &self,
        parent_id: &CapsuleId,
        sealed_gen_id: &str,
        family_baseline_id: &str,
        ancestor_gen_ids: &[String],
        parent_next_gen: Option<(&str, &Path, &Path, &str)>,
        children: &[(CapsuleId, String, PathBuf, PathBuf, String)],
    ) -> Result<(), SubstrateError> {
        self.commit_overlay_generations(parent_id, sealed_gen_id, family_baseline_id,
            ancestor_gen_ids, parent_next_gen, children, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_overlay_generations(
        &self,
        parent_id: &CapsuleId,
        sealed_gen_id: &str,
        family_baseline_id: &str,
        ancestor_gen_ids: &[String],
        parent_next_gen: Option<(&str, &Path, &Path, &str)>,
        children: &[(CapsuleId, String, PathBuf, PathBuf, String)],
        parent_branch: Option<&BranchStorageInfo>,
    ) -> Result<(), SubstrateError> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        let ts = now_ms();
        let added_refs = children.len() as i64;

        if let Some(branch) = parent_branch {
            let branch_json = serde_json::to_string(branch).map_err(|e| SubstrateError::Journal(e.to_string()))?;
            tx.execute("UPDATE capsules SET branch_json=?1, updated_at_ms=?2 WHERE capsule_id=?3",
                params![branch_json, ts, parent_id.0])?;
            tx.execute("DELETE FROM overlay_cut_intents WHERE parent_id=?1", params![parent_id.0])?;
        }

        let inc_ref_by =
            |tx: &rusqlite::Transaction<'_>, gid: &str, delta: i64| -> Result<(), SubstrateError> {
                if delta == 0 {
                    return Ok(());
                }
                let row: Option<(i64, i64, String)> = tx
                    .query_row(
                        "SELECT local_ref_count, closed_for_new_refs, gc_state FROM generations WHERE generation_id = ?1",
                        params![gid],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()?;
                let (refs, closed, gc_state) = row.ok_or_else(|| {
                    SubstrateError::NotFound(format!("generation '{gid}' not in journal"))
                })?;
                if closed != 0
                    || gc_state == GcState::Draining.as_str()
                    || gc_state == GcState::Deleted.as_str()
                {
                    return Err(SubstrateError::GenerationClosed(gid.to_owned()));
                }
                tx.execute(
                    "UPDATE generations SET local_ref_count = ?1, gc_state = 'Active' WHERE generation_id = ?2",
                    params![refs.saturating_add(delta), gid],
                )?;
                Ok(())
            };

        inc_ref_by(&tx, sealed_gen_id, added_refs)?;
        inc_ref_by(&tx, family_baseline_id, added_refs)?;
        for anc in ancestor_gen_ids {
            inc_ref_by(&tx, anc, added_refs)?;
        }

        if let Some((p_gen, p_dir, p_merged, p_opts)) = parent_next_gen {
            tx.execute(
                "INSERT INTO generations (
                    generation_id, parent_generation_id, family_baseline_id, storage_path,
                    local_ref_count, gc_state, closed_for_new_refs, effective_mount_options,
                    permit_id, created_at_ms, deleted_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, 1, 'Active', 0, ?5, NULL, ?6, NULL)",
                params![
                    p_gen,
                    sealed_gen_id,
                    family_baseline_id,
                    p_dir.to_string_lossy().as_ref(),
                    p_opts,
                    ts,
                ],
            )?;
            tx.execute(
                "DELETE FROM active_mounts WHERE capsule_id = ?1",
                params![parent_id.0],
            )?;
            tx.execute(
                "INSERT OR REPLACE INTO active_mounts
                 (mount_id, capsule_id, generation_id, mount_point, mount_options, read_only)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0)",
                params![
                    format!("mnt_{}", parent_id.0),
                    parent_id.0,
                    p_gen,
                    p_merged.to_string_lossy().as_ref(),
                    p_opts,
                ],
            )?;
        }

        for (child_id, child_gen, child_dir, child_merged, child_opts) in children {
            tx.execute(
                "INSERT INTO generations (
                    generation_id, parent_generation_id, family_baseline_id, storage_path,
                    local_ref_count, gc_state, closed_for_new_refs, effective_mount_options,
                    permit_id, created_at_ms, deleted_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, 1, 'Active', 0, ?5, NULL, ?6, NULL)",
                params![
                    child_gen,
                    sealed_gen_id,
                    family_baseline_id,
                    child_dir.to_string_lossy().as_ref(),
                    child_opts,
                    ts,
                ],
            )?;
            tx.execute(
                "INSERT OR REPLACE INTO active_mounts
                 (mount_id, capsule_id, generation_id, mount_point, mount_options, read_only)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0)",
                params![
                    format!("mnt_{}", child_id.0),
                    child_id.0,
                    child_gen,
                    child_merged.to_string_lossy().as_ref(),
                    child_opts,
                ],
            )?;
        }

        tx.commit()?;
        Ok(())
    }

    /// Atomically persists `fork_many(N)` generation refcounts, mounts, AND `dm_thin_volumes`
    /// metadata inside ONE single SQLite `WAL FULL` transaction (eliminating redundant `fdatasync`s
    /// on the `DmThinBackend` hot Fork path while closing crash-recovery half-write windows).
    #[allow(clippy::too_many_arguments)]
    pub fn record_fork_many_branched_with_dm_thin(
        &self,
        parent_id: &CapsuleId,
        sealed_gen_id: &str,
        family_baseline_id: &str,
        ancestor_gen_ids: &[String],
        parent_next_gen: Option<(&str, &Path, &Path, &str)>,
        children: &[(CapsuleId, String, PathBuf, PathBuf, String)],
        pool_name: &str,
        pool_tx_id: u64,
        sectors: u64,
        dm_children: &[(String, u32, String)],
    ) -> Result<(), SubstrateError> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        let ts = now_ms();
        let added_refs = children.len() as i64;

        let inc_ref_by =
            |tx: &rusqlite::Transaction<'_>, gid: &str, delta: i64| -> Result<(), SubstrateError> {
                if delta == 0 {
                    return Ok(());
                }
                let row: Option<(i64, i64, String)> = tx
                    .query_row(
                        "SELECT local_ref_count, closed_for_new_refs, gc_state FROM generations WHERE generation_id = ?1",
                        params![gid],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()?;
                let (refs, closed, gc_state) = row.ok_or_else(|| {
                    SubstrateError::NotFound(format!("generation '{gid}' not in journal"))
                })?;
                if closed != 0
                    || gc_state == GcState::Draining.as_str()
                    || gc_state == GcState::Deleted.as_str()
                {
                    return Err(SubstrateError::GenerationClosed(gid.to_owned()));
                }
                tx.execute(
                    "UPDATE generations SET local_ref_count = ?1, gc_state = 'Active' WHERE generation_id = ?2",
                    params![refs.saturating_add(delta), gid],
                )?;
                Ok(())
            };

        inc_ref_by(&tx, sealed_gen_id, added_refs)?;
        inc_ref_by(&tx, family_baseline_id, added_refs)?;
        for anc in ancestor_gen_ids {
            inc_ref_by(&tx, anc, added_refs)?;
        }

        if let Some((p_gen, p_dir, p_merged, p_opts)) = parent_next_gen {
            tx.execute(
                "INSERT INTO generations (
                    generation_id, parent_generation_id, family_baseline_id, storage_path,
                    local_ref_count, gc_state, closed_for_new_refs, effective_mount_options,
                    permit_id, created_at_ms, deleted_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, 1, 'Active', 0, ?5, NULL, ?6, NULL)",
                params![
                    p_gen,
                    sealed_gen_id,
                    family_baseline_id,
                    p_dir.to_string_lossy().as_ref(),
                    p_opts,
                    ts,
                ],
            )?;
            tx.execute(
                "DELETE FROM active_mounts WHERE capsule_id = ?1",
                params![parent_id.0],
            )?;
            tx.execute(
                "INSERT OR REPLACE INTO active_mounts
                 (mount_id, capsule_id, generation_id, mount_point, mount_options, read_only)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0)",
                params![
                    format!("mnt_{}", parent_id.0),
                    parent_id.0,
                    p_gen,
                    p_merged.to_string_lossy().as_ref(),
                    p_opts,
                ],
            )?;
        }

        for (child_id, child_gen, child_dir, child_merged, child_opts) in children {
            tx.execute(
                "INSERT INTO generations (
                    generation_id, parent_generation_id, family_baseline_id, storage_path,
                    local_ref_count, gc_state, closed_for_new_refs, effective_mount_options,
                    permit_id, created_at_ms, deleted_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, 1, 'Active', 0, ?5, NULL, ?6, NULL)",
                params![
                    child_gen,
                    sealed_gen_id,
                    family_baseline_id,
                    child_dir.to_string_lossy().as_ref(),
                    child_opts,
                    ts,
                ],
            )?;
            tx.execute(
                "INSERT OR REPLACE INTO active_mounts
                 (mount_id, capsule_id, generation_id, mount_point, mount_options, read_only)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0)",
                params![
                    format!("mnt_{}", child_id.0),
                    child_id.0,
                    child_gen,
                    child_merged.to_string_lossy().as_ref(),
                    child_opts,
                ],
            )?;
        }

        for (gen_id, thin_id, dm_device_name) in dm_children {
            tx.execute(
                "INSERT OR REPLACE INTO dm_thin_volumes
                 (generation_id, pool_name, thin_id, dm_device_name, pool_tx_id, sectors, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    gen_id,
                    pool_name,
                    *thin_id as i64,
                    dm_device_name,
                    pool_tx_id as i64,
                    sectors as i64,
                    ts,
                ],
            )?;
        }

        tx.commit()?;
        Ok(())
    }

    pub fn record_dm_thin_volume(
        &self,
        generation_id: &str,
        pool_name: &str,
        thin_id: u32,
        dm_device_name: &str,
        pool_tx_id: u64,
        sectors: u64,
    ) -> Result<(), SubstrateError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT OR REPLACE INTO dm_thin_volumes
             (generation_id, pool_name, thin_id, dm_device_name, pool_tx_id, sectors, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                generation_id,
                pool_name,
                thin_id as i64,
                dm_device_name,
                pool_tx_id as i64,
                sectors as i64,
                now_ms(),
            ],
        )?;
        Ok(())
    }

    pub fn get_dm_thin_volume(
        &self,
        generation_id: &str,
    ) -> Result<Option<DmThinVolumeRecord>, SubstrateError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let row = conn
            .query_row(
                "SELECT pool_name, thin_id, dm_device_name, pool_tx_id, sectors
                 FROM dm_thin_volumes WHERE generation_id = ?1",
                params![generation_id],
                |r| {
                    Ok(DmThinVolumeRecord {
                        pool_name: r.get(0)?,
                        thin_id: r.get::<_, i64>(1)?.max(0) as u32,
                        dm_device_name: r.get(2)?,
                        pool_tx_id: r.get::<_, i64>(3)?.max(0) as u64,
                        sectors: r.get::<_, i64>(4)?.max(0) as u64,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn max_dm_thin_id(&self, pool_name: &str) -> Result<u32, SubstrateError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let val: Option<i64> = conn
            .query_row(
                "SELECT MAX(thin_id) FROM dm_thin_volumes WHERE pool_name = ?1",
                params![pool_name],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        Ok(val.unwrap_or(0).max(0) as u32)
    }

    /// Atomically marks a capsule `Released`, removes its active mounts, and decrements
    /// generation/ancestor/baseline local refs in ONE SQLite WAL FULL transaction.
    pub fn record_capsule_released_atomic(
        &self,
        rec: &JournalCapsuleRecord,
        generation_ids: &[&str],
    ) -> Result<Vec<String>, SubstrateError> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        let ts = now_ms();

        let branch_json = serde_json::to_string(&rec.branch)
            .map_err(|e| SubstrateError::Journal(e.to_string()))?;
        let ckpt_json = rec
            .last_checkpoint
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| SubstrateError::Journal(e.to_string()))?;
        let lc_json = serde_json::to_string(&rec.lifecycle)
            .map_err(|e| SubstrateError::Journal(e.to_string()))?;
        tx.execute(
            "INSERT INTO capsules (
                capsule_id, namespace, epoch, budget_pool_id, lifecycle,
                branch_json, checkpoint_json, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(capsule_id) DO UPDATE SET
                epoch = excluded.epoch,
                lifecycle = excluded.lifecycle,
                branch_json = excluded.branch_json,
                checkpoint_json = excluded.checkpoint_json,
                updated_at_ms = excluded.updated_at_ms",
            params![
                rec.capsule_id.0,
                rec.namespace.0,
                rec.epoch.0 as i64,
                rec.budget_pool_id.0,
                lc_json,
                branch_json,
                ckpt_json,
                ts,
            ],
        )?;
        let mounts_removed = tx.execute(
            "DELETE FROM active_mounts WHERE capsule_id = ?1",
            params![rec.capsule_id.0],
        )?;
        if mounts_removed == 0 {
            tx.commit()?;
            return Ok(Vec::new());
        }
        let mut unpinned = Vec::new();
        for &gid in generation_ids {
            let row: Option<(i64, String)> = tx
                .query_row(
                    "SELECT local_ref_count, gc_state FROM generations WHERE generation_id = ?1",
                    params![gid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((refs, current_state)) = row else {
                continue;
            };
            if current_state == GcState::Deleted.as_str() {
                continue;
            }
            let next = refs.saturating_sub(1);
            let next_state = if next == 0 {
                if current_state == GcState::Draining.as_str() {
                    GcState::Draining
                } else {
                    GcState::LocallyUnpinned
                }
            } else {
                GcState::Active
            };
            tx.execute(
                "UPDATE generations SET local_ref_count = ?1, gc_state = ?2 WHERE generation_id = ?3",
                params![next, next_state.as_str(), gid],
            )?;
            if next_state == GcState::LocallyUnpinned {
                unpinned.push(gid.to_owned());
            }
        }
        tx.commit()?;
        Ok(unpinned)
    }

    /// Atomically marks the capsule `Released`, removes its active mounts, and decrements its
    /// generation/ancestor/baseline refs in ONE SQLite WAL FULL transaction. Returns generation
    /// IDs that became `LocallyUnpinned`.
    pub fn record_branch_released(
        &self,
        capsule_id: &CapsuleId,
        generation_ids: &[&str],
    ) -> Result<Vec<String>, SubstrateError> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        let ts = now_ms();
        let released_json = serde_json::to_string(&CapsuleLifecycle::Released)
            .map_err(|e| SubstrateError::Journal(e.to_string()))?;
        tx.execute(
            "UPDATE capsules SET lifecycle = ?1, updated_at_ms = ?2 WHERE capsule_id = ?3",
            params![released_json, ts, capsule_id.0],
        )?;
        let mounts_removed = tx.execute(
            "DELETE FROM active_mounts WHERE capsule_id = ?1",
            params![capsule_id.0],
        )?;
        if mounts_removed == 0 {
            tx.commit()?;
            return Ok(Vec::new());
        }
        let mut unpinned = Vec::new();
        for &gid in generation_ids {
            let row: Option<(i64, String)> = tx
                .query_row(
                    "SELECT local_ref_count, gc_state FROM generations WHERE generation_id = ?1",
                    params![gid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((refs, current_state)) = row else {
                continue;
            };
            if current_state == GcState::Deleted.as_str() {
                continue;
            }
            let next = refs.saturating_sub(1);
            let next_state = if next == 0 {
                if current_state == GcState::Draining.as_str() {
                    GcState::Draining
                } else {
                    GcState::LocallyUnpinned
                }
            } else {
                GcState::Active
            };
            tx.execute(
                "UPDATE generations SET local_ref_count = ?1, gc_state = ?2 WHERE generation_id = ?3",
                params![next, next_state.as_str(), gid],
            )?;
            if next_state == GcState::LocallyUnpinned {
                unpinned.push(gid.to_owned());
            }
        }
        tx.commit()?;
        Ok(unpinned)
    }

    /// Atomically persists parent capsule, child capsule, and fork_op state in ONE SQLite WAL FULL
    /// transaction (stronger crash atomicity and avoids redundant WAL fsyncs).
    pub fn record_fork_state_atomic(
        &self,
        parent: Option<&JournalCapsuleRecord>,
        child: Option<&JournalCapsuleRecord>,
        fork_op: &JournalForkRecord,
    ) -> Result<(), SubstrateError> {
        self.record_fork_state_with_spec(parent, child, fork_op, None)
    }

    pub fn record_fork_state_with_spec(
        &self,
        parent: Option<&JournalCapsuleRecord>,
        child: Option<&JournalCapsuleRecord>,
        fork_op: &JournalForkRecord,
        child_spec: Option<&karyon_schema::CapsuleSpec>,
    ) -> Result<(), SubstrateError> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        let ts = now_ms();
        for rec in [parent, child].into_iter().flatten() {
            Self::write_capsule(&tx, rec, ts)?;
        }
        if let (Some(rec), Some(spec)) = (child, child_spec) {
            Self::write_runtime_spec(&tx, &rec.capsule_id, spec)?;
        }

        tx.execute(
            "INSERT INTO fork_ops (
                namespace, request_id, parent_id, child_id, parent_epoch,
                sealed_generation_id, parent_next_generation_id, child_generation_id,
                stage, receipt_json, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(namespace, request_id) DO UPDATE SET
                sealed_generation_id = COALESCE(excluded.sealed_generation_id, fork_ops.sealed_generation_id),
                parent_next_generation_id = COALESCE(excluded.parent_next_generation_id, fork_ops.parent_next_generation_id),
                child_generation_id = COALESCE(excluded.child_generation_id, fork_ops.child_generation_id),
                stage = excluded.stage,
                receipt_json = COALESCE(excluded.receipt_json, fork_ops.receipt_json),
                updated_at_ms = excluded.updated_at_ms",
            params![
                fork_op.fork_key.namespace.0,
                fork_op.fork_key.request_id,
                fork_op.parent_id.0,
                fork_op.child_id.0,
                fork_op.parent_epoch.0 as i64,
                fork_op.sealed_generation_id,
                fork_op.parent_next_generation_id,
                fork_op.child_generation_id,
                fork_op.stage,
                fork_op.receipt_json,
                ts,
            ],
        )?;

        tx.commit()?;
        Ok(())
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
