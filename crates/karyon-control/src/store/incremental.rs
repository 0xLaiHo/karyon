//! A disposable, verified SQLite image accelerates append-only Raft batches.
//! Recovery, transfer and purge depend only on the published full snapshot.
use super::{ControlCommand, ControlError, StateEngine};
use crate::raft::SnapshotPosition;
use rusqlite::{Connection, OpenFlags};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};

pub(super) const CACHE_PREFIX: &str = ".karyon-raft-cache-";

// Only the owner of the node directory may reap interrupted builds. Never
// descend into links, unrelated temporary directories or unknown contents.
pub(crate) fn reap_abandoned(root: &std::path::Path) -> io::Result<()> {
    for item in fs::read_dir(root)? {
        let item = item?;
        let Some(name) = item.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.strip_prefix(CACHE_PREFIX).is_some_and(|suffix| {
            suffix.len() == 6 && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
        }) || !item.file_type()?.is_dir()
        {
            continue;
        }
        for file in fs::read_dir(item.path())? {
            let file = file?;
            if file.file_type()?.is_file()
                && matches!(
                    file.file_name().to_str(),
                    Some(
                        "snapshot.sqlite"
                            | "snapshot.sqlite-journal"
                            | "snapshot.sqlite-wal"
                            | "snapshot.sqlite-shm"
                            | "cutpoint.sqlite"
                            | "cutpoint.sqlite-journal"
                            | "cutpoint.sqlite-wal"
                            | "cutpoint.sqlite-shm"
                    )
                )
            {
                fs::remove_file(file.path())?;
            }
        }
        if fs::read_dir(item.path())?.next().is_none() {
            fs::remove_dir(item.path())?;
        }
    }
    Ok(())
}

// The projection sequence changes once per successful command. A renewal
// also upserts a lease. Other writes, including idle materialization, prevent
// reuse unless all counted changes and all pool rowids still agree.
#[derive(Default)]
pub(super) struct Changes {
    pub(super) installs: u64,
    tracked: u64,
    pools: u64,
}

impl Changes {
    pub(super) fn record(&mut self, batch: Option<Batch>, actual: u64) {
        if let Some(batch) = batch
            && actual == batch.overhead + batch.pools
        {
            self.tracked += actual;
            self.pools += batch.pools;
        }
    }
}

pub(super) struct Batch {
    overhead: u64,
    pools: u64,
}

impl Batch {
    pub(super) fn new(commands: usize, membership: bool) -> Self {
        Self {
            overhead: 1 + commands as u64 + u64::from(membership),
            pools: 0,
        }
    }

    pub(super) fn track(mut self, cmd: &ControlCommand) -> Option<Self> {
        match cmd {
            ControlCommand::CreateBudgetPool { .. } => self.pools += 1,
            ControlCommand::CreateBudgetPools { pools } => self.pools += pools.len() as u64,
            ControlCommand::RenewNodeLease { .. } => self.overhead += 1,
            _ => return None,
        }
        Some(self)
    }
}

#[derive(PartialEq)]
struct Basis {
    external: u64,
    schema: i64,
    temp_schema: i64,
    installs: u64,
    untracked: u64,
    row_offset: i128,
}

pub(crate) struct SnapshotImage {
    dir: tempfile::TempDir,
    basis: Basis,
    digest: [u8; 32],
    rowids_verified: bool,
}

struct HashingReader {
    file: File,
    hash: Sha256,
}

impl Read for HashingReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.file.read(buf)?;
        self.hash.update(&buf[..n]);
        Ok(n)
    }
}

impl StateEngine {
    fn snapshot_basis(&self, live: &Connection) -> Result<Option<Basis>, ControlError> {
        let external = live.query_row("PRAGMA data_version", [], |r| r.get(0))?;
        let schema = live.query_row("PRAGMA schema_version", [], |r| r.get(0))?;
        let temp_schema = live.query_row("PRAGMA temp.schema_version", [], |r| r.get(0))?;
        let unsupported: bool = live.query_row(
            "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='trigger')
                OR EXISTS(SELECT 1 FROM sqlite_temp_schema WHERE type IN ('trigger','table','view'))
                OR EXISTS(SELECT 1 FROM pragma_database_list WHERE name NOT IN ('main','temp'))",
            [],
            |r| r.get(0),
        )?;
        if unsupported {
            return Ok(None);
        }
        let last: i64 = live.query_row(
            "SELECT COALESCE(MAX(rowid),0) FROM main.budget_pools",
            [],
            |r| r.get(0),
        )?;
        let changes = self
            .snapshot_changes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Ok(Some(Basis {
            external,
            schema,
            temp_schema,
            installs: changes.installs,
            untracked: live.total_changes() - changes.tracked,
            row_offset: i128::from(last) - i128::from(changes.pools),
        }))
    }

    fn advance_snapshot(&self, image: &SnapshotImage) -> Result<Option<usize>, ControlError> {
        let path = image.dir.path().join("snapshot.sqlite");
        // Ignore stale WAL/journal sidecars and damage to the private copy.
        if fs::read_dir(image.dir.path())?.count() != 1 || !path.symlink_metadata()?.is_file() {
            return Ok(None);
        }
        let mut hash = Sha256::new();
        io::copy(&mut File::open(&path)?, &mut hash)?;
        if <[u8; 32]>::from(hash.finalize()) != image.digest {
            return Ok(None);
        }
        let mut reader = Connection::open_with_flags(
            &self.durability.db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        reader.execute("ATTACH ? AS image", [path.to_string_lossy().as_ref()])?;
        reader.execute_batch("PRAGMA image.synchronous=OFF; PRAGMA image.secure_delete=ON;")?;
        self.prepare_snapshot_reader();
        let tx = reader.transaction()?;
        let supported = self.with_conn(|live| {
            // Pin the source while the projection writer is idle. No copying or
            // compression happens with the application mutex held.
            tx.query_row("SELECT count(*) FROM main.sqlite_schema", [], |_| Ok(()))?;
            Ok(self.snapshot_basis(live)?.as_ref() == Some(&image.basis))
        })?;
        if !supported {
            return Ok(None);
        }
        let prior: i64 = tx.query_row(
            "SELECT COALESCE(MAX(rowid),0) FROM image.budget_pools",
            [],
            |r| r.get(0),
        )?;
        let last: i64 = tx.query_row(
            "SELECT COALESCE(MAX(rowid),0) FROM main.budget_pools",
            [],
            |r| r.get(0),
        )?;
        // VACUUM can renumber implicit rowids. Establish equality of the
        // copied prefix once, then require a contiguous append on every step.
        if !image.rowids_verified
            && !tx.query_row(
                "SELECT (SELECT count(*) FROM image.budget_pools) =
                    (SELECT count(*) FROM main.budget_pools WHERE rowid<=?1)
                AND (SELECT COALESCE(MAX(rowid),0) FROM main.budget_pools WHERE rowid<=?1)=?1",
                [prior],
                |r| r.get::<_, bool>(0),
            )?
        {
            return Ok(None);
        }
        let copied = tx.execute(
            "INSERT INTO image.budget_pools(rowid,pool_id,namespace,max_cost_micro_usd,spent_micro_usd,held_micro_usd,pricing_version)
             SELECT rowid,pool_id,namespace,max_cost_micro_usd,spent_micro_usd,held_micro_usd,pricing_version
             FROM main.budget_pools WHERE rowid>?1",
            [prior],
        )?;
        if prior.checked_add(copied as i64) != Some(last) {
            return Ok(None);
        }
        tx.execute_batch(
            "DELETE FROM image.raft_meta;
             INSERT INTO image.raft_meta SELECT * FROM main.raft_meta;
             DELETE FROM image.node_leases;
             INSERT INTO image.node_leases SELECT * FROM main.node_leases;",
        )?;
        tx.commit()?;
        reader.close().map_err(|(_, e)| e)?;
        Ok(Some(copied))
    }

    pub(crate) fn write_incremental_snapshot(
        &self,
        cached: &mut Option<SnapshotImage>,
        output: impl Write,
    ) -> Result<SnapshotPosition, ControlError> {
        if let Some(p) = &self.projector {
            return p.read(|disk| disk.write_incremental_snapshot(cached, output));
        }
        let previous = cached.take();
        let (dir, basis, copied) = if let Some(image) = previous
            && let Ok(Some(rows)) = self.advance_snapshot(&image)
        {
            (image.dir, Some(image.basis), Some(rows))
        } else {
            let dir = self.snapshot_staging_dir(CACHE_PREFIX)?;
            let basis = self.with_conn(|live| self.snapshot_basis(live))?;
            self.vacuum_projection_into(&dir.path().join("snapshot.sqlite"))?;
            (dir, basis, None)
        };

        let path = dir.path().join("snapshot.sqlite");
        let image = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let position = SnapshotPosition::read(&image)?;
        let file = File::open(&path)?;
        let bytes = file.metadata()?.len();
        if bytes >= 4 * 1024 * 1024
            && let Some(basis) = basis
        {
            let mut input = HashingReader {
                file,
                hash: Sha256::new(),
            };
            zstd::stream::copy_encode(&mut input, output, 1)?;
            *cached = Some(SnapshotImage {
                dir,
                basis,
                digest: input.hash.finalize().into(),
                rowids_verified: copied.is_some(),
            });
        } else {
            zstd::stream::copy_encode(file, output, 1)?;
        }
        tracing::info!(incremental=copied.is_some(), pools_copied=?copied, applied_index=?position.last_applied.map(|id| id.index), bytes, "built Raft snapshot image");
        Ok(position)
    }
}

#[cfg(test)]
mod tests {
    use super::StateEngine;
    use karyon_schema::SystemClock;
    use std::sync::Arc;

    #[test]
    fn schema_changes_and_shadow_tables_disable_snapshot_reuse() {
        let root = tempfile::tempdir().unwrap();
        let engine =
            StateEngine::open(&root.path().join("control.sqlite"), Arc::new(SystemClock)).unwrap();
        engine
            .with_conn(|live| {
                let before = engine.snapshot_basis(live)?;
                assert!(before.is_some());
                live.execute_batch("CREATE TABLE extra(id INTEGER PRIMARY KEY)")?;
                assert!(engine.snapshot_basis(live)? != before);
                live.execute_batch(
                    "CREATE TRIGGER side_effect AFTER INSERT ON budget_pools
                     BEGIN INSERT INTO extra VALUES(NULL); END;",
                )?;
                assert!(engine.snapshot_basis(live)?.is_none());
                live.execute_batch("DROP TRIGGER side_effect; ATTACH ':memory:' AS other;")?;
                assert!(engine.snapshot_basis(live)?.is_none());
                live.execute_batch("DETACH other; CREATE TEMP TABLE budget_pools(rowid INTEGER);")?;
                assert!(engine.snapshot_basis(live)?.is_none());
                live.execute_batch("DROP TABLE temp.budget_pools")?;
                assert!(engine.snapshot_basis(live)?.is_some());
                Ok(())
            })
            .unwrap();
    }
}
