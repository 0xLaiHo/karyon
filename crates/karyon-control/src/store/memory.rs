use super::{CommandOutput, Connection, ControlCommand, ControlError, StateEngine};
use rusqlite::backup::{Backup, StepResult};
use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::Instant;

const MAX_BATCHES: u64 = 4096;
const MAX_BYTES: usize = 32 * 1024 * 1024;
const MERGE_BYTES: usize = 512 * 1024;

pub(super) type Outcome = Result<CommandOutput, ControlError>;
pub(super) type Commands = Vec<(ControlCommand, i64)>;

struct Batch {
    commands: Commands,
    expected: Vec<Outcome>,
    position: String,
    membership: Option<String>,
    bytes: usize,
    since: Instant,
}

#[derive(Default)]
struct Queue {
    pending: VecDeque<Batch>,
    sent: u64,
    done: u64,
    bytes: usize,
    stopping: bool,
    error: Option<ControlError>,
}

impl Queue {
    fn check(&self) -> Result<(), ControlError> {
        if let Some(error) = &self.error {
            return Err(error.clone());
        }
        if self.stopping {
            return Err(ControlError::NodeUnavailable("projection stopped".into()));
        }
        Ok(())
    }
}

#[derive(Default)]
struct Progress {
    queue: Mutex<Queue>,
    changed: Condvar,
}

impl Progress {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn wait<'a>(&self, queue: MutexGuard<'a, Queue>) -> MutexGuard<'a, Queue> {
        self.changed.wait(queue).unwrap_or_else(|e| e.into_inner())
    }

    fn fail(&self, error: ControlError) -> ControlError {
        tracing::error!(%error, "Raft projection halted");
        let mut queue = self.lock();
        queue.error = Some(error.clone());
        queue.pending.clear();
        self.changed.notify_all();
        error
    }

    fn drain(&self) -> Result<(), ControlError> {
        let mut q = self.lock();
        let target = q.sent;
        while q.done < target {
            q.check()?;
            q = self.wait(q);
        }
        q.check()
    }

    fn run(&self, disk: &StateEngine) -> Result<(), ControlError> {
        loop {
            let mut q = self.lock();
            while q.pending.is_empty() && !q.stopping && q.error.is_none() {
                q = self.wait(q);
            }
            let Some(mut batch) = q.pending.pop_front() else {
                return Ok(());
            };
            let mut n = 1;
            while batch.membership.is_none()
                && n < 64
                && q.pending.front().is_some_and(|next| {
                    next.membership.is_none() && batch.bytes + next.bytes <= MERGE_BYTES
                })
            {
                let Some(next) = q.pending.pop_front() else {
                    break;
                };
                batch.commands.extend(next.commands);
                batch.expected.extend(next.expected);
                batch.position = next.position;
                batch.bytes += next.bytes;
                n += 1;
            }
            let outstanding = q.bytes;
            drop(q);
            let mut trace = crate::raft::timing::ProjectionTrace::start(
                &batch.position,
                batch.since,
                outstanding,
            );
            let mut writer = disk.writer_traced(trace.as_mut())?;
            disk.execute_batch(
                &mut writer,
                batch.commands.into_iter(),
                Some(&batch.position),
                batch.membership.as_deref(),
                Some(&batch.expected),
                |stage| {
                    if let Some(t) = &mut trace {
                        t.mark(stage)
                    }
                },
            )?;
            drop(writer);
            let mut q = self.lock();
            q.done += n;
            q.bytes -= batch.bytes;
            self.changed.notify_all();
        }
    }
}

pub(super) struct Projector {
    disk: Arc<StateEngine>,
    progress: Arc<Progress>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl Projector {
    fn start(disk: Arc<StateEngine>) -> Result<Self, ControlError> {
        let progress = Arc::new(Progress::default());
        let worker = progress.clone();
        let db = disk.clone();
        let handle = thread::Builder::new()
            .name("raft-projection".into())
            .spawn(move || {
                let result =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| worker.run(&db)));
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        worker.fail(error);
                    }
                    Err(_) => {
                        worker.fail(ControlError::InvalidState("projection panicked".into()));
                    }
                }
            })?;
        Ok(Self {
            disk,
            progress,
            handle: Mutex::new(Some(handle)),
        })
    }

    pub(super) fn request_stop(&self) {
        self.disk.request_checkpoint_stop();
    }

    pub(super) fn stop(&self) {
        self.request_stop();
        self.progress.lock().stopping = true;
        self.progress.changed.notify_all();
        if let Some(worker) = self.handle.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = worker.join();
        }
        self.disk.stop_checkpoint();
    }

    pub(super) fn check(&self) -> Result<(), ControlError> {
        self.progress.lock().check()
    }

    pub(super) fn read<T>(
        &self,
        query: impl FnOnce(&StateEngine) -> Result<T, ControlError>,
    ) -> Result<T, ControlError> {
        self.progress.drain()?;
        let value = query(&self.disk);
        // data_version is connection-local. Check it on the original writer
        // after unpinning the read view, before returning or publishing bytes.
        self.disk
            .with_conn(|db| self.disk.verify_disk_owner(db))
            .map_err(|e| self.progress.fail(e))?;
        self.check()?;
        value
    }

    pub(super) fn caught_up(&self) -> Result<bool, ControlError> {
        let q = self.progress.lock();
        q.check()?;
        Ok(q.sent == q.done)
    }

    pub(super) fn enqueue(
        &self,
        commands: Commands,
        expected: &[Outcome],
        position: &str,
        membership: Option<&str>,
    ) -> Result<(), ControlError> {
        let mut size = Size(
            std::mem::size_of_val(commands.as_slice())
                + std::mem::size_of_val(expected)
                + position.len()
                + membership.map_or(0, str::len),
        );
        for (entry, result) in commands.iter().zip(expected) {
            if let (
                ControlCommand::CreateBudgetPools { pools },
                Ok(CommandOutput::BudgetPoolsCreated { pools: states }),
            ) = (&entry.0, result)
            {
                size.0 += pools.capacity() * std::mem::size_of::<karyon_schema::BudgetPoolSpec>()
                    + std::mem::size_of_val(states.as_slice());
                for pool in pools {
                    size.0 += pool.pool_id.0.capacity()
                        + pool.namespace.0.capacity()
                        + pool.pricing_version.capacity();
                }
                for pool in states {
                    size.0 +=
                        pool.pool_id.0.len() + pool.namespace.0.len() + pool.pricing_version.len();
                }
            } else {
                serde_json::to_writer(&mut size, &(entry, result))
                    .map_err(|e| self.progress.fail(e.into()))?;
            }
        }
        let expected = expected.to_vec();
        let mut q = self.progress.lock();
        // One oversized committed batch is allowed alone and must drain before returning.
        while q.sent != q.done
            && (q.sent - q.done >= MAX_BATCHES || q.bytes.saturating_add(size.0) > MAX_BYTES)
        {
            q.check()?;
            q = self.progress.wait(q);
        }
        q.check()?;
        q.pending.push_back(Batch {
            commands,
            expected,
            position: position.into(),
            membership: membership.map(str::to_owned),
            bytes: size.0,
            since: Instant::now(),
        });
        q.sent += 1;
        q.bytes += size.0;
        drop(q);
        self.progress.changed.notify_all();
        // OpenRaft must recover the membership prefix even if committed is volatile.
        if membership.is_some() || size.0 > MAX_BYTES {
            self.progress.drain()?;
        }
        Ok(())
    }
}

impl Drop for Projector {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Size(usize);

impl std::io::Write for Size {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(bytes.len());
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn load(disk: &StateEngine, memory: &mut Connection) -> Result<(), ControlError> {
    disk.with_conn(|db| {
        disk.verify_disk_owner(db)?;
        if Backup::new(db, memory)?.step(-1)? != StepResult::Done {
            return Err(ControlError::InvalidState(
                "incomplete in-memory projection".into(),
            ));
        }
        Ok(())
    })?;
    memory.execute_batch("PRAGMA journal_mode = MEMORY; PRAGMA foreign_keys = ON;")?;
    Ok(())
}

impl StateEngine {
    pub(super) fn in_memory(mut disk: Self) -> Result<Self, ControlError> {
        disk.external_version =
            Some(disk.with_conn(|db| Ok(db.query_row("PRAGMA data_version", [], |r| r.get(0))?))?);
        let mut conn = Connection::open_in_memory()?;
        load(&disk, &mut conn)?;
        Ok(Self {
            durability: disk.durability.clone(),
            raft_snapshot_root: disk.raft_snapshot_root.clone(),
            clock: disk.clock.clone(),
            backup_export: disk.backup_export.clone(),
            conn: Mutex::new(conn),
            pool_reader: None,
            full_sync: false,
            checkpoint: None,
            snapshot_changes: Mutex::default(),
            projector: Some(Projector::start(Arc::new(disk))?),
            external_version: None,
        })
    }

    pub(super) fn verify_disk_owner(&self, db: &Connection) -> Result<(), ControlError> {
        if let Some(version) = self.external_version {
            let actual: i64 = db
                .prepare_cached("PRAGMA data_version")?
                .query_row([], |row| row.get(0))?;
            if actual != version {
                return Err(ControlError::InvalidState(
                    "external write to Raft projection".into(),
                ));
            }
        }
        Ok(())
    }

    // Closures used by the blackboard and authentication may generate identifiers.
    // Run them exactly once, under the same ordering lock as memory apply and installs.
    pub(super) fn local_write<T>(
        &self,
        projector: &Projector,
        write: impl FnOnce(&Self) -> Result<T, ControlError>,
    ) -> Result<T, ControlError> {
        let mut memory = self.writer()?;
        projector.progress.drain()?;
        let result = write(&projector.disk);
        load(&projector.disk, &mut memory).map_err(|e| projector.progress.fail(e))?;
        result
    }
}

#[cfg(test)]
mod tests;
