use crate::raft::KaryonRaftTypeConfig;
use openraft::storage::LogFlushed;
use std::io;
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot};

type WriteJob = Box<dyn FnOnce() + Send>;

#[derive(Clone)]
pub(super) struct Writer(mpsc::Sender<WriteJob>);

impl Writer {
    pub(super) fn start() -> io::Result<Self> {
        let (tx, mut rx) = mpsc::channel::<WriteJob>(1);
        std::thread::Builder::new()
            .name("raft-wal".into())
            .spawn(move || {
                while let Some(write) = rx.blocking_recv() {
                    write();
                }
            })?;
        Ok(Self(tx))
    }

    pub(super) async fn append(
        &self,
        callback: LogFlushed<KaryonRaftTypeConfig>,
        write: impl FnOnce() -> io::Result<()> + Send + 'static,
    ) -> io::Result<()> {
        self.run(move || {
            let result = write();
            callback.log_io_completed(match &result {
                Ok(()) => Ok(()),
                Err(err) => Err(io::Error::new(err.kind(), err.to_string())),
            });
            result
        })
        .await
    }

    pub(super) async fn run(
        &self,
        write: impl FnOnce() -> io::Result<()> + Send + 'static,
    ) -> io::Result<()> {
        let (done, result) = oneshot::channel();
        // Segment preparation and retirement use the submitting runtime.
        let runtime = Handle::current();
        self.0
            .send(Box::new(move || {
                let _guard = runtime.enter();
                let _ = done.send(write());
            }))
            .await
            .map_err(|_| io::Error::other("Raft WAL writer unavailable"))?;
        result
            .await
            .map_err(|_| io::Error::other("Raft WAL writer stopped during write"))?
    }
}
