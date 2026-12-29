use super::{
    DetachedShimClient, NodeError, ShimRpcRequest, ShimRpcResponse, read_msgpack_frame,
    write_msgpack_frame,
};
use karyon_substrate::ResidentNetwork;
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};
use serde::{Deserialize, Serialize};
use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::Mutex;
use std::time::Duration;
use tokio::io::Interest;
use tokio::net::UnixStream;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidentContainer {
    pub generation_id: String,
    pub pid1_host: u32,
    pub pid_ns_inode: u64,
    pub network: Option<ResidentNetwork>,
}

impl ResidentContainer {
    pub(crate) fn is_live(&self) -> io::Result<bool> {
        use std::os::unix::fs::MetadataExt;
        match std::fs::metadata(format!("/proc/{}/ns/pid", self.pid1_host)) {
            Ok(ns) => Ok(self.pid1_host > 1 && ns.ino() == self.pid_ns_inode),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err),
        }
    }
}

struct HeldContainer {
    record: Box<ResidentContainer>,
    _writer: OwnedFd,
    policy_links: Vec<OwnedFd>,
}

#[derive(Default)]
pub(super) struct ResidentKeeper(Mutex<Option<HeldContainer>>);

impl ResidentKeeper {
    pub(super) fn snapshot(&self) -> Option<Box<ResidentContainer>> {
        let guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        guard.as_ref().map(|held| held.record.clone())
    }

    pub(super) async fn accept(
        &self,
        stream: &UnixStream,
        record: Box<ResidentContainer>,
    ) -> io::Result<()> {
        let mut fds = tokio::time::timeout(Duration::from_secs(5), receive_fds(stream)).await??;
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if !record.is_live()? {
            return Err(io::Error::other(
                "resident PID 1 disappeared during handoff",
            ));
        }
        // A new container sends its writer first. Reattachment only replaces the
        // two policy links, after the new Broker destination has been installed.
        let links = if record.network.is_some() { 2 } else { 0 };
        if let Some(prior) = guard.as_mut() {
            if prior.record != record && prior.record.is_live()? {
                return Err(io::Error::other("cannot replace a live resident container"));
            }
            if prior.record == record && links == 2 && fds.len() == links {
                prior.policy_links = fds;
                return Ok(());
            }
        }
        if fds.len() != links + 1 {
            return Err(io::Error::other("incomplete resident handoff"));
        }
        *guard = Some(HeldContainer {
            record,
            _writer: fds.remove(0),
            policy_links: fds,
        });
        Ok(())
    }
}

impl DetachedShimClient {
    pub(crate) async fn hold_container(
        &self,
        resident: ResidentContainer,
        writer: Option<OwnedFd>,
        links: Option<[OwnedFd; 2]>,
    ) -> Result<(), NodeError> {
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut stream = UnixStream::connect(&self.sock_path).await?;
            if stream.peer_cred()?.pid() != Some(self.status.pid as i32) {
                return Err(NodeError::Shim(
                    "shim changed during container handoff".into(),
                ));
            }
            write_msgpack_frame(
                &mut stream,
                &ShimRpcRequest::HoldContainer {
                    instance_id: self.status.shim_instance_id.clone(),
                    resident: Box::new(resident),
                },
            )
            .await?;
            // Keep ancillary data on its own byte after the exact-length MessagePack frame.
            stream
                .async_io(Interest::WRITABLE, || {
                    let mut storage = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(3))];
                    let fds: Vec<_> = writer
                        .iter()
                        .chain(links.iter().flatten())
                        .map(AsFd::as_fd)
                        .collect();
                    let mut ancillary = SendAncillaryBuffer::new(&mut storage);
                    if !ancillary.push(SendAncillaryMessage::ScmRights(&fds))
                        || sendmsg(
                            &stream,
                            &[IoSlice::new(b"K")],
                            &mut ancillary,
                            SendFlags::NOSIGNAL,
                        )? != 1
                    {
                        return Err(io::Error::other("could not pass container keepalive"));
                    }
                    Ok(())
                })
                .await?;
            match read_msgpack_frame(&mut stream).await? {
                Some(ShimRpcResponse::Ok) => Ok(()),
                Some(ShimRpcResponse::Error { message }) => Err(NodeError::Shim(message)),
                _ => Err(NodeError::Shim(
                    "shim did not acknowledge container handoff".into(),
                )),
            }
        })
        .await
        .map_err(|_| NodeError::Shim("container handoff timed out".into()))?
    }
}

async fn receive_fds(stream: &UnixStream) -> io::Result<Vec<OwnedFd>> {
    stream
        .async_io(Interest::READABLE, || {
            let mut storage = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(3))];
            let mut ancillary = RecvAncillaryBuffer::new(&mut storage);
            let mut tag = [0u8];
            let msg = recvmsg(
                stream,
                &mut [IoSliceMut::new(&mut tag)],
                &mut ancillary,
                RecvFlags::CMSG_CLOEXEC,
            )?;
            if msg.bytes != 1 || tag != *b"K" || msg.flags.contains(ReturnFlags::CTRUNC) {
                return Err(io::Error::other("invalid container handoff"));
            }
            let mut received = Vec::new();
            for control in ancillary.drain() {
                if let RecvAncillaryMessage::ScmRights(fds) = control {
                    received.extend(fds);
                }
            }
            Ok(received)
        })
        .await
}

#[derive(Serialize, Deserialize)]
pub(super) struct LeaseWatch {
    pub journal: std::path::PathBuf,
    pub cgroup: std::path::PathBuf,
}

impl LeaseWatch {
    pub(super) fn start(self) -> Result<(), NodeError> {
        use karyon_substrate::NodeOperationalJournal;
        use std::io::Write;

        // Pin our own freezer, never a replacement cgroup at the same path.
        let mut freezer = std::fs::OpenOptions::new()
            .write(true)
            .open(self.cgroup.join("cgroup.freeze"))?;
        let pid = std::process::id().to_string();
        if !std::fs::read_to_string(self.cgroup.join("cgroup.procs"))?
            .lines()
            .any(|line| line == pid)
        {
            return Err(NodeError::Shim("shim is outside its lease cgroup".into()));
        }
        let (_, mut deadline) = NodeOperationalJournal::read_runtime_lease(&self.journal)?
            .ok_or_else(|| NodeError::Shim("missing Node lease".into()))?;
        tokio::spawn(async move {
            loop {
                // Only consult the durable renewal at the last known deadline. This also
                // works after SIGKILL, when no Node remains to poll the normal fencer.
                let remaining = deadline.saturating_sub(super::now_ms()).max(0);
                tokio::time::sleep(Duration::from_millis(remaining as u64)).await;
                let path = self.journal.clone();
                let read = tokio::task::spawn_blocking(move || {
                    NodeOperationalJournal::read_runtime_lease(&path)
                });
                if let Ok(Ok(Ok(Some((_, renewed))))) =
                    tokio::time::timeout(Duration::from_millis(500), read).await
                    && renewed > super::now_ms()
                {
                    deadline = renewed;
                    continue;
                }
                if freezer.write_all(b"1").is_err() {
                    // Exiting closes the supervisor pipe, forcing PID 1 to stop.
                    std::process::exit(1);
                }
                break;
            }
        });
        Ok(())
    }
}
