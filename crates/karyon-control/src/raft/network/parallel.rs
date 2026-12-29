use super::{
    AppendEntriesRequest, AppendEntriesResponse, KaryonRaftTypeConfig, RaftRpcRequest,
    RaftRpcResponse, TcpRaftNetworkClient, append_window, encode_frame, read_frame, write_frame,
};
use std::io;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio::time::Instant;

type Append = AppendEntriesRequest<KaryonRaftTypeConfig>;
type Answer = Result<AppendEntriesResponse<u64>, super::RaftError<u64>>;

// Keep the original AppendEntries JSON shape: old nodes ignore the opt-in
// field, and a missing field always requests the original reply sequence.
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct WireAppend {
    pub(super) vote: openraft::Vote<u64>,
    prev_log_id: Option<openraft::LogId<u64>>,
    pub(super) entries: Vec<openraft::Entry<KaryonRaftTypeConfig>>,
    leader_commit: Option<openraft::LogId<u64>>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pair: bool,
}

impl From<Append> for WireAppend {
    fn from(a: Append) -> Self {
        Self {
            vote: a.vote,
            prev_log_id: a.prev_log_id,
            entries: a.entries,
            leader_commit: a.leader_commit,
            pair: false,
        }
    }
}

impl From<WireAppend> for Append {
    fn from(a: WireAppend) -> Self {
        Self {
            vote: a.vote,
            prev_log_id: a.prev_log_id,
            entries: a.entries,
            leader_commit: a.leader_commit,
        }
    }
}

fn position(id: openraft::LogId<u64>) -> [u64; 3] {
    [id.leader_id.term, id.leader_id.node_id, id.index]
}

pub(super) async fn serve_wire<S, F, A>(
    stream: &mut S,
    wire: WireAppend,
    append: F,
) -> io::Result<()>
where
    S: AsyncBufRead + AsyncWrite + Unpin,
    F: Fn(Append) -> A,
    A: Future<Output = Answer>,
{
    if !wire.pair {
        return serve_append(stream, wire.into(), append).await;
    }
    let [entry] = wire.entries.as_slice() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a single pending entry",
        ));
    };
    let id = entry.log_id;
    let vote = wire.vote;
    let commit = wire.leader_commit;
    // Queue data before the probe even if both frames arrive in one read.
    // An early failure has no success to combine. Leave any probe on the
    // normal path, preserving its independent vote check and reply order.
    let data = append(wire.into());
    tokio::pin!(data);
    let success = tokio::select! {
        biased;
        result = &mut data => match result {
            Ok(AppendEntriesResponse::Success) => true,
            other => return write_frame(stream, &RaftRpcResponse::AppendEntries(other)).await,
        },
        ready = stream.fill_buf() => { ready?; false },
    };
    let RaftRpcRequest::AppendEntries(next) = read_frame(stream).await? else {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "missing probe"));
    };
    if next.pair
        || !next.entries.is_empty()
        || next.vote != vote
        || next.prev_log_id != Some(id)
        || next.leader_commit != commit
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mismatched probe",
        ));
    }
    let (first, second) = if success {
        (
            Ok(AppendEntriesResponse::Success),
            append(next.into()).await,
        )
    } else {
        tokio::join!(data, append(next.into()))
    };
    if matches!(first, Ok(AppendEntriesResponse::Success))
        && matches!(second, Ok(AppendEntriesResponse::Success))
    {
        return write_frame(stream, &RaftRpcResponse::Paired(position(id))).await;
    }
    write_frame(stream, &RaftRpcResponse::AppendEntries(first)).await?;
    write_frame(stream, &RaftRpcResponse::AppendEntries(second)).await
}

fn probe_for(rpc: &Append) -> Option<Append> {
    let [entry] = rpc.entries.as_slice() else {
        return None;
    };
    Some(AppendEntriesRequest {
        vote: rpc.vote,
        prev_log_id: Some(entry.log_id),
        leader_commit: rpc.leader_commit,
        entries: Vec::new(),
    })
}

pub(super) async fn serve_append<S, F, A>(stream: &mut S, rpc: Append, append: F) -> io::Result<()>
where
    S: AsyncBufRead + AsyncWrite + Unpin,
    F: Fn(Append) -> A,
    A: Future<Output = Answer>,
{
    use RaftRpcResponse::AppendEntries;

    let Some(probe) = probe_for(&rpc) else {
        return write_frame(stream, &AppendEntries(append(rpc).await)).await;
    };
    let data = append(rpc);
    tokio::pin!(data);
    // Raft::append_entries enqueues on its first poll. Give the data request
    // priority, including when both frames arrived in one read. fill_buf is
    // cancel-safe and a short or unrelated frame stays on the ordinary path.
    let bytes = tokio::select! {
        biased;
        ack = &mut data => return write_frame(stream, &AppendEntries(ack)).await,
        ready = stream.fill_buf() => ready,
    };
    let expected = encode_frame(&RaftRpcRequest::AppendEntries(probe.clone().into()))?;
    if !bytes.is_ok_and(|buf| buf.starts_with(&expected)) {
        return write_frame(stream, &AppendEntries(data.await)).await;
    }
    stream.consume(expected.len());

    let confirm = append(probe);
    tokio::pin!(confirm);
    tokio::select! {
        biased;
        second = &mut confirm => {
            let mut replies = encode_frame(&AppendEntries(data.await))?;
            replies.extend_from_slice(&encode_frame(&AppendEntries(second))?);
            stream.write_all(&replies).await?;
            stream.flush().await
        }
        first = &mut data => {
            write_frame(stream, &AppendEntries(first)).await?;
            write_frame(stream, &AppendEntries(confirm.await)).await
        }
    }
}

impl TcpRaftNetworkClient {
    pub(super) async fn send_frames<S: AsyncBufRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        rpc: AppendEntriesRequest<KaryonRaftTypeConfig>,
        flushed: Option<oneshot::Receiver<()>>,
        soft_deadline: Instant,
    ) -> io::Result<RaftRpcResponse> {
        use AppendEntriesResponse::{Conflict, HigherVote, PartialSuccess, Success};
        use RaftRpcResponse::AppendEntries;

        let Some(mut flushed) = flushed else {
            return append_window(stream, rpc, soft_deadline).await;
        };
        let Some(probe) = probe_for(&rpc) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected one pending Raft entry",
            ));
        };
        let started = std::time::Instant::now();
        let id = rpc.entries[0].log_id;
        let cancelled = || io::Error::other("leader WAL flush cancelled");
        let pending = match flushed.try_recv() {
            Ok(()) => false,
            Err(oneshot::error::TryRecvError::Closed) => return Err(cancelled()),
            Err(oneshot::error::TryRecvError::Empty) => true,
        };
        let mut wire = WireAppend::from(rpc);
        wire.pair = pending;
        let mut request = RaftRpcRequest::AppendEntries(wire);
        let mut frame = encode_frame(&request)?;
        let early = pending && frame.len() <= 256 * 1024;
        if pending {
            if early {
                stream.write_all(&frame).await?;
                stream.flush().await?;
                super::super::timing::record(id, "early", started, self.target_node_id);
                frame = encode_frame(&RaftRpcRequest::AppendEntries(probe.into()))?;
            } else if let RaftRpcRequest::AppendEntries(ref mut r) = request {
                r.pair = false;
                frame = encode_frame(&request)?;
            }
            flushed.await.map_err(|_| cancelled())?;
        }
        if self
            .faults
            .is_blocked(self.source_node_id, self.target_node_id)
        {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "partition before Raft probe",
            ));
        }
        // The post-flush frame is either the original request or a probe
        // prepared during the flush. An early data ACK alone never suffices.
        stream.write_all(&frame).await?;
        stream.flush().await?;
        if early {
            super::super::timing::record(id, "probe", started, self.target_node_id);
        }
        let data = read_frame(stream).await?;
        if !early || matches!(data, AppendEntries(Ok(HigherVote(_)))) {
            return Ok(data);
        }
        let (data, confirmation) = match data {
            RaftRpcResponse::Paired(ack) if ack == position(id) => {
                if id.index % 128 == 0 {
                    super::super::timing::record(id, "paired", started, self.target_node_id);
                }
                (AppendEntries(Ok(Success)), AppendEntries(Ok(Success)))
            }
            RaftRpcResponse::Paired(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "wrong paired log id",
                ));
            }
            other => (other, read_frame(stream).await?),
        };
        match (data, confirmation) {
            (_, higher @ AppendEntries(Ok(HigherVote(_)))) => Ok(higher),
            (error @ AppendEntries(Err(_)), _) | (_, error @ AppendEntries(Err(_))) => Ok(error),
            (conflict @ AppendEntries(Ok(Conflict)), _) => Ok(conflict),
            (AppendEntries(Ok(Success)), AppendEntries(Ok(Success))) => {
                #[cfg(test)]
                if let Some(probe) = self.faults.fresh_probe.lock().unwrap().take() {
                    let _ = probe.send(id.index);
                }
                Ok(AppendEntries(Ok(Success)))
            }
            (_, AppendEntries(Ok(Conflict | PartialSuccess(_)))) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "peer did not confirm the new Raft entry",
            )),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected pipelined Raft response",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::ControlCommand;
    use crate::raft::group_commit::isolated_cluster;
    use karyon_schema::NodeId;
    use std::time::Duration;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn blocked_commit_notice_does_not_block_the_next_durable_majority() {
        let dir = tempfile::tempdir().unwrap();
        let nodes = isolated_cluster(dir.path(), 1, 0).await;
        let leader = &nodes[0];
        let voter = &nodes[1];
        let raft = leader.raft();
        raft.runtime_config().tick(false);
        leader.faults().heal_all();
        leader
            .faults()
            .block_link(leader.node_id(), nodes[2].node_id());
        let bound = Duration::from_secs(2);
        let write = |name: &str| ControlCommand::RegisterNode {
            node_id: NodeId::new(name.to_owned()),
            instance_id: name.to_owned(),
        };
        leader.propose(write("warm")).await.unwrap();
        let initial = leader.applied.borrow().last_applied.unwrap().index;
        voter
            .raft()
            .wait(Some(bound))
            .applied_index_at_least(Some(initial), "voter applied warmup")
            .await
            .unwrap();
        let (pause, held) = tokio::sync::oneshot::channel();
        leader
            .faults()
            .pause_heartbeat
            .lock()
            .unwrap()
            .insert(voter.node_id(), pause);
        leader.propose(write("first")).await.unwrap();
        let mut release = tokio::time::timeout(bound, held).await.unwrap().unwrap();
        assert_eq!(voter.applied.borrow().last_applied.unwrap().index, initial);
        // Only this voter can acknowledge. The second proposal must carry the
        // first commit and still obtain a durable response before returning.
        tokio::select! {
            biased;
            _ = release.closed() => panic!("next write waited for the commit notification timeout"),
            result = leader.propose(write("second")) => { result.unwrap(); }
        }
        assert_eq!(
            leader.applied.borrow().last_applied.unwrap().index,
            initial + 2
        );
        voter
            .raft()
            .wait(Some(bound))
            .applied_index_at_least(Some(initial + 1), "second append covered the first commit")
            .await
            .unwrap();
        release.send(()).unwrap();
        voter
            .raft()
            .wait(Some(bound))
            .applied_index_at_least(Some(initial + 2), "idle commit delivered after stall")
            .await
            .unwrap();
        for node in nodes {
            node.shutdown().await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stepping_down_cancels_the_previous_terms_blocked_commit_notice() {
        let dir = tempfile::tempdir().unwrap();
        let nodes = isolated_cluster(dir.path(), 1, 0).await;
        let leader = &nodes[0];
        let voter = &nodes[1];
        let raft = leader.raft();
        raft.runtime_config().tick(false);
        leader.faults().heal_all();
        leader
            .faults()
            .block_link(leader.node_id(), nodes[2].node_id());
        let (pause, held) = tokio::sync::oneshot::channel();
        leader
            .faults()
            .pause_heartbeat
            .lock()
            .unwrap()
            .insert(voter.node_id(), pause);
        leader
            .propose(ControlCommand::RegisterNode {
                node_id: NodeId::new("held"),
                instance_id: "held".into(),
            })
            .await
            .unwrap();
        let mut release = tokio::time::timeout(Duration::from_secs(2), held)
            .await
            .unwrap()
            .unwrap();
        let tip = leader.applied.borrow().last_applied;
        let vote =
            openraft::Vote::new_committed(leader.metrics().current_term + 1, voter.node_id());
        let reply = raft
            .append_entries(openraft::raft::AppendEntriesRequest {
                vote,
                prev_log_id: tip,
                entries: vec![],
                leader_commit: tip,
            })
            .await
            .unwrap();
        assert!(matches!(
            reply,
            openraft::raft::AppendEntriesResponse::Success
        ));
        // Earlier than the transport's 120 ms deadline, even without a subsequent election.
        tokio::time::timeout(Duration::from_millis(60), release.closed())
            .await
            .expect("retired leader kept sending commit notifications");
        for node in nodes {
            node.shutdown().await;
        }
    }

    async fn warmed_voter_pair(
        dir: &std::path::Path,
    ) -> (Vec<std::sync::Arc<crate::RaftControlNode>>, u64) {
        let nodes = isolated_cluster(dir, 1, 0).await;
        let leader = &nodes[0];
        let voter = &nodes[1];
        let raft = leader.raft();
        raft.runtime_config().tick(false);
        leader.faults().heal_all();
        leader
            .faults()
            .block_link(leader.node_id(), nodes[2].node_id());
        let bound = Duration::from_secs(2);
        leader
            .propose(ControlCommand::RegisterNode {
                node_id: NodeId::new("warm"),
                instance_id: "warm".into(),
            })
            .await
            .unwrap();
        let tip = leader.applied.borrow().last_applied.unwrap().index;
        voter
            .raft()
            .wait(Some(bound))
            .applied_index_at_least(Some(tip), "voter caught up")
            .await
            .unwrap();

        leader.faults().block_link(leader.node_id(), 4);
        (nodes, tip)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn membership_change_delivers_commit_on_established_voter_connections() {
        let dir = tempfile::tempdir().unwrap();
        let (nodes, tip) = warmed_voter_pair(dir.path()).await;
        let leader = &nodes[0];
        let voter = &nodes[1];
        let raft = leader.raft();
        let bound = Duration::from_secs(2);
        // Only this voter can form a majority and its listener now refuses new sockets.
        *leader.faults().refuse_dial.lock().unwrap() = Some((leader.node_id(), voter.node_id()));
        let learner = crate::raft::RaftPeerNode::new("127.0.0.1:1");
        let added = tokio::time::timeout(bound, raft.add_learner(4, learner, false))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(added.log_id.index, tip + 1);
        voter
            .raft()
            .wait(Some(bound))
            .applied_index_at_least(
                Some(tip + 1),
                "membership commit observed on the existing connection",
            )
            .await
            .unwrap();
        for node in nodes {
            node.shutdown().await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn membership_replication_overlaps_the_leader_flush_but_waits_for_a_fresh_probe() {
        let dir = tempfile::tempdir().unwrap();
        let (nodes, tip) = warmed_voter_pair(dir.path()).await;
        let (leader, voter) = (&nodes[0], &nodes[1]);
        let raft = leader.raft();
        let bound = Duration::from_secs(2);
        let (sync, waiting) = std::sync::mpsc::channel();
        *leader.parallel.lock().unwrap() = Some(waiting);
        let (probe, mut confirmed) = tokio::sync::oneshot::channel();
        *leader.faults().fresh_probe.lock().unwrap() = Some(probe);

        let learner = crate::raft::RaftPeerNode::new("127.0.0.1:1");
        let mut change = Box::pin(raft.add_learner(4, learner, false));
        assert!(futures::poll!(&mut change).is_pending());
        voter
            .raft()
            .wait(Some(bound))
            .metrics(
                |m| m.last_log_index == Some(tip + 1),
                "voter persisted membership before the leader synced",
            )
            .await
            .unwrap();
        assert_eq!(voter.metrics().last_applied.unwrap().index, tip);
        assert_eq!(leader.metrics().last_applied.unwrap().index, tip);
        assert!(futures::poll!(&mut confirmed).is_pending());
        assert!(futures::poll!(&mut change).is_pending());

        sync.send(()).unwrap();
        let added = tokio::time::timeout(bound, change).await.unwrap().unwrap();
        assert_eq!(added.log_id.index, tip + 1);
        assert_eq!(confirmed.try_recv().unwrap(), added.log_id.index);
        for node in nodes {
            node.shutdown().await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn membership_change_retains_an_inflight_write_on_the_established_voter_connection() {
        let dir = tempfile::tempdir().unwrap();
        let (nodes, tip) = warmed_voter_pair(dir.path()).await;
        let (leader, voter) = (&nodes[0], &nodes[1]);
        let raft = leader.raft();
        let bound = Duration::from_secs(2);
        *leader.faults().refuse_dial.lock().unwrap() = Some((leader.node_id(), voter.node_id()));

        // Hold the only quorum partner's reply after its WAL sync, while
        // the data socket is checked out and cannot transfer to a new worker.
        let (pause, held) = tokio::sync::oneshot::channel();
        *voter.completion_pause.lock().unwrap() = Some(pause);
        let command = ControlCommand::RegisterNode {
            node_id: NodeId::new("inflight"),
            instance_id: "inflight".into(),
        };
        let mut write = Box::pin(leader.group_commit.submit(command, None));
        assert!(futures::poll!(&mut write).is_pending());
        let reply = tokio::time::timeout(bound, held).await.unwrap().unwrap();

        let pause_data = || {
            let (pause, held) = tokio::sync::oneshot::channel();
            leader
                .faults()
                .pause_data
                .lock()
                .unwrap()
                .insert(voter.node_id(), pause);
            held
        };
        let mut next = pause_data();
        let learner = crate::raft::RaftPeerNode::new("127.0.0.1:1");
        let mut change = Box::pin(raft.add_learner(4, learner, false));
        assert!(futures::poll!(&mut change).is_pending());
        raft.wait(Some(bound))
            .metrics(
                |m| m.last_log_index == Some(tip + 2),
                "leader appended membership while the write ACK was held",
            )
            .await
            .unwrap();
        assert!(futures::poll!(&mut write).is_pending());
        assert!(futures::poll!(&mut next).is_pending());
        reply.send(()).unwrap();

        // The original ACK must commit the write before any further data
        // reaches this voter. Only one more data RPC may be needed.
        let send_membership = tokio::time::timeout(bound, next).await.unwrap().unwrap();
        let (index, _) = tokio::time::timeout(bound, write).await.unwrap().unwrap();
        assert_eq!(index, tip + 1);
        assert!(futures::poll!(&mut change).is_pending());
        let mut extra = pause_data();
        send_membership.send(()).unwrap();
        let added = tokio::time::timeout(bound, change).await.unwrap().unwrap();
        assert_eq!(added.log_id.index, tip + 2);
        voter
            .raft()
            .wait(Some(bound))
            .applied_index_at_least(Some(tip + 2), "voter applied membership")
            .await
            .unwrap();
        let applied = voter.state_engine().raft_position().unwrap();
        assert_eq!(applied.last_membership.log_id(), &Some(added.log_id));
        assert!(futures::poll!(&mut extra).is_pending());
        for node in nodes {
            node.shutdown().await;
        }
    }

    fn test_write(name: &str) -> crate::raft::RaftBatchRequest {
        crate::raft::RaftBatchRequest {
            commands: vec![crate::raft::TimestampedCommand {
                command: ControlCommand::RegisterNode {
                    node_id: NodeId::new(name.to_owned()),
                    instance_id: name.to_owned(),
                },
                timestamp_ms: 42,
            }],
        }
    }

    fn hold_voter_reply(
        voter: &crate::RaftControlNode,
    ) -> tokio::sync::oneshot::Receiver<tokio::sync::oneshot::Sender<()>> {
        let (pause, held) = tokio::sync::oneshot::channel();
        *voter.completion_pause.lock().unwrap() = Some(pause);
        held
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn writes_and_membership_replicate_before_local_sync_on_both_sides_of_a_change() {
        let dir = tempfile::tempdir().unwrap();
        let (nodes, tip) = warmed_voter_pair(dir.path()).await;
        let (leader, voter) = (&nodes[0], &nodes[1]);
        let raft = leader.raft();
        let bound = Duration::from_secs(2);
        let hold_sync = || {
            let (sync, waiting) = std::sync::mpsc::channel();
            *leader.parallel.lock().unwrap() = Some(waiting);
            sync
        };
        // The leader must start the next WAL before the previous voter ACK.
        // Its core is awaiting that WAL, so observe the writer directly.
        let wait_for_sync = async || {
            tokio::time::timeout(bound, async {
                while leader.parallel.lock().unwrap().is_some() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("leader parked the append behind the previous ACK");
        };
        let committed = async || {
            tokio::time::timeout(bound, raft.with_raft_state(|s| s.committed.unwrap().index))
                .await
                .expect("Raft core did not respond after local sync")
                .unwrap()
        };

        let held = hold_voter_reply(voter);
        let mut first = raft.client_write_ff(test_write("before")).await.unwrap();
        let ack_write = tokio::time::timeout(bound, held).await.unwrap().unwrap();
        assert_eq!(committed().await, tip);

        let sync_change = hold_sync();
        let held = hold_voter_reply(voter);
        let learner = crate::raft::RaftPeerNode::new("127.0.0.1:1");
        let mut change = Box::pin(raft.add_learner(4, learner, false));
        assert!(futures::poll!(&mut change).is_pending());
        wait_for_sync().await;
        assert!(futures::poll!(&mut first).is_pending());
        ack_write.send(()).unwrap();

        // The worker can now send the membership, even while local sync is held.
        let ack_change = tokio::time::timeout(bound, held)
            .await
            .expect("membership replication waited for leader sync")
            .unwrap();
        assert!(futures::poll!(&mut change).is_pending());
        sync_change.send(()).unwrap();
        let written = tokio::time::timeout(bound, first)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(written.log_id.index, tip + 1);
        assert_eq!(committed().await, tip + 1);

        let sync_write = hold_sync();
        let mut last = raft.client_write_ff(test_write("after")).await.unwrap();
        wait_for_sync().await;
        assert!(futures::poll!(&mut change).is_pending());
        ack_change.send(()).unwrap();
        voter
            .raft()
            .wait(Some(bound))
            .metrics(
                |m| m.last_log_index == Some(tip + 3),
                "voter persisted the next write before leader sync",
            )
            .await
            .unwrap();
        assert!(futures::poll!(&mut last).is_pending());
        sync_write.send(()).unwrap();
        let added = tokio::time::timeout(bound, change).await.unwrap().unwrap();
        assert_eq!(added.log_id.index, tip + 2);
        let written = tokio::time::timeout(bound, last)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(written.log_id.index, tip + 3);
        for node in nodes {
            node.shutdown().await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stalled_membership_allows_appends_but_rejects_conflicts_and_withholds_receipts() {
        use futures::FutureExt;
        use openraft::error::{ChangeMembershipError, ClientWriteError};

        let dir = tempfile::tempdir().unwrap();
        let (nodes, tip) = warmed_voter_pair(dir.path()).await;
        let (leader, voter) = (&nodes[0], &nodes[1]);
        let raft = leader.raft();
        let bound = Duration::from_secs(2);
        let log_ids = async || {
            let (logs, committed) = tokio::time::timeout(
                bound,
                raft.with_raft_state(|s| (s.log_ids.clone(), s.committed.unwrap().index)),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(committed, tip);
            logs
        };
        let held = hold_voter_reply(voter);
        let learner = crate::raft::RaftPeerNode::new("127.0.0.1:1");
        let mut change = Box::pin(raft.add_learner(4, learner.clone(), false));
        assert!(futures::poll!(&mut change).is_pending());
        let ack = tokio::time::timeout(bound, held).await.unwrap().unwrap();
        let membership = log_ids().await;

        let mut first = raft.client_write_ff(test_write("first")).await.unwrap();
        let after_first = log_ids().await;
        assert_ne!(after_first, membership);
        let mut second = raft.client_write_ff(test_write("second")).await.unwrap();
        let mut conflict = Box::pin(raft.add_learner(5, learner, false));
        let immediate = (&mut conflict).now_or_never();
        // The next FIFO request must see both appends and the conflict reply
        // while the only voter that can form a quorum is still paused.
        let after_second = log_ids().await;
        assert_ne!(after_second, after_first);
        let err = immediate
            .or_else(|| conflict.now_or_never())
            .expect("conflicting change was deferred")
            .unwrap_err();
        assert!(matches!(
            err.api_error(),
            Some(ClientWriteError::ChangeMembershipError(
                ChangeMembershipError::InProgress(_)
            ))
        ));

        // Ticks are disabled. No timer or quorum ACK is needed to append.
        raft.wait(Some(bound))
            .metrics(
                |m| m.last_log_index == Some(tip + 3),
                "both queued writes appended while membership was stalled",
            )
            .await
            .unwrap();
        let mut third = raft.client_write_ff(test_write("third")).await.unwrap();
        assert_ne!(log_ids().await, after_second);
        assert!(futures::poll!(&mut first).is_pending());
        assert!(futures::poll!(&mut second).is_pending());
        assert!(futures::poll!(&mut third).is_pending());
        assert!(futures::poll!(&mut change).is_pending());
        ack.send(()).unwrap();
        let added = tokio::time::timeout(bound, change).await.unwrap().unwrap();
        assert_eq!(added.log_id.index, tip + 1);
        for (reply, index) in [(first, tip + 2), (second, tip + 3), (third, tip + 4)] {
            let written = tokio::time::timeout(bound, reply)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(written.log_id.index, index);
        }
        for node in nodes {
            node.shutdown().await;
        }
    }

    async fn hold_periodic_heartbeat(
        leader: &crate::RaftControlNode,
        voter: &crate::RaftControlNode,
    ) -> tokio::sync::oneshot::Sender<()> {
        let (pause, held) = tokio::sync::oneshot::channel();
        leader
            .faults()
            .pause_heartbeat
            .lock()
            .unwrap()
            .insert(voter.node_id(), pause);
        leader.raft().trigger().heartbeat().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), held)
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stalled_data_does_not_hide_a_higher_vote_from_periodic_heartbeat() {
        let dir = tempfile::tempdir().unwrap();
        let nodes = isolated_cluster(dir.path(), 1, 0).await;
        let (leader, voter) = (&nodes[0], &nodes[2]);
        let raft = leader.raft();
        raft.runtime_config().tick(false);
        leader.faults().heal_all();
        let write = |name: &str| ControlCommand::RegisterNode {
            node_id: NodeId::new(name.to_owned()),
            instance_id: name.to_owned(),
        };
        let bound = Duration::from_secs(2);
        leader.propose(write("warm")).await.unwrap();
        let tip = leader.applied.borrow().last_applied;
        wait_for_prefix(&nodes, tip.unwrap().index, bound).await;
        let (pause, held) = tokio::sync::oneshot::channel();
        leader
            .faults()
            .pause_data
            .lock()
            .unwrap()
            .insert(voter.node_id(), pause);
        leader.propose(write("next")).await.unwrap();
        let _release = tokio::time::timeout(bound, held).await.unwrap().unwrap();
        let term = leader.metrics().current_term + 1;
        let response = voter
            .raft()
            .append_entries(openraft::raft::AppendEntriesRequest {
                vote: openraft::Vote::new_committed(term, nodes[1].node_id()),
                prev_log_id: tip,
                entries: vec![],
                leader_commit: tip,
            })
            .await
            .unwrap();
        assert!(matches!(
            response,
            openraft::raft::AppendEntriesResponse::Success
        ));
        raft.trigger().heartbeat().await.unwrap();
        raft.wait(Some(Duration::from_millis(60)))
            .metrics(
                |m| m.current_term == term && m.current_leader != Some(leader.node_id()),
                "heartbeat must surface higher vote before stalled data times out",
            )
            .await
            .unwrap();
        assert_eq!(voter.applied.borrow().last_applied, tip);
        for node in nodes {
            node.shutdown().await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stepping_down_cancels_the_previous_terms_periodic_heartbeat() {
        let dir = tempfile::tempdir().unwrap();
        let (nodes, _) = warmed_voter_pair(dir.path()).await;
        let (leader, voter) = (&nodes[0], &nodes[1]);
        let mut held = hold_periodic_heartbeat(leader, voter).await;
        let tip = leader.applied.borrow().last_applied;
        let vote =
            openraft::Vote::new_committed(leader.metrics().current_term + 1, voter.node_id());
        let response = leader
            .raft()
            .append_entries(openraft::raft::AppendEntriesRequest {
                vote,
                prev_log_id: tip,
                entries: vec![],
                leader_commit: tip,
            })
            .await
            .unwrap();
        assert!(matches!(
            response,
            openraft::raft::AppendEntriesResponse::Success
        ));
        tokio::time::timeout(Duration::from_millis(60), held.closed())
            .await
            .expect("previous session left a heartbeat running");
        for node in nodes {
            node.shutdown().await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn periodic_heartbeat_reports_higher_vote_when_no_data_is_pending() {
        let dir = tempfile::tempdir().unwrap();
        let (nodes, _) = warmed_voter_pair(dir.path()).await;
        let (leader, voter) = (&nodes[0], &nodes[1]);
        let held = hold_periodic_heartbeat(leader, voter).await;
        let tip = leader.applied.borrow().last_applied;
        let term = leader.metrics().current_term + 1;
        let vote = openraft::Vote::new_committed(term, nodes[2].node_id());
        let response = voter
            .raft()
            .append_entries(openraft::raft::AppendEntriesRequest {
                vote,
                prev_log_id: tip,
                entries: vec![],
                leader_commit: tip,
            })
            .await
            .unwrap();
        assert!(matches!(
            response,
            openraft::raft::AppendEntriesResponse::Success
        ));
        held.send(()).unwrap();
        leader
            .raft()
            .wait(Some(Duration::from_secs(2)))
            .metrics(
                |m| m.current_term == term && m.current_leader != Some(leader.node_id()),
                "retire leader on higher heartbeat vote",
            )
            .await
            .unwrap();
        for node in nodes {
            node.shutdown().await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn membership_change_replaces_a_worker_blocked_in_an_older_heartbeat() {
        let dir = tempfile::tempdir().unwrap();
        let (nodes, tip) = warmed_voter_pair(dir.path()).await;
        let leader = &nodes[0];
        let voter = &nodes[1];
        let raft = leader.raft();
        let bound = Duration::from_secs(2);
        let mut release = hold_periodic_heartbeat(leader, voter).await;
        let learner = crate::raft::RaftPeerNode::new("127.0.0.1:1");
        tokio::time::timeout(Duration::from_millis(90), async {
            let added = raft.add_learner(4, learner, false).await.unwrap();
            assert_eq!(added.log_id.index, tip + 1);
            release.closed().await;
        })
        .await
        .expect("membership must retire the old heartbeat before its 120 ms deadline");
        voter
            .raft()
            .wait(Some(bound))
            .applied_index_at_least(Some(tip + 1), "voter applied membership")
            .await
            .unwrap();
        for node in nodes {
            node.shutdown().await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn applied_receipt_does_not_wait_for_the_next_leader_sync() {
        check_receipt(ApplyTiming::BeforeSync).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn apply_finishing_during_the_next_leader_sync_releases_only_the_committed_prefix() {
        check_receipt(ApplyTiming::DuringSync).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn late_prefix_acks_do_not_hold_a_completed_apply_behind_the_next_sync() {
        check_receipt(ApplyTiming::AfterPrefixAcks).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn heartbeat_timeouts_cannot_delay_a_durable_applied_prefix() {
        check_receipt(ApplyTiming::AfterHeartbeatTimeout).await;
    }

    enum ApplyTiming {
        BeforeSync,
        DuringSync,
        AfterPrefixAcks,
        AfterHeartbeatTimeout,
    }

    async fn wait_for_prefix(
        nodes: &[std::sync::Arc<crate::RaftControlNode>],
        initial: u64,
        bound: Duration,
    ) {
        for n in &nodes[1..] {
            n.raft()
                .wait(Some(bound))
                .applied_index_at_least(Some(initial), "replicate prefix")
                .await
                .unwrap();
        }
        nodes[0]
            .raft()
            .wait(Some(bound))
            .metrics(
                |m| {
                    m.replication.as_ref().is_some_and(|peers| {
                        nodes[1..].iter().all(|n| {
                            peers
                                .get(&n.node_id())
                                .is_some_and(|id| id.is_some_and(|log| log.index == initial))
                        })
                    })
                },
                "both followers acknowledged the prefix",
            )
            .await
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn periodic_heartbeat_does_not_delay_gateway_apply() {
        use std::time::Instant;
        let dir = tempfile::tempdir().unwrap();
        let nodes = isolated_cluster(dir.path(), 1, 0).await;
        let (leader, gateway) = (&nodes[0], &nodes[2]);
        let raft = leader.raft();
        raft.runtime_config().tick(false);
        leader.faults().heal_all();
        let write = |name: &str| ControlCommand::RegisterNode {
            node_id: NodeId::new(name.to_owned()),
            instance_id: name.to_owned(),
        };
        let bound = Duration::from_secs(2);
        leader.propose(write("warm")).await.unwrap();
        let tip = leader.applied.borrow().last_applied.unwrap().index;
        wait_for_prefix(&nodes, tip, bound).await;
        let mut held = hold_periodic_heartbeat(leader, gateway).await;
        let start = Instant::now();
        leader.propose(write("next")).await.unwrap();
        let leader_us = start.elapsed().as_micros();
        let gateway_tip = gateway.applied.borrow().last_applied.unwrap().index;
        let applied = gateway.raft().wait(Some(bound));
        let observation = applied.applied_index_at_least(Some(tip + 1), "gateway application");
        tokio::pin!(observation);
        let before = tokio::select! {
            biased;
            _ = held.closed() => false,
            result = &mut observation => { result.unwrap(); true }
        };
        if !before {
            observation.await.unwrap();
        }
        eprintln!(
            "gateway_before_deadline={before} leader_us={leader_us} initial={tip} gateway_at_commit={gateway_tip} gateway_us={}",
            start.elapsed().as_micros()
        );
        assert!(before, "gateway waited for periodic heartbeat to expire");
        held.send(()).unwrap();
        assert_eq!(leader.applied.borrow().last_applied.unwrap().index, tip + 1);
        assert_eq!(
            gateway.applied.borrow().last_applied.unwrap().index,
            tip + 1
        );
        for n in &nodes {
            n.shutdown().await;
        }
    }

    async fn check_receipt(timing: ApplyTiming) {
        use crate::raft::{RaftBatchRequest, TimestampedCommand};

        let dir = tempfile::tempdir().unwrap();
        let nodes = isolated_cluster(dir.path(), 1, 0).await;
        let leader = &nodes[0];
        let raft = leader.raft();
        // A tick racing the warm-up can consume the manual heartbeat's only
        // slot. Disable ticks before healing the links and draining the prefix.
        raft.runtime_config().tick(false);
        leader.faults().heal_all();
        let command = |name: &str| RaftBatchRequest {
            commands: vec![TimestampedCommand {
                command: ControlCommand::RegisterNode {
                    node_id: NodeId::new(name.to_owned()),
                    instance_id: name.to_owned(),
                },
                timestamp_ms: 42,
            }],
        };
        let initial = raft
            .client_write(command("warm"))
            .await
            .unwrap()
            .log_id
            .index;
        let bound = Duration::from_secs(2);

        // A late warm-up could otherwise consume the slow peer's WAL pause.
        wait_for_prefix(&nodes, initial, bound).await;
        let (locked, writer_held) = tokio::sync::oneshot::channel();
        let (apply, wait_apply) = std::sync::mpsc::channel();
        let db = leader.state_engine().clone();
        let writer = tokio::task::spawn_blocking(move || {
            db.with_conn(|_| {
                locked.send(()).unwrap();
                wait_apply.recv_timeout(bound).unwrap();
                Ok(())
            })
            .unwrap();
        });
        writer_held.await.unwrap();
        // Delay one data ACK until the other peer and the leader have
        // committed the first entry and the second sync is in progress.
        let slow_sync = if matches!(timing, ApplyTiming::AfterPrefixAcks) {
            let (resume, wait) = std::sync::mpsc::channel();
            *nodes[2].parallel.lock().unwrap() = Some(wait);
            Some(resume)
        } else {
            None
        };
        let mut first = raft.client_write_ff(command("first")).await.unwrap();
        nodes[1]
            .raft()
            .wait(Some(bound))
            .applied_index_at_least(Some(initial + 1), "first commit reached the follower")
            .await
            .unwrap();
        assert!(futures::poll!(&mut first).is_pending());

        let (sync, wait_sync) = std::sync::mpsc::channel();
        let mut held = Vec::new();
        let mut second = if !matches!(timing, ApplyTiming::BeforeSync) {
            // Drain replication of the first
            // proposal to control which replies precede Apply during the stall.
            if slow_sync.is_none() {
                nodes[2]
                    .raft()
                    .wait(Some(bound))
                    .applied_index_at_least(Some(initial + 1), "both followers applied")
                    .await
                    .unwrap();
            }
            // Intercept an idle heartbeat after both streams have applied the prefix.
            let pause_heartbeat = |peer| {
                let (pause, arrived) = tokio::sync::oneshot::channel();
                leader
                    .faults()
                    .pause_heartbeat
                    .lock()
                    .unwrap()
                    .insert(peer, pause);
                arrived
            };
            let fast = pause_heartbeat(nodes[1].node_id());
            let mut slow = pause_heartbeat(nodes[2].node_id());
            raft.trigger().heartbeat().await.unwrap();
            held.push(tokio::time::timeout(bound, fast).await.unwrap().unwrap());
            if slow_sync.is_none() {
                held.push(
                    tokio::time::timeout(bound, &mut slow)
                        .await
                        .unwrap()
                        .unwrap(),
                );
            }
            *leader.parallel.lock().unwrap() = Some(wait_sync);
            let second = raft.client_write_ff(command("second")).await.unwrap();
            tokio::time::timeout(bound, async {
                while leader.parallel.lock().unwrap().is_some() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("leader must enter the second WAL write");
            if matches!(timing, ApplyTiming::AfterHeartbeatTimeout) {
                // Neither follower is answering a heartbeat. Both RPCs must time out
                // before letting the state machine finish the earlier committed write.
                for release in &mut held {
                    tokio::time::timeout(bound, release.closed()).await.unwrap();
                }
            }
            if let Some(resume) = slow_sync {
                // The slow peer still owes its first data ACK.
                held.pop().unwrap().send(()).unwrap();
                nodes[1]
                    .raft()
                    .wait(Some(bound))
                    .metrics(
                        |m| m.last_log_index == Some(initial + 2),
                        "suffix received after acknowledging the prefix",
                    )
                    .await
                    .unwrap();
                assert_eq!(nodes[1].metrics().last_applied.unwrap().index, initial + 1);
                resume.send(()).unwrap();
                held.push(tokio::time::timeout(bound, slow).await.unwrap().unwrap());
                // The follower publishes metrics after answering the RPC.
                nodes[2]
                    .raft()
                    .wait(Some(bound))
                    .metrics(
                        |m| m.last_log_index == Some(initial + 1),
                        "slow peer persisted only the prefix",
                    )
                    .await
                    .unwrap();
            }
            assert!(futures::poll!(&mut first).is_pending());
            apply.send(()).unwrap();
            writer.await.unwrap();
            second
        } else {
            // A snapshot read behind Apply fences the worker notification. Pause
            // the core to make both the notification and next write ready together.
            let mut barrier = Box::pin(raft.get_snapshot());
            assert!(futures::poll!(&mut barrier).is_pending());
            let (entered, paused) = tokio::sync::oneshot::channel();
            let (resume, wait_core) = std::sync::mpsc::channel();
            raft.external_request(move |_| {
                tokio::task::block_in_place(|| {
                    entered.send(()).unwrap();
                    wait_core.recv_timeout(bound).unwrap();
                })
            });
            tokio::time::timeout(bound, paused).await.unwrap().unwrap();
            apply.send(()).unwrap();
            writer.await.unwrap();
            tokio::time::timeout(bound, barrier).await.unwrap().unwrap();
            *leader.parallel.lock().unwrap() = Some(wait_sync);
            let second = raft.client_write_ff(command("second")).await.unwrap();
            resume.send(()).unwrap();
            second
        };

        let reply = tokio::time::timeout(bound, first)
            .await
            .expect("applied receipt stuck behind the next WAL sync")
            .unwrap()
            .unwrap();
        assert_eq!(reply.log_id.index, initial + 1);
        assert!(futures::poll!(&mut second).is_pending());
        sync.send(()).unwrap();
        drop(held);
        raft.runtime_config().tick(true);
        let reply = tokio::time::timeout(bound, second)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(reply.log_id.index, initial + 2);
        if matches!(timing, ApplyTiming::AfterPrefixAcks) {
            nodes[2]
                .raft()
                .wait(Some(bound))
                .applied_index_at_least(
                    Some(initial + 2),
                    "slow peer resumes replication after sync",
                )
                .await
                .unwrap();
        }
        for node in nodes {
            node.shutdown().await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn piggybacked_commit_applies_the_prefix_while_the_followers_next_flush_is_blocked() {
        check_piggybacked_commit(false).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn piggybacked_commit_survives_failed_follower_sync_without_acknowledging_the_suffix() {
        check_piggybacked_commit(true).await;
    }

    async fn check_piggybacked_commit(fail_sync: bool) {
        use crate::raft::{RaftBatchRequest, TimestampedCommand};
        use openraft::raft::{AppendEntriesRequest, AppendEntriesResponse};
        use openraft::{Entry, EntryPayload};

        let dir = tempfile::tempdir().unwrap();
        let nodes = isolated_cluster(dir.path(), 1, 0).await;
        let leader = &nodes[0];
        let follower = &nodes[2];
        leader.faults().heal_all();
        let command = |name: &str| RaftBatchRequest {
            commands: vec![TimestampedCommand {
                command: ControlCommand::RegisterNode {
                    node_id: NodeId::new(name.to_owned()),
                    instance_id: name.to_owned(),
                },
                timestamp_ms: 42,
            }],
        };
        let raft = leader.raft();
        let initial = raft.client_write(command("warm")).await.unwrap().log_id;
        let bound = Duration::from_secs(2);
        wait_for_prefix(&nodes, initial.index, bound).await;

        // Keep the other two voters live. Deliver their actual entries to
        // this follower with the commit position one entry behind the data.
        leader
            .faults()
            .block_link(leader.node_id(), follower.node_id());
        let vote = leader.metrics().vote;
        let first = raft.client_write(command("first")).await.unwrap().log_id;
        let second = raft.client_write(command("second")).await.unwrap().log_id;
        let append = |prev, log_id, name| AppendEntriesRequest {
            vote,
            prev_log_id: Some(prev),
            leader_commit: Some(prev),
            entries: vec![Entry {
                log_id,
                payload: EntryPayload::Normal(command(name)),
            }],
        };
        let peer = follower.raft();
        let ack = peer
            .append_entries(append(initial, first, "first"))
            .await
            .unwrap();
        assert!(matches!(ack, AppendEntriesResponse::Success));
        let applied = || follower.applied.borrow().last_applied;
        assert_eq!(applied(), Some(initial));

        let mut stale = append(first, second, "second");
        stale.vote = openraft::Vote::default();
        assert!(matches!(
            peer.append_entries(stale).await.unwrap(),
            AppendEntriesResponse::HigherVote(_)
        ));
        let mut gap = append(first, second, "second");
        gap.prev_log_id = Some(second);
        gap.entries.clear();
        assert!(matches!(
            peer.append_entries(gap).await.unwrap(),
            AppendEntriesResponse::Conflict
        ));
        assert_eq!(applied(), Some(initial));

        let stall = async |req| {
            let (release, blocked) = std::sync::mpsc::channel();
            *follower.parallel.lock().unwrap() = Some(blocked);
            let mut ack = Box::pin(peer.append_entries(req));
            assert!(futures::poll!(&mut ack).is_pending());
            tokio::time::timeout(bound, async {
                while follower.parallel.lock().unwrap().is_some() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("follower WAL write did not start");
            (release, ack)
        };
        let (release, mut ack) = stall(append(first, second, "second")).await;
        tokio::time::timeout(bound, async {
            while applied() == Some(initial) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("committed prefix stuck behind unrelated follower WAL sync");
        assert_eq!(applied(), Some(first));
        assert!(futures::poll!(&mut ack).is_pending());
        if fail_sync {
            use crate::{NetworkFaultController, RaftControlConfig, RaftControlNode};
            use karyon_schema::SystemClock;
            use std::sync::Arc;

            // Disconnecting the gate injects an error after write_all, at fdatasync.
            drop(release);
            let error = tokio::time::timeout(bound, ack).await.unwrap().unwrap_err();
            assert!(matches!(
                error.fatal(),
                Some(openraft::error::Fatal::StorageError(_))
            ));
            assert_eq!(applied(), Some(first));
            let id = follower.node_id();
            let mut cfg = RaftControlConfig::single_node(
                dir.path().join(format!("peer-{id}")),
                follower.bound_addr(),
            );
            cfg.node_id = id;
            for node in nodes {
                node.shutdown().await;
            }
            // No peer can retransmit the data. Reconfirm only the durable
            // prefix, even if the failed write left a complete second frame.
            let restarted =
                RaftControlNode::start(cfg, Arc::new(SystemClock), NetworkFaultController::new())
                    .await
                    .unwrap();
            assert!(
                restarted
                    .state_engine()
                    .raft_position()
                    .unwrap()
                    .last_applied
                    <= Some(first)
            );
            let confirmation = AppendEntriesRequest {
                vote,
                prev_log_id: Some(first),
                leader_commit: Some(first),
                entries: vec![],
            };
            let reply = restarted.raft().append_entries(confirmation).await.unwrap();
            assert!(matches!(reply, AppendEntriesResponse::Success));
            restarted
                .raft()
                .wait(Some(bound))
                .applied_index_at_least(Some(first.index), "recover committed prefix")
                .await
                .unwrap();
            assert_eq!(
                restarted
                    .state_engine()
                    .raft_position()
                    .unwrap()
                    .last_applied,
                Some(first)
            );
            restarted
                .state_engine()
                .with_conn(|db| {
                    let mut stmt = db.prepare(
                        "SELECT node_id, epoch FROM nodes WHERE node_id IN ('first','second')",
                    )?;
                    let rows = stmt
                        .query_map([], |row| {
                            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
                        })?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    assert_eq!(rows, [("first".to_owned(), 1)]);
                    Ok(())
                })
                .unwrap();
            restarted.shutdown().await;
            return;
        }
        release.send(()).unwrap();
        assert!(matches!(ack.await.unwrap(), AppendEntriesResponse::Success));
        assert_eq!(applied(), Some(first));

        // If the commit includes the new entry it cannot be applied before sync.
        let third = raft.client_write(command("third")).await.unwrap().log_id;
        let mut covers_suffix = append(second, third, "third");
        covers_suffix.leader_commit = Some(third);
        let (release, mut ack) = stall(covers_suffix).await;
        assert_ne!(applied(), Some(third));
        assert!(futures::poll!(&mut ack).is_pending());
        release.send(()).unwrap();
        assert!(matches!(ack.await.unwrap(), AppendEntriesResponse::Success));
        leader.faults().heal_all();
        wait_for_prefix(&nodes, third.index, bound).await;
        for node in nodes {
            node.shutdown().await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn durable_wal_releases_fresh_probes_before_the_leader_task_resumes() {
        check_wal_probes(false).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn failed_wal_cancels_fresh_probes_even_after_both_followers_sync() {
        check_wal_probes(true).await;
    }

    async fn check_wal_probes(fail: bool) {
        let dir = tempfile::tempdir().unwrap();
        let nodes = isolated_cluster(dir.path(), 1, 0).await;
        let leader = &nodes[0];
        leader.faults().heal_all();
        let register = |name: &str| ControlCommand::RegisterNode {
            node_id: NodeId::new(name.to_owned()),
            instance_id: name.to_owned(),
        };
        let (initial, _) = leader
            .group_commit
            .submit(register("warm"), None)
            .await
            .unwrap();
        let bound = Duration::from_secs(2);
        wait_for_prefix(&nodes, initial, bound).await;

        let (sync, waiting) = std::sync::mpsc::channel();
        *leader.parallel.lock().unwrap() = Some(waiting);
        let (pause, paused) = tokio::sync::oneshot::channel();
        *leader.completion_pause.lock().unwrap() = Some(pause);
        let (reply, mut confirmed) = tokio::sync::oneshot::channel();
        *leader.faults().fresh_probe.lock().unwrap() = Some(reply);
        let n = leader.clone();
        let write = tokio::spawn(async move { n.propose(register("held")).await });
        for peer in &nodes[1..] {
            peer.raft()
                .wait(Some(bound))
                .metrics(
                    |m| m.last_log_index == Some(initial + 1),
                    "follower persisted the speculative entry",
                )
                .await
                .unwrap();
        }
        assert!(futures::poll!(&mut confirmed).is_pending());
        if fail {
            drop(sync);
        } else {
            sync.send(()).unwrap();
        }
        let resume = tokio::time::timeout(bound, paused).await.unwrap().unwrap();
        if fail {
            assert!(
                tokio::time::timeout(Duration::from_millis(60), &mut confirmed)
                    .await
                    .is_err()
            );
        } else {
            assert_eq!(
                tokio::time::timeout(bound, &mut confirmed)
                    .await
                    .expect("probe stalled behind the leader task")
                    .unwrap(),
                initial + 1,
            );
        }
        assert!(!write.is_finished());
        assert_eq!(leader.metrics().last_applied.unwrap().index, initial);
        resume.send(()).unwrap();
        let result = tokio::time::timeout(bound, write).await.unwrap().unwrap();
        if fail {
            assert!(result.is_err());
            assert!(futures::poll!(&mut confirmed).is_pending());
        } else {
            result.unwrap();
            wait_for_prefix(&nodes, initial + 1, bound).await;
        }
        for n in nodes {
            n.shutdown().await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn early_remote_fsync_cannot_replace_local_sync_or_a_fresh_quorum() {
        let dir = tempfile::tempdir().unwrap();
        let nodes = isolated_cluster(dir.path(), 1, 0).await;
        let leader = &nodes[0];
        leader.faults().heal_all();
        let register = |name: &str| ControlCommand::RegisterNode {
            node_id: NodeId::new(name.to_owned()),
            instance_id: name.to_owned(),
        };
        let (initial, _) = leader
            .group_commit
            .submit(register("warm"), None)
            .await
            .unwrap();
        let bound = Duration::from_secs(2);
        wait_for_prefix(&nodes, initial, bound).await;
        let (release, blocked) = std::sync::mpsc::channel();
        *leader.parallel.lock().unwrap() = Some(blocked);
        let n = leader.clone();
        let mut write = tokio::spawn(async move { n.propose(register("held")).await });
        for n in &nodes[1..] {
            n.raft()
                .wait(Some(bound))
                .metrics(
                    |m| m.last_log_index == Some(initial + 1),
                    "durable remote suffix",
                )
                .await
                .unwrap();
            assert_eq!(n.metrics().last_applied.unwrap().index, initial);
        }
        assert_eq!(leader.metrics().last_log_index, Some(initial));
        assert!(!write.is_finished());
        leader.faults().isolate_node(leader.node_id(), &[1, 2, 3]);
        release.send(()).unwrap();
        leader
            .raft()
            .wait(Some(bound))
            .metrics(
                |m| m.last_log_index == Some(initial + 1),
                "local sync complete",
            )
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(60), &mut write)
                .await
                .is_err()
        );
        assert_eq!(leader.metrics().last_applied.unwrap().index, initial);
        leader.faults().heal_all();
        tokio::time::timeout(bound, write)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        for n in &nodes {
            n.raft()
                .wait(Some(bound))
                .applied_index_at_least(Some(initial + 1), "committed after fresh contact")
                .await
                .unwrap();
        }
        for n in nodes {
            n.shutdown().await;
        }
    }
}
