//! Adaptive Group-Commit batching coordinator for `OpenRaft`.
//!
//! Coalesces local and forwarded proposals. Gateways wait for the shared log index.

use crate::ControlError;
use crate::command::{CommandOutput, ControlCommand};
use crate::raft::{KaryonRaftTypeConfig, RaftBatchRequest, TimestampedCommand};
use karyon_schema::Clock;
use openraft::Raft;
use openraft::metrics::RaftDataMetrics;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;

const PROPOSALS_IN_FLIGHT: usize = 2;
const PREFIX_WAIT: Duration = Duration::from_millis(4);
// Leave room for the AppendEntries envelope and multiple entries per RPC.
const GROUP_BYTES: usize = 192 * 1024;
const TIMESTAMPED_COMMAND_OVERHEAD: usize = 64;

struct PendingProposal {
    queued: std::time::Instant,
    command: ControlCommand,
    timestamp_ms: Option<i64>,
    encoded_bytes: usize,
    reply_tx: oneshot::Sender<Result<(u64, CommandOutput), ControlError>>,
}

// Tokio rounds sub-millisecond sleeps up to a timer tick. Reuse one
// nonblocking monotonic timer for the life of this coordinator.
#[cfg(target_os = "linux")]
use crate::idle_timer;

struct BatchTimer {
    #[cfg(target_os = "linux")]
    timer: Option<idle_timer::IdleTimer>,
}

impl BatchTimer {
    fn new() -> Self {
        Self {
            #[cfg(target_os = "linux")]
            timer: idle_timer::IdleTimer::new().ok(),
        }
    }

    async fn wait_until(&self, deadline: Instant) {
        #[cfg(target_os = "linux")]
        if let Some(timer) = &self.timer
            && timer.wait_until(deadline).await.is_ok()
        {
            return;
        }
        // Loss of the high resolution timer may shorten a batch, never
        // stretch a short linger to a full millisecond.
        if deadline.saturating_duration_since(Instant::now()) >= Duration::from_millis(1) {
            tokio::time::sleep_until(deadline).await;
        }
    }
}

struct Schedule {
    timer: BatchTimer,
    progress: watch::Receiver<RaftDataMetrics<u64>>,
    previous_tip: u64,
    previous_pools: usize,
    match_minimum: usize,
}

impl Schedule {
    fn new(progress: watch::Receiver<RaftDataMetrics<u64>>) -> Self {
        Self {
            timer: BatchTimer::new(),
            progress,
            previous_tip: u64::MAX,
            previous_pools: 0,
            match_minimum: 0,
        }
    }

    fn submitting(&mut self, pools: usize, overlaps_apply: bool) {
        // After overlapping two proposals, gather a small fragment until it
        // reaches half the previous wave, its receipt arrives or time runs out.
        self.match_minimum = if overlaps_apply { pools.div_ceil(2) } else { 0 };
        self.previous_pools = pools;
        if self.previous_pools > 0 {
            self.previous_tip = self
                .progress
                .borrow()
                .last_log
                .map_or(u64::MAX, |log| log.index);
        }
    }
}

// A matching peer is a pacing signal, never a quorum check. A learner or
// unrelated log entry can only open the second slot already allowed below.
async fn wait_for_match(progress: &mut watch::Receiver<RaftDataMetrics<u64>>, previous_tip: u64) {
    let matched = progress
        .wait_for(|data| {
            let (Some(tip), Some(peers)) = (data.last_log, data.replication.as_ref()) else {
                return false;
            };
            let leader = tip.leader_id.node_id;
            tip.index > previous_tip
                && peers.get(&leader) == Some(&Some(tip))
                && peers
                    .iter()
                    .any(|(&id, &log)| id != leader && log == Some(tip))
        })
        .await
        .is_ok();
    if !matched {
        std::future::pending().await
    }
}

struct Receipt {
    completed: Instant,
    pools: usize,
}

fn pool_count(command: &ControlCommand) -> usize {
    match command {
        ControlCommand::CreateBudgetPools { pools } => pools.len(),
        _ => 0,
    }
}

async fn collect(
    first: PendingProposal,
    rx: &mut mpsc::Receiver<PendingProposal>,
    pending: &mut Option<PendingProposal>,
    replies: &mut tokio::task::JoinSet<Receipt>,
    schedule: &mut Schedule,
    cap: usize,
    linger: Duration,
) -> (Vec<PendingProposal>, usize) {
    let mut group = Vec::with_capacity(cap.min(rx.len() + 1));
    let mut bytes = first.encoded_bytes;
    let mut canceled = 0;
    let mut pools = pool_count(&first.command);
    let mut prefix = pools > 0 && !replies.is_empty();
    // An idle pool writer drains ready commands and dispatches immediately.
    // Wait for replication progress or the receipt, bounded even on a partition.
    // A smaller wave can keep gathering commands after either event, but
    // waiting for the prefix already counts against the oldest command's linger.
    let mut target = if pools > 0 && !prefix { 0 } else { usize::MAX };
    let queued = Instant::from_std(first.queued);
    let mut deadline = queued + if prefix { PREFIX_WAIT } else { linger };
    let mut alarm = std::pin::pin!(schedule.timer.wait_until(deadline));
    group.push(first);
    while group.len() < cap && bytes < GROUP_BYTES {
        let item = match rx.try_recv() {
            Ok(item) => item,
            Err(mpsc::error::TryRecvError::Empty)
                if !linger.is_zero() && pools < target && Instant::now() < deadline =>
            {
                tokio::select! {
                    biased;
                    done = replies.join_next(), if prefix => {
                        let Some(Ok(receipt)) = done else { break };
                        prefix = false;
                        target = receipt.pools;
                        deadline = deadline.min(queued.min(receipt.completed) + linger);
                        alarm.set(schedule.timer.wait_until(deadline));
                        continue;
                    }
                    _ = wait_for_match(&mut schedule.progress, schedule.previous_tip),
                        if prefix && schedule.previous_pools > 0 && pools >= schedule.match_minimum => {
                        // Keep the in-flight slot and its reply task. Only
                        // the real client_write_ff receipt can complete it.
                        prefix = false;
                        target = schedule.previous_pools;
                        deadline = deadline.min(queued + linger);
                        alarm.set(schedule.timer.wait_until(deadline));
                        continue;
                    }
                    _ = &mut alarm => break,
                    next = rx.recv() => match next {
                        Some(item) => item,
                        None => break,
                    }
                }
            }
            Err(_) => break,
        };
        if item.reply_tx.is_closed() {
            // A continuously refilled queue never polls the alarm. Bound
            // discarded work separately so cancellations cannot starve first.
            canceled += 1;
            if canceled >= cap {
                break;
            }
            continue;
        }
        if item.encoded_bytes > GROUP_BYTES - bytes {
            *pending = Some(item);
            break;
        }
        bytes += item.encoded_bytes;
        pools += pool_count(&item.command);
        group.push(item);
    }
    (group, pools)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupCommitStats {
    pub total_batches: u64,
    pub total_commands: u64,
}

#[derive(Clone)]
pub struct GroupCommitCoordinator {
    tx: mpsc::Sender<PendingProposal>,
    maintenance: Arc<AtomicU64>,
    total_batches: Arc<AtomicU64>,
    total_commands: Arc<AtomicU64>,
}

pub(crate) struct Maintenance(Arc<AtomicU64>);

impl Drop for Maintenance {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl GroupCommitCoordinator {
    pub(crate) fn maintenance(&self) -> Maintenance {
        self.maintenance.fetch_add(1, Ordering::Relaxed);
        Maintenance(self.maintenance.clone())
    }

    pub fn spawn_on_handle(
        handle: &tokio::runtime::Handle,
        raft: Raft<KaryonRaftTypeConfig>,
        clock: Arc<dyn Clock>,
        max_batch: usize,
        linger_us: u64,
    ) -> Self {
        let (tx, mut rx) = mpsc::channel::<PendingProposal>(1024);
        let total_batches = Arc::new(AtomicU64::new(0));
        let total_commands = Arc::new(AtomicU64::new(0));
        let batches_ctr = total_batches.clone();
        let cmds_ctr = total_commands.clone();
        let cap = max_batch.max(1);
        let maintenance = Arc::new(AtomicU64::new(0));
        let active = maintenance.clone();

        handle.spawn(async move {
            let mut schedule = Schedule::new(raft.data_metrics());
            let linger = Duration::from_micros(linger_us);
            let mut replies = tokio::task::JoinSet::new();
            let mut pending = None;
            loop {
                if replies.len() >= PROPOSALS_IN_FLIGHT {
                    replies.join_next().await;
                }
                let first = match pending.take() {
                    Some(item) => item,
                    None => match rx.recv().await {
                        Some(item) => item,
                        None => break,
                    },
                };
                if first.reply_tx.is_closed() {
                    continue;
                }
                let oldest = first.queued;
                // Under competing work, spend the latency budget on durability.
                // Still drain ready commands and preserve the pool pipeline.
                let linger =
                    if active.load(Ordering::Relaxed) != 0 && pool_count(&first.command) == 0 {
                        Duration::ZERO
                    } else {
                        linger
                    };
                let (group, pools) = collect(
                    first,
                    &mut rx,
                    &mut pending,
                    &mut replies,
                    &mut schedule,
                    cap,
                    linger,
                )
                .await;
                let batch_len = group.len();
                let mut commands = Vec::with_capacity(batch_len);
                let mut waiters = Vec::with_capacity(batch_len);
                for item in group {
                    commands.push(TimestampedCommand {
                        command: item.command,
                        timestamp_ms: item.timestamp_ms.unwrap_or_else(|| clock.now_ms()),
                    });
                    waiters.push(item.reply_tx);
                }

                // Enqueue in receive order. Only the per-batch reply waits run in parallel.
                // A skipped entry on a former leader must still expire without replay.
                let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                schedule.submitting(pools, !replies.is_empty());
                let seq = super::timing::submit(oldest);
                let sent = std::time::Instant::now();
                let submitted = tokio::time::timeout_at(
                    deadline,
                    raft.client_write_ff(RaftBatchRequest { commands }),
                )
                .await;
                let batches_ctr = batches_ctr.clone();
                let cmds_ctr = cmds_ctr.clone();
                replies.spawn(async move {
                    fn transport(err: impl std::fmt::Display) -> ControlError {
                        ControlError::Transport(format!("raft write failed: {err}"))
                    }
                    let timeout = |_| ControlError::RpcTimeout("Raft commit timed out".into());
                    let outcome = async {
                        let receipt = submitted.map_err(timeout)?.map_err(transport)?;
                        tokio::time::timeout_at(deadline, receipt)
                            .await
                            .map_err(timeout)?
                            .map_err(transport)?
                            .map_err(transport)
                    }
                    .await;
                    let completed = Instant::now();
                    let pools = if outcome.is_ok() { pools } else { 0 };
                    match outcome {
                        Ok(resp) => {
                            super::timing::record(resp.log_id, "receipt", sent, seq);
                            super::timing::record(resp.log_id, "total", oldest, batch_len as u64);
                            batches_ctr.fetch_add(1, Ordering::Relaxed);
                            cmds_ctr.fetch_add(batch_len as u64, Ordering::Relaxed);
                            let mut results = resp.data.results.into_iter();
                            for tx_reply in waiters {
                                let res = results.next().unwrap_or_else(|| {
                                    Err(ControlError::InvalidState(
                                        "raft state machine returned fewer results than batch size"
                                            .into(),
                                    ))
                                });
                                let _ = tx_reply.send(res.map(|out| (resp.log_id.index, out)));
                            }
                        }
                        Err(mapped) => {
                            super::timing::record(openraft::LogId::default(), "failed", sent, seq);
                            for tx_reply in waiters {
                                let _ = tx_reply.send(Err(mapped.clone()));
                            }
                        }
                    }
                    Receipt { completed, pools }
                });
            }
            while replies.join_next().await.is_some() {}
        });

        Self {
            tx,
            maintenance,
            total_batches,
            total_commands,
        }
    }

    pub async fn propose(&self, command: ControlCommand) -> Result<CommandOutput, ControlError> {
        self.submit(command, None).await.map(|(_, out)| out)
    }

    pub(super) async fn submit(
        &self,
        command: ControlCommand,
        timestamp_ms: Option<i64>,
    ) -> Result<(u64, CommandOutput), ControlError> {
        let encoded_bytes = serde_json::to_vec(&command)?.len() + TIMESTAMPED_COMMAND_OVERHEAD;
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(PendingProposal {
                queued: std::time::Instant::now(),
                command,
                timestamp_ms,
                encoded_bytes,
                reply_tx,
            })
            .await
            .map_err(|_| ControlError::InvalidState("raft group commit loop shut down".into()))?;
        reply_rx
            .await
            .map_err(|_| ControlError::InvalidState("raft proposal waiter dropped".into()))?
    }

    pub fn stats(&self) -> GroupCommitStats {
        GroupCommitStats {
            total_batches: self.total_batches.load(Ordering::Relaxed),
            total_commands: self.total_commands.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
pub(crate) async fn isolated_cluster(
    dir: &std::path::Path,
    max_batch: usize,
    linger_us: u64,
) -> Vec<Arc<crate::RaftControlNode>> {
    use crate::raft::{NetworkFaultController, RaftControlConfig, RaftControlNode, RaftPeerNode};
    use karyon_schema::SystemClock;
    use std::collections::BTreeMap;

    let faults = NetworkFaultController::new();
    let mut nodes = Vec::new();
    let mut peers = BTreeMap::new();
    for id in 1..=3 {
        let mut cfg = RaftControlConfig::single_node(
            dir.join(format!("peer-{id}")),
            "127.0.0.1:0".parse().unwrap(),
        );
        cfg.node_id = id;
        cfg.group_commit_max_batch = max_batch;
        cfg.group_commit_linger_us = linger_us;
        // Keep this brief partition inside one election term even on slower CI disks.
        cfg.election_timeout_min_ms = 3000;
        cfg.election_timeout_max_ms = 5000;
        let node = RaftControlNode::start(cfg, Arc::new(SystemClock), faults.clone())
            .await
            .unwrap();
        peers.insert(id, RaftPeerNode::new(node.bound_addr().to_string()));
        nodes.push(node);
    }
    nodes[0].initialize_cluster(peers).await.unwrap();
    let bound = Duration::from_secs(8);
    let id = nodes[0].wait_for_leader(bound).await.unwrap();
    let leader = nodes.iter().position(|node| node.node_id() == id).unwrap();
    nodes.swap(0, leader);
    nodes[0].sync_linearizable_read().await.unwrap();
    faults.isolate_node(id, &[1, 2, 3]);
    nodes
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn isolated_leader_pipelines_two_proposals_but_replies_only_after_quorum() {
    use karyon_schema::NodeId;

    let dir = tempfile::tempdir().unwrap();
    let nodes = isolated_cluster(dir.path(), 1, 0).await;
    let leader = &nodes[0];
    let initial = leader.metrics().last_log_index.unwrap();
    let bound = Duration::from_secs(8);

    let mut writes = tokio::task::JoinSet::new();
    for n in 0..3 {
        let node = leader.clone();
        writes.spawn(async move {
            node.propose(ControlCommand::RegisterNode {
                node_id: NodeId::new(format!("isolated-{n}")),
                instance_id: format!("instance-{n}"),
            })
            .await
        });
    }
    leader
        .raft()
        .wait(Some(Duration::from_secs(1)))
        .metrics(
            |m| m.last_log_index == Some(initial + 2),
            "second proposal arrived without an ack on the first",
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(leader.metrics().last_log_index, Some(initial + 2));
    assert_eq!(leader.metrics().last_applied.unwrap().index, initial);
    assert!(writes.try_join_next().is_none());
    leader.faults().heal_all();
    for _ in 0..3 {
        writes.join_next().await.unwrap().unwrap().unwrap();
    }
    for node in &nodes {
        node.raft()
            .wait(Some(bound))
            .applied_index_at_least(Some(initial + 3), "all pending writes committed")
            .await
            .unwrap();
    }
    // Keep the quorum alive until every follower has learned the final commit.
    for node in nodes {
        node.shutdown().await;
    }
}

#[cfg(test)]
mod batching_tests {
    use super::*;
    use futures::FutureExt;
    use karyon_schema::{BudgetPoolId, BudgetPoolSpec, Namespace, PricingCatalog};
    use tokio::task::JoinSet;

    type Waiter = oneshot::Receiver<Result<(u64, CommandOutput), ControlError>>;

    fn proposal(id: i64, count: usize, encoded_bytes: usize) -> (PendingProposal, Waiter) {
        let (reply_tx, reply_rx) = oneshot::channel();
        let pools = (0..count)
            .map(|i| BudgetPoolSpec {
                pool_id: BudgetPoolId::new(format!("pool-{id}-{i}")),
                namespace: Namespace::new("group"),
                max_cost_micro_usd: 100,
                pricing_version: PricingCatalog::default_catalog().version,
            })
            .collect();
        (
            PendingProposal {
                queued: std::time::Instant::now(),
                command: ControlCommand::CreateBudgetPools { pools },
                timestamp_ms: Some(id),
                encoded_bytes,
                reply_tx,
            },
            reply_rx,
        )
    }

    #[tokio::test]
    async fn idle_expired_and_zero_linger_dispatch_without_a_timer_tick() {
        let (_tx, mut rx) = mpsc::channel(1);
        let mut schedule = Schedule::new(watch::channel(RaftDataMetrics::default()).1);
        let mut replies = JoinSet::new();
        for (blocked, age, linger) in [
            (false, Duration::ZERO, PREFIX_WAIT),
            (true, PREFIX_WAIT, PREFIX_WAIT),
            (true, Duration::ZERO, Duration::ZERO),
        ] {
            if blocked && replies.is_empty() {
                replies.spawn(std::future::pending());
            }
            let (mut first, _waiter) = proposal(1, 1, 1);
            first.queued -= age;
            let (batch, pools) = collect(
                first,
                &mut rx,
                &mut None,
                &mut replies,
                &mut schedule,
                8,
                linger,
            )
            .now_or_never()
            .expect("ready in the first poll");
            assert_eq!((batch.len(), pools), (1, 1));
        }
    }

    #[tokio::test]
    async fn a_receipt_only_grants_grace_to_a_smaller_batch() {
        let (tx, mut rx) = mpsc::channel(8);
        let mut schedule = Schedule::new(watch::channel(RaftDataMetrics::default()).1);
        let mut replies = JoinSet::new();
        let (signal, ready) = oneshot::channel();
        replies.spawn(async move {
            signal.send(()).unwrap();
            Receipt {
                completed: Instant::now(),
                pools: 4,
            }
        });
        ready.await.unwrap();
        let (mut first, _first) = proposal(1, 2, 1);
        // Leave ample headroom for a suspended CI process. Poll the actual
        // receipt and queue events instead of asserting wall-clock latency.
        let grace = Duration::from_secs(60);
        first.queued += grace;
        let mut pending = None;
        let mut batch = std::pin::pin!(collect(
            first,
            &mut rx,
            &mut pending,
            &mut replies,
            &mut schedule,
            8,
            grace
        ));
        assert!(futures::poll!(&mut batch).is_pending());
        let (second, _second) = proposal(2, 1, 1);
        tx.try_send(second).unwrap();
        assert!(futures::poll!(&mut batch).is_pending());
        let (third, _third) = proposal(3, 1, 1);
        tx.try_send(third).unwrap();
        let (items, pools) = batch.now_or_never().expect("target reached");
        assert_eq!((items.len(), pools), (3, 4));
    }

    #[tokio::test]
    async fn a_matching_wave_can_overlap_apply_but_cannot_finish_the_prefix() {
        let (tx, mut rx) = mpsc::channel(8);
        let (progress, metrics) = watch::channel(RaftDataMetrics::default());
        let log = |index| openraft::LogId::new(openraft::CommittedLeaderId::new(7, 1), index);
        let publish = |leader, peer| {
            progress.send_modify(|data| {
                data.last_log = Some(log(leader));
                data.replication = Some([(1, Some(log(leader))), (2, Some(log(peer)))].into());
            })
        };
        publish(5, 5);
        let mut schedule = Schedule::new(metrics);
        schedule.submitting(3, false);
        let mut replies = JoinSet::new();
        replies.spawn(std::future::pending());
        let (mut first, mut first_waiter) = proposal(1, 2, 1);
        first.queued += Duration::from_secs(60);
        let (second, mut second_waiter) = proposal(2, 1, 1);
        let mut pending = None;
        let mut batch = Box::pin(collect(
            first,
            &mut rx,
            &mut pending,
            &mut replies,
            &mut schedule,
            8,
            PREFIX_WAIT,
        ));
        assert!(futures::poll!(&mut batch).is_pending());
        publish(6, 5);
        tx.try_send(second).unwrap();
        assert!(futures::poll!(&mut batch).is_pending());
        publish(6, 6);
        let (items, pools) = batch.now_or_never().expect("both replicas caught up");
        assert_eq!(pools, 3);
        assert_eq!(
            items.iter().map(|p| p.timestamp_ms).collect::<Vec<_>>(),
            [Some(1), Some(2)]
        );
        assert!(futures::poll!(&mut first_waiter).is_pending());
        assert!(futures::poll!(&mut second_waiter).is_pending());
        assert_eq!(replies.len(), 1);
    }

    #[tokio::test]
    async fn a_full_entry_can_pass_a_blocked_prefix_and_preserves_the_overflow() {
        let (tx, mut rx) = mpsc::channel(8);
        let mut schedule = Schedule::new(watch::channel(RaftDataMetrics::default()).1);
        let mut replies = JoinSet::new();
        replies.spawn(std::future::pending());
        let (first, _first) = proposal(1, 1, GROUP_BYTES - 2);
        let (canceled, cancel) = proposal(2, 2, 2);
        drop(cancel);
        let (third, _third) = proposal(3, 3, 1);
        let (overflow, _overflow) = proposal(4, 4, 2);
        let (last, _last) = proposal(5, 5, 1);
        for item in [canceled, third, overflow, last] {
            tx.try_send(item).unwrap();
        }
        let mut pending = None;
        let (batch, pools) = collect(
            first,
            &mut rx,
            &mut pending,
            &mut replies,
            &mut schedule,
            8,
            PREFIX_WAIT,
        )
        .now_or_never()
        .expect("cannot fit the next command");
        assert_eq!(pools, 4);
        assert_eq!(
            batch.iter().map(|p| p.timestamp_ms).collect::<Vec<_>>(),
            [Some(1), Some(3)]
        );
        let first = pending.take().unwrap();
        assert_eq!(first.timestamp_ms, Some(4));
        let (batch, pools) = collect(
            first,
            &mut rx,
            &mut pending,
            &mut replies,
            &mut schedule,
            2,
            PREFIX_WAIT,
        )
        .now_or_never()
        .expect("command cap reached");
        assert_eq!((batch.len(), pools), (2, 9));
        assert_eq!(batch[1].timestamp_ms, Some(5));
        assert!(pending.is_none());
        assert_eq!(replies.len(), 1);
    }

    #[tokio::test]
    async fn aged_smaller_wave_uses_progress_without_completing_the_pending_apply() {
        let (tx, mut rx) = mpsc::channel(2);
        let (progress, metrics) = watch::channel(RaftDataMetrics::default());
        let log = |index| openraft::LogId::new(openraft::CommittedLeaderId::new(7, 1), index);
        progress.send_modify(|data| data.last_log = Some(log(5)));
        let mut schedule = Schedule::new(metrics);
        schedule.submitting(32, false);
        let mut replies = JoinSet::new();
        replies.spawn(std::future::pending());
        let (mut first, mut first_reply) = proposal(1, 2, 1);
        let (next, mut next_reply) = proposal(2, 1, 1);
        tx.try_send(next).unwrap();
        progress.send_modify(|data| {
            data.last_log = Some(log(6));
            data.replication = Some([(1, Some(log(6))), (2, Some(log(6)))].into());
        });
        first.queued -= Duration::from_millis(1);
        let (group, count) = collect(
            first,
            &mut rx,
            &mut None,
            &mut replies,
            &mut schedule,
            8,
            Duration::from_micros(250),
        )
        .now_or_never()
        .expect("replicated prefix and spent linger must release a smaller batch");
        assert_eq!(count, 3);
        assert_eq!(
            group.iter().map(|p| p.timestamp_ms).collect::<Vec<_>>(),
            [Some(1), Some(2)]
        );
        assert!(futures::poll!(&mut first_reply).is_pending());
        assert!(futures::poll!(&mut next_reply).is_pending());
        assert_eq!(replies.len(), 1);
    }

    #[tokio::test]
    async fn receipt_does_not_restart_an_aged_smaller_waves_linger() {
        let (_tx, mut rx) = mpsc::channel(2);
        let mut schedule = Schedule::new(watch::channel(RaftDataMetrics::default()).1);
        let mut replies = JoinSet::new();
        let (signal, ready) = oneshot::channel();
        replies.spawn(async move {
            signal.send(()).unwrap();
            Receipt {
                completed: Instant::now(),
                pools: 32,
            }
        });
        ready.await.unwrap();
        let (mut first, mut reply) = proposal(1, 1, 1);
        first.queued -= Duration::from_millis(2);
        let (group, count) = collect(
            first,
            &mut rx,
            &mut None,
            &mut replies,
            &mut schedule,
            8,
            Duration::from_millis(1),
        )
        .now_or_never()
        .expect("time waiting for the preceding receipt counts toward linger");
        assert_eq!((group.len(), count), (1, 1));
        assert!(futures::poll!(&mut reply).is_pending());
    }

    #[tokio::test]
    async fn a_stream_of_cancellations_cannot_starve_the_first_live_command() {
        let (tx, mut rx) = mpsc::channel(4);
        let mut schedule = Schedule::new(watch::channel(RaftDataMetrics::default()).1);
        let mut replies = JoinSet::new();
        replies.spawn(std::future::pending());
        let (mut first, mut first_waiter) = proposal(1, 1, 1);
        first.queued += Duration::from_secs(60);
        for id in 2..=4 {
            let (canceled, waiter) = proposal(id, 1, 1);
            drop(waiter);
            tx.try_send(canceled).unwrap();
        }
        let (next, mut next_waiter) = proposal(5, 1, 1);
        tx.try_send(next).unwrap();
        let (group, count) = collect(
            first,
            &mut rx,
            &mut None,
            &mut replies,
            &mut schedule,
            3,
            PREFIX_WAIT,
        )
        .now_or_never()
        .expect("a full batch of canceled commands must yield to the pending write");
        assert_eq!((group.len(), count), (1, 1));
        assert_eq!(group[0].timestamp_ms, Some(1));
        let next = rx.try_recv().unwrap();
        assert_eq!(next.timestamp_ms, Some(5));
        assert!(futures::poll!(&mut first_waiter).is_pending());
        assert!(futures::poll!(&mut next_waiter).is_pending());
        assert_eq!(replies.len(), 1);
    }

    #[tokio::test]
    async fn successive_matches_do_not_fragment_a_busy_wave_before_the_receipt() {
        let (tx, mut rx) = mpsc::channel(8);
        let (progress, metrics) = watch::channel(RaftDataMetrics::default());
        let log = |index| openraft::LogId::new(openraft::CommittedLeaderId::new(7, 1), index);
        let publish = |index| {
            progress.send_modify(|data| {
                data.last_log = Some(log(index));
                data.replication = Some([(1, Some(log(index))), (2, Some(log(index)))].into());
            })
        };
        publish(5);
        let mut schedule = Schedule::new(metrics);
        let mut replies = JoinSet::new();
        schedule.submitting(3, false);
        replies.spawn(std::future::pending());
        publish(6);
        let (mut first, _first_reply) = proposal(1, 9, 1);
        first.queued += Duration::from_secs(60);
        let (_, count) = collect(
            first,
            &mut rx,
            &mut None,
            &mut replies,
            &mut schedule,
            8,
            PREFIX_WAIT,
        )
        .now_or_never()
        .expect("one wave can overlap apply");
        schedule.submitting(count, !replies.is_empty());
        publish(7);
        let (mut second, mut second_reply) = proposal(2, 3, 1);
        second.queued += Duration::from_secs(60);
        let mut pending = None;
        let mut batch = Box::pin(collect(
            second,
            &mut rx,
            &mut pending,
            &mut replies,
            &mut schedule,
            8,
            PREFIX_WAIT,
        ));
        assert!(futures::poll!(&mut batch).is_pending());
        let (third, mut third_reply) = proposal(3, 6, 1);
        tx.try_send(third).unwrap();
        let (items, count) = batch.now_or_never().expect("a full wave can overlap again");
        assert_eq!(count, 9);
        assert_eq!(
            items.iter().map(|p| p.timestamp_ms).collect::<Vec<_>>(),
            [Some(2), Some(3)]
        );
        assert!(futures::poll!(&mut second_reply).is_pending());
        assert!(futures::poll!(&mut third_reply).is_pending());
    }
}
