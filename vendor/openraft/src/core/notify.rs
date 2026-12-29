use std::collections::VecDeque;

use tokio::sync::mpsc;

use crate::core::sm;
use crate::core::ApplyResult;
use crate::raft::VoteResponse;
use crate::replication;
use crate::MessageSummary;
use crate::RaftTypeConfig;
use crate::Vote;

/// A message coming from the internal components.
pub(crate) enum Notify<C>
where C: RaftTypeConfig
{
    VoteResponse {
        target: C::NodeId,
        resp: VoteResponse<C::NodeId>,

        /// The candidate that sent the vote request.
        ///
        /// A vote identifies a unique server state.
        sender_vote: Vote<C::NodeId>,
    },

    /// Seen a higher `vote`.
    HigherVote {
        /// The ID of the target node from which the new term was observed.
        target: C::NodeId,

        /// The higher vote observed.
        higher: Vote<C::NodeId>,

        /// The candidate or leader that sent the vote request.
        ///
        /// A vote identifies a unique server state.
        sender_vote: Vote<C::NodeId>,
        // TODO: need this?
        // /// The cluster this replication works for.
        // membership_log_id: Option<LogId<C::NodeId>>,
    },

    /// Result of executing a command sent from network worker.
    Network { response: replication::Response<C> },

    /// Result of executing a command sent from state machine worker.
    StateMachine { command_result: sm::CommandResult<C> },

    /// A tick event to wake up RaftCore to check timeout etc.
    Tick {
        /// ith tick
        i: u64,
    },
}

impl<C> Notify<C>
where C: RaftTypeConfig
{
    pub(crate) fn sm(command_result: sm::CommandResult<C>) -> Self {
        Self::StateMachine { command_result }
    }
}

impl<C> MessageSummary<Notify<C>> for Notify<C>
where C: RaftTypeConfig
{
    fn summary(&self) -> String {
        match self {
            Self::VoteResponse {
                target,
                resp,
                sender_vote: vote,
            } => {
                format!("VoteResponse: from: {}: {}, res-vote: {}", target, resp.summary(), vote)
            }
            Self::HigherVote {
                ref target,
                higher: ref new_vote,
                sender_vote: ref vote,
            } => {
                format!(
                    "Seen a higher vote: target: {}, vote: {}, server_state_vote: {}",
                    target, new_vote, vote
                )
            }
            Self::Network { response } => {
                format!("Replication command done: {}", response.summary())
            }
            Self::StateMachine { command_result } => {
                format!("StateMachine command done: {:?}", command_result)
            }
            Self::Tick { i } => {
                format!("Tick {}", i)
            }
        }
    }
}

/// Prefix applications may pass ticks and replication progress during a flush.
/// All other notifications retain their FIFO order.
pub(crate) struct Inbox<C: RaftTypeConfig> {
    rx: mpsc::UnboundedReceiver<Notify<C>>,
    held: VecDeque<Notify<C>>,
}

impl<C: RaftTypeConfig> Inbox<C> {
    pub(crate) fn new(rx: mpsc::UnboundedReceiver<Notify<C>>) -> Self {
        Self { rx, held: VecDeque::new() }
    }

    pub(crate) fn len(&self) -> usize {
        self.rx.len() + self.held.len()
    }

    pub(crate) fn try_recv(&mut self) -> Result<Notify<C>, mpsc::error::TryRecvError> {
        self.held.pop_front().map_or_else(|| self.rx.try_recv(), Ok)
    }

    pub(crate) async fn recv(&mut self) -> Option<Notify<C>> {
        match self.held.pop_front() {
            Some(msg) => Some(msg),
            None => self.rx.recv().await,
        }
    }

    /// Bound lookahead and never pass a vote, a storage error or another
    /// state-machine completion. Cancellation leaves skipped messages intact.
    pub(crate) async fn recv_applied_prefix(&mut self, end: u64) -> Option<(sm::CommandSeq, ApplyResult<C>)> {
        while self.held.len() <= 8 && self.held.back().is_none_or(|n| {
            matches!(n, Notify::Tick { .. } | Notify::Network { response: replication::Response::Progress { .. } })
        }) {
            match self.rx.recv().await? {
                Notify::StateMachine {
                    command_result: sm::CommandResult {
                        command_seq,
                        result: Ok(sm::Response::Apply(applied)),
                    },
                } if applied.end <= end => return Some((command_seq, applied)),
                other => self.held.push_back(other),
            }
        }
        None
    }
}
