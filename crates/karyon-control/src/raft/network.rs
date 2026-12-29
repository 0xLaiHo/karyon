//! Real TCP / mTLS length-prefixed framed RPC transport for `OpenRaft` peer consensus messages
//! (`AppendEntries`, `Vote`, `InstallSnapshot`, `Forward`, `ReadIndex`) with peer certificate
//! authorization (`K06`) and deterministic fault injection for partition & leader-kill chaos tests.

mod parallel;
mod receipts;
mod rpc_trace;
use uuid::Uuid;

use crate::mtls::{extract_raft_peer_id_from_cert_der, resolve_tls_server_name};
use crate::raft::{GroupCommitCoordinator, KaryonRaftTypeConfig, RaftPeerNode};
use crate::{ControlError, RaftPeerTlsConfig};
use openraft::error::{
    ChangeMembershipError, ClientWriteError, InstallSnapshotError, NetworkError, RPCError,
    RaftError, Unreachable,
};
use openraft::network::snapshot_transport::{Chunked, SnapshotTransport, Streaming};
use openraft::network::{RPCOption, RaftNetwork, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::{ChangeMembers, Raft, RaftMetrics, StoredMembership};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::io;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

// Bound CPU work per poll even for the first, JSON-encoded, chunk. Old
// senders use OpenRaft's 3 MiB default, which we still accept on the JSON path.
pub(super) const SNAPSHOT_CHUNK_BYTES: usize = 256 * 1024;
const LEGACY_CHUNK_BYTES: usize = 3 * 1024 * 1024;
const MAX_RAFT_RPC_BYTES: usize = 64 * 1024 * 1024;

#[cfg(test)]
type PauseHeartbeat = tokio::sync::oneshot::Sender<tokio::sync::oneshot::Sender<()>>;

/// Deterministic asymmetric link fault controller for Raft network partition testing.
#[derive(Clone, Default)]
pub struct NetworkFaultController {
    #[cfg(test)]
    fresh_probe: Arc<Mutex<Option<tokio::sync::oneshot::Sender<u64>>>>,
    blocked_links: Arc<RwLock<HashSet<(u64, u64)>>>,
    #[cfg(test)]
    pause_heartbeat: Arc<Mutex<BTreeMap<u64, PauseHeartbeat>>>,
    #[cfg(test)]
    pause_data: Arc<Mutex<BTreeMap<u64, PauseHeartbeat>>>,
    #[cfg(test)]
    pause_snapshot: Arc<Mutex<BTreeMap<u64, PauseHeartbeat>>>,
    #[cfg(test)]
    refuse_dial: Arc<Mutex<Option<(u64, u64)>>>,
}

impl NetworkFaultController {
    pub fn new() -> Self {
        Self::default()
    }

    /// Blocks RPC traffic from `from` -> `to`.
    pub fn block_link(&self, from: u64, to: u64) {
        self.blocked_links
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert((from, to));
    }

    /// Isolates `node` symmetrically from every member in `peers`.
    pub fn isolate_node(&self, node: u64, peers: &[u64]) {
        let mut g = self
            .blocked_links
            .write()
            .unwrap_or_else(|e| e.into_inner());
        for &p in peers {
            if p != node {
                g.insert((node, p));
                g.insert((p, node));
            }
        }
    }

    /// Heals all blocked links across the cluster.
    pub fn heal_all(&self) {
        self.blocked_links
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    pub fn is_blocked(&self, from: u64, to: u64) -> bool {
        self.blocked_links
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&(from, to))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ForwardWrite {
    command: crate::ControlCommand,
    timestamp_ms: i64,
    #[serde(default)]
    rpc_id: Uuid,
}

#[derive(Serialize, Deserialize)]
enum RaftRpcRequest {
    Forward(Box<ForwardWrite>),
    ReadForwardReceipt(Uuid),
    ReadIndex,
    AddLearner {
        node_id: u64,
        peer: RaftPeerNode,
    },
    ChangeMembership {
        changes: ChangeMembers<u64, RaftPeerNode>,
        retain: bool,
    },
    PromoteVoter {
        node_id: u64,
        expected_addr: String,
    },
    ReplaceVoter {
        add_id: u64,
        expected_addr: String,
        remove_id: u64,
    },
    RemoveGateway {
        node_id: u64,
        voter: bool,
    },
    ClusterReplication,
    AppendEntries(parallel::WireAppend),
    Vote(VoteRequest<u64>),
    InstallSnapshot(InstallSnapshotRequest<KaryonRaftTypeConfig>),
    // Header followed by exactly len raw bytes on this authenticated stream.
    SnapshotChunk {
        rpc: InstallSnapshotRequest<KaryonRaftTypeConfig>,
        len: usize,
        crc32: u32,
    },
}

#[derive(Serialize, Deserialize)]
enum RaftRpcResponse {
    Forward(Box<Result<(u64, crate::CommandOutput), crate::ControlError>>),
    ReadIndex(Result<u64, crate::ControlError>),
    AddLearner(Result<u64, ControlError>),
    ChangeMembership(Result<u64, ControlError>),
    ReplaceVoter(Result<StoredMembership<u64, RaftPeerNode>, ControlError>),
    RemoveGateway(Result<StoredMembership<u64, RaftPeerNode>, ControlError>),
    ClusterReplication(Result<LeaderReplicationSnapshot, ControlError>),
    AppendEntries(Result<AppendEntriesResponse<u64>, RaftError<u64>>),
    Paired([u64; 3]),
    Vote(Result<VoteResponse<u64>, RaftError<u64>>),
    InstallSnapshot(Result<SnapshotAck, RaftError<u64, InstallSnapshotError>>),
}

// Old clients ignore the additional field. Old servers omit it, so a fresh
// connection always starts with a normal InstallSnapshot request.
#[derive(Serialize, Deserialize)]
struct SnapshotAck {
    vote: openraft::Vote<u64>,
    #[serde(default)]
    raw_chunks_v1: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct LeaderReplicationSnapshot {
    pub leader_id: u64,
    pub last_log_index: Option<u64>,
    pub replication: BTreeMap<u64, Option<u64>>,
}

impl LeaderReplicationSnapshot {
    pub(super) fn from_metrics(
        metrics: &RaftMetrics<u64, RaftPeerNode>,
    ) -> Result<Self, ControlError> {
        if metrics.current_leader != Some(metrics.id) {
            return Err(ControlError::NodeUnavailable(
                "Raft leadership changed".into(),
            ));
        }
        Ok(Self {
            leader_id: metrics.id,
            last_log_index: metrics.last_log_index,
            replication: metrics
                .replication
                .iter()
                .flatten()
                .map(|(&id, matched)| (id, matched.map(|log| log.index)))
                .collect(),
        })
    }
}

pub(super) fn map_client_write_error(
    err: RaftError<u64, ClientWriteError<u64, RaftPeerNode>>,
) -> ControlError {
    match err {
        RaftError::APIError(ClientWriteError::ForwardToLeader(e)) => {
            ControlError::NodeUnavailable(e.to_string())
        }
        RaftError::APIError(ClientWriteError::ChangeMembershipError(e)) => match e {
            ChangeMembershipError::InProgress(e) => ControlError::Conflict(e.to_string()),
            ChangeMembershipError::LearnerNotFound(e) => ControlError::NotFound(e.to_string()),
            ChangeMembershipError::EmptyMembership(e) => ControlError::BadRequest(e.to_string()),
        },
        RaftError::Fatal(e) => ControlError::InvalidState(e.to_string()),
    }
}

async fn write_frame<W: AsyncWrite + Unpin, T: Serialize>(
    w: &mut W,
    msg: &T,
) -> Result<(), io::Error> {
    let frame = encode_frame(msg)?;
    w.write_all(&frame).await?;
    w.flush().await
}

fn encode_frame<T: Serialize>(msg: &T) -> io::Result<Vec<u8>> {
    let mut frame = Vec::with_capacity(512);
    frame.extend_from_slice(&[0; 4]);
    serde_json::to_writer(&mut frame, msg).map_err(io::Error::other)?;
    let len = u32::try_from(frame.len() - 4)
        .map_err(|_| io::Error::other("raft rpc frame exceeds u32"))?;
    frame[..4].copy_from_slice(&len.to_be_bytes());
    Ok(frame)
}

async fn read_frame<R: AsyncBufRead + Unpin, T: for<'de> Deserialize<'de>>(
    r: &mut R,
) -> Result<T, io::Error> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_RAFT_RPC_BYTES {
        return Err(io::Error::other(format!(
            "raft rpc frame too large: {len} bytes"
        )));
    }
    if len == 0 {
        return Err(io::Error::other("empty raft rpc frame"));
    }
    // Rustls already owns the plaintext. Decode a contiguous RPC directly
    // from that record, consuming exactly one frame of a pipelined stream.
    if let Some(bytes) = r.fill_buf().await?.get(..len) {
        let value = serde_json::from_slice(bytes).map_err(io::Error::other)?;
        r.consume(len);
        return Ok(value);
    }
    // A frame spanning multiple records still uses the bounded slow path.
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    serde_json::from_slice(&buf).map_err(io::Error::other)
}

fn valid_snapshot_source(
    rpc: &InstallSnapshotRequest<KaryonRaftTypeConfig>,
    peer_id: Option<u64>,
) -> bool {
    peer_id.is_none_or(|id| rpc.vote.leader_id.voted_for() == Some(id))
}

fn chunk_crc(bytes: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(bytes);
    crc.sum()
}

async fn send_raw_chunk<S: AsyncBufRead + AsyncWrite + Unpin>(
    stream: &mut S,
    mut rpc: InstallSnapshotRequest<KaryonRaftTypeConfig>,
) -> io::Result<RaftRpcResponse> {
    let data = std::mem::take(&mut rpc.data);
    let header = RaftRpcRequest::SnapshotChunk {
        rpc,
        len: data.len(),
        crc32: chunk_crc(&data),
    };
    write_frame(stream, &header).await?;
    stream.write_all(&data).await?;
    stream.flush().await?;
    read_frame(stream).await
}

async fn read_raw_chunk<R: AsyncRead + Unpin>(
    reader: &mut R,
    mut rpc: InstallSnapshotRequest<KaryonRaftTypeConfig>,
    len: usize,
    crc32: u32,
) -> io::Result<InstallSnapshotRequest<KaryonRaftTypeConfig>> {
    if !(1..=SNAPSHOT_CHUNK_BYTES).contains(&len) || !rpc.data.is_empty() {
        return Err(io::Error::other("invalid snapshot chunk length"));
    }
    rpc.data.resize(len, 0);
    reader.read_exact(&mut rpc.data).await?;
    if chunk_crc(&rpc.data) != crc32 {
        return Err(io::Error::other("invalid snapshot chunk checksum"));
    }
    Ok(rpc)
}

// OpenRaft's Streaming allows arbitrary seeks (even past EOF) and checks
// only the snapshot id. Require a contiguous stream bound to the entire
// metadata and leader vote. Only snapshot transfers share this lock.
#[derive(Default)]
struct SnapshotReceiver {
    stream: Option<Streaming<KaryonRaftTypeConfig>>,
    progress: Option<SnapshotProgress>,
}

struct SnapshotProgress {
    vote: openraft::Vote<u64>,
    meta: openraft::SnapshotMeta<u64, RaftPeerNode>,
    bytes: u64,
    chunks: u64,
    raw_chunks: u64,
    last_chunk: std::time::Instant,
    started: std::time::Instant,
}

impl SnapshotReceiver {
    fn discard_abandoned(&mut self, now: std::time::Instant) {
        if self
            .progress
            .as_ref()
            .is_some_and(|p| now.duration_since(p.last_chunk) >= Duration::from_secs(30))
        {
            *self = Self::default();
        }
    }

    async fn receive(
        &mut self,
        raft: &Raft<KaryonRaftTypeConfig>,
        rpc: InstallSnapshotRequest<KaryonRaftTypeConfig>,
        raw: bool,
    ) -> Result<SnapshotAck, RaftError<u64, InstallSnapshotError>> {
        let vote = rpc.vote;
        let mut reply = SnapshotAck {
            vote: raft.with_raft_state(|state| *state.vote_ref()).await?,
            raw_chunks_v1: true,
        };
        if vote < reply.vote {
            return Ok(reply);
        }
        let mut progress = if rpc.offset == 0 {
            // A restarted transfer must truncate even if the id is unchanged.
            *self = Self::default();
            SnapshotProgress {
                vote,
                meta: rpc.meta.clone(),
                bytes: 0,
                chunks: 0,
                raw_chunks: 0,
                last_chunk: std::time::Instant::now(),
                started: std::time::Instant::now(),
            }
        } else if let Some(previous) = self
            .progress
            .take_if(|p| p.vote == vote && p.meta == rpc.meta && p.bytes == rpc.offset)
        {
            previous
        } else {
            // OpenRaft restarts at byte zero on SnapshotMismatch. This also
            // covers an acknowledgement lost after the last successful write.
            let segment = |offset| openraft::SnapshotSegmentId {
                id: rpc.meta.snapshot_id.clone(),
                offset,
            };
            return Err(RaftError::APIError(InstallSnapshotError::SnapshotMismatch(
                openraft::error::SnapshotMismatch {
                    expect: segment(0),
                    got: segment(rpc.offset),
                },
            )));
        };
        progress.bytes += rpc.data.len() as u64;
        progress.chunks += 1;
        progress.raw_chunks += u64::from(raw);
        if let Some(snapshot) = Chunked::receive_snapshot(&mut self.stream, raft, rpc).await? {
            // The final acknowledgement must include OpenRaft's vote check,
            // validated SQLite installation and durable generation publication.
            reply.vote = raft.install_full_snapshot(vote, snapshot).await?.vote;
            if reply.vote == vote {
                tracing::info!(
                    snapshot_id = %progress.meta.snapshot_id,
                    bytes = progress.bytes,
                    chunks = progress.chunks,
                    raw_chunks = progress.raw_chunks,
                    elapsed_ms = progress.started.elapsed().as_millis(),
                    "completed Raft snapshot transfer"
                );
            }
        } else {
            progress.last_chunk = std::time::Instant::now();
            self.progress = Some(progress);
        }
        Ok(reply)
    }
}

async fn handle_raft_rpc_stream<S: Wire>(
    mut stream: S,
    raft_c: Raft<KaryonRaftTypeConfig>,
    writer: Arc<tokio::sync::Mutex<()>>,
    group_commit: GroupCommitCoordinator,
    peer_id: Option<u64>,
    receiver: Arc<tokio::sync::Mutex<SnapshotReceiver>>,
    replies: Arc<receipts::Replies>,
) {
    let connection = rpc_trace::connection();
    let mut published = None;
    let mut first = true;
    while let Ok(req) = read_frame::<_, RaftRpcRequest>(&mut stream).await {
        // A new frame consumes the previous exchange. Its reply cannot
        // be collected from another socket once this stream is reused.
        drop(published.take());
        let reused = !std::mem::take(&mut first);
        let _maintenance = matches!(
            req,
            RaftRpcRequest::AddLearner { .. }
                | RaftRpcRequest::ChangeMembership { .. }
                | RaftRpcRequest::PromoteVoter { .. }
                | RaftRpcRequest::ReplaceVoter { .. }
                | RaftRpcRequest::RemoveGateway { .. }
        )
        .then(|| group_commit.maintenance());
        let resp = match req {
            RaftRpcRequest::Forward(command) => {
                let id = command.rpc_id;
                let mut span = rpc_trace::Span::start(id, "serve", peer_id.unwrap_or_default());
                if let Some(s) = span.as_mut() {
                    s.acquired(connection, reused, stream.tcp());
                }
                let result = group_commit
                    .submit(command.command, Some(command.timestamp_ms))
                    .await;
                let index = result.as_ref().map_or(0, |r| r.0);
                let eligible = matches!(
                    result,
                    Ok((_, crate::CommandOutput::BudgetPoolsCreated { .. }))
                );
                let status = if result.is_ok() { "ok" } else { "error" };
                let Ok(bytes) = encode_frame(&RaftRpcResponse::Forward(Box::new(result))) else {
                    break;
                };
                let frame = Arc::new(bytes);
                if eligible && let Some(peer) = peer_id {
                    published = replies.publish(peer, id, &frame);
                }
                if let Some(s) = span.as_mut() {
                    s.ready();
                }
                if stream.write_all(&frame).await.is_err() || stream.flush().await.is_err() {
                    break;
                }
                if let Some(s) = span.as_mut() {
                    s.sent();
                    s.finish(stream.tcp(), index, status);
                }
                continue;
            }
            RaftRpcRequest::ReadForwardReceipt(id) => {
                let Some(peer) = peer_id else { break };
                let mut lookup = rpc_trace::Span::start(id, "lookup", peer);
                if let Some(s) = lookup.as_mut() {
                    s.acquired(connection, reused, stream.tcp());
                }
                let Some(frame) = replies.read(peer, id) else {
                    if let Some(s) = lookup.as_mut() {
                        s.finish(stream.tcp(), 0, "miss");
                    }
                    break;
                };
                if let Some(s) = lookup.as_mut() {
                    s.ready();
                }
                if stream.write_all(&frame).await.is_err() || stream.flush().await.is_err() {
                    break;
                }
                if let Some(s) = lookup.as_mut() {
                    s.sent();
                    s.finish(stream.tcp(), 0, "ok");
                }
                break;
            }

            RaftRpcRequest::ReadIndex => {
                let res = raft_c
                    .ensure_linearizable()
                    .await
                    .map_err(|e| crate::ControlError::NodeUnavailable(e.to_string()))
                    .map(|read_log| read_log.map_or(0, |log| log.index));
                RaftRpcResponse::ReadIndex(res)
            }
            RaftRpcRequest::AddLearner { node_id, peer } => RaftRpcResponse::AddLearner(
                super::add_learner_on_leader(&raft_c, &writer, node_id, peer, true).await,
            ),
            RaftRpcRequest::ChangeMembership { changes, retain } => {
                RaftRpcResponse::ChangeMembership(
                    super::change_membership_on_leader(&raft_c, &writer, changes, retain)
                        .await
                        .map(|response| response.log_id.index),
                )
            }
            RaftRpcRequest::PromoteVoter {
                node_id,
                expected_addr,
            } => RaftRpcResponse::ChangeMembership(
                super::promote_voter_on_leader(&raft_c, &writer, node_id, expected_addr).await,
            ),
            RaftRpcRequest::ReplaceVoter {
                add_id,
                expected_addr,
                remove_id,
            } => RaftRpcResponse::ReplaceVoter(
                super::replace_voter_on_leader(&raft_c, &writer, add_id, expected_addr, remove_id)
                    .await,
            ),
            RaftRpcRequest::RemoveGateway { node_id, voter } => RaftRpcResponse::RemoveGateway(
                super::change_membership_on_leader(
                    &raft_c,
                    &writer,
                    super::removal_change(node_id, voter),
                    !voter,
                )
                .await
                .and_then(super::committed_membership_response),
            ),
            RaftRpcRequest::ClusterReplication => {
                let result = raft_c
                    .ensure_linearizable()
                    .await
                    .map_err(|e| ControlError::NodeUnavailable(e.to_string()))
                    .and_then(|_| {
                        LeaderReplicationSnapshot::from_metrics(&raft_c.metrics().borrow())
                    });
                RaftRpcResponse::ClusterReplication(result)
            }
            RaftRpcRequest::AppendEntries(r) => {
                if parallel::serve_wire(&mut stream, r, |rpc| raft_c.append_entries(rpc))
                    .await
                    .is_err()
                {
                    break;
                }
                continue;
            }
            RaftRpcRequest::Vote(r) => RaftRpcResponse::Vote(raft_c.vote(r).await),
            RaftRpcRequest::InstallSnapshot(rpc) => {
                if !valid_snapshot_source(&rpc, peer_id)
                    || !(1..=LEGACY_CHUNK_BYTES).contains(&rpc.data.len())
                {
                    break;
                }
                RaftRpcResponse::InstallSnapshot(
                    receiver.lock().await.receive(&raft_c, rpc, false).await,
                )
            }
            RaftRpcRequest::SnapshotChunk { rpc, len, crc32 } => {
                if !valid_snapshot_source(&rpc, peer_id) {
                    break;
                }
                let Ok(rpc) = read_raw_chunk(&mut stream, rpc, len, crc32).await else {
                    break;
                };
                RaftRpcResponse::InstallSnapshot(
                    receiver.lock().await.receive(&raft_c, rpc, true).await,
                )
            }
        };
        if write_frame(&mut stream, &resp).await.is_err() {
            break;
        }
    }
}

/// Serves incoming `OpenRaft` peer RPC connections on the isolated Raft runtime.
/// When `tls` is configured (required in production `karyon server` / `karyon up`), enforces
/// mutual TLS and verifies the peer certificate's `spiffe://karyon/raft-peer/<id>` identity
/// BEFORE decoding any `RaftRpcRequest` (`K06`).
pub async fn serve_raft_rpc_listener(
    listener: TcpListener,
    raft: Raft<KaryonRaftTypeConfig>,
    tls: Option<RaftPeerTlsConfig>,
) {
    let coordinator = GroupCommitCoordinator::spawn_on_handle(
        &tokio::runtime::Handle::current(),
        raft.clone(),
        Arc::new(karyon_schema::SystemClock),
        1,
        0,
    );
    serve_raft_rpc_with_writer(
        listener,
        raft,
        tls,
        Arc::new(tokio::sync::Mutex::new(())),
        coordinator,
    )
    .await
}

pub(super) async fn serve_raft_rpc_with_writer(
    listener: TcpListener,
    raft: Raft<KaryonRaftTypeConfig>,
    tls: Option<RaftPeerTlsConfig>,
    membership_writer: Arc<tokio::sync::Mutex<()>>,
    group_commit: GroupCommitCoordinator,
) {
    let acceptor = tls
        .as_ref()
        .map(|t| TlsAcceptor::from(t.server_config.clone()));
    let replies = Arc::new(receipts::Replies::default());
    let snapshot_receiver = Arc::new(tokio::sync::Mutex::new(SnapshotReceiver::default()));
    let allowed_peers = tls.as_ref().and_then(|t| t.allowed_peer_ids.clone());

    let mut reap = tokio::time::interval(Duration::from_secs(10));
    loop {
        let incoming = tokio::select! {
            connection = listener.accept() => connection,
            _ = reap.tick() => {
                if let Ok(mut receiver) = snapshot_receiver.try_lock() {
                    receiver.discard_abandoned(std::time::Instant::now());
                }
                continue;
            }
        };
        let Ok((stream, _peer)) = incoming else {
            break;
        };
        let _ = stream.set_nodelay(true);
        let raft_c = raft.clone();
        let acceptor_c = acceptor.clone();
        let allowed_c = allowed_peers.clone();
        let writer = membership_writer.clone();
        let coordinator = group_commit.clone();
        let receiver = snapshot_receiver.clone();
        let replies = replies.clone();
        tokio::spawn(async move {
            if let Some(acc) = acceptor_c {
                let Ok(tls_stream) = acc.accept(stream).await else {
                    return;
                };
                // Verify peer certificate carries a valid Raft peer SPIFFE identity!
                let peer_id = tls_stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|certs| certs.first())
                    .and_then(|leaf| extract_raft_peer_id_from_cert_der(leaf.as_ref()));
                let Some(peer_id) = peer_id else {
                    tracing::warn!(
                        "rejected Raft RPC connection: missing raft-peer certificate identity"
                    );
                    return;
                };
                if let Some(ref allowed) = allowed_c
                    && !allowed.contains(&peer_id)
                {
                    tracing::warn!(
                        peer_id,
                        "rejected Raft RPC connection: peer certificate not in authorized peer set"
                    );
                    return;
                }
                handle_raft_rpc_stream(
                    tls_stream,
                    raft_c,
                    writer,
                    coordinator,
                    Some(peer_id),
                    receiver,
                    replies,
                )
                .await;
            } else {
                handle_raft_rpc_stream(
                    BufReader::new(stream),
                    raft_c,
                    writer,
                    coordinator,
                    None,
                    receiver,
                    replies,
                )
                .await;
            }
        });
    }
}

const APPEND_FRAME_ENTRIES: usize = 8;
pub(super) const REPLICATION_WINDOW: usize = 4 * APPEND_FRAME_ENTRIES;
// After a durable snapshot a learner often needs a long prefix of small
// committed entries. Allow one larger *count* only within the same byte
// limit, without enlarging the speculative multi-frame window.
pub(super) const CATCHUP_ENTRIES: usize = 4 * REPLICATION_WINDOW;
pub(super) const CATCHUP_BYTES: usize = 64 * 1024;

// A lagging peer can persist ordinary, already committed entries in one
// append instead of contending with voters for a sync per pipeline frame.
// Bound the speculative encoding as well as the on-wire size. Large payloads
// keep the smaller frames so a slow link can still return prefix progress.
fn compact_catchup_frame(request: &RaftRpcRequest) -> io::Result<Option<Vec<u8>>> {
    const LIMIT: usize = CATCHUP_BYTES;
    let mut frame = vec![0; LIMIT + 4];
    let mut body = &mut frame[4..];
    match serde_json::to_writer(&mut body, request) {
        Ok(()) => {
            let len = LIMIT - body.len();
            frame.truncate(len + 4);
            frame[..4].copy_from_slice(&(len as u32).to_be_bytes());
            Ok(Some(frame))
        }
        Err(e) if e.io_error_kind() == Some(io::ErrorKind::WriteZero) => Ok(None),
        Err(e) => Err(io::Error::other(e)),
    }
}

// OpenRaft serializes its per-peer calls. Queue ordinary AppendEntries frames
// on this peer's ordered stream so disk sync can overlap the next transfer.
// A short window returns only the explicitly acknowledged prefix.
async fn append_window<S: AsyncBufRead + AsyncWrite + Unpin>(
    stream: &mut S,
    rpc: AppendEntriesRequest<KaryonRaftTypeConfig>,
    soft_deadline: tokio::time::Instant,
) -> io::Result<RaftRpcResponse> {
    use AppendEntriesResponse::{Conflict, PartialSuccess, Success};
    let mut ids: Vec<_> = rpc.entries.iter().map(|e| e.log_id).collect();
    let mut rpc = rpc;
    let mut width = APPEND_FRAME_ENTRIES;
    let last = ids.last().copied();
    if ids.len() > APPEND_FRAME_ENTRIES
        && last <= rpc.leader_commit
        && rpc
            .entries
            .iter()
            .all(|entry| matches!(entry.payload, openraft::EntryPayload::Normal(_)))
    {
        rpc.leader_commit = last;
        let request = RaftRpcRequest::AppendEntries(rpc.into());
        if let Some(frame) = compact_catchup_frame(&request)? {
            stream.write_all(&frame).await?;
            stream.flush().await?;
            width = ids.len();
        }
        let RaftRpcRequest::AppendEntries(wire) = request else {
            unreachable!()
        };
        rpc = wire.into();
    }
    // WAL lengths are an estimate. If the actual wire image does not
    // fit, retain the original four-frame budget and acknowledge only
    // those frames, even if every response is Success.
    let limited = width == APPEND_FRAME_ENTRIES && ids.len() > REPLICATION_WINDOW;
    if limited {
        ids.truncate(REPLICATION_WINDOW);
    }
    if width == APPEND_FRAME_ENTRIES {
        let mut entries = rpc.entries.into_iter();
        let mut prev = rpc.prev_log_id;
        for chunk in ids.chunks(APPEND_FRAME_ENTRIES) {
            let last = chunk.last().copied();
            let request = AppendEntriesRequest {
                vote: rpc.vote,
                prev_log_id: prev,
                leader_commit: rpc.leader_commit.min(last),
                entries: entries.by_ref().take(chunk.len()).collect(),
            };
            write_frame(stream, &RaftRpcRequest::AppendEntries(request.into())).await?;
            prev = last;
        }
    }

    let mut ack = rpc.prev_log_id;
    for (i, chunk) in ids.chunks(width).enumerate() {
        let response = if i == 0 {
            read_frame(stream).await?
        } else {
            match tokio::time::timeout_at(soft_deadline, read_frame(stream)).await {
                Ok(response) => response?,
                Err(_) => return Ok(RaftRpcResponse::AppendEntries(Ok(PartialSuccess(ack)))),
            }
        };
        match response {
            RaftRpcResponse::AppendEntries(Ok(Success)) => ack = chunk.last().copied(),
            // Conflict refers to the prev_log_id of this frame, not of the
            // outer call. A lost prefix requires a fresh synchronization.
            RaftRpcResponse::AppendEntries(Ok(Conflict)) if i > 0 => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "peer lost acknowledged prefix",
                ));
            }
            RaftRpcResponse::AppendEntries(Ok(PartialSuccess(id)))
                if id != ack && !id.is_some_and(|id| chunk.contains(&id)) =>
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "peer acknowledged outside current frame",
                ));
            }
            other => return Ok(other),
        }
    }
    Ok(RaftRpcResponse::AppendEntries(Ok(if limited {
        PartialSuccess(ack)
    } else {
        Success
    })))
}

enum ClientStream {
    Plain(BufReader<TcpStream>),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

trait Wire: Send + AsyncBufRead + AsyncWrite + Unpin {
    fn tcp(&self) -> &TcpStream;
}
impl Wire for BufReader<TcpStream> {
    fn tcp(&self) -> &TcpStream {
        self.get_ref()
    }
}
impl Wire for tokio_rustls::server::TlsStream<TcpStream> {
    fn tcp(&self) -> &TcpStream {
        self.get_ref().0
    }
}

impl ClientStream {
    fn tcp(&self) -> &TcpStream {
        match self {
            Self::Plain(s) => s.get_ref(),
            Self::Tls(s) => s.get_ref().0,
        }
    }
    async fn exchange(
        &mut self,
        req: &RaftRpcRequest,
        mut trace: Option<&mut rpc_trace::Span>,
    ) -> io::Result<RaftRpcResponse> {
        let frame = encode_frame(req)?;
        if let Some(t) = trace.as_deref_mut() {
            t.ready();
        }
        let wire: &mut dyn Wire = match self {
            Self::Plain(s) => s,
            Self::Tls(s) => s.as_mut(),
        };
        let mut wire = wire;
        wire.write_all(&frame).await?;
        wire.flush().await?;
        if let Some(t) = trace {
            t.sent();
        }
        read_frame(&mut wire).await
    }
}

impl Wire for tokio_rustls::client::TlsStream<TcpStream> {
    fn tcp(&self) -> &TcpStream {
        self.get_ref().0
    }
}

async fn connect_client_stream(
    addr: &str,
    expected_peer_id: Option<u64>,
    tls: Option<&RaftPeerTlsConfig>,
) -> Result<ClientStream, io::Error> {
    let tcp = TcpStream::connect(addr).await?;
    let _ = tcp.set_nodelay(true);
    if let Some(t) = tls {
        let connector = TlsConnector::from(t.client_config.clone());
        let sni = resolve_tls_server_name(addr, t.server_name.as_deref())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let tls_stream = connector.connect(sni, tcp).await?;
        let peer_id = tls_stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certs| certs.first())
            .and_then(|leaf| extract_raft_peer_id_from_cert_der(leaf.as_ref()))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "missing Raft peer identity",
                )
            })?;
        if expected_peer_id.is_some_and(|expected| expected != peer_id)
            || t.allowed_peer_ids
                .as_ref()
                .is_some_and(|ids| !ids.contains(&peer_id))
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "unauthorized Raft peer {peer_id} at {addr} (expected {expected_peer_id:?})"
                ),
            ));
        }
        Ok(ClientStream::Tls(Box::new(tls_stream)))
    } else {
        Ok(ClientStream::Plain(BufReader::new(tcp)))
    }
}

async fn roundtrip_stream(
    stream: &mut ClientStream,
    req: &RaftRpcRequest,
) -> Result<RaftRpcResponse, io::Error> {
    match stream {
        ClientStream::Plain(s) => {
            write_frame(s, req).await?;
            read_frame(s).await
        }
        ClientStream::Tls(s) => {
            write_frame(s.as_mut(), req).await?;
            read_frame(s.as_mut()).await
        }
    }
}

#[derive(Default)]
struct IdleLeader {
    id: u64,
    addr: String,
    streams: Vec<(u64, ClientStream)>,
}

pub(super) struct GatewayStreams {
    idle: Mutex<IdleLeader>,
    recoveries: tokio::sync::Semaphore,
}

impl Default for GatewayStreams {
    fn default() -> Self {
        Self {
            idle: Mutex::default(),
            recoveries: tokio::sync::Semaphore::new(2),
        }
    }
}

impl GatewayStreams {
    // Only classify gateway socket errors here. Preserve any application error
    // returned inside a successful Forward or ReadIndex RPC.
    fn transport(err: io::Error) -> ControlError {
        ControlError::Transport(format!("Raft leader RPC: {err}"))
    }

    fn take(&self, addr: &str, leader: u64) -> Option<(u64, ClientStream)> {
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        if idle.id != leader || idle.addr != addr {
            idle.streams.clear();
            idle.id = leader;
            addr.clone_into(&mut idle.addr);
        }
        while let Some((id, stream)) = idle.streams.pop() {
            let tcp = match &stream {
                ClientStream::Plain(s) if s.buffer().is_empty() => s.get_ref(),
                ClientStream::Plain(_) => continue,
                ClientStream::Tls(s) => s.get_ref().0,
            };
            if matches!(tcp.try_read(&mut [0]), Err(e) if e.kind() == io::ErrorKind::WouldBlock) {
                return Some((id, stream));
            }
        }
        None
    }

    async fn connect(
        &self,
        addr: &str,
        leader: u64,
        tls: Option<&RaftPeerTlsConfig>,
    ) -> Result<(u64, ClientStream, bool), ControlError> {
        match self.take(addr, leader) {
            Some((id, stream)) => Ok((id, stream, true)),
            None => Ok((
                rpc_trace::connection(),
                connect_client_stream(addr, Some(leader), tls)
                    .await
                    .map_err(Self::transport)?,
                false,
            )),
        }
    }

    fn recycle(&self, addr: &str, leader: u64, conn: u64, stream: ClientStream) {
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        if idle.id == leader && idle.addr == addr && idle.streams.len() < 64 {
            idle.streams.push((conn, stream));
        }
    }

    async fn recover(
        &self,
        addr: &str,
        leader: u64,
        id: Uuid,
        tls: &RaftPeerTlsConfig,
    ) -> Option<RaftRpcResponse> {
        // Misses, legacy peers and exhausted lookup slots leave the
        // original read intact. Never repeat the write on another stream.
        tokio::time::sleep(Duration::from_millis(16)).await;
        let _permit = self.recoveries.try_acquire().ok()?;
        let mut recovery = rpc_trace::Span::start(id, "read", leader);
        let mut other = connect_client_stream(addr, Some(leader), Some(tls))
            .await
            .ok()?;
        if let Some(s) = recovery.as_mut() {
            s.acquired(rpc_trace::connection(), false, other.tcp());
        }
        let req = RaftRpcRequest::ReadForwardReceipt(id);
        let resp = other.exchange(&req, recovery.as_mut()).await.ok()?;
        let RaftRpcResponse::Forward(answer) = &resp else {
            return None;
        };
        let (index, crate::CommandOutput::BudgetPoolsCreated { .. }) =
            answer.as_ref().as_ref().ok()?
        else {
            return None;
        };
        if let Some(s) = recovery.as_mut() {
            s.finish(other.tcp(), *index, "ok");
        }
        Some(resp)
    }

    pub(super) async fn forward(
        &self,
        addr: &str,
        leader: u64,
        command: crate::raft::TimestampedCommand,
        tls: Option<&RaftPeerTlsConfig>,
        trace: Option<&crate::raft::timing::GatewayTrace>,
    ) -> Result<(u64, crate::CommandOutput), ControlError> {
        let id = Uuid::new_v4();
        if let Some(t) = trace {
            let _ = t.rpc_id.set(id);
        }
        let mut span = rpc_trace::Span::start(id, "send", leader);
        let recovery = tls.filter(|_| {
            matches!(
                command.command,
                crate::ControlCommand::CreateBudgetPools { .. }
            )
        });
        let req = RaftRpcRequest::Forward(Box::new(ForwardWrite {
            command: command.command,
            timestamp_ms: command.timestamp_ms,
            rpc_id: id,
        }));
        let (conn, mut stream, reused) = self.connect(addr, leader, tls).await?;
        if let Some(s) = span.as_mut() {
            s.acquired(conn, reused, stream.tcp());
        }
        let (response, recovered) = {
            let primary = async {
                stream
                    .exchange(&req, span.as_mut())
                    .await
                    .map_err(Self::transport)
            };
            tokio::pin!(primary);
            if let Some(tls) = recovery {
                tokio::select! {
                    biased;
                    answer = &mut primary => (answer?, false),
                    other = self.recover(addr, leader, id, tls) => match other {
                        Some(done) => (done, true),
                        None => (primary.await?, false),
                    }
                }
            } else {
                (primary.await?, false)
            }
        };
        let RaftRpcResponse::Forward(answer) = response else {
            return Err(ControlError::Transport(
                "invalid forwarded Raft response".into(),
            ));
        };
        let result = *answer;
        if let Some(s) = span.as_mut() {
            let (index, status) = match &result {
                Ok((index, _)) if recovered => (*index, "recovered"),
                Ok((index, _)) => (*index, "ok"),
                Err(_) => (0, "error"),
            };
            s.finish(stream.tcp(), index, status);
        }
        // A recovered request may leave unread bytes on the original stream.
        if !recovered {
            self.recycle(addr, leader, conn, stream);
        }
        result
    }

    pub(super) async fn read_index(
        &self,
        addr: &str,
        leader: u64,
        tls: Option<&RaftPeerTlsConfig>,
    ) -> Result<u64, ControlError> {
        let (conn, mut stream, _) = self.connect(addr, leader, tls).await?;
        match roundtrip_stream(&mut stream, &RaftRpcRequest::ReadIndex)
            .await
            .map_err(Self::transport)?
        {
            RaftRpcResponse::ReadIndex(result) => {
                self.recycle(addr, leader, conn, stream);
                result
            }
            _ => Err(ControlError::Transport(
                "invalid Raft ReadIndex response".into(),
            )),
        }
    }
}

async fn membership_rpc(
    addr: &str,
    leader: u64,
    request: RaftRpcRequest,
    tls: Option<&RaftPeerTlsConfig>,
) -> Result<RaftRpcResponse, ControlError> {
    let mut stream = connect_client_stream(addr, Some(leader), tls)
        .await
        .map_err(|e| {
            ControlError::NodeUnavailable(format!("connect to Raft leader {leader}: {e}"))
        })?;
    roundtrip_stream(&mut stream, &request)
        .await
        .map_err(|e| ControlError::Transport(e.to_string()))
}

pub(super) async fn add_learner(
    addr: &str,
    leader: u64,
    node_id: u64,
    peer: RaftPeerNode,
    tls: Option<&RaftPeerTlsConfig>,
) -> Result<u64, ControlError> {
    match membership_rpc(
        addr,
        leader,
        RaftRpcRequest::AddLearner { node_id, peer },
        tls,
    )
    .await?
    {
        RaftRpcResponse::AddLearner(result) => result,
        _ => Err(ControlError::Transport(
            "invalid Raft AddLearner response".into(),
        )),
    }
}

pub(super) async fn change_membership(
    addr: &str,
    leader: u64,
    changes: ChangeMembers<u64, RaftPeerNode>,
    retain: bool,
    tls: Option<&RaftPeerTlsConfig>,
) -> Result<u64, ControlError> {
    match membership_rpc(
        addr,
        leader,
        RaftRpcRequest::ChangeMembership { changes, retain },
        tls,
    )
    .await?
    {
        RaftRpcResponse::ChangeMembership(result) => result,
        _ => Err(ControlError::Transport(
            "invalid Raft ChangeMembership response".into(),
        )),
    }
}

pub(super) async fn promote_voter(
    addr: &str,
    leader: u64,
    node_id: u64,
    expected_addr: String,
    tls: Option<&RaftPeerTlsConfig>,
) -> Result<u64, ControlError> {
    let request = RaftRpcRequest::PromoteVoter {
        node_id,
        expected_addr,
    };
    match membership_rpc(addr, leader, request, tls).await? {
        RaftRpcResponse::ChangeMembership(result) => result,
        _ => Err(ControlError::Transport(
            "invalid Raft promotion response".into(),
        )),
    }
}

pub(super) async fn replace_voter(
    addr: &str,
    leader: u64,
    add_id: u64,
    expected_addr: String,
    remove_id: u64,
    tls: Option<&RaftPeerTlsConfig>,
) -> Result<StoredMembership<u64, RaftPeerNode>, ControlError> {
    let request = RaftRpcRequest::ReplaceVoter {
        add_id,
        expected_addr,
        remove_id,
    };
    match membership_rpc(addr, leader, request, tls).await? {
        RaftRpcResponse::ReplaceVoter(result) => result,
        _ => Err(ControlError::Transport(
            "invalid Raft voter replacement response".into(),
        )),
    }
}

pub(super) async fn cluster_replication(
    addr: &str,
    leader: u64,
    tls: Option<&RaftPeerTlsConfig>,
) -> Result<LeaderReplicationSnapshot, ControlError> {
    match membership_rpc(addr, leader, RaftRpcRequest::ClusterReplication, tls).await? {
        RaftRpcResponse::ClusterReplication(result) => result,
        _ => Err(ControlError::Transport(
            "invalid Raft ClusterReplication response".into(),
        )),
    }
}

pub(super) async fn remove_gateway(
    addr: &str,
    leader: u64,
    node_id: u64,
    voter: bool,
    tls: Option<&RaftPeerTlsConfig>,
) -> Result<StoredMembership<u64, RaftPeerNode>, ControlError> {
    match membership_rpc(
        addr,
        leader,
        RaftRpcRequest::RemoveGateway { node_id, voter },
        tls,
    )
    .await?
    {
        RaftRpcResponse::RemoveGateway(result) => result,
        _ => Err(ControlError::Transport(
            "invalid Raft self-removal response".into(),
        )),
    }
}

// Each replication generation owns a distinct slot. A stream is absent
// throughout its RPC, including both responses to a pipelined append.
#[derive(Clone, Default)]
struct IdleStream(Arc<Mutex<Option<ClientStream>>>);

impl IdleStream {
    fn take(&self) -> Option<ClientStream> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    fn put(&self, stream: ClientStream) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(stream);
    }
}

pub struct TcpRaftNetworkFactory {
    source_node_id: u64,
    faults: NetworkFaultController,
    tls: Option<RaftPeerTlsConfig>,
    replication: BTreeMap<u64, (RaftPeerNode, IdleStream)>,
}

impl Clone for TcpRaftNetworkFactory {
    fn clone(&self) -> Self {
        Self::with_tls(self.source_node_id, self.faults.clone(), self.tls.clone())
    }
}

impl TcpRaftNetworkFactory {
    pub fn new(source_node_id: u64, faults: NetworkFaultController) -> Self {
        Self::with_tls(source_node_id, faults, None)
    }

    pub fn with_tls(
        source_node_id: u64,
        faults: NetworkFaultController,
        tls: Option<RaftPeerTlsConfig>,
    ) -> Self {
        Self {
            source_node_id,
            faults,
            tls,
            replication: BTreeMap::new(),
        }
    }
}

impl RaftNetworkFactory<KaryonRaftTypeConfig> for TcpRaftNetworkFactory {
    type Network = TcpRaftNetworkClient;

    async fn new_client(&mut self, target: u64, node: &RaftPeerNode) -> Self::Network {
        TcpRaftNetworkClient {
            source_node_id: self.source_node_id,
            target_node_id: target,
            target_addr: node.rpc_addr.clone(),
            faults: self.faults.clone(),
            tls: self.tls.clone(),
            conn: IdleStream::default(),
            retry_single: false,
            raw_chunks_v1: false,
        }
    }

    fn retain_replication_clients(
        &mut self,
        membership: Option<&openraft::Membership<u64, RaftPeerNode>>,
    ) {
        self.replication
            .retain(|id, (peer, _)| membership.and_then(|m| m.get_node(id)) == Some(peer));
    }

    async fn new_replication_client(&mut self, target: u64, node: &RaftPeerNode) -> Self::Network {
        let mut next = self.new_client(target, node).await;
        if let Some((previous, slot)) = self
            .replication
            .insert(target, (node.clone(), next.conn.clone()))
            && previous == *node
            && let Some(stream) = slot.take()
        {
            next.conn.put(stream);
        } else {
            // The first probe of a blank or reconnected peer may conflict
            // immediately. Establish its prefix before filling a window.
            next.retry_single = true;
        }
        next
    }
}

pub struct TcpRaftNetworkClient {
    source_node_id: u64,
    target_node_id: u64,
    target_addr: String,
    faults: NetworkFaultController,
    tls: Option<RaftPeerTlsConfig>,
    conn: IdleStream,
    retry_single: bool,
    raw_chunks_v1: bool,
}

impl TcpRaftNetworkClient {
    async fn send_rpc(
        &mut self,
        req: RaftRpcRequest,
        option: &RPCOption,
        flushed: Option<tokio::sync::oneshot::Receiver<()>>,
    ) -> Result<RaftRpcResponse, io::Error> {
        if self
            .faults
            .is_blocked(self.source_node_id, self.target_node_id)
        {
            self.conn.take();
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!(
                    "injected raft partition: {} -> {}",
                    self.source_node_id, self.target_node_id
                ),
            ));
        }

        let soft_deadline = tokio::time::Instant::now() + option.soft_ttl();
        tokio::time::timeout(option.hard_ttl(), async {
            let mut stream = match self.conn.take() {
                Some(stream) => stream,
                None => {
                    #[cfg(test)]
                    if *self.faults.refuse_dial.lock().unwrap()
                        == Some((self.source_node_id, self.target_node_id))
                    {
                        return Err(io::ErrorKind::ConnectionRefused.into());
                    }
                    self.raw_chunks_v1 = false;
                    connect_client_stream(
                        &self.target_addr,
                        Some(self.target_node_id),
                        self.tls.as_ref(),
                    )
                    .await?
                }
            };
            let req = match req {
                RaftRpcRequest::AppendEntries(rpc)
                    if flushed.is_some() || rpc.entries.len() > APPEND_FRAME_ENTRIES =>
                {
                    let response = match &mut stream {
                        ClientStream::Plain(s) => {
                            self.send_frames(s, rpc.into(), flushed, soft_deadline)
                                .await?
                        }
                        ClientStream::Tls(s) => {
                            self.send_frames(s.as_mut(), rpc.into(), flushed, soft_deadline)
                                .await?
                        }
                    };
                    // Unread replies must never be consumed by a later call.
                    if matches!(
                        response,
                        RaftRpcResponse::AppendEntries(Ok(AppendEntriesResponse::Success))
                    ) {
                        self.conn.put(stream);
                    }
                    return Ok(response);
                }
                RaftRpcRequest::InstallSnapshot(rpc) if self.raw_chunks_v1 => {
                    let response = match &mut stream {
                        ClientStream::Plain(s) => send_raw_chunk(s, rpc).await?,
                        ClientStream::Tls(s) => send_raw_chunk(s.as_mut(), rpc).await?,
                    };
                    if matches!(response, RaftRpcResponse::InstallSnapshot(_)) {
                        self.conn.put(stream);
                    }
                    return Ok(response);
                }
                other => other,
            };
            let response = roundtrip_stream(&mut stream, &req).await?;
            if matches!(
                (&req, &response),
                (
                    RaftRpcRequest::AppendEntries(_),
                    RaftRpcResponse::AppendEntries(_)
                ) | (RaftRpcRequest::Vote(_), RaftRpcResponse::Vote(_))
                    | (
                        RaftRpcRequest::InstallSnapshot(_),
                        RaftRpcResponse::InstallSnapshot(_)
                    )
            ) {
                self.conn.put(stream);
            }
            Ok(response)
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "raft peer rpc timed out"))?
    }

    async fn send_append(
        &mut self,
        mut rpc: AppendEntriesRequest<KaryonRaftTypeConfig>,
        option: RPCOption,
        flushed: Option<tokio::sync::oneshot::Receiver<()>>,
    ) -> Result<AppendEntriesResponse<u64>, RPCError<u64, RaftPeerNode, RaftError<u64>>> {
        let start = std::time::Instant::now();
        #[cfg(test)]
        {
            let hooks = if rpc.entries.is_empty() {
                &self.faults.pause_heartbeat
            } else {
                &self.faults.pause_data
            };
            let pause = hooks.lock().unwrap().remove(&self.target_node_id);
            if let Some(pause) = pause {
                let (resume, wait) = tokio::sync::oneshot::channel();
                if pause.send(resume).is_ok() {
                    let _ = wait.await;
                }
            }
        }
        let pipelined = flushed.is_some();
        // Cancellation can happen while sending later frames, before the
        // first ack is read. Retry with the original one-frame budget.
        let limit = if self.retry_single {
            APPEND_FRAME_ENTRIES
        } else if rpc.entries.len() > REPLICATION_WINDOW {
            // Never coalesce across a membership boundary or speculate
            // past the leader's committed position. The ordinary window
            // still supports mixed entries and lagging prefixes.
            rpc.entries
                .iter()
                .take(CATCHUP_ENTRIES)
                .take_while(|e| {
                    Some(e.log_id) <= rpc.leader_commit
                        && matches!(e.payload, openraft::EntryPayload::Normal(_))
                })
                .count()
                .max(REPLICATION_WINDOW)
        } else {
            REPLICATION_WINDOW
        };
        let truncated = rpc.entries.len() > limit;
        rpc.entries.truncate(limit);
        // Validate the actual request after limiting the probe. The outer
        // OpenRaft range may include more entries than we put on the wire.
        // Keep the common heartbeat and single-entry paths allocation-free.
        let prev = rpc.prev_log_id;
        let last = rpc.entries.last().map(|entry| entry.log_id);
        let prefix: Vec<_> = rpc.entries.iter().rev().skip(1).map(|e| e.log_id).collect();
        if truncated {
            rpc.leader_commit = rpc.leader_commit.min(last);
        }
        if let Some(id) = last {
            super::timing::record(id, "dispatch", start, self.target_node_id);
            self.retry_single = true;
        }
        let resp = self
            .send_rpc(RaftRpcRequest::AppendEntries(rpc.into()), &option, flushed)
            .await
            .map_err(|e| match e.kind() {
                io::ErrorKind::TimedOut => RPCError::Timeout(openraft::error::Timeout {
                    action: openraft::RPCTypes::AppendEntries,
                    id: self.source_node_id,
                    target: self.target_node_id,
                    timeout: option.hard_ttl(),
                }),
                io::ErrorKind::InvalidData if pipelined => RPCError::Network(NetworkError::new(&e)),
                _ => RPCError::Unreachable(Unreachable::new(&e)),
            })?;
        match resp {
            RaftRpcResponse::AppendEntries(Ok(AppendEntriesResponse::Success)) => {
                if let Some(log_id) = last {
                    self.retry_single = false;
                    super::timing::record(
                        log_id,
                        if pipelined { "pipeline" } else { "peer" },
                        start,
                        self.target_node_id,
                    );
                }
                if truncated {
                    Ok(AppendEntriesResponse::PartialSuccess(last))
                } else {
                    Ok(AppendEntriesResponse::Success)
                }
            }
            RaftRpcResponse::AppendEntries(Ok(AppendEntriesResponse::PartialSuccess(ack)))
                if ack != prev
                    && !ack.is_some_and(|id| Some(id) == last || prefix.contains(&id)) =>
            {
                self.conn.take();
                Err(RPCError::Network(NetworkError::new(&io::Error::new(
                    io::ErrorKind::InvalidData,
                    "peer acknowledged outside sent append range",
                ))))
            }
            RaftRpcResponse::AppendEntries(Ok(ok)) => Ok(ok),
            RaftRpcResponse::AppendEntries(Err(err)) => Err(RPCError::RemoteError(
                openraft::error::RemoteError::new(self.target_node_id, err),
            )),
            _ => Err(RPCError::Network(NetworkError::new(&io::Error::other(
                "unexpected raft rpc response variant for append_entries",
            )))),
        }
    }
}

impl RaftNetwork<KaryonRaftTypeConfig> for TcpRaftNetworkClient {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<KaryonRaftTypeConfig>,
        option: RPCOption,
    ) -> Result<AppendEntriesResponse<u64>, RPCError<u64, RaftPeerNode, RaftError<u64>>> {
        self.send_append(rpc, option, None).await
    }

    fn supports_parallel_commit(&self) -> bool {
        true
    }

    async fn append_entries_pipelined(
        &mut self,
        rpc: AppendEntriesRequest<KaryonRaftTypeConfig>,
        option: RPCOption,
        flushed: tokio::sync::oneshot::Receiver<()>,
    ) -> Result<AppendEntriesResponse<u64>, RPCError<u64, RaftPeerNode, RaftError<u64>>> {
        self.send_append(rpc, option, Some(flushed)).await
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<KaryonRaftTypeConfig>,
        option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<u64>,
        RPCError<u64, RaftPeerNode, RaftError<u64, InstallSnapshotError>>,
    > {
        #[cfg(test)]
        {
            let pause = self
                .faults
                .pause_snapshot
                .lock()
                .unwrap()
                .remove(&self.target_node_id);
            if let Some(pause) = pause {
                let (resume, wait) = tokio::sync::oneshot::channel();
                if pause.send(resume).is_ok() {
                    let _ = wait.await;
                }
            }
        }
        // OpenRaft supplies the same deadline for every chunk. Reserve the
        // full budget for the final chunk, which must include durable install.
        let option = if rpc.done {
            option
        } else {
            RPCOption::new(option.hard_ttl().min(Duration::from_millis(500)))
        };
        let resp = self
            .send_rpc(RaftRpcRequest::InstallSnapshot(rpc), &option, None)
            .await
            .map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))?;
        match resp {
            RaftRpcResponse::InstallSnapshot(Ok(ack)) => {
                self.raw_chunks_v1 = ack.raw_chunks_v1;
                Ok(InstallSnapshotResponse { vote: ack.vote })
            }
            RaftRpcResponse::InstallSnapshot(Err(err)) => Err(RPCError::RemoteError(
                openraft::error::RemoteError::new(self.target_node_id, err),
            )),
            _ => Err(RPCError::Network(NetworkError::new(&io::Error::other(
                "unexpected raft rpc response variant for install_snapshot",
            )))),
        }
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<u64>,
        option: RPCOption,
    ) -> Result<VoteResponse<u64>, RPCError<u64, RaftPeerNode, RaftError<u64>>> {
        let resp = self
            .send_rpc(RaftRpcRequest::Vote(rpc), &option, None)
            .await
            .map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))?;
        match resp {
            RaftRpcResponse::Vote(Ok(ok)) => Ok(ok),
            RaftRpcResponse::Vote(Err(err)) => Err(RPCError::RemoteError(
                openraft::error::RemoteError::new(self.target_node_id, err),
            )),
            _ => Err(RPCError::Network(NetworkError::new(&io::Error::other(
                "unexpected raft rpc response variant for vote",
            )))),
        }
    }
}

#[cfg(test)]
mod tests {
    mod paired;
    use super::*;

    #[tokio::test]
    async fn stalled_forward_reads_the_receipt_without_resubmitting_the_write() {
        let bundle = crate::mtls::MtlsClusterBundle::generate_for_local_cluster().unwrap();
        let server = bundle.build_raft_peer_tls(1, None).unwrap();
        let client = bundle.build_raft_peer_tls(2, None).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let peer = tokio::spawn(async move {
            let acceptor = TlsAcceptor::from(server.server_config);
            let mut primary = acceptor
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap();
            let req: serde_json::Value = read_frame(&mut primary).await.unwrap();
            let cmd: crate::raft::TimestampedCommand =
                serde_json::from_value(req["Forward"].clone()).unwrap();
            assert_eq!(cmd.timestamp_ms, 77);
            let mut lookup = acceptor
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap();
            let query: serde_json::Value = read_frame(&mut lookup).await.unwrap();
            let id = req["Forward"]["rpcId"].as_str().unwrap();
            assert_eq!(query, serde_json::json!({"ReadForwardReceipt":id}));
            let answer = (
                135,
                crate::CommandOutput::BudgetPoolsCreated { pools: vec![] },
            );
            write_frame(&mut lookup, &RaftRpcResponse::Forward(Box::new(Ok(answer))))
                .await
                .unwrap();
            let mut byte = [0];
            let _ = primary.read(&mut byte).await;
        });
        let gateway = GatewayStreams::default();
        let command = crate::raft::TimestampedCommand {
            command: crate::ControlCommand::CreateBudgetPools { pools: vec![] },
            timestamp_ms: 77,
        };
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            gateway.forward(&addr, 1, command, Some(&client), None),
        )
        .await
        .expect("stalled reply blocked the committed write")
        .unwrap();
        assert_eq!(
            result,
            (
                135,
                crate::CommandOutput::BudgetPoolsCreated { pools: vec![] }
            )
        );
        peer.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn authenticated_receipt_read_cannot_replay_or_steal_a_pool_write() {
        use karyon_schema::{BudgetPoolId, BudgetPoolSpec, Namespace, PricingCatalog};
        let temp = tempfile::tempdir().unwrap();
        let nodes = crate::raft::group_commit::isolated_cluster(temp.path(), 1, 0).await;
        let leader = &nodes[0];
        leader.faults().heal_all();
        let id = leader.node_id();
        let bundle = crate::mtls::MtlsClusterBundle::generate_for_local_cluster().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let tls = bundle.build_raft_peer_tls(id, None).unwrap();
        let serve = tokio::spawn(serve_raft_rpc_listener(
            listener,
            leader.raft().clone(),
            Some(tls),
        ));
        let client = bundle
            .build_raft_peer_tls(nodes[1].node_id(), None)
            .unwrap();
        let other = bundle
            .build_raft_peer_tls(nodes[2].node_id(), None)
            .unwrap();
        let connect = |config| connect_client_stream(&addr, Some(id), Some(config));
        let mut primary = connect(&client).await.unwrap();
        let spec = BudgetPoolSpec {
            pool_id: BudgetPoolId::new("read-receipt".to_string()),
            namespace: Namespace::new("default"),
            max_cost_micro_usd: 100,
            pricing_version: PricingCatalog::default_catalog().version,
        };
        let rpc_id = Uuid::new_v4();
        let first = RaftRpcRequest::Forward(Box::new(ForwardWrite {
            command: crate::ControlCommand::CreateBudgetPools { pools: vec![spec] },
            timestamp_ms: 77,
            rpc_id,
        }));
        let RaftRpcResponse::Forward(answer) =
            roundtrip_stream(&mut primary, &first).await.unwrap()
        else {
            panic!()
        };
        let (index, output) = (*answer).unwrap();
        let get = RaftRpcRequest::ReadForwardReceipt(rpc_id);
        let mut stranger = connect(&other).await.unwrap();
        assert!(roundtrip_stream(&mut stranger, &get).await.is_err());
        let mut same = connect(&client).await.unwrap();
        let RaftRpcResponse::Forward(copy) = roundtrip_stream(&mut same, &get).await.unwrap()
        else {
            panic!()
        };
        assert_eq!((*copy).unwrap(), (index, output));
        assert!(matches!(
            roundtrip_stream(&mut primary, &RaftRpcRequest::ReadIndex)
                .await
                .unwrap(),
            RaftRpcResponse::ReadIndex(Ok(_))
        ));
        let mut stale = connect(&client).await.unwrap();
        assert!(roundtrip_stream(&mut stale, &get).await.is_err());
        assert_eq!(leader.metrics().last_log_index, Some(index));
        serve.abort();
        for node in nodes {
            node.shutdown().await;
        }
    }
    async fn accept_buffered(listener: &TcpListener) -> BufReader<TcpStream> {
        BufReader::new(listener.accept().await.unwrap().0)
    }

    #[tokio::test]
    async fn fragmented_and_contiguous_frames_keep_the_next_header_and_raw_chunk_intact() {
        let first = "one";
        let second = "second message";
        let raw = [0u8, 1, 255, 9];
        let mut frames = encode_frame(&first).unwrap();
        frames.extend_from_slice(&encode_frame(&second).unwrap());
        frames.extend_from_slice(&raw);
        for capacity in [1, 5, 9, frames.len()] {
            let mut r = BufReader::with_capacity(capacity, frames.as_slice());
            assert_eq!(read_frame::<_, String>(&mut r).await.unwrap(), first);
            assert_eq!(read_frame::<_, String>(&mut r).await.unwrap(), second);
            let mut tail = [0; 4];
            r.read_exact(&mut tail).await.unwrap();
            assert_eq!(tail, raw);
        }
    }

    #[tokio::test]
    async fn frame_decoder_rejects_invalid_and_truncated_lengths() {
        for len in [0u32, 4, MAX_RAFT_RPC_BYTES as u32 + 1] {
            let bytes = len.to_be_bytes();
            assert!(
                read_frame::<_, String>(&mut bytes.as_slice())
                    .await
                    .is_err()
            );
        }
    }

    fn heartbeat(term: u64) -> AppendEntriesRequest<KaryonRaftTypeConfig> {
        AppendEntriesRequest {
            vote: openraft::Vote::new_committed(term, 1),
            prev_log_id: None,
            leader_commit: None,
            entries: vec![],
        }
    }

    async fn peer() -> (TcpListener, TcpRaftNetworkClient) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node = RaftPeerNode::new(listener.local_addr().unwrap().to_string());
        let client = TcpRaftNetworkFactory::new(1, NetworkFaultController::new())
            .new_client(2, &node)
            .await;
        (listener, client)
    }

    fn snapshot_chunk(
        offset: u64,
        data: Vec<u8>,
        done: bool,
    ) -> InstallSnapshotRequest<KaryonRaftTypeConfig> {
        InstallSnapshotRequest {
            vote: heartbeat(1).vote,
            meta: openraft::SnapshotMeta::default(),
            offset,
            data,
            done,
        }
    }

    #[tokio::test]
    async fn raw_snapshot_chunk_bounds_integrity_and_legacy_negotiation() {
        let vote = heartbeat(1).vote;
        let old = InstallSnapshotResponse { vote };
        let legacy: SnapshotAck =
            serde_json::from_value(serde_json::to_value(&old).unwrap()).unwrap();
        assert!(!legacy.raw_chunks_v1);
        let ack = SnapshotAck {
            vote,
            raw_chunks_v1: true,
        };
        let for_old: InstallSnapshotResponse<u64> =
            serde_json::from_value(serde_json::to_value(&ack).unwrap()).unwrap();
        assert_eq!(for_old, old);
        let data: Vec<u8> = (0u8..=255).cycle().take(SNAPSHOT_CHUNK_BYTES).collect();
        let rpc = snapshot_chunk(0, data.clone(), true);
        let json_len = serde_json::to_vec(&RaftRpcRequest::InstallSnapshot(rpc.clone()))
            .unwrap()
            .len()
            + 4;
        let empty = snapshot_chunk(0, vec![], true);
        let crc = chunk_crc(&data);
        let mut wire = Vec::new();
        write_frame(
            &mut wire,
            &RaftRpcRequest::SnapshotChunk {
                rpc: empty.clone(),
                len: data.len(),
                crc32: crc,
            },
        )
        .await
        .unwrap();
        let wire_len = wire.len() + data.len();
        eprintln!("snapshot chunk: JSON={json_len} bytes, raw={wire_len} bytes");
        assert!(wire_len * 3 < json_len);
        assert!(valid_snapshot_source(&rpc, Some(1)));
        assert!(!valid_snapshot_source(&rpc, Some(2)));
        assert!(
            read_raw_chunk(&mut &data[..], empty.clone(), data.len() + 1, crc)
                .await
                .is_err()
        );
        assert!(
            read_raw_chunk(&mut &data[..1], empty.clone(), data.len(), crc)
                .await
                .is_err()
        );
        assert!(
            read_raw_chunk(&mut &data[..], empty.clone(), data.len(), crc ^ 1)
                .await
                .is_err()
        );
        assert_eq!(
            read_raw_chunk(&mut &data[..], empty, data.len(), crc)
                .await
                .unwrap(),
            rpc
        );
    }

    #[tokio::test]
    async fn cancelled_snapshot_drops_stale_ack_and_renegotiates_with_legacy_peer() {
        let (listener, mut client) = peer().await;
        let options = || RPCOption::new(Duration::from_secs(2));
        let first = snapshot_chunk(0, vec![1], false);
        let retry = snapshot_chunk(1, vec![2], true);
        let ack = RaftRpcResponse::InstallSnapshot(Ok(SnapshotAck {
            vote: first.vote,
            raw_chunks_v1: true,
        }));
        let accept = async {
            let mut stream = accept_buffered(&listener).await;
            assert!(matches!(
                read_frame(&mut stream).await.unwrap(),
                RaftRpcRequest::InstallSnapshot(_)
            ));
            write_frame(&mut stream, &ack).await.unwrap();
            stream
        };
        let (res, mut old) = tokio::join!(client.install_snapshot(first, options()), accept);
        res.unwrap();
        tokio::select! {
            res = client.install_snapshot(retry.clone(),options()) => panic!("early reply: {res:?}"),
            () = async {
                let RaftRpcRequest::SnapshotChunk{rpc,len,crc32} = read_frame(&mut old).await.unwrap() else {
                    panic!("expected negotiated raw chunk")
                };
                assert_eq!(read_raw_chunk(&mut old,rpc,len,crc32).await.unwrap(),retry);
            } => {}
        }
        let _ = write_frame(&mut old, &ack).await;
        let legacy = async {
            let mut stream = accept_buffered(&listener).await;
            assert!(matches!(
                read_frame(&mut stream).await.unwrap(),
                RaftRpcRequest::InstallSnapshot(_)
            ));
            let response = serde_json::json!({"InstallSnapshot":{"Ok":{"vote":heartbeat(2).vote}}});
            write_frame(&mut stream, &response).await.unwrap();
        };
        let (res, server) = tokio::join!(
            client.install_snapshot(retry, options()),
            tokio::time::timeout(Duration::from_secs(3), legacy)
        );
        server.unwrap();
        assert_eq!(res.unwrap().vote, heartbeat(2).vote);
        assert!(!client.raw_chunks_v1);
    }

    #[tokio::test]
    async fn interrupted_snapshot_rejects_gaps_and_mixed_metadata_then_installs_on_final_ack() {
        use crate::raft::{RaftControlConfig, RaftControlNode, SqliteRaftStateMachine};
        use openraft::storage::RaftSnapshotBuilder;
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(karyon_schema::SystemClock);
        let engine = Arc::new(
            crate::StateEngine::open(&dir.path().join("source.sqlite"), clock.clone()).unwrap(),
        );
        engine.with_conn(|db| {
            db.execute(
                "INSERT INTO raft_meta VALUES ('last_applied', ?1), ('probe',hex(randomblob(600000)))",
                [serde_json::to_string(&log_id(9))?],
            )?;
            Ok(())
        }).unwrap();
        let expected = engine.get_raft_meta("probe").unwrap();
        let mut sm = SqliteRaftStateMachine::open(engine, &dir.path().join("source")).unwrap();
        let snapshot = sm.build_snapshot().await.unwrap();
        let data = snapshot.snapshot.into_inner();
        let chunks: Vec<_> = data
            .chunks(SNAPSHOT_CHUNK_BYTES)
            .enumerate()
            .map(|(index, bytes)| {
                let offset = index * SNAPSHOT_CHUNK_BYTES;
                let mut rpc = snapshot_chunk(
                    offset as u64,
                    bytes.to_vec(),
                    offset + bytes.len() == data.len(),
                );
                rpc.meta = snapshot.meta.clone();
                rpc
            })
            .collect();
        assert!(chunks.len() >= 3);
        let mut cfg =
            RaftControlConfig::single_node(dir.path().join("peer"), "127.0.0.1:0".parse().unwrap());
        cfg.node_id = 2;
        let node = RaftControlNode::start(cfg, clock, NetworkFaultController::new())
            .await
            .unwrap();
        let mut abandoned = SnapshotReceiver::default();
        abandoned
            .receive(node.raft(), chunks[0].clone(), false)
            .await
            .unwrap();
        abandoned.discard_abandoned(std::time::Instant::now() + Duration::from_secs(31));
        assert!(abandoned.stream.is_none());
        assert!(matches!(
            abandoned
                .receive(node.raft(), chunks[1].clone(), true)
                .await,
            Err(RaftError::APIError(InstallSnapshotError::SnapshotMismatch(
                _
            )))
        ));
        let mut client = TcpRaftNetworkFactory::new(1, NetworkFaultController::new())
            .new_client(2, &RaftPeerNode::new(node.bound_addr().to_string()))
            .await;
        let options = || RPCOption::new(Duration::from_secs(10));
        client
            .install_snapshot(chunks[0].clone(), options())
            .await
            .unwrap();
        assert!(client.raw_chunks_v1);
        let mut mixed = chunks[1].clone();
        mixed.meta.last_log_id = Some(log_id(10));
        let mut gap = chunks[1].clone();
        gap.offset = u64::MAX;
        for bad in [mixed, gap] {
            assert!(matches!(
                client.install_snapshot(bad, options()).await,
                Err(RPCError::RemoteError(openraft::error::RemoteError {
                    source: RaftError::APIError(InstallSnapshotError::SnapshotMismatch(_)),
                    ..
                }))
            ));
        }
        client.faults.block_link(1, 2);
        assert!(
            client
                .install_snapshot(chunks[1].clone(), options())
                .await
                .is_err()
        );
        client.faults.heal_all();
        for rpc in chunks.into_iter().skip(1) {
            assert!(
                node.state_engine()
                    .get_raft_meta("probe")
                    .unwrap()
                    .is_none()
            );
            client.install_snapshot(rpc, options()).await.unwrap();
        }
        assert!(node.state_engine().get_raft_meta("probe").unwrap() == expected);
        let installed = node.raft().get_snapshot().await.unwrap().unwrap();
        assert_eq!(installed.meta, snapshot.meta);
        assert!(installed.snapshot.into_inner() == data);
        node.shutdown().await;
    }

    async fn receive(listener: &TcpListener, term: u64) -> BufReader<TcpStream> {
        let mut socket = accept_buffered(listener).await;
        let RaftRpcRequest::AppendEntries(rpc) = read_frame(&mut socket).await.unwrap() else {
            panic!("expected AppendEntries")
        };
        assert_eq!(rpc.vote, heartbeat(term).vote);
        socket
    }

    #[tokio::test]
    async fn membership_rebuild_moves_only_idle_replication_connections() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node = RaftPeerNode::new(listener.local_addr().unwrap().to_string());
        let mut factory = TcpRaftNetworkFactory::new(1, NetworkFaultController::new());
        let options = || RPCOption::new(Duration::from_secs(2));
        let mut original = factory.new_replication_client(2, &node).await;
        let (res, mut socket) =
            tokio::join!(original.append_entries(heartbeat(1), options()), async {
                let mut peer = receive(&listener, 1).await;
                reply(&mut peer, AppendEntriesResponse::Success).await;
                peer
            });
        assert_eq!(res.unwrap(), AppendEntriesResponse::Success);
        drop(original);
        let members = openraft::Membership::new(
            vec![[1, 2].into()],
            BTreeMap::from([(1, RaftPeerNode::default()), (2, node.clone())]),
        );
        factory.retain_replication_clients(Some(&members));
        let mut separate = factory.new_client(2, &node).await;
        let (res, server) = tokio::join!(
            separate.append_entries(heartbeat(1), options()),
            tokio::time::timeout(Duration::from_secs(3), async {
                let mut other = receive(&listener, 1).await;
                reply(&mut other, AppendEntriesResponse::Conflict).await;
            })
        );
        server.unwrap();
        assert_eq!(res.unwrap(), AppendEntriesResponse::Conflict);
        let mut replacement = factory.new_replication_client(2, &node).await;
        let (res, ()) = tokio::join!(replacement.append_entries(heartbeat(1), options()), async {
            assert_eq!(read_append(&mut socket).await.vote, heartbeat(1).vote);
            reply(&mut socket, AppendEntriesResponse::Success).await;
        });
        assert_eq!(res.unwrap(), AppendEntriesResponse::Success);
        drop(replacement);
        let removed = openraft::Membership::new(
            vec![[1].into()],
            BTreeMap::from([(1, RaftPeerNode::default())]),
        );
        factory.retain_replication_clients(Some(&removed));
        let mut buf = [0; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), socket.read(&mut buf))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn membership_rebuild_never_inherits_an_inflight_reply() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node = RaftPeerNode::new(listener.local_addr().unwrap().to_string());
        let mut factory = TcpRaftNetworkFactory::new(1, NetworkFaultController::new());
        let options = || RPCOption::new(Duration::from_secs(2));
        let mut original = factory.new_replication_client(2, &node).await;
        let mut pending = Box::pin(original.append_entries(heartbeat(1), options()));
        let mut old = tokio::select! {
            res = &mut pending => panic!("unexpected response {res:?}"),
            peer = receive(&listener, 1) => peer,
        };
        let mut replacement = factory.new_replication_client(2, &node).await;
        reply(&mut old, AppendEntriesResponse::Success).await;
        assert_eq!(pending.await.unwrap(), AppendEntriesResponse::Success);
        let (res, server) = tokio::join!(
            replacement.append_entries(heartbeat(2), options()),
            tokio::time::timeout(Duration::from_secs(3), async {
                let mut new = receive(&listener, 2).await;
                reply(&mut new, AppendEntriesResponse::Conflict).await;
            })
        );
        server.unwrap();
        assert_eq!(res.unwrap(), AppendEntriesResponse::Conflict);
    }

    #[tokio::test]
    async fn membership_rebuild_drops_reassigned_and_failed_streams() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node = RaftPeerNode::new(listener.local_addr().unwrap().to_string());
        let mut factory = TcpRaftNetworkFactory::new(1, NetworkFaultController::new());
        let options = || RPCOption::new(Duration::from_secs(2));
        let mut previous = factory.new_replication_client(2, &node).await;
        let (res, server) = tokio::join!(
            previous.append_entries(heartbeat(1), options()),
            tokio::time::timeout(Duration::from_secs(3), async {
                let mut socket = receive(&listener, 1).await;
                reply(&mut socket, AppendEntriesResponse::Success).await;
                socket
            })
        );
        let mut old = server.unwrap();
        assert_eq!(res.unwrap(), AppendEntriesResponse::Success);
        drop(previous);
        let replacement = node.with_cluster_id("changed");
        let mut next = factory.new_replication_client(2, &replacement).await;
        let mut buf = [0; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), old.read(&mut buf))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        let (failure, ()) = tokio::join!(next.append_entries(heartbeat(2), options()), async {
            drop(
                tokio::time::timeout(Duration::from_secs(3), receive(&listener, 2))
                    .await
                    .unwrap(),
            );
        });
        assert!(failure.is_err());
        drop(next);
        let mut retry = factory.new_replication_client(2, &replacement).await;
        let (res, server) = tokio::join!(
            retry.append_entries(heartbeat(3), options()),
            tokio::time::timeout(Duration::from_secs(3), async {
                let mut new = receive(&listener, 3).await;
                reply(&mut new, AppendEntriesResponse::Conflict).await;
            })
        );
        server.unwrap();
        assert_eq!(res.unwrap(), AppendEntriesResponse::Conflict);
    }

    #[tokio::test]
    async fn cancelled_append_cannot_acknowledge_a_later_term() {
        let (listener, mut client) = peer().await;
        let options = || RPCOption::new(Duration::from_secs(2));
        let mut old = tokio::select! {
            res = client.append_entries(heartbeat(1), options()) => panic!("early reply: {res:?}"),
            socket = receive(&listener, 1) => socket,
        };
        let success = RaftRpcResponse::AppendEntries(Ok(AppendEntriesResponse::Success));
        let _ = write_frame(&mut old, &success).await;
        let server = async {
            let mut new = receive(&listener, 2).await;
            let conflict = RaftRpcResponse::AppendEntries(Ok(AppendEntriesResponse::Conflict));
            write_frame(&mut new, &conflict).await.unwrap();
        };
        let (result, reply) = tokio::join!(
            client.append_entries(heartbeat(2), options()),
            tokio::time::timeout(Duration::from_secs(3), server)
        );
        assert_eq!(result.unwrap(), AppendEntriesResponse::Conflict);
        reply.unwrap();
    }

    #[tokio::test]
    async fn append_deadline_is_distinct_from_partition() {
        let (listener, mut client) = peer().await;
        let ttl = Duration::from_millis(150);
        let (result, silent_peer) = tokio::join!(
            client.append_entries(heartbeat(1), RPCOption::new(ttl)),
            tokio::time::timeout(Duration::from_secs(2), receive(&listener, 1))
        );
        silent_peer.unwrap();
        let Err(RPCError::Timeout(deadline)) = result else {
            panic!("expected a deadline error")
        };
        assert_eq!(deadline.action, openraft::RPCTypes::AppendEntries);
        assert_eq!(
            (deadline.id, deadline.target, deadline.timeout),
            (1, 2, ttl)
        );
        client.faults.block_link(1, 2);
        let result = client
            .append_entries(heartbeat(2), RPCOption::new(ttl))
            .await;
        assert!(matches!(result, Err(RPCError::Unreachable(_))));
    }

    fn log_id(index: u64) -> openraft::LogId<u64> {
        openraft::LogId::new(openraft::CommittedLeaderId::new(1, 1), index)
    }

    fn catch_up(end: u64) -> AppendEntriesRequest<KaryonRaftTypeConfig> {
        AppendEntriesRequest {
            prev_log_id: Some(log_id(0)),
            leader_commit: Some(log_id(end)),
            entries: (1..=end)
                .map(|index| openraft::Entry {
                    log_id: log_id(index),
                    payload: openraft::EntryPayload::Blank,
                })
                .collect(),
            ..heartbeat(1)
        }
    }

    async fn read_append(
        socket: &mut BufReader<TcpStream>,
    ) -> AppendEntriesRequest<KaryonRaftTypeConfig> {
        let RaftRpcRequest::AppendEntries(req) = read_frame(socket).await.unwrap() else {
            panic!("expected AppendEntries")
        };
        req.into()
    }

    async fn reply(socket: &mut BufReader<TcpStream>, ack: AppendEntriesResponse<u64>) {
        write_frame(socket, &RaftRpcResponse::AppendEntries(Ok(ack)))
            .await
            .unwrap();
    }

    fn pending_entry() -> AppendEntriesRequest<KaryonRaftTypeConfig> {
        let mut rpc = catch_up(1);
        rpc.leader_commit = rpc.prev_log_id;
        rpc.entries[0].payload = openraft::EntryPayload::Normal(crate::raft::RaftBatchRequest {
            commands: vec![crate::raft::TimestampedCommand {
                command: crate::ControlCommand::AdvertiseCasPeer {
                    server_id: 1,
                    url: "https://peer.invalid".to_owned(),
                },
                timestamp_ms: 42,
            }],
        });
        rpc
    }

    fn pending_probe() -> AppendEntriesRequest<KaryonRaftTypeConfig> {
        AppendEntriesRequest {
            prev_log_id: Some(log_id(1)),
            leader_commit: Some(log_id(0)),
            ..heartbeat(1)
        }
    }

    #[tokio::test]
    async fn follower_accepts_matching_probe_during_sync_and_preserves_both_results_in_order() {
        use AppendEntriesResponse::{HigherVote, Success};
        let (server, peer) = tokio::io::duplex(4096);
        let mut server = BufReader::new(server);
        let mut peer = BufReader::new(peer);
        let (tx, mut requests) = tokio::sync::mpsc::unbounded_channel();
        let higher = openraft::Vote::new_committed(2, 2);
        let worker = async {
            parallel::serve_append(&mut server, pending_entry(), |req| async {
                let (reply, pending) = tokio::sync::oneshot::channel();
                tx.send((req, reply)).unwrap();
                pending.await.unwrap()
            })
            .await
            .unwrap();
            assert_eq!(server.read_u8().await.unwrap(), 42);
        };
        let driver = async {
            let (entry, durable) = requests.recv().await.unwrap();
            assert_eq!(entry.entries, pending_entry().entries);
            write_frame(
                &mut peer,
                &RaftRpcRequest::AppendEntries(pending_probe().into()),
            )
            .await
            .unwrap();
            peer.write_u8(42).await.unwrap();
            let (probe, fresh) = requests.recv().await.unwrap();
            assert!(probe.entries.is_empty());
            assert_eq!(probe.vote, entry.vote);
            assert_eq!(probe.prev_log_id, Some(entry.entries[0].log_id));
            assert_eq!(probe.leader_commit, entry.leader_commit);
            fresh.send(Ok(HigherVote(higher))).unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(10), peer.read_u8())
                    .await
                    .is_err()
            );
            durable.send(Ok(Success)).unwrap();
            for expected in [Success, HigherVote(higher)] {
                let RaftRpcResponse::AppendEntries(Ok(result)) =
                    read_frame(&mut peer).await.unwrap()
                else {
                    panic!("expected separate AppendEntries replies")
                };
                assert_eq!(result, expected);
            }
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(worker, driver);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn follower_does_not_consume_partial_or_unrelated_probes_while_syncing() {
        let mut variants = vec![
            pending_probe(),
            pending_probe(),
            pending_probe(),
            pending_entry(),
        ];
        variants[0].vote = heartbeat(2).vote;
        variants[1].prev_log_id = Some(log_id(2));
        variants[2].leader_commit = Some(log_id(1));
        let mut frames: Vec<Vec<u8>> = variants
            .into_iter()
            .map(|probe| encode_frame(&RaftRpcRequest::AppendEntries(probe.into())).unwrap())
            .collect();
        let mut short =
            encode_frame(&RaftRpcRequest::AppendEntries(pending_probe().into())).unwrap();
        short.pop();
        frames.extend([short, vec![0, 1], Vec::new()]);
        for frame in frames {
            let (server, mut peer) = tokio::io::duplex(4096);
            let mut server = BufReader::new(server);
            peer.write_all(&frame).await.unwrap();
            tokio::time::timeout(
                Duration::from_secs(1),
                parallel::serve_append(&mut server, pending_entry(), |req| async move {
                    assert!(!req.entries.is_empty());
                    tokio::task::yield_now().await;
                    Ok(AppendEntriesResponse::Success)
                }),
            )
            .await
            .unwrap()
            .unwrap();
            let mut unchanged = vec![0; frame.len()];
            server.read_exact(&mut unchanged).await.unwrap();
            assert_eq!(unchanged, frame);
            assert!(matches!(
                read_frame(&mut BufReader::new(peer)).await.unwrap(),
                RaftRpcResponse::AppendEntries(Ok(AppendEntriesResponse::Success))
            ));
        }
    }

    #[tokio::test]
    async fn pipeline_sends_data_before_flush_then_probes_before_reading_either_ack() {
        use AppendEntriesResponse::{Conflict, Success};
        let (listener, mut client) = peer().await;
        let (release, flushed) = tokio::sync::oneshot::channel();
        let options = || RPCOption::new(Duration::from_secs(2));
        let server = async {
            let mut socket = accept_buffered(&listener).await;
            let data = read_append(&mut socket).await;
            assert_eq!(data.entries, pending_entry().entries);
            assert_eq!(data.prev_log_id, Some(log_id(0)));
            assert_eq!(data.vote, heartbeat(1).vote);
            assert_eq!(data.leader_commit, Some(log_id(0)));
            assert!(
                tokio::time::timeout(Duration::from_millis(20), socket.read_u8())
                    .await
                    .is_err()
            );
            release.send(()).unwrap();
            let probe = read_append(&mut socket).await;
            assert!(probe.entries.is_empty());
            assert_eq!(probe.prev_log_id, Some(log_id(1)));
            assert_eq!(probe.vote, data.vote);
            assert_eq!(probe.leader_commit, data.leader_commit);
            reply(&mut socket, Success).await;
            reply(&mut socket, Success).await;
            assert_eq!(read_append(&mut socket).await.vote, heartbeat(2).vote);
            reply(&mut socket, Conflict).await;
        };
        let sender = async {
            let result = client
                .append_entries_pipelined(pending_entry(), options(), flushed)
                .await;
            assert_eq!(result.unwrap(), Success);
            client.append_entries(heartbeat(2), options()).await
        };
        let (result, peer) =
            tokio::join!(sender, tokio::time::timeout(Duration::from_secs(3), server));
        peer.unwrap();
        assert_eq!(result.unwrap(), Conflict);
    }

    #[tokio::test]
    async fn oversized_pipeline_waits_for_flush_before_sending_the_only_frame() {
        let (listener, mut client) = peer().await;
        let (release, flushed) = tokio::sync::oneshot::channel();
        let mut rpc = pending_entry();
        let openraft::EntryPayload::Normal(batch) = &mut rpc.entries[0].payload else {
            panic!()
        };
        let crate::ControlCommand::AdvertiseCasPeer { url, .. } = &mut batch.commands[0].command
        else {
            panic!()
        };
        url.push_str(&"z".repeat(256 * 1024));
        let server = async {
            let mut socket = accept_buffered(&listener).await;
            assert!(
                tokio::time::timeout(Duration::from_millis(40), socket.read_u8())
                    .await
                    .is_err()
            );
            release.send(()).unwrap();
            assert_eq!(read_append(&mut socket).await.entries.len(), 1);
            reply(&mut socket, AppendEntriesResponse::Success).await;
        };
        let (result, peer) = tokio::join!(
            client.append_entries_pipelined(rpc, RPCOption::new(Duration::from_secs(2)), flushed),
            tokio::time::timeout(Duration::from_secs(3), server)
        );
        peer.unwrap();
        assert_eq!(result.unwrap(), AppendEntriesResponse::Success);
    }

    #[tokio::test]
    async fn flushed_before_dispatch_sends_only_one_post_flush_request() {
        use AppendEntriesResponse::Success;
        let (listener, mut client) = peer().await;
        let (release, flushed) = tokio::sync::oneshot::channel();
        release.send(()).unwrap();
        let server = async {
            let mut socket = receive(&listener, 1).await;
            reply(&mut socket, Success).await;
            assert_eq!(read_append(&mut socket).await.vote, heartbeat(2).vote);
            reply(&mut socket, Success).await;
        };
        let sender = async {
            let opts = || RPCOption::new(Duration::from_secs(2));
            assert_eq!(
                client
                    .append_entries_pipelined(pending_entry(), opts(), flushed)
                    .await
                    .unwrap(),
                Success
            );
            client.append_entries(heartbeat(2), opts()).await
        };
        let (result, peer) =
            tokio::join!(sender, tokio::time::timeout(Duration::from_secs(3), server));
        peer.unwrap();
        assert_eq!(result.unwrap(), Success);
    }

    #[tokio::test]
    async fn pipeline_preserves_higher_votes_and_rejects_an_unconfirmed_entry() {
        use AppendEntriesResponse::{Conflict, HigherVote, PartialSuccess, Success};
        let vote = openraft::Vote::new_committed(2, 2);
        for (data, probe, expected) in [
            (HigherVote(vote), None, Some(HigherVote(vote))),
            (Success, Some(HigherVote(vote)), Some(HigherVote(vote))),
            (Success, Some(Conflict), None),
            (Success, Some(PartialSuccess(Some(log_id(1)))), None),
            (Conflict, Some(Conflict), Some(Conflict)),
        ] {
            let (listener, mut client) = peer().await;
            let (release, flushed) = tokio::sync::oneshot::channel();
            let server = async {
                let mut socket = receive(&listener, 1).await;
                release.send(()).unwrap();
                read_append(&mut socket).await;
                reply(&mut socket, data).await;
                if let Some(probe) = probe {
                    reply(&mut socket, probe).await;
                }
            };
            let (result, peer) = tokio::join!(
                client.append_entries_pipelined(
                    pending_entry(),
                    RPCOption::new(Duration::from_secs(2)),
                    flushed
                ),
                tokio::time::timeout(Duration::from_secs(3), server)
            );
            peer.unwrap();
            match expected {
                Some(ack) => assert_eq!(result.unwrap(), ack),
                None => assert!(matches!(result, Err(RPCError::Network(_)))),
            }
        }
    }

    #[tokio::test]
    async fn failed_flush_or_missing_probe_ack_discards_the_early_success() {
        use AppendEntriesResponse::{Conflict, Success};
        for cancel_flush in [true, false] {
            let (listener, mut client) = peer().await;
            let (release, flushed) = tokio::sync::oneshot::channel();
            let server = async {
                let mut old = receive(&listener, 1).await;
                reply(&mut old, Success).await;
                if cancel_flush {
                    drop(release);
                } else {
                    release.send(()).unwrap();
                    read_append(&mut old).await;
                }
                let mut fresh = receive(&listener, 2).await;
                reply(&mut fresh, Conflict).await;
            };
            let sender = async {
                let ttl = RPCOption::new(Duration::from_millis(250));
                let result = client
                    .append_entries_pipelined(pending_entry(), ttl, flushed)
                    .await;
                if cancel_flush {
                    assert!(matches!(result, Err(RPCError::Unreachable(_))));
                } else {
                    assert!(matches!(result, Err(RPCError::Timeout(_))));
                }
                client
                    .append_entries(heartbeat(2), RPCOption::new(Duration::from_secs(2)))
                    .await
            };
            let (result, peer) =
                tokio::join!(sender, tokio::time::timeout(Duration::from_secs(3), server));
            peer.unwrap();
            assert_eq!(result.unwrap(), Conflict);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stalled_snapshot_gets_periodic_heartbeats_but_no_empty_commit_fanout() {
        use crate::raft::{RaftControlConfig, RaftControlNode, group_commit::isolated_cluster};
        use karyon_schema::{NodeId, SystemClock};
        use tokio::sync::oneshot;
        let dir = tempfile::tempdir().unwrap();
        let nodes = isolated_cluster(dir.path(), 1, 0).await;
        let leader = &nodes[0];
        let raft = leader.raft();
        raft.runtime_config().tick(false);
        leader.faults().heal_all();
        let bound = Duration::from_secs(5);
        let write = |n| crate::ControlCommand::RegisterNode {
            node_id: NodeId::new(format!("snapshot-{n}")),
            instance_id: format!("instance-{n}"),
        };
        for n in 0..110 {
            leader.propose(write(n)).await.unwrap();
        }
        leader.trigger_snapshot().await.unwrap();
        raft.wait(Some(bound))
            .metrics(|m| m.purged.is_some(), "snapshot required")
            .await
            .unwrap();
        let mut cfg = RaftControlConfig::single_node(
            dir.path().join("peer-4"),
            "127.0.0.1:0".parse().unwrap(),
        );
        cfg.node_id = 4;
        let learner = RaftControlNode::start(cfg, Arc::new(SystemClock), leader.faults().clone())
            .await
            .unwrap();
        let (pause, held) = oneshot::channel();
        leader
            .faults()
            .pause_snapshot
            .lock()
            .unwrap()
            .insert(4, pause);
        raft.add_learner(
            4,
            RaftPeerNode::new(learner.bound_addr().to_string()),
            false,
        )
        .await
        .unwrap();
        let release = tokio::time::timeout(bound, held).await.unwrap().unwrap();
        let (pause, mut beat) = oneshot::channel();
        leader
            .faults()
            .pause_heartbeat
            .lock()
            .unwrap()
            .insert(4, pause);
        for n in 110..118 {
            tokio::time::timeout(bound, leader.propose(write(n)))
                .await
                .unwrap()
                .unwrap();
        }
        assert!(matches!(
            beat.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        raft.trigger().heartbeat().await.unwrap();
        tokio::time::timeout(bound, beat)
            .await
            .unwrap()
            .unwrap()
            .send(())
            .unwrap();
        release.send(()).unwrap();
        let tip = leader.metrics().last_applied.unwrap().index;
        leader
            .wait_for_learner_caught_up(4, tip, bound)
            .await
            .unwrap();
        learner
            .raft()
            .wait(Some(bound))
            .applied_index_at_least(Some(tip), "suffix committed after snapshot")
            .await
            .unwrap();
        assert!(learner.metrics().snapshot.is_some());
        learner.shutdown().await;
        for node in nodes {
            node.shutdown().await;
        }
    }

    fn committed_suffix() -> AppendEntriesRequest<KaryonRaftTypeConfig> {
        let mut rpc = catch_up(32);
        for entry in &mut rpc.entries {
            entry.payload = pending_entry().entries.pop().unwrap().payload;
        }
        rpc
    }

    #[tokio::test]
    async fn compact_learner_tail_stops_before_non_normal_or_uncommitted_entries() {
        for pending in [false, true] {
            let (listener, mut client) = peer().await;
            let mut rpc = catch_up(112);
            for entry in &mut rpc.entries {
                entry.payload = pending_entry().entries.pop().unwrap().payload;
            }
            if pending {
                rpc.leader_commit = Some(log_id(110));
            } else {
                rpc.entries[110].payload = openraft::EntryPayload::Blank;
            }
            let server = async {
                let mut stream = accept_buffered(&listener).await;
                let frame = read_append(&mut stream).await;
                assert_eq!(frame.entries.len(), 110);
                assert_eq!(frame.leader_commit, Some(log_id(110)));
                reply(&mut stream, AppendEntriesResponse::Success).await;
            };
            let (result, ()) = tokio::join!(
                client.append_entries(rpc, RPCOption::new(Duration::from_secs(2))),
                server
            );
            assert_eq!(
                result.unwrap(),
                AppendEntriesResponse::PartialSuccess(Some(log_id(110)))
            );
        }
    }

    #[tokio::test]
    async fn oversized_learner_tail_never_acknowledges_unsent_entries() {
        let (listener, mut client) = peer().await;
        let mut rpc = catch_up(100);
        for entry in &mut rpc.entries {
            entry.payload = pending_entry().entries.pop().unwrap().payload;
        }
        let openraft::EntryPayload::Normal(batch) = &mut rpc.entries[48].payload else {
            panic!()
        };
        let crate::ControlCommand::AdvertiseCasPeer { url, .. } = &mut batch.commands[0].command
        else {
            panic!()
        };
        url.push_str(&"x".repeat(CATCHUP_BYTES));
        let server = async {
            let mut stream = accept_buffered(&listener).await;
            for i in 0..4 {
                let frame = read_append(&mut stream).await;
                assert_eq!(frame.entries.len(), 8);
                assert_eq!(frame.leader_commit, Some(log_id(8 * (i + 1))));
                reply(&mut stream, AppendEntriesResponse::Success).await;
            }
        };
        let (result, ()) = tokio::join!(
            client.append_entries(rpc, RPCOption::new(Duration::from_secs(2))),
            server
        );
        assert_eq!(
            result.unwrap(),
            AppendEntriesResponse::PartialSuccess(Some(log_id(32)))
        );
    }

    #[tokio::test]
    async fn first_probe_and_retry_reject_unsent_or_wrong_term_ack() {
        use AppendEntriesResponse::PartialSuccess;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node = RaftPeerNode::new(listener.local_addr().unwrap().to_string());
        let mut client = TcpRaftNetworkFactory::new(1, NetworkFaultController::new())
            .new_replication_client(2, &node)
            .await;
        let options = || RPCOption::new(Duration::from_secs(2));
        let server = async {
            let wrong_term = openraft::LogId::new(openraft::CommittedLeaderId::new(2, 1), 5);
            for ack in [log_id(20), wrong_term, log_id(5)] {
                let mut stream = accept_buffered(&listener).await;
                let rpc = read_append(&mut stream).await;
                assert_eq!(rpc.entries.len(), 8);
                assert_eq!(rpc.leader_commit, Some(log_id(8)));
                reply(&mut stream, PartialSuccess(Some(ack))).await;
            }
        };
        let sender = async {
            for _ in 0..2 {
                assert!(matches!(
                    client.append_entries(committed_suffix(), options()).await,
                    Err(RPCError::Network(_))
                ));
            }
            assert_eq!(
                client
                    .append_entries(committed_suffix(), options())
                    .await
                    .unwrap(),
                PartialSuccess(Some(log_id(5)))
            );
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(sender, server);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn committed_suffix_requires_one_exact_ack_and_retries_small_after_lost_reply() {
        use AppendEntriesResponse::{PartialSuccess, Success};
        for invalid_reply in [false, true] {
            let (listener, mut client) = peer().await;
            let options = || RPCOption::new(Duration::from_secs(2));
            let server = async {
                let mut stream = accept_buffered(&listener).await;
                let rpc = read_append(&mut stream).await;
                assert_eq!(rpc.prev_log_id, Some(log_id(0)));
                assert_eq!(rpc.leader_commit, Some(log_id(32)));
                assert_eq!(rpc.entries.len(), 32);
                if invalid_reply {
                    reply(&mut stream, PartialSuccess(Some(log_id(33)))).await;
                }
                drop(stream);
                let mut fresh = accept_buffered(&listener).await;
                let retry = read_append(&mut fresh).await;
                assert_eq!(retry.prev_log_id, Some(log_id(0)));
                assert_eq!(retry.leader_commit, Some(log_id(8)));
                assert_eq!(retry.entries.len(), 8);
                reply(&mut fresh, Success).await;
            };
            let sender = async {
                assert!(
                    client
                        .append_entries(committed_suffix(), options())
                        .await
                        .is_err()
                );
                assert_eq!(
                    client
                        .append_entries(committed_suffix(), options())
                        .await
                        .unwrap(),
                    PartialSuccess(Some(log_id(8)))
                );
            };
            tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(sender, server);
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn pending_and_oversized_suffixes_keep_prefix_progress() {
        use AppendEntriesResponse::PartialSuccess;
        for oversized in [false, true] {
            let (listener, mut client) = peer().await;
            let mut rpc = committed_suffix();
            if oversized {
                let openraft::EntryPayload::Normal(batch) = &mut rpc.entries[0].payload else {
                    panic!()
                };
                let crate::ControlCommand::AdvertiseCasPeer { url, .. } =
                    &mut batch.commands[0].command
                else {
                    panic!()
                };
                url.push_str(&"z".repeat(64 * 1024));
            } else {
                rpc.leader_commit = Some(log_id(31));
            }
            let server = async {
                let mut stream = accept_buffered(&listener).await;
                for start in [1, 9, 17, 25] {
                    let frame = read_append(&mut stream).await;
                    assert_eq!(frame.prev_log_id, Some(log_id(start - 1)));
                    assert_eq!(frame.entries.len(), 8);
                }
                reply(&mut stream, PartialSuccess(Some(log_id(5)))).await;
            };
            let (result, ()) = tokio::join!(
                client.append_entries(rpc, RPCOption::new(Duration::from_secs(2))),
                server
            );
            assert_eq!(result.unwrap(), PartialSuccess(Some(log_id(5))));
        }
    }

    #[tokio::test]
    async fn catch_up_sends_ordered_frames_before_first_ack_and_bounds_the_window() {
        let (listener, mut client) = peer().await;
        let wait = Duration::from_secs(3);
        let server = async {
            let mut stream = accept_buffered(&listener).await;
            for start in [1, 9, 17, 25] {
                let rpc = read_append(&mut stream).await;
                assert_eq!(rpc.vote, heartbeat(1).vote);
                assert_eq!(rpc.prev_log_id, Some(log_id(start - 1)));
                assert_eq!(rpc.leader_commit, Some(log_id(start + 7)));
                assert_eq!(rpc.entries.len(), 8);
                for (entry, expected) in rpc.entries.iter().zip(start..start + 8) {
                    assert_eq!(entry.log_id, log_id(expected));
                }
            }
            for _ in 0..4 {
                reply(&mut stream, AppendEntriesResponse::Success).await;
            }
        };
        let (res, ()) = tokio::join!(
            client.append_entries(catch_up(35), RPCOption::new(wait)),
            server
        );
        assert_eq!(
            res.unwrap(),
            AppendEntriesResponse::PartialSuccess(Some(log_id(32)))
        );
    }

    #[tokio::test]
    async fn higher_vote_mid_window_discards_unread_replies_before_next_term() {
        let (listener, mut client) = peer().await;
        let vote = openraft::Vote::new_committed(2, 2);
        let options = || RPCOption::new(Duration::from_secs(3));
        let server = async {
            let mut stale = accept_buffered(&listener).await;
            for _ in 0..3 {
                read_append(&mut stale).await;
            }
            reply(&mut stale, AppendEntriesResponse::Success).await;
            reply(&mut stale, AppendEntriesResponse::HigherVote(vote)).await;
            let _ = write_frame(
                &mut stale,
                &RaftRpcResponse::AppendEntries(Ok(AppendEntriesResponse::Success)),
            )
            .await;
            let mut fresh = receive(&listener, 3).await;
            reply(&mut fresh, AppendEntriesResponse::Conflict).await;
        };
        let sender = async {
            let result = client.append_entries(catch_up(17), options()).await;
            assert_eq!(result.unwrap(), AppendEntriesResponse::HigherVote(vote));
            client.append_entries(heartbeat(3), options()).await
        };
        let (res, peer) =
            tokio::join!(sender, tokio::time::timeout(Duration::from_secs(5), server));
        peer.unwrap();
        assert_eq!(res.unwrap(), AppendEntriesResponse::Conflict);
    }

    #[tokio::test]
    async fn stalled_second_ack_can_only_report_the_durable_prefix() {
        let (listener, mut client) = peer().await;
        let server = async {
            let mut stream = accept_buffered(&listener).await;
            read_append(&mut stream).await;
            let second = read_append(&mut stream).await;
            assert_eq!(second.entries.len(), 1);
            assert_eq!(second.prev_log_id, Some(log_id(8)));
            reply(&mut stream, AppendEntriesResponse::Success).await;
            stream
        };
        let (result, _silent) = tokio::join!(
            client.append_entries(catch_up(9), RPCOption::new(Duration::from_millis(500))),
            server
        );
        assert_eq!(
            result.unwrap(),
            AppendEntriesResponse::PartialSuccess(Some(log_id(8)))
        );
    }

    #[tokio::test]
    async fn interrupted_window_retries_one_frame_then_reopens_the_pipeline() {
        let (listener, mut client) = peer().await;
        let options = || RPCOption::new(Duration::from_secs(2));
        let mut old = tokio::select! {
            result = client.append_entries(catch_up(17),options()) => panic!("early ack: {result:?}"),
            socket = receive(&listener, 1) => socket,
        };
        let _ = write_frame(
            &mut old,
            &RaftRpcResponse::AppendEntries(Ok(AppendEntriesResponse::Success)),
        )
        .await;
        let server = async {
            let mut fresh = accept_buffered(&listener).await;
            let first = read_append(&mut fresh).await;
            assert_eq!(first.entries.len(), 8);
            assert_eq!(first.leader_commit, Some(log_id(8)));
            reply(&mut fresh, AppendEntriesResponse::Success).await;
            let second = read_append(&mut fresh).await;
            let third = read_append(&mut fresh).await;
            assert_eq!(second.prev_log_id, Some(log_id(8)));
            assert_eq!(third.prev_log_id, Some(log_id(16)));
            reply(&mut fresh, AppendEntriesResponse::Success).await;
            reply(&mut fresh, AppendEntriesResponse::Success).await;
        };
        let sender = async {
            let first = client.append_entries(catch_up(17), options()).await;
            assert_eq!(
                first.unwrap(),
                AppendEntriesResponse::PartialSuccess(Some(log_id(8)))
            );
            let mut tail = catch_up(17);
            tail.prev_log_id = Some(log_id(8));
            tail.entries.drain(..8);
            client.append_entries(tail, options()).await
        };
        let (result, ()) = tokio::join!(sender, server);
        assert_eq!(result.unwrap(), AppendEntriesResponse::Success);
    }
}
