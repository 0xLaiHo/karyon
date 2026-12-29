# OpenRaft 0.9.26 for Karyon

This directory contains the published crate's src, Cargo.toml and README.md
under its Apache-2.0 option. The original release is at
https://crates.io/crates/openraft/0.9.26, commit
19f2f6f0cf9834ebed2742e24597380fa61f9c60, crate SHA-256
6e6470b76207acaab8e73f320a4a3674b4f517c4a0647c740f039bcd5a08ff9c.

Compare the following local changes against the published crate before rebasing.

The leader may overlap replication of one normal or membership entry with
its own flush.

* src/storage/v2.rs makes speculative copying opt-in for stores with a durable
  restart fence. The default returns None.
* src/core/raft_core.rs processes the membership rebuild before the flush and
  starts inline sends only from an adjacent, matched prefix. It checks every
  peer in the initial replication batch and leaves other commands in order.
  The gate travels with the local flush callback.
  During an API drain the leader processes ready notifications in FIFO order
  before starting the next client write or membership change. This consumes
  the normal round budget and avoids blocking a completed apply or quorum
  response behind the next WAL sync.
* src/core/notify.rs lets the leader deliver a completed Apply for an
  already committed prefix during the next WAL flush. It can look past up
  to eight pending ticks or replication progress messages. Votes, storage
  errors, and other state machine results stop the search. The normal event
  loop processes all deferred messages in FIFO order after the flush.
  Peer progress and leases still require the usual session and request checks.
  The leader advances its local match only after both the append and
  flush callback succeed.
* src/storage/callback.rs carries the peer gates inside LogFlushed.
  Karyon's writer calls it after publishing the synced entries. Successful
  delivery of the flush result wakes the peers directly to send their fresh
  probes. Errors and abandoned callbacks drop the gates. The core still
  validates the peer responses and applies the committed entry in order.
* src/replication/request.rs carries the entry and a one-shot gate.
* src/replication/mod.rs consumes that pair once. A retry uses the log reader.
  The timestamp for lease accounting is taken before the initial send.
* src/network/network.rs supplies a wait-first default. Karyon's transport
  requires fresh contact after local sync and closes incomplete streams.

The core handles client writes and membership changes in API FIFO order.
Neither waits for the preceding entry to reach quorum before appending.
A conflicting change still goes through the membership handler's InProgress
check. A write following a pending change uses the effective membership,
including both majorities during joint consensus.

For a normal or membership entry, src/core/raft_core.rs can extend one
outstanding single-entry append on a parallel worker. The
original range must start at the peer's matched prefix and end immediately
before the new entry. The core keeps the request ID and extends the range
only if it queues a storage-approved copy with its own flush gate.
The first ACK advances matching only through the original entry.

src/replication/mod.rs sends this suffix only after the preceding entry
matches. A queued prefix, partial response or payload retry can hold one
suffix. A conflict or terminal error discards it, including a copy that
arrives after the failure. The core retries through the ordinary log reader.
Session validation, fresh post-flush contact and ordered application still
apply to each entry.

After the quorum grants a current-term entry,
src/engine/handler/replication_handler/mod.rs queues Commit before
ReplicateCommitted. The runtime saves the commit position and enqueues
application before waking replication streams. It does not wait for
application before notifying peers. Clients still wait for apply results.
The joint quorum and term checks are unchanged.

On a membership change, src/engine/handler/replication_handler/mod.rs
passes the old in-flight state to the runtime before resetting progress.
src/core/raft_core.rs can keep a replication task with a separate commit
channel for the same committed vote and node with a match in this term.
A nonblocking heartbeat guard covers the handoff until the worker consumes
the membership marker from its FIFO. A snapshot, busy heartbeat or second
overlapping handoff forces a restart. For an active append, the runtime
restores the original request and discards the duplicate send. Only that
request can report progress under the prior membership, until it finishes
or the worker reports progress under the new membership. Queued logs and
split ranges continue across the marker.
The debug span for main captures the session at task startup. After a
handoff use the membership ID on the response for configuration checks.

src/network/factory.rs lets a transport keep idle replication connections
across a membership change. Karyon moves only a completed data connection for
an unchanged target. Votes, snapshot clients, pending responses and reads
are never inherited. Quitting leadership clears retained connections and retires the old streams.

Karyon's network opts into a second connection for empty commit notices.
src/core/raft_core.rs supplies this connection to src/replication/mod.rs.
Only a current-term committed tip already matched on that peer qualifies.
One notice can be in flight, with one newer watermark pending. Both live
inside the replication session. Dropping the handle cancels the notice.
Higher votes still reach the core. Notice responses cannot advance match,
renew the leader quorum lease or count toward a quorum. The data stream continues to carry the latest commit.

For parallel transports, src/replication/mod.rs drives a third connection
for periodic heartbeats. The core can dispatch a pulse even during a data
RPC or snapshot transfer. A tick captures the session ID and matched prefix,
and bounds the advertised commit by that prefix. At most one heartbeat can
be pending or in flight. The guard also prevents a session handoff during
that interval. A higher vote goes to the core. A heartbeat may update the
peer clock but never advances matching or consumes a data request. Only a
conflict for the still-current idle prefix can trigger a new search.
Transports without parallel commit support keep the inline heartbeat.

A follower may learn that its durable tip committed via the next data RPC.
src/core/raft_core.rs passes the commit ID to src/engine/engine_impl.rs.
After validating the vote and preceding log, the engine queues the ordinary
Commit before AppendInputEntries only for an already accepted tip one entry
ahead of local commit, a matching persisted vote, stable membership, one
adjacent normal entry and an empty command queue. The new append and RPC
response still wait for storage. A failure of that append cannot invalidate
the already committed prefix. The regular post-append commit check is
monotonic and does not enqueue duplicate application.

Three files allow log apply during immutable snapshot reads.

* src/storage/mod.rs and src/storage/v2.rs define an optional two-stage read.
  By default the state machine completes get_current_snapshot inline.
* src/core/sm/worker.rs owns one read future at a time. It prepares the
  snapshot in order, polls the read alongside commands, and drains earlier
  requests before install. A read failure still stops the worker.

No wire format, quorum rule, election timeout or persisted record changed.
Run bash scripts/ci_lint.sh in Karyon's root. The transport, storage and
three-node tests live in karyon-control, including isolation after both peers
flush but before the leader does.
