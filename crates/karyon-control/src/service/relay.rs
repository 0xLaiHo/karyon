use super::*;
use crate::NodeGatewayRecord;

type FrameWaiters = Arc<Mutex<HashMap<String, PendingRpc<NodeToControlFrame>>>>;

enum RelayCall<'a> {
    Rpc {
        key: String,
        waiters: &'a FrameWaiters,
    },
    Gc(&'a str),
    Fork {
        key: &'a ForkKey,
        timeout: Duration,
    },
    OneWay,
}

// Single-branch fork receipts must reach handle_node_frame on the hosting server.
// Fork-many, in contrast, has two distinct request/reply phases for one ForkKey.
fn reply_key(frame: &NodeToControlFrame) -> Option<String> {
    use NodeToControlFrame::*;
    match frame {
        AcquireResult { request_id, .. }
        | GrantAck { request_id, .. }
        | ReleaseResult { request_id, .. }
        | TurnResult { request_id, .. }
        | JobStepResult { request_id, .. }
        | FileOpResult { request_id, .. }
        | ExecResult { request_id, .. }
        | EventsResult { request_id, .. }
        | GovernanceCheckResult { request_id, .. }
        | Pong { request_id, .. }
        | ArchiveResult { request_id, .. } => Some(request_id.clone()),
        GcCompleted { evidence } => Some(format!("gc:{}", evidence.generation_id)),
        ForkManyPrepared { receipt } => Some(format!("prep:{}", receipt.fork_key.canonical_key())),
        ForkManyStageFailed { fork_key, .. } => Some(format!("prep:{}", fork_key.canonical_key())),
        ForkManyReady { fork_key, .. } | ForkManyActivationFailed { fork_key, .. } => {
            Some(format!("ready:{}", fork_key.canonical_key()))
        }
        _ => None,
    }
}

pub(super) fn resolve_fork_waiters(
    pending: &Mutex<HashMap<String, PendingForkGroup>>,
    key: &ForkKey,
    result: Result<ForkOutcome, ControlError>,
) {
    let group = pending
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&key.canonical_key());
    if let Some(group) = group {
        for (_, tx) in group.waiters {
            let _ = tx.send(result.clone());
        }
    }
}

async fn peer_reply(request: reqwest::RequestBuilder) -> Result<NodeToControlFrame, ControlError> {
    let response = request
        .send()
        .await
        .map_err(|e| ControlError::NodeUnavailable(e.to_string()))?;
    let status = response.status();
    if status.is_success() {
        return response
            .json()
            .await
            .map_err(|e| ControlError::NodeExecutionFailed(e.to_string()));
    }
    #[derive(Deserialize)]
    struct PeerError {
        error: String,
    }
    let reason = response
        .json::<PeerError>()
        .await
        .map(|body| body.error)
        .unwrap_or_else(|_| status.to_string());
    use reqwest::StatusCode;
    Err(match status {
        StatusCode::CONFLICT if reason.to_ascii_lowercase().contains("busy") => {
            ControlError::CapsuleBusy(reason)
        }
        StatusCode::CONFLICT | StatusCode::BAD_REQUEST => ControlError::ForkAborted(reason),
        StatusCode::GATEWAY_TIMEOUT => ControlError::RpcTimeout(reason),
        StatusCode::SERVICE_UNAVAILABLE => ControlError::NodeUnavailable(reason),
        _ => ControlError::NodeExecutionFailed(reason),
    })
}

impl ControlService {
    pub fn set_public_endpoint(&self, endpoint: String) -> Result<(), ControlError> {
        self.public_endpoint
            .set(endpoint)
            .map_err(|_| ControlError::InvalidState("Control endpoint already configured".into()))
    }

    pub(crate) fn remote_gateway(&self, node: &NodeId) -> Option<NodeGatewayRecord> {
        let local = self.raft.as_ref()?.node_id();
        self.engine
            .get_node_gateway(node)
            .ok()?
            .filter(|g| g.hosting_server_id != local && self.node_lease_valid(node))
    }

    fn relay_call<'a>(
        &'a self,
        frame: &'a ControlToNodeFrame,
    ) -> Result<RelayCall<'a>, ControlError> {
        use ControlToNodeFrame::*;
        let (key, waiters) = match frame {
            AcquireCapsule { request_id, .. } => (request_id.clone(), &self.pending_acquires),
            SetWarmPoolPaused { request_id, .. }
            | SyncGrant {
                request_id: Some(request_id),
                ..
            }
            | RevokeGrant {
                request_id: Some(request_id),
                ..
            } => (request_id.clone(), &self.pending_grants),
            ReleaseCapsule { request_id, .. } => (request_id.clone(), &self.pending_releases),
            RunTurn { request_id, .. } => (request_id.clone(), &self.pending_turns),
            JobStep { request_id, .. } | ExportArchive { request_id, .. } => {
                (request_id.clone(), &self.pending_archives)
            }
            ReadFile { request_id, .. } | WriteFile { request_id, .. } => {
                (request_id.clone(), &self.pending_files)
            }
            ExecCommand { request_id, .. } => (request_id.clone(), &self.pending_execs),
            ReadEvents { request_id, .. } => (request_id.clone(), &self.pending_events),
            VerifyGovernance { request_id, .. } => (request_id.clone(), &self.pending_gov),
            Ping { request_id, .. } => (request_id.clone(), &self.pending_pings),
            ExecuteForkMany { grant } => (
                format!("prep:{}", grant.fork_key.canonical_key()),
                &self.pending_fork_many,
            ),
            ForkManyDecision { fork_key, .. } => (
                format!("ready:{}", fork_key.canonical_key()),
                &self.pending_fork_many,
            ),
            AuthorizeGc { permit } => return Ok(RelayCall::Gc(&permit.generation_id)),
            ForkManyReadyAck { .. }
            | SyncGrant {
                request_id: None, ..
            }
            | RevokeGrant {
                request_id: None, ..
            } => return Ok(RelayCall::OneWay),
            ForkDecision { outcome, .. } if outcome.status == ForkDecisionStatus::Aborted => {
                return Ok(RelayCall::OneWay);
            }
            EnqueueForkNotice {
                fork_key, execute, ..
            } => {
                let stage_time = execute.as_ref().map_or(0, |grant| grant.timeout_ms);
                return Ok(RelayCall::Fork {
                    key: fork_key,
                    timeout: Duration::from_millis(stage_time).saturating_add(self.rpc_timeout),
                });
            }
            ExecuteFork { grant } => {
                return Ok(RelayCall::Fork {
                    key: &grant.fork_key,
                    timeout: Duration::from_millis(grant.timeout_ms)
                        .saturating_add(self.rpc_timeout),
                });
            }
            ForkDecision { outcome, .. } => {
                return Ok(RelayCall::Fork {
                    key: &outcome.fork_key,
                    timeout: self.rpc_timeout,
                });
            }
            _ => {
                return Err(ControlError::BadRequest(
                    "unsupported Workload operation".into(),
                ));
            }
        };
        Ok(RelayCall::Rpc { key, waiters })
    }

    pub(super) fn take_relay_waiter(
        &self,
        node: &NodeId,
        frame: &NodeToControlFrame,
    ) -> Option<PendingRpc<NodeToControlFrame>> {
        let key = node_request_key(node, &reply_key(frame)?);
        self.peer_waiters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key)
    }

    fn fork_ready_frame(&self, outcome: ForkOutcome) -> Result<NodeToControlFrame, ControlError> {
        let parent_epoch = self
            .engine
            .get_capsule(&outcome.parent_id)?
            .map_or(Epoch(1), |record| record.epoch);
        Ok(NodeToControlFrame::ForkReady {
            fork_key: outcome.fork_key,
            parent_id: outcome.parent_id,
            child_id: outcome.child_id,
            parent_epoch,
            timings_us: outcome
                .node_timings_us
                .unwrap_or(karyon_schema::ForkStageTimingsUs {
                    queue_wait_us: 0,
                    quiesce_us: 0,
                    sync_seal_us: 0,
                    stage_mount_us: 0,
                    journal_us: 0,
                    control_commit_rtt_us: 0,
                    activate_us: 0,
                    total_node_us: 0,
                }),
        })
    }

    pub(super) fn refresh_grant_for_delivery(
        &self,
        grant: &mut CapabilityGrant,
    ) -> Result<(), ControlError> {
        match self
            .engine
            .list_active_grants(&grant.capsule_id)?
            .into_iter()
            .find(|active| active.grant_id == grant.grant_id)
        {
            Some(active) => *grant = active,
            None => grant.revoked = true,
        }
        Ok(())
    }

    pub(crate) async fn local_workload_rpc(
        &self,
        node: NodeId,
        epoch: Epoch,
        mut frame: ControlToNodeFrame,
        requested_ms: Option<u64>,
    ) -> Result<NodeToControlFrame, ControlError> {
        let (sender, grant_lane) = self
            .nodes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&node)
            .filter(|c| c.epoch == epoch)
            .map(|c| {
                let lane = matches!(
                    frame,
                    ControlToNodeFrame::SyncGrant { .. } | ControlToNodeFrame::RevokeGrant { .. }
                )
                .then(|| (c.outbox_lock.clone(), c.outbox_lifetime.subscribe()));
                (c.tx.clone(), lane)
            })
            .ok_or_else(|| ControlError::NodeUnavailable(node.0.clone()))?;
        let Some((lock, mut disconnected)) = grant_lane else {
            return self.dispatch_local_rpc(&node, &sender, frame, requested_ms).await;
        };

        // The hosting pump and other ingress servers may have delivered a newer
        // grant update while this HTTP request was in flight.
        tokio::select! {
            biased;
            _ = disconnected.changed() => Err(ControlError::NodeUnavailable(node.0.clone())),
            reply = async {
                let _guard = lock.lock().await;
                if let ControlToNodeFrame::SyncGrant { grant, .. } = &mut frame {
                    if let Some(raft) = &self.raft {
                        raft.sync_linearizable_read().await?;
                    }
                    self.refresh_grant_for_delivery(grant)?;
                }
                self.dispatch_local_rpc(&node, &sender, frame, None).await
            } => reply,
        }
    }

    async fn dispatch_local_rpc(
        &self,
        node: &NodeId,
        sender: &tokio::sync::mpsc::UnboundedSender<ControlToNodeFrame>,
        frame: ControlToNodeFrame,
        requested_ms: Option<u64>,
    ) -> Result<NodeToControlFrame, ControlError> {
        let key = match self.relay_call(&frame)? {
            RelayCall::OneWay => {
                if let ControlToNodeFrame::ForkDecision { outcome, .. } = &frame {
                    self.resolve_fork_waiters(
                        &outcome.fork_key,
                        Err(ControlError::ForkAborted(
                            outcome
                                .error_reason
                                .clone()
                                .unwrap_or_else(|| "fork aborted".into()),
                        )),
                    );
                }
                sender
                    .send(frame)
                    .map_err(|_| ControlError::NodeUnavailable(node.0.clone()))?;
                return Ok(NodeToControlFrame::GrantAck {
                    request_id: "oneway".into(),
                    ok: true,
                    error: None,
                });
            }
            RelayCall::Fork { key, timeout } => {
                let (rx, _guard) = self.register_fork_waiter(key, node);
                if let Some(outcome) = self.engine.query_fork_authoritative(key)? {
                    if outcome.status == ForkDecisionStatus::Committed && outcome.ready {
                        return self.fork_ready_frame(outcome);
                    }
                    if outcome.status == ForkDecisionStatus::Aborted {
                        return Err(ControlError::ForkAborted(
                            outcome
                                .error_reason
                                .unwrap_or_else(|| "fork aborted".into()),
                        ));
                    }
                }
                sender
                    .send(frame)
                    .map_err(|_| ControlError::NodeUnavailable(node.0.clone()))?;
                return self.fork_ready_frame(self.await_fork_waiter(rx, timeout).await?);
            }
            RelayCall::Gc(generation) => format!("gc:{generation}"),
            RelayCall::Rpc { key, .. } => key,
        };
        let key = node_request_key(node, &key);
        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self.peer_waiters.lock().unwrap_or_else(|e| e.into_inner());
            if pending.contains_key(&key) {
                return Err(ControlError::Conflict(
                    "Workload operation in progress".into(),
                ));
            }
            pending.insert(
                key.clone(),
                PendingRpc {
                    node_id: node.clone(),
                    tx,
                },
            );
        }
        let _recovery_guard =
            matches!(frame, ControlToNodeFrame::RunTurn { .. }).then(|| MapCleanupGuard {
                map: self.recoverable_turns.clone(),
                key: key.clone(),
            });
        let _guard = MapCleanupGuard {
            map: self.peer_waiters.clone(),
            key,
        };
        let timeout = self
            .turn_timeout_for_frame(&frame, requested_ms)
            .unwrap_or(self.rpc_timeout);
        sender
            .send(frame)
            .map_err(|_| ControlError::NodeUnavailable(node.0.clone()))?;
        let reply = Self::await_rpc_for(rx, "peer Node operation", timeout).await?;
        if let NodeToControlFrame::GcCompleted { evidence } = &reply {
            self.confirm_node_gc(node, evidence).await?;
        }
        Ok(reply)
    }

    pub(super) fn relay_to_gateway(
        &self,
        node: &NodeId,
        frame: ControlToNodeFrame,
        turn_timeout: Option<Duration>,
    ) -> Result<(), ControlError> {
        let g = self
            .remote_gateway(node)
            .ok_or_else(|| ControlError::NodeUnavailable(node.0.clone()))?;
        let mut url = reqwest::Url::parse(&g.server_mesh_addr)
            .map_err(|e| ControlError::Transport(e.to_string()))?;
        url.path_segments_mut()
            .map_err(|_| ControlError::Transport("invalid gateway URL".into()))?
            .pop_if_empty()
            .extend([
                "internal",
                "v1",
                "workload-nodes",
                &node.0,
                &g.conn_epoch.to_string(),
            ]);
        let request = self
            .workload_cas()?
            .peer_request(reqwest::Method::POST, url.as_str())?
            .json(&frame);
        match self.relay_call(&frame)? {
            RelayCall::OneWay => {
                tokio::spawn(async move {
                    if let Err(error) = peer_reply(request).await {
                        tracing::debug!(%error, "one-way Node relay failed");
                    }
                });
            }
            RelayCall::Rpc { key, waiters } => {
                // Both the peer HTTP client and the hosting server default to 30s.
                let request = match turn_timeout {
                    Some(timeout) => request
                        .timeout(timeout)
                        .header(TURN_TIMEOUT_HEADER, timeout.as_millis().to_string()),
                    None => request,
                };
                let waiters = waiters.clone();
                tokio::spawn(async move {
                    let reply = peer_reply(request).await;
                    let waiter = waiters
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&key);
                    if let (Some(waiter), Ok(reply)) = (waiter, reply)
                        && reply_key(&reply).as_ref() == Some(&key)
                    {
                        let _ = waiter.tx.send(reply);
                    }
                });
            }
            RelayCall::Gc(generation) => {
                let generation = generation.to_owned();
                let waiters = self.pending_gc.clone();
                let raft = self.raft.clone();
                tokio::spawn(async move {
                    let evidence = match peer_reply(request).await {
                        Ok(NodeToControlFrame::GcCompleted { evidence })
                            if evidence.generation_id == generation =>
                        {
                            if let Some(raft) = raft {
                                let _ = raft.sync_linearizable_read().await;
                            }
                            Some(evidence)
                        }
                        _ => None,
                    };
                    let waiter = waiters
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&generation);
                    if let (Some(waiter), Some(evidence)) = (waiter, evidence) {
                        let _ = waiter.tx.send(evidence);
                    }
                });
            }
            RelayCall::Fork { key, timeout } => {
                let request = request.timeout(timeout.saturating_add(self.rpc_timeout));
                let key = key.clone();
                let waiters = self.pending_forks.clone();
                let engine = self.engine.clone();
                let raft = self.raft.clone();
                tokio::spawn(async move {
                    let result = async {
                        match peer_reply(request).await? {
                            NodeToControlFrame::ForkReady { fork_key, .. } if fork_key == key => {}
                            _ => {
                                return Err(ControlError::InvalidState(
                                    "unexpected fork relay reply".into(),
                                ));
                            }
                        }
                        if let Some(raft) = raft {
                            raft.sync_linearizable_read().await?;
                        }
                        engine
                            .query_fork_authoritative(&key)?
                            .filter(|o| o.status == ForkDecisionStatus::Committed && o.ready)
                            .ok_or_else(|| {
                                ControlError::InvalidState(
                                    "relayed fork lacks a committed READY outcome".into(),
                                )
                            })
                    }
                    .await;
                    resolve_fork_waiters(&waiters, &key, result);
                });
            }
        }
        Ok(())
    }
}
