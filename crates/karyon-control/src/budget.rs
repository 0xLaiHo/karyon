use crate::ControlError;
use crate::command::{CommandOutput, ControlCommand};
use crate::raft::RaftControlNode;
use crate::store::StateEngine;
use async_trait::async_trait;
use karyon_broker::{
    BudgetAuthority, BudgetError, BudgetReservationReceipt, BudgetSettlementReceipt, SliceAuthority,
};
use karyon_schema::{
    BudgetReservationRequest, BudgetSettlementRequest, BudgetSliceLease, BudgetSliceLeaseRequest,
    BudgetSliceReconcileRequest, BudgetSliceReturnRequest, BudgetUnknownSpendReportRequest,
};
use std::sync::Arc;

/// Direct `BudgetAuthority` + `SliceAuthority` adapter backed by a local `StateEngine`.
#[derive(Clone)]
pub struct ControlStateBudgetAuthority {
    engine: Arc<StateEngine>,
}

impl ControlStateBudgetAuthority {
    pub fn new(engine: Arc<StateEngine>) -> Self {
        Self { engine }
    }

    pub fn engine(&self) -> &Arc<StateEngine> {
        &self.engine
    }
}

fn map_control_err(err: ControlError) -> BudgetError {
    match err {
        ControlError::BudgetExceeded(m) => BudgetError::Exceeded(m),
        ControlError::Conflict(m) => BudgetError::Conflict(m),
        ControlError::StaleReceipt(m) | ControlError::Forbidden(m) => BudgetError::StaleEpoch(m),
        ControlError::NotFound(m) => BudgetError::NotFound(m),
        ControlError::NodeUnavailable(m) | ControlError::Transport(m) => {
            BudgetError::AuthorityUnavailable(m)
        }
        other => BudgetError::Internal(other.to_string()),
    }
}

fn unknown_spend_ack(out: CommandOutput) -> Result<(), BudgetError> {
    match out {
        CommandOutput::UnknownBudgetSpendReported { .. } => Ok(()),
        other => Err(BudgetError::Internal(format!(
            "unexpected unknown spend report output: {other:?}"
        ))),
    }
}

#[async_trait]
impl BudgetAuthority for ControlStateBudgetAuthority {
    async fn reserve_budget(
        &self,
        req: BudgetReservationRequest,
    ) -> Result<BudgetReservationReceipt, BudgetError> {
        let engine = self.engine.clone();
        let out = tokio::task::spawn_blocking(move || {
            engine.apply(ControlCommand::ReserveBudget { req: Box::new(req) })
        })
        .await
        .map_err(|e| BudgetError::Internal(format!("budget reserve join error: {e}")))?
        .map_err(map_control_err)?;

        match out {
            CommandOutput::BudgetReserved {
                reservation,
                is_replay,
            } => Ok(BudgetReservationReceipt {
                namespace: reservation.namespace,
                operation_id: reservation.operation_id,
                pool_id: reservation.pool_id,
                capsule_id: reservation.capsule_id,
                epoch: reservation.epoch,
                pricing_version: reservation.pricing_version,
                reserved_micro_usd: reservation.reserved_micro_usd,
                is_replay,
            }),
            other => Err(BudgetError::Internal(format!(
                "unexpected reserve output: {other:?}"
            ))),
        }
    }

    async fn settle_budget(
        &self,
        req: BudgetSettlementRequest,
    ) -> Result<BudgetSettlementReceipt, BudgetError> {
        let engine = self.engine.clone();
        let out = tokio::task::spawn_blocking(move || {
            engine.apply(ControlCommand::SettleBudget { req: Box::new(req) })
        })
        .await
        .map_err(|e| BudgetError::Internal(format!("budget settle join error: {e}")))?
        .map_err(map_control_err)?;

        match out {
            CommandOutput::BudgetSettled {
                reservation,
                is_replay,
            } => Ok(BudgetSettlementReceipt {
                namespace: reservation.namespace,
                operation_id: reservation.operation_id,
                pool_id: reservation.pool_id,
                capsule_id: reservation.capsule_id,
                reserved_micro_usd: reservation.reserved_micro_usd,
                actual_micro_usd: reservation.actual_micro_usd.unwrap_or(0),
                is_replay,
            }),
            other => Err(BudgetError::Internal(format!(
                "unexpected settle output: {other:?}"
            ))),
        }
    }
}

#[async_trait]
impl SliceAuthority for ControlStateBudgetAuthority {
    async fn report_unknown_spend(
        &self,
        req: BudgetUnknownSpendReportRequest,
    ) -> Result<(), BudgetError> {
        let engine = self.engine.clone();
        let out = tokio::task::spawn_blocking(move || {
            engine.apply(ControlCommand::ReportUnknownBudgetSpend { req: Box::new(req) })
        })
        .await
        .map_err(|e| BudgetError::Internal(format!("unknown spend report join error: {e}")))?
        .map_err(map_control_err)?;
        unknown_spend_ack(out)
    }

    async fn lease_slice(
        &self,
        req: BudgetSliceLeaseRequest,
    ) -> Result<BudgetSliceLease, BudgetError> {
        let engine = self.engine.clone();
        let out = tokio::task::spawn_blocking(move || {
            engine.apply(ControlCommand::LeaseBudgetSlice { req: Box::new(req) })
        })
        .await
        .map_err(|e| BudgetError::Internal(format!("slice lease join error: {e}")))?
        .map_err(map_control_err)?;

        match out {
            CommandOutput::BudgetSliceLeased { lease, .. } => Ok(lease),
            other => Err(BudgetError::Internal(format!(
                "unexpected lease slice output: {other:?}"
            ))),
        }
    }

    async fn reconcile_slice(
        &self,
        req: BudgetSliceReconcileRequest,
    ) -> Result<BudgetSliceLease, BudgetError> {
        let engine = self.engine.clone();
        let out = tokio::task::spawn_blocking(move || {
            engine.apply(ControlCommand::ReconcileBudgetSlice { req: Box::new(req) })
        })
        .await
        .map_err(|e| BudgetError::Internal(format!("slice reconcile join error: {e}")))?
        .map_err(map_control_err)?;

        match out {
            CommandOutput::BudgetSliceReconciled { lease, .. } => Ok(lease),
            other => Err(BudgetError::Internal(format!(
                "unexpected reconcile slice output: {other:?}"
            ))),
        }
    }

    async fn return_slice(
        &self,
        req: BudgetSliceReturnRequest,
    ) -> Result<(BudgetSliceLease, u64), BudgetError> {
        let engine = self.engine.clone();
        let out = tokio::task::spawn_blocking(move || {
            engine.apply(ControlCommand::ReturnBudgetSlice { req: Box::new(req) })
        })
        .await
        .map_err(|e| BudgetError::Internal(format!("slice return join error: {e}")))?
        .map_err(map_control_err)?;

        match out {
            CommandOutput::BudgetSliceReturned {
                lease,
                returned_micro_usd,
                ..
            } => Ok((lease, returned_micro_usd)),
            other => Err(BudgetError::Internal(format!(
                "unexpected return slice output: {other:?}"
            ))),
        }
    }
}

/// Multi-node `OpenRaft`-backed `BudgetAuthority` + `SliceAuthority` routing proposals through
/// the live elected Raft Leader with Group-Commit durability.
#[derive(Clone)]
pub struct RaftBudgetAuthority {
    peers: Arc<std::sync::RwLock<Vec<Arc<RaftControlNode>>>>,
}

impl RaftBudgetAuthority {
    pub fn single(node: Arc<RaftControlNode>) -> Self {
        Self {
            peers: Arc::new(std::sync::RwLock::new(vec![node])),
        }
    }

    pub fn cluster(nodes: Vec<Arc<RaftControlNode>>) -> Self {
        Self {
            peers: Arc::new(std::sync::RwLock::new(nodes)),
        }
    }

    pub fn replace_peers(&self, nodes: Vec<Arc<RaftControlNode>>) {
        *self.peers.write().unwrap_or_else(|e| e.into_inner()) = nodes;
    }

    fn current_leader_node(&self) -> Result<Arc<RaftControlNode>, BudgetError> {
        let peers = self.peers.read().unwrap_or_else(|e| e.into_inner());
        if let Some(leader) = peers.iter().find(|n| n.is_leader()) {
            return Ok(leader.clone());
        }
        Err(BudgetError::AuthorityUnavailable(
            "no live OpenRaft Leader elected".into(),
        ))
    }

    async fn propose_to_leader(&self, cmd: ControlCommand) -> Result<CommandOutput, BudgetError> {
        let leader = self.current_leader_node()?;
        leader.propose(cmd).await.map_err(map_control_err)
    }
}

#[async_trait]
impl BudgetAuthority for RaftBudgetAuthority {
    async fn reserve_budget(
        &self,
        req: BudgetReservationRequest,
    ) -> Result<BudgetReservationReceipt, BudgetError> {
        let out = self
            .propose_to_leader(ControlCommand::ReserveBudget { req: Box::new(req) })
            .await?;
        match out {
            CommandOutput::BudgetReserved {
                reservation,
                is_replay,
            } => Ok(BudgetReservationReceipt {
                namespace: reservation.namespace,
                operation_id: reservation.operation_id,
                pool_id: reservation.pool_id,
                capsule_id: reservation.capsule_id,
                epoch: reservation.epoch,
                pricing_version: reservation.pricing_version,
                reserved_micro_usd: reservation.reserved_micro_usd,
                is_replay,
            }),
            other => Err(BudgetError::Internal(format!(
                "unexpected raft reserve output: {other:?}"
            ))),
        }
    }

    async fn settle_budget(
        &self,
        req: BudgetSettlementRequest,
    ) -> Result<BudgetSettlementReceipt, BudgetError> {
        let out = self
            .propose_to_leader(ControlCommand::SettleBudget { req: Box::new(req) })
            .await?;
        match out {
            CommandOutput::BudgetSettled {
                reservation,
                is_replay,
            } => Ok(BudgetSettlementReceipt {
                namespace: reservation.namespace,
                operation_id: reservation.operation_id,
                pool_id: reservation.pool_id,
                capsule_id: reservation.capsule_id,
                reserved_micro_usd: reservation.reserved_micro_usd,
                actual_micro_usd: reservation.actual_micro_usd.unwrap_or(0),
                is_replay,
            }),
            other => Err(BudgetError::Internal(format!(
                "unexpected raft settle output: {other:?}"
            ))),
        }
    }
}

#[async_trait]
impl SliceAuthority for RaftBudgetAuthority {
    async fn report_unknown_spend(
        &self,
        req: BudgetUnknownSpendReportRequest,
    ) -> Result<(), BudgetError> {
        let out = self
            .propose_to_leader(ControlCommand::ReportUnknownBudgetSpend { req: Box::new(req) })
            .await?;
        unknown_spend_ack(out)
    }

    async fn lease_slice(
        &self,
        req: BudgetSliceLeaseRequest,
    ) -> Result<BudgetSliceLease, BudgetError> {
        let out = self
            .propose_to_leader(ControlCommand::LeaseBudgetSlice { req: Box::new(req) })
            .await?;
        match out {
            CommandOutput::BudgetSliceLeased { lease, .. } => Ok(lease),
            other => Err(BudgetError::Internal(format!(
                "unexpected raft lease slice output: {other:?}"
            ))),
        }
    }

    async fn reconcile_slice(
        &self,
        req: BudgetSliceReconcileRequest,
    ) -> Result<BudgetSliceLease, BudgetError> {
        let out = self
            .propose_to_leader(ControlCommand::ReconcileBudgetSlice { req: Box::new(req) })
            .await?;
        match out {
            CommandOutput::BudgetSliceReconciled { lease, .. } => Ok(lease),
            other => Err(BudgetError::Internal(format!(
                "unexpected raft reconcile slice output: {other:?}"
            ))),
        }
    }

    async fn return_slice(
        &self,
        req: BudgetSliceReturnRequest,
    ) -> Result<(BudgetSliceLease, u64), BudgetError> {
        let out = self
            .propose_to_leader(ControlCommand::ReturnBudgetSlice { req: Box::new(req) })
            .await?;
        match out {
            CommandOutput::BudgetSliceReturned {
                lease,
                returned_micro_usd,
                ..
            } => Ok((lease, returned_micro_usd)),
            other => Err(BudgetError::Internal(format!(
                "unexpected raft return slice output: {other:?}"
            ))),
        }
    }
}
