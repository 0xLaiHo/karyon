use async_trait::async_trait;
use karyon_broker::{BudgetError, SliceAuthority};
use karyon_schema::{
    BudgetSliceLease, BudgetSliceLeaseRequest, BudgetSliceReconcileRequest,
    BudgetSliceReturnRequest, NodeToControlFrame, SliceRequest,
};
use std::{collections::HashMap, sync::Mutex, time::Duration};
use tokio::sync::{mpsc, oneshot};

type Response = Result<(Box<BudgetSliceLease>, u64), String>;

#[derive(Default)]
pub(crate) struct SliceClient {
    connection: Mutex<Option<mpsc::UnboundedSender<NodeToControlFrame>>>,
    pending: Mutex<HashMap<String, oneshot::Sender<Response>>>,
}

impl SliceClient {
    pub fn connect(&self, connection: Option<mpsc::UnboundedSender<NodeToControlFrame>>) {
        *self.connection.lock().unwrap_or_else(|e| e.into_inner()) = connection;
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    pub fn resolve(&self, id: &str, result: Response) {
        if let Some(reply) = self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id)
        {
            let _ = reply.send(result);
        }
    }

    async fn request(&self, request: SliceRequest) -> Result<(BudgetSliceLease, u64), BudgetError> {
        let id = uuid::Uuid::new_v4().to_string();
        let (tx, rx) = oneshot::channel();
        {
            let connection = self.connection.lock().unwrap_or_else(|e| e.into_inner());
            let sender = connection
                .as_ref()
                .ok_or_else(|| BudgetError::AuthorityUnavailable("Node disconnected".into()))?;
            let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            pending.insert(id.clone(), tx);
            if sender
                .send(NodeToControlFrame::BudgetSlice {
                    request_id: id.clone(),
                    request,
                })
                .is_err()
            {
                pending.remove(&id);
                return Err(BudgetError::AuthorityUnavailable(
                    "Control tunnel closed".into(),
                ));
            }
        }
        let response = tokio::time::timeout(Duration::from_secs(5), rx).await;
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
        let (lease, returned) = response
            .map_err(|_| BudgetError::AuthorityUnavailable("quota slice RPC timed out".into()))?
            .map_err(|_| BudgetError::AuthorityUnavailable("Control tunnel disconnected".into()))?
            .map_err(|reason| {
                if reason.starts_with("402") {
                    BudgetError::Exceeded(reason)
                } else {
                    BudgetError::AuthorityUnavailable(reason)
                }
            })?;
        Ok((*lease, returned))
    }
}

#[async_trait]
impl SliceAuthority for SliceClient {
    async fn lease_slice(
        &self,
        req: BudgetSliceLeaseRequest,
    ) -> Result<BudgetSliceLease, BudgetError> {
        self.request(SliceRequest::Lease(req))
            .await
            .map(|(lease, _)| lease)
    }
    async fn reconcile_slice(
        &self,
        req: BudgetSliceReconcileRequest,
    ) -> Result<BudgetSliceLease, BudgetError> {
        self.request(SliceRequest::Reconcile(req))
            .await
            .map(|(lease, _)| lease)
    }
    async fn return_slice(
        &self,
        req: BudgetSliceReturnRequest,
    ) -> Result<(BudgetSliceLease, u64), BudgetError> {
        self.request(SliceRequest::Return(req)).await
    }

    async fn report_unknown_spend(
        &self,
        req: karyon_schema::BudgetUnknownSpendReportRequest,
    ) -> Result<(), BudgetError> {
        self.request(SliceRequest::ReportUnknownSpend(req))
            .await
            .map(|_| ())
    }
}
