use super::{
    BudgetPoolDetailView, BudgetPoolId, ControlError, Credentials, HeaderMap, HttpAppState,
    authorize_pool, parse_credentials, resolve_caller_identity,
};
use crate::StateEngine;
use std::sync::{Arc, OnceLock};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Duration, timeout};

const GROUP: usize = 64;
const QUEUE: usize = 256;

type Response = Result<BudgetPoolDetailView, ControlError>;

struct Pending {
    id: String,
    credentials: Credentials,
    reply: oneshot::Sender<Response>,
}

#[derive(Clone, Default)]
pub(super) struct PoolReads(Arc<OnceLock<mpsc::Sender<Pending>>>);

impl PoolReads {
    pub(super) async fn get(
        &self,
        state: &HttpAppState,
        headers: HeaderMap,
        id: String,
    ) -> Response {
        let Some(raft) = state.service.raft() else {
            let caller = resolve_caller_identity(&state.auth, &headers)?;
            let detail = state
                .service
                .engine()
                .get_budget_pool_detail(&BudgetPoolId::new(&id))?
                .ok_or_else(|| ControlError::NotFound(format!("budget pool '{id}'")))?;
            authorize_pool(&caller, &detail.state)?;
            return Ok(detail);
        };
        let credentials = parse_credentials(&state.auth, &headers)?;
        drop(headers);
        let queue = self.0.get_or_init(|| {
            let (tx, rx) = mpsc::channel(QUEUE);
            let raft = raft.clone();
            let engine = state.service.engine().clone();
            tokio::spawn(async move {
                run(rx, engine, || raft.sync_linearizable_read()).await;
            });
            tx
        });
        let (reply, wait) = oneshot::channel();
        queue
            .try_send(Pending {
                id,
                credentials,
                reply,
            })
            .map_err(|_| ControlError::NodeUnavailable("pool reader unavailable".into()))?;
        timeout(Duration::from_secs(5), wait)
            .await
            .map_err(|_| ControlError::NodeUnavailable("pool read timed out".into()))?
            .map_err(|_| ControlError::NodeUnavailable("pool reader closed".into()))?
    }
}

async fn run<F>(
    mut queue: mpsc::Receiver<Pending>,
    engine: Arc<StateEngine>,
    barrier: impl Fn() -> F,
) where
    F: Future<Output = Result<(), ControlError>>,
{
    let mut group = Vec::with_capacity(GROUP);
    while queue.recv_many(&mut group, GROUP).await != 0 {
        group.retain(|item| !item.reply.is_closed());
        if group.is_empty() {
            continue;
        }
        // Seal the batch BEFORE asking for ReadIndex. Arrivals during either
        // quorum confirmation or local apply require their own later barrier.
        if let Err(error) = barrier().await {
            for item in group.drain(..) {
                let _ = item.reply.send(Err(error.clone()));
            }
            continue;
        }
        let engine = engine.clone();
        // At most one blocking task per router, with one short WAL transaction
        // per read. A cancelled caller cannot hold up subsequent batches.
        group = tokio::task::spawn_blocking(move || {
            for item in group.drain(..) {
                if !item.reply.is_closed() {
                    let result = read(&engine, item.credentials, &item.id);
                    let _ = item.reply.send(result);
                }
            }
            group
        })
        .await
        .unwrap_or_default();
    }
}

fn read(engine: &StateEngine, credentials: Credentials, id: &str) -> Response {
    engine.with_pool_read(|db| {
        let caller = credentials.resolve(Some((engine, db)))?;
        let detail = StateEngine::read_budget_pool_detail(db, &BudgetPoolId::new(id))?
            .ok_or_else(|| ControlError::NotFound(format!("budget pool '{id}'")))?;
        authorize_pool(&caller, &detail.state)?;
        Ok(detail)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ApiKeyAuth, ControlCommand, http_api::HttpAuthConfig};
    use karyon_schema::{BudgetPoolSpec, Namespace, PricingCatalog, SystemClock};
    use tempfile::TempDir;

    fn engine(root: &TempDir, name: &str) -> Arc<StateEngine> {
        Arc::new(
            StateEngine::open_with_sync(&root.path().join(name), Arc::new(SystemClock), false)
                .unwrap(),
        )
    }

    fn create_pool(engine: &StateEngine, amount: u64) {
        engine
            .apply(ControlCommand::CreateBudgetPool {
                spec: BudgetPoolSpec {
                    pool_id: BudgetPoolId::new("pool"),
                    namespace: Namespace::new("tenant"),
                    max_cost_micro_usd: amount,
                    pricing_version: PricingCatalog::default_catalog().version,
                },
            })
            .unwrap();
    }

    fn credentials(keys: &ApiKeyAuth, token: &str) -> Credentials {
        let auth = HttpAuthConfig::with_durable_auth(keys.clone(), None);
        let mut headers = HeaderMap::new();
        headers.insert("Authorization", format!("Bearer {token}").parse().unwrap());
        parse_credentials(&auth, &headers).unwrap()
    }

    fn enqueue(tx: &mpsc::Sender<Pending>, creds: Credentials) -> oneshot::Receiver<Response> {
        let (reply, wait) = oneshot::channel();
        tx.try_send(Pending {
            id: "pool".into(),
            credentials: creds,
            reply,
        })
        .unwrap();
        wait
    }

    #[tokio::test]
    async fn sealed_read_index_observes_apply_and_revocation_and_rejects_late_partitioned_reads() {
        let root = tempfile::tempdir().unwrap();
        let db = engine(&root, "live.sqlite");
        let keys = ApiKeyAuth::new(db.clone());
        let (accepted, _) = keys
            .create_key(Namespace::new("tenant"), "active", false, None)
            .unwrap();
        let (revoked, key) = keys
            .create_key(Namespace::new("tenant"), "revoked", false, None)
            .unwrap();
        let (foreign, _) = keys
            .create_key(Namespace::new("other"), "foreign", false, None)
            .unwrap();
        let (tx, rx) = mpsc::channel(QUEUE);
        let success = enqueue(&tx, credentials(&keys, &accepted));
        let denied = enqueue(&tx, credentials(&keys, &revoked));
        let cross_tenant = enqueue(&tx, credentials(&keys, &foreign));
        let (probes, mut observed) = mpsc::unbounded_channel();
        let task = tokio::spawn(run(rx, db.clone(), move || {
            let (notify, wait) = oneshot::channel();
            probes.send(notify).unwrap();
            async move { wait.await.unwrap() }
        }));

        let first = observed.recv().await.unwrap();
        let late = enqueue(&tx, credentials(&keys, &accepted));
        create_pool(&db, 42);
        assert!(keys.revoke_key(&key.key_id).unwrap());
        first.send(Ok(())).unwrap();
        let second = timeout(Duration::from_secs(2), observed.recv())
            .await
            .unwrap()
            .unwrap();
        second
            .send(Err(ControlError::NodeUnavailable("partitioned".into())))
            .unwrap();
        drop(tx);
        task.await.unwrap();

        assert_eq!(success.await.unwrap().unwrap().available_micro_usd, 42);
        assert!(matches!(
            denied.await.unwrap(),
            Err(ControlError::Unauthorized(_))
        ));
        assert!(matches!(
            cross_tenant.await.unwrap(),
            Err(ControlError::Forbidden(_))
        ));
        assert!(matches!(
            late.await.unwrap(),
            Err(ControlError::NodeUnavailable(_))
        ));
        assert!(observed.recv().await.is_none());
    }

    #[test]
    fn separate_wal_reader_observes_committed_state_during_write_and_follows_snapshot_install() {
        let root = tempfile::tempdir().unwrap();
        let db = engine(&root, "live.sqlite");
        let keys = ApiKeyAuth::new(db.clone());
        let (token, _) = keys
            .create_key(Namespace::new("tenant"), "reader", false, None)
            .unwrap();
        create_pool(&db, 42);
        let credentials_before = credentials(&keys, &token);
        let (tx, rx) = std::sync::mpsc::channel();
        db.with_tx(|writer, _| {
            writer.execute("UPDATE api_keys SET revoked=1", [])?;
            let reader = db.clone();
            std::thread::spawn(move || {
                let _ = tx.send(read(&reader, credentials_before, "pool"));
            });
            let result = rx
                .recv_timeout(Duration::from_secs(2))
                .expect("must not wait for writer");
            assert_eq!(result.unwrap().available_micro_usd, 42);
            Ok(())
        })
        .unwrap();
        assert!(matches!(
            read(&db, credentials(&keys, &token), "pool"),
            Err(ControlError::Unauthorized(_))
        ));

        let replacement = engine(&root, "replacement.sqlite");
        create_pool(&replacement, 77);
        let replacement_keys = ApiKeyAuth::new(replacement.clone());
        let (new_token, _) = replacement_keys
            .create_key(Namespace::new("tenant"), "new", false, None)
            .unwrap();
        db.install_zstd_snapshot(&replacement.export_zstd_snapshot().unwrap())
            .unwrap();
        assert_eq!(
            read(&db, credentials(&keys, &new_token), "pool")
                .unwrap()
                .available_micro_usd,
            77
        );

        // The same token exists in both stores. A configured external auth
        // source must not silently use credentials from the local projection.
        replacement
            .with_tx(|writer, _| {
                writer.execute("UPDATE api_keys SET revoked=1", [])?;
                Ok(())
            })
            .unwrap();
        assert!(matches!(
            read(&db, credentials(&replacement_keys, &new_token), "pool"),
            Err(ControlError::Unauthorized(_))
        ));
        assert!(read(&db, credentials(&keys, &new_token), "pool").is_ok());
    }
}
