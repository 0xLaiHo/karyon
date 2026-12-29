use crate::BrokerError;
use crate::jwt::{CapsuleTokenSigner, CapsuleTokenVerifier};
use karyon_schema::{BudgetPoolId, CapsuleId, CapsuleTokenClaims, Epoch, Namespace};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;

#[cfg(unix)]
type CapsuleEgressListener = (Arc<std::sync::atomic::AtomicBool>, tokio::task::JoinHandle<()>);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundCapsuleOrigin {
    fenced: bool,
    pub capsule_id: CapsuleId,
    pub namespace: Namespace,
    pub budget_pool_id: BudgetPoolId,
    pub epoch: Epoch,
    pub admission_open: bool,
    pub socket_path: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrokerAuthSuccess {
    pub capsule_id: CapsuleId,
    pub namespace: Namespace,
    pub budget_pool_id: BudgetPoolId,
    pub epoch: Epoch,
}

/// Host-side per-Capsule Broker origin registry and UDS / transparent-eBPF source-IP origin binder
/// (ADR-0003). Enforces that the physical per-Capsule listener or kernel-enforced netns source IP's
/// bound `CapsuleId`, `Namespace`, `Epoch`, `BudgetPoolId`, and live admission state MUST match
/// the verified `kry_cap_` token claims.
pub struct CapsuleBrokerRegistry {
    proxy: std::sync::OnceLock<std::sync::Weak<crate::BrokerProxyServer>>,
    #[cfg(unix)]
    egress: RwLock<HashMap<CapsuleId, CapsuleEgressListener>>,
    node_admission: Arc<std::sync::atomic::AtomicBool>,
    verifier: CapsuleTokenVerifier,
    sockets_root: PathBuf,
    origins: Arc<RwLock<HashMap<CapsuleId, BoundCapsuleOrigin>>>,
    source_ip_origins: Arc<RwLock<HashMap<IpAddr, CapsuleId>>>,
    #[cfg(unix)]
    handles: Arc<RwLock<HashMap<CapsuleId, tokio::task::JoinHandle<()>>>>,
}

impl CapsuleBrokerRegistry {
    pub fn new(signer: CapsuleTokenSigner, sockets_root: PathBuf) -> Result<Self, BrokerError> {
        Self::new_with_verifier(signer.verifier(), sockets_root)
    }

    /// Creates a `CapsuleBrokerRegistry` holding ONLY the Ed25519 public verifying key so worker
    /// Nodes never need the Control Plane signing private key (K10).
    pub fn new_with_verifier(
        verifier: CapsuleTokenVerifier,
        sockets_root: PathBuf,
    ) -> Result<Self, BrokerError> {
        std::fs::create_dir_all(&sockets_root)?;
        Ok(Self {
            proxy: std::sync::OnceLock::new(),
            #[cfg(unix)]
            egress: RwLock::new(HashMap::new()),
            node_admission: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            verifier,
            sockets_root,
            origins: Arc::new(RwLock::new(HashMap::new())),
            source_ip_origins: Arc::new(RwLock::new(HashMap::new())),
            #[cfg(unix)]
            handles: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    /// Binds a Capsule's kernel-assigned point-to-point `netns` IPv4/IPv6 source address
    /// (e.g. `100.64.x.2` on `BPF_NETKIT`/`veth`) to its `CapsuleId` so transparently eBPF-steered
    /// Broker connections enforce physical origin binding without requiring guest proxy config.
    pub async fn register_source_ip_origin(&self, source_ip: IpAddr, capsule_id: CapsuleId) {
        self.source_ip_origins
            .write()
            .await
            .insert(source_ip, capsule_id);
    }

    pub async fn remove_source_ip_origin(&self, source_ip: &IpAddr) {
        self.source_ip_origins.write().await.remove(source_ip);
    }

    pub async fn capsule_id_for_source_ip(&self, source_ip: &IpAddr) -> Option<CapsuleId> {
        self.source_ip_origins.read().await.get(source_ip).cloned()
    }

    pub fn verifier(&self) -> &CapsuleTokenVerifier {
        &self.verifier
    }

    pub fn attach_proxy(&self, proxy: &Arc<crate::BrokerProxyServer>) -> Result<(), BrokerError> {
        self.proxy.set(Arc::downgrade(proxy)).map_err(|_| BrokerError::Upstream("Broker already started".into()))
    }

    pub fn set_node_admission(&self, open: bool) {
        self.node_admission.store(open, std::sync::atomic::Ordering::Release);
    }

    pub async fn capsule_ids(&self) -> Vec<CapsuleId> {
        self.origins.read().await.keys().cloned().collect()
    }

    pub async fn configure_egress(&self, id: &CapsuleId, policy: &karyon_schema::SecurityPolicy) -> Result<(), BrokerError> {
        #[cfg(unix)]
        if self.proxy.get().is_some() {
            let origins = self.origins.read().await;
            let origin = origins.get(id).ok_or_else(|| BrokerError::OriginNotBound(id.0.clone()))?;
            let ready = Arc::new(std::sync::atomic::AtomicBool::new(origin.admission_open));
            let path = self.sockets_root.join(&id.0).join("egress.sock");
            let task = crate::EgressConnectProxy::bind_capsule_socket(&path, policy.clone(), ready.clone(), self.node_admission.clone())?;
            if let Some((old, task)) = self.egress.write().await.insert(id.clone(), (ready, task)) {
                old.store(false, std::sync::atomic::Ordering::Release);
                task.abort();
            }
        }
        #[cfg(not(unix))]
        let _ = (id, policy);
        Ok(())
    }

    /// Stages a per-Capsule Broker socket/origin with `admission_open = false` (closed until
    /// Control commits the Fork or Acquire completes!).
    pub async fn stage_capsule_origin(
        &self,
        capsule_id: CapsuleId,
        namespace: Namespace,
        budget_pool_id: BudgetPoolId,
        epoch: Epoch,
        admission_open: bool,
    ) -> Result<PathBuf, BrokerError> {
        let cap_dir = self.sockets_root.join(&capsule_id.0);
        std::fs::create_dir_all(&cap_dir)?;
        let sock_path = cap_dir.join("broker.sock");

        #[cfg(unix)]
        if let Some(proxy) = self.proxy.get().and_then(std::sync::Weak::upgrade) {
            proxy.bind_capsule_socket(&capsule_id, &cap_dir.join("llm.sock")).await?;
        }

        let entry = BoundCapsuleOrigin {
            fenced: false,
            capsule_id: capsule_id.clone(),
            namespace,
            budget_pool_id,
            epoch,
            admission_open,
            socket_path: sock_path.clone(),
        };
        self.origins
            .write()
            .await
            .insert(capsule_id.clone(), entry);

        #[cfg(unix)]
        self.ensure_uds_listener(&capsule_id, &sock_path).await?;

        Ok(sock_path)
    }

    pub async fn set_admission_open(
        &self,
        capsule_id: &CapsuleId,
        open: bool,
    ) -> Result<(), BrokerError> {
        let mut origins = self.origins.write().await;
        let entry = origins
            .get_mut(capsule_id)
            .ok_or_else(|| BrokerError::OriginNotBound(capsule_id.0.clone()))?;
        let open = open && !entry.fenced;
        entry.admission_open = open;
        #[cfg(unix)]
        if let Some((ready, _)) = self.egress.read().await.get(capsule_id) {
            ready.store(open, std::sync::atomic::Ordering::Release);
        }
        Ok(())
    }

    pub async fn fence_capsule(&self, id: &CapsuleId) {
        if let Some(origin) = self.origins.write().await.get_mut(id) {
            origin.fenced = true;
            origin.admission_open = false;
        }
        #[cfg(unix)]
        if let Some((ready, _)) = self.egress.read().await.get(id) {
            ready.store(false, std::sync::atomic::Ordering::Release);
        }
    }

    pub async fn remove_capsule_origin(&self, capsule_id: &CapsuleId) {
        #[cfg(unix)]
        if let Some((ready, task)) = self.egress.write().await.remove(capsule_id) {
            ready.store(false, std::sync::atomic::Ordering::Release);
            task.abort();
            let _ = std::fs::remove_file(self.sockets_root.join(&capsule_id.0).join("egress.sock"));
        }
        if let Some(proxy) = self.proxy.get().and_then(std::sync::Weak::upgrade) {
            proxy.stop_capsule_listener(capsule_id).await;
            let _ = std::fs::remove_file(self.sockets_root.join(&capsule_id.0).join("llm.sock"));
        }
        let removed = self.origins.write().await.remove(capsule_id);
        self.source_ip_origins
            .write()
            .await
            .retain(|_, cid| cid != capsule_id);
        #[cfg(unix)]
        {
            if let Some(h) = self.handles.write().await.remove(capsule_id) {
                h.abort();
            }
        }
        if let Some(entry) = removed
            && entry.socket_path.exists()
        {
            let _ = std::fs::remove_file(&entry.socket_path);
        }
    }

    pub async fn socket_path(&self, capsule_id: &CapsuleId) -> Option<PathBuf> {
        self.origins
            .read()
            .await
            .get(capsule_id)
            .map(|e| e.socket_path.clone())
    }

    /// Core origin-binding verification: called both by the real per-Capsule Unix Domain Socket
    /// listener AND directly in cross-platform unit tests.
    pub async fn authenticate_on_origin(
        &self,
        bound_capsule_id: &CapsuleId,
        presented_token: &str,
        now_ms: i64,
    ) -> Result<BrokerAuthSuccess, BrokerError> {
        let origin = self
            .origins
            .read()
            .await
            .get(bound_capsule_id)
            .cloned()
            .ok_or_else(|| BrokerError::OriginNotBound(bound_capsule_id.0.clone()))?;

        if !origin.admission_open || !self.node_admission.load(std::sync::atomic::Ordering::Acquire) {
            return Err(BrokerError::AdmissionClosed(bound_capsule_id.0.clone()));
        }

        let claims: CapsuleTokenClaims = self.verifier.verify(presented_token, now_ms)?;
        if claims.sub != origin.capsule_id {
            return Err(BrokerError::OriginMismatch {
                socket_capsule: origin.capsule_id.0,
                token_subject: claims.sub.0,
            });
        }
        if claims.namespace != origin.namespace {
            return Err(BrokerError::OriginMismatch {
                socket_capsule: format!("{}/{}", origin.namespace.0, origin.capsule_id.0),
                token_subject: format!("{}/{}", claims.namespace.0, claims.sub.0),
            });
        }
        if claims.epoch != origin.epoch {
            return Err(BrokerError::StaleEpoch {
                expected: origin.epoch,
                got: claims.epoch,
            });
        }
        if claims.budget_pool_id != origin.budget_pool_id {
            return Err(BrokerError::OriginMismatch {
                socket_capsule: origin.budget_pool_id.0,
                token_subject: claims.budget_pool_id.0,
            });
        }

        Ok(BrokerAuthSuccess {
            capsule_id: origin.capsule_id,
            namespace: origin.namespace,
            budget_pool_id: origin.budget_pool_id,
            epoch: origin.epoch,
        })
    }

    #[cfg(unix)]
    async fn ensure_uds_listener(
        &self,
        capsule_id: &CapsuleId,
        sock_path: &Path,
    ) -> Result<(), BrokerError> {
        let mut handles = self.handles.write().await;
        if handles.contains_key(capsule_id) && sock_path.exists() {
            return Ok(());
        }
        if sock_path.exists() {
            let _ = std::fs::remove_file(sock_path);
        }
        let listener = tokio::net::UnixListener::bind(sock_path)?;
        let bound_id = capsule_id.clone();
        let origins = self.origins.clone();
        let verifier = self.verifier.clone();
        let admission = self.node_admission.clone();

        let task = tokio::spawn(async move {
            use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let bound_id = bound_id.clone();
                let origins = origins.clone();
                let verifier = verifier.clone();
                let admission = admission.clone();
                tokio::spawn(async move {
                    let (read_half, mut write_half) = stream.into_split();
                    let mut reader = BufReader::new(read_half);
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.is_ok() {
                        let token = line.trim();
                        let now_ms = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_millis() as i64)
                            .unwrap_or(0);
                        let resp = verify_inline(&origins, &verifier, &bound_id, token, now_ms, &admission).await;
                        let body = serde_json::to_string(&resp)
                            .unwrap_or_else(|_| "{\"status\":500}".to_owned());
                        let _ = write_half.write_all(body.as_bytes()).await;
                        let _ = write_half.write_all(b"\n").await;
                        let _ = write_half.flush().await;
                    }
                });
            }
        });
        handles.insert(capsule_id.clone(), task);
        Ok(())
    }

    /// Sends a real verification probe over the physical per-Capsule Unix Domain Socket (on Unix)
    /// proving the actual UDS endpoint is bound, live, and enforcing origin binding.
    #[cfg(unix)]
    pub async fn probe_uds_origin(
        &self,
        capsule_id: &CapsuleId,
        presented_token: &str,
    ) -> Result<UdsBrokerProbeResponse, BrokerError> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let sock_path = self
            .socket_path(capsule_id)
            .await
            .ok_or_else(|| BrokerError::OriginNotBound(capsule_id.0.clone()))?;
        let mut stream = tokio::net::UnixStream::connect(&sock_path).await?;
        stream.write_all(presented_token.as_bytes()).await?;
        stream.write_all(b"\n").await?;
        stream.flush().await?;
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        let parsed: UdsBrokerProbeResponse = serde_json::from_str(line.trim())
            .map_err(|e| BrokerError::Token(format!("invalid broker UDS reply: {e}")))?;
        Ok(parsed)
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct UdsBrokerProbeResponse {
    pub status: u16,
    pub capsule_id: Option<String>,
    pub budget_pool_id: Option<String>,
    pub detail: String,
}

#[cfg(unix)]
async fn verify_inline(
    origins: &RwLock<HashMap<CapsuleId, BoundCapsuleOrigin>>,
    verifier: &CapsuleTokenVerifier,
    bound_id: &CapsuleId,
    token: &str,
    now_ms: i64,
    admission: &std::sync::atomic::AtomicBool,
) -> UdsBrokerProbeResponse {
    let Some(origin) = origins.read().await.get(bound_id).cloned() else {
        return UdsBrokerProbeResponse {
            status: 404,
            capsule_id: None,
            budget_pool_id: None,
            detail: "origin not bound".into(),
        };
    };
    if !origin.admission_open || !admission.load(std::sync::atomic::Ordering::Acquire) {
        return UdsBrokerProbeResponse {
            status: 503,
            capsule_id: None,
            budget_pool_id: None,
            detail: "admission closed".into(),
        };
    }
    let claims = match verifier.verify(token, now_ms) {
        Ok(c) => c,
        Err(e) => {
            return UdsBrokerProbeResponse {
                status: 401,
                capsule_id: None,
                budget_pool_id: None,
                detail: e.to_string(),
            };
        }
    };
    if claims.sub != origin.capsule_id
        || claims.namespace != origin.namespace
        || claims.budget_pool_id != origin.budget_pool_id
    {
        return UdsBrokerProbeResponse {
            status: 403,
            capsule_id: None,
            budget_pool_id: None,
            detail: format!(
                "token origin mismatch: socket={} token_sub={}",
                origin.capsule_id.0, claims.sub.0
            ),
        };
    }
    if claims.epoch != origin.epoch {
        return UdsBrokerProbeResponse {
            status: 403,
            capsule_id: None,
            budget_pool_id: None,
            detail: format!(
                "stale token epoch: expected {} got {}",
                origin.epoch, claims.epoch
            ),
        };
    }
    UdsBrokerProbeResponse {
        status: 200,
        capsule_id: Some(origin.capsule_id.0),
        budget_pool_id: Some(origin.budget_pool_id.0),
        detail: "ok".into(),
    }
}
