#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod git_proxy;
pub mod grants;
pub mod mcp_bridge;
pub mod uds_server;

pub use git_proxy::{
    GitHttpAuthScheme, GitObjectFormat, GitOperationRecord, GitOperationStatus, GitReceiveResponse,
    GitRefAction, GitRefOpRecord, GitRemoteConfig, GitRemoteFault, GitSmartHttpGuard,
    GitUpstreamTarget, HostSecretResolver, ParsedReceiveCommand, encode_receive_pack_request,
    parse_info_refs_advertisement, parse_receive_pack_request, run_git_ls_remote,
};
pub use grants::{GrantManager, git_scope_allows, ref_matches_pattern};
pub use mcp_bridge::{
    ActivateCapabilityRequest, ActivateCapabilityResponse, ApprovalBridgeSink,
    CapabilityLayerMounter, InMemoryLayerMounter, LinuxToolsLayerMounter, McpCapsuleContext,
    McpJsonRpcError, McpJsonRpcRequest, McpJsonRpcResponse, UpstreamMcpAuthScheme,
    UpstreamMcpRegistry, UpstreamMcpServerConfig, UpstreamMcpToolMode, UpstreamMcpToolSpec,
    activate_capability, handle_mcp_jsonrpc, validate_capability_layer_id,
};
#[cfg(unix)]
pub use uds_server::send_uds_http_request;
pub use uds_server::{HubServerLimits, LocalHttpRequest, LocalHttpResponse, dispatch_local_http};

use karyon_schema::{
    ApprovalStatus, CapabilityGrant, CapabilityPolicy, CapsuleId, Epoch, Namespace,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::RwLock;

#[derive(Debug, Error)]
pub enum HubError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("hub origin '{0}' not bound")]
    OriginNotBound(String),
    #[error("hub admission closed for capsule '{0}'")]
    AdmissionClosed(String),
    #[error("capsule '{0}' already released or expired")]
    CapsuleReleased(String),
    #[error("approval request '{approval_id}' is not pending (status={status:?})")]
    ApprovalNotPending {
        approval_id: String,
        status: ApprovalStatus,
    },
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("git error: {0}")]
    Git(String),
    #[error("remote outcome unknown for op '{operation_id}': {detail}")]
    RemoteOutcomeUnknown {
        operation_id: String,
        detail: String,
    },
    #[error("retry/takeover paused for {repo}:{full_ref} due to Unknown op '{operation_id}': {detail}")]
    RetryPausedUnknown {
        repo: String,
        full_ref: String,
        operation_id: String,
        detail: String,
    },
}

#[derive(Clone, Debug)]
pub struct BoundHubOrigin {
    fenced: bool,
    node_admission: Arc<std::sync::atomic::AtomicBool>,
    upstream_mcp: Arc<UpstreamMcpRegistry>,
    pub capsule_id: CapsuleId,
    pub namespace: Namespace,
    pub epoch: Epoch,
    pub admission_open: bool,
    pub socket_path: PathBuf,
    pub policy: CapabilityPolicy,
}

impl BoundHubOrigin {
    fn allows_admission(&self) -> bool {
        self.admission_open && self.node_admission.load(std::sync::atomic::Ordering::Acquire)
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct HubGrantProbeResponse {
    pub status: u16,
    pub capsule_id: String,
    pub capability_id: String,
    pub allowed: bool,
    pub detail: String,
}

/// Host-side per-Capsule Hub endpoint registry & dual-protocol (`MCP JSON-RPC` + local HTTP JSON +
/// zero-token Git Smart-HTTP) server (`hub.sock`, ADR-0003, ADR-0008, ADR-0010).
pub struct CapsuleHubRegistry {
    node_admission: Arc<std::sync::atomic::AtomicBool>,
    sockets_root: PathBuf,
    grants: Arc<GrantManager>,
    mounter: Arc<dyn CapabilityLayerMounter>,
    git_guard: Option<Arc<GitSmartHttpGuard>>,
    upstream_mcp: Arc<UpstreamMcpRegistry>,
    limits: HubServerLimits,
    global_conns: Arc<tokio::sync::Semaphore>,
    origins: Arc<RwLock<HashMap<CapsuleId, BoundHubOrigin>>>,
    #[cfg(unix)]
    handles: Arc<RwLock<HashMap<CapsuleId, tokio::task::JoinHandle<()>>>>,
}

/// Alias matching the Task 7 public server name (`CapsuleHubServer`).
pub type CapsuleHubServer = CapsuleHubRegistry;

impl CapsuleHubRegistry {
    pub fn new(sockets_root: PathBuf) -> Result<Self, HubError> {
        Self::with_components(
            sockets_root,
            Arc::new(GrantManager::new()),
            Arc::new(InMemoryLayerMounter::default()),
            None,
        )
    }

    pub fn with_components(
        sockets_root: PathBuf,
        grants: Arc<GrantManager>,
        mounter: Arc<dyn CapabilityLayerMounter>,
        git_guard: Option<Arc<GitSmartHttpGuard>>,
    ) -> Result<Self, HubError> {
        std::fs::create_dir_all(&sockets_root)?;
        let limits = HubServerLimits::default();
        Ok(Self {
            node_admission: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            sockets_root,
            grants,
            mounter,
            git_guard,
            upstream_mcp: Arc::default(),
            limits,
            global_conns: Arc::new(tokio::sync::Semaphore::new(limits.max_conns_total.max(1))),
            origins: Arc::new(RwLock::new(HashMap::new())),
            #[cfg(unix)]
            handles: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    pub fn with_limits(mut self, limits: HubServerLimits) -> Self {
        self.limits = limits;
        self.global_conns = Arc::new(tokio::sync::Semaphore::new(limits.max_conns_total.max(1)));
        self
    }

    pub fn grants(&self) -> &Arc<GrantManager> {
        &self.grants
    }

    pub fn with_upstream_mcp(mut self, registry: impl Into<Arc<UpstreamMcpRegistry>>) -> Self {
        self.upstream_mcp = registry.into();
        self
    }

    pub fn register_upstream_mcp(&self, config: UpstreamMcpServerConfig) -> Result<(), HubError> {
        self.upstream_mcp.register(config)
    }

    pub fn set_mcp_secret_resolver(&self, resolver: Arc<dyn HostSecretResolver>) {
        self.upstream_mcp.set_secret_resolver(resolver);
    }

    pub fn set_approval_sink(&self, sink: Arc<dyn ApprovalBridgeSink>) {
        self.upstream_mcp.set_approval_sink(sink);
    }

    pub fn mounter(&self) -> &Arc<dyn CapabilityLayerMounter> {
        &self.mounter
    }

    pub fn register_capsule_tools_stage(&self, capsule_id: &CapsuleId, tools_stage_dir: PathBuf) {
        self.mounter
            .register_capsule_tools_stage(capsule_id, tools_stage_dir);
    }

    pub fn unregister_capsule_tools_stage(&self, capsule_id: &CapsuleId) {
        self.mounter.unregister_capsule_tools_stage(capsule_id);
    }

    pub fn set_node_admission(&self, open: bool) {
        self.node_admission.store(open, std::sync::atomic::Ordering::Release);
    }

    pub fn git_guard(&self) -> Option<&Arc<GitSmartHttpGuard>> {
        self.git_guard.as_ref()
    }

    pub fn issue_grant(&self, grant: CapabilityGrant) {
        self.grants.issue_grant(grant);
    }

    pub async fn stage_capsule_hub(
        &self,
        capsule_id: CapsuleId,
        namespace: Namespace,
        epoch: Epoch,
        admission_open: bool,
    ) -> Result<PathBuf, HubError> {
        self.stage_capsule_hub_with_policy(
            capsule_id,
            namespace,
            epoch,
            admission_open,
            CapabilityPolicy::default(),
        )
        .await
    }

    pub async fn stage_capsule_hub_with_policy(
        &self,
        capsule_id: CapsuleId,
        namespace: Namespace,
        epoch: Epoch,
        admission_open: bool,
        policy: CapabilityPolicy,
    ) -> Result<PathBuf, HubError> {
        let cap_dir = self.sockets_root.join(&capsule_id.0);
        std::fs::create_dir_all(&cap_dir)?;
        let sock_path = cap_dir.join("hub.sock");

        self.grants
            .register_capsule(capsule_id.clone(), namespace.clone(), epoch);

        self.origins.write().await.insert(
            capsule_id.clone(),
            BoundHubOrigin {
                fenced: false,
                node_admission: self.node_admission.clone(),
                upstream_mcp: self.upstream_mcp.clone(),
                capsule_id: capsule_id.clone(),
                namespace,
                epoch,
                admission_open,
                socket_path: sock_path.clone(),
                policy,
            },
        );

        #[cfg(unix)]
        self.ensure_uds_listener(&capsule_id, &sock_path).await?;

        Ok(sock_path)
    }

    pub async fn set_admission_open(
        &self,
        capsule_id: &CapsuleId,
        open: bool,
    ) -> Result<(), HubError> {
        let mut origins = self.origins.write().await;
        let entry = origins
            .get_mut(capsule_id)
            .ok_or_else(|| HubError::OriginNotBound(capsule_id.0.clone()))?;
        entry.admission_open = open && !entry.fenced;
        Ok(())
    }

    pub async fn fence_capsule(&self, id: &CapsuleId) {
        if let Some(origin) = self.origins.write().await.get_mut(id) {
            origin.fenced = true;
            origin.admission_open = false;
        }
    }

    pub async fn release_capsule_hub(&self, capsule_id: &CapsuleId) {
        self.unregister_capsule_tools_stage(capsule_id);
        self.grants.revoke_all_for_capsule(capsule_id);
        if let Some(sink) = self.upstream_mcp.approval_sink() {
            sink.on_capsule_released(capsule_id);
        }
        let removed = self.origins.write().await.remove(capsule_id);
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
            .map(|o| o.socket_path.clone())
    }

    pub async fn check_capability_on_origin(
        &self,
        bound_capsule_id: &CapsuleId,
        capability_id: &str,
        now_ms: i64,
    ) -> Result<bool, HubError> {
        let origin = self
            .origins
            .read()
            .await
            .get(bound_capsule_id)
            .cloned()
            .ok_or_else(|| HubError::OriginNotBound(bound_capsule_id.0.clone()))?;
        if !origin.allows_admission() {
            return Err(HubError::AdmissionClosed(bound_capsule_id.0.clone()));
        }
        Ok(self.grants.has_active_grant(
            &origin.capsule_id,
            &origin.namespace,
            capability_id,
            now_ms,
        ))
    }

    #[cfg(unix)]
    async fn ensure_uds_listener(
        &self,
        capsule_id: &CapsuleId,
        sock_path: &Path,
    ) -> Result<(), HubError> {
        let mut handles = self.handles.write().await;
        if handles.contains_key(capsule_id) && sock_path.exists() {
            return Ok(());
        }
        if sock_path.exists() {
            let _ = std::fs::remove_file(sock_path);
        }
        let listener = tokio::net::UnixListener::bind(sock_path)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o666))?;
        let bound_id = capsule_id.clone();
        let origins = self.origins.clone();
        let grants = self.grants.clone();
        let mounter = self.mounter.clone();
        let git_guard = self.git_guard.clone();
        let limits = self.limits;
        let global_conns = self.global_conns.clone();
        let cap_conns = Arc::new(tokio::sync::Semaphore::new(
            limits.max_conns_per_capsule.max(1),
        ));

        let task = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                // K17: Enforce per-Capsule and global concurrency limits BEFORE spawning handler tasks!
                let Ok(cap_permit) = cap_conns.clone().try_acquire_owned() else {
                    let resp = LocalHttpResponse::json(
                        503,
                        &serde_json::json!({ "error": "hub per-capsule concurrency limit exceeded (K17)" }),
                    );
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_millis(200),
                        async {
                            let _ = stream.write_all(&resp.to_http1_bytes()).await;
                            let _ = stream.shutdown().await;
                        },
                    )
                    .await;
                    continue;
                };
                let Ok(global_permit) = global_conns.clone().try_acquire_owned() else {
                    drop(cap_permit);
                    let resp = LocalHttpResponse::json(
                        503,
                        &serde_json::json!({ "error": "hub global concurrency limit exceeded (K17)" }),
                    );
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_millis(200),
                        async {
                            let _ = stream.write_all(&resp.to_http1_bytes()).await;
                            let _ = stream.shutdown().await;
                        },
                    )
                    .await;
                    continue;
                };
                let bound_id = bound_id.clone();
                let origins = origins.clone();
                let grants = grants.clone();
                let mounter = mounter.clone();
                let git_guard = git_guard.clone();
                tokio::spawn(async move {
                    let _cap_permit = cap_permit;
                    let _global_permit = global_permit;
                    uds_server::handle_uds_connection_with_limits(
                        stream,
                        bound_id,
                        origins,
                        grants,
                        mounter,
                        git_guard,
                        limits,
                    )
                    .await;
                });
            }
        });
        handles.insert(capsule_id.clone(), task);
        Ok(())
    }

    #[cfg(unix)]
    pub async fn probe_uds_grant(
        &self,
        capsule_id: &CapsuleId,
        capability_id: &str,
    ) -> Result<HubGrantProbeResponse, HubError> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let sock_path = self
            .origins
            .read()
            .await
            .get(capsule_id)
            .map(|o| o.socket_path.clone())
            .ok_or_else(|| HubError::OriginNotBound(capsule_id.0.clone()))?;
        let mut stream = tokio::net::UnixStream::connect(&sock_path).await?;
        stream.write_all(capability_id.as_bytes()).await?;
        stream.write_all(b"\n").await?;
        stream.flush().await?;
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        serde_json::from_str(line.trim()).map_err(|e| HubError::Protocol(e.to_string()))
    }

    #[cfg(unix)]
    pub async fn call_uds_mcp(
        &self,
        capsule_id: &CapsuleId,
        rpc: &McpJsonRpcRequest,
    ) -> Result<McpJsonRpcResponse, HubError> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let sock_path = self
            .socket_path(capsule_id)
            .await
            .ok_or_else(|| HubError::OriginNotBound(capsule_id.0.clone()))?;
        let mut stream = tokio::net::UnixStream::connect(&sock_path).await?;
        let line_out =
            serde_json::to_string(rpc).map_err(|e| HubError::Protocol(e.to_string()))?;
        stream.write_all(line_out.as_bytes()).await?;
        stream.write_all(b"\n").await?;
        stream.flush().await?;
        let mut reader = BufReader::new(stream);
        let mut line_in = String::new();
        reader.read_line(&mut line_in).await?;
        serde_json::from_str(line_in.trim()).map_err(|e| HubError::Protocol(e.to_string()))
    }
}
