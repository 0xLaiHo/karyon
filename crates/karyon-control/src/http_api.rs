use crate::ControlError;
use crate::auth::{ApiKeyAuth, ApiKeyRecord};
use crate::blackboard::{BlackboardEntry, BlackboardLease};
use crate::command::{
    BudgetPoolDetailView, BudgetUnknownSpendRecord, CommandOutput, ControlCommand,
    ReconcileUnknownBudgetSpendRequest,
};
use crate::jobs_api::{JobArchiveResponse, JobRunRecord, ParkedJobApproval};
use crate::raft::{ClusterMemberRole, ClusterMembersStatus};
use crate::recovery::{BackupCutpointDownloadFormat, BackupCutpointManifest};
use crate::service::{
    AcquireApiResponse, BackupCutpointArtifactEntry, ControlService, ExecApiResponse,
    GovernanceProbeApiResponse, ReleaseApiResponse, TurnApiResponse,
};
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event as SseEvent, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::StreamExt;
use karyon_schema::{
    BudgetPoolBatchRequest, BudgetPoolBatchResponse,
    BudgetPoolId, BudgetPoolSpec, BudgetPoolState, CapabilityGrant, CapsuleId, CapsuleLifecycle,
    CapsuleRecord, CapsuleSpec, Epoch, ForkKey, ForkManyOutcome, ForkManyRequestParams,
    ForkOutcome, ForkRequestParams, GrantScope, KaryonEventPayload, Namespace, export_openapi_json,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
mod pool_reads;
mod pool_trace;
mod pool_writes;
mod rate_limit;
mod recovery_jobs;
mod services;

pub use rate_limit::GatewayAdmissionConfig;

/// Maximum streaming snapshot upload body size: 512 MiB (Plan Task 11).
pub const MAX_SNAPSHOT_UPLOAD_BYTES: usize = 512 * 1024 * 1024;

/// HTTP API authentication & Namespace binding policy.
#[derive(Clone, Default)]
pub struct HttpAuthConfig {
    /// Static API key -> bound Namespace.
    pub namespace_keys: HashMap<String, Namespace>,
    /// Optional admin bearer token allowed to specify any `X-Karyon-Namespace`.
    pub admin_token: Option<String>,
    /// Optional durable SQLite-backed `ApiKeyAuth` store (Task 9).
    pub durable_auth: Option<ApiKeyAuth>,
    /// Explicit Fail-Closed authentication flag (`K05`): production durable auth NEVER degrades
    /// to anonymous mode when zero active keys exist or on DB errors.
    pub auth_required: bool,
    /// Optional limits shared by all public API routes on this gateway.
    pub admission: GatewayAdmissionConfig,
}

impl std::fmt::Debug for HttpAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpAuthConfig")
            .field("namespace_key_count", &self.namespace_keys.len())
            .field("has_admin_token", &self.admin_token.is_some())
            .field("has_durable_auth", &self.durable_auth.is_some())
            .field("auth_required", &self.auth_required)
            .field("admission", &self.admission)
            .finish()
    }
}

impl HttpAuthConfig {
    pub fn open_local_dev() -> Self {
        Self::default()
    }

    pub fn with_admin_token(token: impl Into<String>) -> Self {
        Self {
            admin_token: Some(token.into()),
            auth_required: true,
            ..Self::default()
        }
    }

    pub fn with_namespace_keys(keys: HashMap<String, Namespace>) -> Self {
        Self {
            namespace_keys: keys,
            auth_required: true,
            ..Self::default()
        }
    }

    pub fn with_durable_auth(auth: ApiKeyAuth, admin_token: Option<String>) -> Self {
        Self {
            admin_token,
            durable_auth: Some(auth),
            auth_required: true,
            ..Self::default()
        }
    }

    pub fn with_admission(mut self, admission: GatewayAdmissionConfig) -> Self {
        self.admission = admission;
        self
    }

    pub fn requires_auth(&self) -> bool {
        self.auth_required || self.admin_token.is_some() || !self.namespace_keys.is_empty()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotUploadResponse {
    pub snapshot_id: String,
    pub sha256: String,
    pub bytes: u64,
    pub preserved_git: bool,
}

#[derive(Clone)]
struct HttpAppState {
    service: Arc<ControlService>,
    auth: Arc<HttpAuthConfig>,
    snapshots_dir: PathBuf,
    shutting_down: Arc<AtomicBool>,
    readyz: Arc<ReadyzCoalescer>,
    pool_reads: pool_reads::PoolReads,
    pool_writes: pool_writes::PoolWrites,
}

type ReadyzProbeResult = (StatusCode, Json<serde_json::Value>);

#[derive(Default)]
struct ReadyzCoalescer {
    in_flight: tokio::sync::Mutex<()>,
    cached: Mutex<Option<(Instant, ReadyzProbeResult)>>,
}

impl ReadyzCoalescer {
    fn fresh(&self) -> Option<ReadyzProbeResult> {
        self.cached
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .filter(|(at, _)| at.elapsed() < Duration::from_millis(100))
            .map(|(_, probe)| probe.clone())
    }

    async fn probe(&self, check: impl Future<Output = ReadyzProbeResult>) -> ReadyzProbeResult {
        if let Some(result) = self.fresh() {
            return result;
        }
        let _refresh = self.in_flight.lock().await;
        if let Some(result) = self.fresh() {
            return result;
        }
        let result = check.await;
        *self.cached.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((Instant::now(), result.clone()));
        result
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TurnRequestBody {
    prompt: String,
    write_file_path: Option<String>,
    write_file_content: Option<String>,
    #[serde(alias = "timeout_ms")]
    timeout_ms: Option<u64>,
}

#[derive(Deserialize)]
struct FilePathQuery {
    path: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EventsQuery {
    #[serde(alias = "after_seq")]
    after_seq: Option<u64>,
    follow: Option<bool>,
    #[serde(alias = "queue_cap")]
    queue_cap: Option<usize>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExecRequestBody {
    command: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GovProbeBody {
    presented_token: String,
    required_grant_capability: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateTokenBody {
    namespace: Option<String>,
    label: Option<String>,
    #[serde(default)]
    is_admin: bool,
    expires_at_ms: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateTokenResponse {
    token: String,
    record: ApiKeyRecord,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcquireLeaseBody {
    lease_key: String,
    holder_capsule_id: String,
    holder_epoch: u64,
    ttl_ms: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BlackboardPutBody {
    value: serde_json::Value,
    writer_capsule_id: String,
    writer_epoch: u64,
    lease_key: Option<String>,
    fencing_token: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PortForwardQuery {
    port: Option<u16>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct PtyQuery {
    cmd: Option<String>,
    cols: Option<u16>,
    rows: Option<u16>,
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

// Readiness and budget writes also have their own 503 response bodies.
fn with_retry_after(result: impl IntoResponse) -> Response {
    let mut response = result.into_response();
    if response.status() == StatusCode::SERVICE_UNAVAILABLE {
        response.headers_mut().insert(
            axum::http::header::RETRY_AFTER,
            HeaderValue::from_static("1"),
        );
    }
    response
}

impl IntoResponse for ControlError {
    fn into_response(self) -> Response {
        let status = match &self {
            ControlError::TurnOutcomeUnknown => {
                return (
                    StatusCode::CONFLICT,
                    Json(serde_json::json!({
                        "error": self.to_string(),
                        "code": karyon_schema::TurnErrorCode::OutcomeUnknown,
                        "safeToRetry": false,
                    })),
                )
                    .into_response();
            }
            ControlError::Conflict(_)
            | ControlError::CapsuleBusy(_)
            | ControlError::StaleReceipt(_)
            | ControlError::InvalidState(_) => StatusCode::CONFLICT,
            ControlError::ForkAborted(msg) => {
                let lower = msg.to_ascii_lowercase();
                if lower.contains("writable")
                    || lower.contains("ineligible")
                    || lower.contains("unsupported")
                {
                    StatusCode::BAD_REQUEST
                } else if lower.contains("timeout") {
                    StatusCode::GATEWAY_TIMEOUT
                } else {
                    StatusCode::CONFLICT
                }
            }
            ControlError::NotFound(_) => StatusCode::NOT_FOUND,
            ControlError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            ControlError::BudgetExceeded(_) => StatusCode::PAYMENT_REQUIRED,
            ControlError::Forbidden(_) => StatusCode::FORBIDDEN,
            ControlError::BadRequest(_) => StatusCode::BAD_REQUEST,
            ControlError::RpcTimeout(_) => StatusCode::GATEWAY_TIMEOUT,
            ControlError::NodeUnavailable(_)
            | ControlError::Transport(_)
            | ControlError::SimulatedAckDrop => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        with_retry_after((
            status,
            Json(ErrorBody {
                error: self.to_string(),
            }),
        ))
    }
}

/// High-level HTTP + OpenAPI + SSE + Snapshot Upload Control Plane server facade (Plan Task 11).
pub struct KaryonServer;

impl KaryonServer {
    pub fn router(service: Arc<ControlService>, auth: HttpAuthConfig) -> Router {
        build_http_router_with_auth(service, auth)
    }

    pub fn router_with_snapshots_dir(
        service: Arc<ControlService>,
        auth: HttpAuthConfig,
        snapshots_dir: PathBuf,
    ) -> Router {
        build_http_router_full(
            service,
            auth,
            snapshots_dir,
            Arc::new(AtomicBool::new(false)),
        )
    }
}

pub fn build_http_router(service: Arc<ControlService>) -> Router {
    build_http_router_with_auth(service, HttpAuthConfig::open_local_dev())
}

pub fn build_http_router_with_auth(service: Arc<ControlService>, auth: HttpAuthConfig) -> Router {
    build_http_router_with_auth_and_shutdown(service, auth, Arc::new(AtomicBool::new(false)))
}

pub fn build_http_router_with_auth_and_shutdown(
    service: Arc<ControlService>,
    auth: HttpAuthConfig,
    shutting_down: Arc<AtomicBool>,
) -> Router {
    let default_snaps = service
        .engine()
        .durability_info()
        .db_path
        .parent()
        .map(|p| p.join("snapshots"))
        .unwrap_or_else(|| std::env::temp_dir().join("karyon-snapshots"));
    build_http_router_full(service, auth, default_snaps, shutting_down)
}

fn build_http_router_full(
    service: Arc<ControlService>,
    auth: HttpAuthConfig,
    snapshots_dir: PathBuf,
    shutting_down: Arc<AtomicBool>,
) -> Router {
    let state = HttpAppState {
        service,
        auth: Arc::new(auth),
        snapshots_dir,
        shutting_down,
        readyz: Arc::new(ReadyzCoalescer::default()),
        pool_reads: pool_reads::PoolReads::default(),
        pool_writes: pool_writes::PoolWrites::default(),
    };
    state.service.start_job_controller();
    state.service.start_service_controller();
    state.service.start_cas_repair_controller();
    let internal_routes = Router::new()
        .route(
            "/internal/v1/workload-nodes/{node}/{epoch}",
            post(relay_workload_frame)
                .layer(DefaultBodyLimit::max(karyon_schema::MAX_DATA_FRAME_BYTES)),
        )
        .route(
            "/internal/v1/cas/{digest}",
            get(get_cas_replica)
                .head(head_cas_replica)
                .put(put_cas_replica)
                .layer(DefaultBodyLimit::max(MAX_SNAPSHOT_UPLOAD_BYTES)),
        )
        .route(
            "/internal/v1/capsules/{id}/archive",
            get(internal_download_archive),
        )
        .route("/internal/v1/capsules/{id}/pty", get(internal_pty_endpoint))
        .route(
            "/internal/v1/capsules/{id}/port-forward",
            get(internal_port_forward_endpoint),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            authorize_internal_peer_middleware,
        ));
    Router::new()
        .route(
            "/v1/cluster/members",
            get(list_cluster_members).post(upsert_cluster_member),
        )
        .route(
            "/v1/cluster/members/{raft_id}",
            axum::routing::delete(remove_cluster_member),
        )
        .route("/v1/cluster/backup-cutpoint", post(export_backup_cutpoint))
        .route(
            "/v1/cluster/backup-cutpoints/{id}",
            get(get_backup_cutpoint),
        )
        .route(
            "/v1/cluster/backup-cutpoints/{id}/artifacts",
            get(list_backup_cutpoint_artifacts),
        )
        .route(
            "/v1/cluster/backup-cutpoints/{id}/artifacts/{digest}",
            get(download_backup_cutpoint_artifact),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            authorize_cluster_admin_consistent,
        ))
        .merge(services::routes())
        .merge(internal_routes)
        .route("/v1/health", get(health))
        .route("/livez", get(livez))
        .route("/readyz", get(readyz))
        .route("/metrics", get(prometheus_metrics))
        .route("/v1/audit", get(list_audit_events))
        .route("/v1/openapi.json", get(openapi_json))
        .route("/v1/nodes", get(list_nodes))
        .route("/v1/nodes/{id}/recovery", get(node_recovery))
        .route("/v1/nodes/{id}/disk-loss", post(confirm_disk_loss))
        .route("/v1/nodes/{id}/cordon", post(cordon_node))
        .route("/v1/nodes/{id}/uncordon", post(uncordon_node))
        .route("/v1/nodes/{id}/drain", post(drain_node))
        .route("/v1/tokens", get(list_tokens).post(create_token))
        .route("/v1/tokens/{key_id}/revoke", post(revoke_token))
        .route(
            "/v1/snapshots/upload",
            post(upload_snapshot).layer(DefaultBodyLimit::max(MAX_SNAPSHOT_UPLOAD_BYTES)),
        )
        .route("/v1/snapshots/{id}", get(download_snapshot))
        .route("/v1/capsules/{id}/snapshots", post(snapshot_capsule))
        .route("/v1/capsules", get(list_capsules).post(acquire_capsule))
        .route("/v1/capsules/{id}", get(get_capsule))
        .route("/v1/capsules/{id}/recovery", get(capsule_recovery))
        .route("/v1/capsules/{id}/fork", post(fork_capsule))
        .route("/v1/capsules/{id}/fork-many", post(fork_many_capsule))
        .route("/v1/capsules/{id}/turns", post(run_turn))
        .route("/v1/capsules/{id}/exec", post(exec_command))
        .route("/v1/capsules/{id}/events", get(stream_events_sse))
        .route("/v1/capsules/{id}/files", get(read_file).put(write_file))
        .route("/v1/capsules/{id}/archive", get(download_archive))
        .route("/v1/capsules/{id}/pty", get(pty_endpoint))
        .route("/v1/capsules/{id}/port-forward", get(port_forward_endpoint))
        .route("/v1/capsules/{id}/release", post(release_capsule))
        .route("/v1/capsules/{id}/grants", post(issue_grant))
        .route(
            "/v1/capsules/{id}/grants/{grant_id}/revoke",
            post(revoke_grant),
        )
        .route("/v1/capsules/{id}/governance-check", post(probe_governance))
        .route("/v1/blackboard/leases", post(acquire_blackboard_lease))
        .route(
            "/v1/blackboard/{*key}",
            get(get_blackboard_entry).put(put_blackboard_entry),
        )
        .route(
            "/v1/budget-pools",
            pool_trace::route(post(create_budget_pool)),
        )
        .route("/v1/budget-pools:batch", post(create_budget_pools))
        .route("/v1/budget-pools/{id}", get(get_budget_pool))
        .route(
            "/v1/budget-pools/{id}/unknown-spends",
            post(report_unknown_budget_spend),
        )
        .route(
            "/v1/budget-pools/{id}/unknown-spends/{operation_id}/reconcile",
            post(reconcile_unknown_budget_spend),
        )
        .route("/v1/jobs", get(list_jobs).post(submit_job))
        .route("/v1/jobs/{id}", get(get_job))
        .route("/v1/jobs/{id}/retry", post(recovery_jobs::retry))
        .route("/v1/jobs/{id}/events", get(stream_job_events_sse))
        .route("/v1/jobs/{id}/archive", get(get_job_archive))
        .route("/v1/jobs/{id}/archive/snapshot", get(job_snapshot))
        .route("/v1/approvals", get(list_approvals).post(park_approval))
        .route("/v1/approvals/events", get(stream_approval_events_sse))
        .route("/v1/approvals/{id}/approve", post(approve_parked_request))
        .route("/v1/approvals/{id}/deny", post(deny_parked_request))
        .layer(axum::middleware::from_fn_with_state(
            Arc::new(rate_limit::GatewayAdmission::new(
                state.auth.admission,
                state.service.metrics().clone(),
            )),
            rate_limit::admit_request,
        ))
        .layer(axum::middleware::from_fn(traceparent_middleware))
        .with_state(state)
}

/// W3C `traceparent` extraction, span binding, and response propagation middleware (Ticket 09).
async fn traceparent_middleware(
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let incoming = req
        .headers()
        .get(karyon_schema::TRACEPARENT_HEADER)
        .and_then(|v| v.to_str().ok());
    let ctx = karyon_schema::TraceContext::parse_or_generate(incoming);
    let tp_value = ctx.to_header_value();
    if let Ok(hv) = HeaderValue::from_str(&tp_value) {
        req.headers_mut()
            .insert(karyon_schema::TRACEPARENT_HEADER, hv);
    }
    let span = tracing::info_span!(
        "karyon_http",
        traceparent = %tp_value,
        method = %req.method(),
        path = %req.uri().path()
    );
    let mut resp = tracing::Instrument::instrument(next.run(req), span).await;
    if let Ok(hv) = HeaderValue::from_str(&tp_value) {
        resp.headers_mut()
            .insert(karyon_schema::TRACEPARENT_HEADER, hv);
    }
    resp
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct AuditQuery {
    #[serde(alias = "after_seq")]
    after_seq: Option<u64>,
    limit: Option<usize>,
    verify: Option<bool>,
}

async fn prometheus_metrics(State(state): State<HttpAppState>) -> Response {
    state
        .service
        .metrics()
        .set_raft_is_leader(state.service.is_workload_leader());
    let body = state.service.metrics().render_prometheus();
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}

async fn list_audit_events(
    State(state): State<HttpAppState>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> Result<Json<serde_json::Value>, ControlError> {
    let caller = caller_for_projection_read(&state, &headers).await?;
    let filter_ns = if caller.is_admin {
        None
    } else {
        Some(&caller.namespace)
    };
    let page = state.service.engine().audit_page(
        filter_ns,
        q.after_seq,
        q.limit.unwrap_or(200).clamp(1, 2_000),
        q.verify.unwrap_or(true),
    )?;
    let (chain_valid, head_hash, chain_error) = match page.verification {
        Some(Ok(head)) => (true, Some(head), None),
        Some(Err(e)) => (false, None, Some(e.to_string())),
        None => (true, None, None),
    };
    Ok(Json(serde_json::json!({
        "events": page.events,
        "checkpoint": page.checkpoint,
        "chainValid": chain_valid,
        "headHash": head_hash,
        "chainError": chain_error,
    })))
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

#[derive(Clone, Debug)]
struct CallerIdentity {
    namespace: Namespace,
    is_admin: bool,
}

fn resolve_caller_identity(
    auth: &HttpAuthConfig,
    headers: &HeaderMap,
) -> Result<CallerIdentity, ControlError> {
    parse_credentials(auth, headers)?.resolve(None)
}

// A queued request keeps no raw token. Durable key lookup and expiry checks
// happen only after a successful ReadIndex and local apply.
enum Credentials {
    Static(CallerIdentity),
    Durable {
        keys: ApiKeyAuth,
        hash: String,
        explicit_ns: Option<Namespace>,
    },
}

impl Credentials {
    fn resolve(
        self,
        projection: Option<(&crate::StateEngine, &rusqlite::Connection)>,
    ) -> Result<CallerIdentity, ControlError> {
        match self {
            Self::Static(caller) => Ok(caller),
            Self::Durable {
                keys,
                hash,
                explicit_ns,
            } => {
                let principal = keys.authenticate_hash(&hash, projection)?;
                Ok(CallerIdentity {
                    namespace: keys.authorize_namespace(&principal, explicit_ns.as_ref())?,
                    is_admin: principal.is_admin,
                })
            }
        }
    }
}

fn parse_credentials(
    auth: &HttpAuthConfig,
    headers: &HeaderMap,
) -> Result<Credentials, ControlError> {
    let explicit_ns = header_str(headers, "X-Karyon-Namespace").map(Namespace::new);
    if !auth.requires_auth() {
        return Ok(Credentials::Static(CallerIdentity {
            namespace: explicit_ns.unwrap_or_else(|| Namespace::new("default")),
            is_admin: true,
        }));
    }

    let raw_auth = header_str(headers, "Authorization")
        .ok_or_else(|| ControlError::Unauthorized("missing Authorization Bearer header".into()))?;
    let token = raw_auth
        .strip_prefix("Bearer ")
        .or_else(|| raw_auth.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ControlError::Unauthorized("invalid Authorization scheme".into()))?;

    if auth.admin_token.as_deref() == Some(token) {
        return Ok(Credentials::Static(CallerIdentity {
            namespace: explicit_ns.unwrap_or_else(|| Namespace::new("default")),
            is_admin: true,
        }));
    }

    if let Some(bound_ns) = auth.namespace_keys.get(token) {
        if let Some(req_ns) = explicit_ns
            && &req_ns != bound_ns
        {
            return Err(ControlError::Forbidden(format!(
                "API key is bound to namespace '{}', cannot act as '{}'",
                bound_ns.0, req_ns.0
            )));
        }
        return Ok(Credentials::Static(CallerIdentity {
            namespace: bound_ns.clone(),
            is_admin: false,
        }));
    }

    if let Some(keys) = &auth.durable_auth {
        return Ok(Credentials::Durable {
            keys: keys.clone(),
            hash: ApiKeyAuth::hash_key(token),
            explicit_ns,
        });
    }

    Err(ControlError::Unauthorized(
        "invalid API bearer token".into(),
    ))
}

async fn resolve_caller_identity_consistent(
    state: &HttpAppState,
    headers: &HeaderMap,
) -> Result<CallerIdentity, ControlError> {
    // When durable API key auth is active under OpenRaft, synchronize linearizable read index
    // BEFORE checking durable credentials so lagging or partitioned Followers never accept a
    // revoked API key (K08).
    if authenticates_at_read_index(state, headers)
        && let Some(raft) = state.service.raft()
    {
        raft.sync_linearizable_read().await?;
    }
    resolve_caller_identity(&state.auth, headers)
}

fn authenticates_at_read_index(state: &HttpAppState, headers: &HeaderMap) -> bool {
    let raw_token = header_str(headers, "Authorization")
        .and_then(|raw| {
            raw.strip_prefix("Bearer ")
                .or_else(|| raw.strip_prefix("bearer "))
        })
        .map(str::trim);
    state.auth.requires_auth()
        && state.auth.durable_auth.is_some()
        && raw_token.is_some()
        && raw_token != state.auth.admin_token.as_deref()
}

async fn caller_for_projection_read(
    state: &HttpAppState,
    headers: &HeaderMap,
) -> Result<CallerIdentity, ControlError> {
    let caller = resolve_caller_identity_consistent(state, headers).await?;
    // Static credentials can authenticate locally; their reads still need the committed projection.
    if !authenticates_at_read_index(state, headers)
        && let Some(raft) = state.service.raft()
    {
        raft.sync_linearizable_read().await?;
    }
    Ok(caller)
}

async fn resolve_caller_namespace_consistent(
    state: &HttpAppState,
    headers: &HeaderMap,
) -> Result<Namespace, ControlError> {
    resolve_caller_identity_consistent(state, headers)
        .await
        .map(|id| id.namespace)
}

fn internal_peer_cas(state: &HttpAppState) -> Result<&crate::ReplicatedCasStore, ControlError> {
    let cas = state
        .service
        .workload_cas()
        .map_err(|_| ControlError::Unauthorized("invalid internal peer credential".into()))?;
    if state
        .auth
        .admin_token
        .as_deref()
        .is_some_and(|admin| cas.authenticate_peer(admin))
    {
        return Err(ControlError::Unauthorized(
            "internal peer credential must differ from the public admin credential".into(),
        ));
    }
    Ok(cas)
}

fn authorized_cas<'a>(
    state: &'a HttpAppState,
    headers: &HeaderMap,
) -> Result<&'a crate::ReplicatedCasStore, ControlError> {
    let cas = internal_peer_cas(state)?;
    let token = header_str(headers, "Authorization").and_then(|s| {
        s.strip_prefix("Bearer ")
            .or_else(|| s.strip_prefix("bearer "))
            .map(str::trim)
            .filter(|t| !t.is_empty())
    });
    if !token.is_some_and(|t| cas.authenticate_peer(t)) {
        return Err(ControlError::Unauthorized(
            "invalid internal peer credential".into(),
        ));
    }
    Ok(cas)
}

fn authorize_internal_peer(state: &HttpAppState, headers: &HeaderMap) -> Result<(), ControlError> {
    authorized_cas(state, headers).map(|_| ())
}

async fn authorize_internal_peer_middleware(
    State(state): State<HttpAppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Result<Response, ControlError> {
    authorize_internal_peer(&state, req.headers())?;
    Ok(next.run(req).await)
}

async fn relay_workload_frame(
    State(state): State<HttpAppState>,
    AxumPath((id, epoch)): AxumPath<(String, u64)>,
    headers: HeaderMap,
    Json(frame): Json<karyon_schema::ControlToNodeFrame>,
) -> Result<Json<karyon_schema::NodeToControlFrame>, ControlError> {
    let timeout_ms = header_str(&headers, crate::service::TURN_TIMEOUT_HEADER)
        .and_then(|value| value.parse().ok());
    state
        .service
        .local_workload_rpc(id.into(), karyon_schema::Epoch(epoch), frame, timeout_ms)
        .await
        .map(Json)
}

async fn put_cas_replica(
    State(state): State<HttpAppState>,
    AxumPath(digest): AxumPath<String>,
    body: Body,
) -> Result<StatusCode, ControlError> {
    state
        .service
        .workload_cas()?
        .put_local_stream_verified(Some(&digest), body.into_data_stream())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn stream_file_response(
    file: tokio::fs::File,
    len: u64,
    content_type: &'static str,
    extra_headers: &[(&'static str, &str)],
) -> Result<Response, ControlError> {
    let mut response = Response::builder()
        .header("content-type", content_type)
        .header("content-length", len);
    for &(name, value) in extra_headers {
        response = response.header(name, value);
    }
    let body =
        tokio_util::io::ReaderStream::with_capacity(file, crate::cas_store::CAS_STREAM_CHUNK_BYTES);
    response
        .body(Body::from_stream(body))
        .map_err(|err| ControlError::InvalidState(err.to_string()))
}

async fn head_cas_replica(
    State(state): State<HttpAppState>,
    AxumPath(digest): AxumPath<String>,
) -> Result<Response, ControlError> {
    let len = state
        .service
        .workload_cas()?
        .local_blob_size(&digest)
        .await?
        .ok_or(ControlError::NotFound(digest))?;
    Ok((
        StatusCode::NO_CONTENT,
        [("content-length", len.to_string())],
    )
        .into_response())
}

async fn get_cas_replica(
    State(state): State<HttpAppState>,
    AxumPath(digest): AxumPath<String>,
) -> Result<Response, ControlError> {
    let (file, len) = state
        .service
        .workload_cas()?
        .open_local_verified(&digest)
        .await?
        .ok_or_else(|| ControlError::NotFound(digest.clone()))?;
    stream_file_response(
        file,
        len,
        "application/octet-stream",
        &[("x-karyon-sha256", &digest)],
    )
}

async fn health() -> &'static str {
    "ok"
}

async fn livez() -> Json<serde_json::Value> {
    Json(serde_json::json!({"status": "alive", "role": "server"}))
}

fn not_ready(reason: &'static str) -> ReadyzProbeResult {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({"ready": false, "role": "server", "reason": reason})),
    )
}

async fn probe_raft(raft: &crate::RaftControlNode) -> ReadyzProbeResult {
    let leader_and_metrics = || {
        let metrics = raft.metrics();
        let leader = metrics.current_leader?;
        metrics.membership_config.membership().voter_ids().next()?;
        Some((leader, metrics))
    };
    if leader_and_metrics().is_none() {
        return not_ready("no_raft_leader_or_quorum");
    }
    match tokio::time::timeout(Duration::from_millis(500), raft.sync_linearizable_read()).await {
        Ok(Ok(())) => {
            let Some((leader, metrics)) = leader_and_metrics() else {
                return not_ready("no_raft_leader_or_quorum");
            };
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ready": true,
                    "role": "server",
                    "raftId": metrics.id,
                    "leaderId": leader,
                    "clusterId": raft.cluster_id(),
                    "currentTerm": metrics.current_term,
                })),
            )
        }
        Ok(Err(_)) => not_ready("no_raft_leader_or_quorum"),
        Err(_) => not_ready("raft_read_timeout"),
    }
}

async fn readyz(State(state): State<HttpAppState>) -> Response {
    with_retry_after(readiness(&state).await)
}

async fn readiness(state: &HttpAppState) -> ReadyzProbeResult {
    if state.shutting_down.load(Ordering::SeqCst) {
        return not_ready("shutting_down");
    }
    let Some(raft) = state.service.raft() else {
        return (
            StatusCode::OK,
            Json(serde_json::json!({"ready": true, "role": "server", "mode": "standalone"})),
        );
    };
    let result = state.readyz.probe(probe_raft(raft)).await;
    if state.shutting_down.load(Ordering::SeqCst) {
        return not_ready("shutting_down");
    }
    result
}

async fn openapi_json() -> Response {
    let body = export_openapi_json();
    let mut resp = Response::new(Body::from(body));
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}

async fn list_nodes(
    State(state): State<HttpAppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ControlError> {
    let _ = resolve_caller_namespace_consistent(&state, &headers).await?;
    let connected = state.service.connected_node_ids();
    let capacities = state.service.list_node_capacities();
    Ok(Json(serde_json::json!({
        "connectedNodes": connected,
        "capacities": capacities,
    })))
}

async fn authorize_maintenance_consistent(
    state: &HttpAppState,
    headers: &HeaderMap,
) -> Result<CallerIdentity, ControlError> {
    let caller = resolve_caller_identity_consistent(state, headers).await?;
    if !caller.is_admin {
        return Err(ControlError::Forbidden(
            "Node maintenance requires cluster administrator authority".into(),
        ));
    }
    Ok(caller)
}

async fn authorize_cluster_admin_consistent(
    State(state): State<HttpAppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Result<Response, ControlError> {
    if !state.auth.requires_auth() {
        return Err(ControlError::Unauthorized(
            "cluster administration requires a configured administrator credential".into(),
        ));
    }
    let caller = resolve_caller_identity_consistent(&state, req.headers()).await?;
    if !caller.is_admin {
        return Err(ControlError::Forbidden(
            "cluster administration requires cluster administrator authority".into(),
        ));
    }
    Ok(next.run(req).await)
}

#[derive(Deserialize)]
struct BackupCutpointQuery {
    download: Option<String>,
}

async fn export_backup_cutpoint(
    State(state): State<HttpAppState>,
) -> Result<Json<BackupCutpointManifest>, ControlError> {
    state.service.export_backup_cutpoint().await.map(Json)
}

async fn list_backup_cutpoint_artifacts(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<serde_json::Value>, ControlError> {
    let manifest = state.service.get_backup_cutpoint(&id).await?;
    let locations: HashMap<_, _> = manifest
        .cas_blob_locations
        .iter()
        .map(|loc| (loc.sha256.as_str(), loc))
        .collect();
    let entries: Vec<_> = manifest
        .referenced_cas_digests
        .iter()
        .map(|digest| {
            let location = locations.get(digest.as_str());
            BackupCutpointArtifactEntry {
                sha256: digest.clone(),
                bytes: location.map(|loc| loc.bytes),
                snapshot_id: location.and_then(|loc| loc.snapshot_id.clone()),
                download_path: format!(
                    "/v1/cluster/backup-cutpoints/{}/artifacts/{digest}",
                    manifest.cutpoint_id
                ),
            }
        })
        .collect();
    Ok(Json(serde_json::json!({
        "cutpointId": manifest.cutpoint_id,
        "referencedCasDigests": manifest.referenced_cas_digests,
        "artifacts": entries,
    })))
}

async fn download_backup_cutpoint_artifact(
    State(state): State<HttpAppState>,
    AxumPath((id, digest)): AxumPath<(String, String)>,
) -> Result<Response, ControlError> {
    let (manifest, file, len) = state
        .service
        .open_backup_cutpoint_artifact(&id, &digest)
        .await?;
    stream_file_response(
        file,
        len,
        "application/octet-stream",
        &[
            ("x-karyon-cutpoint-id", &manifest.cutpoint_id),
            ("x-karyon-sha256", &digest),
        ],
    )
}

async fn get_backup_cutpoint(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<BackupCutpointQuery>,
) -> Result<Response, ControlError> {
    use BackupCutpointDownloadFormat::{Manifest, Sqlite, Zstd};

    let format = match query.download.as_deref() {
        None | Some("manifest") => Manifest,
        Some("zstd" | "snapshot") => Zstd,
        Some("sqlite") => Sqlite,
        Some(_) => {
            return Err(ControlError::BadRequest(
                "download must be one of: manifest, zstd, sqlite".into(),
            ));
        }
    };
    let (manifest, bytes) = state
        .service
        .read_backup_cutpoint_artifact(&id, format)
        .await?;
    let headers = [
        ("x-karyon-cutpoint-id", manifest.cutpoint_id.as_str()),
        (
            "x-karyon-projection-sha256",
            manifest.projection_sha256.as_str(),
        ),
    ];
    match (format, bytes) {
        (Manifest, None) => Ok(Json(manifest).into_response()),
        (Zstd, Some(bytes)) => Ok((
            headers,
            [
                ("content-type", "application/zstd"),
                (
                    "x-karyon-snapshot-sha256",
                    manifest.snapshot_zst_sha256.as_str(),
                ),
            ],
            bytes,
        )
            .into_response()),
        (Sqlite, Some(bytes)) => Ok((
            headers,
            [("content-type", "application/vnd.sqlite3")],
            bytes,
        )
            .into_response()),
        _ => Err(ControlError::InvalidState(
            "missing cutpoint representation".into(),
        )),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ClusterMemberUpsertBody {
    raft_id: u64,
    rpc_addr: Option<String>,
    #[serde(default = "default_cluster_member_role")]
    role: ClusterMemberRole,
    replace_raft_id: Option<u64>,
    #[serde(default = "default_wait_caught_up")]
    wait_caught_up: bool,
    timeout_ms: Option<u64>,
}

fn default_cluster_member_role() -> ClusterMemberRole {
    ClusterMemberRole::Learner
}

fn default_wait_caught_up() -> bool {
    true
}

async fn list_cluster_members(
    State(state): State<HttpAppState>,
) -> Result<Json<ClusterMembersStatus>, ControlError> {
    state.service.cluster_members().await.map(Json)
}

async fn upsert_cluster_member(
    State(state): State<HttpAppState>,
    Json(body): Json<ClusterMemberUpsertBody>,
) -> Result<Json<ClusterMembersStatus>, ControlError> {
    let timeout =
        std::time::Duration::from_millis(body.timeout_ms.unwrap_or(15_000).clamp(500, 120_000));
    state
        .service
        .upsert_cluster_member(
            body.raft_id,
            body.rpc_addr,
            body.role,
            body.replace_raft_id,
            body.wait_caught_up,
            timeout,
        )
        .await
        .map(Json)
}

async fn remove_cluster_member(
    State(state): State<HttpAppState>,
    AxumPath(raw_id): AxumPath<String>,
) -> Result<Json<ClusterMembersStatus>, ControlError> {
    let raft_id = raw_id
        .parse::<u64>()
        .ok()
        .filter(|&id| id > 0)
        .ok_or_else(|| ControlError::BadRequest("raft_id must be a positive integer".into()))?;
    state.service.remove_cluster_member(raft_id).await.map(Json)
}

async fn cordon_node(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ControlError> {
    authorize_maintenance_consistent(&state, &headers).await?;
    state.service.set_node_cordon(&id.into(), true).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConfirmDiskLoss {
    expected_epoch: karyon_schema::Epoch,
    reason: String,
}

async fn node_recovery(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<crate::recovery::NodeRecovery>, ControlError> {
    authorize_maintenance_consistent(&state, &headers).await?;
    if let Some(raft) = state.service.raft() {
        raft.sync_linearizable_read().await?;
    }
    Ok(Json(state.service.engine().node_recovery(&id.into())?))
}

async fn confirm_disk_loss(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(body): Json<ConfirmDiskLoss>,
) -> Result<Json<crate::recovery::DiskLossReceipt>, ControlError> {
    authorize_maintenance_consistent(&state, &headers).await?;
    Ok(Json(
        state
            .service
            .confirm_node_disk_loss(id.into(), body.expected_epoch, body.reason)
            .await?,
    ))
}

async fn capsule_recovery(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ControlError> {
    let namespace = resolve_caller_namespace_consistent(&state, &headers).await?;
    Ok(Json(
        state
            .service
            .capsule_recovery(&id.into(), &namespace)
            .await?,
    ))
}

async fn uncordon_node(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ControlError> {
    authorize_maintenance_consistent(&state, &headers).await?;
    state.service.set_node_cordon(&id.into(), false).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct DrainOptions {
    grace_timeout: Option<u32>,
}

async fn drain_node(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Query(options): Query<DrainOptions>,
) -> Result<StatusCode, ControlError> {
    authorize_maintenance_consistent(&state, &headers).await?;
    state
        .service
        .drain_node(
            &id.into(),
            std::time::Duration::from_secs(options.grace_timeout.unwrap_or(60).into()),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_capsules(
    State(state): State<HttpAppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<CapsuleRecord>>, ControlError> {
    let caller = resolve_caller_identity_consistent(&state, &headers).await?;
    let caps = state
        .service
        .engine()
        .list_capsules(Some(&caller.namespace))?;
    Ok(Json(caps))
}

async fn create_token(
    State(state): State<HttpAppState>,
    headers: HeaderMap,
    Json(body): Json<CreateTokenBody>,
) -> Result<Json<CreateTokenResponse>, ControlError> {
    let caller = resolve_caller_identity_consistent(&state, &headers).await?;
    let target_ns = body
        .namespace
        .map(Namespace::new)
        .unwrap_or_else(|| caller.namespace.clone());
    if (body.is_admin || target_ns != caller.namespace) && !caller.is_admin {
        return Err(ControlError::Forbidden(
            "creating admin or foreign-namespace tokens requires cluster administrator authority"
                .into(),
        ));
    }
    let label = body.label.unwrap_or_else(|| "cli-token".to_owned());
    let (token, key_id, key_prefix, key_hash) = ApiKeyAuth::generate_key_material();
    let out = state
        .service
        .propose(crate::ControlCommand::CreateApiKey {
            key_id,
            namespace: target_ns,
            label,
            is_admin: body.is_admin,
            key_prefix,
            key_hash,
            expires_at_ms: body.expires_at_ms,
        })
        .await?;
    let crate::CommandOutput::ApiKeyCreated { record } = out else {
        return Err(ControlError::InvalidState(
            "unexpected command output for CreateApiKey".into(),
        ));
    };
    Ok(Json(CreateTokenResponse { token, record }))
}

async fn list_tokens(
    State(state): State<HttpAppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<ApiKeyRecord>>, ControlError> {
    let caller = resolve_caller_identity_consistent(&state, &headers).await?;
    let keys = state
        .service
        .api_keys()
        .list_keys_for_caller(&caller.namespace, caller.is_admin)?;
    Ok(Json(keys))
}

async fn revoke_token(
    State(state): State<HttpAppState>,
    AxumPath(key_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ControlError> {
    let caller = resolve_caller_identity_consistent(&state, &headers).await?;
    state
        .service
        .propose(crate::ControlCommand::RevokeApiKey {
            key_id,
            actor_namespace: caller.namespace,
            actor_is_admin: caller.is_admin,
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn snapshot_store(
    state: &HttpAppState,
    require_replication: bool,
) -> Result<&crate::ReplicatedCasStore, ControlError> {
    // Embedded single-server callers may supply only a snapshots directory.
    // A Raft service must always use its configured cluster CAS and replication policy.
    if state.service.raft().is_none() && state.service.workload_cas().is_err() {
        let local = crate::ReplicatedCasStore::open(
            1,
            state.snapshots_dir.clone(),
            Default::default(),
            None,
        )?;
        let _ = state.service.set_workload_cas(Arc::new(local));
    }
    state.service.refresh_workload_cas(require_replication)
}

async fn upload_snapshot(
    State(state): State<HttpAppState>,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<SnapshotUploadResponse>, ControlError> {
    let namespace = resolve_caller_namespace_consistent(&state, &headers).await?;
    let cas = snapshot_store(&state, true)?;
    let (file, path) = tempfile::NamedTempFile::new_in(cas.cas_dir().join("blobs"))?.into_parts();
    let mut file = tokio::fs::File::from_std(file);
    let mut hasher = Sha256::new();
    let mut total_bytes: u64 = 0;
    let mut stream = body.into_data_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res
            .map_err(|e| ControlError::BadRequest(format!("snapshot stream read error: {e}")))?;
        total_bytes += chunk.len() as u64;
        if total_bytes > MAX_SNAPSHOT_UPLOAD_BYTES as u64 {
            return Err(ControlError::BadRequest(
                "snapshot upload exceeded 512 MiB".into(),
            ));
        }
        hasher.update(&chunk);
        file.write_all(&chunk).await?;
    }
    file.flush().await?;
    file.sync_all().await?;
    drop(file);
    let (path, preserved_git) = tokio::task::spawn_blocking(move || -> Result<_, ControlError> {
        let present = crate::cas_store::inspect_tar_gz_reader(std::fs::File::open(&path)?);
        Ok((path, present))
    })
    .await
    .map_err(|e| ControlError::InvalidState(e.to_string()))??;
    let sha256 = hex::encode(hasher.finalize());
    let snapshot_id = format!("snap_{}", &sha256[..16]);
    let blob = cas
        .publish_upload(path, sha256.clone(), total_bytes, preserved_git)
        .await?;
    state.service.commit_cas_placement(blob).await?;
    state
        .service
        .publish_snapshot_reference(namespace, snapshot_id.clone(), sha256.clone(), None)
        .await?;
    Ok(Json(SnapshotUploadResponse {
        snapshot_id,
        sha256,
        bytes: total_bytes,
        preserved_git,
    }))
}

async fn download_snapshot(
    State(state): State<HttpAppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, ControlError> {
    let namespace = resolve_caller_namespace_consistent(&state, &headers).await?;
    if let Some(raft) = state.service.raft() {
        raft.sync_linearizable_read().await?;
    }
    let reference = state
        .service
        .engine()
        .workspace_snapshot_reference(&namespace, &id)?;
    snapshot_store(&state, false)?;
    let (file, len) = state.service.open_workload_blob(&reference.sha256).await?;
    stream_file_response(
        file,
        len,
        "application/gzip",
        &[("x-karyon-sha256", &reference.sha256)],
    )
}

async fn snapshot_capsule(
    State(state): State<HttpAppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<SnapshotUploadResponse>, ControlError> {
    let namespace = resolve_caller_namespace_consistent(&state, &headers).await?;
    let capsule = CapsuleId::new(id);
    state
        .service
        .verify_capsule_namespace_consistent(&capsule, &namespace)
        .await?;
    let cas = snapshot_store(&state, true)?;
    let traceparent = header_str(&headers, karyon_schema::TRACEPARENT_HEADER).map(str::to_owned);
    let stream = state
        .service
        .open_archive_export_stream(&capsule, traceparent)
        .await?;
    let blob = cas
        .put_stream_and_replicate(stream, None, true, true)
        .await?;
    let sha256 = blob.sha256.clone();
    let snapshot_id = blob
        .snapshot_id
        .clone()
        .unwrap_or_else(|| format!("snap_{}", &sha256[..16]));
    let bytes = blob.bytes;
    let preserved_git = blob.preserved_git;
    state.service.commit_cas_placement(blob).await?;
    state
        .service
        .publish_snapshot_reference(
            namespace,
            snapshot_id.clone(),
            sha256.clone(),
            Some(capsule),
        )
        .await?;
    Ok(Json(SnapshotUploadResponse {
        snapshot_id,
        sha256,
        bytes,
        preserved_git,
    }))
}

async fn acquire_capsule(
    State(state): State<HttpAppState>,
    headers: HeaderMap,
    Json(mut spec): Json<CapsuleSpec>,
) -> Result<Json<AcquireApiResponse>, ControlError> {
    let caller = resolve_caller_identity_consistent(&state, &headers).await?;
    let caller_ns = caller.namespace;
    let has_explicit_ns_header = header_str(&headers, "X-Karyon-Namespace").is_some();
    if state.auth.requires_auth() || has_explicit_ns_header {
        if spec.namespace != caller_ns {
            return Err(ControlError::Forbidden(format!(
                "spec namespace '{}' does not match caller namespace '{}'",
                spec.namespace.0, caller_ns.0
            )));
        }
    } else if spec.namespace.0.trim().is_empty() {
        spec.namespace = caller_ns.clone();
    }

    // K04: Enforce pre-registered host volume / cluster-admin authorization for mounts & agent_code.
    state
        .service
        .authorize_and_resolve_mounts(&mut spec, &caller_ns, caller.is_admin)?;

    let idempotency_key = header_str(&headers, "Idempotency-Key").map(str::to_owned);
    let resp = state
        .service
        .acquire_capsule_with_key(idempotency_key, spec)
        .await?;
    Ok(Json(resp))
}

async fn get_capsule(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<CapsuleRecord>, ControlError> {
    let caller_ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    let rec = state
        .service
        .verify_capsule_namespace_consistent(&CapsuleId::new(id), &caller_ns)
        .await?;
    Ok(Json(rec))
}

async fn fork_capsule(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(mut params): Json<ForkRequestParams>,
) -> Result<Json<ForkOutcome>, ControlError> {
    let request_id = header_str(&headers, "Idempotency-Key")
        .ok_or_else(|| ControlError::BadRequest("missing Idempotency-Key header".into()))?
        .to_owned();
    let caller_ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    params.parent_id = CapsuleId::new(id);
    let key = ForkKey::new(caller_ns, request_id);
    let outcome = state.service.fork_capsule(key, params).await?;
    Ok(Json(outcome))
}

async fn fork_many_capsule(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(mut params): Json<ForkManyRequestParams>,
) -> Result<Json<ForkManyOutcome>, ControlError> {
    let request_id = header_str(&headers, "Idempotency-Key")
        .ok_or_else(|| ControlError::BadRequest("missing Idempotency-Key header".into()))?
        .to_owned();
    let caller_ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    params.parent_id = CapsuleId::new(id);
    let key = ForkKey::new(caller_ns, request_id);
    let outcome = state.service.fork_many(key, params).await?;
    Ok(Json(outcome))
}

fn validate_relative_turn_path(rel: &str) -> Result<(), ControlError> {
    use std::path::{Component, Path};
    if rel.trim().is_empty() || rel.contains('\0') {
        return Err(ControlError::BadRequest(format!(
            "invalid turn writeFilePath '{rel}'"
        )));
    }
    let mut has_normal = false;
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(_) => has_normal = true,
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ControlError::BadRequest(format!(
                    "turn writeFilePath '{rel}' escapes workspace root"
                )));
            }
        }
    }
    if !has_normal {
        return Err(ControlError::BadRequest(format!(
            "invalid turn writeFilePath '{rel}'"
        )));
    }
    Ok(())
}

async fn run_turn(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(body): Json<TurnRequestBody>,
) -> Result<Json<TurnApiResponse>, ControlError> {
    let caller = resolve_caller_identity_consistent(&state, &headers).await?;
    let cid = CapsuleId::new(id);
    state
        .service
        .verify_capsule_namespace_consistent(&cid, &caller.namespace)
        .await?;
    let wf = match (body.write_file_path, body.write_file_content) {
        (Some(p), Some(c)) => {
            validate_relative_turn_path(&p)?;
            Some((p, c.into_bytes()))
        }
        _ => None,
    };
    let resp = state
        .service
        .dispatch_turn(&cid, body.prompt, wf, None, body.timeout_ms)
        .await?;
    Ok(Json(resp))
}

async fn exec_command(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(body): Json<ExecRequestBody>,
) -> Result<Json<ExecApiResponse>, ControlError> {
    let caller_ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    let cid = CapsuleId::new(id);
    state
        .service
        .verify_capsule_namespace_consistent(&cid, &caller_ns)
        .await?;
    let resp = state.service.exec_command(&cid, body.command).await?;
    Ok(Json(resp))
}

/// Gap-explicit Server-Sent Events (`text/event-stream`) endpoint supporting both `?afterSeq=<N>`
/// and standard HTTP `Last-Event-ID` cursor resume. When `?follow=true`, upgrades to a long-lived
/// push SSE stream with `15s` keepalive and bounded per-subscriber backpressure (`evictionGap`).
async fn stream_events_sse(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Query(q): Query<EventsQuery>,
) -> Result<Response, ControlError> {
    let caller_ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    let cid = CapsuleId::new(id);
    state
        .service
        .verify_capsule_namespace_consistent(&cid, &caller_ns)
        .await?;

    let mut cursor = q
        .after_seq
        .or_else(|| header_str(&headers, "Last-Event-ID").and_then(|s| s.parse::<u64>().ok()))
        .unwrap_or(0);

    if q.follow.unwrap_or(false) {
        let cap = q
            .queue_cap
            .unwrap_or(crate::ws_pty::DEFAULT_SSE_SUBSCRIBER_CAPACITY);
        let (mut feeder, stream) =
            crate::ws_pty::BoundedSseFeeder::channel(cap, state.service.metrics().clone());
        let svc = state.service.clone();
        tokio::spawn(async move {
            loop {
                if feeder.is_closed() {
                    break;
                }
                match svc.read_events(&cid, cursor).await {
                    Ok(events) => {
                        if events.is_empty() {
                            feeder.flush_pending_gap();
                            if let Ok(Some(rec)) = svc.engine().get_capsule(&cid)
                                && rec.lifecycle == CapsuleLifecycle::Released
                            {
                                break;
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                            continue;
                        }
                        for ev in events {
                            let kind = match &ev.payload {
                                KaryonEventPayload::EvictionGap { .. } => "evictionGap",
                                KaryonEventPayload::ForkCommitted { .. } => "forkCommitted",
                                KaryonEventPayload::ForkReady { .. } => "forkReady",
                                KaryonEventPayload::Agent(_) => "agent",
                            };
                            if ev.seq > cursor {
                                cursor = ev.seq;
                            }
                            let data =
                                serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_owned());
                            if !feeder.try_push_event(ev.seq, kind, data) {
                                return;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            feeder.finish().await;
        });
        return Ok(crate::ws_pty::into_keepalive_sse(stream).into_response());
    }

    let events = state.service.read_events(&cid, cursor).await?;
    let sse_items: Vec<Result<SseEvent, Infallible>> = events
        .into_iter()
        .map(|ev| {
            let kind = match &ev.payload {
                KaryonEventPayload::EvictionGap { .. } => "evictionGap",
                KaryonEventPayload::ForkCommitted { .. } => "forkCommitted",
                KaryonEventPayload::ForkReady { .. } => "forkReady",
                KaryonEventPayload::Agent(_) => "agent",
            };
            let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_owned());
            Ok(SseEvent::default()
                .id(ev.seq.to_string())
                .event(kind)
                .data(data))
        })
        .collect();

    Ok(Sse::new(futures::stream::iter(sse_items)).into_response())
}

async fn read_file(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Query(q): Query<FilePathQuery>,
) -> Result<Vec<u8>, ControlError> {
    let caller_ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    let cid = CapsuleId::new(id);
    state
        .service
        .verify_capsule_namespace_consistent(&cid, &caller_ns)
        .await?;
    state.service.read_file(&cid, q.path).await
}

async fn write_file(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Query(q): Query<FilePathQuery>,
    body: axum::body::Bytes,
) -> Result<StatusCode, ControlError> {
    let caller_ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    let cid = CapsuleId::new(id);
    state
        .service
        .verify_capsule_namespace_consistent(&cid, &caller_ns)
        .await?;
    state
        .service
        .write_file(&cid, q.path, body.to_vec())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn download_archive(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response, ControlError> {
    let caller_ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    let cid = CapsuleId::new(id);
    state
        .service
        .verify_capsule_namespace_consistent(&cid, &caller_ns)
        .await?;
    let traceparent = header_str(&headers, karyon_schema::TRACEPARENT_HEADER).map(str::to_owned);
    let stream = state
        .service
        .open_archive_export_stream(&cid, traceparent)
        .await?;
    Ok((
        [("content-type", "application/gzip")],
        Body::from_stream(stream),
    )
        .into_response())
}

async fn internal_download_archive(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response, ControlError> {
    let rec = state
        .service
        .capsule_for_operation_consistent(&CapsuleId::new(id))
        .await?;
    let traceparent = header_str(&headers, karyon_schema::TRACEPARENT_HEADER).map(str::to_owned);
    let stream = crate::ws_pty::open_local_export_archive_stream(
        &state.service,
        rec.capsule_id,
        rec.node_id,
        traceparent,
    )
    .await?;
    Ok((
        [("content-type", "application/gzip")],
        Body::from_stream(stream),
    )
        .into_response())
}

fn parse_pty_cmd(raw: Option<&str>) -> Vec<String> {
    let Some(s) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return vec!["/bin/sh".to_owned()];
    };
    if s.starts_with('[')
        && let Ok(arr) = serde_json::from_str::<Vec<String>>(s)
        && !arr.is_empty()
    {
        return arr;
    }
    vec!["/bin/sh".to_owned(), "-c".to_owned(), s.to_owned()]
}

fn peer_relay_token(state: &HttpAppState) -> Result<String, ControlError> {
    internal_peer_cas(state)?
        .peer_token()
        .filter(|token| !token.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| ControlError::Unauthorized("internal peer credential not configured".into()))
}

async fn pty_endpoint(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Query(q): Query<PtyQuery>,
    ws: Result<
        axum::extract::ws::WebSocketUpgrade,
        axum::extract::ws::rejection::WebSocketUpgradeRejection,
    >,
) -> Result<Response, ControlError> {
    let caller_ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    let rec = state
        .service
        .verify_capsule_namespace_consistent(&CapsuleId::new(id), &caller_ns)
        .await?;
    state.service.ensure_capsule_admission(&rec)?;
    let Ok(ws_upgrade) = ws else {
        return Ok(Json(serde_json::json!({
            "capsuleId": rec.capsule_id.0,
            "nodeId": rec.node_id.0,
            "epoch": rec.epoch.0,
            "ptyReady": true,
            "protocol": "ws-pty-v1",
            "execEndpoint": format!("/v1/capsules/{}/exec", rec.capsule_id.0),
        }))
        .into_response());
    };

    let traceparent = header_str(&headers, karyon_schema::TRACEPARENT_HEADER).map(str::to_owned);
    let cols = q.cols.unwrap_or(80).max(1);
    let rows = q.rows.unwrap_or(24).max(1);
    let pty_command = parse_pty_cmd(q.cmd.as_deref());
    let route =
        crate::ws_pty::resolve_data_stream_route_consistent(&state.service, &rec.node_id).await?;
    let metrics = state.service.metrics().clone();

    match route {
        crate::ws_pty::DataStreamRoute::Local => {
            let params = crate::ws_pty::DataStreamOpenParams {
                capsule_id: rec.capsule_id.clone(),
                node_id: rec.node_id.clone(),
                stream_kind: karyon_schema::DataStreamKind::Pty,
                target_port: None,
                pty_command,
                pty_cols: Some(cols),
                pty_rows: Some(rows),
                traceparent,
            };
            let stream =
                crate::ws_pty::open_local_node_data_stream(&state.service, &params).await?;
            Ok(ws_upgrade
                .on_upgrade(move |socket| {
                    crate::ws_pty::bridge_ws_to_data_stream(
                        socket,
                        stream,
                        metrics,
                        crate::metrics::StreamKind::Pty,
                    )
                })
                .into_response())
        }
        crate::ws_pty::DataStreamRoute::PeerServer { mesh_base_url } => {
            let mut qs = format!("cols={cols}&rows={rows}");
            if let Some(cmd) = &q.cmd {
                let encoded = serde_json::to_string(&parse_pty_cmd(Some(cmd))).unwrap_or_default();
                let mut serializer = reqwest::Url::parse("http://localhost/").ok();
                if let Some(ref mut u) = serializer {
                    u.query_pairs_mut()
                        .append_pair("cols", &cols.to_string())
                        .append_pair("rows", &rows.to_string())
                        .append_pair("cmd", &encoded);
                    if let Some(qstr) = u.query() {
                        qs = qstr.to_owned();
                    }
                }
            }
            let path = format!("/internal/v1/capsules/{}/pty?{qs}", rec.capsule_id.0);
            let cas = state.service.workload_cas()?;
            cas.validate_peer_url(&mesh_base_url)?;
            let token = peer_relay_token(&state)?;
            let connector = cas.peer_ws_connector();
            Ok(ws_upgrade
                .on_upgrade(move |socket| async move {
                    crate::ws_pty::relay_ws_to_peer_server(
                        socket,
                        &mesh_base_url,
                        &path,
                        Some(&token),
                        traceparent.as_deref(),
                        connector,
                        metrics,
                        crate::metrics::StreamKind::Pty,
                    )
                    .await;
                })
                .into_response())
        }
    }
}

async fn internal_pty_endpoint(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Query(q): Query<PtyQuery>,
    ws: axum::extract::ws::WebSocketUpgrade,
) -> Result<Response, ControlError> {
    let rec = state
        .service
        .capsule_for_operation_consistent(&CapsuleId::new(id))
        .await?;
    let traceparent = header_str(&headers, karyon_schema::TRACEPARENT_HEADER).map(str::to_owned);
    let params = crate::ws_pty::DataStreamOpenParams {
        capsule_id: rec.capsule_id.clone(),
        node_id: rec.node_id.clone(),
        stream_kind: karyon_schema::DataStreamKind::Pty,
        target_port: None,
        pty_command: parse_pty_cmd(q.cmd.as_deref()),
        pty_cols: Some(q.cols.unwrap_or(80).max(1)),
        pty_rows: Some(q.rows.unwrap_or(24).max(1)),
        traceparent,
    };
    let stream = crate::ws_pty::open_local_node_data_stream(&state.service, &params).await?;
    let metrics = state.service.metrics().clone();
    Ok(ws
        .on_upgrade(move |socket| {
            crate::ws_pty::bridge_ws_to_data_stream(
                socket,
                stream,
                metrics,
                crate::metrics::StreamKind::Pty,
            )
        })
        .into_response())
}

async fn port_forward_endpoint(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Query(q): Query<PortForwardQuery>,
    ws: Result<
        axum::extract::ws::WebSocketUpgrade,
        axum::extract::ws::rejection::WebSocketUpgradeRejection,
    >,
) -> Result<Response, ControlError> {
    let caller_ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    let rec = state
        .service
        .verify_capsule_namespace_consistent(&CapsuleId::new(id), &caller_ns)
        .await?;
    state.service.ensure_capsule_admission(&rec)?;
    let port = q.port.unwrap_or(8080);
    if port == 0 {
        return Err(ControlError::BadRequest("port must be >= 1".into()));
    }
    let Ok(ws_upgrade) = ws else {
        return Ok(Json(serde_json::json!({
            "capsuleId": rec.capsule_id.0,
            "nodeId": rec.node_id.0,
            "targetPort": port,
            "tunnelProtocol": "yamux-v1",
        }))
        .into_response());
    };

    let traceparent = header_str(&headers, karyon_schema::TRACEPARENT_HEADER).map(str::to_owned);
    let route =
        crate::ws_pty::resolve_data_stream_route_consistent(&state.service, &rec.node_id).await?;
    let metrics = state.service.metrics().clone();

    match route {
        crate::ws_pty::DataStreamRoute::Local => {
            let params = crate::ws_pty::DataStreamOpenParams {
                capsule_id: rec.capsule_id.clone(),
                node_id: rec.node_id.clone(),
                stream_kind: karyon_schema::DataStreamKind::PortForward,
                target_port: Some(port),
                pty_command: Vec::new(),
                pty_cols: None,
                pty_rows: None,
                traceparent,
            };
            let stream =
                crate::ws_pty::open_local_node_data_stream(&state.service, &params).await?;
            Ok(ws_upgrade
                .on_upgrade(move |socket| {
                    crate::ws_pty::bridge_ws_to_data_stream(
                        socket,
                        stream,
                        metrics,
                        crate::metrics::StreamKind::PortForward,
                    )
                })
                .into_response())
        }
        crate::ws_pty::DataStreamRoute::PeerServer { mesh_base_url } => {
            let path = format!(
                "/internal/v1/capsules/{}/port-forward?port={port}",
                rec.capsule_id.0
            );
            let cas = state.service.workload_cas()?;
            cas.validate_peer_url(&mesh_base_url)?;
            let token = peer_relay_token(&state)?;
            let connector = cas.peer_ws_connector();
            Ok(ws_upgrade
                .on_upgrade(move |socket| async move {
                    crate::ws_pty::relay_ws_to_peer_server(
                        socket,
                        &mesh_base_url,
                        &path,
                        Some(&token),
                        traceparent.as_deref(),
                        connector,
                        metrics,
                        crate::metrics::StreamKind::PortForward,
                    )
                    .await;
                })
                .into_response())
        }
    }
}

async fn internal_port_forward_endpoint(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Query(q): Query<PortForwardQuery>,
    ws: axum::extract::ws::WebSocketUpgrade,
) -> Result<Response, ControlError> {
    let rec = state
        .service
        .capsule_for_operation_consistent(&CapsuleId::new(id))
        .await?;
    let port = q.port.unwrap_or(8080);
    let traceparent = header_str(&headers, karyon_schema::TRACEPARENT_HEADER).map(str::to_owned);
    let params = crate::ws_pty::DataStreamOpenParams {
        capsule_id: rec.capsule_id.clone(),
        node_id: rec.node_id.clone(),
        stream_kind: karyon_schema::DataStreamKind::PortForward,
        target_port: Some(port),
        pty_command: Vec::new(),
        pty_cols: None,
        pty_rows: None,
        traceparent,
    };
    let stream = crate::ws_pty::open_local_node_data_stream(&state.service, &params).await?;
    let metrics = state.service.metrics().clone();
    Ok(ws
        .on_upgrade(move |socket| {
            crate::ws_pty::bridge_ws_to_data_stream(
                socket,
                stream,
                metrics,
                crate::metrics::StreamKind::PortForward,
            )
        })
        .into_response())
}

async fn release_capsule(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<ReleaseApiResponse>, ControlError> {
    let caller_ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    let resp = state
        .service
        .release_capsule(&CapsuleId::new(id), &caller_ns)
        .await?;
    Ok(Json(resp))
}

async fn issue_grant(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(grant): Json<CapabilityGrant>,
) -> Result<StatusCode, ControlError> {
    let caller_ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    if grant.capsule_id.0 != id {
        return Err(ControlError::BadRequest(format!(
            "grant capsuleId '{}' does not match path capsule '{id}'",
            grant.capsule_id.0
        )));
    }
    if grant.namespace != caller_ns {
        return Err(ControlError::Forbidden(format!(
            "grant namespace '{}' does not match caller namespace '{}'",
            grant.namespace.0, caller_ns.0
        )));
    }
    let cid = CapsuleId::new(id);
    state
        .service
        .verify_capsule_namespace_consistent(&cid, &caller_ns)
        .await?;
    state.service.issue_grant(grant).await?;
    Ok(StatusCode::CREATED)
}

async fn revoke_grant(
    State(state): State<HttpAppState>,
    AxumPath((id, grant_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<StatusCode, ControlError> {
    let caller_ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    state
        .service
        .revoke_grant(caller_ns, CapsuleId::new(id), grant_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn probe_governance(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(body): Json<GovProbeBody>,
) -> Result<Json<GovernanceProbeApiResponse>, ControlError> {
    let caller_ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    let cid = CapsuleId::new(id);
    state
        .service
        .verify_capsule_namespace_consistent(&cid, &caller_ns)
        .await?;
    let resp = state
        .service
        .probe_governance(&cid, body.presented_token, body.required_grant_capability)
        .await?;
    Ok(Json(resp))
}

async fn acquire_blackboard_lease(
    State(state): State<HttpAppState>,
    headers: HeaderMap,
    Json(body): Json<AcquireLeaseBody>,
) -> Result<Json<BlackboardLease>, ControlError> {
    let caller_ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    let lease = state.service.blackboard().acquire_lease(
        &caller_ns,
        &body.lease_key,
        &CapsuleId::new(body.holder_capsule_id),
        Epoch(body.holder_epoch),
        body.ttl_ms,
    )?;
    Ok(Json(lease))
}

async fn get_blackboard_entry(
    State(state): State<HttpAppState>,
    AxumPath(key): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<BlackboardEntry>, ControlError> {
    let caller_ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    let entry = state
        .service
        .blackboard()
        .get(&caller_ns, &key)?
        .ok_or_else(|| ControlError::NotFound(format!("blackboard key '{key}'")))?;
    Ok(Json(entry))
}

async fn put_blackboard_entry(
    State(state): State<HttpAppState>,
    AxumPath(key): AxumPath<String>,
    headers: HeaderMap,
    Json(body): Json<BlackboardPutBody>,
) -> Result<Json<BlackboardEntry>, ControlError> {
    let caller_ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    let req_lease = match (&body.lease_key, body.fencing_token) {
        (Some(lk), Some(tok)) => Some((lk.as_str(), tok)),
        _ => None,
    };
    let entry = state.service.blackboard().put(
        &caller_ns,
        &key,
        body.value,
        &CapsuleId::new(body.writer_capsule_id),
        Epoch(body.writer_epoch),
        req_lease,
    )?;
    Ok(Json(entry))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApprovalsQuery {
    job_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ParkApprovalBody {
    capsule_id: String,
    capability_id: String,
    scope: GrantScope,
    job_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApproveBody {
    #[serde(default)]
    scope_override: Option<GrantScope>,
    #[serde(default)]
    expires_at_ms: Option<i64>,
}

async fn create_budget_pool(
    State(state): State<HttpAppState>,
    headers: HeaderMap,
    trace: Option<axum::Extension<pool_trace::RequestTrace>>,
    Json(mut spec): Json<BudgetPoolSpec>,
) -> Result<Response, ControlError> {
    spec.namespace = resolve_caller_namespace_consistent(&state, &headers).await?;
    crate::store::validate_pool_spec(&spec)?;
    let id = spec.pool_id.clone();
    let command = ControlCommand::CreateBudgetPool { spec };
    submit_pool_write(&state, command, PoolReceipt::Single(id), trace.map(|t| t.0)).await
}

async fn create_budget_pools(
    State(state): State<HttpAppState>,
    headers: HeaderMap,
    Json(mut batch): Json<BudgetPoolBatchRequest>,
) -> Result<Response, ControlError> {
    let namespace = resolve_caller_namespace_consistent(&state, &headers).await?;
    crate::store::validate_pool_batch(&batch.pools)?;
    for spec in &mut batch.pools {
        spec.namespace.clone_from(&namespace);
    }
    let ids = batch.pools.iter().map(|spec| spec.pool_id.clone()).collect();
    let command = ControlCommand::CreateBudgetPools { pools: batch.pools };
    if serde_json::to_vec(&command)?.len() > 180 * 1024 {
        return Err(ControlError::BadRequest("pool batch exceeds 180 KiB".into()));
    }
    submit_pool_write(&state, command, PoolReceipt::Batch(ids), None).await
}

enum PoolReceipt {
    Single(BudgetPoolId),
    Batch(Vec<BudgetPoolId>),
}

async fn submit_pool_write(
    state: &HttpAppState,
    command: ControlCommand,
    receipt: PoolReceipt,
    trace: Option<pool_trace::RequestTrace>,
) -> Result<Response, ControlError> {
    let unknown = |status: StatusCode| {
        let mut body = match &receipt {
            PoolReceipt::Single(id) => serde_json::json!({
                "error": "Budget pool write outcome unknown. Query this poolId before retrying with identical parameters.",
                "poolId": id,
            }),
            PoolReceipt::Batch(ids) => serde_json::json!({
                "error": "Budget pool batch outcome unknown. Query each poolId before retrying with identical parameters.",
                "poolIds": ids,
            }),
        };
        body["code"] = serde_json::json!("write_outcome_unknown");
        body["safeToRetry"] = serde_json::json!(false);
        with_retry_after((status, Json(body)))
    };
    let proposal = async {
        if let ControlCommand::CreateBudgetPool { spec } = command {
            let pool = state
                .pool_writes
                .create(&state.service, spec, trace)
                .await?;
            return Ok(Json(pool).into_response());
        }
        match state.service.propose(command).await? {
            CommandOutput::BudgetPoolsCreated { pools } => {
                Ok(Json(BudgetPoolBatchResponse { pools }).into_response())
            }
            _ => Err(ControlError::InvalidState("unexpected budget pool response".into())),
        }
    };
    match tokio::time::timeout(Duration::from_secs(4), proposal).await {
        Err(_) | Ok(Err(ControlError::RpcTimeout(_))) => {
            Ok(unknown(StatusCode::GATEWAY_TIMEOUT))
        }
        Ok(Err(
            ControlError::Transport(_)
            | ControlError::NodeUnavailable(_)
            | ControlError::SimulatedAckDrop,
        )) => Ok(unknown(StatusCode::SERVICE_UNAVAILABLE)),
        Ok(Err(ControlError::IoMsg(_))) => Ok(unknown(StatusCode::INTERNAL_SERVER_ERROR)),
        Ok(result) => result,
    }
}

async fn get_budget_pool(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<BudgetPoolDetailView>, ControlError> {
    state.pool_reads.get(&state, headers, id).await.map(Json)
}

fn authorize_pool(caller: &CallerIdentity, pool: &BudgetPoolState) -> Result<(), ControlError> {
    if !caller.is_admin && caller.namespace != pool.namespace {
        return Err(ControlError::Forbidden(format!(
            "caller has no access to budget pool '{}'",
            pool.pool_id.0
        )));
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UnknownSpendReportBody {
    operation_id: karyon_schema::OperationId,
    capsule_id: CapsuleId,
    slice_id: Option<karyon_schema::BudgetSliceId>,
    node_id: Option<karyon_schema::NodeId>,
    reserved_micro_usd: u64,
    request_digest_hex: Option<String>,
    reason: String,
}

async fn report_unknown_budget_spend(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(body): Json<UnknownSpendReportBody>,
) -> Result<Json<BudgetUnknownSpendRecord>, ControlError> {
    let caller = caller_for_projection_read(&state, &headers).await?;
    let pool = state
        .service
        .engine()
        .get_budget_pool_state(&BudgetPoolId::new(&id))?
        .ok_or_else(|| ControlError::NotFound(format!("budget pool '{id}'")))?;
    authorize_pool(&caller, &pool)?;
    let req = karyon_schema::BudgetUnknownSpendReportRequest {
        namespace: pool.namespace,
        pool_id: pool.pool_id,
        operation_id: body.operation_id,
        capsule_id: body.capsule_id,
        slice_id: body.slice_id,
        node_id: body.node_id,
        reserved_micro_usd: body.reserved_micro_usd,
        request_digest_hex: body.request_digest_hex,
        reason: body.reason,
    };
    let out = state
        .service
        .propose(ControlCommand::ReportUnknownBudgetSpend { req: Box::new(req) })
        .await?;
    let CommandOutput::UnknownBudgetSpendReported { record, .. } = out else {
        return Err(ControlError::InvalidState(
            "unexpected outcome for unknown spend report".into(),
        ));
    };
    Ok(Json(*record))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UnknownSpendReconcileBody {
    actual_micro_usd: u64,
    external_bill_ref: Option<String>,
}

async fn reconcile_unknown_budget_spend(
    State(state): State<HttpAppState>,
    AxumPath((id, operation_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<UnknownSpendReconcileBody>,
) -> Result<Json<serde_json::Value>, ControlError> {
    let caller = caller_for_projection_read(&state, &headers).await?;
    if !caller.is_admin {
        return Err(ControlError::Forbidden(
            "admin required for unknown spend reconciliation".into(),
        ));
    }
    let pool_id = BudgetPoolId::new(id);
    let engine = state.service.engine();
    let pool = engine
        .get_budget_pool_state(&pool_id)?
        .ok_or_else(|| ControlError::NotFound(format!("budget pool '{}'", pool_id.0)))?;
    let req = ReconcileUnknownBudgetSpendRequest {
        namespace: pool.namespace,
        pool_id: pool_id.clone(),
        operation_id: karyon_schema::OperationId::new(operation_id),
        actual_micro_usd: body.actual_micro_usd,
        external_bill_ref: body.external_bill_ref,
        actor: "admin".into(),
    };
    let out = state
        .service
        .propose(ControlCommand::ReconcileUnknownBudgetSpend { req: Box::new(req) })
        .await?;
    let CommandOutput::UnknownBudgetSpendReconciled {
        record, is_replay, ..
    } = out
    else {
        return Err(ControlError::InvalidState(
            "unexpected outcome for unknown spend reconciliation".into(),
        ));
    };
    let detail = engine
        .get_budget_pool_detail(&pool_id)?
        .ok_or_else(|| ControlError::NotFound(format!("budget pool '{}'", pool_id.0)))?;
    Ok(Json(
        serde_json::json!({ "record": record, "pool": detail, "isReplay": is_replay }),
    ))
}

async fn submit_job(
    State(state): State<HttpAppState>,
    headers: HeaderMap,
    Json(mut req): Json<crate::job_store::JobSubmission>,
) -> Result<Json<JobRunRecord>, ControlError> {
    let caller = resolve_caller_identity_consistent(&state, &headers).await?;
    if let Some(template) = req.template.as_mut() {
        state
            .service
            .authorize_and_resolve_mounts(template, &caller.namespace, caller.is_admin)?;
    }
    let idem_key = header_str(&headers, "Idempotency-Key").map(str::to_owned);
    Ok(Json(
        state
            .service
            .submit_job(caller.namespace, idem_key, req)
            .await?,
    ))
}

async fn list_jobs(
    State(state): State<HttpAppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<JobRunRecord>>, ControlError> {
    let caller_ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    Ok(Json(state.service.workloads().list_jobs(&caller_ns)?))
}

async fn get_job(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<JobRunRecord>, ControlError> {
    let caller_ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    Ok(Json(state.service.workloads().get_job(&id, &caller_ns)?))
}

async fn get_job_archive(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response, ControlError> {
    let caller_ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    let archive = state.service.workloads().get_job_archive(&id, &caller_ns)?;
    let digest = state
        .service
        .workloads()
        .get_job(&id, &caller_ns)?
        .execution
        .snapshot_sha256;
    let snapshot = if let Some(digest) = digest {
        let (file, _) = state.service.open_workload_blob(&digest).await?;
        Some(file.into_std().await)
    } else {
        None
    };
    let (file, len) = tokio::task::spawn_blocking(move || job_archive_json_file(archive, snapshot))
        .await
        .map_err(|e| ControlError::IoMsg(e.to_string()))??;
    stream_file_response(
        tokio::fs::File::from_std(file),
        len,
        "application/json",
        &[],
    )
}

async fn job_snapshot(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response, ControlError> {
    let caller = resolve_caller_namespace_consistent(&state, &headers).await?;
    if let Some(raft) = state.service.raft() {
        raft.sync_linearizable_read().await?;
    }
    let job = state.service.workloads().get_job(&id, &caller)?;
    let digest = job
        .execution
        .snapshot_sha256
        .ok_or_else(|| ControlError::NotFound("no winner Snapshot".into()))?;
    let (file, len) = state.service.open_workload_blob(&digest).await?;
    stream_file_response(
        file,
        len,
        "application/gzip",
        &[("x-karyon-sha256", &digest)],
    )
}

fn job_archive_json_file(
    archive: JobArchiveResponse,
    snapshot: Option<std::fs::File>,
) -> Result<(std::fs::File, u64), ControlError> {
    use std::io::{BufReader, BufWriter, Seek, Write};

    let mut response = tempfile::NamedTempFile::new()?.into_file();
    let mut json = BufWriter::new(&mut response);
    if let Some(snapshot) = snapshot {
        let JobArchiveResponse {
            job_id,
            winning_candidate_index,
            workspace_digest,
            diff,
            files,
        } = archive;
        drop(files);
        json.write_all(br#"{"jobId":"#)?;
        serde_json::to_writer(&mut json, &job_id)?;
        json.write_all(br#","winningCandidateIndex":"#)?;
        serde_json::to_writer(&mut json, &winning_candidate_index)?;
        json.write_all(br#","workspaceDigest":"#)?;
        serde_json::to_writer(&mut json, &workspace_digest)?;
        json.write_all(br#","diff":"#)?;
        serde_json::to_writer(&mut json, &diff)?;
        json.write_all(br#","files":{"#)?;
        let reader = BufReader::with_capacity(crate::cas_store::CAS_STREAM_CHUNK_BYTES, snapshot);
        snapshot_text_files_reader(reader, &mut json)?;
        json.write_all(b"}}")?;
    } else {
        serde_json::to_writer(&mut json, &archive)?;
    }
    json.flush()?;
    drop(json);
    let len = response.stream_position()?;
    response.rewind()?;
    Ok((response, len))
}

fn snapshot_text_files_reader(
    reader: impl std::io::Read,
    json: &mut impl std::io::Write,
) -> Result<(), ControlError> {
    use std::io::{Read, Seek, SeekFrom};

    // Keep the offsets on disk too. A tar can contain many empty named files.
    let index_path = tempfile::NamedTempFile::new()?.into_temp_path();
    let mut db = rusqlite::Connection::open(&index_path)?;
    let tx = db.transaction()?;
    tx.execute_batch(
        "CREATE TABLE entries(path TEXT PRIMARY KEY, start INTEGER, len INTEGER) WITHOUT ROWID",
    )?;
    let mut insert = tx.prepare("INSERT OR REPLACE INTO entries VALUES (?1, ?2, ?3)")?;
    let mut values = tempfile::NamedTempFile::new()?.into_file();
    let mut buffer = vec![0; crate::cas_store::CAS_STREAM_CHUNK_BYTES];
    let mut remaining = MAX_SNAPSHOT_UPLOAD_BYTES as u64;
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(reader));
    for entry in tar.entries()? {
        let entry = entry?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry
            .path()?
            .to_string_lossy()
            .trim_start_matches("./")
            .to_owned();
        let size = entry.size();
        remaining = remaining.checked_sub(size).ok_or_else(|| {
            ControlError::BadRequest("expanded Snapshot exceeds JSON response limit".into())
        })?;
        let start = values.stream_position()?;
        let mut input = entry.take(size);
        if spool_json_string_contents(&mut input, &mut values, &mut buffer)? {
            let len = values.stream_position()? - start;
            insert.execute(rusqlite::params![path, start, len])?;
        } else {
            values.set_len(start)?;
            values.seek(SeekFrom::Start(start))?;
        }
        if input.limit() != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated snapshot file",
            )
            .into());
        }
    }
    drop(insert);
    tx.commit()?;

    let mut paths = db.prepare("SELECT path, start, len FROM entries")?;
    let mut rows = paths.query([])?;
    let mut first = true;
    while let Some(row) = rows.next()? {
        if !first {
            json.write_all(b",")?;
        }
        first = false;
        serde_json::to_writer(&mut *json, &row.get::<_, String>(0)?)?;
        json.write_all(b":\"")?;
        values.seek(SeekFrom::Start(row.get(1)?))?;
        let len: u64 = row.get(2)?;
        if std::io::copy(&mut (&mut values).take(len), json)? != len {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated JSON spool",
            )
            .into());
        }
        json.write_all(b"\"")?;
    }
    Ok(())
}

/// Escapes one file a chunk at a time, carrying incomplete UTF-8 across reads.
/// Invalid UTF-8 leaves the previous valid value for a duplicate path intact.
fn spool_json_string_contents(
    input: &mut impl std::io::Read,
    output: &mut impl std::io::Write,
    buffer: &mut [u8],
) -> Result<bool, ControlError> {
    let mut carry = 0;
    loop {
        let read = input.read(&mut buffer[carry..])?;
        if read == 0 {
            return Ok(carry == 0);
        }
        let end = carry + read;
        let text = match std::str::from_utf8(&buffer[..end]) {
            Ok(text) => text,
            Err(err) if err.error_len().is_none() => {
                std::str::from_utf8(&buffer[..err.valid_up_to()])
                    .map_err(|e| ControlError::InvalidState(e.to_string()))?
            }
            Err(_) => {
                std::io::copy(input, &mut std::io::sink())?;
                return Ok(false);
            }
        };
        let valid = text.len();
        let escaped = serde_json::to_string(text)?;
        output.write_all(&escaped.as_bytes()[1..escaped.len() - 1])?;
        buffer.copy_within(valid..end, 0);
        carry = end - valid;
    }
}

async fn stream_job_events_sse(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Query(q): Query<EventsQuery>,
) -> Result<Response, ControlError> {
    let caller_ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    let _ = state.service.workloads().get_job(&id, &caller_ns)?;
    let mut cursor = q
        .after_seq
        .or_else(|| header_str(&headers, "Last-Event-ID").and_then(|s| s.parse::<u64>().ok()))
        .unwrap_or(0);

    if q.follow.unwrap_or(false) {
        let cap = q
            .queue_cap
            .unwrap_or(crate::ws_pty::DEFAULT_SSE_SUBSCRIBER_CAPACITY);
        let (mut feeder, stream) =
            crate::ws_pty::BoundedSseFeeder::channel(cap, state.service.metrics().clone());
        let svc = state.service.clone();
        tokio::spawn(async move {
            loop {
                if feeder.is_closed() {
                    break;
                }
                let Ok(evs) = svc.workloads().read_job_events(&id, cursor) else {
                    break;
                };
                if evs.is_empty() {
                    feeder.flush_pending_gap();
                    if let Ok(job) = svc.workloads().get_job(&id, &caller_ns)
                        && matches!(
                            job.status,
                            crate::JobRunStatus::Completed | crate::JobRunStatus::Failed
                        )
                    {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                }
                for ev in evs {
                    if ev.seq > cursor {
                        cursor = ev.seq;
                    }
                    let kind = ev.kind.clone();
                    let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_owned());
                    if !feeder.try_push_event(ev.seq, kind, data) {
                        return;
                    }
                }
            }
            feeder.finish().await;
        });
        return Ok(crate::ws_pty::into_keepalive_sse(stream).into_response());
    }

    let evs = state.service.workloads().read_job_events(&id, cursor)?;
    let items: Vec<Result<SseEvent, Infallible>> = evs
        .into_iter()
        .map(|ev| {
            let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_owned());
            Ok(SseEvent::default()
                .id(ev.seq.to_string())
                .event(ev.kind)
                .data(data))
        })
        .collect();
    Ok(Sse::new(futures::stream::iter(items)).into_response())
}

async fn stream_approval_events_sse(
    State(state): State<HttpAppState>,
    headers: HeaderMap,
    Query(q): Query<EventsQuery>,
) -> Result<Response, ControlError> {
    let mut cursor = q
        .after_seq
        .or_else(|| header_str(&headers, "Last-Event-ID").and_then(|s| s.parse().ok()))
        .unwrap_or(0);
    if !q.follow.unwrap_or(false) {
        // A finite replay must include the committed prefix even on a lagging follower.
        let ns = caller_for_projection_read(&state, &headers)
            .await?
            .namespace;
        let events = state
            .service
            .workloads()
            .read_approval_events(&ns, cursor)?;
        let items = events.into_iter().map(|event| {
            let data = serde_json::to_string(&event).unwrap_or_else(|_| "{}".into());
            Ok::<_, Infallible>(
                SseEvent::default()
                    .id(event.seq.to_string())
                    .event(event.kind)
                    .data(data),
            )
        });
        return Ok(Sse::new(futures::stream::iter(items)).into_response());
    }

    let ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    let cap = q
        .queue_cap
        .unwrap_or(crate::ws_pty::DEFAULT_SSE_SUBSCRIBER_CAPACITY)
        .clamp(1, 1024);
    let (mut feeder, stream) =
        crate::ws_pty::BoundedSseFeeder::channel(cap, state.service.metrics().clone());
    tokio::spawn(async move {
        // Catch up and tail the same local Raft projection. Never reset the cursor
        // on an empty read during an election, or when this replica trails it.
        while !feeder.is_closed() {
            let Ok(events) = state
                .service
                .engine()
                .read_approval_events_page(&ns, cursor, cap as i64)
            else {
                break;
            };
            feeder.flush_pending_gap();
            for event in events {
                let Ok(data) = serde_json::to_string(&event) else {
                    return;
                };
                if !feeder.try_push_event(event.seq, event.kind, data) {
                    return;
                }
                cursor = event.seq;
            }
            // Limit replay bursts to one queue at a time, including on reconnect.
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        feeder.finish().await;
    });
    Ok(crate::ws_pty::into_keepalive_sse(stream))
}

async fn list_approvals(
    State(state): State<HttpAppState>,
    headers: HeaderMap,
    Query(q): Query<ApprovalsQuery>,
) -> Result<Json<Vec<ParkedJobApproval>>, ControlError> {
    let caller_ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    Ok(Json(
        state
            .service
            .workloads()
            .list_approvals(&caller_ns, q.job_id.as_deref())?,
    ))
}

async fn park_approval(
    State(state): State<HttpAppState>,
    headers: HeaderMap,
    Json(body): Json<ParkApprovalBody>,
) -> Result<(StatusCode, Json<karyon_schema::ApprovalRequest>), ControlError> {
    let caller_ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    let req = state
        .service
        .park_approval(
            CapsuleId::new(body.capsule_id),
            caller_ns,
            body.capability_id,
            body.scope,
            body.job_id,
        )
        .await?;
    Ok((StatusCode::ACCEPTED, Json(req)))
}

async fn approve_parked_request(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    body: Option<Json<ApproveBody>>,
) -> Result<Json<serde_json::Value>, ControlError> {
    let caller_ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    let (scope_override, expires_at_ms) = body
        .map(|Json(b)| (b.scope_override, b.expires_at_ms))
        .unwrap_or((None, None));
    let (approved, grant) = state
        .service
        .approve_approval(id, caller_ns, scope_override, expires_at_ms)
        .await?;
    Ok(Json(serde_json::json!({
        "approval": approved.request,
        "grant": grant,
    })))
}

async fn deny_parked_request(
    State(state): State<HttpAppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<karyon_schema::ApprovalRequest>, ControlError> {
    let caller_ns = resolve_caller_namespace_consistent(&state, &headers).await?;
    let denied = state.service.deny_approval(id, caller_ns).await?;
    Ok(Json(denied.request))
}

struct TlsAxumListener {
    rx: tokio::sync::mpsc::Receiver<(
        tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
        std::net::SocketAddr,
    )>,
    local_addr: std::net::SocketAddr,
}

impl axum::serve::Listener for TlsAxumListener {
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(pair) => pair,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(self.local_addr)
    }
}

/// Serves an Axum `Router` over TLS (`https://`) using non-blocking concurrent handshakes (`K11`).
pub async fn serve_router_with_tls(
    listener: tokio::net::TcpListener,
    router: Router,
    tls_config: Arc<rustls::ServerConfig>,
) -> std::io::Result<()> {
    serve_router_with_tls_graceful(listener, router, tls_config, std::future::pending()).await
}

pub async fn serve_router_with_tls_graceful<F>(
    listener: tokio::net::TcpListener,
    router: Router,
    tls_config: Arc<rustls::ServerConfig>,
    shutdown: F,
) -> std::io::Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let local_addr = listener.local_addr()?;
    let acceptor = tokio_rustls::TlsAcceptor::from(tls_config);
    let (tx, rx) = tokio::sync::mpsc::channel(128);
    let (stop_tx, mut stop_rx_accept) = tokio::sync::watch::channel(false);
    let mut stop_rx_serve = stop_tx.subscribe();
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(async move {
        shutdown.await;
        let _ = stop_tx.send(true);
    });
    tasks.spawn(async move {
        let mut handshakes = tokio::task::JoinSet::new();
        loop {
            let accepted = tokio::select! {
                biased;
                _ = stop_rx_accept.changed() => break,
                _ = handshakes.join_next(), if !handshakes.is_empty() => continue,
                accepted = listener.accept() => accepted,
            };
            let (tcp, addr) = match accepted {
                Ok(pair) => pair,
                Err(error) => {
                    tracing::warn!(%error, "TLS accept failed; retrying");
                    tokio::select! {
                        _ = stop_rx_accept.changed() => break,
                        _ = tokio::time::sleep(Duration::from_millis(100)) => continue,
                    }
                }
            };
            let _ = tcp.set_nodelay(true);
            let acc = acceptor.clone();
            let tx_c = tx.clone();
            handshakes.spawn(async move {
                if let Ok(Ok(tls)) =
                    tokio::time::timeout(std::time::Duration::from_secs(10), acc.accept(tcp)).await
                {
                    let _ = tx_c.send((tls, addr)).await;
                }
            });
        }
    });
    let result = axum::serve(TlsAxumListener { rx, local_addr }, router)
        .with_graceful_shutdown(async move {
            let _ = stop_rx_serve.changed().await;
        })
        .await;
    tasks.shutdown().await;
    result
}

#[cfg(test)]
#[test]
fn turn_request_accepts_optional_timeout() {
    let parse = |json| serde_json::from_str::<TurnRequestBody>(json).unwrap().timeout_ms;
    assert_eq!(parse(r#"{"prompt":"test"}"#), None);
    assert_eq!(parse(r#"{"prompt":"test","timeoutMs":45000}"#), Some(45_000));
    assert_eq!(parse(r#"{"prompt":"test","timeout_ms":45000}"#), Some(45_000));
}

#[cfg(test)]
mod archive_json_tests {
    use super::*;
    use std::io::Seek;

    #[test]
    fn archive_json_preserves_escaped_text_and_last_valid_duplicate() {
        let mut expected = JobArchiveResponse {
            job_id: "job-\"archive".into(),
            winning_candidate_index: 1,
            workspace_digest: "workspace".into(),
            diff: crate::reconciler::WorkspaceDiff {
                entries: Vec::new(),
                diff_digest: "diff".into(),
            },
            files: HashMap::from([("legacy".into(), "stored inline".into())]),
        };
        let (legacy, len) = job_archive_json_file(expected.clone(), None).unwrap();
        assert_eq!(len, legacy.metadata().unwrap().len());
        assert_eq!(
            serde_json::from_reader::<_, JobArchiveResponse>(legacy).unwrap(),
            expected
        );

        let text = "x".repeat(crate::cas_store::CAS_STREAM_CHUNK_BYTES - 1) + "\u{1f980}\"\\\n\0";
        let file = tempfile::NamedTempFile::new().unwrap().into_file();
        let gzip = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
        let mut tar = tar::Builder::new(gzip);
        for (path, bytes) in [
            ("name", b"old".as_slice()),
            ("name", text.as_bytes()),
            ("name", &[0xff]),
            ("partial", &[0xe2, 0x82]),
            ("empty", b""),
        ] {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(bytes.len() as u64);
            hdr.set_cksum();
            tar.append_data(&mut hdr, path, bytes).unwrap();
        }
        let mut snapshot = tar.into_inner().unwrap().finish().unwrap();
        snapshot.rewind().unwrap();
        let (body, len) = job_archive_json_file(expected.clone(), Some(snapshot)).unwrap();
        expected.files = HashMap::from([("name".into(), text), ("empty".into(), String::new())]);
        assert_eq!(len, body.metadata().unwrap().len());
        assert_eq!(
            serde_json::from_reader::<_, JobArchiveResponse>(body).unwrap(),
            expected
        );
    }
}

#[cfg(test)]
mod readiness_tests {
    use super::*;
    use futures::FutureExt;
    use std::sync::atomic::AtomicUsize;

    #[tokio::test]
    async fn concurrent_probes_share_one_quorum_check_and_refresh_after_expiry() {
        let coalescer = ReadyzCoalescer::default();
        let calls = AtomicUsize::new(0);
        let check = || async {
            calls.fetch_add(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
            not_ready("no_raft_leader_or_quorum")
        };
        let probes = (0..100).map(|_| coalescer.probe(check()));
        let results = futures::future::join_all(probes).await;
        assert!(
            results
                .iter()
                .all(|r| r.0 == StatusCode::SERVICE_UNAVAILABLE)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Even an occupied refresh lock must not delay a fresh cache hit.
        let guard = coalescer.in_flight.lock().await;
        assert!(coalescer.probe(check()).now_or_never().is_some());
        drop(guard);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        coalescer.cached.lock().unwrap().as_mut().unwrap().0 -= Duration::from_millis(100);
        let _ = coalescer.probe(check()).await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn standalone_router_reports_drain_and_keeps_liveness_public() {
        let dir = tempfile::tempdir().unwrap();
        let engine = crate::StateEngine::open(
            &dir.path().join("control.sqlite"),
            Arc::new(karyon_schema::SystemClock),
        )
        .unwrap();
        let service = ControlService::new(
            Arc::new(engine),
            karyon_broker::CapsuleTokenSigner::generate(),
        );
        let drain = Arc::new(AtomicBool::new(false));
        let router = build_http_router_with_auth_and_shutdown(
            service,
            HttpAuthConfig::with_admin_token("test-admin"),
            drain.clone(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let http = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let probe = |path: &str| {
            let request = client.get(format!("{base}{path}"));
            async move {
                let res = request.send().await.unwrap();
                (res.status(), res.json::<serde_json::Value>().await.unwrap())
            }
        };
        assert_eq!(
            probe("/readyz").await,
            (
                StatusCode::OK,
                serde_json::json!({"ready":true,"role":"server","mode":"standalone"})
            )
        );
        drain.store(true, Ordering::SeqCst);
        assert_eq!(
            probe("/readyz").await,
            (
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({"ready":false,"role":"server","reason":"shutting_down"})
            )
        );
        assert_eq!(
            probe("/livez").await,
            (
                StatusCode::OK,
                serde_json::json!({"status":"alive","role":"server"})
            )
        );
        let health = client
            .get(format!("{base}/v1/health"))
            .send()
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        assert_eq!(health.text().await.unwrap(), "ok");
        http.abort();
        let _ = http.await;
    }
}
