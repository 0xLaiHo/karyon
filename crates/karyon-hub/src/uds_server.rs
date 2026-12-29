use crate::git_proxy::{GitSmartHttpGuard, now_ms};
use crate::grants::GrantManager;
use crate::mcp_bridge::{
    ActivateCapabilityRequest, CapabilityLayerMounter, McpCapsuleContext, McpJsonRpcRequest,
    activate_capability_with_sink, dispatch_mcp,
};
use crate::{BoundHubOrigin, HubError, HubGrantProbeResponse};
use karyon_schema::{CapsuleId, OperationId};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;

/// Per-Capsule & global UDS server resource limits preventing local guest DoS (`K17`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HubServerLimits {
    pub max_conns_per_capsule: usize,
    pub max_conns_total: usize,
    pub max_line_bytes: usize,
    pub max_headers: usize,
    pub max_body_bytes: usize,
    pub header_read_timeout: Duration,
    pub body_read_timeout: Duration,
}

impl Default for HubServerLimits {
    fn default() -> Self {
        Self {
            max_conns_per_capsule: 32,
            max_conns_total: 256,
            max_line_bytes: 64 * 1024,
            max_headers: 64,
            max_body_bytes: 16 * 1024 * 1024,
            header_read_timeout: Duration::from_secs(5),
            body_read_timeout: Duration::from_secs(30),
        }
    }
}

#[derive(Clone, Debug)]
pub struct LocalHttpRequest {
    pub method: String,
    pub path: String,
    pub query: HashMap<String, String>,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct LocalHttpResponse {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
}

impl LocalHttpResponse {
    pub fn json(status: u16, value: &serde_json::Value) -> Self {
        Self {
            status,
            content_type: "application/json".to_owned(),
            body: serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec()),
        }
    }

    pub fn to_http1_bytes(&self) -> Vec<u8> {
        let reason = match self.status {
            200 => "OK",
            202 => "Accepted",
            400 => "Bad Request",
            403 => "Forbidden",
            404 => "Not Found",
            408 => "Request Timeout",
            409 => "Conflict",
            413 => "Payload Too Large",
            431 => "Request Header Fields Too Large",
            500 => "Internal Server Error",
            502 => "Bad Gateway",
            503 => "Service Unavailable",
            _ => "Status",
        };
        let header = format!(
            "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.status,
            self.content_type,
            self.body.len()
        );
        let mut out = Vec::with_capacity(header.len() + self.body.len());
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(&self.body);
        out
    }
}

/// Dispatches an HTTP/1.1 local request arriving over a Capsule's dedicated `hub.sock` UDS
/// endpoint (ADR-0003). Supports:
/// - `GET /v1/capabilities`
/// - `POST /v1/plugins/activate`
/// - `POST /v1/mcp`
/// - `GET /v1/git/{repo}/info/refs?service=git-receive-pack`
/// - `POST /v1/git/{repo}/git-receive-pack`
pub async fn dispatch_local_http(
    bound_id: &CapsuleId,
    origins: &RwLock<HashMap<CapsuleId, BoundHubOrigin>>,
    grants: &Arc<GrantManager>,
    mounter: &Arc<dyn CapabilityLayerMounter>,
    git_guard: Option<&Arc<GitSmartHttpGuard>>,
    req: LocalHttpRequest,
) -> LocalHttpResponse {
    let origin = match origins.read().await.get(bound_id).cloned() {
        Some(o) => o,
        None => {
            return LocalHttpResponse::json(
                404,
                &serde_json::json!({ "error": "hub origin not bound" }),
            );
        }
    };
    if !origin.allows_admission() {
        return LocalHttpResponse::json(
            503,
            &serde_json::json!({ "error": "hub admission closed" }),
        );
    }

    let now = now_ms();
    let ctx = McpCapsuleContext {
        capsule_id: &origin.capsule_id,
        namespace: &origin.namespace,
        epoch: origin.epoch,
        policy: &origin.policy,
        grants,
        mounter,
        now_ms: now,
    };

    if req.method == "GET" && req.path == "/v1/capabilities" {
        let active = grants.list_active_for_capsule(&origin.capsule_id, now);
        return LocalHttpResponse::json(
            200,
            &serde_json::json!({
                "capsuleId": origin.capsule_id.0,
                "namespace": origin.namespace.0,
                "epoch": origin.epoch.0,
                "policy": origin.policy,
                "activeGrants": active
            }),
        );
    }

    if req.method == "POST" && req.path == "/v1/plugins/activate" {
        let parsed: ActivateCapabilityRequest = match serde_json::from_slice(&req.body) {
            Ok(p) => p,
            Err(e) => {
                return LocalHttpResponse::json(
                    400,
                    &serde_json::json!({ "error": format!("invalid json: {e}") }),
                );
            }
        };
        let sink = origin.upstream_mcp.approval_sink();
        let (status, resp) = activate_capability_with_sink(&ctx, &parsed, sink.as_deref());
        return LocalHttpResponse::json(
            status,
            &serde_json::to_value(resp).unwrap_or(serde_json::Value::Null),
        );
    }

    if req.method == "POST" && req.path == "/v1/mcp" {
        let rpc_req: McpJsonRpcRequest = match serde_json::from_slice(&req.body) {
            Ok(p) => p,
            Err(e) => {
                return LocalHttpResponse::json(
                    400,
                    &serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": null,
                        "error": { "code": -32700, "message": format!("parse error: {e}") }
                    }),
                );
            }
        };
        let (status, rpc_resp) = dispatch_mcp(&ctx, &origin.upstream_mcp, origins, rpc_req).await;
        return LocalHttpResponse::json(status, &rpc_resp);
    }

    if req.path.starts_with("/v1/git/") {
        let Some(guard) = git_guard.cloned() else {
            return LocalHttpResponse::json(
                503,
                &serde_json::json!({ "error": "git smart-http guard not configured on hub" }),
            );
        };
        // Git subprocesses, SQLite and upstream HTTPS all use the synchronous guard.
        let grants = Arc::clone(grants);
        return tokio::task::spawn_blocking(move || {
            dispatch_git_http(&origin, &grants, &guard, &req)
        })
        .await
        .unwrap_or_else(|_| {
            LocalHttpResponse::json(500, &serde_json::json!({ "error": "Git dispatch failed" }))
        });
    }
    unknown_endpoint(&req)
}

fn dispatch_git_http(
    origin: &BoundHubOrigin,
    grants: &GrantManager,
    guard: &GitSmartHttpGuard,
    req: &LocalHttpRequest,
) -> LocalHttpResponse {
    // The node may have closed admission while this request was queued.
    if !origin.allows_admission() {
        return LocalHttpResponse::json(
            503,
            &serde_json::json!({ "error": "hub admission closed" }),
        );
    }
    let now = now_ms();
    if let Some(rest) = req.path.strip_prefix("/v1/git/") {
        if req.method == "GET"
            && let Some(repo) = rest.strip_suffix("/info/refs")
        {
            // O2: Require an active scoped Git CapabilityGrant for this repo before advertising refs!
            if !grants.has_active_git_repo_grant(
                &origin.capsule_id,
                &origin.namespace,
                origin.epoch,
                repo,
                now,
            ) {
                return LocalHttpResponse::json(
                    403,
                    &serde_json::json!({
                        "error": format!("capsule lacks an active Git CapabilityGrant for repo '{repo}' (O2)")
                    }),
                );
            }
            return match guard.advertise_receive_pack_refs_for_namespace(&origin.namespace, repo) {
                Ok(bytes) => LocalHttpResponse {
                    status: 200,
                    content_type: "application/x-git-receive-pack-advertisement".to_owned(),
                    body: bytes,
                },
                Err(HubError::NotFound(m)) => {
                    LocalHttpResponse::json(404, &serde_json::json!({ "error": m }))
                }
                Err(e) => {
                    LocalHttpResponse::json(500, &serde_json::json!({ "error": e.to_string() }))
                }
            };
        }
        if req.method == "POST"
            && let Some(repo) = rest.strip_suffix("/git-receive-pack")
        {
            let op_id = req
                .headers
                .get("x-karyon-operation-id")
                .cloned()
                .filter(|s| !s.is_empty())
                .map(OperationId::new)
                .unwrap_or_else(|| {
                    OperationId::new(format!("git_{}", uuid::Uuid::new_v4().simple()))
                });
            return match guard.handle_receive_pack(
                &origin.capsule_id,
                &origin.namespace,
                origin.epoch,
                repo,
                &op_id,
                &req.body,
                now,
            ) {
                Ok(res) => LocalHttpResponse {
                    status: 200,
                    content_type: "application/x-git-receive-pack-result".to_owned(),
                    body: res.raw_reply_pkt,
                },
                Err(HubError::Forbidden(m)) => {
                    LocalHttpResponse::json(403, &serde_json::json!({ "error": m }))
                }
                Err(HubError::RetryPausedUnknown {
                    repo,
                    full_ref,
                    operation_id,
                    detail,
                }) => LocalHttpResponse::json(
                    409,
                    &serde_json::json!({
                        "error": "retry_paused_unknown",
                        "repo": repo,
                        "ref": full_ref,
                        "blockingOperationId": operation_id,
                        "detail": detail,
                    }),
                ),
                Err(HubError::RemoteOutcomeUnknown {
                    operation_id,
                    detail,
                }) => LocalHttpResponse::json(
                    502,
                    &serde_json::json!({
                        "error": "remote_outcome_unknown",
                        "operationId": operation_id,
                        "detail": detail,
                    }),
                ),
                Err(e) => {
                    LocalHttpResponse::json(400, &serde_json::json!({ "error": e.to_string() }))
                }
            };
        }
    }

    unknown_endpoint(req)
}

fn unknown_endpoint(req: &LocalHttpRequest) -> LocalHttpResponse {
    LocalHttpResponse::json(
        404,
        &serde_json::json!({ "error": format!("unknown hub endpoint {} {}", req.method, req.path) }),
    )
}

#[cfg(unix)]
enum BoundedLineOutcome {
    Eof,
    Line(String),
    TooLong,
}

/// Reads a single `\n`-terminated line up to `max_bytes` without ever allocating more than
/// `max_bytes` even if the peer streams gigabytes without a newline (`K17`).
#[cfg(unix)]
async fn read_line_bounded<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<BoundedLineOutcome> {
    use tokio::io::AsyncBufReadExt;
    let mut out = Vec::with_capacity(max_bytes.min(1024));
    loop {
        let avail = reader.fill_buf().await?;
        if avail.is_empty() {
            if out.is_empty() {
                return Ok(BoundedLineOutcome::Eof);
            }
            return Ok(BoundedLineOutcome::Line(
                String::from_utf8_lossy(&out).into_owned(),
            ));
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if out.len().saturating_add(take) > max_bytes {
                reader.consume(take);
                return Ok(BoundedLineOutcome::TooLong);
            }
            out.extend_from_slice(&avail[..take]);
            reader.consume(take);
            return Ok(BoundedLineOutcome::Line(
                String::from_utf8_lossy(&out).into_owned(),
            ));
        }
        let chunk_len = avail.len();
        if out.len().saturating_add(chunk_len) > max_bytes {
            reader.consume(chunk_len);
            return Ok(BoundedLineOutcome::TooLong);
        }
        out.extend_from_slice(avail);
        reader.consume(chunk_len);
    }
}

#[cfg(unix)]
pub async fn handle_uds_connection(
    stream: tokio::net::UnixStream,
    bound_id: CapsuleId,
    origins: Arc<RwLock<HashMap<CapsuleId, BoundHubOrigin>>>,
    grants: Arc<GrantManager>,
    mounter: Arc<dyn CapabilityLayerMounter>,
    git_guard: Option<Arc<GitSmartHttpGuard>>,
) {
    handle_uds_connection_with_limits(
        stream,
        bound_id,
        origins,
        grants,
        mounter,
        git_guard,
        HubServerLimits::default(),
    )
    .await;
}

#[cfg(unix)]
pub async fn handle_uds_connection_with_limits(
    stream: tokio::net::UnixStream,
    bound_id: CapsuleId,
    origins: Arc<RwLock<HashMap<CapsuleId, BoundHubOrigin>>>,
    grants: Arc<GrantManager>,
    mounter: Arc<dyn CapabilityLayerMounter>,
    git_guard: Option<Arc<GitSmartHttpGuard>>,
    limits: HubServerLimits,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};

    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    let header_deadline = tokio::time::Instant::now() + limits.header_read_timeout;

    let first_line = match tokio::time::timeout_at(
        header_deadline,
        read_line_bounded(&mut reader, limits.max_line_bytes),
    )
    .await
    {
        Ok(Ok(BoundedLineOutcome::Line(line))) => line,
        Ok(Ok(BoundedLineOutcome::Eof)) => return,
        Ok(Ok(BoundedLineOutcome::TooLong)) => {
            let resp = LocalHttpResponse::json(
                413,
                &serde_json::json!({ "error": "request line exceeds Hub limit (K17)" }),
            );
            let _ = w.write_all(&resp.to_http1_bytes()).await;
            let _ = w.flush().await;
            return;
        }
        Ok(Err(_)) => return,
        Err(_) => {
            let resp = LocalHttpResponse::json(
                408,
                &serde_json::json!({ "error": "header read timeout (K17)" }),
            );
            let _ = w.write_all(&resp.to_http1_bytes()).await;
            let _ = w.flush().await;
            return;
        }
    };

    let trimmed = first_line.trim();

    // 1. HTTP/1.1 framing over per-Capsule UDS (`GET /v1/... HTTP/1.1`, `POST /v1/... HTTP/1.1`)
    let is_http = trimmed.starts_with("GET ")
        || trimmed.starts_with("POST ")
        || trimmed.starts_with("PUT ")
        || trimmed.starts_with("DELETE ");
    if is_http {
        let mut parts = trimmed.split_whitespace();
        let method = parts.next().unwrap_or("GET").to_owned();
        let raw_target = parts.next().unwrap_or("/");
        let (path, query) = parse_path_and_query(raw_target);

        let mut headers = HashMap::new();
        let mut content_len: usize = 0;
        let mut header_count = 0usize;
        loop {
            let hline = match tokio::time::timeout_at(
                header_deadline,
                read_line_bounded(&mut reader, limits.max_line_bytes),
            )
            .await
            {
                Ok(Ok(BoundedLineOutcome::Line(l))) => l,
                Ok(Ok(BoundedLineOutcome::Eof)) => break,
                Ok(Ok(BoundedLineOutcome::TooLong)) => {
                    let resp = LocalHttpResponse::json(
                        431,
                        &serde_json::json!({ "error": "request header line exceeds limit (K17)" }),
                    );
                    let _ = w.write_all(&resp.to_http1_bytes()).await;
                    let _ = w.flush().await;
                    return;
                }
                Ok(Err(_)) => return,
                Err(_) => {
                    let resp = LocalHttpResponse::json(
                        408,
                        &serde_json::json!({ "error": "header read timeout (K17)" }),
                    );
                    let _ = w.write_all(&resp.to_http1_bytes()).await;
                    let _ = w.flush().await;
                    return;
                }
            };
            if hline == "\r\n" || hline == "\n" {
                break;
            }
            header_count += 1;
            if header_count > limits.max_headers {
                let resp = LocalHttpResponse::json(
                    431,
                    &serde_json::json!({ "error": "too many request headers (K17)" }),
                );
                let _ = w.write_all(&resp.to_http1_bytes()).await;
                let _ = w.flush().await;
                return;
            }
            if let Some((k, v)) = hline.split_once(':') {
                let k_low = k.trim().to_ascii_lowercase();
                let v_trim = v.trim().to_owned();
                if k_low == "content-length" {
                    let Ok(parsed_len) = v_trim.parse::<usize>() else {
                        let resp = LocalHttpResponse::json(
                            400,
                            &serde_json::json!({ "error": "invalid Content-Length header" }),
                        );
                        let _ = w.write_all(&resp.to_http1_bytes()).await;
                        let _ = w.flush().await;
                        return;
                    };
                    if parsed_len > limits.max_body_bytes {
                        let resp = LocalHttpResponse::json(
                            413,
                            &serde_json::json!({ "error": "request body exceeds Hub limit (K17)" }),
                        );
                        let _ = w.write_all(&resp.to_http1_bytes()).await;
                        let _ = w.flush().await;
                        return;
                    }
                    content_len = parsed_len;
                }
                headers.insert(k_low, v_trim);
            }
        }

        // K17: Verify bound origin & admission state BEFORE allocating or reading any body bytes!
        let admission_err = match origins.read().await.get(&bound_id) {
            None => Some(LocalHttpResponse::json(
                404,
                &serde_json::json!({ "error": "hub origin not bound" }),
            )),
            Some(o) if !o.allows_admission() => Some(LocalHttpResponse::json(
                503,
                &serde_json::json!({ "error": "hub admission closed" }),
            )),
            Some(_) => None,
        };
        if let Some(resp) = admission_err {
            let _ = w.write_all(&resp.to_http1_bytes()).await;
            let _ = w.flush().await;
            return;
        }

        // Stream body incrementally with bounded initial capacity + timeout so a malicious
        // Content-Length with zero bytes sent never allocates `content_len` up front (K17).
        let mut body = Vec::with_capacity(content_len.min(64 * 1024));
        if content_len > 0 {
            let read_res = tokio::time::timeout(limits.body_read_timeout, async {
                let mut limited = (&mut reader).take(content_len as u64);
                limited.read_to_end(&mut body).await
            })
            .await;
            match read_res {
                Ok(Ok(n)) if n == content_len => {}
                Ok(Ok(_)) => {
                    let resp = LocalHttpResponse::json(
                        400,
                        &serde_json::json!({ "error": "truncated request body" }),
                    );
                    let _ = w.write_all(&resp.to_http1_bytes()).await;
                    let _ = w.flush().await;
                    return;
                }
                Ok(Err(_)) => return,
                Err(_) => {
                    let resp = LocalHttpResponse::json(
                        408,
                        &serde_json::json!({ "error": "body read timeout (K17)" }),
                    );
                    let _ = w.write_all(&resp.to_http1_bytes()).await;
                    let _ = w.flush().await;
                    return;
                }
            }
        }

        let resp = dispatch_local_http(
            &bound_id,
            &origins,
            &grants,
            &mounter,
            git_guard.as_ref(),
            LocalHttpRequest {
                method,
                path,
                query,
                headers,
                body,
            },
        )
        .await;
        let _ = w.write_all(&resp.to_http1_bytes()).await;
        let _ = w.flush().await;
        return;
    }

    // 2. Direct line-delimited MCP JSON-RPC 2.0 over UDS
    if trimmed.starts_with('{') {
        let now = now_ms();
        // Release the origins lock before awaiting upstream I/O.
        let origin = origins.read().await.get(&bound_id).cloned();
        let reply = match origin {
            None => serde_json::json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32004, "message": "hub origin not bound" }
            }),
            Some(o) if !o.allows_admission() => serde_json::json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32003, "message": "hub admission closed" }
            }),
            Some(o) => match serde_json::from_str::<McpJsonRpcRequest>(trimmed) {
                Ok(rpc_req) => {
                    let ctx = McpCapsuleContext {
                        capsule_id: &o.capsule_id,
                        namespace: &o.namespace,
                        epoch: o.epoch,
                        policy: &o.policy,
                        grants: &grants,
                        mounter: &mounter,
                        now_ms: now,
                    };
                    dispatch_mcp(&ctx, &o.upstream_mcp, &origins, rpc_req)
                        .await
                        .1
                }
                Err(e) => serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("parse error: {e}") }
                }),
            },
        };
        let line = serde_json::to_string(&reply).unwrap_or_else(|_| "{}".to_owned());
        let _ = w.write_all(line.as_bytes()).await;
        let _ = w.write_all(b"\n").await;
        let _ = w.flush().await;
        return;
    }

    // 3. M1 legacy single-line capability grant probe compatibility
    let cap = trimmed.to_owned();
    let now = now_ms();
    let resp = match origins.read().await.get(&bound_id).cloned() {
        None => HubGrantProbeResponse {
            status: 404,
            capsule_id: bound_id.0.clone(),
            capability_id: cap,
            allowed: false,
            detail: "hub origin not bound".into(),
        },
        Some(o) if !o.allows_admission() => HubGrantProbeResponse {
            status: 503,
            capsule_id: bound_id.0.clone(),
            capability_id: cap,
            allowed: false,
            detail: "hub admission closed".into(),
        },
        Some(o) => {
            let allowed = grants.has_active_grant(&o.capsule_id, &o.namespace, &cap, now);
            HubGrantProbeResponse {
                status: if allowed { 200 } else { 403 },
                capsule_id: bound_id.0.clone(),
                capability_id: cap,
                allowed,
                detail: if allowed { "granted" } else { "denied" }.into(),
            }
        }
    };
    let body = serde_json::to_string(&resp).unwrap_or_else(|_| "{\"status\":500}".to_owned());
    let _ = w.write_all(body.as_bytes()).await;
    let _ = w.write_all(b"\n").await;
    let _ = w.flush().await;
}

#[cfg(unix)]
fn parse_path_and_query(raw: &str) -> (String, HashMap<String, String>) {
    let mut query = HashMap::new();
    let (path, qs) = match raw.split_once('?') {
        Some((p, q)) => (p.to_owned(), Some(q)),
        None => (raw.to_owned(), None),
    };
    if let Some(q) = qs {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                query.insert(k.to_owned(), v.to_owned());
            }
        }
    }
    (path, query)
}

/// Convenience helper for sending an HTTP/1.1 request over a Unix Domain Socket (`hub.sock`).
#[cfg(unix)]
pub async fn send_uds_http_request(
    sock_path: &std::path::Path,
    method: &str,
    path_and_query: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<(u16, HashMap<String, String>, Vec<u8>), HubError> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    let mut stream = tokio::net::UnixStream::connect(sock_path).await?;
    let mut req = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: karyon-hub.local\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| HubError::Protocol(format!("invalid HTTP status line: '{status_line}'")))?;

    let mut resp_headers = HashMap::new();
    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k_low = k.trim().to_ascii_lowercase();
            let v_trim = v.trim().to_owned();
            if k_low == "content-length" {
                content_len = v_trim.parse().unwrap_or(0);
            }
            resp_headers.insert(k_low, v_trim);
        }
    }
    let mut resp_body = vec![0u8; content_len];
    if !resp_body.is_empty() {
        reader.read_exact(&mut resp_body).await?;
    }
    Ok((status, resp_headers, resp_body))
}
