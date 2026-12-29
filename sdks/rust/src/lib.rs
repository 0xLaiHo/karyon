#![cfg_attr(not(test), deny(clippy::unwrap_used))]

use karyon_control::{
    AcquireApiResponse, BlackboardEntry, BlackboardLease, ExecApiResponse,
    GovernanceProbeApiResponse, JobArchiveResponse, JobEvent, JobRunRecord, ParkedJobApproval,
    ReleaseApiResponse, SnapshotUploadResponse, SubmitJobRequest, TurnApiResponse,
};
use karyon_schema::{
    ApprovalRequest, BudgetPoolSpec, BudgetPoolState, CapabilityGrant, CapsuleId, CapsuleRecord,
    CapsuleSpec, Epoch, ForkOutcome, ForkRequestParams, GrantScope, KaryonEvent, Namespace,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::hash::{BuildHasher, RandomState};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncWrite, AsyncWriteExt};

/// Default maximum directory snapshot upload size: 512 MiB (streaming, zero full-body unbounded RAM).
pub const DEFAULT_SNAPSHOT_MAX_BYTES: usize = 512 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum SdkError {
    #[error("HTTP transport error: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("API error (HTTP {status}): {message}")]
    Api { status: u16, message: String },
    #[error("turn outcome unknown after dispatch; do not retry automatically")]
    TurnOutcomeUnknown,
    #[error("budget pool creation outcome unknown for {pool_id}; reconcile using the original pool ID and parameters")]
    BudgetPoolOutcomeUnknown { pool_id: String },
    #[error("budget pool batch outcome unknown. Reconcile all original pool IDs before retrying")]
    BudgetPoolBatchOutcomeUnknown { pool_ids: Vec<String> },
    #[error("snapshot upload exceeded limit of {limit} bytes (got {actual} bytes)")]
    SnapshotTooLarge { limit: usize, actual: usize },
    #[error("TLS configuration error: {0}")]
    Tls(String),
    #[error("snapshot '{path}' SHA-256 mismatch: expected {expected}, got {actual}")]
    SnapshotChecksumMismatch {
        path: String,
        expected: String,
        actual: String,
    },
    #[error("snapshot '{path}' missing or invalid X-Karyon-Sha256 header: {header:?}")]
    InvalidSnapshotChecksumHeader {
        path: String,
        header: Option<String>,
    },
    #[error("timed out waiting for {0}")]
    Timeout(String),
    #[error("guest UDS protocol error: {0}")]
    GuestProtocol(String),
}

impl SdkError {
    pub fn status_code(&self) -> Option<u16> {
        match self {
            Self::Api { status, .. } => Some(*status),
            Self::TurnOutcomeUnknown => Some(409),
            _ => None,
        }
    }

    pub fn is_capsule_busy(&self) -> bool {
        matches!(self, Self::Api { status: 409, message } if message.to_ascii_lowercase().contains("busy"))
    }

    pub fn is_conflict(&self) -> bool {
        matches!(self, Self::Api { status: 409, .. })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum RecoveryState {
    Available,
    Recovering,
    TemporarilyUnreachable,
    PermanentlyLost,
    Released,
    Faulted,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DiskLossReceipt {
    pub node_id: String,
    pub node_epoch: u64,
    pub confirmed_at_ms: i64,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NodeRecovery {
    pub node_id: String,
    pub epoch: u64,
    pub state: RecoveryState,
    pub lease_deadline_ms: i64,
    pub disk_loss: Option<DiskLossReceipt>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceArtifactRef {
    pub snapshot_id: String,
    pub sha256: String,
    pub bytes: u64,
    pub download_path: String,
    pub recorded_at_ms: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CapsuleRecovery {
    pub capsule_id: String,
    pub node_id: String,
    pub node_epoch: u64,
    pub lifecycle: karyon_schema::CapsuleLifecycle,
    pub workspace_state: RecoveryState,
    pub artifacts: Vec<WorkspaceArtifactRef>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotDownloadReceipt {
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SseFrame {
    pub id: Option<String>,
    pub event: Option<String>,
    pub data: String,
}

/// Parses an RFC/WHATWG Server-Sent Events (`text/event-stream`) payload into discrete `SseFrame`s.
pub fn parse_sse_frames(raw: &str) -> Vec<SseFrame> {
    let mut frames = Vec::new();
    let mut id: Option<String> = None;
    let mut event: Option<String> = None;
    let mut data_lines: Vec<String> = Vec::new();

    for raw_line in raw.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            if id.is_some() || event.is_some() || !data_lines.is_empty() {
                frames.push(SseFrame {
                    id: id.take(),
                    event: event.take(),
                    data: data_lines.join("\n"),
                });
                data_lines.clear();
            }
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        if let Some(v) = line.strip_prefix("id:") {
            id = Some(v.trim().to_owned());
        } else if let Some(v) = line.strip_prefix("event:") {
            event = Some(v.trim().to_owned());
        } else if let Some(v) = line.strip_prefix("data:") {
            data_lines.push(v.trim_start().to_owned());
        }
    }
    if id.is_some() || event.is_some() || !data_lines.is_empty() {
        frames.push(SseFrame {
            id,
            event,
            data: data_lines.join("\n"),
        });
    }
    frames
}

/// Official Rust SDK client for the Karyon Control Plane `/v1/*` OpenAPI, SSE & WebSocket PTY contract,
/// supporting multi-Server seed failover, health probing, and `Last-Event-ID` stream auto-reconnect.
#[derive(Clone)]
pub struct KaryonClient {
    base_urls: Vec<String>,
    active_seed: Arc<AtomicUsize>,
    api_key: Option<String>,
    namespace: Namespace,
    traceparent: Option<String>,
    http: reqwest::Client,
    timeout: Duration,
    failover_budget: Duration,
    cluster_ca_certs_der: Vec<Vec<u8>>,
}

fn normalize_seed_urls(urls: Vec<String>) -> Result<Vec<String>, SdkError> {
    let cleaned: Vec<String> = urls
        .into_iter()
        .map(|u| u.trim().trim_end_matches('/').to_owned())
        .filter(|u| !u.is_empty())
        .collect();
    if cleaned.is_empty() {
        return Err(SdkError::Api {
            status: 400,
            message: "base_urls seed list cannot be empty".into(),
        });
    }
    Ok(cleaned)
}

fn is_retryable_status(status: reqwest::StatusCode) -> bool {
    matches!(
        status,
        reqwest::StatusCode::BAD_GATEWAY
            | reqwest::StatusCode::SERVICE_UNAVAILABLE
            | reqwest::StatusCode::GATEWAY_TIMEOUT
    )
}

fn retry_after(response: &reqwest::Response) -> Duration {
    response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok()?.trim().parse::<f64>().ok())
        .filter(|seconds| seconds.is_finite() && *seconds > 0.0)
        .map(|seconds| Duration::from_secs_f64(seconds.min(0.5)))
        .unwrap_or_default()
}

fn jittered_delay(base_ms: u64) -> Duration {
    // An independently seeded hash spreads concurrent clients over +/-25%.
    let jitter_us = RandomState::new().hash_one(()) % (base_ms * 500 + 1);
    Duration::from_micros(base_ms * 750 + jitter_us)
}

fn http_to_ws_base(base: &str) -> String {
    let trimmed = base.trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        format!("ws://{trimmed}")
    }
}

fn encode_path_segment(segment: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            encoded.push('%');
            encoded.push(char::from(HEX[usize::from(byte >> 4)]));
            encoded.push(char::from(HEX[usize::from(byte & 15)]));
        }
    }
    encoded
}

fn decode_pem_base64(body: &str) -> Result<Vec<u8>, SdkError> {
    let invalid = || SdkError::Tls("invalid base64 in PEM certificate".into());
    let symbols: Vec<_> = body.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if symbols.is_empty() || !symbols.chunks_exact(4).remainder().is_empty() {
        return Err(invalid());
    }
    let value = |b| match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(invalid()),
    };
    let mut der = Vec::with_capacity(symbols.len() / 4 * 3);
    for (i, block) in symbols.chunks_exact(4).enumerate() {
        let last = i + 1 == symbols.len() / 4;
        let a = value(block[0])?;
        let b = value(block[1])?;
        der.push(a << 2 | b >> 4);
        match (block[2], block[3]) {
            (b'=', b'=') if last && b & 15 == 0 => {}
            (c, d) => {
                let c = value(c)?;
                der.push(b << 4 | c >> 2);
                if d == b'=' {
                    if !last || c & 3 != 0 {
                        return Err(invalid());
                    }
                } else {
                    der.push(c << 6 | value(d)?);
                }
            }
        }
    }
    Ok(der)
}

fn checked_ca_der(der: Vec<u8>) -> Result<Vec<u8>, SdkError> {
    // reqwest's rustls backend defers decoding. Parse each trust anchor before accepting it.
    karyon_control::mtls::build_root_cert_store(std::slice::from_ref(&der))
        .map_err(|err| SdkError::Tls(err.to_string()))?;
    Ok(der)
}

fn parse_ca_certs_to_der(raw: &[u8]) -> Result<Vec<Vec<u8>>, SdkError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    if raw.is_empty() {
        return Err(SdkError::Tls("empty CA certificate".into()));
    }
    if !raw.windows(BEGIN.len()).any(|s| s == BEGIN.as_bytes()) {
        return Ok(vec![checked_ca_der(raw.to_vec())?]);
    }
    let mut rest = std::str::from_utf8(raw)
        .map_err(|err| SdkError::Tls(err.to_string()))?
        .trim();
    let mut certs = Vec::new();
    while !rest.is_empty() {
        let (body, next) = rest
            .strip_prefix(BEGIN)
            .and_then(|pem| pem.split_once(END))
            .ok_or_else(|| SdkError::Tls("malformed PEM certificate bundle".into()))?;
        certs.push(checked_ca_der(decode_pem_base64(body)?)?);
        rest = next.trim();
    }
    Ok(certs)
}

static NEXT_TEMP_ID: AtomicUsize = AtomicUsize::new(0);

fn temporary_name(purpose: &str) -> String {
    let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
    format!(".karyon-{purpose}-{}-{id}", std::process::id())
}

fn cluster_ws_connector(certs: &[Vec<u8>]) -> Result<tokio_tungstenite::Connector, SdkError> {
    // The control crate owns the rustls configuration for peer WebSockets. Reserve the
    // directory exclusively so removing the temporary CAS can never remove another store.
    let builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut private = builder;
        private.mode(0o700);
        private
    };
    let tmp_dir = loop {
        let path = std::env::temp_dir().join(temporary_name("pty"));
        match builder.create(&path) {
            Ok(()) => break path,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err.into()),
        }
    };
    let store =
        karyon_control::ReplicatedCasStore::open(0, tmp_dir.clone(), Default::default(), None)
            .and_then(|store| {
                certs
                    .iter()
                    .try_fold(store, |store, der| store.with_cluster_ca_cert(der))
            });
    let _ = std::fs::remove_dir_all(&tmp_dir);
    store
        .map_err(|err| SdkError::Tls(err.to_string()))?
        .peer_ws_connector()
        .ok_or_else(|| SdkError::Tls("cluster CA did not produce a WebSocket connector".into()))
}

impl KaryonClient {
    pub fn new(
        base_url: impl Into<String>,
        api_key: Option<String>,
        namespace: Namespace,
    ) -> Result<Self, SdkError> {
        Self::with_servers(vec![base_url.into()], api_key, namespace)
    }

    pub fn with_timeout(
        base_url: impl Into<String>,
        api_key: Option<String>,
        namespace: Namespace,
        timeout: Duration,
    ) -> Result<Self, SdkError> {
        Self::with_servers_and_timeout(vec![base_url.into()], api_key, namespace, timeout)
    }

    /// Creates an HA client configured with a multi-Server `base_urls` seed list (Ticket 09).
    pub fn with_servers(
        base_urls: Vec<String>,
        api_key: Option<String>,
        namespace: Namespace,
    ) -> Result<Self, SdkError> {
        Self::with_servers_and_timeout(base_urls, api_key, namespace, Duration::from_secs(60))
    }

    pub fn with_servers_and_timeout(
        base_urls: Vec<String>,
        api_key: Option<String>,
        namespace: Namespace,
        timeout: Duration,
    ) -> Result<Self, SdkError> {
        let base_urls = normalize_seed_urls(base_urls)?;
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(timeout)
            .build()?;
        Ok(Self {
            base_urls,
            active_seed: Arc::new(AtomicUsize::new(0)),
            api_key,
            namespace,
            traceparent: None,
            http,
            timeout,
            failover_budget: Duration::from_secs(5),
            cluster_ca_certs_der: Vec::new(),
        })
    }

    /// Limit the elapsed window for retries (default 5s). Zero disables retries.
    /// The first attempt retains the configured request timeout.
    pub fn with_failover_budget(mut self, budget: Duration) -> Self {
        self.failover_budget = budget;
        self
    }

    pub fn with_cluster_ca_pem(self, ca_bytes: &[u8]) -> Result<Self, SdkError> {
        self.with_ca_certificates(parse_ca_certs_to_der(ca_bytes)?)
    }

    pub fn with_cluster_ca_der(self, ca_der: &[u8]) -> Result<Self, SdkError> {
        self.with_ca_certificates(vec![checked_ca_der(ca_der.to_vec())?])
    }

    pub fn with_cluster_ca_file(self, path: impl AsRef<Path>) -> Result<Self, SdkError> {
        self.with_cluster_ca_pem(&std::fs::read(path)?)
    }

    fn with_ca_certificates(mut self, certs: Vec<Vec<u8>>) -> Result<Self, SdkError> {
        self.cluster_ca_certs_der.extend(certs);
        let mut builder = reqwest::Client::builder().no_proxy().timeout(self.timeout);
        for der in &self.cluster_ca_certs_der {
            let cert = reqwest::Certificate::from_der(der)
                .map_err(|err| SdkError::Tls(err.to_string()))?;
            builder = builder.add_root_certificate(cert);
        }
        self.http = builder
            .build()
            .map_err(|err| SdkError::Tls(err.to_string()))?;
        Ok(self)
    }

    pub fn with_traceparent(mut self, traceparent: impl Into<String>) -> Self {
        self.traceparent = Some(traceparent.into());
        self
    }

    pub fn namespace(&self) -> &Namespace {
        &self.namespace
    }

    pub fn base_url(&self) -> &str {
        let idx = self.active_seed.load(Ordering::Relaxed) % self.base_urls.len();
        &self.base_urls[idx]
    }

    pub fn base_urls(&self) -> &[String] {
        &self.base_urls
    }

    /// Probes `/v1/health` across configured server seeds, promoting the first healthy replica
    /// to active and returning its base URL.
    pub async fn probe_healthy_seed(&self) -> Result<String, SdkError> {
        let (idx, _) = self
            .send_to_seeds(true, |base| self.http.get(format!("{base}/v1/health")))
            .await?;
        Ok(self.base_urls[idx].clone())
    }

    async fn send_with_failover(
        &self,
        retryable: bool,
        mut build: impl FnMut(&str) -> reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, SdkError> {
        self.send_to_seeds(retryable, |base| self.apply_headers(build(base)))
            .await
            .map(|(_, response)| response)
    }

    async fn send_to_seeds(
        &self,
        retryable: bool,
        mut build: impl FnMut(&str) -> reqwest::RequestBuilder,
    ) -> Result<(usize, reqwest::Response), SdkError> {
        let start = self.active_seed.load(Ordering::Relaxed) % self.base_urls.len();
        let mut idx = start;
        let started = tokio::time::Instant::now();
        let budget = self.failover_budget.min(self.timeout);
        let mut base_ms = 50;
        let mut hint = Duration::ZERO;
        let mut result = build(&self.base_urls[idx]).send().await;
        while retryable && started.elapsed() < budget {
            match &result {
                Ok(resp) if is_retryable_status(resp.status()) => {
                    hint = hint.max(retry_after(resp));
                }
                Err(err) if err.is_connect() || err.is_timeout() || err.is_request() => {}
                _ => break,
            }
            // A Retry-After hint only delays the next sweep, never the next seed.
            let next = (idx + 1) % self.base_urls.len();
            if next == start {
                let remaining = budget.saturating_sub(started.elapsed());
                tokio::time::sleep(jittered_delay(base_ms).max(hint).min(remaining)).await;
                base_ms = (base_ms * 2).min(800);
                hint = Duration::ZERO;
            }
            let remaining = budget.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                break;
            }
            idx = next;
            drop(result);
            // Bound retry connection/headers without shortening a successful stream.
            result = tokio::time::timeout(remaining, build(&self.base_urls[idx]).send())
                .await
                .map_err(|_| SdkError::Timeout("Karyon server failover".into()))?;
        }
        let response = result?;
        let status = response.status();
        if !status.is_success() {
            // A transient response can stall after headers. Keep the status
            // even when no more of its error body fits in the retry window.
            let message = if retryable && is_retryable_status(status) && !budget.is_zero() {
                tokio::time::timeout(budget.saturating_sub(started.elapsed()), response.text())
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or_else(|| status.to_string())
            } else {
                response.text().await.unwrap_or_default()
            };
            return Err(api_error(status, message));
        }
        self.active_seed.store(idx, Ordering::Relaxed);
        Ok((idx, response))
    }

    pub fn capsules(&self) -> CapsulesApi<'_> {
        CapsulesApi { client: self }
    }

    pub fn nodes(&self) -> NodesApi<'_> {
        NodesApi { client: self }
    }

    pub async fn openapi(&self) -> Result<Value, SdkError> {
        self.request_idempotent_json(reqwest::Method::GET, "/v1/openapi.json", None)
            .await
    }

    async fn request_idempotent_json<T: serde::de::DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<T, SdkError> {
        let response = self
            .send_with_failover(true, |base| {
                let request = self.http.request(method.clone(), format!("{base}{path}"));
                match body {
                    Some(value) => request.json(value),
                    None => request,
                }
            })
            .await?;
        Ok(response.json().await?)
    }

    async fn download_verified_stream<W: AsyncWrite + Unpin>(
        &self,
        path: &str,
        dst: &mut W,
    ) -> Result<SnapshotDownloadReceipt, SdkError> {
        use futures::StreamExt;
        use sha2::{Digest, Sha256};

        let response = self
            .send_with_failover(true, |base| self.http.get(format!("{base}{path}")))
            .await?;
        let header = response.headers().get("X-Karyon-Sha256");
        let expected = header
            .and_then(|v| v.to_str().ok())
            .filter(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| SdkError::InvalidSnapshotChecksumHeader {
                path: path.into(),
                header: header.map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()),
            })?
            .to_owned();
        let mut hasher = Sha256::new();
        let mut bytes = 0;
        let mut chunks = response.bytes_stream();
        while let Some(chunk) = chunks.next().await {
            let chunk = chunk?;
            hasher.update(&chunk);
            dst.write_all(&chunk).await?;
            bytes += chunk.len() as u64;
        }
        dst.flush().await?;
        let sha256 = hex::encode(hasher.finalize());
        if !sha256.eq_ignore_ascii_case(&expected) {
            return Err(SdkError::SnapshotChecksumMismatch {
                path: path.into(),
                expected,
                actual: sha256,
            });
        }
        Ok(SnapshotDownloadReceipt { sha256, bytes })
    }

    async fn download_verified_file(
        &self,
        api_path: &str,
        path: &Path,
    ) -> Result<SnapshotDownloadReceipt, SdkError> {
        // Publish only a complete, verified download. A concurrent failure or cancellation
        // must leave any existing destination intact.
        let (staging, mut file) = StagedDownload::create(path)?;
        let receipt = self.download_verified_stream(api_path, &mut file).await?;
        drop(file);
        staging.publish(path)?;
        Ok(receipt)
    }

    pub fn snapshots(&self) -> SnapshotsApi<'_> {
        SnapshotsApi { client: self }
    }

    pub fn jobs(&self) -> JobsApi<'_> {
        JobsApi { client: self }
    }

    pub fn services(&self) -> ServicesApi<'_> {
        ServicesApi { client: self }
    }

    pub fn approvals(&self) -> ApprovalsApi<'_> {
        ApprovalsApi { client: self }
    }

    pub fn budgets(&self) -> BudgetsApi<'_> {
        BudgetsApi { client: self }
    }

    pub fn blackboard(&self) -> BlackboardApi<'_> {
        BlackboardApi { client: self }
    }

    pub async fn health(&self) -> Result<String, SdkError> {
        let resp = self
            .send_with_failover(true, |base| self.http.get(format!("{base}/v1/health")))
            .await?;
        Ok(resp.text().await?)
    }

    fn apply_headers(&self, mut req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        req = req.header("X-Karyon-Namespace", &self.namespace.0);
        if let Some(ref k) = self.api_key {
            req = req.bearer_auth(k);
        }
        if let Some(ref tp) = self.traceparent {
            req = req.header(karyon_schema::TRACEPARENT_HEADER, tp);
        }
        req
    }
}

fn api_error(status: reqwest::StatusCode, text: String) -> SdkError {
    let body = serde_json::from_str::<Value>(&text).ok();
    if status == reqwest::StatusCode::CONFLICT
        && body.as_ref().and_then(|v| v["code"].as_str()) == Some("turn_outcome_unknown")
    {
        return SdkError::TurnOutcomeUnknown;
    }
    let message = body
        .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or(text);
    SdkError::Api {
        status: status.as_u16(),
        message,
    }
}

struct StagedDownload {
    path: PathBuf,
    published: bool,
}

impl StagedDownload {
    fn create(destination: &Path) -> std::io::Result<(Self, tokio::fs::File)> {
        let mut options = std::fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        loop {
            let path = destination.with_file_name(temporary_name("download"));
            if path == destination {
                continue;
            }
            match options.open(&path) {
                Ok(file) => {
                    let staging = Self { path, published: false };
                    return Ok((staging, tokio::fs::File::from_std(file)));
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
    }

    fn publish(mut self, destination: &Path) -> std::io::Result<()> {
        std::fs::rename(&self.path, destination)?;
        self.published = true;
        Ok(())
    }
}

impl Drop for StagedDownload {
    fn drop(&mut self) {
        if !self.published {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

pub struct NodesApi<'a> {
    client: &'a KaryonClient,
}

impl NodesApi<'_> {
    pub async fn recovery(&self, node_id: &str) -> Result<NodeRecovery, SdkError> {
        let id = encode_path_segment(node_id);
        self.client
            .request_idempotent_json(
                reqwest::Method::GET,
                &format!("/v1/nodes/{id}/recovery"),
                None,
            )
            .await
    }

    pub async fn confirm_disk_loss(
        &self,
        node_id: &str,
        expected_epoch: u64,
        reason: &str,
    ) -> Result<DiskLossReceipt, SdkError> {
        let id = encode_path_segment(node_id);
        let body = serde_json::json!({ "expectedEpoch": expected_epoch, "reason": reason });
        self.client
            .request_idempotent_json(
                reqwest::Method::POST,
                &format!("/v1/nodes/{id}/disk-loss"),
                Some(&body),
            )
            .await
    }
}

pub struct CapsulesApi<'a> {
    client: &'a KaryonClient,
}

impl<'a> CapsulesApi<'a> {
    pub async fn recovery(&self, capsule_id: &CapsuleId) -> Result<CapsuleRecovery, SdkError> {
        let id = encode_path_segment(&capsule_id.0);
        self.client
            .request_idempotent_json(
                reqwest::Method::GET,
                &format!("/v1/capsules/{id}/recovery"),
                None,
            )
            .await
    }

    pub async fn snapshot(
        &self,
        capsule_id: &CapsuleId,
    ) -> Result<SnapshotUploadResponse, SdkError> {
        let id = encode_path_segment(&capsule_id.0);
        self.client
            .request_idempotent_json(
                reqwest::Method::POST,
                &format!("/v1/capsules/{id}/snapshots"),
                None,
            )
            .await
    }

    pub async fn spawn(&self, spec: &CapsuleSpec) -> Result<AcquireApiResponse, SdkError> {
        self.spawn_with_key(spec, None).await
    }

    pub async fn spawn_with_key(
        &self,
        spec: &CapsuleSpec,
        idempotency_key: Option<&str>,
    ) -> Result<AcquireApiResponse, SdkError> {
        let retryable = idempotency_key.is_some_and(|key| !key.trim().is_empty());
        let resp = self
            .client
            .send_with_failover(retryable, |base| {
                let mut rb = self.client.http.post(format!("{base}/v1/capsules")).json(spec);
                if let Some(k) = idempotency_key {
                    rb = rb.header("Idempotency-Key", k);
                }
                rb
            })
            .await?;
        Ok(resp.json().await?)
    }

    pub async fn get(&self, capsule_id: &CapsuleId) -> Result<CapsuleRecord, SdkError> {
        let resp = self
            .client
            .send_with_failover(true, |base| {
                self.client
                    .http
                    .get(format!("{base}/v1/capsules/{}", capsule_id.0))
            })
            .await?;
        Ok(resp.json().await?)
    }

    pub async fn list(&self) -> Result<Vec<CapsuleRecord>, SdkError> {
        let resp = self
            .client
            .send_with_failover(true, |base| {
                self.client.http.get(format!("{base}/v1/capsules"))
            })
            .await?;
        Ok(resp.json().await?)
    }

    pub async fn fork_with_key(
        &self,
        parent_id: &CapsuleId,
        idempotency_key: &str,
        params: &ForkRequestParams,
    ) -> Result<ForkOutcome, SdkError> {
        let resp = self
            .client
            .send_with_failover(!idempotency_key.trim().is_empty(), |base| {
                self.client
                    .http
                    .post(format!("{base}/v1/capsules/{}/fork", parent_id.0))
                    .header("Idempotency-Key", idempotency_key)
                    .json(params)
            })
            .await?;
        Ok(resp.json().await?)
    }

    pub async fn run_turn(
        &self,
        capsule_id: &CapsuleId,
        prompt: &str,
        write_file: Option<(&str, &str)>,
    ) -> Result<TurnApiResponse, SdkError> {
        let body = match write_file {
            Some((path, content)) => serde_json::json!({
                "prompt": prompt,
                "writeFilePath": path,
                "writeFileContent": content,
            }),
            None => serde_json::json!({ "prompt": prompt }),
        };
        let resp = self
            .client
            .send_with_failover(false, |base| {
                self.client
                    .http
                    .post(format!("{base}/v1/capsules/{}/turns", capsule_id.0))
                    .json(&body)
            })
            .await?;
        Ok(resp.json().await?)
    }

    pub async fn exec(
        &self,
        capsule_id: &CapsuleId,
        command: &[&str],
    ) -> Result<ExecApiResponse, SdkError> {
        let resp = self
            .client
            .send_with_failover(false, |base| {
                self.client
                    .http
                    .post(format!("{base}/v1/capsules/{}/exec", capsule_id.0))
                    .json(&serde_json::json!({ "command": command }))
            })
            .await?;
        Ok(resp.json().await?)
    }

    pub async fn read_file(
        &self,
        capsule_id: &CapsuleId,
        rel_path: &str,
    ) -> Result<Vec<u8>, SdkError> {
        let resp = self
            .client
            .send_with_failover(true, |base| {
                self.client
                    .http
                    .get(format!("{base}/v1/capsules/{}/files", capsule_id.0))
                    .query(&[("path", rel_path)])
            })
            .await?;
        Ok(resp.bytes().await?.to_vec())
    }

    pub async fn write_file(
        &self,
        capsule_id: &CapsuleId,
        rel_path: &str,
        contents: &[u8],
    ) -> Result<(), SdkError> {
        let payload = contents.to_vec();
        let _ = self
            .client
            .send_with_failover(true, |base| {
                self.client
                    .http
                    .put(format!("{base}/v1/capsules/{}/files", capsule_id.0))
                    .query(&[("path", rel_path)])
                    .body(payload.clone())
            })
            .await?;
        Ok(())
    }

    pub async fn archive(&self, capsule_id: &CapsuleId) -> Result<Vec<u8>, SdkError> {
        let resp = self
            .client
            .send_with_failover(true, |base| {
                self.client
                    .http
                    .get(format!("{base}/v1/capsules/{}/archive", capsule_id.0))
            })
            .await?;
        Ok(resp.bytes().await?.to_vec())
    }

    /// Reads SSE events from `/v1/capsules/{id}/events`, supporting explicit `Last-Event-ID`
    /// resume, multi-server failover, and surfacing `KaryonEventPayload::EvictionGap`.
    pub async fn events_since(
        &self,
        capsule_id: &CapsuleId,
        after_seq: u64,
    ) -> Result<Vec<KaryonEvent>, SdkError> {
        let resp = self
            .client
            .send_with_failover(true, |base| {
                self.client
                    .http
                    .get(format!("{base}/v1/capsules/{}/events", capsule_id.0))
                    .header("Last-Event-ID", after_seq.to_string())
            })
            .await?;
        let raw = resp.text().await?;
        let mut events = Vec::new();
        for frame in parse_sse_frames(&raw) {
            if !frame.data.trim().is_empty() {
                events.push(serde_json::from_str::<KaryonEvent>(&frame.data)?);
            }
        }
        Ok(events)
    }

    /// Long-lived live SSE stream (`?follow=true`) with automatic `Last-Event-ID` reconnection
    /// across `base_urls` replicas whenever a Control server dies or drops the stream (Ticket 09).
    pub fn stream_events_ha(
        &self,
        capsule_id: &CapsuleId,
        after_seq: u64,
    ) -> tokio::sync::mpsc::Receiver<Result<KaryonEvent, SdkError>> {
        use futures::StreamExt;
        let (tx, rx) = tokio::sync::mpsc::channel(256);
        let client = self.client.clone();
        let cid = capsule_id.0.clone();

        tokio::spawn(async move {
            let mut cursor = after_seq;
            loop {
                let opened = tokio::select! {
                    () = tx.closed() => break,
                    result = client.send_to_seeds(true, |base| {
                        client.apply_headers(
                            client.http
                                .get(format!("{base}/v1/capsules/{cid}/events?follow=true"))
                                .header("Last-Event-ID", cursor.to_string()),
                        )
                    }) => result,
                };
                match opened {
                    Ok((idx, resp)) => {
                        let mut byte_stream = resp.bytes_stream();
                        let mut buf = String::new();
                        let mut stream_err = false;

                        while let Some(chunk_res) = byte_stream.next().await {
                            match chunk_res {
                                Ok(bytes) => {
                                    buf.push_str(&String::from_utf8_lossy(&bytes));
                                    while let Some(pos) = find_sse_frame_boundary(&buf) {
                                        let raw_frame = buf[..pos].to_owned();
                                        let drain_len = if buf[pos..].starts_with("\r\n\r\n") {
                                            pos + 4
                                        } else {
                                            pos + 2
                                        };
                                        buf.drain(..drain_len);
                                        for frame in parse_sse_frames(&raw_frame) {
                                            if let Some(id_s) = &frame.id
                                                && let Ok(parsed_id) = id_s.parse::<u64>()
                                                && parsed_id > cursor
                                            {
                                                cursor = parsed_id;
                                            }
                                            if !frame.data.trim().is_empty() {
                                                match serde_json::from_str::<KaryonEvent>(&frame.data) {
                                                    Ok(ev) => {
                                                        if ev.seq > cursor {
                                                            cursor = ev.seq;
                                                        }
                                                        if tx.send(Ok(ev)).await.is_err() {
                                                            return;
                                                        }
                                                    }
                                                    Err(e) => {
                                                        if tx.send(Err(SdkError::Json(e))).await.is_err() {
                                                            return;
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                Err(_) => {
                                    stream_err = true;
                                    break;
                                }
                            }
                        }

                        // Rotate to the next replica and seamlessly resume with `Last-Event-ID: cursor`.
                        if client.base_urls.len() > 1 {
                            client
                                .active_seed
                                .store((idx + 1) % client.base_urls.len(), Ordering::Relaxed);
                        } else if !stream_err {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    Err(err) => {
                        let _ = tx.send(Err(err)).await;
                        break;
                    }
                }
            }
        });

        rx
    }

    /// Opens an interactive WebSocket binary PTY session against `/v1/capsules/{id}/pty` with
    /// automatic multi-server failover across `base_urls` (Ticket 09).
    pub async fn open_pty(
        &self,
        capsule_id: &CapsuleId,
        command: &[&str],
        cols: u16,
        rows: u16,
    ) -> Result<PtySession, SdkError> {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        let start = self.client.active_seed.load(Ordering::Relaxed) % self.client.base_urls.len();
        let mut last_err = String::from("no servers configured");
        for offset in 0..self.client.base_urls.len() {
            let idx = (start + offset) % self.client.base_urls.len();
            let base = &self.client.base_urls[idx];
            let mut url = reqwest::Url::parse(&format!(
                "{}/v1/capsules/{}/pty",
                http_to_ws_base(base),
                encode_path_segment(&capsule_id.0)
            ))
            .map_err(|e| SdkError::Api {
                status: 400,
                message: e.to_string(),
            })?;
            {
                let mut qp = url.query_pairs_mut();
                qp.append_pair("cols", &cols.max(1).to_string());
                qp.append_pair("rows", &rows.max(1).to_string());
                if !command.is_empty() {
                    let owned: Vec<String> = command.iter().map(|s| (*s).to_owned()).collect();
                    qp.append_pair("cmd", &serde_json::to_string(&owned)?);
                }
            }
            let mut req = url.as_str().into_client_request().map_err(|e| SdkError::Api {
                status: 400,
                message: e.to_string(),
            })?;
            if let Ok(hv) = self.client.namespace.0.parse() {
                req.headers_mut().insert("X-Karyon-Namespace", hv);
            }
            if let Some(ref k) = self.client.api_key
                && let Ok(hv) = format!("Bearer {k}").parse()
            {
                req.headers_mut().insert("Authorization", hv);
            }
            if let Some(ref tp) = self.client.traceparent
                && let Ok(hv) = tp.parse()
            {
                req.headers_mut()
                    .insert(karyon_schema::TRACEPARENT_HEADER, hv);
            }
            let connection = if url.scheme() == "wss"
                && !self.client.cluster_ca_certs_der.is_empty()
            {
                let connector = cluster_ws_connector(&self.client.cluster_ca_certs_der)?;
                tokio_tungstenite::connect_async_tls_with_config(req, None, false, Some(connector))
                    .await
            } else {
                tokio_tungstenite::connect_async(req).await
            };
            match connection {
                Ok((ws, _)) => {
                    self.client.active_seed.store(idx, Ordering::Relaxed);
                    return Ok(PtySession { ws });
                }
                Err(e) => {
                    last_err = e.to_string();
                    self.client
                        .active_seed
                        .store((idx + 1) % self.client.base_urls.len(), Ordering::Relaxed);
                }
            }
        }
        Err(SdkError::Api {
            status: 503,
            message: format!("PTY WebSocket connect failed across all seeds: {last_err}"),
        })
    }

    pub async fn release(&self, capsule_id: &CapsuleId) -> Result<ReleaseApiResponse, SdkError> {
        let resp = self
            .client
            .send_with_failover(true, |base| {
                self.client
                    .http
                    .post(format!("{base}/v1/capsules/{}/release", capsule_id.0))
            })
            .await?;
        Ok(resp.json().await?)
    }

    pub async fn issue_grant(
        &self,
        capsule_id: &CapsuleId,
        grant: &CapabilityGrant,
    ) -> Result<(), SdkError> {
        let _ = self
            .client
            .send_with_failover(false, |base| {
                self.client
                    .http
                    .post(format!("{base}/v1/capsules/{}/grants", capsule_id.0))
                    .json(grant)
            })
            .await?;
        Ok(())
    }

    pub async fn probe_governance(
        &self,
        capsule_id: &CapsuleId,
        presented_token: &str,
        required_grant_capability: Option<&str>,
    ) -> Result<GovernanceProbeApiResponse, SdkError> {
        let resp = self
            .client
            .send_with_failover(true, |base| {
                self.client
                    .http
                    .post(format!(
                        "{base}/v1/capsules/{}/governance-check",
                        capsule_id.0
                    ))
                    .json(&serde_json::json!({
                        "presentedToken": presented_token,
                        "requiredGrantCapability": required_grant_capability,
                    }))
            })
            .await?;
        Ok(resp.json().await?)
    }
}

fn find_sse_frame_boundary(buf: &str) -> Option<usize> {
    let lf = buf.find("\n\n");
    let crlf = buf.find("\r\n\r\n");
    match (lf, crlf) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

/// Live WebSocket PTY session handle returned by `client.capsules().open_pty(...)`.
pub struct PtySession {
    ws: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
}

impl PtySession {
    pub async fn write(&mut self, bytes: &[u8]) -> Result<(), SdkError> {
        use futures::SinkExt;
        use tokio_tungstenite::tungstenite::Message;
        self.ws
            .send(Message::Binary(bytes.to_vec().into()))
            .await
            .map_err(|e| SdkError::Io(std::io::Error::other(e.to_string())))
    }

    pub async fn resize(&mut self, cols: u16, rows: u16) -> Result<(), SdkError> {
        use futures::SinkExt;
        use tokio_tungstenite::tungstenite::Message;
        let frame = serde_json::json!({ "type": "resize", "cols": cols, "rows": rows }).to_string();
        self.ws
            .send(Message::Text(frame.into()))
            .await
            .map_err(|e| SdkError::Io(std::io::Error::other(e.to_string())))
    }

    pub async fn read(&mut self) -> Option<Result<Vec<u8>, SdkError>> {
        use futures::StreamExt;
        use tokio_tungstenite::tungstenite::Message;
        while let Some(item) = self.ws.next().await {
            match item {
                Ok(Message::Binary(b)) => return Some(Ok(b.to_vec())),
                Ok(Message::Text(t)) => return Some(Ok(t.as_bytes().to_vec())),
                Ok(Message::Close(_)) => return None,
                Ok(_) => continue,
                Err(e) => return Some(Err(SdkError::Io(std::io::Error::other(e.to_string())))),
            }
        }
        None
    }

    pub async fn close(mut self) -> Result<(), SdkError> {
        use futures::SinkExt;
        use tokio_tungstenite::tungstenite::Message;
        let _ = self.ws.send(Message::Close(None)).await;
        Ok(())
    }
}

pub struct SnapshotsApi<'a> {
    client: &'a KaryonClient,
}

impl<'a> SnapshotsApi<'a> {
    pub async fn download_to_writer<W: AsyncWrite + Unpin>(
        &self,
        snapshot_id: &str,
        dst: &mut W,
    ) -> Result<SnapshotDownloadReceipt, SdkError> {
        let id = encode_path_segment(snapshot_id);
        self.client
            .download_verified_stream(&format!("/v1/snapshots/{id}"), dst)
            .await
    }

    pub async fn download_to_file(
        &self,
        snapshot_id: &str,
        path: &Path,
    ) -> Result<SnapshotDownloadReceipt, SdkError> {
        let id = encode_path_segment(snapshot_id);
        self.client
            .download_verified_file(&format!("/v1/snapshots/{id}"), path)
            .await
    }

    /// Packs `dir` into a `.tar.gz` stream filtering `.gitignore` build artifacts (`target`,
    /// `node_modules`, `__pycache__`, `.venv`), **strictly preserving `.git/`**, enforcing
    /// `max_bytes` (default `512 MiB`), and uploading to `/v1/snapshots/upload`.
    pub async fn upload_dir(
        &self,
        dir: &Path,
        max_bytes: Option<usize>,
    ) -> Result<SnapshotUploadResponse, SdkError> {
        let limit = max_bytes.unwrap_or(DEFAULT_SNAPSHOT_MAX_BYTES);
        let dir_owned = dir.to_path_buf();
        let tar_gz = tokio::task::spawn_blocking(move || pack_dir_preserving_git(&dir_owned, limit))
            .await
            .map_err(|e| SdkError::Io(std::io::Error::other(e.to_string())))??;

        let resp = self
            .client
            .send_with_failover(true, |base| {
                self.client
                    .http
                    .post(format!("{base}/v1/snapshots/upload"))
                    .header("Content-Type", "application/gzip")
                    .body(tar_gz.clone())
            })
            .await?;
        Ok(resp.json().await?)
    }
}

#[derive(Clone, Debug)]
struct GitIgnoreRule {
    base_dir: String,
    pattern: String,
    negated: bool,
    dir_only: bool,
    anchored: bool,
}

fn parse_gitignore_rules(base_dir: &str, content: &str) -> Vec<GitIgnoreRule> {
    let mut rules = Vec::new();
    for raw_line in content.lines() {
        let mut line = raw_line.trim_end_matches('\r');
        // Trim unescaped trailing spaces
        while line.ends_with(' ') && !line.ends_with("\\ ") {
            line = &line[..line.len() - 1];
        }
        let line = line.replace("\\ ", " ");
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (negated, rest) = if let Some(stripped) = line.strip_prefix('!') {
            (true, stripped)
        } else if line.starts_with("\\#") || line.starts_with("\\!") {
            (false, &line[1..])
        } else {
            (false, line.as_str())
        };
        let dir_only = rest.ends_with('/');
        let rest = rest.trim_end_matches('/');
        let has_leading_slash = rest.starts_with('/');
        let pat = rest.trim_start_matches('/');
        if pat.is_empty() || pat == ".git" {
            continue;
        }
        let anchored = has_leading_slash || pat.contains('/');
        rules.push(GitIgnoreRule {
            base_dir: base_dir.to_owned(),
            pattern: pat.to_owned(),
            negated,
            dir_only,
            anchored,
        });
    }
    rules
}

fn glob_match_segment(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (m, n) = (p.len(), t.len());
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[m][n] = true;
    for i in (0..m).rev() {
        if p[i] == '*' {
            dp[i][n] = dp[i + 1][n];
        }
    }
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i][j] = match p[i] {
                '*' => dp[i + 1][j] || dp[i][j + 1],
                '?' => dp[i + 1][j + 1],
                '[' => {
                    if let Some(close) = p[i + 1..].iter().position(|&c| c == ']') {
                        let end = i + 1 + close;
                        let class = &p[i + 1..end];
                        let (neg, body) = if matches!(class.first(), Some('!' | '^')) {
                            (true, &class[1..])
                        } else {
                            (false, class)
                        };
                        let mut matched = false;
                        let mut k = 0;
                        while k < body.len() {
                            if k + 2 < body.len() && body[k + 1] == '-' {
                                if t[j] >= body[k] && t[j] <= body[k + 2] {
                                    matched = true;
                                }
                                k += 3;
                            } else {
                                if t[j] == body[k] {
                                    matched = true;
                                }
                                k += 1;
                            }
                        }
                        if neg {
                            matched = !matched;
                        }
                        matched && dp[end + 1][j + 1]
                    } else {
                        p[i] == t[j] && dp[i + 1][j + 1]
                    }
                }
                ch => ch == t[j] && dp[i + 1][j + 1],
            };
        }
    }
    dp[0][0]
}

fn glob_match_path(pat: &str, rel: &str) -> bool {
    let p_segs: Vec<&str> = pat.split('/').collect();
    let t_segs: Vec<&str> = rel.split('/').collect();
    let (m, n) = (p_segs.len(), t_segs.len());
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[m][n] = true;
    for i in (0..m).rev() {
        if p_segs[i] == "**" {
            dp[i][n] = dp[i + 1][n];
        }
    }
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i][j] = if p_segs[i] == "**" {
                dp[i + 1][j] || dp[i][j + 1]
            } else {
                glob_match_segment(p_segs[i], t_segs[j]) && dp[i + 1][j + 1]
            };
        }
    }
    dp[0][0]
}

fn rule_matches(rule: &GitIgnoreRule, rel_posix: &str, is_dir: bool) -> bool {
    if rule.dir_only && !is_dir {
        return false;
    }
    let sub_rel = if rule.base_dir.is_empty() {
        rel_posix
    } else if let Some(rest) = rel_posix.strip_prefix(&rule.base_dir)
        && let Some(trimmed) = rest.strip_prefix('/')
    {
        trimmed
    } else {
        return false;
    };
    if rule.anchored {
        glob_match_path(&rule.pattern, sub_rel)
    } else if rule.pattern == "**" {
        true
    } else {
        let base = sub_rel.rsplit('/').next().unwrap_or(sub_rel);
        glob_match_segment(&rule.pattern, base)
    }
}

fn is_ignored_by_rules(rules: &[GitIgnoreRule], rel_posix: &str, is_dir: bool) -> bool {
    if rel_posix == ".git" || rel_posix.starts_with(".git/") {
        return false;
    }
    let mut ignored = false;
    for rule in rules {
        if rule_matches(rule, rel_posix, is_dir) {
            ignored = !rule.negated;
        }
    }
    ignored
}

/// Packs `root` into a `.tar.gz` archive respecting root and nested `.gitignore` rules
/// (wildcards `*`/`?`/`**`, anchored `/`, relative paths, trailing `/`, `!` negation) while
/// strictly preserving `.git/` and never dereferencing symlinks (`K21`).
pub fn pack_dir_preserving_git(root: &Path, limit: usize) -> Result<Vec<u8>, SdkError> {
    let base_rules = parse_gitignore_rules("", "target/\nnode_modules/\n__pycache__/\n.venv/\ndist/\n");
    let enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut tar = tar::Builder::new(enc);
    append_filtered_dir(root, root, "", &base_rules, &mut tar)?;
    let bytes = tar.into_inner()?.finish()?;
    if bytes.len() > limit {
        return Err(SdkError::SnapshotTooLarge {
            limit,
            actual: bytes.len(),
        });
    }
    Ok(bytes)
}

fn append_filtered_dir<W: std::io::Write>(
    root: &Path,
    dir: &Path,
    rel_dir_posix: &str,
    inherited_rules: &[GitIgnoreRule],
    tar: &mut tar::Builder<W>,
) -> Result<(), SdkError> {
    let mut rules = inherited_rules.to_vec();
    if rel_dir_posix != ".git" && !rel_dir_posix.starts_with(".git/") {
        let gi_path = dir.join(".gitignore");
        if let Ok(meta) = std::fs::symlink_metadata(&gi_path)
            && meta.is_file()
            && !meta.file_type().is_symlink()
            && let Ok(raw) = std::fs::read_to_string(&gi_path)
        {
            rules.extend(parse_gitignore_rules(rel_dir_posix, &raw));
        }
    }

    let mut entries: Vec<_> = std::fs::read_dir(dir)?.collect::<Result<_, _>>()?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let rel_posix = if rel_dir_posix.is_empty() {
            name.clone()
        } else {
            format!("{rel_dir_posix}/{name}")
        };
        let is_dir = meta.is_dir();
        if is_ignored_by_rules(&rules, &rel_posix, is_dir) {
            continue;
        }
        if is_dir {
            append_filtered_dir(root, &path, &rel_posix, &rules, tar)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| SdkError::Io(std::io::Error::other(e.to_string())))?;
            tar.append_path_with_name(&path, rel)?;
        }
    }
    Ok(())
}

pub struct JobsApi<'a> {
    client: &'a KaryonClient,
}

impl<'a> JobsApi<'a> {
    pub async fn download_snapshot_to_writer<W: AsyncWrite + Unpin>(
        &self,
        job_id: &str,
        dst: &mut W,
    ) -> Result<SnapshotDownloadReceipt, SdkError> {
        let id = encode_path_segment(job_id);
        self.client
            .download_verified_stream(&format!("/v1/jobs/{id}/archive/snapshot"), dst)
            .await
    }

    pub async fn download_snapshot_to_file(
        &self,
        job_id: &str,
        path: &Path,
    ) -> Result<SnapshotDownloadReceipt, SdkError> {
        let id = encode_path_segment(job_id);
        self.client
            .download_verified_file(&format!("/v1/jobs/{id}/archive/snapshot"), path)
            .await
    }

    pub async fn retry_lost(
        &self,
        job_id: &str,
        replacement_parent_id: Option<&CapsuleId>,
    ) -> Result<JobRunRecord, SdkError> {
        let id = encode_path_segment(job_id);
        let body = match replacement_parent_id {
            Some(parent) => serde_json::json!({ "parentCapsuleId": parent }),
            None => serde_json::json!({}),
        };
        self.client
            .request_idempotent_json(
                reqwest::Method::POST,
                &format!("/v1/jobs/{id}/retry"),
                Some(&body),
            )
            .await
    }

    pub async fn submit_with_key(
        &self,
        req_body: &SubmitJobRequest,
        idempotency_key: &str,
    ) -> Result<JobRunRecord, SdkError> {
        let resp = self
            .client
            .send_with_failover(!idempotency_key.trim().is_empty(), |base| {
                self.client
                    .http
                    .post(format!("{base}/v1/jobs"))
                    .header("Idempotency-Key", idempotency_key)
                    .json(req_body)
            })
            .await?;
        Ok(resp.json().await?)
    }

    pub async fn get(&self, job_id: &str) -> Result<JobRunRecord, SdkError> {
        let resp = self
            .client
            .send_with_failover(true, |base| {
                self.client.http.get(format!("{base}/v1/jobs/{job_id}"))
            })
            .await?;
        Ok(resp.json().await?)
    }

    pub async fn list(&self) -> Result<Vec<JobRunRecord>, SdkError> {
        let resp = self
            .client
            .send_with_failover(true, |base| self.client.http.get(format!("{base}/v1/jobs")))
            .await?;
        Ok(resp.json().await?)
    }

    pub async fn events_since(
        &self,
        job_id: &str,
        after_seq: u64,
    ) -> Result<Vec<JobEvent>, SdkError> {
        let resp = self
            .client
            .send_with_failover(true, |base| {
                self.client
                    .http
                    .get(format!("{base}/v1/jobs/{job_id}/events"))
                    .header("Last-Event-ID", after_seq.to_string())
            })
            .await?;
        let raw = resp.text().await?;
        let mut out = Vec::new();
        for frame in parse_sse_frames(&raw) {
            if !frame.data.trim().is_empty() {
                out.push(serde_json::from_str::<JobEvent>(&frame.data)?);
            }
        }
        Ok(out)
    }

    pub async fn archive(&self, job_id: &str) -> Result<JobArchiveResponse, SdkError> {
        let resp = self
            .client
            .send_with_failover(true, |base| {
                self.client
                    .http
                    .get(format!("{base}/v1/jobs/{job_id}/archive"))
            })
            .await?;
        Ok(resp.json().await?)
    }
}

/// Official `AgentService` REST & signed-webhook API client (`client.services()`, Ticket 09).
pub struct ServicesApi<'a> {
    client: &'a KaryonClient,
}

fn hmac_sha256_hex(secret: &[u8], data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut key_block = [0u8; 64];
    if secret.len() > 64 {
        let hashed = Sha256::digest(secret);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    hex::encode(outer.finalize())
}

impl<'a> ServicesApi<'a> {
    pub async fn create(&self, body: &Value) -> Result<Value, SdkError> {
        let resp = self
            .client
            .send_with_failover(false, |base| {
                self.client
                    .http
                    .post(format!("{base}/v1/services"))
                    .json(body)
            })
            .await?;
        Ok(resp.json().await?)
    }

    pub async fn list(&self) -> Result<Vec<Value>, SdkError> {
        let resp = self
            .client
            .send_with_failover(true, |base| {
                self.client.http.get(format!("{base}/v1/services"))
            })
            .await?;
        Ok(resp.json().await?)
    }

    pub async fn get(&self, service_id: &str) -> Result<Value, SdkError> {
        let resp = self
            .client
            .send_with_failover(true, |base| {
                self.client
                    .http
                    .get(format!("{base}/v1/services/{service_id}"))
            })
            .await?;
        Ok(resp.json().await?)
    }

    pub async fn delete(&self, service_id: &str) -> Result<(), SdkError> {
        let _ = self
            .client
            .send_with_failover(false, |base| {
                self.client
                    .http
                    .delete(format!("{base}/v1/services/{service_id}"))
            })
            .await?;
        Ok(())
    }

    /// Sends a signed HMAC-SHA256 webhook event (`POST /v1/services/{id}/events`), retrying
    /// safely across server replicas thanks to `(service_id, event_id)` idempotency!
    pub async fn ingest_webhook(
        &self,
        service_id: &str,
        webhook_secret: &str,
        event_id: &str,
        payload: &Value,
    ) -> Result<Value, SdkError> {
        let raw = serde_json::to_vec(&serde_json::json!({
            "eventId": event_id,
            "payload": payload,
        }))?;
        let sig = format!("sha256={}", hmac_sha256_hex(webhook_secret.as_bytes(), &raw));
        let resp = self
            .client
            .send_with_failover(true, |base| {
                self.client
                    .http
                    .post(format!("{base}/v1/services/{service_id}/events"))
                    .header("Content-Type", "application/json")
                    .header("X-Karyon-Signature", &sig)
                    .body(raw.clone())
            })
            .await?;
        Ok(resp.json().await?)
    }
}

pub struct ApprovalsApi<'a> {
    client: &'a KaryonClient,
}

impl<'a> ApprovalsApi<'a> {
    pub async fn list(&self, job_id: Option<&str>) -> Result<Vec<ParkedJobApproval>, SdkError> {
        let resp = self
            .client
            .send_with_failover(true, |base| {
                let mut rb = self.client.http.get(format!("{base}/v1/approvals"));
                if let Some(jid) = job_id {
                    rb = rb.query(&[("jobId", jid)]);
                }
                rb
            })
            .await?;
        Ok(resp.json().await?)
    }

    pub async fn park(
        &self,
        capsule_id: &CapsuleId,
        capability_id: &str,
        scope: &GrantScope,
        job_id: Option<&str>,
    ) -> Result<ApprovalRequest, SdkError> {
        let resp = self
            .client
            .send_with_failover(false, |base| {
                self.client
                    .http
                    .post(format!("{base}/v1/approvals"))
                    .json(&serde_json::json!({
                        "capsuleId": capsule_id.0,
                        "capabilityId": capability_id,
                        "scope": scope,
                        "jobId": job_id,
                    }))
            })
            .await?;
        Ok(resp.json().await?)
    }

    pub async fn wait_for_request(
        &self,
        job_id: &str,
        timeout: Duration,
    ) -> Result<ParkedJobApproval, SdkError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let items = self.list(Some(job_id)).await?;
            if let Some(pending) = items
                .into_iter()
                .find(|a| a.request.status == karyon_schema::ApprovalStatus::Pending)
            {
                return Ok(pending);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(SdkError::Timeout(format!(
                    "pending approval for job '{job_id}'"
                )));
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }

    pub async fn approve_scoped(
        &self,
        approval_id: &str,
        scope_override: Option<&GrantScope>,
    ) -> Result<CapabilityGrant, SdkError> {
        let resp = self
            .client
            .send_with_failover(false, |base| {
                self.client
                    .http
                    .post(format!("{base}/v1/approvals/{approval_id}/approve"))
                    .json(&serde_json::json!({
                        "scopeOverride": scope_override,
                    }))
            })
            .await?;
        let val: Value = resp.json().await?;
        Ok(serde_json::from_value(val["grant"].clone())?)
    }

    pub async fn deny(&self, approval_id: &str) -> Result<ApprovalRequest, SdkError> {
        let resp = self
            .client
            .send_with_failover(false, |base| {
                self.client
                    .http
                    .post(format!("{base}/v1/approvals/{approval_id}/deny"))
            })
            .await?;
        Ok(resp.json().await?)
    }
}

pub struct BudgetsApi<'a> {
    client: &'a KaryonClient,
}

impl<'a> BudgetsApi<'a> {
    /// Send one write. If its acknowledgement is lost, try a linearizable read
    /// without submitting another write. An absent result can still commit later.
    pub async fn create_pool(&self, spec: &BudgetPoolSpec) -> Result<BudgetPoolState, SdkError> {
        match self.write_pools("/v1/budget-pools", spec).await? {
            Some(pool) => self.verify_pool(spec, pool),
            None => self.reconcile_pool(spec).await,
        }
    }

    /// Create or match up to 1,024 distinct pools atomically, in request order.
    /// A lost acknowledgement triggers reads only. The entire batch must match.
    pub async fn create_pools(
        &self,
        specs: &[BudgetPoolSpec],
    ) -> Result<Vec<BudgetPoolState>, SdkError> {
        #[derive(Serialize)]
        struct Request<'a> {
            pools: &'a [BudgetPoolSpec],
        }
        #[derive(Deserialize)]
        struct Response {
            pools: Vec<BudgetPoolState>,
        }

        if !(1..=1024).contains(&specs.len()) {
            return Err(SdkError::Api {
                status: 400,
                message: "expected 1 to 1024 pools".into(),
            });
        }
        let mut seen = std::collections::HashSet::with_capacity(specs.len());
        if specs.iter().any(|spec| !seen.insert(&spec.pool_id)) {
            return Err(SdkError::Api {
                status: 400,
                message: "duplicate poolId".into(),
            });
        }
        let unknown = || SdkError::BudgetPoolBatchOutcomeUnknown {
            pool_ids: specs.iter().map(|s| s.pool_id.0.clone()).collect(),
        };
        let reply: Option<Response> = self
            .write_pools("/v1/budget-pools:batch", &Request { pools: specs })
            .await?;
        let pools = match reply {
            Some(response) if response.pools.len() == specs.len() => response.pools,
            Some(_) => return Err(unknown()),
            None => {
                let mut pools = Vec::with_capacity(specs.len());
                for spec in specs {
                    pools.push(self.get_pool(&spec.pool_id.0).await.map_err(|_| unknown())?);
                }
                pools
            }
        };
        pools
            .into_iter()
            .zip(specs)
            .map(|(pool, spec)| {
                self.verify_pool(spec, pool).map_err(|err| match err {
                    SdkError::BudgetPoolOutcomeUnknown { .. } => unknown(),
                    other => other,
                })
            })
            .collect()
    }

    async fn write_pools<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: &impl Serialize,
    ) -> Result<Option<T>, SdkError> {
        let result = self
            .client
            .send_with_failover(false, |base| {
                self.client.http.post(format!("{base}{path}")).json(body)
            })
            .await;
        let result = match result {
            Ok(resp) => resp.json::<T>().await.map_err(SdkError::from),
            Err(err) => Err(err),
        };
        match result {
            Ok(reply) => Ok(Some(reply)),
            Err(SdkError::Transport(_) | SdkError::Api { status: 500..=599, .. }) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Resolve a lost response by the caller's original business identity.
    /// A failed lookup or 404 is not proof that the original request rolled back.
    pub async fn reconcile_pool(&self, spec: &BudgetPoolSpec) -> Result<BudgetPoolState, SdkError> {
        let pool = self.get_pool(&spec.pool_id.0).await.map_err(|_| {
            SdkError::BudgetPoolOutcomeUnknown { pool_id: spec.pool_id.0.clone() }
        })?;
        self.verify_pool(spec, pool)
    }

    fn verify_pool(&self, spec: &BudgetPoolSpec, pool: BudgetPoolState) -> Result<BudgetPoolState, SdkError> {
        if pool.pool_id != spec.pool_id || pool.namespace != self.client.namespace {
            return Err(SdkError::BudgetPoolOutcomeUnknown { pool_id: spec.pool_id.0.clone() });
        }
        if pool.max_cost_micro_usd != spec.max_cost_micro_usd || pool.pricing_version != spec.pricing_version {
            return Err(SdkError::Api {
                status: 409,
                message: "poolId already bound to different creation parameters".into(),
            });
        }
        Ok(pool)
    }

    pub async fn get_pool(&self, pool_id: &str) -> Result<BudgetPoolState, SdkError> {
        if pool_id.trim().is_empty() || matches!(pool_id, "." | "..") {
            return Err(SdkError::Api { status: 400, message: "invalid poolId".into() });
        }
        let pool_id = encode_path_segment(pool_id);
        let resp = self
            .client
            .send_with_failover(true, |base| {
                self.client
                    .http
                    .get(format!("{base}/v1/budget-pools/{pool_id}"))
            })
            .await?;
        Ok(resp.json().await?)
    }
}

pub struct BlackboardApi<'a> {
    client: &'a KaryonClient,
}

impl<'a> BlackboardApi<'a> {
    pub async fn acquire_lease(
        &self,
        lease_key: &str,
        holder_capsule_id: &CapsuleId,
        holder_epoch: Epoch,
        ttl_ms: u64,
    ) -> Result<BlackboardLease, SdkError> {
        let resp = self
            .client
            .send_with_failover(false, |base| {
                self.client
                    .http
                    .post(format!("{base}/v1/blackboard/leases"))
                    .json(&serde_json::json!({
                        "leaseKey": lease_key,
                        "holderCapsuleId": holder_capsule_id.0,
                        "holderEpoch": holder_epoch.0,
                        "ttlMs": ttl_ms,
                    }))
            })
            .await?;
        Ok(resp.json().await?)
    }

    pub async fn get(&self, key: &str) -> Result<BlackboardEntry, SdkError> {
        let resp = self
            .client
            .send_with_failover(true, |base| {
                self.client.http.get(format!("{base}/v1/blackboard/{key}"))
            })
            .await?;
        Ok(resp.json().await?)
    }

    pub async fn put(
        &self,
        key: &str,
        value: Value,
        writer_capsule_id: &CapsuleId,
        writer_epoch: Epoch,
        lease: Option<(&str, u64)>,
    ) -> Result<BlackboardEntry, SdkError> {
        let body = serde_json::json!({
            "value": value,
            "writerCapsuleId": writer_capsule_id.0,
            "writerEpoch": writer_epoch.0,
            "leaseKey": lease.map(|(k, _)| k),
            "fencingToken": lease.map(|(_, t)| t),
        });
        let resp = self
            .client
            .send_with_failover(true, |base| {
                self.client
                    .http
                    .put(format!("{base}/v1/blackboard/{key}"))
                    .json(&body)
            })
            .await?;
        Ok(resp.json().await?)
    }
}

/// Zero-MCP-dependency in-Capsule guest helper (`karyon-guest`) talking local HTTP JSON directly
/// over `/run/karyon/hub.sock` (ADR-0003).
pub mod guest {
    use crate::SdkError;
    use karyon_schema::GrantScope;
    use serde_json::Value;
    use std::path::{Path, PathBuf};

    pub const DEFAULT_HUB_SOCKET: &str = "/run/karyon/hub.sock";

    #[derive(Clone, Debug)]
    pub struct GuestClient {
        socket_path: PathBuf,
    }

    impl Default for GuestClient {
        fn default() -> Self {
            Self::new(DEFAULT_HUB_SOCKET)
        }
    }

    impl GuestClient {
        pub fn new(socket_path: impl AsRef<Path>) -> Self {
            Self {
                socket_path: socket_path.as_ref().to_path_buf(),
            }
        }

        pub fn socket_path(&self) -> &Path {
            &self.socket_path
        }

        #[cfg(unix)]
        pub async fn list_capabilities(&self) -> Result<Value, SdkError> {
            let (status, body) = self.http_uds("GET", "/v1/capabilities", &[]).await?;
            if status >= 400 {
                return Err(SdkError::Api {
                    status,
                    message: String::from_utf8_lossy(&body).into_owned(),
                });
            }
            Ok(serde_json::from_slice(&body)?)
        }

        #[cfg(unix)]
        pub async fn activate_capability(
            &self,
            capability_id: &str,
            scope: Option<&GrantScope>,
        ) -> Result<Value, SdkError> {
            let payload = serde_json::to_vec(&serde_json::json!({
                "capabilityId": capability_id,
                "scope": scope,
            }))?;
            let (status, body) = self
                .http_uds("POST", "/v1/plugins/activate", &payload)
                .await?;
            if status >= 400 {
                return Err(SdkError::Api {
                    status,
                    message: String::from_utf8_lossy(&body).into_owned(),
                });
            }
            Ok(serde_json::from_slice(&body)?)
        }

        #[cfg(unix)]
        async fn http_uds(
            &self,
            method: &str,
            path: &str,
            body: &[u8],
        ) -> Result<(u16, Vec<u8>), SdkError> {
            use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
            let mut stream = tokio::net::UnixStream::connect(&self.socket_path).await?;
            let header = format!(
                "{method} {path} HTTP/1.1\r\nHost: karyon-hub.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            stream.write_all(header.as_bytes()).await?;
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
                .ok_or_else(|| SdkError::GuestProtocol(format!("invalid status: {status_line}")))?;

            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).await?;
                if n == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut out = vec![0u8; content_len];
            if !out.is_empty() {
                reader.read_exact(&mut out).await?;
            }
            Ok((status, out))
        }
    }
}
