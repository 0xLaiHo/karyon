use crate::BrokerError;
use crate::budget::{BudgetError, ControlBudgetClient};
use crate::origin::CapsuleBrokerRegistry;
use crate::quota_slice::{LocalOpDispatchState, QuotaSliceManager, find_slice_manager_for_op};
use crate::redact::scrub_string;
use crate::upstream_proxy::{HostProxies, UpstreamClients};
use crate::vault::Vault;
use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, post};
use bytes::Bytes;
use futures::StreamExt;
use karyon_schema::{
    BudgetReservationRequest, BudgetSettlementRequest, CapsuleId, Namespace, OperationId,
    PricingCatalog, TokenUsage,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::{Mutex as AsyncMutex, Notify, RwLock, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, warn};
use zeroize::Zeroizing;

pub const LLM_PROXY_PATHS: &[&str] = &[
    "/v1/messages",
    "/v1/responses",
    "/v1/chat/completions",
    "/v1/embeddings",
    "/v1/rerank",
];

/// Chunk-split buffered SSE usage meter (ADR-0009).
///
/// Correctly handles:
/// - Arbitrary TCP / HTTP chunk splits mid-line or mid-UTF-8 character
/// - Anthropic `message_start` + cumulative `message_delta` usage (taking `max`, never double-counting)
/// - OpenAI Chat Completions & Responses API cumulative final `usage`
/// - Incremental `usage_delta` / `delta_usage` chunks (additive)
/// - Mid-stream drops with no confirmed usage (`current_usage() == None`, leaving budget HELD)
#[derive(Debug, Default, Clone)]
pub struct SseUsageMeter {
    line_buf: Vec<u8>,
    model: Option<String>,
    usage: TokenUsage,
    seen_any_usage: bool,
    current_event_type: Option<String>,
}

impl SseUsageMeter {
    pub fn new(initial_model: Option<String>) -> Self {
        Self {
            model: initial_model,
            ..Self::default()
        }
    }

    pub fn feed_chunk(&mut self, chunk: &[u8]) {
        self.line_buf.extend_from_slice(chunk);
        while let Some(pos) = self.line_buf.iter().position(|&b| b == b'\n') {
            let mut raw_line = self.line_buf.drain(..=pos).collect::<Vec<u8>>();
            if raw_line.last() == Some(&b'\n') {
                raw_line.pop();
            }
            if raw_line.last() == Some(&b'\r') {
                raw_line.pop();
            }
            let line = String::from_utf8_lossy(&raw_line);
            self.process_line(&line);
        }
    }

    pub fn finish(&mut self) {
        if !self.line_buf.is_empty() {
            let mut raw_line = std::mem::take(&mut self.line_buf);
            if raw_line.last() == Some(&b'\r') {
                raw_line.pop();
            }
            let line = String::from_utf8_lossy(&raw_line);
            self.process_line(&line);
        }
    }

    fn process_line(&mut self, line: &str) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            self.current_event_type = None;
            return;
        }
        if trimmed.starts_with(':') {
            return;
        }
        if let Some(ev) = trimmed.strip_prefix("event:") {
            self.current_event_type = Some(ev.trim().to_owned());
            return;
        }
        let Some(data_raw) = trimmed.strip_prefix("data:") else {
            return;
        };
        let data = data_raw.trim();
        if data.is_empty() || data == "[DONE]" {
            return;
        }
        let Ok(val) = serde_json::from_str::<Value>(data) else {
            return;
        };
        self.ingest_json_event(&val);
    }

    fn ingest_json_event(&mut self, val: &Value) {
        if let Some(m) = val
            .get("model")
            .and_then(Value::as_str)
            .or_else(|| {
                val.get("message")
                    .and_then(|m| m.get("model"))
                    .and_then(Value::as_str)
            })
            .or_else(|| {
                val.get("response")
                    .and_then(|r| r.get("model"))
                    .and_then(Value::as_str)
            })
        {
            self.model = Some(m.to_owned());
        }

        let kind = val
            .get("type")
            .and_then(Value::as_str)
            .or(self.current_event_type.as_deref());

        // 1. Explicit incremental delta usage format (additive)
        if let Some(delta_usage) = val
            .get("usage_delta")
            .or_else(|| val.get("delta_usage"))
            .or_else(|| {
                if kind == Some("usage_delta") {
                    val.get("usage")
                } else {
                    None
                }
            })
            && let Some(u) = parse_usage_object(delta_usage)
        {
            self.usage.input_tokens = self.usage.input_tokens.saturating_add(u.input_tokens);
            self.usage.cached_input_tokens = self
                .usage
                .cached_input_tokens
                .saturating_add(u.cached_input_tokens);
            self.usage.output_tokens = self.usage.output_tokens.saturating_add(u.output_tokens);
            self.seen_any_usage = true;
            return;
        }

        // 2. Anthropic `message_start`: carries initial input + cached + initial output tokens
        if kind == Some("message_start")
            && let Some(msg_usage) = val.get("message").and_then(|m| m.get("usage"))
            && let Some(u) = parse_usage_object(msg_usage)
        {
            self.merge_cumulative(u);
            return;
        }

        // 3. Anthropic `message_delta`: carries CUMULATIVE output_tokens (and optional cumulative input)
        // NEVER add on top of previous message_delta — always take max to prevent double-counting!
        if kind == Some("message_delta")
            && let Some(u_obj) = val.get("usage")
            && let Some(u) = parse_usage_object(u_obj)
        {
            self.merge_cumulative(u);
            return;
        }

        // 4. OpenAI Responses API `response.completed` / `response.done` or Chat Completions final `usage`
        if let Some(u_obj) = val
            .get("response")
            .and_then(|r| r.get("usage"))
            .or_else(|| val.get("usage"))
            && let Some(u) = parse_usage_object(u_obj)
        {
            self.merge_cumulative(u);
        }
    }

    fn merge_cumulative(&mut self, reported: TokenUsage) {
        self.usage.input_tokens = self.usage.input_tokens.max(reported.input_tokens);
        self.usage.cached_input_tokens = self
            .usage
            .cached_input_tokens
            .max(reported.cached_input_tokens);
        self.usage.output_tokens = self.usage.output_tokens.max(reported.output_tokens);
        self.seen_any_usage = true;
    }

    pub fn current_usage(&self) -> Option<TokenUsage> {
        self.seen_any_usage.then_some(self.usage)
    }

    pub fn model(&self) -> Option<&str> {
        self.model.as_deref()
    }

    pub fn estimated_micro_usd(
        &self,
        catalog: &PricingCatalog,
        fallback_model: &str,
    ) -> Option<u64> {
        let usage = self.current_usage()?;
        let model = self.model.as_deref().unwrap_or(fallback_model);
        Some(catalog.estimate_micro_usd(model, &usage))
    }
}

pub fn extract_usage_from_json(val: &Value) -> Option<TokenUsage> {
    let usage_obj = val
        .get("usage")
        .or_else(|| val.get("response").and_then(|r| r.get("usage")))
        .or_else(|| val.get("meta").and_then(|m| m.get("billed_units")))?;
    parse_usage_object(usage_obj)
}

fn parse_usage_object(obj: &Value) -> Option<TokenUsage> {
    let map = obj.as_object()?;
    let input_tokens = map
        .get("input_tokens")
        .or_else(|| map.get("prompt_tokens"))
        .or_else(|| map.get("total_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cached_input_tokens = map
        .get("cache_read_input_tokens")
        .or_else(|| map.get("cached_input_tokens"))
        .or_else(|| {
            map.get("prompt_tokens_details")
                .and_then(|d| d.get("cached_tokens"))
        })
        .or_else(|| {
            map.get("input_tokens_details")
                .and_then(|d| d.get("cached_tokens"))
        })
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let output_tokens = map
        .get("output_tokens")
        .or_else(|| map.get("completion_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let has_any_field = map.contains_key("input_tokens")
        || map.contains_key("prompt_tokens")
        || map.contains_key("output_tokens")
        || map.contains_key("completion_tokens")
        || map.contains_key("cache_read_input_tokens")
        || map.contains_key("cached_input_tokens")
        || map.contains_key("total_tokens");

    if !has_any_field {
        return None;
    }

    // For OpenAI where prompt_tokens/input_tokens includes cached_tokens, subtract cached to avoid
    // charging both full input and cached input rates for the same tokens.
    let cached_included_in_input = (map.contains_key("prompt_tokens")
        && map
            .get("prompt_tokens_details")
            .and_then(|d| d.get("cached_tokens"))
            .is_some())
        || (map.contains_key("input_tokens")
            && map
                .get("input_tokens_details")
                .and_then(|d| d.get("cached_tokens"))
                .is_some());
    let non_cached_input = if cached_included_in_input {
        input_tokens.saturating_sub(cached_input_tokens)
    } else {
        input_tokens
    };

    Some(TokenUsage::new(
        non_cached_input,
        cached_input_tokens,
        output_tokens,
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UpstreamAuthScheme {
    Bearer,
    #[serde(alias = "x_api_key")]
    XApiKey,
}

#[derive(Clone, Debug)]
pub struct UpstreamRoute {
    /// Base URL without trailing slash, e.g. `http://127.0.0.1:9000` or `https://api.anthropic.com`.
    pub upstream_base_url: String,
    pub credential_id: String,
    pub auth_scheme: UpstreamAuthScheme,
    pub extra_headers: BTreeMap<String, String>,
}

impl UpstreamRoute {
    pub fn new(
        base_url: impl Into<String>,
        credential_id: impl Into<String>,
        auth_scheme: UpstreamAuthScheme,
    ) -> Self {
        Self {
            upstream_base_url: base_url.into().trim_end_matches('/').to_owned(),
            credential_id: credential_id.into(),
            auth_scheme,
            extra_headers: BTreeMap::new(),
        }
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_headers
            .insert(name.into().to_ascii_lowercase(), value.into());
        self
    }

    fn validate(&self) -> Result<(), BrokerError> {
        let url = &self.upstream_base_url;
        let authority = url
            .strip_prefix("http://")
            .or_else(|| url.strip_prefix("https://"));
        if authority.is_none_or(|rest| rest.is_empty() || rest.starts_with(['/', '?', '#', '\\']))
            || url.contains(['\r', '\n', '\t', '\\'])
            || !reqwest::Url::parse(url).is_ok_and(|parsed| {
                parsed.has_host()
                    && parsed.query().is_none()
                    && parsed.fragment().is_none()
                    && parsed.username().is_empty()
                    && parsed.password().is_none()
            })
        {
            return Err(BrokerError::Upstream("invalid upstream base URL".into()));
        }
        if self.credential_id.trim().is_empty() {
            return Err(BrokerError::Upstream("empty upstream credential ID".into()));
        }
        for (name, value) in &self.extra_headers {
            if !HeaderName::from_bytes(name.as_bytes()).is_ok_and(|n| allowed_extra_header(&n))
                || HeaderValue::from_str(value).is_err()
            {
                return Err(BrokerError::Upstream(format!(
                    "invalid upstream header {name:?}"
                )));
            }
        }
        Ok(())
    }
}

fn allowed_extra_header(name: &HeaderName) -> bool {
    !name.as_str().starts_with("x-karyon-")
        && !matches!(
            name.as_str(),
            "authorization"
                | "x-api-key"
                | "api-key"
                | "x-auth-token"
                | "proxy-authorization"
                | "host"
                | "cookie"
                | "set-cookie"
                | "content-length"
                | "transfer-encoding"
                | "connection"
                | "keep-alive"
                | "upgrade"
                | "te"
                | "trailer"
                | "proxy-authenticate"
                | "proxy-connection"
        )
}

fn valid_provider_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_route_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains("..")
        && path
            .parse::<http::uri::PathAndQuery>()
            .is_ok_and(|p| p.path() == path)
}

fn default_auth(key: &str) -> UpstreamAuthScheme {
    if matches!(key, "anthropic" | "/v1/messages") {
        UpstreamAuthScheme::XApiKey
    } else {
        UpstreamAuthScheme::Bearer
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RouteDefinition {
    upstream_base_url: String,
    credential_id: String,
    auth_scheme: Option<UpstreamAuthScheme>,
    #[serde(default)]
    extra_headers: BTreeMap<String, String>,
}

impl RouteDefinition {
    fn into_route(self, key: &str) -> Result<UpstreamRoute, BrokerError> {
        let mut route = UpstreamRoute::new(
            self.upstream_base_url,
            self.credential_id,
            self.auth_scheme.unwrap_or_else(|| default_auth(key)),
        );
        route.extra_headers = self.extra_headers;
        route.validate()?;
        Ok(route)
    }
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum ConfiguredRoute {
    Provider { provider: String },
    Inline(RouteDefinition),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoutesOverlay {
    #[serde(default)]
    providers: BTreeMap<String, serde_json::Map<String, Value>>,
    #[serde(default)]
    routes: BTreeMap<String, serde_json::Map<String, Value>>,
}

fn invalid_routes_json(error: serde_json::Error) -> BrokerError {
    BrokerError::Upstream(format!("invalid broker routes JSON: {error}"))
}

#[derive(Clone)]
pub struct BrokerProxyConfig {
    pub routes: HashMap<String, UpstreamRoute>,
    pub providers: HashMap<String, UpstreamRoute>,
    pub pricing: PricingCatalog,
    pub min_reservation_micro_usd: u64,
}

impl BrokerProxyConfig {
    pub fn single_upstream(
        upstream_base_url: impl Into<String>,
        credential_id: impl Into<String>,
    ) -> Self {
        let base = upstream_base_url.into();
        let cred = credential_id.into();
        let mut routes = HashMap::new();
        for &path in LLM_PROXY_PATHS {
            routes.insert(
                path.to_owned(),
                UpstreamRoute::new(&base, &cred, default_auth(path)),
            );
        }
        Self {
            routes,
            providers: HashMap::new(),
            pricing: PricingCatalog::default_catalog(),
            min_reservation_micro_usd: 1_000,
        }
    }

    pub fn default_multi_upstream() -> Self {
        let openai = UpstreamRoute::new(
            "https://api.openai.com",
            "openai",
            UpstreamAuthScheme::Bearer,
        );
        let anthropic = UpstreamRoute::new(
            "https://api.anthropic.com",
            "anthropic",
            UpstreamAuthScheme::XApiKey,
        )
        .with_header("anthropic-version", "2023-06-01");
        Self::single_upstream(&openai.upstream_base_url, &openai.credential_id)
            .with_route("/v1/messages", anthropic.clone())
            .with_provider("anthropic", anthropic)
            .with_provider("openai", openai)
    }

    pub fn with_provider(mut self, name: impl Into<String>, route: UpstreamRoute) -> Self {
        self.providers.insert(name.into(), route);
        self
    }

    pub fn with_route(mut self, path: impl Into<String>, route: UpstreamRoute) -> Self {
        self.routes.insert(path.into(), route);
        self
    }

    pub fn resolve_route(&self, incoming_path: &str) -> Option<(&UpstreamRoute, String)> {
        if let Some(route) = self.routes.get(incoming_path) {
            return Some((route, incoming_path.to_owned()));
        }
        let (provider, rest) = incoming_path.strip_prefix("/providers/")?.split_once('/')?;
        let forwarded = format!("/{rest}");
        if !valid_provider_name(provider) || !LLM_PROXY_PATHS.contains(&forwarded.as_str()) {
            return None;
        }
        Some((self.providers.get(provider)?, forwarded))
    }

    pub fn from_json_str(raw: &str) -> Result<Self, BrokerError> {
        let mut config = Self::default_multi_upstream();
        config.apply_overlay(raw, &mut default_provider_bindings())?;
        Ok(config)
    }

    fn apply_overlay(
        &mut self,
        raw: &str,
        bindings: &mut HashMap<String, String>,
    ) -> Result<(), BrokerError> {
        // Serde also accepts positional arrays for structs. The on-disk format is an object.
        if !raw.trim_start().starts_with('{') {
            return Err(BrokerError::Upstream(
                "broker routes must be a JSON object".into(),
            ));
        }
        let overlay: RoutesOverlay = serde_json::from_str(raw).map_err(invalid_routes_json)?;
        for (name, definition) in overlay.providers {
            if !valid_provider_name(&name) {
                return Err(BrokerError::Upstream(format!(
                    "invalid provider name {name:?}"
                )));
            }
            let definition: RouteDefinition =
                serde_json::from_value(Value::Object(definition)).map_err(invalid_routes_json)?;
            let route = definition.into_route(&name)?;
            self.providers.insert(name, route);
        }
        for (path, definition) in overlay.routes {
            if !valid_route_path(&path) {
                return Err(BrokerError::Upstream(format!(
                    "invalid route path {path:?}"
                )));
            }
            match serde_json::from_value(Value::Object(definition)).map_err(invalid_routes_json)? {
                ConfiguredRoute::Provider { provider } => {
                    bindings.insert(path, provider);
                }
                ConfiguredRoute::Inline(definition) => {
                    bindings.remove(&path);
                    let route = definition.into_route(&path)?;
                    self.routes.insert(path, route);
                }
            }
        }
        self.resolve_bindings(bindings)
    }

    fn resolve_bindings(&mut self, bindings: &HashMap<String, String>) -> Result<(), BrokerError> {
        for (path, provider) in bindings {
            let route = self.providers.get(provider).ok_or_else(|| {
                BrokerError::Upstream(format!("unknown provider {provider:?} for route {path:?}"))
            })?;
            self.routes.insert(path.clone(), route.clone());
        }
        Ok(())
    }

    pub fn load_from_env_and_dir(state_dir: &Path) -> Result<Self, BrokerError> {
        Self::load_from_sources(state_dir, |name| std::env::var(name).ok())
    }

    pub fn load_from_sources<F>(state_dir: &Path, env: F) -> Result<Self, BrokerError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let env = |name: &str| env(name).filter(|v| !v.is_empty());
        let mut config = Self::default_multi_upstream();
        let mut bindings = default_provider_bindings();
        let base = env("KARYON_LLM_UPSTREAM");
        let cred = env("KARYON_LLM_CREDENTIAL");
        if base.is_some() || cred.is_some() {
            config.routes = Self::single_upstream(
                base.as_deref().unwrap_or("https://api.openai.com"),
                cred.as_deref().unwrap_or("openai"),
            )
            .routes;
            for route in config.routes.values() {
                route.validate()?;
            }
            bindings.clear();
        }
        let default_file = state_dir.join("broker-routes.json");
        let explicit_file = env("KARYON_BROKER_ROUTES_FILE");
        let file = explicit_file
            .as_ref()
            .map(Path::new)
            .unwrap_or(&default_file);
        match std::fs::read_to_string(file) {
            Ok(raw) => config.apply_overlay(&raw, &mut bindings)?,
            Err(e) if explicit_file.is_none() && e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(BrokerError::Upstream(format!(
                    "read broker routes {}: {e}",
                    file.display()
                )));
            }
        }
        if let Some(raw) = env("KARYON_BROKER_ROUTES_JSON") {
            config.apply_overlay(&raw, &mut bindings)?;
        }
        for (provider, prefix) in [
            ("anthropic", "KARYON_ANTHROPIC"),
            ("openai", "KARYON_OPENAI"),
        ] {
            let base = env(&format!("{prefix}_UPSTREAM"));
            let cred = env(&format!("{prefix}_CREDENTIAL"));
            if base.is_none() && cred.is_none() {
                continue;
            }
            let apply = |route: &mut UpstreamRoute| {
                if let Some(base) = &base {
                    route.upstream_base_url = base.trim_end_matches('/').to_owned();
                }
                if let Some(cred) = &cred {
                    route.credential_id.clone_from(cred);
                }
                route.auth_scheme = default_auth(provider);
                route.validate()
            };
            let named = config
                .providers
                .get_mut(provider)
                .ok_or_else(|| BrokerError::Upstream(format!("missing provider {provider}")))?;
            apply(named)?;
            for (path, name) in default_provider_bindings() {
                if name == provider
                    && let Some(exact) = config.routes.get_mut(&path)
                {
                    // A legacy or inline exact route can have its own URL or credential ID.
                    apply(exact)?;
                    bindings.remove(&path);
                }
            }
        }
        config.resolve_bindings(&bindings)?;
        Ok(config)
    }
}

fn default_provider_bindings() -> HashMap<String, String> {
    LLM_PROXY_PATHS
        .iter()
        .map(|&path| {
            let provider = if path == "/v1/messages" {
                "anthropic"
            } else {
                "openai"
            };
            (path.to_owned(), provider.to_owned())
        })
        .collect()
}

fn join_upstream_url(base_url: &str, forwarded_path: &str) -> String {
    let base = base_url.trim_end_matches('/');
    if let Some(rest) = forwarded_path.strip_prefix("/v1/")
        && base
            .split_once("://")
            .is_some_and(|(_, address)| address.ends_with("/v1"))
    {
        return format!("{base}/{rest}");
    }
    format!("{base}{forwarded_path}")
}

struct BoundProxyListener {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

const MAX_CACHED_DISPATCH_ENTRIES: usize = 4_096;
const MAX_CACHED_SSE_REPLAY_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone)]
enum OpDispatchState {
    InFlight(Arc<Notify>),
    Completed {
        status: u16,
        content_type: String,
        body: Bytes,
    },
    FailedAmbiguous,
}

#[derive(Clone)]
struct OpDispatchEntry {
    request_digest: [u8; 32],
    state: OpDispatchState,
}

type OpDispatchMap = Arc<AsyncMutex<HashMap<(Namespace, OperationId), OpDispatchEntry>>>;

fn slice_manager_for_op(
    manager: &Option<Arc<QuotaSliceManager>>,
    key: &(Namespace, OperationId),
) -> Option<Arc<QuotaSliceManager>> {
    manager
        .clone()
        .or_else(|| find_slice_manager_for_op(&key.0, &key.1))
}

async fn persist_ambiguous_outcome(
    manager: &Option<Arc<QuotaSliceManager>>,
    dispatches: &OpDispatchMap,
    key: &(Namespace, OperationId),
    request_digest: [u8; 32],
    notify: &Notify,
    reason: &str,
) {
    if let Some(quota) = slice_manager_for_op(manager, key) {
        match quota.mark_operation_ambiguous(&key.0, &key.1, request_digest, reason) {
            Ok(Some(op)) if !op.settled => {
                if let Err(error) = quota.report_pending_unknown_spends().await {
                    debug!(op = %key.1, %error, "unknown spend remains journaled for reconciliation");
                }
            }
            Err(error) => {
                warn!(op = %key.1, %error, "failed to journal ambiguous dispatch; reservation remains held")
            }
            _ => {}
        }
    }
    dispatches.lock().await.insert(
        key.clone(),
        OpDispatchEntry {
            request_digest,
            state: OpDispatchState::FailedAmbiguous,
        },
    );
    notify.notify_waiters();
}

/// Trusted-origin per-Capsule LLM Proxy Server (ADR-0003, ADR-0009).
///
/// Each Capsule gets its own physically bound listener tied to a single `CapsuleId`.
/// Guest `kry_cap_` tokens are verified against the listener's bound `CapsuleId`, `Namespace`,
/// `BudgetPoolId`, and `Epoch` (copied parent tokens submitted on a child listener are rejected
/// with `403 Forbidden` BEFORE any budget reservation or upstream contact). Host-only upstream
/// credentials are injected solely on the outbound leg from the encrypted `Vault`.
pub struct BrokerProxyServer {
    registry: Arc<CapsuleBrokerRegistry>,
    vault: Arc<Vault>,
    budget: ControlBudgetClient,
    config: Arc<BrokerProxyConfig>,
    http_client: Arc<UpstreamClients>,
    dispatches: OpDispatchMap,
    slice_manager: Option<Arc<QuotaSliceManager>>,
    listeners: RwLock<HashMap<CapsuleId, BoundProxyListener>>,
    transparent_listener: RwLock<Option<BoundProxyListener>>,
    #[cfg(unix)]
    unix_listeners: RwLock<HashMap<CapsuleId, JoinHandle<()>>>,
}

#[derive(Clone)]
struct CapsuleListenerState {
    bound_capsule_id: Option<CapsuleId>,
    registry: Arc<CapsuleBrokerRegistry>,
    vault: Arc<Vault>,
    budget: ControlBudgetClient,
    config: Arc<BrokerProxyConfig>,
    http_client: Arc<UpstreamClients>,
    dispatches: OpDispatchMap,
    slice_manager: Option<Arc<QuotaSliceManager>>,
}

impl BrokerProxyServer {
    pub fn new(
        registry: Arc<CapsuleBrokerRegistry>,
        vault: Arc<Vault>,
        budget: ControlBudgetClient,
        config: BrokerProxyConfig,
    ) -> Result<Self, BrokerError> {
        let http_client = Arc::new(UpstreamClients::new(HostProxies::from_env())?);
        Ok(Self {
            registry,
            vault,
            budget,
            config: Arc::new(config),
            http_client,
            dispatches: Arc::new(AsyncMutex::new(HashMap::new())),
            slice_manager: None,
            listeners: RwLock::new(HashMap::new()),
            transparent_listener: RwLock::new(None),
            #[cfg(unix)]
            unix_listeners: RwLock::new(HashMap::new()),
        })
    }

    pub fn with_slice_manager(mut self, quota: Arc<QuotaSliceManager>) -> Self {
        self.slice_manager = Some(quota);
        self
    }

    #[cfg(unix)]
    pub(crate) async fn bind_capsule_socket(
        &self,
        capsule_id: &CapsuleId,
        path: &std::path::Path,
    ) -> Result<(), BrokerError> {
        let mut listeners = self.unix_listeners.write().await;
        if listeners.contains_key(capsule_id) {
            return Ok(());
        }
        if path.exists() {
            std::fs::remove_file(path)?;
        }
        let listener = tokio::net::UnixListener::bind(path)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
        let state = CapsuleListenerState {
            bound_capsule_id: Some(capsule_id.clone()),
            slice_manager: self.slice_manager.clone(),
            registry: self.registry.clone(),
            vault: self.vault.clone(),
            budget: self.budget.clone(),
            config: self.config.clone(),
            http_client: self.http_client.clone(),
            dispatches: self.dispatches.clone(),
        };
        let app = Self::bound_router(state);
        listeners.insert(
            capsule_id.clone(),
            tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            }),
        );
        Ok(())
    }

    fn bound_router(state: CapsuleListenerState) -> Router {
        Self::proxy_router(state, post(handle_llm_proxy))
    }

    fn proxy_router(
        state: CapsuleListenerState,
        handler: MethodRouter<CapsuleListenerState>,
    ) -> Router {
        let mut app = Router::new()
            .without_v07_checks()
            .route("/providers/{provider}/{*subpath}", handler.clone());
        for path in LLM_PROXY_PATHS {
            app = app.route(path, handler.clone());
        }
        for path in state.config.routes.keys().map(String::as_str) {
            if !LLM_PROXY_PATHS.contains(&path) && valid_route_path(path) {
                // Axum uses braces for capture syntax; configured paths must stay literal.
                let literal = path.replace('{', "{{").replace('}', "}}");
                app = app.route(&literal, handler.clone());
            }
        }
        // Unknown POST paths, including malformed provider paths, still authenticate on the
        // physical origin before returning unsupported_route.
        let fallback = handler
            .fallback(|| async { StatusCode::NOT_FOUND })
            .with_state(state.clone());
        app.fallback_service(fallback).with_state(state)
    }

    pub async fn spawn_capsule_listener(
        &self,
        capsule_id: CapsuleId,
    ) -> Result<SocketAddr, BrokerError> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        let state = CapsuleListenerState {
            bound_capsule_id: Some(capsule_id.clone()),
            slice_manager: self.slice_manager.clone(),
            registry: self.registry.clone(),
            vault: self.vault.clone(),
            budget: self.budget.clone(),
            config: self.config.clone(),
            http_client: self.http_client.clone(),
            dispatches: self.dispatches.clone(),
        };

        let app = Self::bound_router(state);

        let mut map = self.listeners.write().await;
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let old = map.insert(capsule_id, BoundProxyListener { addr, task });
        drop(map);
        if let Some(old) = old {
            Self::stop_listeners(&mut [old.task]).await;
        }
        Ok(addr)
    }

    /// Starts a shared host TCP listener for kernel-eBPF transparently steered Capsule traffic
    /// (`cgroup/connect4` -> host `100.64.x.1:<port>`). Physical origin identity is derived
    /// directly from the kernel TCP peer source IP (`ConnectInfo<SocketAddr>`) mapped via
    /// `CapsuleBrokerRegistry::register_source_ip_origin`, so a copied parent `Capsule Token`
    /// sent from a child `netns` IP is strictly rejected with `403 Forbidden`.
    pub async fn start_transparent_tcp(
        &self,
        bind_addr: SocketAddr,
    ) -> Result<SocketAddr, BrokerError> {
        let listener = TcpListener::bind(bind_addr).await?;
        let addr = listener.local_addr()?;

        let state = CapsuleListenerState {
            bound_capsule_id: None,
            slice_manager: self.slice_manager.clone(),
            registry: self.registry.clone(),
            vault: self.vault.clone(),
            budget: self.budget.clone(),
            config: self.config.clone(),
            http_client: self.http_client.clone(),
            dispatches: self.dispatches.clone(),
        };

        let app = Self::proxy_router(state, post(handle_transparent_llm_proxy));

        let mut slot = self.transparent_listener.write().await;
        let task = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        let old = slot.replace(BoundProxyListener { addr, task });
        drop(slot);
        if let Some(old) = old {
            Self::stop_listeners(&mut [old.task]).await;
        }
        Ok(addr)
    }

    pub async fn listener_addr(&self, capsule_id: &CapsuleId) -> Option<SocketAddr> {
        self.listeners.read().await.get(capsule_id).map(|l| l.addr)
    }

    pub async fn stop_capsule_listener(&self, capsule_id: &CapsuleId) {
        let mut tasks = Vec::new();
        #[cfg(unix)]
        if let Some(task) = self.unix_listeners.write().await.remove(capsule_id) {
            tasks.push(task);
        }
        if let Some(l) = self.listeners.write().await.remove(capsule_id) {
            tasks.push(l.task);
        }
        Self::stop_listeners(&mut tasks).await;
    }

    /// Wait for every listener to release its router and quota journal references.
    pub async fn shutdown(&self) {
        let mut tasks = Vec::new();
        #[cfg(unix)]
        for (_, task) in self.unix_listeners.write().await.drain() {
            tasks.push(task);
        }
        for (_, listener) in self.listeners.write().await.drain() {
            tasks.push(listener.task);
        }
        if let Some(l) = self.transparent_listener.write().await.take() {
            tasks.push(l.task);
        }
        Self::stop_listeners(&mut tasks).await;
    }

    async fn stop_listeners(tasks: &mut [JoinHandle<()>]) {
        for task in tasks.iter() {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }
    }
}

impl Drop for BrokerProxyServer {
    fn drop(&mut self) {
        #[cfg(unix)]
        for (_, task) in self.unix_listeners.get_mut().drain() {
            task.abort();
        }
        if let Ok(mut map) = self.listeners.try_write() {
            for (_, l) in map.drain() {
                l.task.abort();
            }
        }
        if let Ok(mut slot) = self.transparent_listener.try_write()
            && let Some(l) = slot.take()
        {
            l.task.abort();
        }
    }
}

fn extract_guest_token(headers: &HeaderMap) -> Option<String> {
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        if let Some(tok) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
        {
            return Some(tok.trim().to_owned());
        }
        if !auth.trim().is_empty() {
            return Some(auth.trim().to_owned());
        }
    }
    headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn json_err(status: StatusCode, code: &str, message: &str) -> Response {
    let body = serde_json::json!({
        "error": {
            "code": code,
            "message": message,
        }
    });
    (status, axum::Json(body)).into_response()
}

async fn handle_llm_proxy(
    State(state): State<CapsuleListenerState>,
    req: Request<Body>,
) -> Response {
    let Some(bound_capsule_id) = state.bound_capsule_id.clone() else {
        return json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "missing_bound_origin",
            "listener missing bound capsule origin",
        );
    };
    handle_llm_proxy_for_origin(state, bound_capsule_id, req).await
}

async fn handle_transparent_llm_proxy(
    State(state): State<CapsuleListenerState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request<Body>,
) -> Response {
    let Some(bound_capsule_id) = state.registry.capsule_id_for_source_ip(&peer.ip()).await else {
        return json_err(
            StatusCode::FORBIDDEN,
            "unknown_source_ip_origin",
            &format!(
                "source IP {} is not bound to any active Capsule netns origin",
                peer.ip()
            ),
        );
    };
    handle_llm_proxy_for_origin(state, bound_capsule_id, req).await
}

async fn handle_llm_proxy_for_origin(
    state: CapsuleListenerState,
    bound_capsule_id: CapsuleId,
    req: Request<Body>,
) -> Response {
    let path = req.uri().path().to_owned();
    let headers = req.headers().clone();

    // 1. Extract & verify guest token strictly against THIS physical origin's bound CapsuleId!
    let Some(presented_token) = extract_guest_token(&headers) else {
        return json_err(
            StatusCode::UNAUTHORIZED,
            "missing_capsule_token",
            "missing guest kry_cap_ token",
        );
    };
    let now = now_ms();
    let auth = match state
        .registry
        .authenticate_on_origin(&bound_capsule_id, &presented_token, now)
        .await
    {
        Ok(ok) => ok,
        Err(BrokerError::OriginMismatch { .. } | BrokerError::StaleEpoch { .. }) => {
            return json_err(
                StatusCode::FORBIDDEN,
                "origin_mismatch",
                "capsule token does not match physical listener origin or epoch",
            );
        }
        Err(BrokerError::AdmissionClosed(_)) => {
            return json_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "admission_closed",
                "capsule broker admission is closed",
            );
        }
        Err(BrokerError::OriginNotBound(_)) => {
            return json_err(
                StatusCode::NOT_FOUND,
                "origin_not_bound",
                "capsule broker origin not registered",
            );
        }
        Err(e) => {
            return json_err(
                StatusCode::UNAUTHORIZED,
                "invalid_token",
                &format!("token verification failed: {e}"),
            );
        }
    };

    // 2. Lookup upstream route
    let Some((route, forwarded_path)) = state.config.resolve_route(&path) else {
        return json_err(
            StatusCode::NOT_FOUND,
            "unsupported_route",
            &format!("unsupported proxy path '{path}'"),
        );
    };
    // Claude Code uses this exact query. Keep route lookup path-only and never
    // copy arbitrary guest query parameters to the upstream or dispatch ledger.
    let query_suffix = match (path.as_str(), req.uri().query()) {
        ("/v1/messages", Some("beta=true")) => "?beta=true",
        _ => "",
    };

    // 3. Read request body and inspect model / streaming / conservative reservation
    let body_bytes = match axum::body::to_bytes(req.into_body(), 16 * 1024 * 1024).await {
        Ok(b) => b,
        Err(e) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                "invalid_body",
                &format!("failed to read request body: {e}"),
            );
        }
    };
    let parsed_json: Value = serde_json::from_slice(&body_bytes).unwrap_or(Value::Null);
    let model = parsed_json
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let wants_stream = parsed_json
        .get("stream")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    // K18: ALWAYS compute server-side conservative reservation from payload size, model pricing,
    // and bounded max output tokens; guest `x-karyon-reserve-micro-usd` may only RAISE, never
    // lower the reservation below `server_estimate`.
    let est_input = ((body_bytes.len() as u64) / 3).max(64);
    let is_embedding_or_rerank = matches!(forwarded_path.as_str(), "/v1/embeddings" | "/v1/rerank");
    let max_out = if is_embedding_or_rerank {
        0
    } else {
        parsed_json
            .get("max_tokens")
            .or_else(|| parsed_json.get("max_output_tokens"))
            .or_else(|| parsed_json.get("max_completion_tokens"))
            .and_then(Value::as_u64)
            .unwrap_or(4_096)
            .max(256)
    };
    let server_estimate = state
        .config
        .pricing
        .estimate_micro_usd(&model, &TokenUsage::new(est_input, 0, max_out))
        .max(state.config.min_reservation_micro_usd);
    let guest_reserve_hint = headers
        .get("x-karyon-reserve-micro-usd")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());
    let conservative_max_micro_usd = match guest_reserve_hint {
        Some(hint) => hint.max(server_estimate),
        None => server_estimate,
    };

    let op_id = headers
        .get("x-karyon-operation-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(OperationId::new)
        .unwrap_or_else(|| OperationId::new(format!("op_{}", uuid::Uuid::new_v4().simple())));

    // K19: Single-flight & idempotent dispatch ledger keyed by `(namespace, operation_id)` with
    // request payload SHA-256 verification so replays NEVER double-dispatch to upstream.
    let mut hasher = Sha256::new();
    hasher.update(path.as_bytes());
    hasher.update(query_suffix.as_bytes());
    hasher.update([0u8]);
    hasher.update(&body_bytes);
    let request_digest: [u8; 32] = hasher.finalize().into();
    let op_key = (auth.namespace.clone(), op_id.clone());

    let inflight_notify: Arc<Notify> = loop {
        let wait_notify = {
            let mut map = state.dispatches.lock().await;
            if !map.contains_key(&op_key) {
                if map.len() >= MAX_CACHED_DISPATCH_ENTRIES {
                    map.retain(|_, v| matches!(v.state, OpDispatchState::InFlight(_)));
                }
                if let Some(op) = slice_manager_for_op(&state.slice_manager, &op_key)
                    .and_then(|quota| quota.lookup_op(&op_key.0, &op_key.1))
                    && op.dispatch_state == LocalOpDispatchState::FailedAmbiguous
                {
                    if op
                        .request_digest_hex
                        .is_some_and(|digest| digest != hex::encode(request_digest))
                    {
                        return json_err(
                            StatusCode::CONFLICT,
                            "operation_id_payload_mismatch",
                            "operation id was already used with a different request payload (K19)",
                        );
                    }
                    map.insert(
                        op_key.clone(),
                        OpDispatchEntry {
                            request_digest,
                            state: OpDispatchState::FailedAmbiguous,
                        },
                    );
                }
            }
            if let Some(existing) = map.get(&op_key).cloned() {
                if existing.request_digest != request_digest {
                    return json_err(
                        StatusCode::CONFLICT,
                        "operation_id_payload_mismatch",
                        "operation id was already used with a different request payload (K19)",
                    );
                }
                match existing.state {
                    OpDispatchState::Completed {
                        status,
                        content_type,
                        body,
                    } => {
                        let mut resp = Response::new(Body::from(body));
                        *resp.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
                        if let Ok(hv) = HeaderValue::from_str(&content_type) {
                            resp.headers_mut()
                                .insert(HeaderName::from_static("content-type"), hv);
                        }
                        resp.headers_mut().insert(
                            HeaderName::from_static("x-karyon-idempotent-replay"),
                            HeaderValue::from_static("true"),
                        );
                        return resp;
                    }
                    OpDispatchState::FailedAmbiguous => {
                        return json_err(
                            StatusCode::CONFLICT,
                            "operation_id_ambiguous",
                            "prior dispatch for this operation id had an unconfirmed or aborted outcome; refusing duplicate upstream dispatch (K19)",
                        );
                    }
                    OpDispatchState::InFlight(notify) => notify.notified_owned(),
                }
            } else {
                let notify = Arc::new(Notify::new());
                map.insert(
                    op_key.clone(),
                    OpDispatchEntry {
                        request_digest,
                        state: OpDispatchState::InFlight(notify.clone()),
                    },
                );
                break notify;
            }
        };
        wait_notify.await;
    };

    // Helper closures to finalize `dispatches` entry cleanly before returning.
    let clear_before_upstream =
        |dispatches: &OpDispatchMap, key: &(Namespace, OperationId), notify: &Arc<Notify>| {
            let dispatches = dispatches.clone();
            let key = key.clone();
            let notify = notify.clone();
            async move {
                dispatches.lock().await.remove(&key);
                notify.notify_waiters();
            }
        };

    // 4. Authoritative Control budget reservation BEFORE touching upstream!
    let reservation = match state
        .budget
        .reserve(BudgetReservationRequest {
            namespace: auth.namespace.clone(),
            operation_id: op_id.clone(),
            pool_id: auth.budget_pool_id.clone(),
            capsule_id: auth.capsule_id.clone(),
            epoch: auth.epoch,
            pricing_version: state.config.pricing.version.clone(),
            conservative_max_micro_usd,
        })
        .await
    {
        Ok(r) => r,
        Err(BudgetError::Exceeded(m)) => {
            clear_before_upstream(&state.dispatches, &op_key, &inflight_notify).await;
            return json_err(StatusCode::PAYMENT_REQUIRED, "budget_exceeded", &m);
        }
        Err(BudgetError::Conflict(m)) => {
            clear_before_upstream(&state.dispatches, &op_key, &inflight_notify).await;
            return json_err(StatusCode::CONFLICT, "budget_conflict", &m);
        }
        Err(BudgetError::StaleEpoch(m)) => {
            clear_before_upstream(&state.dispatches, &op_key, &inflight_notify).await;
            return json_err(StatusCode::FORBIDDEN, "stale_epoch", &m);
        }
        Err(BudgetError::AuthorityUnavailable(m)) => {
            clear_before_upstream(&state.dispatches, &op_key, &inflight_notify).await;
            return json_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "budget_authority_unavailable",
                &m,
            );
        }
        Err(e) => {
            clear_before_upstream(&state.dispatches, &op_key, &inflight_notify).await;
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "budget_error",
                &e.to_string(),
            );
        }
    };

    // K19: If the budget ledger reports this `operation_id` is a replay (e.g. after Broker restart
    // when in-memory dispatch cache was empty), NEVER dispatch to upstream a second time!
    if reservation.is_replay {
        persist_ambiguous_outcome(
            &state.slice_manager,
            &state.dispatches,
            &op_key,
            request_digest,
            &inflight_notify,
            "prior reservation has no confirmed dispatch outcome",
        )
        .await;
        return json_err(
            StatusCode::CONFLICT,
            "operation_id_already_reserved",
            "operation id already recorded in budget ledger; refusing duplicate upstream dispatch (K19)",
        );
    }

    // 5. Retrieve host-only upstream secret from encrypted Vault
    let upstream_secret: Zeroizing<String> = match state
        .vault
        .get_api_key(&auth.namespace, &route.credential_id)
    {
        Ok(Some((sec, fp))) => {
            debug!(
                capsule = %auth.capsule_id,
                route = %path,
                credential_fp = %fp,
                "injecting host-only upstream credential"
            );
            sec
        }
        Ok(None) => {
            clear_before_upstream(&state.dispatches, &op_key, &inflight_notify).await;
            return json_err(
                StatusCode::BAD_GATEWAY,
                "missing_upstream_credential",
                "host vault has no configured credential for this route",
            );
        }
        Err(e) => {
            clear_before_upstream(&state.dispatches, &op_key, &inflight_notify).await;
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "vault_error",
                &e.to_string(),
            );
        }
    };

    // 6. Forward request to upstream with guest token stripped, host secret injected, and W3C traceparent propagated
    let incoming_tp = headers
        .get(karyon_schema::TRACEPARENT_HEADER)
        .and_then(|v| v.to_str().ok());
    let trace_ctx = karyon_schema::TraceContext::parse_or_generate(incoming_tp);
    let upstream_tp = trace_ctx.child_span().to_header_value();
    let cred_fp = karyon_schema::audit_secret_fingerprint(upstream_secret.as_str());
    tracing::debug!(
        capsule = %auth.capsule_id,
        namespace = %auth.namespace,
        credential_id = %route.credential_id,
        credential_fingerprint = %cred_fp,
        traceparent = %upstream_tp,
        "broker dispatching upstream LLM request with vaulted credential"
    );

    let mut upstream_url = join_upstream_url(&route.upstream_base_url, &forwarded_path);
    upstream_url.push_str(query_suffix);
    let mut protocol_headers = HeaderMap::new();
    for name in [
        "anthropic-version",
        "anthropic-beta",
        "openai-beta",
        "accept",
    ] {
        for value in headers.get_all(name) {
            let prefix = crate::jwt::CAPSULE_TOKEN_PREFIX.as_bytes();
            if !value
                .as_bytes()
                .windows(prefix.len())
                .any(|part| part == prefix)
            {
                protocol_headers.append(name, value.clone());
            }
        }
    }
    for (name, value) in &route.extra_headers {
        if let Ok(name) = HeaderName::from_bytes(name.as_bytes())
            && allowed_extra_header(&name)
            && !matches!(
                name.as_str(),
                "content-type" | karyon_schema::TRACEPARENT_HEADER
            )
            && !protocol_headers.contains_key(&name)
            && let Ok(value) = HeaderValue::from_str(value)
        {
            protocol_headers.insert(name, value);
        }
    }
    let mut outbound = state
        .http_client
        .for_url(&upstream_url)
        .await
        .post(&upstream_url)
        .headers(protocol_headers)
        .header("content-type", "application/json")
        .header(karyon_schema::TRACEPARENT_HEADER, &upstream_tp)
        .body(body_bytes);

    match route.auth_scheme {
        UpstreamAuthScheme::Bearer => {
            outbound = outbound.header(
                "authorization",
                format!("Bearer {}", upstream_secret.as_str()),
            );
        }
        UpstreamAuthScheme::XApiKey => {
            outbound = outbound.header("x-api-key", upstream_secret.as_str());
        }
    }

    let upstream_resp = match outbound.send().await {
        Ok(r) => r,
        Err(e) => {
            persist_ambiguous_outcome(
                &state.slice_manager,
                &state.dispatches,
                &op_key,
                request_digest,
                &inflight_notify,
                "upstream provider request failed before response",
            )
            .await;
            warn!(
                capsule = %auth.capsule_id,
                op = %op_id,
                error = %scrub_string(&e.to_string(), &[upstream_secret.as_str()]),
                "upstream dispatch failed; keeping budget reservation held for reconciliation"
            );
            return json_err(
                StatusCode::BAD_GATEWAY,
                "upstream_unreachable",
                "upstream provider request failed; reservation held pending reconciliation",
            );
        }
    };

    let status = upstream_resp.status();
    let content_type = upstream_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_owned();
    let is_sse = wants_stream
        || content_type
            .to_ascii_lowercase()
            .contains("text/event-stream");

    if is_sse && status.is_success() {
        let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(32);
        let budget = state.budget.clone();
        let pricing = state.config.pricing.clone();
        let reserved_limit = reservation.reserved_micro_usd;
        let settle_ns = auth.namespace.clone();
        let settle_pool = auth.budget_pool_id.clone();
        let settle_cap = auth.capsule_id.clone();
        let settle_op = op_id.clone();
        let fallback_model = model.clone();
        let secret_copy = upstream_secret;
        let dispatches_c = state.dispatches.clone();
        let slice_manager = state.slice_manager.clone();
        let op_key_c = op_key.clone();
        let notify_c = inflight_notify.clone();
        let ct_copy = content_type.clone();
        let status_u16 = status.as_u16();

        tokio::spawn(async move {
            let mut meter = SseUsageMeter::new(Some(fallback_model.clone()));
            let mut stream = upstream_resp.bytes_stream();
            let mut terminal_error = None;
            let mut replay_buf: Option<Vec<u8>> = Some(Vec::new());
            let mut secret_prefix = Vec::new();

            let mut ambiguous_reason = loop {
                let item = tokio::select! {
                    _ = tx.closed() => break Some("downstream client disconnected mid-SSE stream"),
                    item = stream.next() => item,
                };
                let eof = item.is_none();
                let item = item.unwrap_or(Ok(Bytes::new()));
                match item {
                    Ok(chunk) => {
                        meter.feed_chunk(&chunk);
                        // Abort stream mid-flight if observed metered cost exceeds reserved allowance
                        if let Some(est) = meter.estimated_micro_usd(&pricing, &fallback_model)
                            && est > reserved_limit
                        {
                            warn!(
                                capsule = %settle_cap,
                                op = %settle_op,
                                est,
                                reserved_limit,
                                "aborting SSE stream: metered cost exceeded reservation"
                            );
                            terminal_error =
                                Some("stream aborted: cost exceeded budget reservation");
                            break Some("SSE stream aborted: metered cost exceeded reservation");
                        }
                        let out_chunk =
                            scrub_response_bytes(chunk, &mut secret_prefix, &secret_copy, eof);
                        if let Some(buf) = replay_buf.as_mut() {
                            if buf.len().saturating_add(out_chunk.len())
                                <= MAX_CACHED_SSE_REPLAY_BYTES
                            {
                                buf.extend_from_slice(&out_chunk);
                            } else {
                                replay_buf = None;
                            }
                        }
                        if !out_chunk.is_empty() && tx.send(Ok(out_chunk)).await.is_err() {
                            // Downstream guest disconnected before EOF; outcome ambiguous -> keep held!
                            break Some("downstream client disconnected mid-SSE stream");
                        }
                        if eof {
                            break None;
                        }
                    }
                    Err(e) => {
                        warn!(
                            capsule = %settle_cap,
                            op = %settle_op,
                            error = %e,
                            "upstream SSE stream dropped mid-flight; keeping reservation HELD"
                        );
                        terminal_error = Some("upstream stream interrupted mid-response");
                        break Some("upstream SSE stream interrupted mid-response");
                    }
                }
            };

            if ambiguous_reason.is_none() {
                meter.finish();
                if let Some(actual) = meter.estimated_micro_usd(&pricing, &fallback_model) {
                    let result = budget
                        .settle(BudgetSettlementRequest {
                            namespace: settle_ns,
                            operation_id: settle_op.clone(),
                            pool_id: settle_pool,
                            capsule_id: settle_cap,
                            actual_micro_usd: actual,
                        })
                        .await;
                    if let Err(error) = result {
                        warn!(op = %settle_op, actual, %error, "usage settlement unconfirmed");
                        terminal_error = Some("usage settlement unconfirmed");
                        ambiguous_reason = Some("SSE usage settlement unconfirmed");
                    }
                } else {
                    ambiguous_reason = Some("SSE stream ended without confirmed usage");
                    warn!(
                        capsule = %settle_cap,
                        op = %settle_op,
                        "SSE stream ended without confirmed usage; keeping reservation HELD"
                    );
                }
            }

            if let Some(reason) = ambiguous_reason {
                // The downstream error or channel EOF is observable. Commit the operation
                // first so an immediate Node restart still knows why this credit is held.
                persist_ambiguous_outcome(
                    &slice_manager,
                    &dispatches_c,
                    &op_key_c,
                    request_digest,
                    &notify_c,
                    reason,
                )
                .await;
                if let Some(error) = terminal_error {
                    let _ = tx.send(Err(std::io::Error::other(error))).await;
                }
                return;
            }

            let final_state = match replay_buf {
                Some(bytes) => OpDispatchState::Completed {
                    status: status_u16,
                    content_type: ct_copy,
                    body: Bytes::from(bytes),
                },
                // Confirmed spend; only the HTTP response is unavailable for replay.
                None => OpDispatchState::FailedAmbiguous,
            };
            dispatches_c.lock().await.insert(
                op_key_c,
                OpDispatchEntry {
                    request_digest,
                    state: final_state,
                },
            );
            notify_c.notify_waiters();
            drop(tx);
        });

        let body_stream = futures::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });
        let mut resp = Response::new(Body::from_stream(body_stream));
        *resp.status_mut() = status;
        if let Ok(hv) = HeaderValue::from_str(&content_type) {
            resp.headers_mut()
                .insert(HeaderName::from_static("content-type"), hv);
        }
        return resp;
    }

    // Non-streaming JSON response
    let raw_resp = match upstream_resp.bytes().await {
        Ok(b) => b,
        Err(e) => {
            persist_ambiguous_outcome(
                &state.slice_manager,
                &state.dispatches,
                &op_key,
                request_digest,
                &inflight_notify,
                "upstream response body truncated",
            )
            .await;
            warn!(
                capsule = %auth.capsule_id,
                op = %op_id,
                error = %e,
                "upstream body read failed mid-response; keeping reservation HELD"
            );
            return json_err(
                StatusCode::BAD_GATEWAY,
                "upstream_truncated",
                "upstream response interrupted; reservation held pending reconciliation",
            );
        }
    };

    if status.is_success()
        && let Ok(val) = serde_json::from_slice::<Value>(&raw_resp)
        && let Some(usage) = extract_usage_from_json(&val)
    {
        let resp_model = val.get("model").and_then(Value::as_str).unwrap_or(&model);
        let actual = state.config.pricing.estimate_micro_usd(resp_model, &usage);
        if let Err(error) = state
            .budget
            .settle(BudgetSettlementRequest {
                namespace: auth.namespace,
                operation_id: op_id.clone(),
                pool_id: auth.budget_pool_id,
                capsule_id: auth.capsule_id,
                actual_micro_usd: actual,
            })
            .await
        {
            warn!(op = %op_id, actual, %error, "usage settlement unconfirmed");
            persist_ambiguous_outcome(
                &state.slice_manager,
                &state.dispatches,
                &op_key,
                request_digest,
                &inflight_notify,
                "usage settlement unconfirmed",
            )
            .await;
            return json_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "settlement_unconfirmed",
                "upstream usage received; settlement unconfirmed",
            );
        }
    }

    let final_bytes = scrub_response_bytes(raw_resp, &mut Vec::new(), &upstream_secret, true);

    // Record completed response so any identical replay returns cached output without calling upstream (K19).
    state.dispatches.lock().await.insert(
        op_key,
        OpDispatchEntry {
            request_digest,
            state: OpDispatchState::Completed {
                status: status.as_u16(),
                content_type: content_type.clone(),
                body: final_bytes.clone(),
            },
        },
    );
    inflight_notify.notify_waiters();

    let mut resp = Response::new(Body::from(final_bytes));
    *resp.status_mut() = status;
    if let Ok(hv) = HeaderValue::from_str(&content_type) {
        resp.headers_mut()
            .insert(HeaderName::from_static("content-type"), hv);
    }
    resp
}

/// Retain only a suffix that could complete the host credential in the next HTTP chunk.
fn scrub_response_bytes(chunk: Bytes, pending: &mut Vec<u8>, secret: &str, eof: bool) -> Bytes {
    let needle = secret.as_bytes();
    let Some(&first) = needle.first() else {
        return chunk;
    };
    let bytes = if pending.is_empty() {
        chunk
    } else {
        pending.extend_from_slice(&chunk);
        Bytes::from(std::mem::take(pending))
    };
    let mut output = Vec::new();
    let mut start = 0;
    let mut cursor = 0;
    while let Some(offset) = bytes[cursor..].iter().position(|&b| b == first) {
        let pos = cursor + offset;
        let rest = &bytes[pos..];
        if rest.starts_with(needle) {
            output.extend_from_slice(&bytes[start..pos]);
            output.extend_from_slice(
                format!("[REDACTED:{}]", crate::vault::secret_fingerprint(secret)).as_bytes(),
            );
            start = pos + needle.len();
            cursor = start;
        } else if !eof && needle.starts_with(rest) {
            pending.extend_from_slice(rest);
            break;
        } else {
            cursor = pos + 1;
        }
    }
    let end = bytes.len() - pending.len();
    if output.is_empty() {
        return bytes.slice(..end);
    }
    output.extend_from_slice(&bytes[start..end]);
    Bytes::from(output)
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
