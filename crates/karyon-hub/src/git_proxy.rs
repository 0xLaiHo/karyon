use crate::HubError;
use crate::grants::GrantManager;
use base64::{Engine, engine::general_purpose::STANDARD};
use karyon_broker::{check_public_ip, upstream_proxy::HostProxies};
use karyon_schema::{CapsuleId, Epoch, Namespace, OperationId};
use reqwest::{Client, Url, header};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GitObjectFormat {
    Sha1,
    Sha256,
}

impl GitObjectFormat {
    pub const fn hex_len(self) -> usize {
        match self {
            Self::Sha1 => 40,
            Self::Sha256 => 64,
        }
    }

    pub fn zero_oid(self) -> String {
        "0".repeat(self.hex_len())
    }

    pub fn is_valid_oid(self, s: &str) -> bool {
        s.len() == self.hex_len() && s.bytes().all(|b| b.is_ascii_hexdigit())
    }
}

/// Legacy local repository registration. Keep its public fields source-compatible.
#[derive(Clone)]
pub struct GitRemoteConfig {
    pub canonical_repo: String,
    pub bare_repo_path: PathBuf,
    pub object_format: GitObjectFormat,
    /// Host-only upstream secret (kept strictly on outbound host leg; NEVER returned to guest).
    pub host_auth_secret: Option<String>,
}

impl std::fmt::Debug for GitRemoteConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitRemoteConfig")
            .field("canonical_repo", &self.canonical_repo)
            .field("bare_repo_path", &self.bare_repo_path)
            .field("object_format", &self.object_format)
            .finish_non_exhaustive()
    }
}

impl GitRemoteConfig {
    pub fn target(&self) -> GitUpstreamTarget {
        GitUpstreamTarget::LocalBare(self.bare_repo_path.clone())
    }
}

pub trait HostSecretResolver: Send + Sync {
    /// Resolve the current credential inside the bound Capsule's namespace on the host.
    fn resolve_git_secret(
        &self,
        namespace: &Namespace,
        credential_id: &str,
    ) -> Result<Option<String>, HubError>;
}

impl<F> HostSecretResolver for F
where
    F: Fn(&Namespace, &str) -> Result<Option<String>, HubError> + Send + Sync,
{
    fn resolve_git_secret(&self, ns: &Namespace, id: &str) -> Result<Option<String>, HubError> {
        self(ns, id)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitHttpAuthScheme {
    #[default]
    Basic,
    Bearer,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GitUpstreamTarget {
    LocalBare(PathBuf),
    RemoteHttps {
        url: String,
        vault_credential_id: Option<String>,
        username: Option<String>,
        auth_scheme: GitHttpAuthScheme,
        ca_cert_path: Option<PathBuf>,
        allow_private_network: bool,
    },
}

struct RegisteredRemote {
    object_format: GitObjectFormat,
    target: GitUpstreamTarget,
    host_auth_secret: Option<Zeroizing<String>>,
    client: PinnedHttpsPool,
}

/// One pool per immutable upstream URL. Upstream credentials stay per request.
#[derive(Default)]
pub(crate) struct PinnedHttpsPool(Mutex<Option<PinnedClient>>);

struct PinnedClient {
    pinned: SocketAddr,
    ca: Option<Vec<u8>>,
    route: HttpsRoute,
}

#[derive(Clone)]
pub(crate) struct HttpsRoute {
    pub(crate) client: Client,
    proxy: Option<Zeroizing<String>>,
}

fn is_pem(bytes: &[u8]) -> bool {
    const BEGIN_CERT: &[u8] = b"-----BEGIN CERTIFICATE-----";
    bytes.windows(BEGIN_CERT.len()).any(|w| w == BEGIN_CERT)
}

impl PinnedHttpsPool {
    /// Called only after validate_https_url has checked all DNS answers.
    pub(crate) fn https_client(
        &self,
        url: &Url,
        pinned: ValidatedAddress,
        ca_path: Option<&Path>,
    ) -> Result<HttpsRoute, HubError> {
        let host = url
            .host_str()
            .ok_or_else(|| HubError::Git("missing HTTPS host".into()))?;
        self.client_for(
            host,
            pinned,
            ca_path,
            HostProxies::from_env().proxy_for(url),
        )
    }

    fn client_for(
        &self,
        host: &str,
        address: ValidatedAddress,
        ca_path: Option<&Path>,
        proxy: Option<&str>,
    ) -> Result<HttpsRoute, HubError> {
        let pinned = address.first;
        let proxy = proxy.filter(|_| address.all_public);
        let ca = ca_path.map(std::fs::read).transpose()?;
        let mut cache = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = cache.as_ref()
            && cached.pinned == pinned
            && cached.ca == ca
            && cached.route.proxy.as_ref().map(|s| s.as_str()) == proxy
        {
            return Ok(cached.route.clone());
        }
        let mut builder = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .pool_max_idle_per_host(4)
            .pool_idle_timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .timeout(REQUEST_TIMEOUT);
        builder = if let Some(proxy) = proxy {
            // The trusted host proxy resolves the CONNECT authority.
            builder.proxy(
                reqwest::Proxy::https(proxy)
                    .map_err(|_| HubError::Git("invalid host HTTPS proxy".into()))?,
            )
        } else {
            builder.resolve(host, pinned)
        };
        if let Some(data) = &ca {
            let invalid_ca = || HubError::Git("invalid Git HTTPS CA certificate".into());
            let certs = if is_pem(data) {
                reqwest::Certificate::from_pem_bundle(data).map_err(|_| invalid_ca())?
            } else {
                vec![reqwest::Certificate::from_der(data).map_err(|_| invalid_ca())?]
            };
            if certs.is_empty() {
                return Err(invalid_ca());
            }
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }
        let client = builder
            .build()
            .map_err(|_| HubError::Git("cannot configure Git HTTPS client".into()))?;
        let route = HttpsRoute {
            client,
            proxy: proxy.map(|s| Zeroizing::new(s.to_owned())),
        };
        *cache = Some(PinnedClient {
            pinned,
            ca,
            route: route.clone(),
        });
        Ok(route)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedReceiveCommand {
    pub old_oid: String,
    pub new_oid: String,
    pub full_ref: String,
    pub capabilities: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GitRefAction {
    Create,
    FastForwardUpdate,
    NonFastForwardUpdate,
    Delete,
}

impl GitRefAction {
    fn as_str(self) -> &'static str {
        match self {
            Self::Create => "CREATE",
            Self::FastForwardUpdate => "FAST_FORWARD",
            Self::NonFastForwardUpdate => "NON_FAST_FORWARD",
            Self::Delete => "DELETE",
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "CREATE" => Self::Create,
            "FAST_FORWARD" => Self::FastForwardUpdate,
            "NON_FAST_FORWARD" => Self::NonFastForwardUpdate,
            _ => Self::Delete,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GitOperationStatus {
    Pending,
    Succeeded,
    Rejected,
    Unknown,
    ReconciledConfirmed,
}

impl GitOperationStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Succeeded => "SUCCEEDED",
            Self::Rejected => "REJECTED",
            Self::Unknown => "UNKNOWN",
            Self::ReconciledConfirmed => "RECONCILED_CONFIRMED",
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "PENDING" => Self::Pending,
            "SUCCEEDED" => Self::Succeeded,
            "REJECTED" => Self::Rejected,
            "RECONCILED_CONFIRMED" => Self::ReconciledConfirmed,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitRefOpRecord {
    pub full_ref: String,
    pub old_oid: String,
    pub new_oid: String,
    pub action: GitRefAction,
    pub status: GitOperationStatus,
    pub observed_oid: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitOperationRecord {
    pub namespace: Namespace,
    pub operation_id: OperationId,
    pub capsule_id: CapsuleId,
    pub epoch: Epoch,
    pub repo: String,
    pub status: GitOperationStatus,
    pub dispatch_count: u64,
    pub detail: String,
    pub refs: Vec<GitRefOpRecord>,
}

/// Fault injection modes for closed-loop ADR-0008 dropped-reply & reconciliation testing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum GitRemoteFault {
    #[default]
    None,
    /// Upstream receives and applies the push, then the reply drops before status is parsed.
    DropReplyAfterApply,
    /// Upstream dispatch occurs, reply drops BEFORE remote ref moves (remote still shows old_oid).
    DropReplyBeforeApply,
}

#[derive(Clone, Debug)]
pub struct GitReceiveResponse {
    pub operation: GitOperationRecord,
    pub raw_reply_pkt: Vec<u8>,
}

/// Parses a standard Git Smart-HTTP `git-receive-pack` request payload into its pkt-line command
/// list `(old_oid, new_oid, full_ref)` and trailing raw PACK bytes (ADR-0010).
pub fn parse_receive_pack_request(
    body: &[u8],
    format: GitObjectFormat,
) -> Result<(Vec<ParsedReceiveCommand>, Vec<u8>), HubError> {
    let mut pos = 0usize;
    let mut commands = Vec::new();
    let mut seen_refs = HashSet::new();
    let zero = format.zero_oid();

    loop {
        if pos + 4 > body.len() {
            return Err(HubError::Protocol(
                "truncated git-receive-pack pkt-line header".into(),
            ));
        }
        let len_hex = std::str::from_utf8(&body[pos..pos + 4])
            .map_err(|_| HubError::Protocol("non-UTF8 pkt-line length".into()))?;
        let pkt_len = usize::from_str_radix(len_hex, 16)
            .map_err(|_| HubError::Protocol(format!("invalid pkt-line hex length '{len_hex}'")))?;

        if pkt_len == 0 {
            pos += 4;
            break;
        }
        if pkt_len < 4 || pos + pkt_len > body.len() {
            return Err(HubError::Protocol(format!(
                "invalid pkt-line length {pkt_len} at offset {pos}"
            )));
        }

        let payload = &body[pos + 4..pos + pkt_len];
        pos += pkt_len;

        let (cmd_bytes, caps) = if let Some(nul) = payload.iter().position(|&b| b == 0) {
            let cap_str = std::str::from_utf8(&payload[nul + 1..])
                .map_err(|_| HubError::Protocol("non-UTF8 receive-pack capabilities".into()))?;
            let caps_vec = cap_str
                .split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>();
            (&payload[..nul], caps_vec)
        } else {
            (payload, Vec::new())
        };

        let line = std::str::from_utf8(cmd_bytes)
            .map_err(|_| HubError::Protocol("non-UTF8 receive-pack command".into()))?
            .trim_end_matches(['\r', '\n']);

        let mut parts = line.split(' ');
        let (Some(old_oid), Some(new_oid), Some(full_ref), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(HubError::Protocol(format!(
                "malformed receive-pack command line '{line}'"
            )));
        };

        if !format.is_valid_oid(old_oid) || !format.is_valid_oid(new_oid) {
            return Err(HubError::Protocol(format!(
                "invalid OID format for negotiated {:?}: old='{old_oid}' new='{new_oid}'",
                format
            )));
        }
        if old_oid == zero && new_oid == zero {
            return Err(HubError::Protocol(
                "invalid no-op receive-pack command (zero -> zero)".into(),
            ));
        }
        if !valid_full_ref(full_ref) {
            return Err(HubError::Protocol(format!("invalid git ref '{full_ref}'")));
        }
        if !seen_refs.insert(full_ref.to_owned()) {
            return Err(HubError::Protocol(format!(
                "duplicate ref '{full_ref}' in receive-pack request"
            )));
        }

        commands.push(ParsedReceiveCommand {
            old_oid: old_oid.to_ascii_lowercase(),
            new_oid: new_oid.to_ascii_lowercase(),
            full_ref: full_ref.to_owned(),
            capabilities: caps,
        });
    }

    if commands.is_empty() {
        return Err(HubError::Protocol(
            "receive-pack request contained zero commands".into(),
        ));
    }

    let pack_bytes = body[pos..].to_vec();
    Ok((commands, pack_bytes))
}

/// Encodes `(old_oid, new_oid, full_ref)` commands + raw PACK bytes into standard Git Smart-HTTP
/// `git-receive-pack` pkt-line framing (with `report-status` capability negotiated on command 0).
pub fn encode_receive_pack_request(cmds: &[(&str, &str, &str)], packfile: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for (idx, (old_oid, new_oid, full_ref)) in cmds.iter().enumerate() {
        let mut line = Vec::new();
        line.extend_from_slice(old_oid.as_bytes());
        line.push(b' ');
        line.extend_from_slice(new_oid.as_bytes());
        line.push(b' ');
        line.extend_from_slice(full_ref.as_bytes());
        if idx == 0 {
            line.push(0);
            line.extend_from_slice(b"report-status");
        }
        line.push(b'\n');
        let total_len = line.len() + 4;
        out.extend_from_slice(format!("{total_len:04x}").as_bytes());
        out.extend_from_slice(&line);
    }
    out.extend_from_slice(b"0000");
    out.extend_from_slice(packfile);
    out
}

fn valid_full_ref(name: &str) -> bool {
    name.starts_with("refs/")
        && !name.contains("..")
        && !name.contains("@{")
        && !name.ends_with('.')
        && !name.contains(['~', '^', ':', '?', '*', '[', '\\'])
        && !name.chars().any(|c| c.is_control() || c.is_whitespace())
        && name
            .split('/')
            .all(|part| !part.is_empty() && !part.starts_with('.') && !part.ends_with(".lock"))
}

/// Consume a Git v0 pkt-line. Only a real flush returns None, never EOF.
fn read_packet<'a>(data: &mut &'a [u8]) -> Result<Option<&'a [u8]>, HubError> {
    let invalid = || HubError::Protocol("invalid or truncated Git pkt-line".into());
    let header = data.get(..4).ok_or_else(invalid)?;
    if !header.iter().all(u8::is_ascii_hexdigit) {
        return Err(invalid());
    }
    let len = usize::from_str_radix(std::str::from_utf8(header).map_err(|_| invalid())?, 16)
        .map_err(|_| invalid())?;
    if len == 0 {
        *data = &data[4..];
        return Ok(None);
    }
    let payload = data.get(4..len).ok_or_else(invalid)?;
    *data = &data[len..];
    Ok(Some(payload))
}

/// Parse a complete Smart-HTTP advertisement. A truncated list cannot prove deletion.
pub fn parse_info_refs_advertisement(
    mut body: &[u8],
    object_format: GitObjectFormat,
) -> Result<HashMap<String, String>, HubError> {
    let invalid = || HubError::Protocol("invalid git-receive-pack advertisement".into());
    if read_packet(&mut body)? != Some(b"# service=git-receive-pack\n")
        || read_packet(&mut body)?.is_some()
    {
        return Err(invalid());
    }
    let mut refs = HashMap::new();
    let mut sentinel = false;
    while let Some(payload) = read_packet(&mut body)? {
        let line = payload.split(|&b| b == 0).next().ok_or_else(invalid)?;
        let line = std::str::from_utf8(line)
            .map_err(|_| invalid())?
            .trim_end_matches(['\r', '\n']);
        let (oid, name) = line.split_once(' ').ok_or_else(invalid)?;
        if oid == "shallow" && object_format.is_valid_oid(name) {
            continue;
        }
        if !object_format.is_valid_oid(oid) {
            return Err(invalid());
        }
        if name == "capabilities^{}" && oid == object_format.zero_oid() && !sentinel {
            sentinel = true;
            continue;
        }
        if oid.bytes().all(|b| b == b'0') {
            return Err(invalid());
        }
        if name.ends_with("^{}") || name == ".have" {
            continue;
        }
        if !(name == "HEAD" || valid_full_ref(name))
            || refs
                .insert(name.to_owned(), oid.to_ascii_lowercase())
                .is_some()
        {
            return Err(invalid());
        }
    }
    if !body.is_empty() || refs.is_empty() != sentinel {
        return Err(invalid());
    }
    Ok(refs)
}

type PerRefReportMap = HashMap<String, Result<(), String>>;

/// Parses standard Git `report-status` pkt-line output into `(unpack_ok, per_ref_ok_map)`.
fn parse_report_status(mut reply: &[u8]) -> Result<(bool, PerRefReportMap), HubError> {
    // Real Git clients negotiate side-band-64k. Channel 1 carries the nested
    // report-status stream, which can straddle packets. Preserve the wire reply.
    let mut report = Vec::new();
    if matches!(reply.get(4), Some(1..=3)) {
        while let Some(packet) = read_packet(&mut reply)? {
            match packet {
                [1, data @ ..] => report.extend_from_slice(data),
                [2, ..] => {}
                _ => return Err(HubError::Protocol("invalid or fatal Git sideband".into())),
            }
        }
        if !reply.is_empty() {
            return Err(HubError::Protocol("trailing Git sideband data".into()));
        }
    }
    let mut status = if report.is_empty() { reply } else { &report };
    let mut unpack_ok = None;
    let mut per_ref = HashMap::new();
    while let Some(packet) = read_packet(&mut status)? {
        let line = std::str::from_utf8(packet)
            .map_err(|_| HubError::Protocol("non-UTF8 report-status payload".into()))?
            .trim_end_matches(['\r', '\n']);

        if let Some(rest) = line.strip_prefix("unpack ") {
            unpack_ok = Some(rest == "ok");
        } else if let Some(ref_name) = line.strip_prefix("ok ") {
            per_ref.insert(ref_name.to_owned(), Ok(()));
        } else if let Some(rest) = line.strip_prefix("ng ") {
            if let Some((ref_name, reason)) = rest.split_once(' ') {
                per_ref.insert(ref_name.to_owned(), Err(reason.to_owned()));
            } else {
                per_ref.insert(rest.to_owned(), Err("rejected".to_owned()));
            }
        }
    }

    // GitHub can append one outer flush to a plain stateless HTTP reply.
    // The sideband loop already consumed its outer flush.
    if report.is_empty() && status == b"0000" {
        status = &[];
    }
    if !status.is_empty() {
        return Err(HubError::Protocol("trailing report-status data".into()));
    }
    let Some(u_ok) = unpack_ok else {
        return Err(HubError::Protocol(
            "report-status missing unpack line".into(),
        ));
    };
    Ok((u_ok, per_ref))
}

const MAX_GIT_RESPONSE: usize = 16 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

fn allowed_address(ip: IpAddr, private: bool) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            a != 0
                && a < 224
                && !v4.is_link_local()
                && !v4.is_documentation()
                && (private
                    || !(v4.is_loopback()
                        || v4.is_private()
                        || (a == 100 && (64..128).contains(&b))))
        }
        IpAddr::V6(v6) => {
            let [a, b, ..] = v6.segments();
            let documentation = (a, b) == (0x2001, 0xdb8) || (a == 0x3fff && b < 0x1000);
            !(v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || documentation)
                && (private || !(v6.is_loopback() || v6.is_unique_local()))
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ValidatedAddress {
    first: SocketAddr,
    all_public: bool,
}

fn validate_addresses(
    mut addresses: impl Iterator<Item = SocketAddr>,
    private: bool,
) -> Result<ValidatedAddress, HubError> {
    let first = addresses
        .next()
        .ok_or_else(|| HubError::Git("cannot resolve Git HTTPS host".into()))?;
    // CONNECT delegates DNS to the proxy. A mixed public/private result must
    // stay on the direct pin even when the operator allows private access.
    let mut all_public = true;
    for addr in std::iter::once(first).chain(addresses) {
        if !allowed_address(addr.ip(), private) {
            return Err(HubError::Git(
                "Git HTTPS address blocked by network policy".into(),
            ));
        }
        all_public &= check_public_ip(addr.ip()).is_ok();
    }
    Ok(ValidatedAddress { first, all_public })
}

pub(crate) fn validate_https_url(
    raw: &str,
    private: bool,
) -> Result<(Url, ValidatedAddress), HubError> {
    let invalid = || HubError::Git("invalid Git HTTPS URL".into());
    let authority = raw
        .strip_prefix("https://")
        .and_then(|s| s.split('/').next())
        .ok_or_else(invalid)?;
    if authority.is_empty()
        || authority.contains('@')
        || raw.contains('\\')
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(invalid());
    }
    let url = Url::parse(raw).map_err(|_| invalid())?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.port() == Some(0)
    {
        return Err(invalid());
    }
    let host = url.host_str().ok_or_else(invalid)?.trim_matches(['[', ']']);
    if let Some(domain) = url.domain() {
        let domain = domain.strip_suffix('.').unwrap_or(domain);
        if domain.len() > 253
            || domain.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-')
            })
        {
            return Err(invalid());
        }
    }
    let addresses = (host, url.port_or_known_default().ok_or_else(invalid)?)
        .to_socket_addrs()
        .map_err(|_| HubError::Git("cannot resolve Git HTTPS host".into()))?;
    Ok((url, validate_addresses(addresses, private)?))
}

/// A credential lives only for one host operation. Do not expose the resolver's
/// diagnostics, the HTTP error body or the authenticated subprocess's stderr.
struct GitAuth {
    secret: Zeroizing<String>,
    basic: Zeroizing<String>,
    header: Zeroizing<String>,
}

fn basic_token(username: &str, secret: &str) -> Zeroizing<String> {
    let plain = Zeroizing::new(format!("{username}:{secret}"));
    Zeroizing::new(STANDARD.encode(plain.as_bytes()))
}

impl GitAuth {
    fn new(
        secret: Zeroizing<String>,
        username: Option<&str>,
        scheme: GitHttpAuthScheme,
    ) -> Result<Self, HubError> {
        if secret.is_empty() || secret.chars().any(char::is_control) {
            return Err(HubError::Git("invalid Git HTTPS credential".into()));
        }
        let basic = basic_token(username.unwrap_or("x-access-token"), &secret);
        let header = Zeroizing::new(match scheme {
            GitHttpAuthScheme::Basic => format!("Basic {}", basic.as_str()),
            GitHttpAuthScheme::Bearer => format!("Bearer {}", secret.as_str()),
        });
        Ok(Self {
            secret,
            basic,
            header,
        })
    }

    fn scrub(&self, bytes: &mut [u8]) {
        // Preserve packet lengths and arbitrary binary bytes. Replace the longer
        // encoding first in case the raw credential occurs within it.
        mask_bytes(bytes, self.basic.as_bytes());
        mask_bytes(bytes, self.secret.as_bytes());
    }
}

fn mask_bytes(bytes: &mut [u8], needle: &[u8]) {
    if needle.is_empty() {
        return;
    }
    let mut rest = bytes;
    while let Some(index) = rest.windows(needle.len()).position(|w| w == needle) {
        rest[index..index + needle.len()].fill(if needle[0] == b'*' { b'#' } else { b'*' });
        rest = &mut rest[index + needle.len()..];
    }
}

fn scrub_local_reply(reply: &mut [u8], secret: Option<&str>) {
    if let Some(secret) = secret.filter(|s| !s.is_empty()) {
        mask_bytes(reply, basic_token("x-access-token", secret).as_bytes());
        mask_bytes(reply, secret.as_bytes());
    }
}

/// One lazy I/O thread per guard. Synchronous callers may already be inside Tokio,
/// so the worker owns the runtime and drives the pooled connections between calls.
struct HttpsWorker {
    handle: tokio::runtime::Handle,
    _stop: tokio::sync::oneshot::Sender<()>,
}

impl HttpsWorker {
    fn start() -> Result<Self, std::io::Error> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let handle = runtime.handle().clone();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name("git-https".into())
            .spawn(move || {
                let _ = runtime.block_on(stopped);
            })?;
        Ok(Self {
            handle,
            _stop: stop,
        })
    }
}

struct HttpsSession<'a> {
    url: &'a str,
    pinned: SocketAddr,
    host: String,
    ca_cert_path: Option<&'a Path>,
    route: HttpsRoute,
    worker: &'a HttpsWorker,
    auth: Option<GitAuth>,
}

impl HttpsSession<'_> {
    fn receive_pack(&self, body: Option<&[u8]>) -> Result<Vec<u8>, HubError> {
        let mut request = match body {
            Some(bytes) => self
                .route
                .client
                .post(format!("{}/git-receive-pack", self.url))
                .header(
                    header::CONTENT_TYPE,
                    "application/x-git-receive-pack-request",
                )
                .header(header::ACCEPT, "application/x-git-receive-pack-result")
                .body(bytes.to_vec()),
            None => self
                .route
                .client
                .get(format!("{}/info/refs?service=git-receive-pack", self.url))
                .header(
                    header::ACCEPT,
                    "application/x-git-receive-pack-advertisement",
                ),
        };
        if let Some(auth) = &self.auth {
            let mut value = header::HeaderValue::from_str(&auth.header)
                .map_err(|_| HubError::Git("invalid Git authorization header".into()))?;
            value.set_sensitive(true);
            request = request.header(header::AUTHORIZATION, value);
        }
        let (send, recv) = std::sync::mpsc::sync_channel(1);
        self.worker.handle.spawn(async move {
            let _ = send.send(Self::send_request(request).await);
        });
        let mut reply = recv
            .recv()
            .map_err(|_| HubError::Git("Git HTTPS worker failed".into()))??;
        if let Some(auth) = &self.auth {
            auth.scrub(&mut reply);
        }
        Ok(reply)
    }

    async fn send_request(request: reqwest::RequestBuilder) -> Result<Vec<u8>, HubError> {
        let transport_error = |_| HubError::Git("Git HTTPS transport failure".into());
        let mut response = request.send().await.map_err(transport_error)?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(HubError::Git(format!(
                "Git HTTPS returned HTTP {}",
                response.status().as_u16()
            )));
        }
        let mut reply = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(transport_error)? {
            if chunk.len() > MAX_GIT_RESPONSE - reply.len() {
                return Err(HubError::Git("Git HTTPS response too large".into()));
            }
            reply.extend_from_slice(&chunk);
        }
        Ok(reply)
    }
}

enum Upstream<'a> {
    Local(&'a Path, Option<&'a str>),
    Https(HttpsSession<'a>),
}

impl Upstream<'_> {
    fn refs(&self, format: GitObjectFormat) -> Result<HashMap<String, String>, HubError> {
        match self {
            Self::Local(path, _) => run_git_ls_remote(path),
            Self::Https(session) => {
                parse_info_refs_advertisement(&session.receive_pack(None)?, format)
            }
        }
    }

    fn push(&self, body: &[u8]) -> Result<Vec<u8>, HubError> {
        match self {
            Self::Local(path, secret) => {
                let mut reply = run_git_receive_pack(path, body)?;
                scrub_local_reply(&mut reply, *secret);
                Ok(reply)
            }
            Self::Https(session) => session.receive_pack(Some(body)),
        }
    }
}

/// Host-side zero-token Git Smart-HTTP proxy guard & durable reconciliation store
/// (ADR-0003, ADR-0008, ADR-0010).
///
/// - Enforces per-Capsule `CapabilityGrant` repo/ref scope + independent `allow_force` and
///   `allow_delete` permissions before forwarding a single byte upstream.
/// - Classifies fast-forward vs non-fast-forward updates strictly against the trusted host object
///   graph (`git merge-base --is-ancestor`), never trusting caller flags.
/// - Persists durable operation & ref journal in SQLite `WAL FULL`, pauses auto-retry & takeover
///   for ambiguous `Unknown` refs across restarts (even under new `op_id` or higher `Epoch`), and
///   reconciles via host-side `git ls-remote` or authenticated HTTPS ref discovery.
pub struct GitSmartHttpGuard {
    db_path: PathBuf,
    conn: Mutex<Connection>,
    grants: Arc<GrantManager>,
    remotes: RwLock<HashMap<String, Arc<RegisteredRemote>>>,
    secret_resolver: RwLock<Option<Arc<dyn HostSecretResolver>>>,
    https_worker: std::sync::OnceLock<Result<HttpsWorker, std::io::Error>>,
    /// Serializes final authorization check + dispatch transition against concurrent revocations.
    dispatch_gate: Mutex<()>,
    next_fault: Mutex<GitRemoteFault>,
    total_remote_dispatches: AtomicUsize,
}

impl GitSmartHttpGuard {
    pub fn open(sqlite_path: &Path, grants: Arc<GrantManager>) -> Result<Self, HubError> {
        if let Some(parent) = sqlite_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(sqlite_path)
            .map_err(|e| HubError::Storage(format!("open git guard sqlite: {e}")))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS git_operations (
                namespace TEXT NOT NULL,
                operation_id TEXT NOT NULL,
                capsule_id TEXT NOT NULL,
                epoch INTEGER NOT NULL,
                repo TEXT NOT NULL,
                status TEXT NOT NULL,
                dispatch_count INTEGER NOT NULL DEFAULT 0,
                detail TEXT NOT NULL DEFAULT '',
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL,
                PRIMARY KEY (namespace, operation_id)
            );

            CREATE TABLE IF NOT EXISTS git_operation_refs (
                namespace TEXT NOT NULL,
                operation_id TEXT NOT NULL,
                capsule_id TEXT NOT NULL,
                repo TEXT NOT NULL,
                full_ref TEXT NOT NULL,
                old_oid TEXT NOT NULL,
                new_oid TEXT NOT NULL,
                action TEXT NOT NULL,
                ref_status TEXT NOT NULL,
                observed_oid TEXT,
                updated_at_ms INTEGER NOT NULL,
                PRIMARY KEY (namespace, operation_id, full_ref)
            );

            CREATE INDEX IF NOT EXISTS idx_git_unknown_refs
                ON git_operation_refs(repo, full_ref, ref_status);

            -- A previous process may have exited after sending the POST but
            -- before recording the acknowledgement. Never replay that write.
            BEGIN IMMEDIATE;
            UPDATE git_operation_refs SET ref_status = 'UNKNOWN'
                WHERE ref_status = 'PENDING';
            UPDATE git_operations SET status = 'UNKNOWN', detail = 'interrupted during dispatch'
                WHERE status = 'PENDING';
            COMMIT;
            ",
        )
        .map_err(|e| HubError::Storage(format!("init git guard schema: {e}")))?;

        Ok(Self {
            db_path: sqlite_path.to_path_buf(),
            conn: Mutex::new(conn),
            grants,
            remotes: RwLock::new(HashMap::new()),
            secret_resolver: RwLock::new(None),
            https_worker: std::sync::OnceLock::new(),
            dispatch_gate: Mutex::new(()),
            next_fault: Mutex::new(GitRemoteFault::None),
            total_remote_dispatches: AtomicUsize::new(0),
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn register_remote(&self, cfg: GitRemoteConfig) {
        self.insert_remote(
            cfg.canonical_repo,
            cfg.object_format,
            GitUpstreamTarget::LocalBare(cfg.bare_repo_path),
            cfg.host_auth_secret,
        );
    }

    pub fn set_secret_resolver(&self, resolver: Arc<dyn HostSecretResolver>) {
        *self
            .secret_resolver
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(resolver);
    }

    pub fn with_secret_resolver(self, resolver: Arc<dyn HostSecretResolver>) -> Self {
        self.set_secret_resolver(resolver);
        self
    }

    /// Register either target without changing the legacy local struct literal.
    pub fn register_upstream(
        &self,
        canonical_repo: String,
        object_format: GitObjectFormat,
        target: GitUpstreamTarget,
    ) -> Result<(), HubError> {
        self.insert_remote(
            canonical_repo,
            object_format,
            Self::validated_target(target)?,
            None,
        );
        Ok(())
    }

    /// Explicit target for callers that supply the legacy host-only fallback credential.
    pub fn register_remote_with_target(
        &self,
        cfg: GitRemoteConfig,
        target: GitUpstreamTarget,
    ) -> Result<(), HubError> {
        self.insert_remote(
            cfg.canonical_repo,
            cfg.object_format,
            Self::validated_target(target)?,
            cfg.host_auth_secret,
        );
        Ok(())
    }

    fn validated_target(mut target: GitUpstreamTarget) -> Result<GitUpstreamTarget, HubError> {
        if let GitUpstreamTarget::RemoteHttps {
            url,
            allow_private_network,
            username,
            vault_credential_id,
            ..
        } = &mut target
        {
            if username
                .as_deref()
                .is_some_and(|u| u.contains(':') || u.chars().any(char::is_control))
                || vault_credential_id
                    .as_deref()
                    .is_some_and(|id| id.trim().is_empty())
            {
                return Err(HubError::Git("invalid Git credential configuration".into()));
            }
            *url = validate_https_url(url, *allow_private_network)?
                .0
                .to_string()
                .trim_end_matches('/')
                .to_owned();
        }
        Ok(target)
    }

    fn insert_remote(
        &self,
        repo: String,
        object_format: GitObjectFormat,
        target: GitUpstreamTarget,
        secret: Option<String>,
    ) {
        let mut map = self.remotes.write().unwrap_or_else(|e| e.into_inner());
        map.insert(
            repo,
            Arc::new(RegisteredRemote {
                object_format,
                target,
                host_auth_secret: secret.map(Zeroizing::new),
                client: PinnedHttpsPool::default(),
            }),
        );
    }

    /// Queries only durable operations whose last remote acknowledgement was ambiguous.
    pub fn reconcile_unknown(&self) -> Result<(), HubError> {
        let pending = {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            let mut query = conn.prepare("SELECT namespace, operation_id FROM git_operations WHERE status='UNKNOWN' ORDER BY updated_at_ms LIMIT 32")
                .map_err(|e| HubError::Storage(e.to_string()))?;
            query
                .query_map([], |r| {
                    Ok((
                        Namespace::new(r.get::<_, String>(0)?),
                        OperationId::new(r.get::<_, String>(1)?),
                    ))
                })
                .and_then(|rows| rows.collect::<Result<Vec<_>, _>>())
                .map_err(|e| HubError::Storage(e.to_string()))?
        };
        for (namespace, id) in pending {
            self.reconcile_operation(&namespace, &id, now_ms())?;
        }
        Ok(())
    }

    pub fn set_next_fault(&self, fault: GitRemoteFault) {
        *self.next_fault.lock().unwrap_or_else(|e| e.into_inner()) = fault;
    }

    pub fn total_remote_dispatches(&self) -> usize {
        self.total_remote_dispatches.load(Ordering::SeqCst)
    }

    fn upstream<'a>(
        &'a self,
        namespace: &Namespace,
        remote: &'a RegisteredRemote,
    ) -> Result<Upstream<'a>, HubError> {
        match &remote.target {
            GitUpstreamTarget::LocalBare(path) => Ok(Upstream::Local(
                path,
                remote.host_auth_secret.as_ref().map(|s| s.as_str()),
            )),
            GitUpstreamTarget::RemoteHttps {
                url,
                vault_credential_id,
                username,
                auth_scheme,
                ca_cert_path,
                allow_private_network,
            } => {
                // Revalidate at dispatch and use the same route for every leg.
                let (parsed, pinned) = validate_https_url(url, *allow_private_network)?;
                let host = parsed
                    .host_str()
                    .ok_or_else(|| HubError::Git("missing Git host".into()))?
                    .to_owned();
                let route = remote
                    .client
                    .https_client(&parsed, pinned, ca_cert_path.as_deref())?;
                let worker = self
                    .https_worker
                    .get_or_init(HttpsWorker::start)
                    .as_ref()
                    .map_err(|_| HubError::Git("cannot start Git HTTPS worker".into()))?;
                let secret = if let Some(id) = vault_credential_id {
                    let unavailable = || HubError::Git("Git credential unavailable".into());
                    let resolver = self
                        .secret_resolver
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone()
                        .ok_or_else(unavailable)?;
                    let secret = resolver
                        .resolve_git_secret(namespace, id)
                        .map_err(|_| unavailable())?
                        .ok_or_else(unavailable)?;
                    Some(Zeroizing::new(secret))
                } else {
                    remote.host_auth_secret.clone()
                };
                let auth = secret
                    .map(|s| GitAuth::new(s, username.as_deref(), *auth_scheme))
                    .transpose()?;
                Ok(Upstream::Https(HttpsSession {
                    url,
                    pinned: pinned.first,
                    host,
                    ca_cert_path: ca_cert_path.as_deref(),
                    route,
                    worker,
                    auth,
                }))
            }
        }
    }

    pub fn advertise_receive_pack_refs(&self, repo: &str) -> Result<Vec<u8>, HubError> {
        self.advertise_receive_pack_refs_for_namespace(&Namespace::default(), repo)
    }

    pub fn advertise_receive_pack_refs_for_namespace(
        &self,
        namespace: &Namespace,
        repo: &str,
    ) -> Result<Vec<u8>, HubError> {
        let remote = self
            .remotes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(repo)
            .cloned()
            .ok_or_else(|| HubError::NotFound(format!("unknown git repository '{repo}'")))?;
        match self.upstream(namespace, &remote)? {
            Upstream::Local(path, secret) => {
                let out = Command::new("git")
                    .args(["receive-pack", "--stateless-rpc", "--advertise-refs"])
                    .arg(path)
                    .output()?;
                if !out.status.success() {
                    return Err(HubError::Git(
                        "git receive-pack --advertise-refs failed".into(),
                    ));
                }
                let mut resp = b"001f# service=git-receive-pack\n0000".to_vec();
                resp.extend_from_slice(&out.stdout);
                scrub_local_reply(&mut resp, secret);
                Ok(resp)
            }
            Upstream::Https(session) => {
                let resp = session.receive_pack(None)?;
                parse_info_refs_advertisement(&resp, remote.object_format)?;
                Ok(resp)
            }
        }
    }

    /// Authorizes, durably journals, and dispatches a `git-receive-pack` Smart-HTTP request bound
    /// strictly to the physical per-Capsule origin `(capsule_id, namespace, epoch)`.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_receive_pack(
        &self,
        bound_capsule_id: &CapsuleId,
        namespace: &Namespace,
        epoch: Epoch,
        repo: &str,
        operation_id: &OperationId,
        request_body: &[u8],
        now_ms: i64,
    ) -> Result<GitReceiveResponse, HubError> {
        let started = Instant::now();
        // 1. Resolve canonical repository from trusted host configuration
        let remote = self
            .remotes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(repo)
            .cloned()
            .ok_or_else(|| HubError::Forbidden(format!("repository '{repo}' not configured")))?;

        // 2. Parse ALL pkt-line commands using the repository's negotiated object format
        let (commands, pack_bytes) =
            parse_receive_pack_request(request_body, remote.object_format)?;

        // 3. Enter atomic admission & durable journal gate FIRST so idempotent replays and
        //    paused Unknown refs are checked before any object-graph or upstream work.
        let _gate = self.dispatch_gate.lock().unwrap_or_else(|e| e.into_inner());

        // 3a. Check idempotency for `(namespace, operation_id)`
        if let Some(existing) = self.get_operation(namespace, operation_id)? {
            match existing.status {
                GitOperationStatus::Succeeded | GitOperationStatus::ReconciledConfirmed => {
                    return Ok(GitReceiveResponse {
                        operation: existing,
                        raw_reply_pkt: b"000eunpack ok\n0000".to_vec(),
                    });
                }
                GitOperationStatus::Unknown | GitOperationStatus::Pending => {
                    return Err(HubError::RetryPausedUnknown {
                        repo: existing.repo,
                        full_ref: existing
                            .refs
                            .first()
                            .map(|r| r.full_ref.clone())
                            .unwrap_or_default(),
                        operation_id: operation_id.0.clone(),
                        detail: "operation outcome is Unknown; automatic retry is paused until reconciled".into(),
                    });
                }
                GitOperationStatus::Rejected => {
                    return Err(HubError::Forbidden(format!(
                        "operation '{}:{}' was already rejected",
                        namespace.0, operation_id.0
                    )));
                }
            }
        }

        // 3b. Check if ANY target ref has an unresolved `UNKNOWN` operation (pauses both
        //     same-Capsule retries under a NEW op_id AND takeover by another Capsule / higher Epoch!)
        {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            for cmd in &commands {
                let paused_op: Option<(String, Option<String>)> = conn
                    .query_row(
                        "SELECT operation_id, observed_oid FROM git_operation_refs
                         WHERE repo = ?1 AND full_ref = ?2 AND ref_status = 'UNKNOWN'
                         LIMIT 1",
                        params![repo, cmd.full_ref],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .map_err(|e| HubError::Storage(e.to_string()))?;
                if let Some((blocking_op, obs)) = paused_op {
                    return Err(HubError::RetryPausedUnknown {
                        repo: repo.to_owned(),
                        full_ref: cmd.full_ref.clone(),
                        operation_id: blocking_op,
                        detail: format!(
                            "automatic retry and takeover paused pending operator reconciliation (observed_oid={obs:?})"
                        ),
                    });
                }
            }
        }

        // Refuse an out-of-scope command before resolving credentials or contacting the server.
        let zero = remote.object_format.zero_oid();
        for cmd in &commands {
            if self
                .grants
                .find_matching_git_grant(
                    bound_capsule_id,
                    namespace,
                    epoch,
                    repo,
                    &cmd.full_ref,
                    false,
                    cmd.new_oid == zero,
                    now_ms.saturating_add(started.elapsed().as_millis() as i64),
                )
                .is_none()
            {
                return Err(HubError::Forbidden("push outside active Git grant".into()));
            }
        }
        let upstream = self.upstream(namespace, &remote)?;
        let classified = classify_commands_with_host_graph(
            &upstream,
            remote.object_format,
            &self.db_path,
            repo,
            &commands,
            &pack_bytes,
        )?;
        let now_ms = now_ms.saturating_add(started.elapsed().as_millis() as i64);

        // 4c. Whole-push atomic scope authorization: EVEN ONE unauthorized ref/action denies the
        //     ENTIRE push before forwarding any part of the write!
        for (cmd, action) in &classified {
            let needs_force = *action == GitRefAction::NonFastForwardUpdate;
            let needs_delete = *action == GitRefAction::Delete;
            let grant = self.grants.find_matching_git_grant(
                bound_capsule_id,
                namespace,
                epoch,
                repo,
                &cmd.full_ref,
                needs_force,
                needs_delete,
                now_ms,
            );
            if grant.is_none() {
                return Err(HubError::Forbidden(format!(
                    "capsule '{}' lacks active scoped Git grant for repo='{}' ref='{}' action={:?} (needs_force={needs_force}, needs_delete={needs_delete})",
                    bound_capsule_id.0, repo, cmd.full_ref, action
                )));
            }
        }

        // Record the sole dispatch attempt and all expected OIDs in one WAL FULL commit.
        self.persist_pending_operation(
            namespace,
            operation_id,
            bound_capsule_id,
            epoch,
            repo,
            &classified,
            now_ms,
        )?;

        // Take any single-shot test fault mode
        let fault = {
            let mut f = self.next_fault.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *f)
        };

        // 5. Dispatch to the trusted host upstream.
        self.total_remote_dispatches.fetch_add(1, Ordering::SeqCst);

        // From this point a missing acknowledgement cannot be retried safely.
        let result = match fault {
            GitRemoteFault::DropReplyBeforeApply => {
                Err(HubError::Git("remote reply lost before apply".into()))
            }
            GitRemoteFault::DropReplyAfterApply => upstream
                .push(request_body)
                .and_then(|_| Err(HubError::Git("remote reply lost after dispatch".into()))),
            GitRemoteFault::None => upstream.push(request_body),
        };
        let raw_reply = match result {
            Ok(reply) => reply,
            Err(e) => {
                self.mark_operation_unknown(namespace, operation_id, &e.to_string(), now_ms)?;
                return Err(HubError::RemoteOutcomeUnknown {
                    operation_id: operation_id.0.clone(),
                    detail: e.to_string(),
                });
            }
        };

        // 6. Parse per-ref report-status from remote reply
        let (unpack_ok, per_ref_status) = match parse_report_status(&raw_reply) {
            Ok(parsed) => parsed,
            Err(e) => {
                self.mark_operation_unknown(
                    namespace,
                    operation_id,
                    &format!("partial or unparseable remote reply: {e}"),
                    now_ms,
                )?;
                return Err(HubError::RemoteOutcomeUnknown {
                    operation_id: operation_id.0.clone(),
                    detail: e.to_string(),
                });
            }
        };

        let op_record = self.finalize_from_report_status(
            namespace,
            operation_id,
            &commands,
            unpack_ok,
            &per_ref_status,
            now_ms,
        )?;

        Ok(GitReceiveResponse {
            operation: op_record,
            raw_reply_pkt: raw_reply,
        })
    }

    /// Reconciles an `Unknown` Git operation against the trusted upstream's current refs.
    ///
    /// - A matching `new_oid` (or ref absence for a `Delete`) confirms the visible state and
    ///   transitions that ref to `ReconciledConfirmed`.
    /// - Seeing `old_oid` alone CANNOT exclude an in-flight push; seeing `old_oid` or a divergent
    ///   OID retains `Unknown`, records `observed_oid` for the operator, and keeps automatic retry
    ///   and takeover PAUSED!
    pub fn reconcile_operation(
        &self,
        namespace: &Namespace,
        operation_id: &OperationId,
        now_ms: i64,
    ) -> Result<GitOperationRecord, HubError> {
        let op = self
            .get_operation(namespace, operation_id)?
            .ok_or_else(|| {
                HubError::NotFound(format!(
                    "git operation '{}:{}'",
                    namespace.0, operation_id.0
                ))
            })?;
        let remote = self
            .remotes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&op.repo)
            .cloned()
            .ok_or_else(|| HubError::NotFound(format!("unknown git repository '{}'", op.repo)))?;

        let observed_refs = self
            .upstream(namespace, &remote)?
            .refs(remote.object_format)?;

        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn
            .transaction()
            .map_err(|e| HubError::Storage(e.to_string()))?;
        let mut all_confirmed = true;
        for r in &op.refs {
            let obs = observed_refs.get(&r.full_ref).cloned();
            let confirmed = match r.action {
                GitRefAction::Delete => obs.is_none(),
                GitRefAction::Create
                | GitRefAction::FastForwardUpdate
                | GitRefAction::NonFastForwardUpdate => obs.as_deref() == Some(r.new_oid.as_str()),
            };
            let next_status = if confirmed {
                GitOperationStatus::ReconciledConfirmed
            } else {
                all_confirmed = false;
                GitOperationStatus::Unknown
            };
            tx.execute(
                "UPDATE git_operation_refs
                 SET ref_status = ?1, observed_oid = ?2, updated_at_ms = ?3
                 WHERE namespace = ?4 AND operation_id = ?5 AND full_ref = ?6",
                params![
                    next_status.as_str(),
                    obs,
                    now_ms,
                    namespace.0,
                    operation_id.0,
                    r.full_ref,
                ],
            )
            .map_err(|e| HubError::Storage(e.to_string()))?;
        }

        let op_status = if all_confirmed {
            GitOperationStatus::ReconciledConfirmed
        } else {
            GitOperationStatus::Unknown
        };
        let detail = if all_confirmed {
            "visible remote refs match proposed state"
        } else {
            "remote state remains inconclusive or divergent; retry and takeover remain paused"
        };
        tx.execute(
            "UPDATE git_operations
             SET status = ?1, detail = ?2, updated_at_ms = ?3
             WHERE namespace = ?4 AND operation_id = ?5",
            params![
                op_status.as_str(),
                detail,
                now_ms,
                namespace.0,
                operation_id.0,
            ],
        )
        .map_err(|e| HubError::Storage(e.to_string()))?;
        tx.commit().map_err(|e| HubError::Storage(e.to_string()))?;
        drop(conn);

        self.get_operation(namespace, operation_id)?
            .ok_or_else(|| HubError::NotFound(operation_id.0.clone()))
    }

    pub fn is_retry_paused_for_ref(&self, repo: &str, full_ref: &str) -> Result<bool, HubError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM git_operation_refs
                 WHERE repo = ?1 AND full_ref = ?2 AND ref_status = 'UNKNOWN'
                 LIMIT 1",
                params![repo, full_ref],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| HubError::Storage(e.to_string()))?;
        Ok(exists.is_some())
    }

    pub fn get_operation(
        &self,
        namespace: &Namespace,
        operation_id: &OperationId,
    ) -> Result<Option<GitOperationRecord>, HubError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        struct OpRow {
            capsule_id: String,
            epoch: i64,
            repo: String,
            status: String,
            dispatch_count: i64,
            detail: String,
        }
        let row: Option<OpRow> = conn
            .query_row(
                "SELECT capsule_id, epoch, repo, status, dispatch_count, detail
                 FROM git_operations
                 WHERE namespace = ?1 AND operation_id = ?2",
                params![namespace.0, operation_id.0],
                |r| {
                    Ok(OpRow {
                        capsule_id: r.get(0)?,
                        epoch: r.get(1)?,
                        repo: r.get(2)?,
                        status: r.get(3)?,
                        dispatch_count: r.get(4)?,
                        detail: r.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(|e| HubError::Storage(e.to_string()))?;

        let Some(r) = row else {
            return Ok(None);
        };

        let mut stmt = conn
            .prepare(
                "SELECT full_ref, old_oid, new_oid, action, ref_status, observed_oid
                 FROM git_operation_refs
                 WHERE namespace = ?1 AND operation_id = ?2
                 ORDER BY full_ref ASC",
            )
            .map_err(|e| HubError::Storage(e.to_string()))?;
        let refs = stmt
            .query_map(params![namespace.0, operation_id.0], |rr| {
                Ok(GitRefOpRecord {
                    full_ref: rr.get(0)?,
                    old_oid: rr.get(1)?,
                    new_oid: rr.get(2)?,
                    action: GitRefAction::parse(&rr.get::<_, String>(3)?),
                    status: GitOperationStatus::parse(&rr.get::<_, String>(4)?),
                    observed_oid: rr.get(5)?,
                })
            })
            .map_err(|e| HubError::Storage(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| HubError::Storage(e.to_string()))?;

        Ok(Some(GitOperationRecord {
            namespace: namespace.clone(),
            operation_id: operation_id.clone(),
            capsule_id: CapsuleId::new(r.capsule_id),
            epoch: Epoch(r.epoch.max(0) as u64),
            repo: r.repo,
            status: GitOperationStatus::parse(&r.status),
            dispatch_count: r.dispatch_count.max(0) as u64,
            detail: r.detail,
            refs,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn persist_pending_operation(
        &self,
        namespace: &Namespace,
        operation_id: &OperationId,
        capsule_id: &CapsuleId,
        epoch: Epoch,
        repo: &str,
        classified: &[(ParsedReceiveCommand, GitRefAction)],
        now_ms: i64,
    ) -> Result<(), HubError> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn
            .transaction()
            .map_err(|e| HubError::Storage(e.to_string()))?;
        tx.execute(
            "INSERT INTO git_operations (
                namespace, operation_id, capsule_id, epoch, repo, status, dispatch_count,
                detail, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, 'PENDING', 1, 'authorized and dispatching', ?6, ?6)",
            params![
                namespace.0,
                operation_id.0,
                capsule_id.0,
                epoch.0 as i64,
                repo,
                now_ms,
            ],
        )
        .map_err(|e| HubError::Storage(e.to_string()))?;
        for (cmd, action) in classified {
            tx.execute(
                "INSERT INTO git_operation_refs (
                    namespace, operation_id, capsule_id, repo, full_ref, old_oid, new_oid,
                    action, ref_status, observed_oid, updated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'PENDING', NULL, ?9)",
                params![
                    namespace.0,
                    operation_id.0,
                    capsule_id.0,
                    repo,
                    cmd.full_ref,
                    cmd.old_oid,
                    cmd.new_oid,
                    action.as_str(),
                    now_ms,
                ],
            )
            .map_err(|e| HubError::Storage(e.to_string()))?;
        }
        tx.commit().map_err(|e| HubError::Storage(e.to_string()))?;
        Ok(())
    }

    fn mark_operation_unknown(
        &self,
        namespace: &Namespace,
        operation_id: &OperationId,
        detail: &str,
        now_ms: i64,
    ) -> Result<(), HubError> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn
            .transaction()
            .map_err(|e| HubError::Storage(e.to_string()))?;
        tx.execute(
            "UPDATE git_operations
             SET status = 'UNKNOWN', detail = ?1, updated_at_ms = ?2
             WHERE namespace = ?3 AND operation_id = ?4",
            params![detail, now_ms, namespace.0, operation_id.0],
        )
        .map_err(|e| HubError::Storage(e.to_string()))?;
        tx.execute(
            "UPDATE git_operation_refs
             SET ref_status = 'UNKNOWN', updated_at_ms = ?1
             WHERE namespace = ?2 AND operation_id = ?3",
            params![now_ms, namespace.0, operation_id.0],
        )
        .map_err(|e| HubError::Storage(e.to_string()))?;
        tx.commit().map_err(|e| HubError::Storage(e.to_string()))?;
        Ok(())
    }

    fn finalize_from_report_status(
        &self,
        namespace: &Namespace,
        operation_id: &OperationId,
        commands: &[ParsedReceiveCommand],
        unpack_ok: bool,
        per_ref_status: &HashMap<String, Result<(), String>>,
        now_ms: i64,
    ) -> Result<GitOperationRecord, HubError> {
        let mut all_ok = unpack_ok;
        let mut any_unknown = false;
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn
            .transaction()
            .map_err(|e| HubError::Storage(e.to_string()))?;

        for r in commands {
            let next = if !unpack_ok {
                all_ok = false;
                GitOperationStatus::Rejected
            } else {
                match per_ref_status.get(&r.full_ref) {
                    Some(Ok(())) => GitOperationStatus::Succeeded,
                    Some(Err(_)) => {
                        all_ok = false;
                        GitOperationStatus::Rejected
                    }
                    None => {
                        all_ok = false;
                        any_unknown = true;
                        GitOperationStatus::Unknown
                    }
                }
            };
            tx.execute(
                "UPDATE git_operation_refs
                 SET ref_status = ?1, updated_at_ms = ?2
                 WHERE namespace = ?3 AND operation_id = ?4 AND full_ref = ?5",
                params![
                    next.as_str(),
                    now_ms,
                    namespace.0,
                    operation_id.0,
                    r.full_ref,
                ],
            )
            .map_err(|e| HubError::Storage(e.to_string()))?;
        }

        let final_status = if any_unknown {
            GitOperationStatus::Unknown
        } else if all_ok {
            GitOperationStatus::Succeeded
        } else {
            GitOperationStatus::Rejected
        };
        let detail = match final_status {
            GitOperationStatus::Succeeded => "all refs confirmed ok by remote report-status",
            GitOperationStatus::Rejected => "remote rejected unpack or one or more refs",
            _ => "missing per-ref status in remote report-status; marked Unknown",
        };
        tx.execute(
            "UPDATE git_operations
             SET status = ?1, detail = ?2, updated_at_ms = ?3
             WHERE namespace = ?4 AND operation_id = ?5",
            params![
                final_status.as_str(),
                detail,
                now_ms,
                namespace.0,
                operation_id.0,
            ],
        )
        .map_err(|e| HubError::Storage(e.to_string()))?;
        tx.commit().map_err(|e| HubError::Storage(e.to_string()))?;
        drop(conn);

        self.get_operation(namespace, operation_id)?
            .ok_or_else(|| HubError::NotFound(operation_id.0.clone()))
    }
}

fn init_bare(path: &Path, format: GitObjectFormat) -> Result<(), HubError> {
    let object_format = match format {
        GitObjectFormat::Sha1 => "--object-format=sha1",
        GitObjectFormat::Sha256 => "--object-format=sha256",
    };
    if !Command::new("git")
        .args(["init", "--bare", "--quiet", object_format])
        .arg(path)
        .output()?
        .status
        .success()
    {
        return Err(HubError::Git(
            "failed to initialize bare Git object store".into(),
        ));
    }
    Ok(())
}

fn has_commit(path: &Path, oid: &str) -> Result<bool, HubError> {
    Ok(Command::new("git")
        .arg("--git-dir")
        .arg(path)
        .args(["cat-file", "-e", &format!("{oid}^{{commit}}")])
        .output()?
        .status
        .success())
}

impl HttpsSession<'_> {
    fn fetch_ref(&self, mirror: &Path, full_ref: &str) -> Result<(), HubError> {
        // A clean environment prevents ambient Git settings from changing the
        // validated route or recording credentials.
        let mut git = Command::new("git");
        git.env_clear();
        for name in ["PATH", "SystemRoot", "TEMP", "TMP"] {
            if let Some(value) = std::env::var_os(name) {
                git.env(name, value);
            }
        }
        git.env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env(
                "GIT_CONFIG_GLOBAL",
                if cfg!(windows) { "NUL" } else { "/dev/null" },
            )
            .env("GIT_ALLOW_PROTOCOL", "https")
            .arg("--git-dir")
            .arg(mirror)
            .args([
                "-c",
                "http.followRedirects=false",
                "-c",
                "credential.helper=",
                "-c",
                "http.sslVerify=true",
                "-c",
                "http.lowSpeedLimit=1",
                "-c",
                "http.lowSpeedTime=30",
            ]);
        if let Some(proxy) = &self.route.proxy {
            // Preserve the pool's decision for mirror fetches without putting
            // proxy credentials on the command line.
            git.env("KARYON_UPSTREAM_PROXY", proxy.as_str())
                .arg("--config-env=http.proxy=KARYON_UPSTREAM_PROXY");
        } else {
            git.args(["-c", "http.proxy="]);
        }
        if self.route.proxy.is_none()
            && self
                .host
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .is_err()
        {
            // Older Git versions silently ignore unknown -c settings. Refuse to
            // hand a DNS name to Git unless it understands CURLOPT_RESOLVE.
            let options = Command::new("git").args(["help", "--config"]).output()?;
            if !options.status.success()
                || !options
                    .stdout
                    .split(|&b| b == b'\n')
                    .any(|s| s.trim_ascii().eq_ignore_ascii_case(b"http.curloptResolve"))
            {
                return Err(HubError::Git(
                    "Git lacks HTTPS address pinning support".into(),
                ));
            }
            let ip = match self.pinned.ip() {
                IpAddr::V4(ip) => ip.to_string(),
                IpAddr::V6(ip) => format!("[{ip}]"),
            };
            git.arg("-c").arg(format!(
                "http.curloptResolve={}:{}:{ip}",
                self.host,
                self.pinned.port()
            ));
        }
        // libcurl expects a PEM CA file even when the host supplied DER.
        let mut pem = None;
        if let Some(path) = self.ca_cert_path {
            let bytes = std::fs::read(path)?;
            if is_pem(&bytes) {
                git.env("GIT_SSL_CAINFO", path);
            } else {
                let mut file = tempfile::NamedTempFile::new()?;
                writeln!(file, "-----BEGIN CERTIFICATE-----")?;
                for line in STANDARD.encode(bytes).as_bytes().chunks(64) {
                    file.write_all(line)?;
                    file.write_all(b"\n")?;
                }
                writeln!(file, "-----END CERTIFICATE-----")?;
                git.env("GIT_SSL_CAINFO", file.path());
                pem = Some(file);
            }
        }
        if let Some(auth) = &self.auth {
            let value = Zeroizing::new(format!("Authorization: {}", auth.header.as_str()));
            git.env("GIT_CONFIG_COUNT", "1")
                .env("GIT_CONFIG_KEY_0", "http.extraHeader")
                .env("GIT_CONFIG_VALUE_0", value.as_str());
        }
        let ref_hash = hex::encode(Sha256::digest(full_ref.as_bytes()));
        let mut child = git
            .args([
                "fetch",
                "--quiet",
                "--no-tags",
                "--no-write-fetch-head",
                "--no-recurse-submodules",
                self.url,
                &format!("+{full_ref}:refs/karyon-mirror/{ref_hash}"),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        drop(git);
        let start = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if start.elapsed() >= REQUEST_TIMEOUT {
                let _ = child.kill();
                let _ = child.wait();
                return Err(HubError::Git("Git HTTPS mirror fetch timed out".into()));
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        drop(pem);
        if !status.success() {
            return Err(HubError::Git("Git HTTPS mirror fetch failed".into()));
        }
        Ok(())
    }

    fn prepare_mirror(
        &self,
        db_path: &Path,
        repo: &str,
        format: GitObjectFormat,
        refs: &HashMap<String, String>,
        commands: &[ParsedReceiveCommand],
    ) -> Result<PathBuf, HubError> {
        let mirror = db_path
            .with_file_name("git-mirrors")
            .join(hex::encode(Sha256::digest(repo.as_bytes())));
        if !mirror.join("HEAD").try_exists()? {
            init_bare(&mirror, format)?;
        }
        let zero = format.zero_oid();
        for cmd in commands {
            let base = refs.get(&cmd.full_ref).unwrap_or(&cmd.old_oid);
            if cmd.new_oid == zero || *base == zero || has_commit(&mirror, base)? {
                continue;
            }
            self.fetch_ref(&mirror, &cmd.full_ref)?;
            // Only trusted upstream objects can establish the base. Check before unpacking guest data.
            if !has_commit(&mirror, base)? {
                return Err(HubError::Git(
                    "advertised Git base missing from host mirror".into(),
                ));
            }
        }
        Ok(mirror)
    }
}

/// Use identical, disposable object stores for local and HTTPS ancestry checks.
/// The guest's submitted objects never enter the persistent trusted mirror.
fn classify_commands_with_host_graph(
    upstream: &Upstream<'_>,
    format: GitObjectFormat,
    db_path: &Path,
    repo: &str,
    commands: &[ParsedReceiveCommand],
    pack_bytes: &[u8],
) -> Result<Vec<(ParsedReceiveCommand, GitRefAction)>, HubError> {
    let zero = format.zero_oid();
    let remote_refs = upstream.refs(format)?;
    let needs_object_graph = commands
        .iter()
        .any(|c| c.new_oid != zero && (c.old_oid != zero || remote_refs.contains_key(&c.full_ref)));

    let scratch = if needs_object_graph {
        let trusted_repo = match upstream {
            Upstream::Local(path, _) => path.to_path_buf(),
            Upstream::Https(session) => {
                session.prepare_mirror(db_path, repo, format, &remote_refs, commands)?
            }
        };
        let scratch = tempfile::Builder::new()
            .prefix("karyon-git-ancestry-")
            .tempdir()?;
        let dir = scratch.path();
        init_bare(dir, format)?;
        let upstream_objs = std::fs::canonicalize(trusted_repo.join("objects"))?;
        let objects = upstream_objs.to_string_lossy();
        #[cfg(windows)]
        let objects = objects.trim_start_matches(r"\\?\").replace('\\', "/");
        std::fs::write(dir.join("objects/info/alternates"), format!("{objects}\n"))?;

        // Unpack the submitted packfile into scratch if non-empty
        if !pack_bytes.is_empty() {
            let mut child = Command::new("git")
                .arg("--git-dir")
                .arg(dir)
                .arg("unpack-objects")
                .arg("-q")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?;
            let written = child
                .stdin
                .take()
                .ok_or_else(|| HubError::Git("missing Git stdin".into()))?
                .write_all(pack_bytes);
            if !child.wait()?.success() || written.is_err() {
                return Err(HubError::Git(
                    "failed to unpack submitted packfile for ancestry verification".into(),
                ));
            }
        }
        Some(scratch)
    } else {
        None
    };

    let mut classified = Vec::with_capacity(commands.len());
    for cmd in commands {
        let remote_tip = remote_refs.get(&cmd.full_ref);
        let action = if cmd.new_oid == zero {
            GitRefAction::Delete
        } else if cmd.old_oid == zero && remote_tip.is_none() {
            GitRefAction::Create
        } else {
            let dir = scratch
                .as_ref()
                .ok_or_else(|| HubError::Git("missing scratch repo".into()))?
                .path();
            let expected_base = remote_tip.unwrap_or(&cmd.old_oid);
            for oid in [expected_base, &cmd.new_oid] {
                if !has_commit(dir, oid)? {
                    return Err(HubError::Git("missing commit in host object graph".into()));
                }
            }
            let status = Command::new("git")
                .arg("--git-dir")
                .arg(dir)
                .args(["merge-base", "--is-ancestor", expected_base, &cmd.new_oid])
                .output()?
                .status;
            match status.code() {
                Some(0)
                    if matches!(upstream, Upstream::Https(_)) && expected_base != &cmd.old_oid =>
                {
                    // Otherwise a concurrent tip change could make the server accept
                    // a different base from the one whose ancestry we checked.
                    return Err(HubError::Forbidden(
                        "Git base differs from advertised tip".into(),
                    ));
                }
                Some(0) => GitRefAction::FastForwardUpdate,
                Some(1) => GitRefAction::NonFastForwardUpdate,
                _ => return Err(HubError::Git("git merge-base --is-ancestor failed".into())),
            }
        };
        classified.push((cmd.clone(), action));
    }
    Ok(classified)
}

fn run_git_receive_pack(bare_repo: &Path, request_body: &[u8]) -> Result<Vec<u8>, HubError> {
    let mut child = Command::new("git")
        .arg("receive-pack")
        .arg("--stateless-rpc")
        .arg(bare_repo)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(request_body)?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() && out.stdout.is_empty() {
        return Err(HubError::Git("git receive-pack failed".into()));
    }
    Ok(out.stdout)
}

pub fn run_git_ls_remote(bare_repo: &Path) -> Result<HashMap<String, String>, HubError> {
    let out = Command::new("git")
        .arg("ls-remote")
        .arg(bare_repo)
        .output()?;
    if !out.status.success() {
        return Err(HubError::Git("git ls-remote failed".into()));
    }
    let mut map = HashMap::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some((oid, ref_name)) = line.split_once('\t') {
            map.insert(ref_name.trim().to_owned(), oid.trim().to_ascii_lowercase());
        }
    }
    Ok(map)
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod proxy_tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
    use tokio::net::TcpListener;

    const OK_REPORT: &str = "000eunpack ok\n0017ok refs/heads/main\n";

    #[test]
    fn report_status_accepts_plain_and_github_flushes() {
        for reply in [
            format!("{OK_REPORT}0000"),
            format!("{OK_REPORT}00000000"),
            format!("002a\x01{OK_REPORT}0009\x0100000000"),
        ] {
            let (unpack_ok, refs) = parse_report_status(reply.as_bytes()).unwrap();
            assert!(unpack_ok);
            assert_eq!(refs["refs/heads/main"], Ok(()));
        }
    }

    #[test]
    fn report_status_rejects_other_trailing_data() {
        for tail in ["0005x", "extra", "000", "0000extra", "00000000"] {
            let reply = format!("{OK_REPORT}0000{tail}");
            assert!(
                matches!(
                    parse_report_status(reply.as_bytes()),
                    Err(HubError::Protocol(msg)) if msg == "trailing report-status data"
                ),
                "tail: {tail:?}"
            );
        }
    }

    #[test]
    fn report_status_rejects_extra_flush_inside_or_after_sideband() {
        let nested = format!("002a\x01{OK_REPORT}000d\x01000000000000");
        assert!(matches!(
            parse_report_status(nested.as_bytes()),
            Err(HubError::Protocol(msg)) if msg == "trailing report-status data"
        ));
        let outer = format!("002a\x01{OK_REPORT}0009\x01000000000000");
        assert!(matches!(
            parse_report_status(outer.as_bytes()),
            Err(HubError::Protocol(msg)) if msg == "trailing Git sideband data"
        ));
    }

    #[test]
    fn private_opt_in_does_not_enable_proxying_or_relax_link_local_checks() {
        let pool = PinnedHttpsPool::default();
        for host in [
            "127.10.20.30",
            "[::1]",
            "[::ffff:127.0.0.1]",
            "10.2.3.4",
            "172.16.1.1",
            "192.168.0.4",
            "100.64.0.1",
            "[fd12::1]",
        ] {
            let url = format!("https://{host}/repo");
            assert!(validate_https_url(&url, false).is_err(), "{host}");
            let (_, pinned) = validate_https_url(&url, true).unwrap();
            let route = pool
                .client_for("git.example", pinned, None, Some("http://proxy:7890"))
                .unwrap();
            assert!(route.proxy.is_none(), "{host}");
        }
        for url in ["https://169.254.169.254/", "https://[fe80::1]/"] {
            assert!(validate_https_url(url, true).is_err());
        }
        let mixed = [
            "8.8.8.8:443".parse().unwrap(),
            "10.1.2.3:443".parse().unwrap(),
        ];
        assert!(validate_addresses(mixed.into_iter(), false).is_err());
        let address = validate_addresses(mixed.into_iter(), true).unwrap();
        assert_eq!(address.first, mixed[0]);
        assert!(!address.all_public);
    }

    #[tokio::test]
    async fn public_https_uses_connect_and_invalidates_cache_when_route_changes() {
        let pool = PinnedHttpsPool::default();
        let pinned =
            validate_addresses(std::iter::once("8.8.8.8:8443".parse().unwrap()), false).unwrap();
        let host = "git.example.invalid";
        for _ in 0..2 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy = format!("http://{}", listener.local_addr().unwrap());
            let route = pool.client_for(host, pinned, None, Some(&proxy)).unwrap();
            let request = tokio::spawn(async move {
                route
                    .client
                    .get(format!("https://{host}:8443/repo"))
                    .send()
                    .await
            });
            let line = tokio::time::timeout(Duration::from_secs(3), async {
                let (stream, _) = listener.accept().await.unwrap();
                BufReader::new(stream)
                    .lines()
                    .next_line()
                    .await
                    .unwrap()
                    .unwrap()
            })
            .await
            .unwrap();
            assert_eq!(line, "CONNECT git.example.invalid:8443 HTTP/1.1");
            assert!(request.await.unwrap().is_err());
        }
        assert!(
            pool.client_for(host, pinned, None, None)
                .unwrap()
                .proxy
                .is_none()
        );
    }

    #[tokio::test]
    async fn mirror_fetch_uses_the_same_connect_route_as_receive_pack() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = format!("http://{}", listener.local_addr().unwrap());
        let host = "git.example.invalid";
        let (_, address) = validate_https_url("https://8.8.8.8/repo", false).unwrap();
        let route = PinnedHttpsPool::default()
            .client_for(host, address, None, Some(&proxy))
            .unwrap();
        let fetch = tokio::task::spawn_blocking(move || {
            let dir = tempfile::tempdir().unwrap();
            init_bare(dir.path(), GitObjectFormat::Sha1).unwrap();
            HttpsSession {
                url: "https://git.example.invalid/repo",
                pinned: address.first,
                host: host.into(),
                ca_cert_path: None,
                route,
                worker: &HttpsWorker::start().unwrap(),
                auth: None,
            }
            .fetch_ref(dir.path(), "refs/heads/main")
        });
        let line = tokio::time::timeout(Duration::from_secs(5), async {
            let (stream, _) = listener.accept().await.unwrap();
            BufReader::new(stream)
                .lines()
                .next_line()
                .await
                .unwrap()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(line.starts_with("CONNECT git.example.invalid:443 HTTP/"));
        // The fake proxy closes the tunnel before TLS.
        assert!(fetch.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn loopback_pin_connects_directly_with_tls_even_for_a_dns_name() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pinned = listener.local_addr().unwrap();
        let host = "local.example.invalid";
        let route = PinnedHttpsPool::default()
            .client_for(
                host,
                validate_addresses(std::iter::once(pinned), true).unwrap(),
                None,
                Some("http://127.0.0.1:1"),
            )
            .unwrap();
        let request = tokio::spawn(async move {
            route
                .client
                .get(format!("https://{host}:{}/", pinned.port()))
                .send()
                .await
        });
        let first_byte = tokio::time::timeout(Duration::from_secs(3), async {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.read_u8().await.unwrap()
        })
        .await
        .unwrap();
        assert_eq!(first_byte, 0x16); // TLS handshake
        assert!(request.await.unwrap().is_err());
    }
}
