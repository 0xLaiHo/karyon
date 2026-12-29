use crate::OciError;
use crate::unpack::build_tar_with_entries;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FetchedLayer {
    pub digest: String,
    pub tar_bytes: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FetchedImage {
    pub manifest_digest: String,
    /// Layers ordered bottom-to-top (standard OCI manifest order).
    pub layers_bottom_first: Vec<FetchedLayer>,
    pub image_env: BTreeMap<String, String>,
    pub working_dir: Option<PathBuf>,
}

#[async_trait]
pub trait RegistryFetcher: Send + Sync {
    async fn fetch_image(
        &self,
        image_ref: &str,
        registry_mirrors: &[String],
    ) -> Result<FetchedImage, OciError>;
}

const MANIFEST_ACCEPT_HEADER: &str = "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json";

/// Fail-Closed SSRF & registry access policy for host-side OCI image pulls (`K12`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryAccessPolicy {
    /// Optional allowlist of permitted registry hosts (`host` or `host:port`, or `*.domain.tld`).
    /// Empty means any public HTTPS registry that passes IP/SSRF validation is permitted.
    pub allowed_registries: Vec<String>,
    /// Permit plaintext `http://` URLs (default `false`: HTTPS only).
    pub allow_http: bool,
    /// Permit loopback/private/link-local/CGNAT/IMDS IP addresses (default `false`: Fail-Closed).
    pub allow_private_ips: bool,
    /// Maximum HTTP redirect hops followed with full SSRF validation at each hop.
    pub max_redirects: usize,
    /// Per-request HTTP timeout.
    pub request_timeout: Duration,
}

impl Default for RegistryAccessPolicy {
    fn default() -> Self {
        let allowed_registries = std::env::var("KARYON_ALLOWED_REGISTRIES")
            .ok()
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        Self {
            allowed_registries,
            allow_http: false,
            allow_private_ips: false,
            max_redirects: 5,
            request_timeout: Duration::from_secs(60),
        }
    }
}

impl RegistryAccessPolicy {
    /// Explicit local-test opt-in allowing loopback `http://` mock registries.
    pub fn allow_local_for_test() -> Self {
        Self {
            allowed_registries: Vec::new(),
            allow_http: true,
            allow_private_ips: true,
            max_redirects: 5,
            request_timeout: Duration::from_secs(30),
        }
    }
}

/// Hard resource limits bounding OCI manifest, layer blob, decompression, unpack, and concurrency (`K13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OciPullLimits {
    pub max_manifest_bytes: u64,
    pub max_config_bytes: u64,
    pub max_bearer_token_bytes: u64,
    pub max_compressed_layer_bytes: u64,
    pub max_uncompressed_layer_bytes: u64,
    pub max_total_image_bytes: u64,
    pub max_entries_per_layer: usize,
    pub max_concurrent_pulls: usize,
}

impl Default for OciPullLimits {
    fn default() -> Self {
        Self {
            max_manifest_bytes: 4 * 1024 * 1024,            // 4 MiB
            max_config_bytes: 4 * 1024 * 1024,              // 4 MiB
            max_bearer_token_bytes: 256 * 1024,             // 256 KiB
            max_compressed_layer_bytes: 1024 * 1024 * 1024, // 1 GiB
            max_uncompressed_layer_bytes: 2 * 1024 * 1024 * 1024, // 2 GiB
            max_total_image_bytes: 4 * 1024 * 1024 * 1024,  // 4 GiB
            max_entries_per_layer: 200_000,
            max_concurrent_pulls: 4,
        }
    }
}

/// Returns `true` if `ip` belongs to loopback, private RFC1918, link-local / cloud IMDS
/// (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`), multicast, benchmark, documentation, or
/// unspecified ranges (`K12`).
pub fn is_forbidden_registry_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => is_forbidden_v6(v6),
    }
}

fn is_forbidden_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || a == 0
        || (a == 100 && (64..=127).contains(&b)) // RFC 6598 CGNAT
        || (a == 198 && (b == 18 || b == 19)) // RFC 2544 benchmark / Karyon steer CIDR
        || (a == 192 && b == 0 && c == 0) // IETF protocol assignments
        || a >= 240 // Reserved
}

fn is_forbidden_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_v4(v4);
    }
    let seg0 = ip.segments()[0];
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 unique local
        || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (seg0 & 0xffc0) == 0xfec0 // deprecated site-local
        || (seg0 == 0x2001 && ip.segments()[1] == 0x0db8) // documentation
}

fn registry_host_allowed(allowlist: &[String], host: &str, port: Option<u16>) -> bool {
    if allowlist.is_empty() {
        return true;
    }
    let host_low = host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    let host_port = port.map(|p| format!("{host_low}:{p}"));
    allowlist.iter().any(|pattern| {
        let pat = pattern.trim().to_ascii_lowercase();
        if pat.is_empty() {
            return false;
        }
        if let Some(suffix) = pat.strip_prefix("*.") {
            host_low.ends_with(&format!(".{suffix}")) && host_low.len() > suffix.len() + 1
        } else {
            host_low == pat || host_port.as_deref() == Some(pat.as_str())
        }
    })
}

/// Host-side HTTP OCI registry fetcher honoring `registry_mirrors`, host `HTTPS_PROXY`,
/// OCI Distribution v2 `WWW-Authenticate: Bearer` token exchange, multi-arch Image Indexes,
/// Fail-Closed SSRF validation (`K12`), and streaming size bounds (`K13`).
pub struct HttpRegistryFetcher {
    policy: RegistryAccessPolicy,
    limits: OciPullLimits,
    proxy_url: Option<String>,
    staging_seq: AtomicU64,
}

impl HttpRegistryFetcher {
    pub fn new() -> Result<Self, OciError> {
        Self::with_policy(RegistryAccessPolicy::default(), OciPullLimits::default())
    }

    pub fn with_policy(
        policy: RegistryAccessPolicy,
        limits: OciPullLimits,
    ) -> Result<Self, OciError> {
        let proxy_url = std::env::var("HTTPS_PROXY")
            .or_else(|_| std::env::var("https_proxy"))
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        if let Some(ref p) = proxy_url {
            let _ = reqwest::Proxy::https(p)
                .map_err(|e| OciError::Registry(format!("invalid HTTPS_PROXY: {e}")))?;
        }
        Ok(Self {
            policy,
            limits,
            proxy_url,
            staging_seq: AtomicU64::new(1),
        })
    }

    pub fn policy(&self) -> &RegistryAccessPolicy {
        &self.policy
    }

    pub fn limits(&self) -> OciPullLimits {
        self.limits
    }

    /// Validates scheme, optional registry allowlist, DNS resolution, and non-private IP checks
    /// (`K12`), returning pinned `SocketAddr`s so the HTTP client cannot suffer DNS rebinding.
    async fn validate_and_resolve_url(
        &self,
        raw_url: &str,
        enforce_registry_allowlist: bool,
    ) -> Result<(reqwest::Url, String, Vec<SocketAddr>), OciError> {
        let parsed = reqwest::Url::parse(raw_url)
            .map_err(|e| OciError::Registry(format!("invalid OCI URL '{raw_url}': {e}")))?;
        match parsed.scheme() {
            "https" => {}
            "http" if self.policy.allow_http => {}
            other => {
                return Err(OciError::PolicyViolation(format!(
                    "disallowed OCI URL scheme '{other}' in '{raw_url}' (K12)"
                )));
            }
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(OciError::PolicyViolation(format!(
                "OCI URL '{raw_url}' must not embed credentials (K12)"
            )));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| OciError::Registry(format!("OCI URL '{raw_url}' missing host")))?
            .to_owned();
        let port = parsed
            .port_or_known_default()
            .ok_or_else(|| OciError::Registry(format!("OCI URL '{raw_url}' missing port")))?;

        if enforce_registry_allowlist
            && !registry_host_allowed(&self.policy.allowed_registries, &host, parsed.port())
        {
            return Err(OciError::PolicyViolation(format!(
                "OCI registry host '{host}' is not in allowed_registries policy (K12)"
            )));
        }

        let bare_host = host.trim_start_matches('[').trim_end_matches(']');
        let addrs: Vec<SocketAddr> = if let Ok(ip) = bare_host.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, port)]
        } else {
            tokio::net::lookup_host((bare_host, port))
                .await
                .map_err(|e| OciError::Registry(format!("DNS resolution failed for '{host}': {e}")))?
                .collect()
        };
        if addrs.is_empty() {
            return Err(OciError::Registry(format!(
                "DNS returned zero addresses for '{host}'"
            )));
        }
        if !self.policy.allow_private_ips {
            for sa in &addrs {
                if is_forbidden_registry_ip(sa.ip()) {
                    return Err(OciError::PolicyViolation(format!(
                        "blocked SSRF target '{}' resolved to forbidden IP {} (K12)",
                        raw_url,
                        sa.ip()
                    )));
                }
            }
        }
        Ok((parsed, bare_host.to_owned(), addrs))
    }

    fn build_pinned_client(&self, host: &str, addrs: &[SocketAddr]) -> Result<reqwest::Client, OciError> {
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(15))
            .timeout(self.policy.request_timeout);
        if host.parse::<IpAddr>().is_err() {
            builder = builder.resolve_to_addrs(host, addrs);
        }
        if let Some(ref proxy_url) = self.proxy_url {
            let proxy = reqwest::Proxy::https(proxy_url)
                .map_err(|e| OciError::Registry(format!("invalid HTTPS_PROXY: {e}")))?;
            builder = builder.proxy(proxy);
        } else {
            builder = builder.no_proxy();
        }
        builder
            .build()
            .map_err(|e| OciError::Registry(format!("failed to build pinned HTTP client: {e}")))
    }

    async fn send_validated_get(
        &self,
        initial_url: &str,
        accept: Option<&str>,
        bearer: Option<&str>,
        query: &[(&str, &str)],
        enforce_registry_allowlist: bool,
    ) -> Result<reqwest::Response, OciError> {
        let mut current_url = initial_url.to_owned();
        let mut send_bearer = bearer.map(str::to_owned);
        let mut check_allowlist = enforce_registry_allowlist;
        let mut include_query = !query.is_empty();

        for hop in 0..=self.policy.max_redirects {
            let (parsed, host, addrs) = self
                .validate_and_resolve_url(&current_url, check_allowlist)
                .await?;
            let client = self.build_pinned_client(&host, &addrs)?;
            let mut req = client.get(parsed.clone());
            if include_query {
                req = req.query(query);
            }
            if let Some(a) = accept {
                req = req.header("Accept", a);
            }
            if let Some(ref tok) = send_bearer {
                req = req.bearer_auth(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| OciError::Registry(format!("HTTP request to '{current_url}' failed: {e}")))?;

            if resp.status().is_redirection() {
                if hop >= self.policy.max_redirects {
                    return Err(OciError::Registry(format!(
                        "too many redirects (>{}) fetching '{initial_url}'",
                        self.policy.max_redirects
                    )));
                }
                let loc = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        OciError::Registry(format!(
                            "redirect {} without Location header from '{current_url}'",
                            resp.status()
                        ))
                    })?;
                let next = parsed.join(loc).map_err(|e| {
                    OciError::Registry(format!("invalid redirect Location '{loc}': {e}"))
                })?;
                // Strip Bearer authorization when redirecting across origins!
                if next.origin() != parsed.origin() {
                    send_bearer = None;
                }
                current_url = next.to_string();
                // Subsequent CDN/blob redirects still undergo strict scheme & private/IMDS IP checks.
                check_allowlist = false;
                include_query = false;
                continue;
            }
            return Ok(resp);
        }
        Err(OciError::Registry(format!(
            "redirect loop exhausted for '{initial_url}'"
        )))
    }

    async fn read_bounded_bytes(
        mut resp: reqwest::Response,
        max_bytes: u64,
        label: &str,
    ) -> Result<Vec<u8>, OciError> {
        if let Some(cl) = resp.content_length()
            && cl > max_bytes
        {
            return Err(OciError::InvalidArchive(format!(
                "OCI {label} Content-Length {cl} exceeds limit {max_bytes} bytes (K13)"
            )));
        }
        let mut buf = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| OciError::Registry(format!("reading OCI {label} chunk: {e}")))?
        {
            if (buf.len() as u64).saturating_add(chunk.len() as u64) > max_bytes {
                return Err(OciError::InvalidArchive(format!(
                    "OCI {label} exceeded limit {max_bytes} bytes while streaming (K13)"
                )));
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(buf)
    }

    /// Streams a compressed OCI layer blob directly to a staging temp file while verifying
    /// `max_compressed_layer_bytes` and streaming SHA-256 against `expected_digest`, then
    /// decompresses with a strict `max_uncompressed_layer_bytes` cap (`K13`).
    async fn stream_and_decompress_layer(
        &self,
        mut resp: reqwest::Response,
        expected_digest: &str,
        media_type: Option<&str>,
    ) -> Result<Vec<u8>, OciError> {
        let max_comp = self.limits.max_compressed_layer_bytes;
        if let Some(cl) = resp.content_length()
            && cl > max_comp
        {
            return Err(OciError::InvalidArchive(format!(
                "OCI layer Content-Length {cl} exceeds max_compressed_layer_bytes {max_comp} (K13)"
            )));
        }
        let seq = self.staging_seq.fetch_add(1, Ordering::Relaxed);
        let staging_path = std::env::temp_dir().join(format!(
            "karyon-oci-blob-{}-{seq}.tmp",
            std::process::id()
        ));
        struct RemoveOnDrop(PathBuf);
        impl Drop for RemoveOnDrop {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }
        let _cleanup = RemoveOnDrop(staging_path.clone());

        let mut file = File::create(&staging_path)?;
        let mut hasher = Sha256::new();
        let mut written: u64 = 0;
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| OciError::Registry(format!("reading OCI layer chunk: {e}")))?
        {
            written = written.saturating_add(chunk.len() as u64);
            if written > max_comp {
                return Err(OciError::InvalidArchive(format!(
                    "OCI compressed layer exceeded max_compressed_layer_bytes {max_comp} (K13)"
                )));
            }
            hasher.update(&chunk);
            file.write_all(&chunk)?;
        }
        file.flush()?;
        drop(file);

        let actual = format!("sha256:{}", hex::encode(hasher.finalize()));
        if actual != expected_digest {
            return Err(OciError::DigestMismatch {
                expected: expected_digest.to_owned(),
                actual,
            });
        }

        let max_uncomp = self.limits.max_uncompressed_layer_bytes;
        let path_for_decode = staging_path.clone();
        let mt_owned = media_type.map(str::to_owned);
        tokio::task::spawn_blocking(move || {
            decompress_file_bounded(&path_for_decode, mt_owned.as_deref(), max_uncomp)
        })
        .await
        .map_err(|e| OciError::Registry(format!("layer decompress task join error: {e}")))?
    }

    async fn fetch_bearer_token(
        &self,
        realm: &str,
        service: Option<&str>,
        scope: Option<&str>,
    ) -> Result<String, OciError> {
        let mut params: Vec<(&str, &str)> = Vec::new();
        if let Some(s) = service
            && !s.is_empty()
        {
            params.push(("service", s));
        }
        if let Some(sc) = scope
            && !sc.is_empty()
        {
            params.push(("scope", sc));
        }
        // K12: Validate Bearer `realm` with the exact same SSRF + scheme + pinned-IP guard!
        let resp = self
            .send_validated_get(realm, None, None, &params, false)
            .await?
            .error_for_status()
            .map_err(|e| OciError::Registry(format!("bearer token HTTP error: {e}")))?;
        let raw = Self::read_bounded_bytes(
            resp,
            self.limits.max_bearer_token_bytes,
            "bearer token",
        )
        .await?;
        let doc: BearerTokenResponse = serde_json::from_slice(&raw)
            .map_err(|e| OciError::Registry(format!("invalid bearer token JSON: {e}")))?;
        doc.token
            .or(doc.access_token)
            .filter(|t| !t.trim().is_empty())
            .ok_or_else(|| OciError::Registry("bearer token response missing token".into()))
    }

    async fn get_with_auth(
        &self,
        url: &str,
        accept: Option<&str>,
        bearer: &mut Option<String>,
    ) -> Result<reqwest::Response, OciError> {
        let resp = self
            .send_validated_get(url, accept, bearer.as_deref(), &[], true)
            .await?;
        if resp.status() != reqwest::StatusCode::UNAUTHORIZED {
            return Ok(resp);
        }

        let challenge = resp
            .headers()
            .get(reqwest::header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let Some(hdr) = challenge else {
            return Ok(resp);
        };
        let Some((realm, service, scope)) = parse_bearer_challenge(&hdr) else {
            return Ok(resp);
        };
        let fresh = self
            .fetch_bearer_token(&realm, service.as_deref(), scope.as_deref())
            .await?;
        *bearer = Some(fresh.clone());
        self.send_validated_get(url, accept, Some(&fresh), &[], true)
            .await
    }
}

#[async_trait]
impl RegistryFetcher for HttpRegistryFetcher {
    async fn fetch_image(
        &self,
        image_ref: &str,
        registry_mirrors: &[String],
    ) -> Result<FetchedImage, OciError> {
        let (registry, repo, tag) = parse_image_ref(image_ref);
        let hosts: Vec<String> = if registry_mirrors.is_empty() {
            vec![registry]
        } else {
            let mut v = registry_mirrors.to_vec();
            v.push(registry);
            v
        };

        let mut last_err = String::from("no registry hosts configured");
        for host in hosts {
            let scheme = if host.starts_with("http://") || host.starts_with("https://") {
                String::new()
            } else {
                "https://".to_owned()
            };
            let mut bearer: Option<String> = None;
            let manifest_url = format!("{scheme}{host}/v2/{repo}/manifests/{tag}");
            let resp = match self
                .get_with_auth(&manifest_url, Some(MANIFEST_ACCEPT_HEADER), &mut bearer)
                .await
            {
                Ok(r) => r,
                Err(e @ OciError::PolicyViolation(_)) | Err(e @ OciError::InvalidArchive(_)) => {
                    return Err(e);
                }
                Err(e) => {
                    last_err = e.to_string();
                    continue;
                }
            };
            if !resp.status().is_success() {
                last_err = format!("HTTP {} from {manifest_url}", resp.status());
                continue;
            }
            let mut manifest_bytes =
                Self::read_bounded_bytes(resp, self.limits.max_manifest_bytes, "manifest").await?;

            // Handle OCI Image Index / Docker Manifest List (multi-arch) by resolving the matching
            // Linux platform manifest digest before pulling config and layers.
            if let Ok(index) = serde_json::from_slice::<OciImageIndex>(&manifest_bytes)
                && !index.manifests.is_empty()
            {
                let selected = select_platform_manifest(&index.manifests).ok_or_else(|| {
                    OciError::InvalidArchive("image index contains no usable manifest".into())
                })?;
                let sub_url = format!("{scheme}{host}/v2/{repo}/manifests/{}", selected.digest);
                let sub_resp = self
                    .get_with_auth(&sub_url, Some(MANIFEST_ACCEPT_HEADER), &mut bearer)
                    .await?
                    .error_for_status()
                    .map_err(|e| OciError::Registry(e.to_string()))?;
                let sub_bytes = Self::read_bounded_bytes(
                    sub_resp,
                    self.limits.max_manifest_bytes,
                    "platform manifest",
                )
                .await?;
                verify_digest(&sub_bytes, &selected.digest)?;
                manifest_bytes = sub_bytes;
            }

            let manifest_digest = sha256_digest(&manifest_bytes);
            let manifest: OciManifestV2 = serde_json::from_slice(&manifest_bytes)
                .map_err(|e| OciError::InvalidArchive(format!("invalid manifest JSON: {e}")))?;

            // Pull config JSON (bounded)
            let cfg_url = format!("{scheme}{host}/v2/{repo}/blobs/{}", manifest.config.digest);
            let cfg_resp = self
                .get_with_auth(&cfg_url, None, &mut bearer)
                .await?
                .error_for_status()
                .map_err(|e| OciError::Registry(e.to_string()))?;
            let cfg_bytes =
                Self::read_bounded_bytes(cfg_resp, self.limits.max_config_bytes, "config").await?;
            verify_digest(&cfg_bytes, &manifest.config.digest)?;
            let (image_env, working_dir) = parse_image_config(&cfg_bytes)?;

            let mut layers = Vec::with_capacity(manifest.layers.len());
            let mut total_uncompressed: u64 = 0;
            for desc in manifest.layers {
                let blob_url = format!("{scheme}{host}/v2/{repo}/blobs/{}", desc.digest);
                let blob_resp = self
                    .get_with_auth(&blob_url, None, &mut bearer)
                    .await?
                    .error_for_status()
                    .map_err(|e| OciError::Registry(e.to_string()))?;
                let tar_bytes = self
                    .stream_and_decompress_layer(blob_resp, &desc.digest, desc.media_type.as_deref())
                    .await?;
                total_uncompressed = total_uncompressed.saturating_add(tar_bytes.len() as u64);
                if total_uncompressed > self.limits.max_total_image_bytes {
                    return Err(OciError::InvalidArchive(format!(
                        "OCI image total uncompressed size {total_uncompressed} exceeds limit {} (K13)",
                        self.limits.max_total_image_bytes
                    )));
                }
                let diff_digest = sha256_digest(&tar_bytes);
                layers.push(FetchedLayer {
                    digest: diff_digest,
                    tar_bytes,
                });
            }
            return Ok(FetchedImage {
                manifest_digest,
                layers_bottom_first: layers,
                image_env,
                working_dir,
            });
        }

        Err(OciError::Registry(format!(
            "failed to pull '{image_ref}': {last_err}"
        )))
    }
}

#[derive(Deserialize)]
struct BearerTokenResponse {
    token: Option<String>,
    access_token: Option<String>,
}

#[derive(Deserialize)]
struct OciPlatform {
    os: Option<String>,
    architecture: Option<String>,
}

#[derive(Deserialize)]
struct OciIndexManifestEntry {
    digest: String,
    platform: Option<OciPlatform>,
}

#[derive(Deserialize)]
struct OciImageIndex {
    manifests: Vec<OciIndexManifestEntry>,
}

fn current_oci_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "arm" => "arm",
        "riscv64" => "riscv64",
        other => other,
    }
}

fn select_platform_manifest(entries: &[OciIndexManifestEntry]) -> Option<&OciIndexManifestEntry> {
    let want_arch = current_oci_arch();
    entries
        .iter()
        .find(|e| {
            e.platform.as_ref().is_some_and(|p| {
                p.os.as_deref() == Some("linux") && p.architecture.as_deref() == Some(want_arch)
            })
        })
        .or_else(|| {
            entries
                .iter()
                .find(|e| e.platform.as_ref().is_some_and(|p| p.os.as_deref() == Some("linux")))
        })
        .or_else(|| entries.first())
}

/// Parses an RFC 6750 / OCI Distribution `WWW-Authenticate: Bearer realm="...",service="...",scope="..."`
/// header into `(realm, service, scope)`.
pub fn parse_bearer_challenge(header: &str) -> Option<(String, Option<String>, Option<String>)> {
    let trimmed = header.trim();
    let rest = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))?;
    let mut realm = None;
    let mut service = None;
    let mut scope = None;

    let mut chars = rest.chars().peekable();
    while chars.peek().is_some() {
        while chars.peek().is_some_and(|c| c.is_whitespace() || *c == ',') {
            chars.next();
        }
        let mut key = String::new();
        while chars.peek().is_some_and(|c| *c != '=' && *c != ',') {
            if let Some(c) = chars.next() {
                key.push(c);
            }
        }
        if chars.peek() != Some(&'=') {
            break;
        }
        chars.next(); // consume '='
        let val = if chars.peek() == Some(&'"') {
            chars.next(); // opening quote
            let mut v = String::new();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if let Some(esc) = chars.next() {
                        v.push(esc);
                    }
                } else if c == '"' {
                    break;
                } else {
                    v.push(c);
                }
            }
            v
        } else {
            let mut v = String::new();
            while chars.peek().is_some_and(|c| *c != ',') {
                if let Some(c) = chars.next() {
                    v.push(c);
                }
            }
            v.trim().to_owned()
        };
        match key.trim().to_ascii_lowercase().as_str() {
            "realm" => realm = Some(val),
            "service" => service = Some(val),
            "scope" => scope = Some(val),
            _ => {}
        }
    }

    realm.map(|r| (r, service, scope))
}

#[derive(Deserialize)]
struct OciDescriptor {
    digest: String,
    #[serde(rename = "mediaType")]
    media_type: Option<String>,
}

#[derive(Deserialize)]
struct OciManifestV2 {
    config: OciDescriptor,
    layers: Vec<OciDescriptor>,
}

#[derive(Deserialize)]
struct DockerArchiveManifestEntry {
    #[serde(rename = "Config")]
    config: String,
    #[serde(rename = "Layers")]
    layers: Vec<String>,
    #[serde(rename = "RepoTags", default)]
    repo_tags: Vec<String>,
}

#[derive(Deserialize)]
struct OciImageConfigDoc {
    config: Option<OciRuntimeConfig>,
}

#[derive(Deserialize)]
struct OciRuntimeConfig {
    #[serde(rename = "Env", default)]
    env: Vec<String>,
    #[serde(rename = "WorkingDir")]
    working_dir: Option<String>,
}

pub(crate) fn parse_image_config(
    cfg_bytes: &[u8],
) -> Result<(BTreeMap<String, String>, Option<PathBuf>), OciError> {
    let doc: OciImageConfigDoc = serde_json::from_slice(cfg_bytes)
        .map_err(|e| OciError::InvalidArchive(format!("invalid image config JSON: {e}")))?;
    let mut env = BTreeMap::new();
    let mut working_dir = None;
    if let Some(cfg) = doc.config {
        for kv in cfg.env {
            if let Some((k, v)) = kv.split_once('=') {
                env.insert(k.to_owned(), v.to_owned());
            }
        }
        if let Some(wd) = cfg.working_dir
            && !wd.trim().is_empty()
        {
            working_dir = Some(PathBuf::from(wd));
        }
    }
    Ok((env, working_dir))
}

fn read_stream_bounded(mut reader: impl Read, max_bytes: u64) -> Result<Vec<u8>, OciError> {
    let mut out = Vec::new();
    let mut limited = (&mut reader).take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut out)?;
    if out.len() as u64 > max_bytes {
        return Err(OciError::InvalidArchive(format!(
            "OCI decompressed layer exceeded max_uncompressed_layer_bytes {max_bytes} (K13)"
        )));
    }
    Ok(out)
}

fn decompress_file_bounded(
    blob_path: &Path,
    media_type: Option<&str>,
    max_uncompressed_bytes: u64,
) -> Result<Vec<u8>, OciError> {
    use std::io::{Seek, SeekFrom};
    let mut f = File::open(blob_path)?;
    let mut magic = [0u8; 4];
    let n = f.read(&mut magic)?;
    f.seek(SeekFrom::Start(0))?;
    if (n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b)
        || media_type.is_some_and(|m| m.contains("gzip"))
    {
        return read_stream_bounded(flate2::read::GzDecoder::new(f), max_uncompressed_bytes);
    }
    if (n >= 4 && magic == [0x28, 0xb5, 0x2f, 0xfd])
        || media_type.is_some_and(|m| m.contains("zstd"))
    {
        let dec = zstd::stream::read::Decoder::new(f)?;
        return read_stream_bounded(dec, max_uncompressed_bytes);
    }
    read_stream_bounded(f, max_uncompressed_bytes)
}

#[allow(dead_code)]
pub(crate) fn decompress_layer_if_needed(
    raw: &[u8],
    media_type: Option<&str>,
) -> Result<Vec<u8>, OciError> {
    let limit = OciPullLimits::default().max_uncompressed_layer_bytes;
    if raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b
        || media_type.is_some_and(|m| m.contains("gzip"))
    {
        return read_stream_bounded(flate2::read::GzDecoder::new(raw), limit);
    }
    if raw.len() >= 4 && raw[0..4] == [0x28, 0xb5, 0x2f, 0xfd]
        || media_type.is_some_and(|m| m.contains("zstd"))
    {
        let dec = zstd::stream::read::Decoder::new(raw)?;
        return read_stream_bounded(dec, limit);
    }
    if raw.len() as u64 > limit {
        return Err(OciError::InvalidArchive(format!(
            "OCI layer exceeded max_uncompressed_layer_bytes {limit} (K13)"
        )));
    }
    Ok(raw.to_vec())
}

pub(crate) struct StagedDockerArchive {
    pub manifest_digest: String,
    pub repo_tags: Vec<String>,
    pub layer_paths_bottom_first: Vec<PathBuf>,
    pub image_env: BTreeMap<String, String>,
    pub working_dir: Option<PathBuf>,
}

/// Streams a Docker-save tar archive into `staging_dir` on disk without buffering layer blobs
/// in memory, validating safe entry paths and parsing `manifest.json` + image config JSON.
pub(crate) fn extract_docker_archive_streaming(
    tar_path: &Path,
    staging_dir: &Path,
    limits: OciPullLimits,
) -> Result<StagedDockerArchive, OciError> {
    fs::create_dir_all(staging_dir)?;
    let file = File::open(tar_path)?;
    let mut archive = tar::Archive::new(file);
    let mut extracted: HashMap<String, PathBuf> = HashMap::new();
    let mut total_staged: u64 = 0;

    for (idx, entry_res) in archive.entries()?.enumerate() {
        if idx >= limits.max_entries_per_layer {
            return Err(OciError::InvalidArchive(format!(
                "docker archive exceeds max_entries_per_layer ({})",
                limits.max_entries_per_layer
            )));
        }
        let mut entry = entry_res?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path_str = entry.path()?.to_string_lossy().replace('\\', "/");
        let clean = path_str.trim_start_matches("./").to_owned();
        if clean.is_empty() || clean.starts_with('/') || clean.split('/').any(|s| s == "..") {
            return Err(OciError::UnsafePath(path_str));
        }
        let remaining = limits.max_total_image_bytes.saturating_sub(total_staged);
        let dst = staging_dir.join(format!("blob-{idx}.bin"));
        let mut out = File::create(&dst)?;
        let copied = std::io::copy(&mut (&mut entry).take(remaining.saturating_add(1)), &mut out)?;
        if copied > remaining {
            return Err(OciError::InvalidArchive(format!(
                "docker archive exceeded max_total_image_bytes ({}) (K13)",
                limits.max_total_image_bytes
            )));
        }
        total_staged = total_staged.saturating_add(copied);
        out.flush()?;
        extracted.insert(clean, dst);
    }

    let manifest_path = extracted
        .get("manifest.json")
        .ok_or_else(|| OciError::InvalidArchive("docker archive missing manifest.json".into()))?;
    let manifest_bytes = fs::read(manifest_path)?;
    let manifest_digest = sha256_digest(&manifest_bytes);
    let entries: Vec<DockerArchiveManifestEntry> = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| OciError::InvalidArchive(format!("invalid docker manifest.json: {e}")))?;
    let first = entries
        .into_iter()
        .next()
        .ok_or_else(|| OciError::InvalidArchive("empty docker manifest.json".into()))?;

    let cfg_path = extracted
        .get(&first.config)
        .ok_or_else(|| OciError::InvalidArchive(format!("missing config '{}'", first.config)))?;
    let cfg_bytes = fs::read(cfg_path)?;
    let (image_env, working_dir) = parse_image_config(&cfg_bytes)?;

    let mut layer_paths = Vec::with_capacity(first.layers.len());
    for layer_name in first.layers {
        let lp = extracted
            .get(&layer_name)
            .ok_or_else(|| OciError::InvalidArchive(format!("missing layer '{layer_name}'")))?;
        layer_paths.push(lp.clone());
    }

    Ok(StagedDockerArchive {
        manifest_digest,
        repo_tags: first.repo_tags,
        layer_paths_bottom_first: layer_paths,
        image_env,
        working_dir,
    })
}

/// Streaming reader computing SHA-256 and byte count of the decompressed tar stream on the fly.
pub(crate) struct Sha256Reader<R> {
    inner: R,
    hasher: Sha256,
    bytes_read: u64,
}

impl<R: std::io::Read> Sha256Reader<R> {
    pub(crate) fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            bytes_read: 0,
        }
    }

    pub(crate) fn finish_draining(mut self) -> Result<(String, u64), OciError> {
        std::io::copy(&mut self, &mut std::io::sink())?;
        let digest = format!("sha256:{}", hex::encode(self.hasher.finalize()));
        Ok((digest, self.bytes_read))
    }
}

impl<R: std::io::Read> std::io::Read for Sha256Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.bytes_read += n as u64;
        }
        Ok(n)
    }
}

/// Opens a staged layer blob file as a streaming decompressed tar reader (plain tar, gzip, or zstd).
pub(crate) fn open_layer_tar_stream(
    blob_path: &Path,
) -> Result<Box<dyn std::io::Read>, OciError> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = File::open(blob_path)?;
    let mut magic = [0u8; 4];
    let n = f.read(&mut magic)?;
    f.seek(SeekFrom::Start(0))?;

    if n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
        return Ok(Box::new(flate2::read::GzDecoder::new(f)));
    }
    if n >= 4 && magic == [0x28, 0xb5, 0x2f, 0xfd] {
        let dec = zstd::stream::read::Decoder::new(f)?;
        return Ok(Box::new(dec));
    }
    Ok(Box::new(f))
}

pub fn sha256_digest(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

pub fn verify_digest(bytes: &[u8], expected: &str) -> Result<(), OciError> {
    let actual = sha256_digest(bytes);
    if actual != expected {
        return Err(OciError::DigestMismatch {
            expected: expected.to_owned(),
            actual,
        });
    }
    Ok(())
}

fn parse_image_ref(image_ref: &str) -> (String, String, String) {
    let (name_part, tag) = match image_ref.rsplit_once(':') {
        Some((l, r)) if !r.contains('/') => (l, r.to_owned()),
        _ => (image_ref, "latest".to_owned()),
    };
    let parts: Vec<&str> = name_part.splitn(2, '/').collect();
    if parts.len() == 2 && (parts[0].contains('.') || parts[0].contains(':')) {
        (parts[0].to_owned(), parts[1].to_owned(), tag)
    } else if parts.len() == 2 {
        ("registry-1.docker.io".to_owned(), name_part.to_owned(), tag)
    } else {
        (
            "registry-1.docker.io".to_owned(),
            format!("library/{name_part}"),
            tag,
        )
    }
}

/// Deterministic in-memory registry fake used for single-flight and LRU eviction tests.
pub struct CountingFakeRegistry {
    images: HashMap<String, FetchedImage>,
    counts: Mutex<HashMap<String, u64>>,
    delay_ms: AtomicU64,
}

impl CountingFakeRegistry {
    pub fn empty() -> Self {
        Self {
            images: HashMap::new(),
            counts: Mutex::new(HashMap::new()),
            delay_ms: AtomicU64::new(0),
        }
    }

    pub fn new_two_images((name_a, size_a): (&str, usize), (name_b, size_b): (&str, usize)) -> Self {
        let mut images = HashMap::new();
        images.insert(name_a.to_owned(), make_synthetic_image(name_a, size_a));
        images.insert(name_b.to_owned(), make_synthetic_image(name_b, size_b));
        Self {
            images,
            counts: Mutex::new(HashMap::new()),
            delay_ms: AtomicU64::new(15),
        }
    }

    pub fn insert_image(&mut self, name: impl Into<String>, img: FetchedImage) {
        self.images.insert(name.into(), img);
    }

    pub fn fetch_count(&self, image_ref: &str) -> u64 {
        self.counts
            .lock()
            .ok()
            .and_then(|m| m.get(image_ref).copied())
            .unwrap_or(0)
    }
}

fn make_synthetic_image(tag: &str, payload_bytes: usize) -> FetchedImage {
    let data = vec![b'K'; payload_bytes];
    let file_name = format!("data/{}.bin", tag.replace([':', '/'], "_"));
    let tar_bytes = build_tar_with_entries(&[(&file_name, &data)]);
    let digest = sha256_digest(&tar_bytes);
    let manifest_digest = sha256_digest(format!("manifest:{tag}:{digest}").as_bytes());
    let mut image_env = BTreeMap::new();
    image_env.insert("PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin".to_owned());
    FetchedImage {
        manifest_digest,
        layers_bottom_first: vec![FetchedLayer { digest, tar_bytes }],
        image_env,
        working_dir: Some(PathBuf::from("/workspace")),
    }
}

#[async_trait]
impl RegistryFetcher for CountingFakeRegistry {
    async fn fetch_image(
        &self,
        image_ref: &str,
        _registry_mirrors: &[String],
    ) -> Result<FetchedImage, OciError> {
        let delay = self.delay_ms.load(Ordering::Relaxed);
        if delay > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
        }
        if let Ok(mut counts) = self.counts.lock() {
            *counts.entry(image_ref.to_owned()).or_insert(0) += 1;
        }
        self.images
            .get(image_ref)
            .cloned()
            .ok_or_else(|| OciError::Registry(format!("image '{image_ref}' not found")))
    }
}

/// Writes a valid Docker-save compatible OCI archive to `archive_path` and returns the pinned
/// SHA-256 manifest digest. Used by offline tests and real-kernel M1 fixtures.
pub fn write_sample_docker_archive(
    archive_path: &Path,
    layers: &[Vec<(&str, &[u8])>],
    env: &BTreeMap<String, String>,
    working_dir: Option<&str>,
) -> Result<String, OciError> {
    if let Some(parent) = archive_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let env_vec: Vec<String> = env.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let cfg_json = serde_json::json!({
        "config": {
            "Env": env_vec,
            "WorkingDir": working_dir,
        }
    });
    let cfg_bytes = serde_json::to_vec(&cfg_json)
        .map_err(|e| OciError::InvalidArchive(e.to_string()))?;

    let mut layer_files: Vec<(String, Vec<u8>)> = Vec::with_capacity(layers.len());
    let mut layer_names: Vec<String> = Vec::with_capacity(layers.len());
    for (idx, entries) in layers.iter().enumerate() {
        let tar_bytes = build_tar_with_entries(entries);
        let name = format!("layer-{idx}.tar");
        layer_names.push(name.clone());
        layer_files.push((name, tar_bytes));
    }

    let manifest_json = serde_json::json!([{
        "Config": "config.json",
        "Layers": layer_names
    }]);
    let manifest_bytes = serde_json::to_vec(&manifest_json)
        .map_err(|e| OciError::InvalidArchive(e.to_string()))?;
    let manifest_digest = sha256_digest(&manifest_bytes);

    let file = File::create(archive_path)?;
    let mut builder = tar::Builder::new(file);

    let mut append_blob = |name: &str, bytes: &[u8]| -> Result<(), OciError> {
        let mut header = tar::Header::new_ustar();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, name, bytes)?;
        Ok(())
    };

    append_blob("manifest.json", &manifest_bytes)?;
    append_blob("config.json", &cfg_bytes)?;
    for (name, bytes) in &layer_files {
        append_blob(name, bytes)?;
    }

    let mut inner = builder.into_inner()?;
    inner.flush()?;
    inner.sync_all()?;
    Ok(manifest_digest)
}
