use crate::ControlError;
use karyon_schema::NodeId;
use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PublicKeyData, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const NODE_SPIFFE_PREFIX: &str = "spiffe://karyon/node/";
pub const RAFT_PEER_SPIFFE_PREFIX: &str = "spiffe://karyon/raft-peer/";
pub const CA_PREV_CERT_FILE: &str = "ca-prev.cert.der";

pub fn load_ca_trust_anchors(dir: &Path) -> Result<Vec<Vec<u8>>, ControlError> {
    let mut certs = vec![std::fs::read(dir.join("ca.cert.der"))?];
    match std::fs::read(dir.join(CA_PREV_CERT_FILE)) {
        Ok(previous) => certs.push(previous),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    Ok(certs)
}

fn load_ca_material(dir: &Path) -> Result<(Vec<u8>, Vec<Vec<u8>>), ControlError> {
    let mut anchors = load_ca_trust_anchors(dir)?;
    let extra = anchors.split_off(1);
    Ok((anchors.remove(0), extra))
}

pub fn build_root_cert_store(ca_certs_der: &[Vec<u8>]) -> Result<RootCertStore, ControlError> {
    let mut roots = RootCertStore::empty();
    for cert in ca_certs_der {
        roots
            .add(CertificateDer::from(cert.as_slice()))
            .map_err(tls_error)?;
    }
    Ok(roots)
}

fn root_store_with_extra(active: &[u8], extra: &[Vec<u8>]) -> Result<RootCertStore, ControlError> {
    let mut roots = build_root_cert_store(extra)?;
    roots.add(CertificateDer::from(active)).map_err(tls_error)?;
    Ok(roots)
}

fn tls_error(error: impl std::fmt::Display) -> ControlError {
    ControlError::Tls(error.to_string())
}

fn remove_if_present(path: &Path) -> Result<(), ControlError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

fn trust_files<'a>(
    dir: &Path,
    active: &'a [u8],
    previous: Option<&'a [u8]>,
) -> [(PathBuf, Option<&'a [u8]>); 2] {
    [
        (dir.join(CA_PREV_CERT_FILE), previous),
        (dir.join("ca.cert.der"), Some(active)),
    ]
}

// An empty SQLite transaction provides portable process locks released on
// close or process exit. The lock files hold no PKI data. Runtime readers
// only read the atomically published DER files.
fn lock_pki_dirs(dirs: &[&Path]) -> Result<Vec<rusqlite::Connection>, ControlError> {
    let mut paths = std::collections::BTreeSet::new();
    for dir in dirs {
        ensure_secret_dir_0700(dir)?;
        paths.insert(dir.canonicalize()?);
    }
    paths
        .into_iter()
        .map(|dir| {
            let lock = rusqlite::Connection::open(dir.join(".karyon-pki.lock"))?;
            lock.busy_timeout(std::time::Duration::from_secs(5))?;
            lock.execute_batch("BEGIN IMMEDIATE")?;
            Ok(lock)
        })
        .collect()
}

fn install_file(path: &Path, staged: Option<tempfile::NamedTempFile>) -> Result<(), ControlError> {
    match staged {
        Some(tmp) => {
            tmp.persist(path).map_err(|err| err.error)?;
            Ok(())
        }
        None => remove_if_present(path),
    }
}

// Stage new bytes and backups before replacing any member of a credential
// pair. On an ordinary write failure restore every published file while the
// offline writers still hold their directory locks.
fn publish_pki_files(files: Vec<(PathBuf, Option<&[u8]>)>) -> Result<(), ControlError> {
    let mut staged = Vec::new();
    for (path, value) in files {
        let old = match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() => {
                if path.to_string_lossy().ends_with(".key.der") {
                    verify_secret_file_permissions(&path)?;
                }
                Some(stage_pki_file(&path, &std::fs::read(&path)?)?)
            }
            Ok(_) => {
                return Err(tls_error(format!(
                    "expected a regular PKI file at '{}'",
                    path.display()
                )));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => return Err(err.into()),
        };
        let new = value
            .map(|bytes| stage_pki_file(&path, bytes))
            .transpose()?;
        staged.push((path, new, old));
    }
    let mut applied: Vec<(PathBuf, Option<tempfile::NamedTempFile>)> = Vec::new();
    for (path, new, old) in staged {
        if let Err(error) = install_file(&path, new) {
            let mut restore_error = None;
            for (path, backup) in applied.into_iter().rev() {
                if let Err(err) = install_file(&path, backup) {
                    restore_error = Some(err);
                }
            }
            return Err(match restore_error {
                Some(err) => tls_error(format!(
                    "{error}; failed restoring previous PKI files: {err}"
                )),
                None => error,
            });
        }
        applied.push((path, old));
    }
    Ok(())
}

/// Creates `dir` with `0o700` permissions on Unix so private key directories are never traversable
/// by other local users (K10).
pub fn ensure_secret_dir_0700(dir: &Path) -> Result<(), ControlError> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Atomically writes secret bytes with strict `0o600` permissions on Unix regardless of process
/// `umask` (K10).
pub fn write_secret_file_0600(path: &Path, bytes: &[u8]) -> Result<(), ControlError> {
    let tmp = stage_pki_file(path, bytes)?;
    tmp.persist(path).map_err(|err| err.error)?;
    Ok(())
}

fn stage_pki_file(path: &Path, bytes: &[u8]) -> Result<tempfile::NamedTempFile, ControlError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    ensure_secret_dir_0700(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    Ok(tmp)
}

/// Verifies that an existing private key file on Unix is NOT group- or world-accessible (K10).
pub fn verify_secret_file_permissions(path: &Path) -> Result<(), ControlError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(ControlError::Tls(format!(
                "refusing to load private key through symlink '{}'",
                path.display()
            )));
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(ControlError::Tls(format!(
                "private key '{}' has unsafe permissions {:04o}; expected 0600",
                path.display(),
                mode
            )));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Node-scoped mTLS credential material — holds ONLY `ca.cert.der`, `node-<id>.cert.der`, and
/// `node-<id>.key.der` (NEVER `server.key.der` or `ca.key.der` — K09, K10).
#[derive(Clone)]
pub struct NodeTlsIdentity {
    pub node_id: NodeId,
    pub ca_cert_der: Vec<u8>,
    extra_ca_certs_der: Vec<Vec<u8>>,
    pub node_cert_der: Vec<u8>,
    pub node_key_der: Vec<u8>,
}

impl NodeTlsIdentity {
    pub fn build_client_config(&self) -> Result<Arc<ClientConfig>, ControlError> {
        let roots = root_store_with_extra(&self.ca_cert_der, &self.extra_ca_certs_der)?;

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ControlError::Tls(e.to_string()))?
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![CertificateDer::from(self.node_cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.node_key_der.clone())),
            )
            .map_err(|e| ControlError::Tls(e.to_string()))?;
        Ok(Arc::new(cfg))
    }

    pub fn save_to_dir(&self, dir: &Path) -> Result<(), ControlError> {
        let _locks = lock_pki_dirs(&[dir])?;
        let safe_id = sanitize_file_id(&self.node_id.0);
        let mut files = trust_files(
            dir,
            &self.ca_cert_der,
            self.extra_ca_certs_der.first().map(Vec::as_slice),
        )
        .to_vec();
        files.push((
            dir.join(format!("node-{safe_id}.key.der")),
            Some(&self.node_key_der),
        ));
        files.push((
            dir.join(format!("node-{safe_id}.cert.der")),
            Some(&self.node_cert_der),
        ));
        publish_pki_files(files)
    }

    /// Loads ONLY Node client TLS material from `dir` without ever reading `server.key.der` or
    /// `ca.key.der` (K10). Verifies strict `0600` permissions on the Node private key.
    pub fn load_node_only(dir: &Path, node_id: &NodeId) -> Result<Self, ControlError> {
        let safe_id = sanitize_file_id(&node_id.0);
        let ca_p = dir.join("ca.cert.der");
        let cert_p = dir.join(format!("node-{safe_id}.cert.der"));
        let key_p = dir.join(format!("node-{safe_id}.key.der"));
        let specific = cert_p.try_exists()? || key_p.try_exists()?;
        let (cert_p, key_p) = if specific {
            (cert_p, key_p)
        } else {
            (dir.join("node.cert.der"), dir.join("node.key.der"))
        };
        if !ca_p.exists() || !cert_p.exists() || !key_p.exists() {
            return Err(ControlError::Tls(format!(
                "missing node TLS identity for '{}' in '{}'",
                node_id.0,
                dir.display()
            )));
        }
        verify_secret_file_permissions(&key_p)?;
        let node_cert_der = std::fs::read(&cert_p)?;
        if extract_bound_node_id_from_cert_der(&node_cert_der).as_ref() != Some(node_id) {
            // Only the historic generic node.cert.der may be unbound.
            let has_identity = extract_uri_sans_from_cert_der(&node_cert_der)
                .iter()
                .any(|uri| {
                    uri.starts_with(NODE_SPIFFE_PREFIX) || uri.starts_with(RAFT_PEER_SPIFFE_PREFIX)
                });
            if specific || has_identity {
                return Err(tls_error(format!(
                    "node TLS certificate in '{}' is not bound to '{}'",
                    cert_p.display(),
                    node_id.0
                )));
            }
        }
        let (ca_cert_der, extra_ca_certs_der) = load_ca_material(dir)?;
        Ok(Self {
            node_id: node_id.clone(),
            ca_cert_der,
            extra_ca_certs_der,
            node_cert_der,
            node_key_der: std::fs::read(&key_p)?,
        })
    }
}

/// Mutual TLS material for an OpenRaft control-plane peer (`K06`).
#[derive(Clone)]
pub struct RaftPeerTlsConfig {
    pub raft_id: u64,
    pub server_config: Arc<ServerConfig>,
    pub client_config: Arc<ClientConfig>,
    pub server_name: Option<String>,
    pub allowed_peer_ids: Option<std::collections::BTreeSet<u64>>,
}

/// Resolve the certificate identity before DNS lookup discards the original host name.
pub fn resolve_tls_server_name(
    target_addr: &str,
    override_name: Option<&str>,
) -> Result<rustls::pki_types::ServerName<'static>, ControlError> {
    use rustls::pki_types::ServerName;
    use std::net::{IpAddr, SocketAddr};

    let parse_name = |name: &str| {
        ServerName::try_from(name.to_owned())
            .map_err(|e| ControlError::Tls(format!("invalid TLS server name '{name}': {e}")))
    };
    if let Some(name) = override_name.map(str::trim).filter(|s| !s.is_empty()) {
        return parse_name(name);
    }
    let target = target_addr.trim();
    if let Ok(addr) = target.parse::<SocketAddr>() {
        return Ok(ServerName::from(addr.ip()));
    }
    let bare = target
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(target);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(ServerName::from(ip));
    }
    if let Some((host, port)) = target.rsplit_once(':') {
        port.parse::<u16>()
            .map_err(|e| ControlError::Tls(format!("invalid port in '{target}': {e}")))?;
        return parse_name(host);
    }
    parse_name(target)
}

#[derive(Debug, PartialEq)]
struct FileVersion {
    modified: std::time::SystemTime,
    size: u64,
}

impl FileVersion {
    fn read(path: &Path) -> std::io::Result<Self> {
        let meta = std::fs::metadata(path)?;
        Ok(Self {
            modified: meta.modified()?,
            size: meta.len(),
        })
    }
}

#[derive(Debug)]
struct CachedServerKey {
    last_check: std::time::Instant,
    versions: (FileVersion, FileVersion),
    key: Arc<rustls::sign::CertifiedKey>,
}

#[derive(Debug)]
struct FileCertifiedKeyResolver {
    cert_path: PathBuf,
    key_path: PathBuf,
    cached: std::sync::Mutex<CachedServerKey>,
}

impl FileCertifiedKeyResolver {
    fn load_key(
        cert_path: &Path,
        key_path: &Path,
    ) -> Result<Arc<rustls::sign::CertifiedKey>, ControlError> {
        verify_secret_file_permissions(key_path)?;
        let cert = CertificateDer::from(std::fs::read(cert_path)?);
        let key = PrivatePkcs8KeyDer::from(std::fs::read(key_path)?);
        let identity = rustls::sign::CertifiedKey::from_der(
            vec![cert],
            key.into(),
            &rustls::crypto::ring::default_provider(),
        )
        .map_err(|e| ControlError::Tls(format!("invalid server certificate/key pair: {e}")))?;
        Ok(Arc::new(identity))
    }

    fn new(dir: &Path) -> Result<Self, ControlError> {
        let cert_path = dir.join("server.cert.der");
        let key_path = dir.join("server.key.der");
        let versions = (
            FileVersion::read(&cert_path)?,
            FileVersion::read(&key_path)?,
        );
        let key = Self::load_key(&cert_path, &key_path)?;
        Ok(Self {
            cert_path,
            key_path,
            cached: std::sync::Mutex::new(CachedServerKey {
                last_check: std::time::Instant::now(),
                versions,
                key,
            }),
        })
    }

    fn refresh(&self, cached: &mut CachedServerKey) -> Result<(), ControlError> {
        let versions = (
            FileVersion::read(&self.cert_path)?,
            FileVersion::read(&self.key_path)?,
        );
        if versions != cached.versions {
            // Two renames can briefly expose a mismatched pair. Only publish a verified pair.
            cached.key = Self::load_key(&self.cert_path, &self.key_path)?;
            cached.versions = versions;
        }
        Ok(())
    }
}

impl rustls::server::ResolvesServerCert for FileCertifiedKeyResolver {
    fn resolve(
        &self,
        _: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let mut cached = self.cached.lock().unwrap_or_else(|e| e.into_inner());
        if cached.last_check.elapsed() >= std::time::Duration::from_millis(250) {
            cached.last_check = std::time::Instant::now();
            if let Err(error) = self.refresh(&mut cached) {
                tracing::warn!(%error, "server certificate reload failed; retaining last valid identity");
            }
        }
        Some(cached.key.clone())
    }
}

/// Pure-Rust mutual TLS (mTLS) identity bundle for Karyon Server <-> Node Yamux tunnels,
/// OpenRaft peer RPC, and HTTPS Control/CAS peer replication (ADR-0002, K06, K09, K10, K11).
#[derive(Clone)]
pub struct MtlsClusterBundle {
    pub ca_cert_der: Vec<u8>,
    extra_ca_certs_der: Vec<Vec<u8>>,
    pub ca_key_der: Vec<u8>,
    pub server_cert_der: Vec<u8>,
    pub server_key_der: Vec<u8>,
    pub node_cert_der: Vec<u8>,
    pub node_key_der: Vec<u8>,
}

impl MtlsClusterBundle {
    /// Load only the server deployment credentials. A fresh directory retains local dev bootstrap.
    pub fn load_or_create_for_server(dir: &Path) -> Result<Self, ControlError> {
        ensure_secret_dir_0700(dir)?;
        let ca = dir.join("ca.cert.der");
        let ca_key = dir.join("ca.key.der");
        let cert = dir.join("server.cert.der");
        let key = dir.join("server.key.der");
        if ca_key.try_exists()? {
            verify_secret_file_permissions(&ca_key)?;
        }
        if ca.try_exists()? && cert.try_exists()? && key.try_exists()? {
            verify_secret_file_permissions(&key)?;
            let (ca_cert_der, extra_ca_certs_der) = load_ca_material(dir)?;
            return Ok(Self {
                ca_cert_der,
                extra_ca_certs_der,
                ca_key_der: Vec::new(),
                server_cert_der: std::fs::read(cert)?,
                server_key_der: std::fs::read(key)?,
                node_cert_der: Vec::new(),
                node_key_der: Vec::new(),
            });
        }
        // Never replace a partially deployed identity with a new, unrelated trust domain.
        for entry in std::fs::read_dir(dir)? {
            let name = entry?.file_name();
            let name = name.to_string_lossy();
            if name.ends_with(".cert.der") || name.ends_with(".key.der") {
                return Err(ControlError::Tls(format!(
                    "incomplete server TLS credentials in '{}'; run karyon cert issue-server",
                    dir.display()
                )));
            }
        }
        Self::load_or_create_in_dir(dir)
    }

    pub fn load_or_build_raft_peer_tls(
        &self,
        dir: &Path,
        raft_id: u64,
        allowed_peer_ids: Option<std::collections::BTreeSet<u64>>,
        server_name_override: Option<String>,
    ) -> Result<RaftPeerTlsConfig, ControlError> {
        let cert = dir.join(format!("raft-peer-{raft_id}.cert.der"));
        let key = dir.join(format!("raft-peer-{raft_id}.key.der"));
        if cert.try_exists()? || key.try_exists()? {
            verify_secret_file_permissions(&key)?;
            let cert_der = std::fs::read(&cert)?;
            if extract_raft_peer_id_from_cert_der(&cert_der) != Some(raft_id) {
                return Err(ControlError::Tls(format!(
                    "certificate '{}' lacks the expected Raft peer identity {raft_id}",
                    cert.display()
                )));
            }
            return Self::raft_peer_tls_from_der(
                raft_id,
                allowed_peer_ids,
                server_name_override,
                build_root_cert_store(&load_ca_trust_anchors(dir)?)?,
                cert_der,
                std::fs::read(key)?,
            );
        }
        // Only legacy, co-located bootstraps need signing material at runtime.
        let disk_key;
        let signing_key = if self.ca_key_der.is_empty() {
            let ca_key = dir.join("ca.key.der");
            if !ca_key.try_exists()? {
                return Err(ControlError::Tls(format!(
                    "missing pre-issued raft-peer-{raft_id}.{{cert,key}}.der and ca.key.der is absent"
                )));
            }
            verify_secret_file_permissions(&ca_key)?;
            disk_key = std::fs::read(ca_key)?;
            &disk_key
        } else {
            &self.ca_key_der
        };
        self.issue_local_raft_peer_tls(raft_id, allowed_peer_ids, server_name_override, signing_key)
    }

    pub fn build_reloadable_server_config(
        &self,
        dir: &Path,
    ) -> Result<Arc<ServerConfig>, ControlError> {
        self.reloadable_config(dir, true)
    }

    pub fn build_reloadable_https_server_config(
        &self,
        dir: &Path,
    ) -> Result<Arc<ServerConfig>, ControlError> {
        self.reloadable_config(dir, false)
    }

    fn reloadable_config(
        &self,
        dir: &Path,
        client_auth: bool,
    ) -> Result<Arc<ServerConfig>, ControlError> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| ControlError::Tls(e.to_string()))?;
        let builder = if client_auth {
            let verifier = WebPkiClientVerifier::builder_with_provider(
                Arc::new(self.root_cert_store()?),
                provider,
            )
            .build()
            .map_err(|e| ControlError::Tls(e.to_string()))?;
            builder.with_client_cert_verifier(verifier)
        } else {
            builder.with_no_client_auth()
        };
        let mut config = builder.with_cert_resolver(Arc::new(FileCertifiedKeyResolver::new(dir)?));
        // Each new connection must authenticate the identity currently on disk, even with
        // clients that cache TLS sessions across reconnects.
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        Ok(Arc::new(config))
    }

    fn root_cert_store(&self) -> Result<RootCertStore, ControlError> {
        root_store_with_extra(&self.ca_cert_der, &self.extra_ca_certs_der)
    }

    /// Generates an isolated cluster CA + Server cert (`localhost`, `127.0.0.1`) + default Node
    /// client cert signed by that CA for separated Server/Node mTLS authentication.
    pub fn generate_for_local_cluster() -> Result<Self, ControlError> {
        let ca_params = ca_certificate_params(None, 3650)?;
        let ca_key = KeyPair::generate().map_err(|e| ControlError::Tls(e.to_string()))?;
        let ca_cert = ca_params
            .self_signed(&ca_key)
            .map_err(|e| ControlError::Tls(e.to_string()))?;
        let issuer = Issuer::from_params(&ca_params, &ca_key);

        let (server_cert_der, server_key_der) = sign_leaf(
            &issuer,
            endpoint_params(
                &["localhost".into()],
                &[std::net::Ipv4Addr::LOCALHOST.into()],
                None,
            )?,
            365,
        )?;

        let (node_cert_der, node_key_der) = sign_leaf(&issuer, node_params(None)?, 365)?;

        Ok(Self {
            ca_cert_der: ca_cert.der().to_vec(),
            extra_ca_certs_der: Vec::new(),
            ca_key_der: ca_key.serialize_der(),
            server_cert_der,
            server_key_der,
            node_cert_der,
            node_key_der,
        })
    }

    /// Loads an existing cluster mTLS bundle from `dir`, or generates and persists a new one
    /// with strict `0700` dir / `0600` private key file permissions (K10).
    pub fn load_or_create_in_dir(dir: &Path) -> Result<Self, ControlError> {
        ensure_secret_dir_0700(dir)?;
        let ca_p = dir.join("ca.cert.der");
        let ca_k_p = dir.join("ca.key.der");
        let srv_c_p = dir.join("server.cert.der");
        let srv_k_p = dir.join("server.key.der");
        let node_c_p = dir.join("node.cert.der");
        let node_k_p = dir.join("node.key.der");
        let complete = || -> std::io::Result<bool> {
            Ok(ca_p.try_exists()?
                && srv_c_p.try_exists()?
                && srv_k_p.try_exists()?
                && node_c_p.try_exists()?
                && node_k_p.try_exists()?)
        };
        let _writer = if complete()? {
            None
        } else {
            Some(lock_pki_dirs(&[dir])?)
        };
        if complete()? {
            verify_secret_file_permissions(&srv_k_p)?;
            verify_secret_file_permissions(&node_k_p)?;
            let ca_key_der = if ca_k_p.exists() {
                verify_secret_file_permissions(&ca_k_p)?;
                std::fs::read(&ca_k_p)?
            } else {
                Vec::new()
            };
            let (ca_cert_der, extra_ca_certs_der) = load_ca_material(dir)?;
            return Ok(Self {
                ca_cert_der,
                extra_ca_certs_der,
                ca_key_der,
                server_cert_der: std::fs::read(&srv_c_p)?,
                server_key_der: std::fs::read(&srv_k_p)?,
                node_cert_der: std::fs::read(&node_c_p)?,
                node_key_der: std::fs::read(&node_k_p)?,
            });
        }
        for existing in [
            &ca_p,
            &ca_k_p,
            &srv_c_p,
            &srv_k_p,
            &node_c_p,
            &node_k_p,
            &dir.join(CA_PREV_CERT_FILE),
        ] {
            if existing.try_exists()? {
                return Err(ControlError::Tls(format!(
                    "incomplete development TLS bundle in '{}'",
                    dir.display()
                )));
            }
        }
        let bundle = Self::generate_for_local_cluster()?;
        publish_pki_files(vec![
            (ca_p, Some(&bundle.ca_cert_der)),
            (ca_k_p, Some(&bundle.ca_key_der)),
            (srv_k_p, Some(&bundle.server_key_der)),
            (srv_c_p, Some(&bundle.server_cert_der)),
            (node_k_p, Some(&bundle.node_key_der)),
            (node_c_p, Some(&bundle.node_cert_der)),
        ])?;
        Ok(bundle)
    }

    /// Loads or provisions a dedicated per-`NodeId` mTLS client identity (`K09`, `K10`).
    /// Never requires `server.key.der` when `node-<id>.{cert,key}.der` already exist on disk!
    pub fn load_or_provision_node_identity(
        dir: &Path,
        node_id: &NodeId,
    ) -> Result<NodeTlsIdentity, ControlError> {
        let safe_id = sanitize_file_id(&node_id.0);
        let specific_cert = dir.join(format!("node-{safe_id}.cert.der"));
        let specific_key = dir.join(format!("node-{safe_id}.key.der"));
        if specific_cert.try_exists()? || specific_key.try_exists()? {
            return NodeTlsIdentity::load_node_only(dir, node_id);
        }
        // Co-located single-host/test bootstrap: if CA private key exists, mint per-node cert!
        let ca_k_p = dir.join("ca.key.der");
        let ca_c_p = dir.join("ca.cert.der");
        if ca_k_p.exists() && ca_c_p.exists() {
            issue_node_cert_in_dir(dir, dir, node_id, 365)?;
        }
        NodeTlsIdentity::load_node_only(dir, node_id)
    }

    /// Issues an individual mTLS client certificate cryptographically bound to `node_id` via
    /// `spiffe://karyon/node/<node_id>` URI SAN (`K09`).
    pub fn issue_node_identity(&self, node_id: &NodeId) -> Result<NodeTlsIdentity, ControlError> {
        let (node_cert_der, node_key_der) =
            with_ca_issuer_from_der(&self.ca_cert_der, &self.ca_key_der, |issuer| {
                sign_leaf(issuer, node_params(Some(node_id))?, 365)
            })?;
        Ok(NodeTlsIdentity {
            node_id: node_id.clone(),
            ca_cert_der: self.ca_cert_der.clone(),
            extra_ca_certs_der: self.extra_ca_certs_der.clone(),
            node_cert_der,
            node_key_der,
        })
    }

    /// Issues a mutual-TLS Raft peer identity bound to `raft_id` via
    /// `spiffe://karyon/raft-peer/<raft_id>` (`K06`).
    pub fn build_raft_peer_tls(
        &self,
        raft_id: u64,
        allowed_peer_ids: Option<std::collections::BTreeSet<u64>>,
    ) -> Result<RaftPeerTlsConfig, ControlError> {
        self.issue_local_raft_peer_tls(raft_id, allowed_peer_ids, None, &self.ca_key_der)
    }

    fn issue_local_raft_peer_tls(
        &self,
        raft_id: u64,
        allowed_peer_ids: Option<std::collections::BTreeSet<u64>>,
        server_name: Option<String>,
        signing_key: &[u8],
    ) -> Result<RaftPeerTlsConfig, ControlError> {
        let (cert, key) = with_ca_issuer_from_der(&self.ca_cert_der, signing_key, |issuer| {
            sign_raft_peer_cert(issuer, raft_id)
        })?;
        Self::raft_peer_tls_from_der(
            raft_id,
            allowed_peer_ids,
            server_name,
            self.root_cert_store()?,
            cert,
            key,
        )
    }

    fn raft_peer_tls_from_der(
        raft_id: u64,
        allowed_peer_ids: Option<std::collections::BTreeSet<u64>>,
        server_name: Option<String>,
        roots: RootCertStore,
        peer_cert_der: Vec<u8>,
        peer_key_der: Vec<u8>,
    ) -> Result<RaftPeerTlsConfig, ControlError> {
        let verifier = WebPkiClientVerifier::builder(Arc::new(roots.clone()))
            .build()
            .map_err(|e| ControlError::Tls(e.to_string()))?;

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| ControlError::Tls(e.to_string()))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![CertificateDer::from(peer_cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(peer_key_der.clone())),
            )
            .map_err(|e| ControlError::Tls(e.to_string()))?;

        let client_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ControlError::Tls(e.to_string()))?
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![CertificateDer::from(peer_cert_der)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(peer_key_der)),
            )
            .map_err(|e| ControlError::Tls(e.to_string()))?;

        Ok(RaftPeerTlsConfig {
            raft_id,
            server_config: Arc::new(server_cfg),
            client_config: Arc::new(client_cfg),
            server_name,
            allowed_peer_ids,
        })
    }

    pub fn build_server_config(&self) -> Result<Arc<ServerConfig>, ControlError> {
        let roots = self.root_cert_store()?;
        let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .map_err(|e| ControlError::Tls(e.to_string()))?;

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ControlError::Tls(e.to_string()))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![CertificateDer::from(self.server_cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.server_key_der.clone())),
            )
            .map_err(|e| ControlError::Tls(e.to_string()))?;
        Ok(Arc::new(cfg))
    }

    /// Builds a standard TLS (server-authenticated) config for Control HTTPS listeners (K11).
    pub fn build_https_server_config(&self) -> Result<Arc<ServerConfig>, ControlError> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ControlError::Tls(e.to_string()))?
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(self.server_cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.server_key_der.clone())),
            )
            .map_err(|e| ControlError::Tls(e.to_string()))?;
        Ok(Arc::new(cfg))
    }

    /// Builds a `reqwest::Certificate` for trusting this cluster CA over HTTPS peer links (K11).
    pub fn build_reqwest_ca_cert(&self) -> Result<reqwest::Certificate, ControlError> {
        reqwest::Certificate::from_der(&self.ca_cert_der)
            .map_err(|e| ControlError::Tls(format!("invalid CA cert DER: {e}")))
    }

    pub fn build_client_config(&self) -> Result<Arc<ClientConfig>, ControlError> {
        let roots = self.root_cert_store()?;

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ControlError::Tls(e.to_string()))?
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![CertificateDer::from(self.node_cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.node_key_der.clone())),
            )
            .map_err(|e| ControlError::Tls(e.to_string()))?;
        Ok(Arc::new(cfg))
    }
}

fn set_validity(params: &mut CertificateParams, valid_days: u32) -> Result<(), ControlError> {
    if valid_days == 0 {
        return Err(tls_error("valid_days must be positive"));
    }
    params.not_before = std::time::SystemTime::now().into();
    let lifetime = std::time::Duration::from_secs(u64::from(valid_days) * 86_400);
    params.not_after = params
        .not_before
        .checked_add(lifetime.try_into().map_err(tls_error)?)
        .filter(|end| end.year() <= 9999)
        .ok_or_else(|| tls_error("certificate validity exceeds the X.509 date range"))?;
    Ok(())
}

fn ca_certificate_params(
    common_name: Option<&str>,
    valid_days: u32,
) -> Result<CertificateParams, ControlError> {
    let mut params = CertificateParams::default();
    set_validity(&mut params, valid_days)?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let id = uuid::Uuid::new_v4();
    params.serial_number = Some(rcgen::SerialNumber::from_slice(id.as_bytes()));
    let mut dn = DistinguishedName::new();
    dn.push(
        DnType::CommonName,
        format!("{} {id}", common_name.unwrap_or("Karyon Cluster CA")),
    );
    params.distinguished_name = dn;
    Ok(params)
}

fn with_ca_issuer_from_der<T>(
    ca_cert_der: &[u8],
    ca_key_der: &[u8],
    f: impl FnOnce(&Issuer<'_, KeyPair>) -> Result<T, ControlError>,
) -> Result<T, ControlError> {
    if ca_key_der.is_empty() {
        return Err(tls_error(
            "cluster CA private key unavailable for issuing leaf certificates",
        ));
    }
    let cert = CertificateDer::from(ca_cert_der);
    let pkcs8 = PrivatePkcs8KeyDer::from(ca_key_der);
    let ca_key = KeyPair::try_from(&pkcs8).map_err(tls_error)?;
    let parsed = rustls::server::ParsedCertificate::try_from(&cert).map_err(tls_error)?;
    if parsed.subject_public_key_info().as_ref() != ca_key.subject_public_key_info() {
        return Err(tls_error("CA certificate and private key do not match"));
    }
    let issuer = issuer_from_ca_cert(&cert, ca_key)?;
    f(&issuer)
}

// rcgen's DER issuer constructor needs the optional x509-parser feature. The
// default workspace build supports the single UTF8 CommonName that Karyon CAs
// have always used. Read it from the validated trust anchor and reject other
// name encodings instead of silently producing leaves with a different issuer.
fn issuer_from_ca_cert(
    cert: &CertificateDer<'_>,
    key: KeyPair,
) -> Result<Issuer<'static, KeyPair>, ControlError> {
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).map_err(tls_error)?;
    let mut subject = roots.roots[0].subject.as_ref();
    let parse_cn = || tls_error("unsupported CA subject; expected a single UTF8 CommonName");
    let mut set = take_der(&mut subject, 0x31).ok_or_else(parse_cn)?;
    let mut attribute = take_der(&mut set, 0x30).ok_or_else(parse_cn)?;
    if !subject.is_empty()
        || !set.is_empty()
        || take_der(&mut attribute, 0x06) != Some(&[0x55, 0x04, 0x03][..])
    {
        return Err(parse_cn());
    }
    let cn = std::str::from_utf8(take_der(&mut attribute, 0x0c).ok_or_else(parse_cn)?)
        .map_err(tls_error)?;
    if !attribute.is_empty() {
        return Err(parse_cn());
    }
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, cn);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    // A retained CA may use a different key identifier method than rcgen's default.
    if let Some(mut ski) = x509_extension(cert, &[0x55, 0x1d, 0x0e]) {
        let id = take_der(&mut ski, 0x04)
            .filter(|id| !id.is_empty() && ski.is_empty())
            .ok_or_else(|| tls_error("invalid CA subject key identifier"))?;
        params.key_identifier_method = rcgen::KeyIdMethod::PreSpecified(id.to_vec());
    }
    Ok(Issuer::new(params, key))
}

fn endpoint_params(
    dns: &[String],
    ips: &[IpAddr],
    raft_id: Option<u64>,
) -> Result<CertificateParams, ControlError> {
    if dns.is_empty() && ips.is_empty() {
        return Err(tls_error(
            "server and Raft peer certificates require at least one DNS or IP SAN",
        ));
    }
    let mut params = CertificateParams::default();
    for name in dns {
        rustls::pki_types::DnsName::try_from(name.as_str()).map_err(tls_error)?;
        params.subject_alt_names.push(SanType::DnsName(
            Ia5String::try_from(name.clone()).map_err(tls_error)?,
        ));
    }
    params
        .subject_alt_names
        .extend(ips.iter().copied().map(SanType::IpAddress));
    params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    if let Some(id) = raft_id {
        params
            .distinguished_name
            .push(DnType::CommonName, format!("karyon-raft-peer:{id}"));
        let uri =
            Ia5String::try_from(format!("{RAFT_PEER_SPIFFE_PREFIX}{id}")).map_err(tls_error)?;
        params.subject_alt_names.push(SanType::URI(uri));
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
    } else {
        params
            .distinguished_name
            .push(DnType::CommonName, "karyon-server");
    }
    Ok(params)
}

fn node_params(node_id: Option<&NodeId>) -> Result<CertificateParams, ControlError> {
    let mut params = CertificateParams::default();
    if let Some(nid) = node_id {
        if nid.0.is_empty() {
            return Err(tls_error("node ID must not be empty"));
        }
        let uri =
            Ia5String::try_from(format!("{NODE_SPIFFE_PREFIX}{}", nid.0)).map_err(tls_error)?;
        params.subject_alt_names.push(SanType::URI(uri));
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, format!("karyon-node:{}", nid.0));
    } else {
        params
            .distinguished_name
            .push(DnType::CommonName, "karyon-node");
        params.subject_alt_names.push(SanType::DnsName(
            Ia5String::try_from("karyon-node").map_err(tls_error)?,
        ));
    }
    params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ClientAuth);
    Ok(params)
}

fn sign_leaf(
    issuer: &Issuer<'_, impl rcgen::SigningKey>,
    mut params: CertificateParams,
    valid_days: u32,
) -> Result<(Vec<u8>, Vec<u8>), ControlError> {
    set_validity(&mut params, valid_days)?;
    // Karyon issuers have only a CN. Keep the leaf subject distinct even when
    // a retained CA shares its CN, or OpenSSL can classify the leaf as self-issued.
    params
        .distinguished_name
        .push(DnType::OrganizationName, "Karyon");
    // Strict X.509 clients require an authority key identifier on every leaf.
    params.use_authority_key_identifier_extension = true;
    let key = KeyPair::generate().map_err(tls_error)?;
    let cert = params.signed_by(&key, issuer).map_err(tls_error)?;
    Ok((cert.der().to_vec(), key.serialize_der()))
}

fn sign_raft_peer_cert(
    issuer: &Issuer<'_, impl rcgen::SigningKey>,
    raft_id: u64,
) -> Result<(Vec<u8>, Vec<u8>), ControlError> {
    let params = endpoint_params(
        &["localhost".into()],
        &[std::net::Ipv4Addr::LOCALHOST.into()],
        Some(raft_id),
    )?;
    sign_leaf(issuer, params, 365)
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CertIssueReport {
    pub role: String,
    pub out_dir: PathBuf,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub sha256: String,
    pub dns_sans: Vec<String>,
    pub ip_sans: Vec<IpAddr>,
    pub spiffe_uri: Option<String>,
    pub valid_days: u32,
}

impl CertIssueReport {
    fn from_cert(role: &str, dir: &Path, stem: &str, cert: &[u8], valid_days: u32) -> Self {
        let (dns_sans, ip_sans) = extract_dns_and_ip_sans_from_cert_der(cert);
        Self {
            role: role.into(),
            out_dir: dir.into(),
            cert_path: dir.join(format!("{stem}.cert.der")),
            key_path: dir.join(format!("{stem}.key.der")),
            sha256: hex::encode(Sha256::digest(cert)),
            dns_sans,
            ip_sans,
            spiffe_uri: extract_uri_sans_from_cert_der(cert).into_iter().next(),
            valid_days,
        }
    }
}

pub fn init_ca_in_dir(
    ca_dir: &Path,
    common_name: Option<&str>,
    valid_days: u32,
    force: bool,
) -> Result<CertIssueReport, ControlError> {
    let _locks = lock_pki_dirs(&[ca_dir])?;
    if !force
        && (ca_dir.join("ca.cert.der").try_exists()? || ca_dir.join("ca.key.der").try_exists()?)
    {
        return Err(tls_error(format!(
            "CA already exists in '{}'",
            ca_dir.display()
        )));
    }
    write_new_ca(ca_dir, common_name, valid_days, None, None)
}

fn write_new_ca(
    dir: &Path,
    common_name: Option<&str>,
    valid_days: u32,
    previous: Option<&[u8]>,
    sync: Option<&Path>,
) -> Result<CertIssueReport, ControlError> {
    let params = ca_certificate_params(common_name, valid_days)?;
    let key = KeyPair::generate().map_err(tls_error)?;
    let cert = params.self_signed(&key).map_err(tls_error)?;
    let key = key.serialize_der();
    let mut files = trust_files(dir, cert.der(), previous).to_vec();
    files.push((dir.join("ca.key.der"), Some(&key)));
    if let Some(out) = sync {
        files.extend(trust_files(out, cert.der(), previous));
    }
    publish_pki_files(files)?;
    Ok(CertIssueReport::from_cert(
        "ca",
        dir,
        "ca",
        cert.der(),
        valid_days,
    ))
}

pub fn issue_server_cert_in_dir(
    ca_dir: &Path,
    out_dir: &Path,
    dns_sans: &[String],
    ip_sans: &[IpAddr],
    valid_days: u32,
) -> Result<CertIssueReport, ControlError> {
    issue_leaf_in_dir(
        ca_dir,
        out_dir,
        "server",
        "server",
        endpoint_params(dns_sans, ip_sans, None)?,
        valid_days,
    )
}

pub fn issue_raft_peer_cert_in_dir(
    ca_dir: &Path,
    out_dir: &Path,
    raft_id: u64,
    dns_sans: &[String],
    ip_sans: &[IpAddr],
    valid_days: u32,
) -> Result<CertIssueReport, ControlError> {
    issue_leaf_in_dir(
        ca_dir,
        out_dir,
        "raft-peer",
        &format!("raft-peer-{raft_id}"),
        endpoint_params(dns_sans, ip_sans, Some(raft_id))?,
        valid_days,
    )
}

pub fn issue_node_cert_in_dir(
    ca_dir: &Path,
    out_dir: &Path,
    node_id: &NodeId,
    valid_days: u32,
) -> Result<CertIssueReport, ControlError> {
    let stem = format!("node-{}", sanitize_file_id(&node_id.0));
    issue_leaf_in_dir(
        ca_dir,
        out_dir,
        "node",
        &stem,
        node_params(Some(node_id))?,
        valid_days,
    )
}

fn issue_leaf_in_dir(
    ca_dir: &Path,
    out_dir: &Path,
    role: &str,
    stem: &str,
    params: CertificateParams,
    valid_days: u32,
) -> Result<CertIssueReport, ControlError> {
    let _locks = lock_pki_dirs(&[ca_dir, out_dir])?;
    let key_path = ca_dir.join("ca.key.der");
    verify_secret_file_permissions(&key_path)?;
    let (ca, extra) = load_ca_material(ca_dir)?;
    let (cert, key) = with_ca_issuer_from_der(&ca, &std::fs::read(key_path)?, |issuer| {
        sign_leaf(issuer, params, valid_days)
    })?;
    let mut files = Vec::new();
    if ca_dir.canonicalize()? != out_dir.canonicalize()? {
        files.extend(trust_files(out_dir, &ca, extra.first().map(Vec::as_slice)));
    }
    let report = CertIssueReport::from_cert(role, out_dir, stem, &cert, valid_days);
    files.push((report.key_path.clone(), Some(&key)));
    files.push((report.cert_path.clone(), Some(&cert)));
    publish_pki_files(files)?;
    Ok(report)
}

pub fn rotate_ca_in_dir(
    ca_dir: &Path,
    sync_out_dir: Option<&Path>,
    common_name: Option<&str>,
    valid_days: u32,
    finalize: bool,
) -> Result<CertIssueReport, ControlError> {
    let _locks = lock_pki_dirs(&[ca_dir, sync_out_dir.unwrap_or(ca_dir)])?;
    let ca_dir_abs = ca_dir.canonicalize()?;
    let sync = sync_out_dir
        .map(Path::canonicalize)
        .transpose()?
        .filter(|p| p != &ca_dir_abs);
    let active = std::fs::read(ca_dir.join("ca.cert.der"))?;
    if !finalize {
        verify_secret_file_permissions(&ca_dir.join("ca.key.der"))?;
        return write_new_ca(
            ca_dir,
            common_name,
            valid_days,
            Some(&active),
            sync.as_deref(),
        );
    }
    let valid_days = certificate_valid_days(&active)
        .ok_or_else(|| tls_error("invalid active CA certificate validity"))?;
    let mut files = vec![(ca_dir.join(CA_PREV_CERT_FILE), None)];
    if let Some(out) = sync {
        files.extend(trust_files(&out, &active, None));
    }
    publish_pki_files(files)?;
    Ok(CertIssueReport::from_cert(
        "ca", ca_dir, "ca", &active, valid_days,
    ))
}

fn sanitize_file_id(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn tbs_after_issuer(mut cert: &[u8]) -> Option<&[u8]> {
    let mut certificate = take_der(&mut cert, 0x30)?;
    let mut tbs = take_der(&mut certificate, 0x30)?;
    if tbs.first() == Some(&0xa0) {
        take_der(&mut tbs, 0xa0)?; // explicit version
    }
    for tag in [0x02, 0x30, 0x30] {
        // serialNumber, signature, issuer
        take_der(&mut tbs, tag)?;
    }
    Some(tbs)
}

fn certificate_valid_days(cert: &[u8]) -> Option<u32> {
    let mut fields = tbs_after_issuer(cert)?;
    let mut dates = take_der(&mut fields, 0x30)?;
    let start = take_x509_timestamp(&mut dates)?;
    let end = take_x509_timestamp(&mut dates)?;
    ((end - start) / 86_400).try_into().ok()
}

fn take_x509_timestamp(dates: &mut &[u8]) -> Option<i64> {
    let tag = *dates.first()?;
    let date = std::str::from_utf8(take_der(dates, tag)?)
        .ok()?
        .strip_suffix('Z')?;
    if !date.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (year, rest) = match (tag, date.len()) {
        (0x17, 12) => {
            let year = date[..2].parse::<i32>().ok()?;
            (
                if year < 50 { 2000 + year } else { 1900 + year },
                &date[2..],
            )
        }
        (0x18, 14) => (date[..4].parse().ok()?, &date[4..]),
        _ => return None,
    };
    let month = rest[..2].parse::<u8>().ok()?.try_into().ok()?;
    // Use a valid seed and checked date replacements for untrusted DER fields.
    Some(
        rcgen::date_time_ymd(2000, 1, 1)
            .replace_year(year)
            .ok()?
            .replace_month(month)
            .ok()?
            .replace_day(rest[2..4].parse().ok()?)
            .ok()?
            .replace_hour(rest[4..6].parse().ok()?)
            .ok()?
            .replace_minute(rest[6..8].parse().ok()?)
            .ok()?
            .replace_second(rest[8..10].parse().ok()?)
            .ok()?
            .unix_timestamp(),
    )
}

/// An OID embedded in another extension's data must never match.
fn x509_extension<'a>(cert: &'a [u8], oid: &[u8]) -> Option<&'a [u8]> {
    let mut tbs = tbs_after_issuer(cert)?;
    for tag in [0x30, 0x30, 0x30] {
        // validity, subject, subjectPublicKeyInfo
        take_der(&mut tbs, tag)?;
    }
    for tag in [0x81, 0x82] {
        if tbs.first() == Some(&tag) {
            take_der(&mut tbs, tag)?;
        }
    }
    let mut explicit = take_der(&mut tbs, 0xa3)?;
    let mut extensions = take_der(&mut explicit, 0x30)?;
    while !extensions.is_empty() {
        let mut extension = take_der(&mut extensions, 0x30)?;
        if take_der(&mut extension, 0x06)? != oid {
            continue;
        }
        if extension.first() == Some(&0x01) {
            take_der(&mut extension, 0x01)?;
        }
        return take_der(&mut extension, 0x04);
    }
    None
}

fn san_general_names(cert: &[u8]) -> Option<&[u8]> {
    let mut value = x509_extension(cert, &[0x55, 0x1d, 0x11])?;
    take_der(&mut value, 0x30)
}

fn take_der<'a>(input: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let (&actual, rest) = input.split_first()?;
    if actual != tag {
        return None;
    }
    let (&length, mut body) = rest.split_first()?;
    let len = if length < 128 {
        usize::from(length)
    } else {
        let count = usize::from(length & 0x7f);
        if count == 0 || count > std::mem::size_of::<usize>() {
            return None;
        }
        let (length_bytes, content) = body.split_at_checked(count)?;
        body = content;
        length_bytes
            .iter()
            .fold(0usize, |n, &b| (n << 8) | usize::from(b))
    };
    let (value, remainder) = body.split_at_checked(len)?;
    *input = remainder;
    Some(value)
}

fn general_names(der: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    let mut names = san_general_names(der).unwrap_or_default();
    std::iter::from_fn(move || {
        let tag = *names.first()?;
        Some((tag, take_der(&mut names, tag)?))
    })
}

pub fn extract_uri_sans_from_cert_der(der: &[u8]) -> Vec<String> {
    general_names(der)
        .filter_map(|(tag, bytes)| {
            if tag != 0x86 {
                return None;
            }
            std::str::from_utf8(bytes).ok().map(str::to_owned)
        })
        .collect()
}

pub fn extract_dns_and_ip_sans_from_cert_der(der: &[u8]) -> (Vec<String>, Vec<IpAddr>) {
    let mut dns = Vec::new();
    let mut ips = Vec::new();
    for (tag, bytes) in general_names(der) {
        match (tag, bytes.len()) {
            (0x82, _) => {
                if let Ok(name) = std::str::from_utf8(bytes) {
                    dns.push(name.to_owned());
                }
            }
            (0x87, 4) => {
                if let Ok(octets) = <[u8; 4]>::try_from(bytes) {
                    ips.push(IpAddr::from(octets));
                }
            }
            (0x87, 16) => {
                if let Ok(octets) = <[u8; 16]>::try_from(bytes) {
                    ips.push(IpAddr::from(octets));
                }
            }
            _ => {}
        }
    }
    (dns, ips)
}

/// Extracts a bound `NodeId` from a peer certificate's `spiffe://karyon/node/<id>` URI SAN (`K09`).
pub fn extract_bound_node_id_from_cert_der(cert_der: &[u8]) -> Option<NodeId> {
    let uri = karyon_identity_uri(cert_der)?;
    uri.strip_prefix(NODE_SPIFFE_PREFIX)
        .filter(|id| !id.is_empty())
        .map(NodeId::new)
}

/// Extracts a bound Raft peer ID from a peer certificate's `spiffe://karyon/raft-peer/<id>` URI
/// SAN (`K06`).
pub fn extract_raft_peer_id_from_cert_der(cert_der: &[u8]) -> Option<u64> {
    karyon_identity_uri(cert_der)?
        .strip_prefix(RAFT_PEER_SPIFFE_PREFIX)?
        .parse()
        .ok()
}

fn karyon_identity_uri(cert: &[u8]) -> Option<String> {
    let mut identities = extract_uri_sans_from_cert_der(cert)
        .into_iter()
        .filter(|uri| {
            uri.starts_with(NODE_SPIFFE_PREFIX) || uri.starts_with(RAFT_PEER_SPIFFE_PREFIX)
        });
    let identity = identities.next()?;
    identities.next().is_none().then_some(identity)
}
