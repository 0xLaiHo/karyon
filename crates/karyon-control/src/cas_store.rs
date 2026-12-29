//! Multi-Replica Peer-to-Peer Content-Addressed Storage (CAS) for `Snapshot`s and `AgentJob`
//! `WinnerArchive`s with synchronous `min(2, cluster_size)` write quorum, transparent read-through
//! across surviving `karyon server` peers, background under-replication repair, and optional
//! `--cas-s3-bucket` object-storage tiering (Ticket 05).

use crate::ControlError;
use crate::command::CasBlobLocation;
use crate::raft::RaftNodeId;
use crate::store::StateEngine;
use async_trait::async_trait;
use bytes::Bytes;
use futures::{Stream, StreamExt};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::io::{BufWriter, ErrorKind, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tempfile::{NamedTempFile, TempPath};
use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio_util::io::ReaderStream;

pub const CAS_STREAM_CHUNK_BYTES: usize = 64 * 1024;
const ARTIFACT_LIMIT: u64 = crate::MAX_SNAPSHOT_UPLOAD_BYTES as u64;

/// Optional external object-storage tier (e.g. `--cas-s3-bucket`) for cold offload and disaster
/// recovery beyond peer CAS disks.
#[async_trait]
pub trait CasObjectStoreTier: Send + Sync {
    async fn put_object(&self, key: &str, data: &[u8]) -> Result<(), ControlError>;
    async fn get_object(&self, key: &str) -> Result<Option<Vec<u8>>, ControlError>;
    async fn exists(&self, key: &str) -> Result<bool, ControlError>;

    async fn put_object_file(&self, key: &str, src_path: &Path) -> Result<(), ControlError> {
        let file = File::open(src_path).await?;
        let len = file.metadata().await?.len();
        let data = read_file_bytes(file, len).await?;
        self.put_object(key, &data).await
    }

    async fn get_object_to_file(&self, key: &str, dst_path: &Path) -> Result<bool, ControlError> {
        let Some(data) = self.get_object(key).await? else {
            return Ok(false);
        };
        copy_to_file_atomically(&data[..], dst_path).await?;
        Ok(true)
    }
}

async fn copy_to_file_atomically(
    src: impl AsyncRead + Unpin,
    dst: &Path,
) -> Result<(), ControlError> {
    let parent = dst
        .parent()
        .ok_or_else(|| ControlError::BadRequest("missing object parent".into()))?;
    tokio::fs::create_dir_all(parent).await?;
    let (file, temp) = NamedTempFile::new_in(parent)?.into_parts();
    let mut out = File::from_std(file);
    let mut reader = BufReader::with_capacity(CAS_STREAM_CHUNK_BYTES, src.take(ARTIFACT_LIMIT + 1));
    if tokio::io::copy_buf(&mut reader, &mut out).await? > ARTIFACT_LIMIT {
        return Err(ControlError::BadRequest(
            "CAS blob exceeds the artifact limit".into(),
        ));
    }
    out.flush().await?;
    out.sync_all().await?;
    drop(out);
    temp.persist(dst).map_err(|e| e.error)?;
    Ok(())
}

/// Local/mounted bucket directory implementation of `CasObjectStoreTier` (supports S3-synced
/// bucket mounts and deterministic integration testing without external cloud dependencies).
pub struct FilesystemS3BucketTier {
    bucket_name: String,
    bucket_dir: PathBuf,
}

impl FilesystemS3BucketTier {
    pub fn open(bucket_name: impl Into<String>, bucket_dir: PathBuf) -> Result<Self, ControlError> {
        std::fs::create_dir_all(&bucket_dir)?;
        Ok(Self {
            bucket_name: bucket_name.into(),
            bucket_dir,
        })
    }

    pub fn bucket_name(&self) -> &str {
        &self.bucket_name
    }

    fn key_path(&self, key: &str) -> Result<PathBuf, ControlError> {
        let clean = key.trim_start_matches('/');
        if clean.is_empty() || clean.contains("..") || clean.contains('\\') {
            return Err(ControlError::BadRequest(format!(
                "invalid CAS object key '{key}'"
            )));
        }
        Ok(self.bucket_dir.join(clean))
    }
}

#[async_trait]
impl CasObjectStoreTier for FilesystemS3BucketTier {
    async fn put_object(&self, key: &str, data: &[u8]) -> Result<(), ControlError> {
        copy_to_file_atomically(data, &self.key_path(key)?).await
    }

    async fn get_object(&self, key: &str) -> Result<Option<Vec<u8>>, ControlError> {
        let dst = self.key_path(key)?;
        match File::open(&dst).await {
            Ok(file) => {
                let len = file.metadata().await?.len();
                Ok(Some(read_file_bytes(file, len).await?))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(ControlError::from(e)),
        }
    }

    async fn exists(&self, key: &str) -> Result<bool, ControlError> {
        let dst = self.key_path(key)?;
        Ok(tokio::fs::try_exists(&dst).await.unwrap_or(false))
    }

    async fn put_object_file(&self, key: &str, src_path: &Path) -> Result<(), ControlError> {
        copy_to_file_atomically(File::open(src_path).await?, &self.key_path(key)?).await
    }

    async fn get_object_to_file(&self, key: &str, dst_path: &Path) -> Result<bool, ControlError> {
        let file = match File::open(self.key_path(key)?).await {
            Ok(file) => file,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(err.into()),
        };
        copy_to_file_atomically(file, dst_path).await?;
        Ok(true)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasPutResult {
    pub sha256: String,
    pub snapshot_id: Option<String>,
    pub bytes: u64,
    pub replicas: Vec<RaftNodeId>,
    pub s3_key: Option<String>,
    pub preserved_git: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasRepairSummary {
    pub scanned_under_replicated: usize,
    pub repaired_blobs: usize,
    pub added_replicas: usize,
}

/// Content-addressed multi-replica P2P CAS store attached to each `karyon server` replica.
///
/// Guarantees:
/// - Every write persists locally with atomic temp-file + `sync_all` + rename AND replicates
///   synchronously to `min(2, cluster_size)` peers BEFORE acknowledging `200 OK`.
/// - Reads check local disk first, then transparently fetch & verify SHA-256 from any surviving
///   replica recorded in `OpenRaft` (caching locally), falling back to optional S3 tier.
pub struct ReplicatedCasStore {
    server_id: RaftNodeId,
    cas_dir: PathBuf,
    peer_addrs: RwLock<HashMap<RaftNodeId, String>>,
    http_client: reqwest::Client,
    streaming_http_client: reqwest::Client,
    // Serializes only publication and rechecking a corrupt pathname before eviction.
    // Readers hashing healthy blobs do not take this lock.
    publication: Arc<Mutex<()>>,
    peer_token: Option<String>,
    cluster_ca_certs_der: Vec<Vec<u8>>,
    peer_ws_tls_config: Option<Arc<rustls::ClientConfig>>,
    require_tls_non_loopback: bool,
    s3_tier: Option<Arc<dyn CasObjectStoreTier>>,
    s3_prefix: String,
}

impl ReplicatedCasStore {
    pub fn open(
        server_id: RaftNodeId,
        cas_dir: PathBuf,
        peer_addrs: HashMap<RaftNodeId, String>,
        s3_tier: Option<Arc<dyn CasObjectStoreTier>>,
    ) -> Result<Self, ControlError> {
        std::fs::create_dir_all(cas_dir.join("blobs"))?;
        let (http_client, streaming_http_client) = Self::peer_http_clients(&[])?;
        Ok(Self {
            server_id,
            cas_dir,
            peer_addrs: RwLock::new(peer_addrs),
            http_client,
            streaming_http_client,
            publication: Arc::new(Mutex::new(())),
            peer_token: None,
            cluster_ca_certs_der: Vec::new(),
            peer_ws_tls_config: None,
            require_tls_non_loopback: true,
            s3_tier,
            s3_prefix: "cas/blobs".to_owned(),
        })
    }

    /// Adds a cluster CA to the trust roots used for HTTPS and WSS peer links (`K11`).
    pub fn with_cluster_ca_cert(mut self, ca_cert_der: &[u8]) -> Result<Self, ControlError> {
        let mut certs = self.cluster_ca_certs_der;
        certs.push(ca_cert_der.to_vec());
        let roots = crate::mtls::build_root_cert_store(&certs)?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let ws_tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ControlError::Tls(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();

        (self.http_client, self.streaming_http_client) = Self::peer_http_clients(&certs)?;
        self.cluster_ca_certs_der = certs;
        self.peer_ws_tls_config = Some(Arc::new(ws_tls));
        Ok(self)
    }

    fn peer_http_clients(
        certs: &[Vec<u8>],
    ) -> Result<(reqwest::Client, reqwest::Client), ControlError> {
        let build = |streaming| {
            let mut http = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .tls_built_in_root_certs(false);
            for der in certs {
                let cert = reqwest::Certificate::from_der(der)
                    .map_err(|e| ControlError::Tls(format!("invalid CAS CA cert: {e}")))?;
                http = http.add_root_certificate(cert);
            }
            http = if streaming {
                http.connect_timeout(Duration::from_secs(10))
                    .read_timeout(Duration::from_secs(60))
            } else {
                http.timeout(Duration::from_secs(30))
            };
            http.build()
                .map_err(|e| ControlError::Transport(format!("build CAS HTTP client: {e}")))
        };
        Ok((build(false)?, build(true)?))
    }

    /// Returns the cluster-CA connector for inter-server WSS PTY and port-forward relays.
    pub fn peer_ws_connector(&self) -> Option<tokio_tungstenite::Connector> {
        self.peer_ws_tls_config
            .as_ref()
            .map(|cfg| tokio_tungstenite::Connector::Rustls(Arc::clone(cfg)))
    }

    pub fn with_peer_token(mut self, token: String) -> Self {
        self.peer_token = Some(token);
        self
    }

    pub fn peer_token(&self) -> Option<&str> {
        self.peer_token.as_deref()
    }

    /// Validates that any non-loopback peer replica URL uses HTTPS or WSS so cluster Bearer
    /// credentials and snapshots never traverse cross-host networks in plaintext (`K11`).
    pub fn validate_peer_url(&self, url: &str) -> Result<(), ControlError> {
        let parsed = reqwest::Url::parse(url)
            .map_err(|e| ControlError::Transport(format!("invalid peer URL '{url}': {e}")))?;
        match parsed.scheme() {
            "https" | "wss" => return Ok(()),
            "http" | "ws" if !self.require_tls_non_loopback => return Ok(()),
            "http" | "ws" => {}
            other => {
                return Err(ControlError::Transport(format!(
                    "unsupported peer URL scheme '{other}' in '{url}'"
                )));
            }
        }
        let is_loopback = parsed.host_str().is_some_and(|h| {
            let trimmed = h.trim_start_matches('[').trim_end_matches(']');
            trimmed.eq_ignore_ascii_case("localhost")
                || trimmed
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        });
        if !is_loopback {
            return Err(ControlError::Transport(format!(
                "refusing plaintext peer link to non-loopback address '{url}' (K11)"
            )));
        }
        Ok(())
    }

    pub(crate) fn authenticate_peer(&self, token: &str) -> bool {
        self.peer_token.as_deref().is_some_and(|expected| {
            // ring 0.17 deprecates this API without a public replacement.
            #[allow(deprecated)]
            let matches =
                ring::constant_time::verify_slices_are_equal(expected.as_bytes(), token.as_bytes());
            !expected.is_empty() && matches.is_ok()
        })
    }

    pub(crate) fn peer_request(
        &self,
        method: reqwest::Method,
        url: &str,
    ) -> Result<reqwest::RequestBuilder, ControlError> {
        self.authenticated_request(&self.http_client, method, url)
    }

    pub(crate) fn peer_streaming_request(
        &self,
        method: reqwest::Method,
        url: &str,
    ) -> Result<reqwest::RequestBuilder, ControlError> {
        self.authenticated_request(&self.streaming_http_client, method, url)
    }

    fn authenticated_request(
        &self,
        client: &reqwest::Client,
        method: reqwest::Method,
        url: &str,
    ) -> Result<reqwest::RequestBuilder, ControlError> {
        self.validate_peer_url(url)?;
        let token = self.peer_token().filter(|t| !t.is_empty()).ok_or_else(|| {
            ControlError::Unauthorized("internal peer credential not configured".into())
        })?;
        Ok(client.request(method, url).bearer_auth(token))
    }

    pub fn server_id(&self) -> RaftNodeId {
        self.server_id
    }

    pub fn cas_dir(&self) -> &Path {
        &self.cas_dir
    }

    pub fn update_peer_addrs(&self, peers: HashMap<RaftNodeId, String>) {
        *self.peer_addrs.write().unwrap_or_else(|e| e.into_inner()) = peers;
    }

    pub fn peer_addrs_snapshot(&self) -> HashMap<RaftNodeId, String> {
        self.peer_addrs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn blob_path(&self, sha256: &str) -> Result<PathBuf, ControlError> {
        validate_sha256_hex(sha256)?;
        Ok(self.cas_dir.join("blobs").join(sha256.to_ascii_lowercase()))
    }

    async fn stage_stream<S, E>(
        &self,
        mut stream: S,
    ) -> Result<(TempPath, String, u64), ControlError>
    where
        S: Stream<Item = Result<Bytes, E>> + Unpin,
        E: std::fmt::Display,
    {
        let blobs_dir = self.cas_dir.join("blobs");
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Bytes>(16);
        let writer_task = tokio::task::spawn_blocking(move || {
            let (file, path) = NamedTempFile::new_in(blobs_dir)?.into_parts();
            let mut writer = BufWriter::with_capacity(256 * 1024, file);
            let mut hash = Sha256::new();
            let mut written = 0u64;
            while let Some(chunk) = rx.blocking_recv() {
                writer.write_all(&chunk)?;
                hash.update(&chunk);
                written += chunk.len() as u64;
            }
            writer.flush()?;
            writer.get_ref().sync_all()?;
            Ok::<_, ControlError>((path, hex::encode(hash.finalize()), written))
        });

        let forward = async {
            let mut total = 0u64;
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|err| {
                    ControlError::Transport(format!("CAS stream read error: {err}"))
                })?;
                total = total
                    .checked_add(chunk.len() as u64)
                    .filter(|len| *len <= ARTIFACT_LIMIT)
                    .ok_or_else(|| {
                        ControlError::BadRequest("CAS blob exceeds the artifact limit".into())
                    })?;
                if tx.send(chunk).await.is_err() {
                    break;
                }
            }
            Ok::<_, ControlError>(())
        };
        let input_result = tokio::select! {
            result = forward => result,
            () = tx.closed() => Ok(()),
        };
        drop(tx);
        // Join even on input errors so the temporary file is gone before responding.
        let staged = writer_task.await;
        input_result?;
        staged.map_err(blocking_task_failed)?
    }

    /// Persist only a fully written, synced and verified file in the same filesystem.
    async fn persist_verified_temp(
        &self,
        path: TempPath,
        sha256: &str,
    ) -> Result<(), ControlError> {
        let dst = self.blob_path(sha256)?;
        if !matches!(self.open_local_verified(sha256).await, Ok(Some(_))) {
            let publication = self.publication.clone();
            tokio::task::spawn_blocking(move || {
                let _guard = publication.lock().unwrap_or_else(|e| e.into_inner());
                path.persist(dst).map_err(|e| e.error)
            })
            .await
            .map_err(blocking_task_failed)??;
        }
        // Even if a concurrent writer won the rename, its directory entry must be durable.
        #[cfg(unix)]
        File::open(self.cas_dir.join("blobs"))
            .await?
            .sync_all()
            .await?;
        Ok(())
    }

    pub async fn put_local_stream_verified<S, E>(
        &self,
        expected_sha256: Option<&str>,
        stream: S,
    ) -> Result<(String, u64), ControlError>
    where
        S: Stream<Item = Result<Bytes, E>> + Unpin,
        E: std::fmt::Display,
    {
        if let Some(expected) = expected_sha256 {
            validate_sha256_hex(expected)?;
        }
        let (path, sha256, total) = self.stage_stream(stream).await?;
        if let Some(expected) = expected_sha256
            && !expected.eq_ignore_ascii_case(&sha256)
        {
            return Err(ControlError::BadRequest(format!(
                "CAS SHA-256 mismatch: expected {expected}, got {sha256}"
            )));
        }
        self.persist_verified_temp(path, &sha256).await?;
        Ok((sha256, total))
    }

    pub async fn put_local_verified(
        &self,
        expected_sha256: Option<&str>,
        data: &[u8],
    ) -> Result<String, ControlError> {
        if data.len() as u64 > ARTIFACT_LIMIT {
            return Err(ControlError::BadRequest(
                "CAS blob exceeds the artifact limit".into(),
            ));
        }
        let chunks = data
            .chunks(CAS_STREAM_CHUNK_BYTES)
            .map(|chunk: &[u8]| Ok::<_, std::convert::Infallible>(Bytes::copy_from_slice(chunk)));
        let (sha256, _) = self
            .put_local_stream_verified(expected_sha256, futures::stream::iter(chunks))
            .await?;
        Ok(sha256)
    }

    pub async fn open_local_verified(
        &self,
        sha256: &str,
    ) -> Result<Option<(File, u64)>, ControlError> {
        let dst = self.blob_path(sha256)?;
        let digest = sha256.to_owned();
        let publication = self.publication.clone();
        let verified = tokio::task::spawn_blocking(move || {
            let open = || -> Result<Option<(std::fs::File, u64)>, ControlError> {
                let mut file = match std::fs::File::open(&dst) {
                    Ok(file) => file,
                    Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
                    Err(e) => return Err(e.into()),
                };
                let len = verify_local_file_sync(&mut file, &digest)?;
                Ok(Some((file, len)))
            };
            match open() {
                Err(ControlError::InvalidState(_)) => {
                    // A concurrent writer may already have replaced the corrupt inode.
                    let _guard = publication.lock().unwrap_or_else(|e| e.into_inner());
                    let current = open();
                    if matches!(current, Err(ControlError::InvalidState(_))) {
                        let _ = std::fs::remove_file(&dst);
                    }
                    current
                }
                result => result,
            }
        })
        .await
        .map_err(blocking_task_failed)??;
        Ok(verified.map(|(f, len)| (File::from_std(f), len)))
    }

    pub async fn get_local(&self, sha256: &str) -> Result<Option<Vec<u8>>, ControlError> {
        match self.open_local_verified(sha256).await? {
            Some((file, len)) => Ok(Some(read_file_bytes(file, len).await?)),
            None => Ok(None),
        }
    }

    pub async fn local_blob_size(&self, sha256: &str) -> Result<Option<u64>, ControlError> {
        let dst = self.blob_path(sha256)?;
        match tokio::fs::symlink_metadata(dst).await {
            Ok(meta) if meta.is_file() && meta.len() <= ARTIFACT_LIMIT => Ok(Some(meta.len())),
            Ok(_) => Err(ControlError::InvalidState(
                "invalid local CAS artifact".into(),
            )),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub async fn has_local(&self, sha256: &str) -> bool {
        self.local_blob_size(sha256).await.ok().flatten().is_some()
    }

    pub async fn put_stream_and_replicate<S, E>(
        &self,
        stream: S,
        snapshot_id: Option<String>,
        auto_snapshot_id: bool,
        inspect_git: bool,
    ) -> Result<CasPutResult, ControlError>
    where
        S: Stream<Item = Result<Bytes, E>> + Unpin,
        E: std::fmt::Display,
    {
        let (path, sha256, bytes) = self.stage_stream(stream).await?;
        let (path, preserved_git) = if inspect_git {
            tokio::task::spawn_blocking(move || {
                let present = inspect_tar_gz_reader(std::fs::File::open(&path)?);
                Ok::<_, std::io::Error>((path, present))
            })
            .await
            .map_err(blocking_task_failed)??
        } else {
            (path, false)
        };
        let snapshot_id =
            snapshot_id.or_else(|| auto_snapshot_id.then(|| format!("snap_{}", &sha256[..16])));
        self.persist_verified_temp(path, &sha256).await?;
        self.replicate_local(sha256, bytes, snapshot_id, preserved_git)
            .await
    }

    /// Persists `data` locally AND replicates synchronously to `min(2, cluster_size)` server
    /// peers before returning. Optionally offloads to `--cas-s3-bucket` if configured.
    pub async fn put_and_replicate(
        &self,
        data: &[u8],
        snapshot_id: Option<String>,
        preserved_git: bool,
    ) -> Result<CasPutResult, ControlError> {
        let sha256 = self.put_local_verified(None, data).await?;
        self.replicate_local(sha256, data.len() as u64, snapshot_id, preserved_git)
            .await
    }

    /// Takes ownership of a verified temporary upload located in this store's blobs directory.
    pub(crate) async fn publish_upload(
        &self,
        path: tempfile::TempPath,
        sha256: String,
        bytes: u64,
        preserved_git: bool,
    ) -> Result<CasPutResult, ControlError> {
        self.persist_verified_temp(path, &sha256).await?;
        let id = format!("snap_{}", &sha256[..16]);
        self.replicate_local(sha256, bytes, Some(id), preserved_git)
            .await
    }

    async fn replicate_local(
        &self,
        sha256: String,
        bytes: u64,
        snapshot_id: Option<String>,
        preserved_git: bool,
    ) -> Result<CasPutResult, ControlError> {
        let peers = self.peer_addrs_snapshot();
        let mut all_ids: BTreeSet<RaftNodeId> = peers.keys().copied().collect();
        all_ids.insert(self.server_id);
        let required_quorum = 2usize.min(all_ids.len().max(1));

        let mut replicas: BTreeSet<RaftNodeId> = BTreeSet::new();
        replicas.insert(self.server_id);

        // Replicate synchronously to peers until `replicas.len() >= required_quorum`
        for (&peer_id, peer_base) in &peers {
            if peer_id == self.server_id {
                continue;
            }
            if replicas.len() >= required_quorum {
                break;
            }
            if self
                .push_blob_file_to_peer(peer_base, &sha256, bytes)
                .await
                .is_ok()
            {
                replicas.insert(peer_id);
            }
        }

        if replicas.len() < required_quorum {
            return Err(ControlError::NodeUnavailable(format!(
                "CAS synchronous replication failed: achieved {}/{} replicas for blob {}",
                replicas.len(),
                required_quorum,
                sha256
            )));
        }

        let s3_key = if let Some(s3) = &self.s3_tier {
            let key = format!("{}/{sha256}", self.s3_prefix);
            s3.put_object_file(&key, &self.blob_path(&sha256)?).await?;
            Some(key)
        } else {
            None
        };
        Ok(CasPutResult {
            sha256,
            snapshot_id,
            bytes,
            replicas: replicas.into_iter().collect(),
            s3_key,
            preserved_git,
        })
    }

    /// Open a verified local file, populating the cache from peers or the bucket on a miss.
    pub async fn open_blob_or_fetch(
        &self,
        sha256: &str,
        location: Option<&CasBlobLocation>,
    ) -> Result<Option<(File, u64)>, ControlError> {
        validate_sha256_hex(sha256)?;
        match self.open_local_verified(sha256).await {
            Ok(Some(local)) => return Ok(Some(local)),
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(%sha256, error = %e, "CAS local copy unavailable, trying replicas")
            }
        }

        let peers = self.peer_addrs_snapshot();
        let mut candidates = location.map(|loc| loc.replicas.clone()).unwrap_or_default();
        for &id in peers.keys() {
            if !candidates.contains(&id) {
                candidates.push(id);
            }
        }
        for id in candidates {
            if id != self.server_id
                && let Some(base) = peers.get(&id)
                && let Ok(Some(local)) = self.fetch_blob_from_peer_to_local(base, sha256).await
            {
                return Ok(Some(local));
            }
        }

        if let Some(s3) = &self.s3_tier {
            let key = location
                .and_then(|loc| loc.s3_key.clone())
                .unwrap_or_else(|| format!("{}/{sha256}", self.s3_prefix));
            let temp = NamedTempFile::new_in(self.cas_dir.join("blobs"))?.into_temp_path();
            if s3.get_object_to_file(&key, &temp).await? {
                let expected = sha256.to_owned();
                let temp = tokio::task::spawn_blocking(move || {
                    let mut file = std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(&temp)?;
                    verify_local_file_sync(&mut file, &expected)?;
                    file.sync_all()?;
                    Ok::<_, ControlError>(temp)
                })
                .await
                .map_err(blocking_task_failed)??;
                self.persist_verified_temp(temp, sha256).await?;
                return self.open_local_verified(sha256).await;
            }
        }
        Ok(None)
    }

    pub async fn get_blob_or_fetch(
        &self,
        sha256: &str,
        location: Option<&CasBlobLocation>,
    ) -> Result<Option<Vec<u8>>, ControlError> {
        match self.open_blob_or_fetch(sha256, location).await? {
            Some((file, len)) => Ok(Some(read_file_bytes(file, len).await?)),
            None => Ok(None),
        }
    }

    pub async fn probe_alive_servers(&self, candidates: &[RaftNodeId]) -> Vec<RaftNodeId> {
        let peers = self.peer_addrs_snapshot();
        let mut alive = BTreeSet::from([self.server_id]);
        let candidates: BTreeSet<_> = candidates.iter().copied().collect();
        let probes = candidates
            .into_iter()
            .filter(|id| *id != self.server_id)
            .filter_map(|id| {
                let base = peers.get(&id)?;
                let url = format!("{}/livez", base.trim_end_matches('/'));
                self.validate_peer_url(&url).ok()?;
                Some(async move {
                    self.http_client
                        .get(url)
                        .timeout(Duration::from_secs(1))
                        .send()
                        .await
                        .is_ok_and(|resp| resp.status().is_success())
                        .then_some(id)
                })
            });
        alive.extend(
            futures::future::join_all(probes)
                .await
                .into_iter()
                .flatten(),
        );
        alive.into_iter().collect()
    }

    pub async fn peer_has_blob(&self, peer_base: &str, sha256: &str) -> Result<bool, ControlError> {
        validate_sha256_hex(sha256)?;
        let url = format!(
            "{}/internal/v1/cas/{sha256}",
            peer_base.trim_end_matches('/')
        );
        let resp = self
            .peer_request(reqwest::Method::HEAD, &url)?
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .map_err(|e| ControlError::Transport(format!("CAS HEAD {url}: {e}")))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(false);
        }
        if resp.status().is_success() {
            return Ok(true);
        }
        Err(ControlError::Transport(format!(
            "CAS HEAD {url} returned HTTP {}",
            resp.status()
        )))
    }

    /// Repair known deficits, including replicas already cached through read-through.
    pub async fn repair_under_replicated(
        &self,
        engine: &StateEngine,
        min_replicas: usize,
        alive_servers: &[RaftNodeId],
    ) -> Result<(CasRepairSummary, Vec<CasBlobLocation>), ControlError> {
        let (summary, updates, _) = self
            .repair_under_replicated_verified(engine, min_replicas, alive_servers, 0, 0)
            .await?;
        Ok((summary, updates))
    }

    /// Probe a rolling batch in addition to every known deficit, so lost files on live
    /// servers are eventually discovered even when their Raft placement looks healthy.
    pub async fn repair_under_replicated_verified(
        &self,
        engine: &StateEngine,
        min_replicas: usize,
        alive_servers: &[RaftNodeId],
        verify_cursor: usize,
        verify_batch: usize,
    ) -> Result<(CasRepairSummary, Vec<CasBlobLocation>, usize), ControlError> {
        let locations = engine.list_under_replicated_cas_blobs(usize::MAX, None)?;
        let total = locations.len();
        let mut summary = CasRepairSummary {
            scanned_under_replicated: 0,
            repaired_blobs: 0,
            added_replicas: 0,
        };
        let mut updates = Vec::new();
        if total == 0 {
            return Ok((summary, updates, 0));
        }
        let start = verify_cursor % total;
        let next = (start + verify_batch % total) % total;
        let peers = self.peer_addrs_snapshot();
        let alive: BTreeSet<_> = alive_servers.iter().copied().collect();
        for (idx, mut loc) in locations.into_iter().enumerate() {
            let recorded: BTreeSet<_> = loc.replicas.iter().copied().collect();
            let live = recorded.intersection(&alive);
            if (idx + total - start) % total >= verify_batch && live.clone().count() >= min_replicas
            {
                continue;
            }

            let mut verified = BTreeSet::new();
            for &id in live {
                let present = if id == self.server_id {
                    self.local_blob_size(&loc.sha256).await.ok().flatten() == Some(loc.bytes)
                } else if let Some(base) = peers.get(&id) {
                    self.peer_has_blob(base, &loc.sha256).await.unwrap_or(false)
                } else {
                    false
                };
                if present {
                    verified.insert(id);
                }
            }

            if verified.len() < min_replicas {
                summary.scanned_under_replicated += 1;
                let bytes = match self.open_blob_or_fetch(&loc.sha256, Some(&loc)).await {
                    Ok(Some((_file, bytes))) => bytes,
                    Ok(None) => continue,
                    Err(err) => {
                        tracing::warn!(sha256 = %loc.sha256, %err, "CAS repair could not recover a verified source");
                        continue;
                    }
                };
                let prior = verified.len();
                verified.insert(self.server_id);
                for id in &alive {
                    if verified.len() >= min_replicas {
                        break;
                    }
                    if verified.contains(id) {
                        continue;
                    }
                    if let Some(base) = peers.get(id)
                        && (self.peer_has_blob(base, &loc.sha256).await.unwrap_or(false)
                            || self
                                .push_blob_file_to_peer(base, &loc.sha256, bytes)
                                .await
                                .is_ok())
                    {
                        verified.insert(*id);
                    }
                }
                let added = verified.len() - prior;
                if added > 0 {
                    summary.repaired_blobs += 1;
                    summary.added_replicas += added;
                }
            }
            // RecordCasBlobLocation merges placements. A proposal containing only a
            // subset cannot prune historical IDs and would repeat every audit tick.
            if !verified.is_subset(&recorded) {
                loc.replicas = verified.into_iter().collect();
                updates.push(loc);
            }
        }
        Ok((summary, updates, next))
    }

    async fn push_blob_file_to_peer(
        &self,
        peer_base: &str,
        sha256: &str,
        bytes: u64,
    ) -> Result<(), ControlError> {
        let url = format!(
            "{}/internal/v1/cas/{sha256}",
            peer_base.trim_end_matches('/')
        );
        let request = self.peer_streaming_request(reqwest::Method::PUT, &url)?;
        let file = File::open(self.blob_path(sha256)?).await?;
        let stream = ReaderStream::with_capacity(file.take(bytes), CAS_STREAM_CHUNK_BYTES);
        let resp = request
            .header("content-length", bytes)
            .body(reqwest::Body::wrap_stream(stream))
            .send()
            .await
            .map_err(|e| ControlError::Transport(format!("CAS push to {url}: {e}")))?;
        if !resp.status().is_success() {
            return Err(ControlError::Transport(format!(
                "CAS push to {url} returned HTTP {}",
                resp.status()
            )));
        }
        Ok(())
    }

    async fn fetch_blob_from_peer_to_local(
        &self,
        peer_base: &str,
        sha256: &str,
    ) -> Result<Option<(File, u64)>, ControlError> {
        let url = format!(
            "{}/internal/v1/cas/{sha256}",
            peer_base.trim_end_matches('/')
        );
        let resp = self
            .peer_streaming_request(reqwest::Method::GET, &url)?
            .send()
            .await
            .map_err(|e| ControlError::Transport(format!("CAS fetch from {url}: {e}")))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(ControlError::Transport(format!(
                "CAS fetch from {url} returned HTTP {}",
                resp.status()
            )));
        }
        if resp
            .content_length()
            .is_some_and(|len| len > ARTIFACT_LIMIT)
        {
            return Err(ControlError::Transport(
                "peer artifact exceeds the size limit".into(),
            ));
        }
        self.put_local_stream_verified(Some(sha256), resp.bytes_stream())
            .await?;
        self.open_local_verified(sha256).await
    }
}

fn blocking_task_failed(err: tokio::task::JoinError) -> ControlError {
    ControlError::InvalidState(format!("CAS file task failed: {err}"))
}

fn verify_local_file_sync(
    file: &mut std::fs::File,
    expected_sha256: &str,
) -> Result<u64, ControlError> {
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > ARTIFACT_LIMIT {
        return Err(ControlError::InvalidState(
            "invalid local CAS artifact size or type".into(),
        ));
    }
    let mut hash = Sha256::new();
    let mut buf = [0u8; CAS_STREAM_CHUNK_BYTES];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > ARTIFACT_LIMIT {
            return Err(ControlError::InvalidState(
                "local artifact exceeds the size limit".into(),
            ));
        }
        hash.update(&buf[..n]);
    }
    let actual = hex::encode(hash.finalize());
    if !actual.eq_ignore_ascii_case(expected_sha256) {
        return Err(ControlError::InvalidState(format!(
            "corrupt local CAS blob {expected_sha256}: actual sha256={actual}"
        )));
    }
    file.rewind()?;
    Ok(total)
}

pub(crate) async fn read_file_bytes(mut file: File, len: u64) -> Result<Vec<u8>, ControlError> {
    if len > ARTIFACT_LIMIT {
        return Err(ControlError::InvalidState(
            "local artifact exceeds the size limit".into(),
        ));
    }
    let mut bytes = vec![0; len as usize];
    file.read_exact(&mut bytes).await?;
    if file.read(&mut [0; 1]).await? != 0 {
        return Err(ControlError::InvalidState(
            "local artifact length changed during read".into(),
        ));
    }
    Ok(bytes)
}

pub fn validate_sha256_hex(sha256: &str) -> Result<(), ControlError> {
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ControlError::BadRequest(format!(
            "invalid sha256 hex digest '{sha256}'"
        )));
    }
    Ok(())
}

/// Inspects a `.tar.gz` byte slice without extracting to check whether `.git/` metadata is present.
pub fn inspect_tar_gz_preserves_git(bytes: &[u8]) -> bool {
    inspect_tar_gz_reader(std::io::Cursor::new(bytes))
}

pub(crate) fn inspect_tar_gz_reader(reader: impl std::io::Read) -> bool {
    let reader = std::io::BufReader::with_capacity(CAS_STREAM_CHUNK_BYTES, reader);
    let dec = flate2::read::GzDecoder::new(reader).take(ARTIFACT_LIMIT);
    let mut archive = tar::Archive::new(dec);
    let Ok(entries) = archive.entries() else {
        return false;
    };
    for entry in entries.flatten() {
        if let Ok(path) = entry.path() {
            let s = path.to_string_lossy();
            if s == ".git" || s == "./.git" || s.starts_with(".git/") || s.starts_with("./.git/") {
                return true;
            }
        }
    }
    false
}
