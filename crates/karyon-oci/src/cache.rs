use crate::OciError;
use crate::puller::{
    FetchedImage, OciPullLimits, RegistryFetcher, Sha256Reader, extract_docker_archive_streaming,
    open_layer_tar_stream,
};
use crate::unpack::{UnpackLimits, WhiteoutMode, sync_dir, unpack_oci_tar_layer_with_limits};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex as AsyncMutex, Semaphore};

const ATIME_THROTTLE_MS: i64 = 30_000;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PreparedImage {
    pub manifest_digest: String,
    pub layer_digests: Vec<String>,
    /// OverlayFS `lowerdir` order: top layer first, base layer last.
    pub lower_dirs_top_first: Vec<PathBuf>,
    pub image_env: BTreeMap<String, String>,
    pub working_dir: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct LayerMeta {
    digest: String,
    unpacked_bytes: u64,
    last_accessed_ms: i64,
}

#[derive(Clone, Debug)]
struct CachedLayerState {
    dir: PathBuf,
    unpacked_bytes: u64,
    last_accessed_ms: i64,
    pin_count: u64,
}

#[derive(Clone, Debug)]
pub struct LayerPin {
    pub layer_digests: Vec<String>,
}

#[async_trait]
pub trait ImageStore: Send + Sync {
    fn cached_images(&self) -> Vec<String> { Vec::new() }
    fn evict_cold_layers(&self) -> Result<usize, OciError> { Ok(0) }
    async fn prepare_image(&self, image_ref: &str) -> Result<PreparedImage, OciError>;
    async fn import_docker_archive(&self, tar_path: &Path) -> Result<PreparedImage, OciError>;
    fn acquire_layer_pin(&self, layer_digests: &[String]) -> LayerPin;
    fn release_layer_pin(&self, layer_digests: &[String]);
    /// Re-acquires pins for any cached layers matching the given `lower_dirs` (used during Node
    /// restart recovery before LRU eviction is re-armed).
    fn pin_layers_by_paths(&self, lower_dirs: &[PathBuf]) -> Vec<String>;
    /// Pauses or resumes LRU eviction (paused during Node startup until active Capsule layer pins
    /// are restored from `NodeOperationalJournal`).
    fn set_eviction_paused(&self, paused: bool);
}

pub struct CasImageStore {
    root_dir: PathBuf,
    layers_dir: PathBuf,
    max_bytes: u64,
    registry_mirrors: Vec<String>,
    client: Arc<dyn RegistryFetcher>,
    whiteout_mode: WhiteoutMode,
    pull_limits: OciPullLimits,
    pull_semaphore: Arc<Semaphore>,
    state: Mutex<HashMap<String, CachedLayerState>>,
    image_index: Mutex<HashMap<String, PreparedImage>>,
    inflight_refs: Mutex<HashMap<String, Arc<AsyncMutex<()>>>>,
    eviction_paused: AtomicBool,
    seq: AtomicU64,
}

impl CasImageStore {
    pub fn new(
        root_dir: PathBuf,
        max_bytes: u64,
        registry_mirrors: Vec<String>,
        client: Arc<dyn RegistryFetcher>,
    ) -> Result<Self, OciError> {
        Self::new_with_mode(
            root_dir,
            max_bytes,
            registry_mirrors,
            client,
            WhiteoutMode::default(),
        )
    }

    pub fn new_with_mode(
        root_dir: PathBuf,
        max_bytes: u64,
        registry_mirrors: Vec<String>,
        client: Arc<dyn RegistryFetcher>,
        whiteout_mode: WhiteoutMode,
    ) -> Result<Self, OciError> {
        let layers_dir = root_dir.join("layers");
        fs::create_dir_all(&layers_dir)?;

        // Crash self-healing: sweep stale `.tmp-*` / `.staging-*` directories left by aborted
        // unpacks, and load committed layers that have a valid `.meta.json`.
        let mut state = HashMap::new();
        for entry_res in fs::read_dir(&layers_dir)? {
            let entry = entry_res?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.contains(".tmp-") || name.starts_with(".staging-") {
                let _ = fs::remove_dir_all(&path);
                continue;
            }
            if path.is_dir() {
                let meta_path = path.join(".meta.json");
                if let Ok(raw) = fs::read(&meta_path)
                    && let Ok(meta) = serde_json::from_slice::<LayerMeta>(&raw)
                {
                    state.insert(
                        meta.digest.clone(),
                        CachedLayerState {
                            dir: path.join("root"),
                            unpacked_bytes: meta.unpacked_bytes,
                            last_accessed_ms: meta.last_accessed_ms,
                            pin_count: 0,
                        },
                    );
                }
            }
        }

        let mut image_index: HashMap<String, PreparedImage> = HashMap::new();
        let manifests_dir = root_dir.join("manifests");
        fs::create_dir_all(&manifests_dir)?;
        let index_path = manifests_dir.join("index.json");
        if let Ok(raw) = fs::read(&index_path)
            && let Ok(persisted) = serde_json::from_slice::<HashMap<String, PreparedImage>>(&raw)
        {
            for (k, img) in persisted {
                if img.lower_dirs_top_first.iter().all(|p| p.exists()) {
                    image_index.insert(k, img);
                }
            }
        }

        let pull_limits = OciPullLimits::default();
        Ok(Self {
            root_dir,
            layers_dir,
            max_bytes,
            registry_mirrors,
            client,
            whiteout_mode,
            pull_limits,
            pull_semaphore: Arc::new(Semaphore::new(pull_limits.max_concurrent_pulls.max(1))),
            state: Mutex::new(state),
            image_index: Mutex::new(image_index),
            inflight_refs: Mutex::new(HashMap::new()),
            eviction_paused: AtomicBool::new(false),
            seq: AtomicU64::new(1),
        })
    }

    pub fn with_pull_limits(mut self, limits: OciPullLimits) -> Self {
        self.pull_limits = limits;
        self.pull_semaphore = Arc::new(Semaphore::new(limits.max_concurrent_pulls.max(1)));
        self
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    fn persist_image_index_locked(&self, map: &HashMap<String, PreparedImage>) -> Result<(), OciError> {
        let manifests_dir = self.root_dir.join("manifests");
        fs::create_dir_all(&manifests_dir)?;
        let tmp = manifests_dir.join(format!("index.tmp-{}", self.seq.fetch_add(1, Ordering::SeqCst)));
        let final_path = manifests_dir.join("index.json");
        let bytes = serde_json::to_vec_pretty(map)
            .map_err(|e| OciError::InvalidArchive(format!("serialize manifest index: {e}")))?;
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &final_path)?;
        sync_dir(&manifests_dir)?;
        Ok(())
    }

    /// Registers an offline `PreparedImage` under `image_ref` and persists it to disk so
    /// subsequent `prepare_image(image_ref)` calls resolve 100% offline across restarts.
    pub fn register_offline_image(
        &self,
        image_ref: &str,
        prepared: &PreparedImage,
    ) -> Result<(), OciError> {
        let mut idx = self
            .image_index
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        idx.insert(image_ref.to_owned(), prepared.clone());
        idx.insert(prepared.manifest_digest.clone(), prepared.clone());
        self.persist_image_index_locked(&idx)
    }

    /// Imports a Docker-save tar archive offline and binds optional explicit `image_ref` (in
    /// addition to any `RepoTags` inside `manifest.json` and `manifest_digest`) to the local
    /// persistent CAS manifest index.
    pub async fn import_docker_archive_as(
        &self,
        tar_path: &Path,
        image_ref: Option<&str>,
    ) -> Result<PreparedImage, OciError> {
        let prepared = self.import_docker_archive(tar_path).await?;
        if let Some(r) = image_ref {
            self.register_offline_image(r, &prepared)?;
        }
        Ok(prepared)
    }

    fn inflight_lock_for(&self, key: &str) -> Arc<AsyncMutex<()>> {
        let mut map = self
            .inflight_refs
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.entry(key.to_owned())
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    }

    fn materialize_fetched_image(&self, fetched: FetchedImage) -> Result<PreparedImage, OciError> {
        let now = now_ms();
        let mut layer_digests_bottom_first = Vec::with_capacity(fetched.layers_bottom_first.len());
        let mut lower_dirs_bottom_first = Vec::with_capacity(fetched.layers_bottom_first.len());

        for layer in fetched.layers_bottom_first {
            let dir = self.ensure_layer_unpacked(&layer.digest, &layer.tar_bytes, now)?;
            layer_digests_bottom_first.push(layer.digest);
            lower_dirs_bottom_first.push(dir);
        }

        // OverlayFS expects top-most layer first in `lowerdir=...`.
        let mut layer_digests = layer_digests_bottom_first;
        layer_digests.reverse();
        let mut lower_dirs_top_first = lower_dirs_bottom_first;
        lower_dirs_top_first.reverse();

        // Protect newly materialized layers during LRU eviction of older unpinned entries.
        let _temp_pin = self.acquire_layer_pin(&layer_digests);
        self.evict_if_needed_sync()?;
        self.release_layer_pin(&layer_digests);

        Ok(PreparedImage {
            manifest_digest: fetched.manifest_digest,
            layer_digests,
            lower_dirs_top_first,
            image_env: fetched.image_env,
            working_dir: fetched.working_dir,
        })
    }

    fn ensure_layer_unpacked(
        &self,
        digest: &str,
        tar_bytes: &[u8],
        now: i64,
    ) -> Result<PathBuf, OciError> {
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.get_mut(digest)
                && existing.dir.exists()
            {
                if now - existing.last_accessed_ms >= ATIME_THROTTLE_MS {
                    existing.last_accessed_ms = now;
                }
                return Ok(existing.dir.clone());
            }
        }

        let safe_name = digest.replace(':', "_");
        let final_slot = self.layers_dir.join(&safe_name);
        let final_root = final_slot.join("root");

        if final_root.exists() && final_slot.join(".meta.json").exists() {
            let meta_bytes = fs::read(final_slot.join(".meta.json"))?;
            let meta: LayerMeta = serde_json::from_slice(&meta_bytes)
                .map_err(|e| OciError::InvalidArchive(e.to_string()))?;
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.insert(
                digest.to_owned(),
                CachedLayerState {
                    dir: final_root.clone(),
                    unpacked_bytes: meta.unpacked_bytes,
                    last_accessed_ms: now,
                    pin_count: 0,
                },
            );
            return Ok(final_root);
        }

        let pid = std::process::id();
        let seq = self.seq.fetch_add(1, Ordering::SeqCst);
        let tmp_slot = self.layers_dir.join(format!("{safe_name}.tmp-{pid}-{seq}"));
        let tmp_root = tmp_slot.join("root");
        fs::create_dir_all(&tmp_root)?;

        let unpack_limits = UnpackLimits {
            max_bytes: self.pull_limits.max_uncompressed_layer_bytes,
            max_entries: self.pull_limits.max_entries_per_layer,
        };
        let unpack_res =
            unpack_oci_tar_layer_with_limits(tar_bytes, &tmp_root, self.whiteout_mode, unpack_limits);
        let stats = match unpack_res {
            Ok(s) => s,
            Err(e) => {
                let _ = fs::remove_dir_all(&tmp_slot);
                return Err(e);
            }
        };

        let meta = LayerMeta {
            digest: digest.to_owned(),
            unpacked_bytes: stats.bytes_written.max(tar_bytes.len() as u64),
            last_accessed_ms: now,
        };
        let meta_bytes = serde_json::to_vec(&meta)
            .map_err(|e| OciError::InvalidArchive(e.to_string()))?;
        let meta_path = tmp_slot.join(".meta.json");
        {
            let mut mf = File::create(&meta_path)?;
            mf.write_all(&meta_bytes)?;
            mf.sync_all()?;
        }
        sync_dir(&tmp_slot)?;

        if final_slot.exists() {
            let _ = fs::remove_dir_all(&tmp_slot);
        } else {
            fs::rename(&tmp_slot, &final_slot)?;
            sync_dir(&self.layers_dir)?;
        }

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(
            digest.to_owned(),
            CachedLayerState {
                dir: final_root.clone(),
                unpacked_bytes: meta.unpacked_bytes,
                last_accessed_ms: now,
                pin_count: 0,
            },
        );
        Ok(final_root)
    }

    fn ensure_layer_unpacked_from_blob_file(
        &self,
        blob_path: &Path,
        now: i64,
    ) -> Result<(String, PathBuf), OciError> {
        let pid = std::process::id();
        let seq = self.seq.fetch_add(1, Ordering::SeqCst);
        let tmp_slot = self.layers_dir.join(format!("stream.tmp-{pid}-{seq}"));
        let tmp_root = tmp_slot.join("root");
        fs::create_dir_all(&tmp_root)?;

        let reader = open_layer_tar_stream(blob_path)?;
        let mut hashing = Sha256Reader::new(reader);
        let unpack_limits = UnpackLimits {
            max_bytes: self.pull_limits.max_uncompressed_layer_bytes,
            max_entries: self.pull_limits.max_entries_per_layer,
        };
        let stats = match unpack_oci_tar_layer_with_limits(
            &mut hashing,
            &tmp_root,
            self.whiteout_mode,
            unpack_limits,
        ) {
            Ok(s) => s,
            Err(e) => {
                let _ = fs::remove_dir_all(&tmp_slot);
                return Err(e);
            }
        };
        let (digest, stream_bytes) = match hashing.finish_draining() {
            Ok(v) => v,
            Err(e) => {
                let _ = fs::remove_dir_all(&tmp_slot);
                return Err(e);
            }
        };

        // If this digest is already cached in memory or on disk, drop tmp_slot and reuse existing!
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.get_mut(&digest)
                && existing.dir.exists()
            {
                let _ = fs::remove_dir_all(&tmp_slot);
                if now - existing.last_accessed_ms >= ATIME_THROTTLE_MS {
                    existing.last_accessed_ms = now;
                }
                return Ok((digest, existing.dir.clone()));
            }
        }

        let safe_name = digest.replace(':', "_");
        let final_slot = self.layers_dir.join(&safe_name);
        let final_root = final_slot.join("root");
        let unpacked_bytes = stats.bytes_written.max(stream_bytes);

        if final_slot.exists() && final_root.exists() && final_slot.join(".meta.json").exists() {
            let _ = fs::remove_dir_all(&tmp_slot);
        } else {
            let meta = LayerMeta {
                digest: digest.clone(),
                unpacked_bytes,
                last_accessed_ms: now,
            };
            let meta_bytes = serde_json::to_vec(&meta)
                .map_err(|e| OciError::InvalidArchive(e.to_string()))?;
            let meta_path = tmp_slot.join(".meta.json");
            {
                let mut mf = File::create(&meta_path)?;
                mf.write_all(&meta_bytes)?;
                mf.sync_all()?;
            }
            sync_dir(&tmp_slot)?;
            if final_slot.exists() {
                let _ = fs::remove_dir_all(&tmp_slot);
            } else {
                fs::rename(&tmp_slot, &final_slot)?;
                sync_dir(&self.layers_dir)?;
            }
        }

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .entry(digest.clone())
            .and_modify(|e| {
                e.last_accessed_ms = now;
            })
            .or_insert(CachedLayerState {
                dir: final_root.clone(),
                unpacked_bytes,
                last_accessed_ms: now,
                pin_count: 0,
            });
        Ok((digest, final_root))
    }

    pub async fn evict_if_needed(&self) -> Result<usize, OciError> {
        self.evict_if_needed_sync()
    }

    fn evict_if_needed_sync(&self) -> Result<usize, OciError> {
        self.evict_to_target(self.max_bytes)
    }

    fn evict_to_target(&self, target: u64) -> Result<usize, OciError> {
        if self.eviction_paused.load(Ordering::SeqCst) {
            return Ok(0);
        }
        let mut to_remove: Vec<(String, PathBuf)> = Vec::new();
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut total_bytes: u64 = guard.values().map(|s| s.unpacked_bytes).sum();
            if total_bytes <= target {
                return Ok(0);
            }

            let mut candidates: Vec<(String, i64, u64, PathBuf)> = guard
                .iter()
                .filter(|(_, s)| s.pin_count == 0)
                .map(|(k, s)| {
                    let slot = s
                        .dir
                        .parent()
                        .map(Path::to_path_buf)
                        .unwrap_or_else(|| s.dir.clone());
                    (k.clone(), s.last_accessed_ms, s.unpacked_bytes, slot)
                })
                .collect();
            // Oldest last_accessed_ms first (LRU)
            candidates.sort_by_key(|(_, ts, _, _)| *ts);

            for (digest, _, bytes, slot) in candidates {
                if total_bytes <= target {
                    break;
                }
                guard.remove(&digest);
                total_bytes = total_bytes.saturating_sub(bytes);
                to_remove.push((digest, slot));
            }
        }

        let mut evicted = 0;
        for (_, slot) in to_remove {
            if slot.exists() {
                fs::remove_dir_all(&slot)?;
                evicted += 1;
            }
        }
        Ok(evicted)
    }
}

#[async_trait]
impl ImageStore for CasImageStore {
    fn cached_images(&self) -> Vec<String> {
        let index = self.image_index.lock().unwrap_or_else(|e| e.into_inner());
        index.iter().filter(|(_, image)| image.lower_dirs_top_first.iter().all(|p| p.exists()))
            .map(|(name, _)| name.clone()).collect()
    }
    fn evict_cold_layers(&self) -> Result<usize, OciError> { self.evict_to_target(0) }
    async fn prepare_image(&self, image_ref: &str) -> Result<PreparedImage, OciError> {
        let lock = self.inflight_lock_for(image_ref);
        let _guard = lock.lock().await;

        if let Some(cached) = self
            .image_index
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(image_ref)
            .cloned()
            && cached.lower_dirs_top_first.iter().all(|p| p.exists())
        {
            return Ok(cached);
        }

        let _pull_permit = self
            .pull_semaphore
            .acquire()
            .await
            .map_err(|e| OciError::Registry(format!("pull semaphore closed: {e}")))?;
        let fetched = self
            .client
            .fetch_image(image_ref, &self.registry_mirrors)
            .await?;
        let prepared = self.materialize_fetched_image(fetched)?;
        {
            let mut idx = self
                .image_index
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            idx.insert(image_ref.to_owned(), prepared.clone());
            idx.insert(prepared.manifest_digest.clone(), prepared.clone());
            let _ = self.persist_image_index_locked(&idx);
        }
        Ok(prepared)
    }

    async fn import_docker_archive(&self, tar_path: &Path) -> Result<PreparedImage, OciError> {
        let key = format!("archive:{}", tar_path.display());
        let lock = self.inflight_lock_for(&key);
        let _guard = lock.lock().await;

        let pid = std::process::id();
        let seq = self.seq.fetch_add(1, Ordering::SeqCst);
        let staging_dir = self.layers_dir.join(format!(".staging-{pid}-{seq}"));
        let staged_res = extract_docker_archive_streaming(tar_path, &staging_dir, self.pull_limits);
        let staged = match staged_res {
            Ok(s) => s,
            Err(e) => {
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(e);
            }
        };

        let now = now_ms();
        let mut layer_digests = Vec::with_capacity(staged.layer_paths_bottom_first.len());
        let mut lower_dirs = Vec::with_capacity(staged.layer_paths_bottom_first.len());
        for blob_path in &staged.layer_paths_bottom_first {
            match self.ensure_layer_unpacked_from_blob_file(blob_path, now) {
                Ok((digest, dir)) => {
                    layer_digests.push(digest);
                    lower_dirs.push(dir);
                }
                Err(e) => {
                    let _ = fs::remove_dir_all(&staging_dir);
                    return Err(e);
                }
            }
        }
        let _ = fs::remove_dir_all(&staging_dir);

        // OverlayFS expects top-most layer first in `lowerdir=...`.
        layer_digests.reverse();
        lower_dirs.reverse();

        let _temp_pin = self.acquire_layer_pin(&layer_digests);
        self.evict_if_needed_sync()?;
        self.release_layer_pin(&layer_digests);

        let prepared = PreparedImage {
            manifest_digest: staged.manifest_digest,
            layer_digests,
            lower_dirs_top_first: lower_dirs,
            image_env: staged.image_env,
            working_dir: staged.working_dir,
        };
        {
            let mut idx = self
                .image_index
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            idx.insert(prepared.manifest_digest.clone(), prepared.clone());
            for tag in &staged.repo_tags {
                if !tag.trim().is_empty() {
                    idx.insert(tag.clone(), prepared.clone());
                }
            }
            self.persist_image_index_locked(&idx)?;
        }
        Ok(prepared)
    }

    fn acquire_layer_pin(&self, layer_digests: &[String]) -> LayerPin {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for d in layer_digests {
            if let Some(entry) = guard.get_mut(d) {
                entry.pin_count = entry.pin_count.saturating_add(1);
            }
        }
        LayerPin {
            layer_digests: layer_digests.to_vec(),
        }
    }

    fn release_layer_pin(&self, layer_digests: &[String]) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for d in layer_digests {
            if let Some(entry) = guard.get_mut(d) {
                entry.pin_count = entry.pin_count.saturating_sub(1);
            }
        }
    }

    fn pin_layers_by_paths(&self, lower_dirs: &[PathBuf]) -> Vec<String> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut pinned = Vec::new();
        for (digest, entry) in guard.iter_mut() {
            if lower_dirs.iter().any(|p| p == &entry.dir) {
                entry.pin_count = entry.pin_count.saturating_add(1);
                pinned.push(digest.clone());
            }
        }
        pinned
    }

    fn set_eviction_paused(&self, paused: bool) {
        self.eviction_paused.store(paused, Ordering::SeqCst);
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
