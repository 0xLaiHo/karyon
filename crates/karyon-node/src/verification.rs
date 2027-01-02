use super::KaryonNode;
use super::workload_driver::CandidateDriverOverride;
use crate::NodeError;
use karyon_control::reconciler::job::{
    CandidateVerification, PinnedProtectedPath, ProtectedPathTamper, VERIFIER_SCORE_FILE,
    VerifiedWorkspace, compute_hook_free_workspace_diff, compute_path_digest, copy_tree_or_file,
    merge_candidate_outside_protected, pin_baseline,
};
use karyon_schema::{
    AgentJobSpec, CapsuleId, CapsuleSpec, Epoch, ExtraMountSpec, JobNodeOperation,
};
use karyon_substrate::{CapsuleHandle, IsolatedExecOutput, IsolatedExecRequest};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};
use tempfile::tempdir_in;

const MAX_SCORE_BYTES: u64 = 64 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifierScore {
    score: f64,
    #[serde(default, deserialize_with = "deserialize_metrics")]
    metrics: BTreeMap<String, f64>,
}

fn deserialize_metrics<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, f64>, D::Error> {
    use serde::de::{Error, MapAccess, Visitor};

    struct Metrics;
    impl<'de> Visitor<'de> for Metrics {
        type Value = BTreeMap<String, f64>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an object with at most 64 finite metrics")
        }

        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut metrics = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, f64>()? {
                if metrics.len() >= 64
                    || key.is_empty()
                    || key.chars().count() > 128
                    || !value.is_finite()
                {
                    return Err(M::Error::custom("invalid metric name, value or count"));
                }
                if metrics.insert(key, value).is_some() {
                    return Err(M::Error::custom("duplicate metric name"));
                }
            }
            Ok(metrics)
        }
    }
    deserializer.deserialize_map(Metrics)
}

fn remove_score_file(workspace: &Path) -> io::Result<()> {
    let path = workspace.join(VERIFIER_SCORE_FILE);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        Ok(meta) if meta.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
    }
}

fn read_score_file(workspace: &Path) -> io::Result<Option<VerifierScore>> {
    let path = workspace.join(VERIFIER_SCORE_FILE);
    let invalid = |msg| io::Error::new(io::ErrorKind::InvalidData, msg);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
        Ok(meta) if !meta.is_file() => return Err(invalid("expected a regular file")),
        Ok(_) => {}
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > MAX_SCORE_BYTES {
        return Err(invalid("expected a regular file of at most 64 KiB"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_SCORE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_SCORE_BYTES || !bytes.trim_ascii_start().starts_with(b"{") {
        return Err(invalid("expected a JSON object of at most 64 KiB"));
    }
    let parsed: VerifierScore = serde_json::from_slice(&bytes)?;
    if !parsed.score.is_finite() {
        return Err(invalid("score must be finite"));
    }
    Ok(Some(parsed))
}

struct VerifierOutcome {
    output: IsolatedExecOutput,
    scoring: io::Result<Option<VerifierScore>>,
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    digest: String,
    pinned: Vec<PinnedProtectedPath>,
    git_config: Option<String>,
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, NodeError> {
    serde_json::to_vec(value).map_err(|e| NodeError::Shim(e.to_string()))
}

fn git_config(root: &Path) -> Result<Option<String>, NodeError> {
    let git = root.join(".git");
    match fs::symlink_metadata(&git) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Ok(m) if m.is_dir() => (),
        Ok(_) => return Ok(Some("indirect git directory".into())),
        Err(e) => return Err(e.into()),
    }
    let config = git.join("config");
    match fs::symlink_metadata(&config) {
        Ok(meta) if meta.is_file() => Ok(Some(hex::encode(Sha256::digest(fs::read(config)?)))),
        Ok(_) => Ok(Some("indirect git configuration".into())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// All candidate data is copied through descriptor-relative, no-follow opens before inspecting it.
/// Retain links as inert metadata so the tamper checks can see alias and whiteout attempts.
#[cfg(target_os = "linux")]
fn seal_workspace(src: &Path, dest: &Path) -> Result<(), NodeError> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
    fn walk(
        dir: &fs::File,
        dest: &Path,
        links: &mut BTreeMap<(u64, u64), PathBuf>,
    ) -> Result<(), NodeError> {
        fs::create_dir_all(dest)?;
        let dirfd = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
        for entry in fs::read_dir(&dirfd)? {
            let entry = entry?;
            if entry
                .file_name()
                .to_str()
                .is_none_or(|name| name.contains('\\'))
            {
                return Err(NodeError::Shim(
                    "workspace path is not portable UTF-8".into(),
                ));
            }
            let src = dirfd.join(entry.file_name());
            let dst = dest.join(entry.file_name());
            let ty = entry.file_type()?;
            if ty.is_symlink() {
                symlink(fs::read_link(&src)?, dst)?;
                continue;
            }
            if !ty.is_dir() && !ty.is_file() {
                return Err(NodeError::Shim("special file in job workspace".into()));
            }
            let mut file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(
                    libc::O_NOFOLLOW
                        | libc::O_CLOEXEC
                        | libc::O_NONBLOCK
                        | if ty.is_dir() { libc::O_DIRECTORY } else { 0 },
                )
                .open(src)?;
            let meta = file.metadata()?;
            if meta.is_dir() {
                walk(&file, &dst, links)?;
            } else if meta.is_file() {
                let inode = (meta.dev(), meta.ino());
                if let Some(previous) = links.get(&inode) {
                    fs::hard_link(previous, &dst)?;
                    continue;
                }
                let mut output = fs::File::create(&dst)?;
                std::io::copy(&mut file, &mut output)?;
                fs::set_permissions(
                    &dst,
                    fs::Permissions::from_mode(0o644 | (meta.mode() & 0o111)),
                )?;
                if meta.nlink() > 1 {
                    links.insert(inode, dst);
                }
            } else {
                return Err(NodeError::Shim("workspace entry changed file type".into()));
            }
        }
        Ok(())
    }
    let dir = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(src)?;
    walk(&dir, dest, &mut BTreeMap::new())
}
#[cfg(not(target_os = "linux"))]
fn seal_workspace(_: &Path, _: &Path) -> Result<(), NodeError> {
    Err(NodeError::Shim(
        "Verifier requires Linux-native containment".into(),
    ))
}

/// Anchor each lookup to its parent fd. A guest symlink cannot redirect a seed write to the host.
#[cfg(target_os = "linux")]
fn seed_file(root: &Path, path: &str, data: &[u8]) -> Result<(), NodeError> {
    use std::io::Write;
    use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
    fn directory(path: &Path) -> std::io::Result<fs::File> {
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)
    }
    fn guest_owns(file: &fs::File) -> std::io::Result<()> {
        // SAFETY: file is a live descriptor for a newly-created job workspace inode.
        if unsafe { libc::fchown(file.as_raw_fd(), 1000, 1000) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    let mut dir = directory(root)?;
    let mut components = Path::new(path).components().peekable();
    while let Some(part) = components.next() {
        let std::path::Component::Normal(part) = part else {
            return Err(NodeError::Shim("invalid relative seed path".into()));
        };
        let base = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
        let dest = base.join(part);
        if components.peek().is_none() {
            let mut file = tempfile::NamedTempFile::new_in(base)?;
            file.write_all(data)?;
            guest_owns(file.as_file())?;
            file.persist(dest).map_err(|e| e.error)?;
            return Ok(());
        }
        match fs::create_dir(&dest) {
            Ok(()) => {
                dir = directory(&dest)?;
                guest_owns(&dir)?
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => dir = directory(&dest)?,
            Err(e) => return Err(e.into()),
        }
    }
    Err(NodeError::Shim("empty seed path".into()))
}
#[cfg(not(target_os = "linux"))]
fn seed_file(_: &Path, _: &str, _: &[u8]) -> Result<(), NodeError> {
    Err(NodeError::Shim(
        "AgentJob requires Linux-native containment".into(),
    ))
}

fn read_manifest(dir: &Path) -> Result<Manifest, NodeError> {
    let mut m: Manifest = serde_json::from_slice(&fs::read(dir.join("manifest.json"))?)
        .map_err(|e| NodeError::Shim(e.to_string()))?;
    for p in &mut m.pinned {
        p.baseline_host_path = dir.join("baseline").join(&p.rel_path);
    }
    Ok(m)
}

fn snapshot_to(path: &Path, workspace: &Path) -> Result<(), NodeError> {
    let bytes = crate::daemon::pack_workspace_dir_no_follow(workspace)?;
    fs::write(path, bytes)?;
    Ok(())
}

impl KaryonNode {
    pub(super) async fn job_lock(&self, key: String) -> std::sync::Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.job_locks.lock().await;
        locks.retain(|_, lock| lock.strong_count() > 0);
        let lock = locks
            .get(&key)
            .and_then(std::sync::Weak::upgrade)
            .unwrap_or_default();
        locks.insert(key, std::sync::Arc::downgrade(&lock));
        lock
    }

    pub(super) async fn close_verifier(
        &self,
        id: &CapsuleId,
    ) -> Result<Option<tokio::sync::OwnedMutexGuard<()>>, NodeError> {
        let Some((job_id, index)) =
            id.0.strip_prefix("verifier_")
                .and_then(|s| s.rsplit_once('_'))
        else {
            return Ok(None);
        };
        if !job_id.starts_with("job_")
            || !job_id[4..].bytes().all(|b| b.is_ascii_hexdigit())
            || index.parse::<usize>().is_err()
        {
            return Err(NodeError::Shim("invalid Verifier ID".into()));
        }
        let lock = self.job_lock(job_id.to_owned()).await;
        let future = lock.lock_owned();
        tokio::pin!(future);
        let guard = loop {
            tokio::select! {
                guard=&mut future=>break guard,
                _=tokio::time::sleep(std::time::Duration::from_millis(20))=>{
                    if let Some(path)=self.substrate.capsule_cgroup(id) {
                        let kill=path.join("cgroup.kill");
                        if kill.exists(){fs::write(kill,"1")?}
                    }
                }
            }
        };
        let dir = self.runtime_dir.join("jobs").join(job_id);
        if dir.exists() {
            fs::write(dir.join(format!("closed-{index}")), b"")?;
        }
        Ok(Some(guard))
    }

    pub(super) async fn perform_job_step(
        &self,
        job_id: &str,
        cid: &CapsuleId,
        epoch: Epoch,
        op: JobNodeOperation,
    ) -> Result<Vec<u8>, NodeError> {
        let suffix = job_id
            .strip_prefix("job_")
            .ok_or_else(|| NodeError::Shim("invalid job ID".into()))?;
        if suffix.len() != 32 || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(NodeError::Shim("invalid job ID".into()));
        }
        if !matches!(
            op,
            JobNodeOperation::ReadArtifact { .. } | JobNodeOperation::ReleaseArtifacts
        ) {
            self.check_runtime_admission(cid)?;
        }
        let lock_key = match &op {
            JobNodeOperation::RunCandidateTurn { index, .. } => format!("{job_id}:turn:{index}"),
            _ => job_id.to_owned(),
        };
        let lock = self.job_lock(lock_key).await;
        let _guard = lock.lock().await;
        let root = self.runtime_dir.join("jobs");
        let dir = root.join(job_id);
        // Release is idempotent even after the parent Capsule has already gone.
        if matches!(op, JobNodeOperation::ReleaseArtifacts) {
            let seed_dir = root.join(format!("seed-{job_id}"));
            if seed_dir.exists() {
                fs::remove_dir_all(seed_dir)?
            }
            if dir.exists() {
                fs::remove_dir_all(&dir)?
            }
            return Ok(vec![]);
        }
        let (candidate, template) = {
            let caps = self.capsules.read().await;
            let c = caps
                .get(cid)
                .ok_or_else(|| NodeError::NotFound(cid.0.clone()))?;
            if c.epoch != epoch || !c.admission_open || c.in_flight_ops != 0 {
                return Err(NodeError::AdmissionClosed(cid.0.clone()));
            }
            let mut spec = c.spec.clone();
            spec.budget_pool_id = Some(c.budget_pool_id.clone());
            (c.handle.clone(), spec)
        };
        fs::create_dir_all(&root)?;
        match op {
            JobNodeOperation::SeedFile {
                path,
                offset,
                total,
                data,
            } => {
                if offset + data.len() as u64 > total
                    || total > karyon_control::MAX_SNAPSHOT_UPLOAD_BYTES as u64
                {
                    return Err(NodeError::Shim("invalid seed chunk".into()));
                }
                if offset == 0 && total == data.len() as u64 {
                    seed_file(&candidate.branch.workspace_dir, &path, &data)?;
                } else {
                    let seed_dir = root.join(format!("seed-{job_id}"));
                    fs::create_dir_all(&seed_dir)?;
                    let staging = seed_dir.join(hex::encode(Sha256::digest(path.as_bytes())));
                    let mut file = fs::OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(offset == 0)
                        .open(&staging)?;
                    if file.metadata()?.len() != offset {
                        return Err(NodeError::Shim("noncontiguous seed chunk".into()));
                    }
                    file.seek(SeekFrom::Start(offset))?;
                    std::io::Write::write_all(&mut file, &data)?;
                    if offset + data.len() as u64 == total {
                        seed_file(&candidate.branch.workspace_dir, &path, &fs::read(&staging)?)?;
                        fs::remove_file(staging)?;
                    }
                }
                Ok(vec![])
            }
            JobNodeOperation::RunCandidateTurn {
                index,
                prompt,
                driver,
                model,
                args,
            } => {
                let result = async {
                    let path = dir.join(format!("turn-{index}.json"));
                    if path.exists() {
                        return Ok(fs::read(path)?);
                    }
                    let turn = self
                        .run_workload_driver_with_override(
                            cid,
                            epoch,
                            &prompt,
                            false,
                            Some(CandidateDriverOverride {
                                driver,
                                model,
                                args,
                            }),
                        )
                        .await?;
                    // Save the successful turn before waiting on Control so that
                    // losing the flush reply cannot cause the driver to run twice.
                    let bytes = encode(&turn.turn_seq)?;
                    let tmp = dir.join(format!("turn-{index}.tmp"));
                    fs::write(&tmp, &bytes)?;
                    fs::rename(tmp, path)?;
                    Ok(bytes)
                }
                .await;
                // Control scores immediately, including on replay. Failed turns
                // can also incur spend. A failed flush is retried by the ticker.
                if let Some(rt) = self.runtime.get() {
                    let _ = karyon_broker::QuotaSliceManager::reconcile_pending_for_authority(
                        rt.slices.clone(),
                    )
                    .await;
                }
                result
            }
            JobNodeOperation::PinBaseline {
                protected_test_paths,
            } => {
                if !dir.exists() {
                    let stage = tempdir_in(&root)?;
                    let sealed = stage.path().join("source");
                    seal_workspace(&candidate.branch.workspace_dir, &sealed)?;
                    let (baseline, pinned) =
                        pin_baseline(stage.path(), "pinned", &sealed, &protected_test_paths)
                            .map_err(|e| NodeError::Shim(e.to_string()))?;
                    let manifest = Manifest {
                        digest: compute_path_digest(&baseline)
                            .map_err(|e| NodeError::Shim(e.to_string()))?,
                        pinned,
                        git_config: git_config(&sealed)?,
                    };
                    fs::write(
                        stage.path().join("pinned/manifest.json"),
                        encode(&manifest)?,
                    )?;
                    fs::rename(stage.path().join("pinned"), &dir)?;
                }
                let m = read_manifest(&dir)?;
                let digests: BTreeMap<_, _> = m
                    .pinned
                    .into_iter()
                    .map(|p| (p.rel_path, p.sha256_digest))
                    .collect();
                encode(&(m.digest, digests))
            }
            JobNodeOperation::PrepareVerifier { verifier_id } => {
                let index = verifier_id
                    .0
                    .strip_prefix(&format!("verifier_{job_id}_"))
                    .and_then(|s| s.parse::<usize>().ok())
                    .ok_or_else(|| {
                        NodeError::Shim("Verifier does not belong to this AgentJob".into())
                    })?;
                if !dir.is_dir() || dir.join(format!("closed-{index}")).exists() {
                    return Err(NodeError::AdmissionClosed(verifier_id.0));
                }

                let handle = self
                    .prepare_verifier(&verifier_id, &template, epoch)
                    .await?;
                encode(&(
                    handle.branch.family_baseline_id,
                    handle.branch.generation_id,
                ))
            }
            JobNodeOperation::RunIsolatedVerification {
                candidate_index,
                verifier_id,
                spec,
                baseline_digest,
            } => {
                let result_file = dir.join(format!("verified-{candidate_index}.json"));
                if result_file.exists() {
                    return Ok(vec![]);
                }
                let m = read_manifest(&dir)?;
                if m.digest != baseline_digest {
                    return Err(NodeError::Shim(
                        "pinned baseline does not match job digest".into(),
                    ));
                }
                let stage = tempdir_in(&dir)?;
                let source = stage.path().join("source");
                seal_workspace(&candidate.branch.workspace_dir, &source)?;
                let clean = stage.path().join("workspace");
                fs::create_dir(&clean)?;
                let baseline = dir.join("baseline");
                let mut tamper =
                    merge_candidate_outside_protected(&baseline, &source, &clean, &m.pinned)
                        .map_err(|e| NodeError::Shim(e.to_string()))?;
                if git_config(&source)? != m.git_config {
                    tamper.push(ProtectedPathTamper::GitConfigurationChanged)
                }
                for p in &m.pinned {
                    if compute_path_digest(&p.baseline_host_path)
                        .map_err(|e| NodeError::Shim(e.to_string()))?
                        != p.sha256_digest
                    {
                        return Err(NodeError::Shim(
                            "pinned protected path digest mismatch".into(),
                        ));
                    }
                    copy_tree_or_file(&p.baseline_host_path, &clean.join(&p.rel_path), p.is_dir)
                        .map_err(|e| NodeError::Shim(e.to_string()))?;
                }
                // Only a verifier may produce this file. Neither the candidate diff nor
                // the immutable tree used for the winner snapshot should contain it.
                remove_score_file(&clean)?;
                let diff = compute_hook_free_workspace_diff(&baseline, &clean)
                    .map_err(|e| NodeError::Shim(e.to_string()))?;
                let VerifierOutcome { output, scoring } = self
                    .verify_clean_workspace(&verifier_id, &template, &spec, &clean, &m.pinned)
                    .await?;
                let code = output.exit_code;
                let passed = code == 0 && tamper.is_empty() && scoring.is_ok();
                let mut stderr: String = output.stderr.chars().take(8192).collect();
                let (score, metrics) = match scoring {
                    Ok(Some(result)) => (Some(result.score), result.metrics),
                    Ok(None) => (None, BTreeMap::new()),
                    Err(error) => {
                        let diagnostic = format!("\nInvalid {VERIFIER_SCORE_FILE}: {error}");
                        let diagnostic: String = diagnostic.chars().take(512).collect();
                        stderr = stderr
                            .chars()
                            .take(8192 - diagnostic.chars().count())
                            .collect();
                        stderr.push_str(&diagnostic);
                        (None, BTreeMap::new())
                    }
                };
                if passed {
                    snapshot_to(
                        &dir.join(format!("winner-{candidate_index}.tar.gz")),
                        &clean,
                    )?;
                }
                let report = VerifiedWorkspace {
                    diff,
                    verification: CandidateVerification {
                        candidate_index,
                        candidate_capsule_id: cid.clone(),
                        verifier_capsule_id: verifier_id,
                        exit_code: code,
                        passed,
                        stdout: output.stdout.chars().take(8192).collect(),
                        stderr,
                        tamper_attempts: tamper,
                        mounted_ro_verified: code != 126,
                        label: None,
                        score,
                        metrics,
                        spent_micro_usd: 0,
                    },
                };
                let bytes = encode(&report)?;
                let tmp = stage.path().join("result.json");
                fs::write(&tmp, &bytes)?;
                fs::rename(tmp, result_file)?;
                Ok(vec![])
            }
            JobNodeOperation::ReadArtifact {
                index,
                offset,
                report,
            } => {
                let file_name = if report {
                    format!("verified-{index}.json")
                } else {
                    format!("winner-{index}.tar.gz")
                };
                let mut file = fs::File::open(dir.join(file_name))?;
                file.seek(SeekFrom::Start(offset))?;
                let mut bytes = Vec::new();
                file.take(32 * 1024).read_to_end(&mut bytes)?;
                Ok(bytes)
            }
            JobNodeOperation::ReleaseArtifacts => unreachable!(),
        }
    }

    async fn prepare_verifier(
        &self,
        id: &CapsuleId,
        template: &CapsuleSpec,
        epoch: Epoch,
    ) -> Result<CapsuleHandle, NodeError> {
        if let Some(record) = self.journal.get_capsule(id)? {
            if record.lifecycle != karyon_schema::CapsuleLifecycle::Ready {
                return Err(NodeError::AdmissionClosed(id.0.clone()));
            }
            return Ok(CapsuleHandle {
                capsule_id: id.clone(),
                branch: record.branch,
            });
        }
        self.check_runtime_admission(id)?;
        let mut restricted = CapsuleSpec::minimal_for_test(template.image.clone());
        restricted.namespace = template.namespace.clone();
        restricted.budget_pool_id = template.budget_pool_id.clone();
        restricted.resources = template.resources.clone();
        let image = self.image_store.prepare_image(&restricted.image).await?;
        let pool = restricted
            .budget_pool_id
            .clone()
            .ok_or_else(|| NodeError::Shim("missing Verifier Budget Pool".into()))?;
        let handle = self
            .substrate
            .acquire(id.clone(), &restricted, &image)
            .await?;
        let result = self.journal.upsert_capsule_with_spec(
            &super::JournalCapsuleRecord {
                capsule_id: id.clone(),
                namespace: restricted.namespace.clone(),
                epoch,
                budget_pool_id: pool,
                lifecycle: karyon_schema::CapsuleLifecycle::Ready,
                branch: handle.branch.clone(),
                last_checkpoint: None,
            },
            &restricted,
        );
        if let Err(e) = result {
            self.substrate.release(&handle).await?;
            return Err(e.into());
        }
        if let (Some(rt), Some(path)) = (self.runtime.get(), self.substrate.capsule_cgroup(id)) {
            rt.fencer.track_cgroup(path);
        }
        Ok(handle)
    }

    async fn verify_clean_workspace(
        &self,
        id: &CapsuleId,
        template: &CapsuleSpec,
        spec: &AgentJobSpec,
        clean: &Path,
        pinned: &[PinnedProtectedPath],
    ) -> Result<VerifierOutcome, NodeError> {
        let (program, args) = spec
            .verify_command
            .split_first()
            .ok_or_else(|| NodeError::Shim("empty verifier command".into()))?;
        let mut restricted = CapsuleSpec::minimal_for_test(template.image.clone());
        restricted.namespace = template.namespace.clone();
        restricted.budget_pool_id = template.budget_pool_id.clone();
        restricted.resources = template.resources.clone();
        self.check_runtime_admission(id)?;
        let rec = self
            .journal
            .get_capsule(id)?
            .filter(|r| r.lifecycle == karyon_schema::CapsuleLifecycle::Ready)
            .ok_or_else(|| NodeError::AdmissionClosed(id.0.clone()))?;
        let handle = CapsuleHandle {
            capsule_id: id.clone(),
            branch: rec.branch,
        };
        let output = self
            .exec_clean_verifier(&handle, &restricted, program, args, clean, pinned)
            .await?;
        // exec_clean_verifier runs in a separate copy of clean. Read only that
        // workspace after the isolated command has exited, including non-zero exits.
        let ws = &handle.branch.workspace_dir;
        let scoring = read_score_file(ws);
        let scoring = remove_score_file(ws).and(scoring);
        Ok(VerifierOutcome { output, scoring })
    }
    async fn exec_clean_verifier(
        &self,
        handle: &CapsuleHandle,
        restricted: &CapsuleSpec,
        program: &str,
        args: &[String],
        clean: &Path,
        pinned: &[PinnedProtectedPath],
    ) -> Result<karyon_substrate::IsolatedExecOutput, NodeError> {
        let ws = &handle.branch.workspace_dir;
        if !fs::symlink_metadata(ws)?.is_dir() {
            return Err(NodeError::Shim(
                "Verifier workspace must be a real directory".into(),
            ));
        }
        // An image can supply /workspace contents. Replace them with the sealed candidate.
        for entry in fs::read_dir(ws)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                fs::remove_dir_all(entry.path())?
            } else {
                fs::remove_file(entry.path())?
            }
        }
        karyon_control::reconciler::job::copy_clean_regular_tree(clean, ws)
            .map_err(|e| NodeError::Shim(e.to_string()))?;
        let mounts: Vec<_> = pinned
            .iter()
            .map(|p| ExtraMountSpec {
                host_path: p.baseline_host_path.to_string_lossy().into_owned(),
                volume_name: None,
                guest_path: format!("/workspace/{}", p.rel_path),
                read_only: true,
                forkable_hint: false,
            })
            .collect();
        let request = IsolatedExecRequest {
            program: program.into(),
            args: args.to_vec(),
            cwd: Some("/workspace".into()),
            env: [
                ("TMPDIR", "/tmp"),
                ("CARGO_TARGET_DIR", "/tmp/target"),
                ("KARYON_VERIFY_SCRATCH", "/tmp"),
                ("GIT_CONFIG_NOSYSTEM", "1"),
                ("GIT_CONFIG_GLOBAL", "/dev/null"),
            ]
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect(),
            timeout_ms: Some(120_000),
            ..Default::default()
        };
        Ok(self
            .substrate
            .exec_verifier(handle, restricted, &request, &mounts)
            .await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifier_score_is_optional_and_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(VERIFIER_SCORE_FILE);
        assert!(read_score_file(dir.path()).unwrap().is_none());
        let mut valid = br#"{"score":0.95,"metrics":{"latency_ms":18}}"#.to_vec();
        valid.resize(MAX_SCORE_BYTES as usize, b' ');
        fs::write(&file, &valid).unwrap();
        let parsed = read_score_file(dir.path()).unwrap().unwrap();
        assert_eq!(parsed.score, 0.95);
        assert_eq!(parsed.metrics["latency_ms"], 18.0);
        valid.push(b' ');
        fs::write(file, valid).unwrap();
        assert!(read_score_file(dir.path()).is_err());
    }

    #[test]
    fn verifier_score_rejects_malformed_data_and_ambiguous_metrics() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(VERIFIER_SCORE_FILE);
        for invalid in [
            "",
            "{}",
            "[0.95,{}]",
            r#"{"score":"0.5"}"#,
            r#"{"score":NaN}"#,
            r#"{"score":Infinity}"#,
            r#"{"score":1e999}"#,
            r#"{"score":0,"extra":true}"#,
            r#"{"score":0,"score":1}"#,
            r#"{"score":0,"metrics":null}"#,
            r#"{"score":0,"metrics":{"":0}}"#,
            r#"{"score":0,"metrics":{"a":1,"a":2}}"#,
            r#"{"score":0,"metrics":{"a":1e999}}"#,
        ] {
            fs::write(&file, invalid).unwrap();
            assert!(read_score_file(dir.path()).is_err(), "{invalid}");
        }
        let mut metrics: BTreeMap<_, _> = (0..63).map(|i| (format!("m{i}"), i)).collect();
        metrics.insert("x".repeat(128), 1);
        let valid = serde_json::json!({"score": -1, "metrics": metrics});
        fs::write(&file, valid.to_string()).unwrap();
        assert_eq!(
            read_score_file(dir.path()).unwrap().unwrap().metrics.len(),
            64
        );
        metrics.insert("last".into(), 2);
        let invalid = serde_json::json!({"score": -1, "metrics": metrics});
        fs::write(&file, invalid.to_string()).unwrap();
        assert!(read_score_file(dir.path()).is_err());
        let invalid = serde_json::json!({"score": -1, "metrics": {("x".repeat(129)): 1}});
        fs::write(&file, invalid.to_string()).unwrap();
        assert!(read_score_file(dir.path()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn verifier_score_cleanup_does_not_follow_links() {
        let dir = tempfile::tempdir().unwrap();
        let score = dir.path().join(VERIFIER_SCORE_FILE);
        let target = dir.path().join("outside");
        fs::write(&target, r#"{"score":100}"#).unwrap();
        std::os::unix::fs::symlink(&target, &score).unwrap();
        assert!(read_score_file(dir.path()).is_err());
        remove_score_file(dir.path()).unwrap();
        fs::create_dir(&score).unwrap();
        std::os::unix::fs::symlink(&target, score.join("nested")).unwrap();
        assert!(read_score_file(dir.path()).is_err());
        remove_score_file(dir.path()).unwrap();
        assert_eq!(fs::read_to_string(target).unwrap(), r#"{"score":100}"#);
        assert!(read_score_file(dir.path()).unwrap().is_none());
    }
}
