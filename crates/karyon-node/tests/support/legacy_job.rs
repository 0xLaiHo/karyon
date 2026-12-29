//! Local fixture for the original pre-distributed reconciliation contract.
use karyon_control::reconciler::job::*;
use karyon_control::{ControlCommand, ControlError, StateEngine};
use karyon_schema::{BudgetPoolId, BudgetPoolSpec, CapsuleId, Epoch, PricingCatalog};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
/// RAII guard ensuring every Linux read-only bind mount created for an isolated verifier Capsule
/// is unconditionally unmounted on drop (zero stray mounts ever!).
struct VerifierRoMountGuard {
    mount_points: Vec<PathBuf>,
}

impl VerifierRoMountGuard {
    fn new() -> Self {
        Self {
            mount_points: Vec::new(),
        }
    }

    fn mount_readonly(
        &mut self,
        source: &Path,
        target: &Path,
        is_dir: bool,
    ) -> Result<(), ControlError> {
        if is_dir {
            fs::create_dir_all(target)?;
        } else {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            if !target.exists() {
                fs::write(target, b"")?;
            }
        }

        #[cfg(target_os = "linux")]
        {
            // SAFETY: geteuid has no preconditions.
            if unsafe { libc::geteuid() } == 0 {
                use std::ffi::CString;
                use std::os::unix::ffi::OsStrExt;

                let src_c = CString::new(source.as_os_str().as_bytes())
                    .map_err(|e| ControlError::BadRequest(format!("invalid mount src: {e}")))?;
                let dst_c = CString::new(target.as_os_str().as_bytes())
                    .map_err(|e| ControlError::BadRequest(format!("invalid mount dst: {e}")))?;

                // Step 1: Recursive bind mount from immutable baseline
                // SAFETY: Valid NUL-terminated paths for Linux mount(2).
                let rc1 = unsafe {
                    libc::mount(
                        src_c.as_ptr(),
                        dst_c.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND | libc::MS_REC,
                        std::ptr::null(),
                    )
                };
                if rc1 != 0 {
                    return Err(ControlError::IoMsg(format!(
                        "bind mount {} -> {} failed: {}",
                        source.display(),
                        target.display(),
                        std::io::Error::last_os_error()
                    )));
                }
                self.mount_points.push(target.to_path_buf());

                // Step 2: Remount read-only + nosuid + nodev
                // SAFETY: Valid target path for MS_REMOUNT | MS_BIND | MS_RDONLY.
                let rc2 = unsafe {
                    libc::mount(
                        std::ptr::null(),
                        dst_c.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND
                            | libc::MS_REMOUNT
                            | libc::MS_RDONLY
                            | libc::MS_NOSUID
                            | libc::MS_NODEV,
                        std::ptr::null(),
                    )
                };
                if rc2 != 0 {
                    return Err(ControlError::IoMsg(format!(
                        "remount RO {} failed: {}",
                        target.display(),
                        std::io::Error::last_os_error()
                    )));
                }
                return Ok(());
            }
        }

        // Portable non-root fallback: fresh copy from immutable baseline + read-only chmod
        copy_tree_or_file(source, target, is_dir)?;
        set_readonly_recursive(target)?;
        Ok(())
    }
}

impl Drop for VerifierRoMountGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            for mp in self.mount_points.iter().rev() {
                if let Ok(dst_c) = CString::new(mp.as_os_str().as_bytes()) {
                    // SAFETY: Valid NUL-terminated mountpoint for umount2.
                    let rc = unsafe { libc::umount2(dst_c.as_ptr(), libc::MNT_DETACH) };
                    let _ = rc;
                }
            }
        }
    }
}

/// Reconciles Best-of-N / matrix `AgentJob` runs sharing ONE Control `BudgetPool`, pinning the
/// initial trusted workspace baseline and `protectedTestPaths` BEFORE any candidate executes,
/// verifying every candidate inside a fresh restricted verifier workspace with read-only baseline
/// test overlays and separate build scratch, archiving the winning snapshot & hook-free diff, and
/// releasing every candidate & verifier Capsule cleanly (ADR-0007, Plan Task 10).
pub struct AgentJobReconciler {
    engine: Arc<StateEngine>,
    archive_root: PathBuf,
    live_capsules_counter: Arc<AtomicUsize>,
}

impl AgentJobReconciler {
    pub fn new(engine: Arc<StateEngine>, archive_root: PathBuf) -> Result<Self, ControlError> {
        fs::create_dir_all(&archive_root)?;
        Ok(Self {
            engine,
            archive_root,
            live_capsules_counter: Arc::new(AtomicUsize::new(0)),
        })
    }

    pub fn live_candidate_and_verifier_count(&self) -> usize {
        self.live_capsules_counter.load(Ordering::SeqCst)
    }

    /// Pins the immutable baseline workspace and validates/digests every `protectedTestPaths`
    /// target BEFORE any candidate executes. Rejects missing, escaping, symlinked, or ambiguous
    /// targets immediately (ADR-0007).
    pub fn pin_baseline(
        &self,
        job_id: &str,
        baseline_workspace_dir: &Path,
        protected_test_paths: &[String],
    ) -> Result<(PathBuf, Vec<PinnedProtectedPath>), ControlError> {
        pin_baseline(
            &self.archive_root,
            job_id,
            baseline_workspace_dir,
            protected_test_paths,
        )
    }

    /// Executes full isolated-verifier Best-of-N reconciliation:
    /// 1. Pins initial baseline & `protectedTestPaths`.
    /// 2. Creates shared `BudgetPool` in Control `StateEngine`.
    /// 3. Registers candidates + runs each candidate inside a fresh restricted verifier Capsule
    ///    with read-only baseline `protectedTestPaths` and isolated build scratch.
    /// 4. Archives winning candidate snapshot + pure-Rust hook-free diff (never executing untrusted
    ///    `.git/config` hooks!).
    /// 5. Releases all candidate & verifier Capsules and unmounts all RO mounts before returning.
    pub fn run_job(
        &self,
        req: AgentJobRequest,
        candidates: &[CandidateInput],
    ) -> Result<AgentJobResult, ControlError> {
        if req.spec.verify_command.is_empty() {
            return Err(ControlError::BadRequest(
                "AgentJobSpec.verify_command cannot be empty".into(),
            ));
        }

        // 1. Pin baseline & protectedTestPaths BEFORE creating candidates!
        let (baseline_snapshot_dir, pinned_protected) = self.pin_baseline(
            &req.job_id,
            &req.baseline_workspace_dir,
            &req.spec.protected_test_paths,
        )?;

        // 2. Create ONE shared BudgetPool for the entire AgentJob
        let pool_id = BudgetPoolId::new(format!("job_pool_{}", req.job_id));
        let _ = self.engine.apply(ControlCommand::CreateBudgetPool {
            spec: BudgetPoolSpec {
                pool_id: pool_id.clone(),
                namespace: req.namespace.clone(),
                max_cost_micro_usd: req.shared_budget_micro_usd,
                pricing_version: PricingCatalog::default_catalog().version,
            },
        })?;

        let mut registered_caps: Vec<CapsuleId> = Vec::new();
        let mut verifications: Vec<CandidateVerification> = Vec::with_capacity(candidates.len());
        let mut winner_idx: Option<usize> = None;

        let job_run_dir = self.archive_root.join(&req.job_id);
        let verifiers_root = job_run_dir.join("verifiers");
        fs::create_dir_all(&verifiers_root)?;

        // Register all candidate Capsules up front (simulating N forked branches in shared pool)
        let mut candidate_ids = Vec::with_capacity(candidates.len());
        for idx in 0..candidates.len() {
            let cid = CapsuleId::new(format!("cap_job_{}_cand_{idx}", req.job_id));
            self.engine.apply(ControlCommand::RegisterCapsule {
                capsule_id: cid.clone(),
                namespace: req.namespace.clone(),
                node_id: req.node_id.clone(),
                budget_pool_id: pool_id.clone(),
                family_baseline_id: format!("base_{}", req.job_id),
                initial_generation_id: format!("gen_cand_{idx}"),
                epoch: Epoch(1),
            })?;
            self.live_capsules_counter.fetch_add(1, Ordering::SeqCst);
            registered_caps.push(cid.clone());
            candidate_ids.push(cid);
        }

        // 3. Verify each candidate inside its own fresh restricted verifier Capsule
        for (idx, cand) in candidates.iter().enumerate() {
            let verifier_cid = CapsuleId::new(format!("cap_job_{}_verifier_{idx}", req.job_id));
            self.engine.apply(ControlCommand::RegisterCapsule {
                capsule_id: verifier_cid.clone(),
                namespace: req.namespace.clone(),
                node_id: req.node_id.clone(),
                budget_pool_id: pool_id.clone(),
                family_baseline_id: format!("base_{}", req.job_id),
                initial_generation_id: format!("gen_verifier_{idx}"),
                epoch: Epoch(1),
            })?;
            self.live_capsules_counter.fetch_add(1, Ordering::SeqCst);
            registered_caps.push(verifier_cid.clone());

            let v_dir = verifiers_root.join(format!("cand_{idx}"));
            let v_ws = v_dir.join("workspace");
            let v_scratch = v_dir.join("build_scratch");
            fs::create_dir_all(&v_ws)?;
            fs::create_dir_all(&v_scratch)?;

            // Safely merge ONLY non-protected candidate business files + record tamper attempts
            let tamper_attempts = merge_candidate_outside_protected(
                &baseline_snapshot_dir,
                &cand.workspace_dir,
                &v_ws,
                &pinned_protected,
            )?;

            // Overlay EVERY pinned protected path read-only from immutable baseline snapshot!
            let mut ro_guard = VerifierRoMountGuard::new();
            let mut all_mounts_ok = true;
            for p in &pinned_protected {
                let dst = v_ws.join(&p.rel_path);
                if ro_guard
                    .mount_readonly(&p.baseline_host_path, &dst, p.is_dir)
                    .is_err()
                {
                    all_mounts_ok = false;
                    break;
                }
                // Re-verify post-mount digest equals pinned baseline digest!
                match compute_path_digest(&dst) {
                    Ok(actual) if actual == p.sha256_digest => {}
                    _ => {
                        all_mounts_ok = false;
                        break;
                    }
                }
            }

            let (exit_code, passed, stdout, stderr) = if !all_mounts_ok {
                (
                    -1,
                    false,
                    String::new(),
                    "verifier aborted: one or more protectedTestPaths mounts missing or mismatched"
                        .to_owned(),
                )
            } else {
                // Run trusted verify_command with clean env, separate writable scratch, and NO git hooks!
                let mut cmd = Command::new(&req.spec.verify_command[0]);
                if req.spec.verify_command.len() > 1 {
                    cmd.args(&req.spec.verify_command[1..]);
                }
                cmd.current_dir(&v_ws)
                    .env_clear()
                    .env(
                        "PATH",
                        std::env::var("PATH")
                            .unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".to_owned()),
                    )
                    .env("HOME", &v_scratch)
                    .env("TMPDIR", &v_scratch)
                    .env("CARGO_TARGET_DIR", v_scratch.join("cargo-target"))
                    .env("KARYON_VERIFY_SCRATCH", &v_scratch)
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .env("GIT_CONFIG_GLOBAL", "/dev/null")
                    .env("GIT_CONFIG_COUNT", "1")
                    .env("GIT_CONFIG_KEY_0", "core.hooksPath")
                    .env("GIT_CONFIG_VALUE_0", "/dev/null");

                match cmd.output() {
                    Ok(out) => {
                        let code = out.status.code().unwrap_or(-1);
                        (
                            code,
                            out.status.success(),
                            String::from_utf8_lossy(&out.stdout).into_owned(),
                            String::from_utf8_lossy(&out.stderr).into_owned(),
                        )
                    }
                    Err(e) => (
                        -1,
                        false,
                        String::new(),
                        format!("spawn verify command: {e}"),
                    ),
                }
            };

            // Explicit drop unmounts all verifier RO bind mounts immediately before next candidate!
            drop(ro_guard);

            if passed && winner_idx.is_none() {
                winner_idx = Some(idx);
            }
            verifications.push(CandidateVerification {
                candidate_index: idx,
                candidate_capsule_id: candidate_ids[idx].clone(),
                verifier_capsule_id: verifier_cid,
                exit_code,
                passed,
                stdout,
                stderr,
                tamper_attempts,
                mounted_ro_verified: all_mounts_ok,
                label: None,
                score: None,
                metrics: Default::default(),
                spent_micro_usd: 0,
            });
        }

        // 4. Archive winning candidate's clean business workspace & pure-Rust hook-free diff!
        let winner_archive = if let Some(w_idx) = winner_idx {
            let winner_dir = job_run_dir.join("winner");
            let snapshot_dir = winner_dir.join("snapshot");
            if winner_dir.exists() {
                fs::remove_dir_all(&winner_dir)?;
            }
            fs::create_dir_all(&snapshot_dir)?;

            // Build archived winner snapshot = candidate's safe business changes + baseline protected paths
            let _ = merge_candidate_outside_protected(
                &baseline_snapshot_dir,
                &candidates[w_idx].workspace_dir,
                &snapshot_dir,
                &pinned_protected,
            )?;
            for p in &pinned_protected {
                copy_tree_or_file(
                    &p.baseline_host_path,
                    &snapshot_dir.join(&p.rel_path),
                    p.is_dir,
                )?;
            }

            let diff = compute_hook_free_workspace_diff(&baseline_snapshot_dir, &snapshot_dir)?;
            let workspace_digest = compute_path_digest(&snapshot_dir)?;
            let diff_path = winner_dir.join("winner.diff.json");
            let manifest_path = winner_dir.join("winner.manifest.json");
            fs::write(&diff_path, serde_json::to_vec_pretty(&diff)?)?;
            let archive = WinnerArchive {
                job_id: req.job_id.clone(),
                winning_candidate_index: w_idx,
                snapshot_dir,
                manifest_path: manifest_path.clone(),
                diff_path,
                workspace_digest,
                diff,
            };
            fs::write(&manifest_path, serde_json::to_vec_pretty(&archive)?)?;
            Some(archive)
        } else {
            None
        };

        // 5. Release ALL candidate & verifier Capsules and remove transient verifier trees
        for cid in registered_caps {
            let _ = self.engine.apply(ControlCommand::ReleaseCapsule {
                capsule_id: cid,
                namespace: req.namespace.clone(),
            });
            self.live_capsules_counter.fetch_sub(1, Ordering::SeqCst);
        }
        let _ = remove_dir_force_writable(&verifiers_root);

        Ok(AgentJobResult {
            job_id: req.job_id,
            budget_pool_id: pool_id,
            pinned_protected_paths: pinned_protected,
            verifications,
            winning_candidate_index: winner_idx,
            winner_archive,
        })
    }
}

fn set_readonly_recursive(path: &Path) -> Result<(), ControlError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.is_dir() {
        for entry_res in fs::read_dir(path)? {
            set_readonly_recursive(&entry_res?.path())?;
        }
    }
    let mut perms = meta.permissions();
    perms.set_readonly(true);
    fs::set_permissions(path, perms)?;
    Ok(())
}

fn remove_dir_force_writable(path: &Path) -> Result<(), ControlError> {
    if !path.exists() {
        return Ok(());
    }
    make_writable_recursive(path);
    fs::remove_dir_all(path)?;
    Ok(())
}

fn make_writable_recursive(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if meta.is_dir() { 0o755 } else { 0o644 };
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
        }
        #[cfg(not(unix))]
        {
            let mut perms = meta.permissions();
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
        if meta.is_dir()
            && let Ok(rd) = fs::read_dir(path)
        {
            for entry in rd.flatten() {
                make_writable_recursive(&entry.path());
            }
        }
    }
}
