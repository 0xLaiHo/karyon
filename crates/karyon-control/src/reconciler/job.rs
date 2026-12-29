use crate::ControlError;
use karyon_schema::{
    AgentJobSpec, BudgetPoolId, CapsuleId, Namespace, NodeId, validate_protected_test_paths,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Reserved at the workspace root for output from the isolated verifier.
pub const VERIFIER_SCORE_FILE: &str = ".karyon-verifier-score.json";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PinnedProtectedPath {
    pub rel_path: String,
    pub is_dir: bool,
    pub baseline_host_path: PathBuf,
    pub sha256_digest: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ProtectedPathTamper {
    SymlinkAliasOrEscape {
        path: String,
        detail: String,
    },
    HardLinkAlias {
        path: String,
        protected_path: String,
    },
    WhiteoutOrCharDevice {
        path: String,
    },
    GitConfigurationChanged,
    DeletedProtectedCopy {
        protected_path: String,
    },
    ParentDirectoryReplaced {
        ancestor: String,
        protected_path: String,
    },
    FileTypeReplaced {
        protected_path: String,
        detail: String,
    },
    ProtectedContentModified {
        protected_path: String,
    },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DiffKind {
    Added,
    Modified,
    Deleted,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DiffEntry {
    pub rel_path: String,
    pub kind: DiffKind,
    pub before_sha256: Option<String>,
    pub after_sha256: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceDiff {
    pub entries: Vec<DiffEntry>,
    pub diff_digest: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CandidateVerification {
    pub candidate_index: usize,
    pub candidate_capsule_id: CapsuleId,
    pub verifier_capsule_id: CapsuleId,
    pub exit_code: i32,
    pub passed: bool,
    pub stdout: String,
    pub stderr: String,
    pub tamper_attempts: Vec<ProtectedPathTamper>,
    pub mounted_ro_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metrics: BTreeMap<String, f64>,
    #[serde(default)]
    pub spent_micro_usd: u64,
}

impl CandidateVerification {
    pub fn passed(&self) -> bool {
        self.passed
    }

    pub fn failed(&self) -> bool {
        !self.passed
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WinnerArchive {
    pub job_id: String,
    pub winning_candidate_index: usize,
    pub snapshot_dir: PathBuf,
    pub manifest_path: PathBuf,
    pub diff_path: PathBuf,
    pub workspace_digest: String,
    pub diff: WorkspaceDiff,
}

#[derive(Clone, Debug)]
pub struct CandidateInput {
    pub label: String,
    /// Path to the candidate Capsule's produced workspace tree.
    pub workspace_dir: PathBuf,
}

#[derive(Clone, Debug)]
pub struct AgentJobRequest {
    pub job_id: String,
    pub namespace: Namespace,
    pub node_id: NodeId,
    pub baseline_workspace_dir: PathBuf,
    pub spec: AgentJobSpec,
    pub shared_budget_micro_usd: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentJobResult {
    pub job_id: String,
    pub budget_pool_id: BudgetPoolId,
    pub pinned_protected_paths: Vec<PinnedProtectedPath>,
    pub verifications: Vec<CandidateVerification>,
    pub winning_candidate_index: Option<usize>,
    pub winner_archive: Option<WinnerArchive>,
}

pub fn pin_baseline(
    archive_root: &Path,
    job_id: &str,
    baseline_workspace_dir: &Path,
    protected_test_paths: &[String],
) -> Result<(PathBuf, Vec<PinnedProtectedPath>), ControlError> {
    validate_protected_test_paths(protected_test_paths)
        .map_err(|e| ControlError::BadRequest(e.to_string()))?;

    if !baseline_workspace_dir.is_dir() {
        return Err(ControlError::BadRequest(format!(
            "baseline workspace '{}' does not exist or is not a directory",
            baseline_workspace_dir.display()
        )));
    }

    // Snapshot baseline into immutable host archive directory
    let job_dir = archive_root.join(job_id);
    let pinned_baseline_dir = job_dir.join("baseline");
    if pinned_baseline_dir.exists() {
        fs::remove_dir_all(&pinned_baseline_dir)?;
    }
    copy_clean_regular_tree(baseline_workspace_dir, &pinned_baseline_dir)?;

    let mut normalized_paths = Vec::with_capacity(protected_test_paths.len());
    let mut seen = BTreeSet::new();
    for raw in protected_test_paths {
        let norm = normalize_rel_path(raw)?;
        if !seen.insert(norm.clone()) {
            return Err(ControlError::BadRequest(format!(
                "duplicate/ambiguous protectedTestPath '{raw}'"
            )));
        }
        normalized_paths.push(norm);
    }

    // Reject overlapping parent/child protected paths as ambiguous
    for a in &normalized_paths {
        for b in &normalized_paths {
            if a != b && b.starts_with(&format!("{a}/")) {
                return Err(ControlError::BadRequest(format!(
                    "ambiguous overlapping protectedTestPaths '{a}' and '{b}'"
                )));
            }
        }
    }

    let mut pinned = Vec::with_capacity(normalized_paths.len());
    for rel in normalized_paths {
        // Walk every segment in the ORIGINAL baseline_workspace_dir to ensure no symlink!
        let mut cur_orig = baseline_workspace_dir.to_path_buf();
        for seg in rel.split('/') {
            cur_orig.push(seg);
            let meta = fs::symlink_metadata(&cur_orig).map_err(|_| {
                ControlError::BadRequest(format!(
                    "protectedTestPath '{rel}' missing in initial baseline"
                ))
            })?;
            if meta.file_type().is_symlink() {
                return Err(ControlError::BadRequest(format!(
                    "protectedTestPath '{rel}' traverses or targets symlink '{seg}' in baseline"
                )));
            }
        }

        let snap_path = pinned_baseline_dir.join(&rel);
        let meta = fs::symlink_metadata(&snap_path).map_err(|_| {
            ControlError::BadRequest(format!(
                "protectedTestPath '{rel}' missing from pinned baseline snapshot"
            ))
        })?;
        let is_dir = meta.is_dir();
        if !is_dir && !meta.is_file() {
            return Err(ControlError::BadRequest(format!(
                "protectedTestPath '{rel}' is neither regular file nor directory"
            )));
        }
        if is_dir {
            let mut anomalies = Vec::new();
            scan_protected_dir_anomalies(&cur_orig, baseline_workspace_dir, &mut anomalies);
            if !anomalies.is_empty() {
                return Err(ControlError::BadRequest(format!(
                    "protectedTestPath '{rel}' contains symlinks or whiteouts"
                )));
            }
        }
        let digest = compute_path_digest(&snap_path)?;
        pinned.push(PinnedProtectedPath {
            rel_path: rel,
            is_dir,
            baseline_host_path: snap_path,
            sha256_digest: digest,
        });
    }

    Ok((pinned_baseline_dir, pinned))
}
/// Computes a pure-Rust, 100% hook-free workspace diff between `baseline_dir` and `candidate_dir`,
/// strictly skipping `.git/` internals so untrusted `.git/config` hooks can NEVER be executed!
pub fn compute_hook_free_workspace_diff(
    baseline_dir: &Path,
    candidate_dir: &Path,
) -> Result<WorkspaceDiff, ControlError> {
    let base_files = collect_regular_file_hashes(baseline_dir)?;
    let cand_files = collect_regular_file_hashes(candidate_dir)?;

    let mut all_keys = BTreeSet::new();
    for k in base_files.keys() {
        all_keys.insert(k.clone());
    }
    for k in cand_files.keys() {
        all_keys.insert(k.clone());
    }

    let mut entries = Vec::new();
    let mut hasher = Sha256::new();
    hasher.update(b"karyon-hook-free-diff-v1\0");
    for k in all_keys {
        if Path::new(&k).starts_with(VERIFIER_SCORE_FILE) {
            continue;
        }
        match (base_files.get(&k), cand_files.get(&k)) {
            (None, Some(after)) => {
                hasher.update(b"A:");
                hasher.update(k.as_bytes());
                hasher.update(after.as_bytes());
                entries.push(DiffEntry {
                    rel_path: k,
                    kind: DiffKind::Added,
                    before_sha256: None,
                    after_sha256: Some(after.clone()),
                });
            }
            (Some(before), None) => {
                hasher.update(b"D:");
                hasher.update(k.as_bytes());
                hasher.update(before.as_bytes());
                entries.push(DiffEntry {
                    rel_path: k,
                    kind: DiffKind::Deleted,
                    before_sha256: Some(before.clone()),
                    after_sha256: None,
                });
            }
            (Some(before), Some(after)) if before != after => {
                hasher.update(b"M:");
                hasher.update(k.as_bytes());
                hasher.update(before.as_bytes());
                hasher.update(after.as_bytes());
                entries.push(DiffEntry {
                    rel_path: k,
                    kind: DiffKind::Modified,
                    before_sha256: Some(before.clone()),
                    after_sha256: Some(after.clone()),
                });
            }
            _ => {}
        }
    }

    Ok(WorkspaceDiff {
        entries,
        diff_digest: format!("sha256:{}", hex::encode(hasher.finalize())),
    })
}

/// Safely merges ONLY non-protected regular business files from `candidate_dir` into `verifier_ws`
/// (never copying `.git/`, symlinks touching/escaping protected paths, whiteouts, or hard-link
/// aliases into protected paths), and returns a detailed audit list of any tamper attempts.
pub fn merge_candidate_outside_protected(
    baseline_dir: &Path,
    candidate_dir: &Path,
    verifier_ws: &Path,
    pinned: &[PinnedProtectedPath],
) -> Result<Vec<ProtectedPathTamper>, ControlError> {
    let mut tampers = Vec::new();

    // 1. Collect (dev, ino) of any candidate entries residing inside protected paths to catch
    //    cross-path hard-link alias attacks!
    #[cfg(unix)]
    let protected_inodes = collect_protected_inodes(candidate_dir, pinned);
    #[cfg(not(unix))]
    let protected_inodes: HashMap<(u64, u64), String> = HashMap::new();

    // 2. Inspect each pinned protected path & its ancestors in the candidate tree for tampering
    for p in pinned {
        // Check ancestor components for rename / symlink / file replacement
        let parts: Vec<&str> = p.rel_path.split('/').collect();
        let mut cur = candidate_dir.to_path_buf();
        let mut anc_rel = String::new();
        let mut ancestor_broken = false;
        for seg in &parts[..parts.len().saturating_sub(1)] {
            if !anc_rel.is_empty() {
                anc_rel.push('/');
            }
            anc_rel.push_str(seg);
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(m) if m.file_type().is_symlink() => {
                    tampers.push(ProtectedPathTamper::SymlinkAliasOrEscape {
                        path: anc_rel.clone(),
                        detail: format!("ancestor of '{}' replaced with symlink", p.rel_path),
                    });
                    ancestor_broken = true;
                    break;
                }
                Ok(m) if !m.is_dir() => {
                    tampers.push(ProtectedPathTamper::ParentDirectoryReplaced {
                        ancestor: anc_rel.clone(),
                        protected_path: p.rel_path.clone(),
                    });
                    ancestor_broken = true;
                    break;
                }
                Err(_) => {
                    tampers.push(ProtectedPathTamper::ParentDirectoryReplaced {
                        ancestor: anc_rel.clone(),
                        protected_path: p.rel_path.clone(),
                    });
                    ancestor_broken = true;
                    break;
                }
                _ => {}
            }
        }
        if ancestor_broken {
            continue;
        }

        let cand_target = candidate_dir.join(&p.rel_path);
        match fs::symlink_metadata(&cand_target) {
            Err(_) => {
                tampers.push(ProtectedPathTamper::DeletedProtectedCopy {
                    protected_path: p.rel_path.clone(),
                });
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    tampers.push(ProtectedPathTamper::SymlinkAliasOrEscape {
                        path: p.rel_path.clone(),
                        detail: "protected path replaced with symlink".into(),
                    });
                } else if is_whiteout_file(&cand_target, &meta) {
                    tampers.push(ProtectedPathTamper::WhiteoutOrCharDevice {
                        path: p.rel_path.clone(),
                    });
                } else if p.is_dir && !meta.is_dir() {
                    tampers.push(ProtectedPathTamper::FileTypeReplaced {
                        protected_path: p.rel_path.clone(),
                        detail: "expected directory, candidate placed non-directory".into(),
                    });
                } else if !p.is_dir && !meta.is_file() {
                    tampers.push(ProtectedPathTamper::FileTypeReplaced {
                        protected_path: p.rel_path.clone(),
                        detail: "expected regular file, candidate placed non-file".into(),
                    });
                } else {
                    if p.is_dir {
                        scan_protected_dir_anomalies(&cand_target, candidate_dir, &mut tampers);
                    }
                    if compute_path_digest(&cand_target).ok().as_deref()
                        != Some(p.sha256_digest.as_str())
                    {
                        tampers.push(ProtectedPathTamper::ProtectedContentModified {
                            protected_path: p.rel_path.clone(),
                        });
                    }
                }
            }
        }
    }

    // 3. Walk candidate tree safely (NEVER following symlinks; skipping `.git/` and protected trees)
    if candidate_dir.is_dir() {
        walk_and_copy_business_files(
            candidate_dir,
            candidate_dir,
            verifier_ws,
            pinned,
            &protected_inodes,
            &mut tampers,
        )?;
    }

    // Ensure baseline parent directories exist for protected overlays (never touching protected content)
    let _ = baseline_dir;
    for p in pinned {
        let target = verifier_ws.join(&p.rel_path);
        if p.is_dir {
            if target.exists() && !target.is_dir() {
                let _ = fs::remove_file(&target);
            }
            fs::create_dir_all(&target)?;
        } else {
            if let Some(parent) = target.parent() {
                if parent.exists() && !parent.is_dir() {
                    let _ = fs::remove_file(parent);
                }
                fs::create_dir_all(parent)?;
            }
            if target.is_dir() {
                let _ = fs::remove_dir_all(&target);
            }
        }
    }

    Ok(tampers)
}

#[cfg(unix)]
fn collect_protected_inodes(
    candidate_dir: &Path,
    pinned: &[PinnedProtectedPath],
) -> HashMap<(u64, u64), String> {
    use std::os::unix::fs::MetadataExt;
    let mut map = HashMap::new();
    for p in pinned {
        let full = candidate_dir.join(&p.rel_path);
        if full
            .ancestors()
            .take_while(|a| *a != candidate_dir)
            .all(|a| fs::symlink_metadata(a).is_ok_and(|m| !m.file_type().is_symlink()))
        {
            collect_inodes_rec(&full, &p.rel_path, &mut map);
        }
    }
    fn collect_inodes_rec(path: &Path, label: &str, out: &mut HashMap<(u64, u64), String>) {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return;
        };
        if meta.file_type().is_symlink() {
            return;
        }
        if meta.is_file() {
            out.insert((meta.dev(), meta.ino()), label.to_owned());
        } else if meta.is_dir()
            && let Ok(rd) = fs::read_dir(path)
        {
            for entry in rd.flatten() {
                collect_inodes_rec(&entry.path(), label, out);
            }
        }
    }
    map
}

fn walk_and_copy_business_files(
    root: &Path,
    dir: &Path,
    verifier_ws: &Path,
    pinned: &[PinnedProtectedPath],
    protected_inodes: &HashMap<(u64, u64), String>,
    tampers: &mut Vec<ProtectedPathTamper>,
) -> Result<(), ControlError> {
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let path = entry.path();
        let file_name = entry.file_name();
        let name_str = file_name.to_string_lossy();
        // Never copy untrusted `.git` config/hooks into verifier or archive!
        if name_str == ".git" {
            continue;
        }

        let rel = path
            .strip_prefix(root)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        if rel.is_empty() {
            continue;
        }

        let meta = fs::symlink_metadata(&path)?;

        // Catch OverlayFS / OCI whiteout markers (`.wh.*` or 0/0 char devices)
        if name_str.starts_with(".wh.") || is_whiteout_file(&path, &meta) {
            tampers.push(ProtectedPathTamper::WhiteoutOrCharDevice { path: rel });
            continue;
        }

        // Skip anything inside or equal to a protected path (immutable baseline will be overlaid RO)
        if path_is_within_any_protected(&rel, pinned) {
            continue;
        }

        // Reject symlinks escaping workspace or aliasing any protected path
        if meta.file_type().is_symlink() {
            let link_target = fs::read_link(&path)?;
            let resolved_rel = resolve_symlink_rel(&rel, &link_target);
            match resolved_rel {
                None => {
                    tampers.push(ProtectedPathTamper::SymlinkAliasOrEscape {
                        path: rel,
                        detail: format!(
                            "symlink '{}' escapes workspace root",
                            link_target.display()
                        ),
                    });
                }
                Some(ref target_rel) if path_touches_any_protected(target_rel, pinned) => {
                    tampers.push(ProtectedPathTamper::SymlinkAliasOrEscape {
                        path: rel,
                        detail: format!(
                            "symlink '{}' aliases protected path '{target_rel}'",
                            link_target.display()
                        ),
                    });
                }
                Some(_) => {
                    // Never recreate untrusted symlinks into verifier workspace
                }
            }
            continue;
        }

        if meta.is_dir() {
            // Only recurse; do not create a dir if it conflicts with a protected file
            if !pinned.iter().any(|p| !p.is_dir && p.rel_path == rel) {
                fs::create_dir_all(verifier_ws.join(&rel))?;
                walk_and_copy_business_files(
                    root,
                    &path,
                    verifier_ws,
                    pinned,
                    protected_inodes,
                    tampers,
                )?;
            }
        } else if meta.is_file() {
            // Detect hard-link alias into any protected path (Unix dev+ino check!)
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if let Some(prot) = protected_inodes.get(&(meta.dev(), meta.ino())) {
                    tampers.push(ProtectedPathTamper::HardLinkAlias {
                        path: rel,
                        protected_path: prot.clone(),
                    });
                    continue;
                }
            }
            // Skip if this file replaces an ancestor directory of a protected path!
            if pinned
                .iter()
                .any(|p| p.rel_path.starts_with(&format!("{rel}/")))
            {
                continue;
            }
            let dest = verifier_ws.join(&rel);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            // Copy raw bytes fresh so verifier never shares inodes with untrusted candidate!
            fs::copy(&path, &dest)?;
        }
    }
    Ok(())
}

fn path_is_within_any_protected(rel: &str, pinned: &[PinnedProtectedPath]) -> bool {
    pinned
        .iter()
        .any(|p| rel == p.rel_path || (p.is_dir && rel.starts_with(&format!("{}/", p.rel_path))))
}

fn path_touches_any_protected(rel: &str, pinned: &[PinnedProtectedPath]) -> bool {
    pinned.iter().any(|p| {
        rel == p.rel_path
            || rel.starts_with(&format!("{}/", p.rel_path))
            || p.rel_path.starts_with(&format!("{rel}/"))
    })
}

fn resolve_symlink_rel(link_rel: &str, target: &Path) -> Option<String> {
    if target.is_absolute() {
        return None;
    }
    let mut stack: Vec<String> = Path::new(link_rel)
        .parent()
        .map(|p| {
            p.components()
                .filter_map(|c| match c {
                    Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    for comp in target.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => stack.push(seg.to_string_lossy().into_owned()),
            Component::ParentDir => {
                stack.pop()?;
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(stack.join("/"))
}

fn is_whiteout_file(_path: &Path, meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        if meta.file_type().is_char_device() && meta.rdev() == 0 {
            return true;
        }
    }
    let _ = meta;
    false
}

fn scan_protected_dir_anomalies(
    dir: &Path,
    candidate_root: &Path,
    tampers: &mut Vec<ProtectedPathTamper>,
) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        let rel = p
            .strip_prefix(candidate_root)
            .map(|r| r.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| name_s.into_owned());
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if entry.file_name().to_string_lossy().starts_with(".wh.") || is_whiteout_file(&p, &meta) {
            tampers.push(ProtectedPathTamper::WhiteoutOrCharDevice { path: rel });
        } else if meta.file_type().is_symlink() {
            tampers.push(ProtectedPathTamper::SymlinkAliasOrEscape {
                path: rel,
                detail: "symlink planted inside protected directory".into(),
            });
        } else if meta.is_dir() {
            scan_protected_dir_anomalies(&p, candidate_root, tampers);
        }
    }
}

fn normalize_rel_path(raw: &str) -> Result<String, ControlError> {
    let mut parts = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(seg) => parts.push(seg.to_string_lossy().into_owned()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ControlError::BadRequest(format!(
                    "protectedTestPath '{raw}' escapes workspace root"
                )));
            }
        }
    }
    if parts.is_empty() {
        return Err(ControlError::BadRequest(format!(
            "protectedTestPath '{raw}' resolved to empty workspace root"
        )));
    }
    Ok(parts.join("/"))
}

pub fn copy_clean_regular_tree(src: &Path, dst: &Path) -> Result<(), ControlError> {
    fs::create_dir_all(dst)?;
    for entry_res in fs::read_dir(src)? {
        let entry = entry_res?;
        let name = entry.file_name();
        if name == ".git" {
            continue;
        }
        let sp = entry.path();
        let dp = dst.join(&name);
        let meta = fs::symlink_metadata(&sp)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            copy_clean_regular_tree(&sp, &dp)?;
        } else if meta.is_file() {
            fs::copy(&sp, &dp)?;
        }
    }
    Ok(())
}

pub fn copy_tree_or_file(src: &Path, dst: &Path, is_dir: bool) -> Result<(), ControlError> {
    if is_dir {
        copy_clean_regular_tree(src, dst)
    } else {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(src, dst)?;
        Ok(())
    }
}

fn collect_regular_file_hashes(root: &Path) -> Result<BTreeMap<String, String>, ControlError> {
    let mut out = BTreeMap::new();
    let mut visited: HashSet<PathBuf> = HashSet::new();
    if root.is_dir() {
        collect_hashes_rec(root, root, &mut visited, &mut out)?;
    }
    Ok(out)
}

fn collect_hashes_rec(
    root: &Path,
    dir: &Path,
    visited: &mut HashSet<PathBuf>,
    out: &mut BTreeMap<String, String>,
) -> Result<(), ControlError> {
    if !visited.insert(dir.to_path_buf()) {
        return Ok(());
    }
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        if entry.file_name() == ".git" {
            continue;
        }
        let p = entry.path();
        let meta = fs::symlink_metadata(&p)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_hashes_rec(root, &p, visited, out)?;
        } else if meta.is_file() {
            let rel = p
                .strip_prefix(root)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            let digest = hex::encode(Sha256::digest(fs::read(&p)?));
            out.insert(rel, digest);
        }
    }
    Ok(())
}

pub fn compute_path_digest(path: &Path) -> Result<String, ControlError> {
    let meta = fs::symlink_metadata(path)?;
    let mut hasher = Sha256::new();
    hasher.update(b"karyon-path-digest-v1\0");
    if meta.is_file() {
        hasher.update(b"F:");
        hasher.update(fs::read(path)?);
    } else if meta.is_dir() {
        hasher.update(b"D:");
        let files = collect_regular_file_hashes(path)?;
        for (rel, h) in files {
            hasher.update(rel.as_bytes());
            hasher.update(b"=");
            hasher.update(h.as_bytes());
            hasher.update(b"\n");
        }
    }
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

#[derive(Debug, Serialize, Deserialize)]
pub struct VerifiedWorkspace {
    pub verification: CandidateVerification,
    pub diff: WorkspaceDiff,
}
