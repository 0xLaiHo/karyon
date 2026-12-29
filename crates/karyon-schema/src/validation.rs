use crate::capsule::{CapsuleSpec, ExtraMountSpec};
use crate::workload::AgentJobSpec;
use std::collections::BTreeMap;
use std::path::{Component, Path};
use thiserror::Error;

pub const CONTROLLED_PATH_PREFIX: &str = "/opt/karyon/drivers/bin:/plugins/bin";
pub const DEFAULT_BASE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// 18 high-risk hijacking environment variables forbidden across image, user, exec, and managed
/// sources after whitespace trimming and ASCII case normalization (ADR-0012).
/// `PATH` is handled separately via controlled prefixing.
pub const FORBIDDEN_ENV_NAMES: [&str; 18] = [
    "LD_PRELOAD",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "LD_ORIGIN_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "GCONV_PATH",
    "BASH_ENV",
    "ENV",
    "PYTHONPATH",
    "NODE_PATH",
    "NODE_OPTIONS",
    "PYTHONSTARTUP",
    "JAVA_TOOL_OPTIONS",
    "RUBYOPT",
    "PERL5LIB",
    "IFS",
    "PROMPT_COMMAND",
];

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SchemaError {
    #[error("image reference must not be empty")]
    EmptyImage,
    #[error("namespace must be non-empty ASCII alphanumeric/hyphen/underscore: {0}")]
    InvalidNamespace(String),
    #[error("resource limit invalid: {0}")]
    InvalidResourceLimit(String),
    #[error("forbidden environment variable '{name}' from {source_kind}")]
    ForbiddenEnvVar {
        name: String,
        source_kind: &'static str,
    },
    #[error("user environment must not override controlled PATH variable")]
    UserPathOverrideForbidden,
    #[error("environment variable name must not be empty or contain '=' or NUL: '{0}'")]
    InvalidEnvName(String),
    #[error("mount path invalid: {0}")]
    InvalidMountPath(String),
    #[error("fork rejected: writable external mount '{guest_path}' is ineligible for Fork in v0.1")]
    WritableExternalMountBlocksFork { guest_path: String },
    #[error("invalid protectedTestPaths entry '{path}': {reason}")]
    InvalidProtectedTestPath { path: String, reason: String },
    #[error("verify_command must not be empty")]
    EmptyVerifyCommand,
}

fn normalize_env_key(raw: &str) -> Result<String, SchemaError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('=') || trimmed.contains('\0') {
        return Err(SchemaError::InvalidEnvName(raw.to_owned()));
    }
    Ok(trimmed.to_owned())
}

fn check_not_forbidden(key: &str, source_kind: &'static str) -> Result<(), SchemaError> {
    let upper = key.trim().to_ascii_uppercase();
    if FORBIDDEN_ENV_NAMES.contains(&upper.as_str()) {
        return Err(SchemaError::ForbiddenEnvVar {
            name: upper,
            source_kind,
        });
    }
    Ok(())
}

pub fn validate_namespace(ns: &str) -> Result<(), SchemaError> {
    if ns.is_empty()
        || ns.len() > 64
        || !ns
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(SchemaError::InvalidNamespace(ns.to_owned()));
    }
    Ok(())
}

pub fn validate_mount_spec(mount: &ExtraMountSpec) -> Result<(), SchemaError> {
    if let Some(ref vname) = mount.volume_name {
        if vname.trim().is_empty()
            || vname.len() > 64
            || !vname
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(SchemaError::InvalidMountPath(format!(
                "invalid volume_name: '{vname}'"
            )));
        }
    } else if mount.host_path.trim().is_empty() || mount.host_path.contains('\0') {
        return Err(SchemaError::InvalidMountPath(format!(
            "empty or NUL host_path: '{}'",
            mount.host_path
        )));
    }
    if mount.host_path.contains('\0') {
        return Err(SchemaError::InvalidMountPath(format!(
            "NUL in host_path: '{}'",
            mount.host_path
        )));
    }
    if !mount.guest_path.starts_with('/') || mount.guest_path.contains('\0') {
        return Err(SchemaError::InvalidMountPath(format!(
            "guest_path must be absolute: '{}'",
            mount.guest_path
        )));
    }
    for comp in Path::new(&mount.guest_path).components() {
        if matches!(comp, Component::ParentDir) {
            return Err(SchemaError::InvalidMountPath(format!(
                "guest_path contains parent traversal: '{}'",
                mount.guest_path
            )));
        }
    }
    Ok(())
}

/// Validates CapsuleSpec static schema invariants.
pub fn validate_capsule_spec(spec: &CapsuleSpec) -> Result<(), SchemaError> {
    validate_namespace(&spec.namespace.0)?;
    if spec.image.trim().is_empty() {
        return Err(SchemaError::EmptyImage);
    }
    if spec.resources.memory_mb == 0 {
        return Err(SchemaError::InvalidResourceLimit("memory_mb must be > 0".into()));
    }
    if spec.resources.max_pids == 0 {
        return Err(SchemaError::InvalidResourceLimit("max_pids must be > 0".into()));
    }
    if spec.resources.disk_quota_mb == 0 {
        return Err(SchemaError::InvalidResourceLimit(
            "disk_quota_mb (MiB) must be > 0".into(),
        ));
    }
    if let Some(agent_code) = &spec.agent_code {
        validate_mount_spec(agent_code)?;
        if !agent_code.read_only {
            return Err(SchemaError::InvalidMountPath(
                "agent_code mount must be read_only".into(),
            ));
        }
    }
    for mount in &spec.mounts {
        validate_mount_spec(mount)?;
    }
    resolve_effective_env(&BTreeMap::new(), &spec.env, &BTreeMap::new())?;
    Ok(())
}

/// Validates whether a Capsule's external mounts permit Fork in v0.1 (ADR-0006, ADR-0012).
/// Every writable external mount MUST reject Fork unconditionally, even if `forkable_hint` is set.
pub fn validate_fork_mounts(spec: &CapsuleSpec) -> Result<(), SchemaError> {
    for mount in &spec.mounts {
        validate_mount_spec(mount)?;
        if !mount.read_only {
            return Err(SchemaError::WritableExternalMountBlocksFork {
                guest_path: mount.guest_path.clone(),
            });
        }
    }
    if let Some(agent_code) = &spec.agent_code {
        validate_mount_spec(agent_code)?;
        if !agent_code.read_only {
            return Err(SchemaError::WritableExternalMountBlocksFork {
                guest_path: agent_code.guest_path.clone(),
            });
        }
    }
    Ok(())
}

/// Merges OCI image env, user env, and Karyon-managed env under ADR-0012 rules:
/// - Rejects all 18 `FORBIDDEN_ENV_NAMES` (trimmed, case-insensitive) from ANY source.
/// - Rejects user-supplied `PATH` override.
/// - Prepends `/opt/karyon/drivers/bin:/plugins/bin` ahead of image `PATH`.
pub fn resolve_effective_env(
    image_env: &BTreeMap<String, String>,
    user_env: &BTreeMap<String, String>,
    managed_env: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, SchemaError> {
    let mut out = BTreeMap::new();
    let mut image_path: Option<String> = None;

    for (raw_k, v) in image_env {
        let k = normalize_env_key(raw_k)?;
        check_not_forbidden(&k, "image")?;
        if k.eq_ignore_ascii_case("PATH") {
            image_path = Some(v.clone());
        } else {
            out.insert(k, v.clone());
        }
    }

    for (raw_k, v) in user_env {
        let k = normalize_env_key(raw_k)?;
        check_not_forbidden(&k, "user")?;
        if k.eq_ignore_ascii_case("PATH") {
            return Err(SchemaError::UserPathOverrideForbidden);
        }
        out.insert(k, v.clone());
    }

    for (raw_k, v) in managed_env {
        let k = normalize_env_key(raw_k)?;
        check_not_forbidden(&k, "managed")?;
        if k.eq_ignore_ascii_case("PATH") {
            return Err(SchemaError::ForbiddenEnvVar {
                name: "PATH".to_owned(),
                source_kind: "managed",
            });
        }
        out.insert(k, v.clone());
    }

    let base_path = image_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_BASE_PATH);
    out.insert(
        "PATH".to_owned(),
        format!("{CONTROLLED_PATH_PREFIX}:{base_path}"),
    );

    Ok(out)
}

/// Validates workspace-relative `protectedTestPaths` entries (ADR-0007).
pub fn validate_protected_test_paths(paths: &[String]) -> Result<Vec<String>, SchemaError> {
    let mut normalized = Vec::with_capacity(paths.len());
    for raw in paths {
        if raw.is_empty() || raw.contains('\0') {
            return Err(SchemaError::InvalidProtectedTestPath {
                path: raw.clone(),
                reason: "path must be non-empty and free of NUL".into(),
            });
        }
        if raw.starts_with('/') || raw.starts_with('\\') {
            return Err(SchemaError::InvalidProtectedTestPath {
                path: raw.clone(),
                reason: "path must be relative to /workspace".into(),
            });
        }
        let mut segments = Vec::new();
        for comp in Path::new(raw).components() {
            match comp {
                Component::Normal(seg) => {
                    let s = seg.to_string_lossy();
                    if s.is_empty() {
                        return Err(SchemaError::InvalidProtectedTestPath {
                            path: raw.clone(),
                            reason: "empty path segment".into(),
                        });
                    }
                    segments.push(s.into_owned());
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(SchemaError::InvalidProtectedTestPath {
                        path: raw.clone(),
                        reason: "path must not escape /workspace".into(),
                    });
                }
            }
        }
        if segments.is_empty() {
            return Err(SchemaError::InvalidProtectedTestPath {
                path: raw.clone(),
                reason: "path resolves to workspace root".into(),
            });
        }
        normalized.push(segments.join("/"));
    }
    Ok(normalized)
}

pub fn validate_agent_job_spec(spec: &AgentJobSpec) -> Result<(), SchemaError> {
    if spec.verify_command.is_empty() || spec.verify_command[0].trim().is_empty() {
        return Err(SchemaError::EmptyVerifyCommand);
    }
    validate_protected_test_paths(&spec.protected_test_paths)?;
    Ok(())
}
