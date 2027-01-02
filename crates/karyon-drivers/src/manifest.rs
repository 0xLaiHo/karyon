use crate::acp_jsonl::{AcpJsonlDriver, extract_session_id_from_line, parse_acp_jsonl_line};
use crate::installer::{DriverInstaller, InstalledDriver};
use crate::session_driver::{
    BranchContext, DriverBootstrapCtx, DriverCommand, DriverSession, ExecSessionlessDriver,
    QuiesceFaultMode, SessionStateFile, TurnEntry, TurnOutput, compute_workspace_cut_token,
    write_atomic_synced, write_atomic_under_root,
};
use crate::stall::StallDetector;
use crate::{AgentDriver, DriverError};
use async_trait::async_trait;
use karyon_schema::{DriverCheckpoint, KaryonAgentEvent};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::Mutex;

pub const DEFAULT_SYSTEM_DRIVERS_DIR: &str = "/etc/karyon/drivers.d";
pub const DEFAULT_BROKER_BASE_URL: &str = "http://198.18.0.1";
pub const DEFAULT_CAPSULE_TOKEN_PATH: &str = "/run/karyon/capsule.token";

pub fn valid_broker_env_name(name: &str) -> bool {
    !name.is_empty()
        && name == name.trim()
        && !name.contains(['=', '\0'])
        && !name.eq_ignore_ascii_case("PATH")
        && !karyon_schema::FORBIDDEN_ENV_NAMES
            .iter()
            .any(|blocked| name.eq_ignore_ascii_case(blocked))
}

pub fn valid_capsule_token(token: &str) -> bool {
    token.starts_with("kry_cap_") && !token.contains(|c: char| c == '\0' || c.is_whitespace())
}

/// A command expressed in the filesystem and environment visible to the driver.
pub struct TurnLaunchSpec {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub home_dir: PathBuf,
    pub env: BTreeMap<String, String>,
}

pub struct SpawnedTurnProcess {
    pub child: tokio::process::Child,
    /// Reclaim any guest processes whose lifetimes are independent of the launcher.
    pub on_terminate: Option<Box<dyn FnOnce() + Send>>,
}

impl SpawnedTurnProcess {
    async fn terminate(&mut self) {
        if let Some(cleanup) = self.on_terminate.take() {
            let _ = tokio::task::spawn_blocking(cleanup).await;
        }
        let _ = self.child.start_kill();
        let _ = self.child.wait().await;
    }
}

pub fn spawn_host_turn_process(spec: TurnLaunchSpec) -> Result<SpawnedTurnProcess, DriverError> {
    let child = tokio::process::Command::new(&spec.program)
        .args(spec.args)
        .current_dir(spec.cwd)
        .envs(spec.env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| DriverError::TurnFailed(format!("failed spawning '{}': {e}", spec.program)))?;
    Ok(SpawnedTurnProcess {
        child,
        on_terminate: None,
    })
}

pub struct SubprocessTurnOptions<'a> {
    pub model: Option<&'a str>,
    pub agent_args: &'a [String],
    pub override_args: Option<&'a [String]>,
    pub extra_env: &'a BTreeMap<String, String>,
    pub guest_home_dir: Option<&'a Path>,
    pub guest_cwd: Option<&'a Path>,
    pub timeout: Option<Duration>,
}

impl Default for SubprocessTurnOptions<'_> {
    fn default() -> Self {
        static EMPTY_ENV: BTreeMap<String, String> = BTreeMap::new();
        Self {
            model: None,
            agent_args: &[],
            override_args: None,
            extra_env: &EMPTY_ENV,
            guest_home_dir: None,
            guest_cwd: None,
            timeout: None,
        }
    }
}

const EMBEDDED_MANIFESTS: &[(&str, &str)] = &[
    ("claude-code", include_str!("../manifests/claude-code.toml")),
    ("codex", include_str!("../manifests/codex.toml")),
    ("opencode", include_str!("../manifests/opencode.toml")),
    ("pi", include_str!("../manifests/pi.toml")),
    ("exec", include_str!("../manifests/exec.toml")),
    ("acp-jsonl", include_str!("../manifests/acp-jsonl.toml")),
];

fn default_driver_version() -> String {
    "0.1.0".to_owned()
}
fn default_binary_version() -> String {
    "unpinned".to_owned()
}
fn default_session_format_version() -> String {
    "none".to_owned()
}
fn default_output_protocol() -> String {
    "plain".to_owned()
}

/// Graded session `Fork` isolation strategy declared per agent harness manifest (Ticket 06).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ForkStrategy {
    /// Harness natively forks upstream/local sessions (e.g. `claude --resume <parent> --fork-session`),
    /// emitting a fresh child `session_id` on its first post-`Fork` turn.
    NativeFork,
    /// Clones local session state/DB files under a brand-new child `session_id` inside the
    /// branch's private `HOME/.karyon-state/`.
    LocalRekey,
    /// For cloud-stateful CLIs lacking native fork: exports structured pre-`Fork` transcript into
    /// `.karyon-state/fork-seed.md` and launches a brand-new unlinked session so parent & child
    /// NEVER collide on remote cloud session state.
    TranscriptHandoff,
    /// Sessionless / fork-unsupported harness.
    Unsupported,
}

/// Result of executing a real OS subprocess turn via `DeclarativeDriver::run_subprocess_turn`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SubprocessTurnResult {
    pub turn_seq: u64,
    pub session_id: String,
    pub workspace_digest: String,
    pub response: String,
    pub events: Vec<KaryonAgentEvent>,
    pub exit_code: i32,
    pub stalled: bool,
    pub stall_reason: Option<String>,
    pub used_fork_strategy: ForkStrategy,
    pub invoked_args: Vec<String>,
    pub handoff_file_used: Option<PathBuf>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BrokerEnvMapping {
    #[serde(default)]
    pub base_url_env: BTreeMap<String, String>,
    #[serde(default)]
    pub token_env: Vec<String>,
    #[serde(default)]
    pub token_file_env: Option<String>,
}

/// Declarative `.toml` agent harness driver manifest (ADR-0005, Ticket 06).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriverManifest {
    pub name: String,
    pub binary: String,
    #[serde(default = "default_driver_version")]
    pub driver_version: String,
    #[serde(default = "default_binary_version")]
    pub binary_version: String,
    #[serde(default = "default_session_format_version")]
    pub session_format_version: String,
    /// Declares whether this driver can establish a durable saved session cut across `Fork`.
    /// Defaults to `false` so custom/unsupported manifests fail explicitly instead of silently
    /// claiming session fork support (ADR-0005).
    #[serde(default)]
    pub supports_session_fork: bool,
    #[serde(default)]
    pub sessionless: bool,
    /// Explicit graded `Fork` isolation strategy (`native_fork`, `local_rekey`, `transcript_handoff`, `unsupported`).
    #[serde(default)]
    pub fork_strategy: Option<ForkStrategy>,
    #[serde(default)]
    pub turn_args: Vec<String>,
    #[serde(default)]
    pub resume_args: Vec<String>,
    /// CLI flags appended on a forked child's FIRST turn under `ForkStrategy::NativeFork`
    /// (supports `{{parent_session_id}}` and `{{capsule_id}}`).
    #[serde(default)]
    pub native_fork_args: Vec<String>,
    /// Relative path under `HOME` where `ForkStrategy::TranscriptHandoff` writes pre-`Fork` context.
    #[serde(default)]
    pub handoff_file: Option<String>,
    #[serde(default)]
    pub model_args: Vec<String>,
    #[serde(default = "default_output_protocol")]
    pub output_protocol: String,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub broker_env: BrokerEnvMapping,
    #[serde(default)]
    pub config_files: BTreeMap<String, String>,
    #[serde(default)]
    pub expected_sha256: Option<String>,
}

impl DriverManifest {
    pub fn from_toml_str(raw: &str) -> Result<Self, DriverError> {
        let m: Self = toml::from_str(raw)
            .map_err(|e| DriverError::InvalidManifest(format!("parse driver toml: {e}")))?;
        if m.name.trim().is_empty() || m.binary.trim().is_empty() {
            return Err(DriverError::InvalidManifest(
                "driver manifest requires non-empty `name` and `binary`".into(),
            ));
        }
        let mapping = &m.broker_env;
        if !mapping
            .base_url_env
            .keys()
            .chain(&mapping.token_env)
            .chain(&mapping.token_file_env)
            .all(|name| valid_broker_env_name(name))
        {
            return Err(DriverError::InvalidManifest(
                "invalid broker environment variable name".into(),
            ));
        }
        if mapping
            .base_url_env
            .values()
            .any(|v| v.contains(['\r', '\n', '\0']))
        {
            return Err(DriverError::InvalidManifest(
                "invalid broker URL template".into(),
            ));
        }
        Ok(m)
    }

    pub fn render_broker_env(
        &self,
        broker_base_url: &str,
        capsule_token: &str,
    ) -> Result<BTreeMap<String, String>, DriverError> {
        let url = broker_base_url.trim();
        if !(url.starts_with("http://") || url.starts_with("https://"))
            || broker_base_url.contains(['\r', '\n', '\0'])
        {
            return Err(DriverError::InvalidManifest(
                "invalid broker base URL".into(),
            ));
        }
        if !valid_capsule_token(capsule_token) {
            return Err(DriverError::InvalidManifest("invalid capsule token".into()));
        }
        let mut env: BTreeMap<_, _> = self
            .broker_env
            .base_url_env
            .iter()
            .map(|(k, v)| (k.clone(), v.replace("{{broker_base_url}}", url)))
            .collect();
        for key in &self.broker_env.token_env {
            env.insert(key.clone(), capsule_token.to_owned());
        }
        if let Some(key) = &self.broker_env.token_file_env {
            env.insert(key.clone(), DEFAULT_CAPSULE_TOKEN_PATH.to_owned());
        }
        Ok(env)
    }

    pub fn effective_fork_strategy(&self) -> ForkStrategy {
        if let Some(explicit) = self.fork_strategy {
            return explicit;
        }
        if self.sessionless || !self.supports_session_fork {
            ForkStrategy::Unsupported
        } else if !self.native_fork_args.is_empty() {
            ForkStrategy::NativeFork
        } else {
            ForkStrategy::LocalRekey
        }
    }

    pub fn effective_handoff_rel_path(&self) -> &str {
        self.handoff_file
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(".karyon-state/fork-seed.md")
    }
}

/// Manages embedded built-in `.toml` driver manifests (`claude-code`, `codex`, `opencode`,
/// `pi`, `exec`, `acp-jsonl`), system `/etc/karyon/drivers.d/*.toml` BYO manifests, custom trusted host
/// override directories, dynamic TOML registration, offline binary installation, and `AgentDriver`
/// instantiation (ADR-0005, Ticket 06).
pub struct DriverManager {
    installer: DriverInstaller,
    custom_manifest_dir: Option<PathBuf>,
    manifests: BTreeMap<String, DriverManifest>,
}

impl DriverManager {
    pub fn new(
        drivers_root: PathBuf,
        custom_manifest_dir: Option<PathBuf>,
    ) -> Result<Self, DriverError> {
        Self::new_with_extra_dirs(drivers_root, custom_manifest_dir, false)
    }

    /// Loads embedded manifests, then optional system `/etc/karyon/drivers.d/*.toml`, then
    /// `custom_manifest_dir/*.toml` (highest precedence).
    pub fn new_with_system_dir(
        drivers_root: PathBuf,
        custom_manifest_dir: Option<PathBuf>,
    ) -> Result<Self, DriverError> {
        Self::new_with_extra_dirs(drivers_root, custom_manifest_dir, true)
    }

    fn new_with_extra_dirs(
        drivers_root: PathBuf,
        custom_manifest_dir: Option<PathBuf>,
        include_system_dir: bool,
    ) -> Result<Self, DriverError> {
        let installer = DriverInstaller::new(drivers_root)?;
        let mut manifests = BTreeMap::new();

        for (expected_name, raw) in EMBEDDED_MANIFESTS {
            let parsed = DriverManifest::from_toml_str(raw)?;
            if parsed.name != *expected_name {
                return Err(DriverError::InvalidManifest(format!(
                    "embedded manifest name mismatch: expected '{expected_name}', got '{}'",
                    parsed.name
                )));
            }
            manifests.insert(parsed.name.clone(), parsed);
        }

        if include_system_dir {
            let sys_dir = Path::new(DEFAULT_SYSTEM_DRIVERS_DIR);
            if sys_dir.is_dir() {
                load_toml_dir_into(sys_dir, &mut manifests)?;
            }
        }

        if let Some(dir) = &custom_manifest_dir
            && dir.is_dir()
        {
            load_toml_dir_into(dir, &mut manifests)?;
        }

        Ok(Self {
            installer,
            custom_manifest_dir,
            manifests,
        })
    }

    pub fn installer(&self) -> &DriverInstaller {
        &self.installer
    }

    pub fn resolve_driver(&self, name: &str) -> Result<&DriverManifest, DriverError> {
        self.manifests
            .get(name)
            .ok_or_else(|| DriverError::DriverNotFound(name.to_owned()))
    }

    pub fn list_drivers(&self) -> Vec<&DriverManifest> {
        self.manifests.values().collect()
    }

    pub fn register_manifest_toml(
        &mut self,
        raw_toml: &str,
    ) -> Result<DriverManifest, DriverError> {
        let manifest = DriverManifest::from_toml_str(raw_toml)?;
        if let Some(dir) = &self.custom_manifest_dir {
            fs::create_dir_all(dir)?;
            let dest = dir.join(format!("{}.toml", manifest.name));
            write_atomic_synced(&dest, raw_toml.as_bytes())?;
        }
        self.manifests
            .insert(manifest.name.clone(), manifest.clone());
        Ok(manifest)
    }

    pub fn install_driver(
        &self,
        name: &str,
        from_file: &Path,
        expected_sha256: Option<&str>,
    ) -> Result<InstalledDriver, DriverError> {
        let manifest = self.resolve_driver(name)?;
        let eff_sha = expected_sha256.or(manifest.expected_sha256.as_deref());
        self.installer.install_from_file(name, from_file, eff_sha)
    }

    pub fn resolved_binary_for(&self, manifest: &DriverManifest) -> String {
        if let Some(installed) = self.installer.installed_binary_path(&manifest.name) {
            installed.to_string_lossy().into_owned()
        } else {
            manifest.binary.clone()
        }
    }

    pub fn instantiate_driver(
        &self,
        name: &str,
        ctx: DriverBootstrapCtx,
    ) -> Result<Box<dyn AgentDriver>, DriverError> {
        let manifest = self.resolve_driver(name)?.clone();
        let bin = self.resolved_binary_for(&manifest);
        if manifest.name == "exec" && manifest.sessionless {
            return Ok(Box::new(ExecSessionlessDriver::new(ctx.workspace_dir)));
        }
        if manifest.name == "acp-jsonl" {
            return Ok(Box::new(AcpJsonlDriver::new(ctx, bin)?));
        }
        Ok(Box::new(DeclarativeDriver::new(manifest, bin, ctx)?))
    }

    /// Instantiates a `DeclarativeDriver` directly (for real subprocess streaming execution across
    /// all built-in + BYO TOML manifests, including `exec` and `acp-jsonl`).
    pub fn instantiate_declarative(
        &self,
        name: &str,
        ctx: DriverBootstrapCtx,
    ) -> Result<DeclarativeDriver, DriverError> {
        let manifest = self.resolve_driver(name)?.clone();
        let bin = self.resolved_binary_for(&manifest);
        DeclarativeDriver::new(manifest, bin, ctx)
    }
}

fn load_toml_dir_into(
    dir: &Path,
    manifests: &mut BTreeMap<String, DriverManifest>,
) -> Result<(), DriverError> {
    let mut entries = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("toml") {
            let raw = fs::read_to_string(&path)?;
            let parsed = DriverManifest::from_toml_str(&raw)?;
            manifests.insert(parsed.name.clone(), parsed);
        }
    }
    Ok(())
}

/// Generic declarative `AgentDriver` driven by a `.toml` `DriverManifest` (ADR-0005, Ticket 06).
///
/// - Executes real OS subprocesses with live stdout/stderr streaming through `parse_output_line`
///   and `StallDetector` circuit-breaking.
/// - Implements graded `ForkStrategy` (`native_fork`, `local_rekey`, `transcript_handoff`,
///   `unsupported`) so parent and child Capsules never collide on local or cloud sessions.
pub struct DeclarativeDriver {
    manifest: DriverManifest,
    resolved_binary: String,
    ctx: DriverBootstrapCtx,
    state: Arc<Mutex<DeclarativeInner>>,
}

struct DeclarativeInner {
    session_id: String,
    parent_session_id: Option<String>,
    pending_native_fork_parent_id: Option<String>,
    pending_handoff_path: Option<PathBuf>,
    has_executed_session_turn: bool,
    turn_seq: u64,
    turns: Vec<TurnEntry>,
    last_valid_checkpoint: Option<DriverCheckpoint>,
    fault_mode: QuiesceFaultMode,
}

impl DeclarativeDriver {
    pub fn new(
        manifest: DriverManifest,
        resolved_binary: String,
        ctx: DriverBootstrapCtx,
    ) -> Result<Self, DriverError> {
        fs::create_dir_all(&ctx.home_dir)?;
        fs::create_dir_all(&ctx.workspace_dir)?;

        let checkpoint_rel = format!(".karyon-state/{}-session.json", manifest.name);
        let checkpoint = if manifest.supports_session_fork {
            match read_home_file(&ctx.home_dir, Path::new(&checkpoint_rel)) {
                Ok(bytes) => Some(serde_json::from_slice::<SessionStateFile>(&bytes)?),
                Err(DriverError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(e),
            }
        } else {
            None
        };
        let (
            session_id,
            parent_session_id,
            pending_native_fork_parent_id,
            pending_handoff_path,
            has_executed_session_turn,
            turn_seq,
            turns,
            last_valid_checkpoint,
        ) = if let Some(loaded) = checkpoint {
            if loaded.format_version != manifest.session_format_version {
                return Err(DriverError::InvalidCheckpoint(format!(
                    "driver '{}' session format mismatch: file '{}' vs manifest '{}'",
                    manifest.name, loaded.format_version, manifest.session_format_version
                )));
            }
            let strategy = manifest.effective_fork_strategy();
            let (sid, psid, p_native, p_handoff, has_exec) =
                if loaded.owner_capsule_id == ctx.capsule_id.0 {
                    (
                        loaded.session_id,
                        loaded.parent_session_id,
                        None,
                        None,
                        loaded.turn_seq > 0,
                    )
                } else if loaded.turn_seq == 0 {
                    // A baseline checkpoint has a workspace cut but no harness session to fork.
                    (
                        format!("sess_{}_{}", manifest.name, ctx.capsule_id.0),
                        None,
                        None,
                        None,
                        false,
                    )
                } else {
                    match strategy {
                        ForkStrategy::NativeFork => (
                            format!("sess_{}_{}", manifest.name, ctx.capsule_id.0),
                            Some(loaded.session_id.clone()),
                            Some(loaded.session_id),
                            None,
                            false,
                        ),
                        ForkStrategy::TranscriptHandoff => {
                            let rel = manifest.effective_handoff_rel_path();
                            let handoff_full = ctx.home_dir.join(rel);
                            let md = render_transcript_handoff_md(&manifest.name, &loaded);
                            write_atomic_under_root(&ctx.home_dir, rel, md.as_bytes())?;
                            (
                                format!("handoff_{}_{}", manifest.name, ctx.capsule_id.0),
                                Some(loaded.session_id),
                                None,
                                Some(handoff_full),
                                false,
                            )
                        }
                        ForkStrategy::LocalRekey | ForkStrategy::Unsupported => (
                            format!("sess_{}_{}", manifest.name, ctx.capsule_id.0),
                            Some(loaded.session_id),
                            None,
                            None,
                            loaded.turn_seq > 0,
                        ),
                    }
                };
            let ckpt = DriverCheckpoint {
                driver_name: manifest.name.clone(),
                driver_version: manifest.driver_version.clone(),
                binary_version: manifest.binary_version.clone(),
                session_format_version: manifest.session_format_version.clone(),
                session_id: Some(sid.clone()),
                turn_seq: loaded.turn_seq,
                workspace_digest: loaded.workspace_digest,
                checkpoint_path: Some(format!(".karyon-state/{}-session.json", manifest.name)),
                sessionless: false,
                saved_at_ms: now_ms(),
            };
            (
                sid,
                psid,
                p_native,
                p_handoff,
                has_exec,
                loaded.turn_seq,
                loaded.turns,
                Some(ckpt),
            )
        } else {
            (
                format!("sess_{}_{}", manifest.name, ctx.capsule_id.0),
                None,
                None,
                None,
                false,
                0,
                Vec::new(),
                None,
            )
        };

        Ok(Self {
            manifest,
            resolved_binary,
            ctx,
            state: Arc::new(Mutex::new(DeclarativeInner {
                session_id,
                parent_session_id,
                pending_native_fork_parent_id,
                pending_handoff_path,
                has_executed_session_turn,
                turn_seq,
                turns,
                last_valid_checkpoint,
                fault_mode: QuiesceFaultMode::Normal,
            })),
        })
    }

    pub fn manifest(&self) -> &DriverManifest {
        &self.manifest
    }

    pub fn fork_strategy(&self) -> ForkStrategy {
        self.manifest.effective_fork_strategy()
    }

    pub async fn current_session_id(&self) -> String {
        self.state.lock().await.session_id.clone()
    }

    pub async fn set_fault_mode(&self, mode: QuiesceFaultMode) {
        self.state.lock().await.fault_mode = mode;
    }

    /// Writes manifest `config_files` into `ctx.home_dir` (idempotent).
    pub fn materialize_config_files(&self) -> Result<(), DriverError> {
        self.materialize_config_files_for_model(None)
    }

    /// Register the turn's model in the rendered manifest before writing to the guest home.
    pub fn materialize_config_files_for_model(
        &self,
        model: Option<&str>,
    ) -> Result<(), DriverError> {
        for (rel, mut content) in self.config_files(&self.ctx) {
            if !rel
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
            {
                return Err(DriverError::InvalidManifest(format!(
                    "expected a relative config file path, got '{}'",
                    rel.display()
                )));
            }
            register_config_model(self.name(), &rel, &mut content, model)?;
            write_atomic_under_root(
                &self.ctx.home_dir,
                &rel.to_string_lossy(),
                content.as_bytes(),
            )?;
            #[cfg(target_os = "linux")]
            align_config_ownership(&self.ctx.home_dir, &rel)?;
        }
        Ok(())
    }

    /// Executes a **real OS subprocess turn** for this driver manifest, streaming stdout/stderr
    /// line-by-line through `parse_output_line`, capturing newly forked `session_id`s, applying
    /// `StallDetector` circuit-breaking (immediately killing stalled child subprocesses and
    /// emitting `StallDetected`), and honoring `cancel_rx` for clean cancellation (Ticket 06).
    pub async fn run_subprocess_turn<F>(
        &self,
        prompt: &str,
        model: Option<&str>,
        extra_env: &BTreeMap<String, String>,
        stall_detector: Option<&mut StallDetector>,
        cancel_rx: Option<tokio::sync::oneshot::Receiver<()>>,
        on_event: F,
    ) -> Result<SubprocessTurnResult, DriverError>
    where
        F: FnMut(KaryonAgentEvent),
    {
        self.run_subprocess_turn_with_launcher(
            prompt,
            SubprocessTurnOptions {
                model,
                extra_env,
                ..Default::default()
            },
            spawn_host_turn_process,
            stall_detector,
            cancel_rx,
            on_event,
        )
        .await
    }

    pub async fn run_subprocess_turn_with_launcher<L, F>(
        &self,
        prompt: &str,
        opts: SubprocessTurnOptions<'_>,
        launcher: L,
        stall_detector: Option<&mut StallDetector>,
        cancel_rx: Option<tokio::sync::oneshot::Receiver<()>>,
        on_event: F,
    ) -> Result<SubprocessTurnResult, DriverError>
    where
        L: FnOnce(TurnLaunchSpec) -> Result<SpawnedTurnProcess, DriverError>,
        F: FnMut(KaryonAgentEvent),
    {
        self.run_subprocess_turn_with_async_launcher(
            prompt,
            opts,
            |spec| std::future::ready(launcher(spec)),
            stall_detector,
            cancel_rx,
            on_event,
        )
        .await
    }

    pub async fn run_subprocess_turn_with_async_launcher<L, Fut, F>(
        &self,
        prompt: &str,
        opts: SubprocessTurnOptions<'_>,
        launcher: L,
        mut stall_detector: Option<&mut StallDetector>,
        cancel_rx: Option<tokio::sync::oneshot::Receiver<()>>,
        mut on_event: F,
    ) -> Result<SubprocessTurnResult, DriverError>
    where
        L: FnOnce(TurnLaunchSpec) -> Fut,
        Fut: std::future::Future<Output = Result<SpawnedTurnProcess, DriverError>>,
        F: FnMut(KaryonAgentEvent),
    {
        self.materialize_config_files_for_model(opts.model)?;

        let strategy = self.manifest.effective_fork_strategy();
        let (next_seq, cmd, active_session_id, parent_session_id, handoff_used) = {
            let inner = self.state.lock().await;
            let next_seq = inner.turn_seq + 1;
            let mut effective_prompt = prompt.to_owned();
            let mut handoff_used = None;

            if let Some(hp) = &inner.pending_handoff_path {
                let rel = hp
                    .strip_prefix(&self.ctx.home_dir)
                    .map_err(|e| DriverError::InvalidCheckpoint(e.to_string()))?;
                let seed = String::from_utf8(read_home_file(&self.ctx.home_dir, rel)?)
                    .map_err(|e| DriverError::InvalidCheckpoint(e.to_string()))?;
                let visible_path = match opts.guest_home_dir {
                    Some(home) => home.join(rel),
                    None => hp.clone(),
                };
                effective_prompt = format!(
                    "Follow this pre-fork context handoff (also saved at {}):\n\n{}\n\nNew branch task: {}",
                    visible_path.display(),
                    seed,
                    prompt
                );
                handoff_used = Some(visible_path);
            }

            let mut cmd = self.build_effective_turn_command(
                &effective_prompt,
                opts.model,
                &inner,
                handoff_used.as_deref(),
            );
            if let Some(args) = opts.override_args {
                cmd.args = args.to_vec();
            } else if !opts.agent_args.is_empty() {
                let mut args = opts.agent_args.to_vec();
                if self.manifest.name == "exec" {
                    args.push(effective_prompt);
                } else {
                    args.append(&mut cmd.args);
                }
                cmd.args = args;
            }
            (
                next_seq,
                cmd,
                inner.session_id.clone(),
                inner.parent_session_id.clone(),
                handoff_used,
            )
        };

        let start_ev = KaryonAgentEvent::TurnStarted {
            turn_seq: next_seq,
            prompt: prompt.to_owned(),
        };
        on_event(start_ev.clone());
        let mut all_events = vec![start_ev];

        let home_dir = opts.guest_home_dir.unwrap_or(&self.ctx.home_dir);
        let mut env = BTreeMap::from([
            ("HOME".into(), home_dir.to_string_lossy().into_owned()),
            ("KARYON_CAPSULE_ID".into(), self.ctx.capsule_id.0.clone()),
            ("KARYON_SESSION_ID".into(), active_session_id),
            ("KARYON_FORK_STRATEGY".into(), format!("{strategy:?}")),
        ]);
        env.extend(cmd.env);
        env.extend(opts.extra_env.clone());
        if opts.guest_home_dir.is_some() {
            env.insert("HOME".into(), home_dir.to_string_lossy().into_owned());
        }
        if let Some(psid) = parent_session_id {
            env.insert("KARYON_PARENT_SESSION_ID".into(), psid);
        }
        if let Some(hp) = &handoff_used {
            env.insert(
                "KARYON_FORK_HANDOFF_FILE".into(),
                hp.to_string_lossy().into_owned(),
            );
        }
        let spec = TurnLaunchSpec {
            program: if opts.guest_home_dir.is_some() {
                self.manifest.binary.clone()
            } else {
                cmd.program
            },
            args: cmd.args.clone(),
            cwd: opts.guest_cwd.unwrap_or(&cmd.cwd).to_path_buf(),
            home_dir: home_dir.to_path_buf(),
            env,
        };
        let mut process = launcher(spec).await?;
        let stdout = process.child.stdout.take();
        let stderr = process.child.stderr.take();
        let (line_tx, mut line_rx) = tokio::sync::mpsc::unbounded_channel::<String>();

        let mut reader_tasks = Vec::new();
        if let Some(out) = stdout {
            let tx = line_tx.clone();
            reader_tasks.push(tokio::spawn(async move {
                let mut lines = BufReader::new(out).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            }));
        }
        if let Some(err) = stderr {
            let tx = line_tx.clone();
            reader_tasks.push(tokio::spawn(async move {
                let mut lines = BufReader::new(err).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            }));
        }
        drop(line_tx);

        let mut captured_session_id: Option<String> = None;
        let mut collected_text = Vec::new();
        let mut last_output_was_assistant = false;
        let mut stalled = false;
        let mut stall_reason: Option<String> = None;

        let cancelled = async move {
            if let Some(rx) = cancel_rx
                && rx.await.is_ok()
            {
                return;
            }
            std::future::pending::<()>().await;
        };
        let timed_out = async {
            match opts.timeout {
                Some(dur) => {
                    tokio::time::sleep(dur).await;
                    dur
                }
                None => std::future::pending().await,
            }
        };
        tokio::pin!(cancelled, timed_out);
        let mut streams_closed = false;
        let status = loop {
            tokio::select! {
                biased;
                _ = &mut cancelled => {
                    process.terminate().await;
                    break Err(DriverError::TurnFailed("turn cancelled".into()));
                }
                dur = &mut timed_out => {
                    process.terminate().await;
                    break Err(DriverError::TurnFailed(format!("turn timed out after {}ms", dur.as_millis())));
                }
                // A process can close both output streams and keep running.
                status = process.child.wait(), if streams_closed => break status.map_err(DriverError::Io),
                maybe_line = line_rx.recv(), if !streams_closed => {
                    let Some(line) = maybe_line else {
                        streams_closed = true;
                        continue;
                    };
                    if let Some(sid) = extract_session_id_from_line(&line) {
                        captured_session_id = Some(sid);
                    }
                    let parsed = self.parse_output_line(&line);
                    for ev in parsed {
                        if let KaryonAgentEvent::OutputText { ref text } = ev {
                            if self.manifest.name == "claude-code"
                                && self.manifest.output_protocol == "stream-json"
                            {
                                // Claude's success summary can echo its last assistant message.
                                let value = serde_json::from_str::<serde_json::Value>(&line)
                                    .unwrap_or_default();
                                let echo = last_output_was_assistant
                                    && value["type"] == "result"
                                    && value["subtype"] == "success"
                                    && collected_text.last() == Some(text);
                                last_output_was_assistant = value["type"] == "assistant";
                                if echo {
                                    continue;
                                }
                            }
                            collected_text.push(text.clone());
                        }
                        if let KaryonAgentEvent::CheckpointSaved {
                            session_id: Some(ref sid),
                            ..
                        } = ev
                        {
                            captured_session_id = Some(sid.clone());
                        }
                        on_event(ev.clone());
                        all_events.push(ev.clone());

                        if let Some(detector) = stall_detector.as_deref_mut()
                            && let Some(reason) = detector.observe_event(&ev)
                        {
                            stalled = true;
                            stall_reason = Some(reason.clone());
                            process.terminate().await;
                            let stall_ev = KaryonAgentEvent::StallDetected { reason };
                            on_event(stall_ev.clone());
                            all_events.push(stall_ev);
                            break;
                        }
                    }
                    if stalled {
                        break process.child.wait().await.map_err(DriverError::Io);
                    }
                }
            }
        };

        for t in reader_tasks {
            t.abort();
        }
        let status = status?;
        let exit_code = status.code().unwrap_or(if stalled { 137 } else { -1 });
        let response = collected_text.join("\n");

        let mut inner = self.state.lock().await;
        if let Some(new_sid) = captured_session_id {
            inner.session_id = new_sid;
        }
        inner.pending_native_fork_parent_id = None;
        inner.pending_handoff_path = None;
        inner.has_executed_session_turn = true;

        let prev_tok = inner
            .last_valid_checkpoint
            .as_ref()
            .map(|c| c.workspace_digest.as_str());
        let ws_digest = compute_workspace_cut_token(&self.ctx.workspace_dir, prev_tok, None);
        let ts = now_ms();
        inner.turn_seq = next_seq;
        inner.turns.push(TurnEntry {
            turn_seq: next_seq,
            capsule_id: self.ctx.capsule_id.0.clone(),
            prompt: prompt.to_owned(),
            response: response.clone(),
            workspace_digest: ws_digest.clone(),
            timestamp_ms: ts,
        });

        let final_session_id = inner.session_id.clone();

        if self.manifest.supports_session_fork {
            let rel_ckpt = format!(".karyon-state/{}-session.json", self.manifest.name);
            let doc = SessionStateFile {
                format_version: self.manifest.session_format_version.clone(),
                driver_name: self.manifest.name.clone(),
                driver_version: self.manifest.driver_version.clone(),
                session_id: final_session_id.clone(),
                parent_session_id: inner.parent_session_id.clone(),
                owner_capsule_id: self.ctx.capsule_id.0.clone(),
                turn_seq: inner.turn_seq,
                workspace_digest: ws_digest.clone(),
                turns: inner.turns.clone(),
            };
            write_atomic_under_root(
                &self.ctx.home_dir,
                &rel_ckpt,
                &serde_json::to_vec_pretty(&doc)?,
            )?;
            inner.last_valid_checkpoint = Some(DriverCheckpoint {
                driver_name: self.manifest.name.clone(),
                driver_version: self.manifest.driver_version.clone(),
                binary_version: self.manifest.binary_version.clone(),
                session_format_version: self.manifest.session_format_version.clone(),
                session_id: Some(final_session_id.clone()),
                turn_seq: inner.turn_seq,
                workspace_digest: ws_digest.clone(),
                checkpoint_path: Some(rel_ckpt),
                sessionless: false,
                saved_at_ms: ts,
            });
        }

        let completed_ev = KaryonAgentEvent::TurnCompleted {
            turn_seq: next_seq,
            workspace_digest: ws_digest.clone(),
        };
        on_event(completed_ev.clone());
        all_events.push(completed_ev);

        Ok(SubprocessTurnResult {
            turn_seq: next_seq,
            session_id: final_session_id,
            workspace_digest: ws_digest,
            response,
            events: all_events,
            exit_code,
            stalled,
            stall_reason,
            used_fork_strategy: strategy,
            invoked_args: cmd.args,
            handoff_file_used: handoff_used,
        })
    }

    fn build_effective_turn_command(
        &self,
        prompt: &str,
        model: Option<&str>,
        inner: &DeclarativeInner,
        handoff_path: Option<&Path>,
    ) -> DriverCommand {
        let handoff_s = handoff_path
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let parent_sid = inner
            .pending_native_fork_parent_id
            .as_deref()
            .or(inner.parent_session_id.as_deref())
            .unwrap_or("");
        let vars = [
            ("prompt", prompt),
            ("resume_id", inner.session_id.as_str()),
            ("parent_session_id", parent_sid),
            ("handoff_file", handoff_s.as_str()),
            ("model", model.unwrap_or("")),
            ("capsule_id", self.ctx.capsule_id.0.as_str()),
        ];

        let mut args: Vec<String> = self
            .manifest
            .turn_args
            .iter()
            .map(|a| render_template(a, &vars))
            .collect();

        if let Some(parent_id) = &inner.pending_native_fork_parent_id {
            let fvars = [
                ("parent_session_id", parent_id.as_str()),
                ("resume_id", parent_id.as_str()),
                ("capsule_id", self.ctx.capsule_id.0.as_str()),
            ];
            for a in &self.manifest.native_fork_args {
                args.push(render_template(a, &fvars));
            }
        } else if handoff_path.is_none()
            && self.manifest.supports_session_fork
            && inner.has_executed_session_turn
        {
            let rvars = [("resume_id", inner.session_id.as_str())];
            for a in &self.manifest.resume_args {
                args.push(render_template(a, &rvars));
            }
        }

        if let Some(m) = model {
            let mvars = [("model", m)];
            for a in &self.manifest.model_args {
                args.push(render_template(a, &mvars));
            }
        }

        DriverCommand {
            program: self.resolved_binary.clone(),
            args,
            cwd: self.ctx.workspace_dir.clone(),
            env: self.manifest.env.clone(),
        }
    }

    pub async fn run_turn(
        &self,
        prompt: &str,
        write_file: Option<(&str, &[u8])>,
    ) -> Result<TurnOutput, DriverError> {
        let mut inner = self.state.lock().await;
        if let Some((rel, bytes)) = write_file {
            write_atomic_under_root(&self.ctx.workspace_dir, rel, bytes)?;
        }
        let next_seq = inner.turn_seq + 1;
        let prev_tok = inner
            .last_valid_checkpoint
            .as_ref()
            .map(|c| c.workspace_digest.as_str());
        let ws_digest = compute_workspace_cut_token(&self.ctx.workspace_dir, prev_tok, write_file);
        let response = format!(
            "driver={} capsule={} session={} turn={} ack={}",
            self.manifest.name, self.ctx.capsule_id.0, inner.session_id, next_seq, prompt
        );
        let ts = now_ms();
        inner.turn_seq = next_seq;
        inner.has_executed_session_turn = true;
        inner.turns.push(TurnEntry {
            turn_seq: next_seq,
            capsule_id: self.ctx.capsule_id.0.clone(),
            prompt: prompt.to_owned(),
            response: response.clone(),
            workspace_digest: ws_digest.clone(),
            timestamp_ms: ts,
        });

        if self.manifest.supports_session_fork {
            let rel_ckpt = format!(".karyon-state/{}-session.json", self.manifest.name);
            let doc = SessionStateFile {
                format_version: self.manifest.session_format_version.clone(),
                driver_name: self.manifest.name.clone(),
                driver_version: self.manifest.driver_version.clone(),
                session_id: inner.session_id.clone(),
                parent_session_id: inner.parent_session_id.clone(),
                owner_capsule_id: self.ctx.capsule_id.0.clone(),
                turn_seq: inner.turn_seq,
                workspace_digest: ws_digest.clone(),
                turns: inner.turns.clone(),
            };
            write_atomic_under_root(
                &self.ctx.home_dir,
                &rel_ckpt,
                &serde_json::to_vec_pretty(&doc)?,
            )?;
            inner.last_valid_checkpoint = Some(DriverCheckpoint {
                driver_name: self.manifest.name.clone(),
                driver_version: self.manifest.driver_version.clone(),
                binary_version: self.manifest.binary_version.clone(),
                session_format_version: self.manifest.session_format_version.clone(),
                session_id: Some(inner.session_id.clone()),
                turn_seq: inner.turn_seq,
                workspace_digest: ws_digest.clone(),
                checkpoint_path: Some(rel_ckpt),
                sessionless: false,
                saved_at_ms: ts,
            });
        }

        Ok(TurnOutput {
            turn_seq: inner.turn_seq,
            session_id: inner.session_id.clone(),
            workspace_digest: ws_digest,
            response,
        })
    }

    pub async fn abort_and_recover_parent(&self) -> Result<DriverCheckpoint, DriverError> {
        let mut inner = self.state.lock().await;
        inner.fault_mode = QuiesceFaultMode::Normal;
        let rel_ckpt = format!(".karyon-state/{}-session.json", self.manifest.name);
        let checkpoint = match read_home_file(&self.ctx.home_dir, Path::new(&rel_ckpt)) {
            Ok(bytes) => Some(bytes),
            Err(DriverError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        if let Some(bytes) = checkpoint {
            let loaded: SessionStateFile = serde_json::from_slice(&bytes)?;
            inner.session_id = loaded.session_id.clone();
            inner.parent_session_id = loaded.parent_session_id;
            inner.turn_seq = loaded.turn_seq;
            inner.turns = loaded.turns;
            let ckpt = DriverCheckpoint {
                driver_name: self.manifest.name.clone(),
                driver_version: self.manifest.driver_version.clone(),
                binary_version: self.manifest.binary_version.clone(),
                session_format_version: loaded.format_version,
                session_id: Some(loaded.session_id),
                turn_seq: loaded.turn_seq,
                workspace_digest: loaded.workspace_digest,
                checkpoint_path: Some(rel_ckpt),
                sessionless: false,
                saved_at_ms: now_ms(),
            };
            inner.last_valid_checkpoint = Some(ckpt.clone());
            Ok(ckpt)
        } else {
            let ckpt = DriverCheckpoint {
                driver_name: self.manifest.name.clone(),
                driver_version: self.manifest.driver_version.clone(),
                binary_version: self.manifest.binary_version.clone(),
                session_format_version: self.manifest.session_format_version.clone(),
                session_id: Some(inner.session_id.clone()),
                turn_seq: 0,
                workspace_digest: compute_workspace_cut_token(&self.ctx.workspace_dir, None, None),
                checkpoint_path: None,
                sessionless: self.manifest.sessionless,
                saved_at_ms: now_ms(),
            };
            inner.last_valid_checkpoint = Some(ckpt.clone());
            Ok(ckpt)
        }
    }
}

#[cfg(target_os = "linux")]
fn open_beneath(
    dir: &std::os::fd::OwnedFd,
    path: &std::ffi::CStr,
    extra_flags: libc::c_int,
) -> std::io::Result<fs::File> {
    use std::os::fd::{AsRawFd, FromRawFd};

    // SAFETY: open_how's integer fields admit an all-zero representation.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | extra_flags) as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS;
    // SAFETY: dir is live and both input pointers remain valid for the syscall.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir.as_raw_fd(),
            path.as_ptr(),
            &how,
            std::mem::size_of_val(&how),
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: openat2 returned a newly owned file descriptor.
    Ok(unsafe { fs::File::from_raw_fd(fd as i32) })
}

#[cfg(target_os = "linux")]
fn align_config_ownership(home: &Path, relative: &Path) -> Result<(), DriverError> {
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    // SAFETY: geteuid takes no arguments.
    if unsafe { libc::geteuid() } != 0 {
        return Ok(());
    }
    let home_meta = fs::symlink_metadata(home)?;
    let (uid, gid) = (home_meta.uid(), home_meta.gid());
    if (uid, gid) == (0, 0) {
        return Ok(());
    }
    let home_dir = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(home)?;
    let pinned = home_dir.metadata()?;
    if (pinned.dev(), pinned.ino()) != (home_meta.dev(), home_meta.ino()) {
        return Err(DriverError::TurnFailed(
            "driver home changed during config write".into(),
        ));
    }

    let mut dir: OwnedFd = home_dir.into();
    let mut components = relative.components().peekable();
    while let Some(component) = components.next() {
        let leaf = components.peek().is_none();
        let name = std::ffi::CString::new(component.as_os_str().as_bytes())
            .map_err(|e| DriverError::InvalidManifest(e.to_string()))?;
        let flags = if leaf {
            libc::O_NONBLOCK | libc::O_NOCTTY
        } else {
            libc::O_DIRECTORY
        };
        let file = open_beneath(&dir, &name, flags)?;
        if leaf {
            let metadata = file.metadata()?;
            // The atomic writer publishes a fresh file with a single link.
            if !metadata.is_file() || metadata.nlink() != 1 {
                return Err(DriverError::TurnFailed(format!(
                    "expected a singly linked regular config file at '{}'",
                    relative.display()
                )));
            }
        }
        // SAFETY: file owns the descriptor for the component just checked.
        if unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        dir = file.into();
    }
    Ok(())
}

/// The host reads state written under a guest-writable HOME. Resolve every component
/// under a pinned directory in one kernel operation, even while other guest tasks run.
fn read_home_file(home: &Path, relative: &Path) -> Result<Vec<u8>, DriverError> {
    if !relative
        .components()
        .all(|c| matches!(c, std::path::Component::Normal(_)))
    {
        return Err(DriverError::InvalidCheckpoint(
            "expected a relative driver state path".into(),
        ));
    }
    #[cfg(target_os = "linux")]
    {
        use std::io::Read;
        use std::os::unix::ffi::OsStrExt;
        let dir = fs::File::open(home)?.into();
        let path = std::ffi::CString::new(relative.as_os_str().as_bytes())
            .map_err(|e| DriverError::InvalidCheckpoint(e.to_string()))?;
        let mut file = open_beneath(&dir, &path, libc::O_NONBLOCK | libc::O_NOCTTY)?;
        if !file.metadata()?.is_file() {
            return Err(DriverError::InvalidCheckpoint(
                "expected a regular driver state file".into(),
            ));
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Ok(bytes)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(fs::read(home.join(relative))?)
    }
}

fn render_transcript_handoff_md(driver_name: &str, state: &SessionStateFile) -> String {
    let mut md = String::new();
    md.push_str("# Karyon Fork Transcript Handoff\n\n");
    md.push_str(&format!("- Driver: `{driver_name}`\n"));
    md.push_str(&format!("- Parent Capsule: `{}`\n", state.owner_capsule_id));
    md.push_str(&format!("- Parent Session: `{}`\n", state.session_id));
    md.push_str(&format!("- Cut Turn Sequence: `{}`\n", state.turn_seq));
    md.push_str(&format!(
        "- Workspace Cut Token: `{}`\n\n",
        state.workspace_digest
    ));
    md.push_str("## Pre-Fork Turn History\n\n");
    for t in &state.turns {
        md.push_str(&format!("### Turn {}\n", t.turn_seq));
        md.push_str(&format!("- Prompt: {}\n", t.prompt));
        md.push_str(&format!("- Response: {}\n\n", t.response));
    }
    md
}

fn render_template(template: &str, vars: &[(&str, &str)]) -> String {
    let mut out = template.to_owned();
    for (k, v) in vars {
        out = out.replace(&format!("{{{{{k}}}}}"), v);
    }
    out
}

fn register_config_model(
    driver: &str,
    path: &Path,
    content: &mut String,
    model: Option<&str>,
) -> Result<(), DriverError> {
    use serde_json::{Value, json};

    let Some((provider, id)) = model.and_then(|raw| raw.split_once('/')) else {
        return Ok(());
    };
    if provider.is_empty() || id.is_empty() {
        return Ok(());
    }
    let providers = match (driver, path.to_str(), provider) {
        ("opencode", Some(".config/opencode/opencode.json"), _) => "provider",
        ("pi", Some(".pi/agent/models.json"), "gateway") => "providers",
        _ => return Ok(()),
    };
    let mut config: Value = serde_json::from_str(content)?;
    let Some(settings) = config
        .get_mut(providers)
        .and_then(|map| map.get_mut(provider))
        .and_then(Value::as_object_mut)
    else {
        return Ok(());
    };
    let models = settings.entry("models");
    if driver == "opencode" {
        let models = models
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| {
                DriverError::InvalidManifest("expected OpenCode models object".into())
            })?;
        models.entry(id).or_insert_with(|| json!({ "name": id }));
    } else {
        let models = models
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or_else(|| DriverError::InvalidManifest("expected Pi models array".into()))?;
        if !models.iter().any(|model| model["id"] == id) {
            models.push(json!({ "id": id, "name": id }));
        }
    }
    *content = serde_json::to_string_pretty(&config)?;
    Ok(())
}

#[async_trait]
impl AgentDriver for DeclarativeDriver {
    fn name(&self) -> &str {
        &self.manifest.name
    }

    fn driver_version(&self) -> &str {
        &self.manifest.driver_version
    }

    fn binary_version(&self) -> &str {
        &self.manifest.binary_version
    }

    fn session_format_version(&self) -> &str {
        &self.manifest.session_format_version
    }

    fn config_files(&self, ctx: &DriverBootstrapCtx) -> BTreeMap<PathBuf, String> {
        let epoch_s = ctx.epoch.0.to_string();
        let vars = [
            ("capsule_id", ctx.capsule_id.0.as_str()),
            ("epoch", epoch_s.as_str()),
        ];
        self.manifest
            .config_files
            .iter()
            .map(|(k, v)| (PathBuf::from(k), render_template(v, &vars)))
            .collect()
    }

    fn build_turn_command(
        &self,
        prompt: &str,
        resume_id: Option<&str>,
        model: Option<&str>,
        ctx: &DriverBootstrapCtx,
    ) -> DriverCommand {
        let vars = [
            ("prompt", prompt),
            ("resume_id", resume_id.unwrap_or("")),
            ("parent_session_id", resume_id.unwrap_or("")),
            ("model", model.unwrap_or("")),
            ("capsule_id", ctx.capsule_id.0.as_str()),
        ];
        let mut args: Vec<String> = self
            .manifest
            .turn_args
            .iter()
            .map(|a| render_template(a, &vars))
            .collect();
        if let Some(rid) = resume_id {
            let rvars = [("resume_id", rid)];
            for a in &self.manifest.resume_args {
                args.push(render_template(a, &rvars));
            }
        }
        if let Some(m) = model {
            let mvars = [("model", m)];
            for a in &self.manifest.model_args {
                args.push(render_template(a, &mvars));
            }
        }
        DriverCommand {
            program: self.resolved_binary.clone(),
            args,
            cwd: ctx.workspace_dir.clone(),
            env: self.manifest.env.clone(),
        }
    }

    fn parse_output_line(&self, line: &str) -> Vec<KaryonAgentEvent> {
        match self.manifest.output_protocol.as_str() {
            "acp-jsonl" | "jsonl" | "stream-json" => parse_acp_jsonl_line(line),
            _ => vec![KaryonAgentEvent::OutputText {
                text: line.to_owned(),
            }],
        }
    }

    async fn quiesce_for_fork(&self, timeout: Duration) -> Result<DriverCheckpoint, DriverError> {
        if self.manifest.sessionless {
            return Ok(DriverCheckpoint {
                driver_name: self.manifest.name.clone(),
                driver_version: self.manifest.driver_version.clone(),
                binary_version: self.manifest.binary_version.clone(),
                session_format_version: self.manifest.session_format_version.clone(),
                session_id: None,
                turn_seq: 0,
                workspace_digest: compute_workspace_cut_token(&self.ctx.workspace_dir, None, None),
                checkpoint_path: None,
                sessionless: true,
                saved_at_ms: now_ms(),
            });
        }
        if !self.manifest.supports_session_fork {
            return Err(DriverError::SessionForkUnsupported {
                driver: self.manifest.name.clone(),
            });
        }

        let fut = async {
            let mut inner = self.state.lock().await;
            match inner.fault_mode {
                QuiesceFaultMode::HangMs(ms) => {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                }
                QuiesceFaultMode::SaveError => {
                    return Err(DriverError::CheckpointSaveFailed(format!(
                        "driver '{}' injected checkpoint write error",
                        self.manifest.name
                    )));
                }
                QuiesceFaultMode::RefuseExit => {
                    return Err(DriverError::WriterNotDrained(format!(
                        "driver '{}' writer refused clean exit",
                        self.manifest.name
                    )));
                }
                QuiesceFaultMode::Normal => {}
            }

            let prev_tok = inner
                .last_valid_checkpoint
                .as_ref()
                .map(|c| c.workspace_digest.as_str());
            let ws_digest = compute_workspace_cut_token(&self.ctx.workspace_dir, prev_tok, None);
            let rel_ckpt = format!(".karyon-state/{}-session.json", self.manifest.name);
            let doc = SessionStateFile {
                format_version: self.manifest.session_format_version.clone(),
                driver_name: self.manifest.name.clone(),
                driver_version: self.manifest.driver_version.clone(),
                session_id: inner.session_id.clone(),
                parent_session_id: inner.parent_session_id.clone(),
                owner_capsule_id: self.ctx.capsule_id.0.clone(),
                turn_seq: inner.turn_seq,
                workspace_digest: ws_digest.clone(),
                turns: inner.turns.clone(),
            };
            write_atomic_under_root(
                &self.ctx.home_dir,
                &rel_ckpt,
                &serde_json::to_vec_pretty(&doc)?,
            )?;

            let ckpt = DriverCheckpoint {
                driver_name: self.manifest.name.clone(),
                driver_version: self.manifest.driver_version.clone(),
                binary_version: self.manifest.binary_version.clone(),
                session_format_version: self.manifest.session_format_version.clone(),
                session_id: Some(inner.session_id.clone()),
                turn_seq: inner.turn_seq,
                workspace_digest: ws_digest,
                checkpoint_path: Some(rel_ckpt),
                sessionless: false,
                saved_at_ms: now_ms(),
            };
            inner.last_valid_checkpoint = Some(ckpt.clone());
            Ok(ckpt)
        };

        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| DriverError::QuiesceTimeout {
                timeout_ms: timeout.as_millis() as u64,
            })?
    }

    async fn resume(
        &self,
        saved: &DriverCheckpoint,
        branch: &BranchContext,
    ) -> Result<DriverSession, DriverError> {
        if self.manifest.sessionless {
            return Ok(DriverSession {
                capsule_id: branch.capsule_id.clone(),
                session_id: format!("{}_{}", self.manifest.name, branch.capsule_id.0),
                turn_seq: 0,
                checkpoint: saved.clone(),
            });
        }
        if !self.manifest.supports_session_fork {
            return Err(DriverError::SessionForkUnsupported {
                driver: self.manifest.name.clone(),
            });
        }
        if saved.driver_name != self.manifest.name
            || saved.session_format_version != self.manifest.session_format_version
        {
            return Err(DriverError::InvalidCheckpoint(format!(
                "checkpoint ({}/{}) incompatible with driver ({}/{})",
                saved.driver_name,
                saved.session_format_version,
                self.manifest.name,
                self.manifest.session_format_version
            )));
        }

        let rel_ckpt = saved
            .checkpoint_path
            .as_deref()
            .unwrap_or(".karyon-state/session.json");
        let mut loaded: SessionStateFile =
            serde_json::from_slice(&read_home_file(&branch.home_dir, Path::new(rel_ckpt))?)?;
        if loaded.turn_seq != saved.turn_seq {
            return Err(DriverError::InvalidCheckpoint(format!(
                "turn_seq mismatch: file {} vs checkpoint {}",
                loaded.turn_seq, saved.turn_seq
            )));
        }

        let strategy = self.manifest.effective_fork_strategy();
        let mut pending_native_fork_parent_id = None;
        let mut pending_handoff_path = None;
        let mut has_executed_session_turn = loaded.turn_seq > 0;

        if loaded.owner_capsule_id != branch.capsule_id.0 {
            let mut new_sid = format!("sess_{}_{}", self.manifest.name, branch.capsule_id.0);
            if loaded.turn_seq == 0 {
                loaded.parent_session_id = None;
            } else {
                let parent_sid = loaded.session_id.clone();
                match strategy {
                    ForkStrategy::NativeFork => {
                        pending_native_fork_parent_id = Some(parent_sid.clone());
                        has_executed_session_turn = false;
                    }
                    ForkStrategy::TranscriptHandoff => {
                        let rel = self.manifest.effective_handoff_rel_path();
                        let md = render_transcript_handoff_md(&self.manifest.name, &loaded);
                        write_atomic_under_root(&branch.home_dir, rel, md.as_bytes())?;
                        pending_handoff_path = Some(branch.home_dir.join(rel));
                        has_executed_session_turn = false;
                        new_sid = format!("handoff_{}_{}", self.manifest.name, branch.capsule_id.0);
                    }
                    ForkStrategy::LocalRekey | ForkStrategy::Unsupported => {
                        let src_local = format!(".karyon-state/sessions/{parent_sid}.json");
                        match read_home_file(&branch.home_dir, Path::new(&src_local)) {
                            Ok(bytes) => write_atomic_under_root(
                                &branch.home_dir,
                                &format!(".karyon-state/sessions/{new_sid}.json"),
                                &bytes,
                            )?,
                            Err(DriverError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                                // Some drivers keep no local session file.
                            }
                            Err(e) => return Err(e),
                        }
                    }
                }
                loaded.parent_session_id = Some(parent_sid);
            }
            loaded.owner_capsule_id = branch.capsule_id.0.clone();
            loaded.session_id = new_sid;
            write_atomic_under_root(
                &branch.home_dir,
                rel_ckpt,
                &serde_json::to_vec_pretty(&loaded)?,
            )?;
        }
        let new_session_id = loaded.session_id;

        let mut inner = self.state.lock().await;
        inner.session_id = new_session_id.clone();
        inner.parent_session_id = loaded.parent_session_id;
        inner.pending_native_fork_parent_id = pending_native_fork_parent_id;
        inner.pending_handoff_path = pending_handoff_path;
        inner.has_executed_session_turn = has_executed_session_turn;
        inner.turn_seq = loaded.turn_seq;
        inner.turns = loaded.turns;

        let resumed_ckpt = DriverCheckpoint {
            session_id: Some(new_session_id.clone()),
            ..saved.clone()
        };
        inner.last_valid_checkpoint = Some(resumed_ckpt.clone());

        Ok(DriverSession {
            capsule_id: branch.capsule_id.clone(),
            session_id: new_session_id,
            turn_seq: loaded.turn_seq,
            checkpoint: resumed_ckpt,
        })
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod broker_env_tests {
    use super::*;

    const TOKEN: &str = "kry_cap_example";
    const CUSTOM_DRIVER: &str = "name = 'test'\nbinary = 'test'\n";

    #[test]
    fn built_in_manifests_render_exact_broker_environment() {
        let base = "https://broker.example";
        for (name, raw) in EMBEDDED_MANIFESTS {
            let manifest = DriverManifest::from_toml_str(raw).expect("embedded manifest");
            let mut expected = BTreeMap::new();
            if matches!(*name, "claude-code" | "opencode" | "pi") {
                expected.insert("ANTHROPIC_BASE_URL".into(), base.into());
                expected.insert("ANTHROPIC_API_KEY".into(), TOKEN.into());
            }
            if matches!(*name, "codex" | "opencode" | "pi") {
                expected.insert("OPENAI_BASE_URL".into(), format!("{base}/v1"));
                expected.insert("OPENAI_API_KEY".into(), TOKEN.into());
            }
            if !expected.is_empty() {
                expected.insert(
                    "KARYON_CAPSULE_TOKEN_FILE".into(),
                    "/run/karyon/capsule.token".into(),
                );
            }
            assert_eq!(
                manifest.render_broker_env(base, TOKEN).expect("render"),
                expected,
                "{name}"
            );
        }
    }

    fn builtin_driver(tmp: &Path, name: &str) -> DeclarativeDriver {
        let ctx = DriverBootstrapCtx {
            capsule_id: karyon_schema::CapsuleId::new(format!("cap_{name}")),
            epoch: karyon_schema::Epoch(1),
            workspace_dir: tmp.join("workspace"),
            home_dir: tmp.join("home"),
        };
        #[cfg(target_os = "linux")]
        // SAFETY: geteuid takes no arguments.
        if unsafe { libc::geteuid() } == 0 {
            fs::create_dir_all(&ctx.home_dir).expect("create guest home");
            std::os::unix::fs::chown(&ctx.home_dir, Some(1000), Some(1000))
                .expect("set guest home ownership");
        }
        DriverManager::new(tmp.join("drivers"), None)
            .expect("driver manager")
            .instantiate_declarative(name, ctx)
            .expect("built-in driver")
    }

    fn read_config(
        driver: &DeclarativeDriver,
        path: &str,
        model: Option<&str>,
    ) -> serde_json::Value {
        driver
            .materialize_config_files_for_model(model)
            .expect("write config");
        let config = fs::read(driver.ctx.home_dir.join(path)).expect("read config");
        serde_json::from_slice(&config).expect("valid JSON config")
    }

    #[test]
    fn opencode_registers_models_only_for_configured_providers() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let driver = builtin_driver(tmp.path(), "opencode");
        let path = ".config/opencode/opencode.json";
        let original = read_config(&driver, path, None);
        let config = read_config(&driver, path, Some("openai/gpt-6.2-sol"));
        let openai = &config["provider"]["openai"];
        assert_eq!(openai["options"]["baseURL"], "http://198.18.0.1/v1");
        assert_eq!(openai["models"]["gpt-6.2-sol"]["name"], "gpt-6.2-sol");

        let config = read_config(&driver, path, Some("gateway/org/model"));
        let models = &config["provider"]["gateway"]["models"];
        assert_eq!(models["org/model"]["name"], "org/model");
        assert_eq!(models["default"]["name"], "Karyon Gateway Default");
        for model in [
            "gateway/default",
            "unknown/model",
            "openai/",
            "/model",
            "bare",
        ] {
            assert_eq!(read_config(&driver, path, Some(model)), original, "{model}");
        }
    }

    #[test]
    fn pi_registers_custom_gateway_models_without_duplicating_existing_ids() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let driver = builtin_driver(tmp.path(), "pi");
        let path = ".pi/agent/models.json";
        let original = read_config(&driver, path, None);
        let config = read_config(&driver, path, Some("gateway/gpt-6.2-sol"));
        assert_eq!(
            config["providers"]["gateway"]["models"],
            serde_json::json!([
                {"id": "default", "name": "Karyon Gateway Default"},
                {"id": "gpt-6.2-sol", "name": "gpt-6.2-sol"}
            ])
        );
        for model in ["gateway/default", "gateway/", "openai/gpt-6.2-sol"] {
            assert_eq!(read_config(&driver, path, Some(model)), original, "{model}");
        }
    }

    #[tokio::test]
    async fn pi_uses_offline_broker_config_and_distinct_fork_and_resume_args() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let driver = builtin_driver(tmp.path(), "pi");
        assert_eq!(driver.binary_version(), "pi-1.x");
        assert_eq!(driver.session_format_version(), "pi.session.v1");
        assert_eq!(driver.fork_strategy(), ForkStrategy::NativeFork);
        assert!(driver.manifest.supports_session_fork && !driver.manifest.sessionless);
        let config = read_config(&driver, ".pi/agent/models.json", None);
        let providers = &config["providers"];
        assert_eq!(providers["openai"]["baseUrl"], "http://198.18.0.1/v1");
        assert_eq!(providers["anthropic"]["baseUrl"], "http://198.18.0.1");
        let gateway = &providers["gateway"];
        assert_eq!(gateway["baseUrl"], "http://198.18.0.1/providers/gateway/v1");
        assert_eq!(gateway["api"], "openai-completions");
        assert_eq!(gateway["apiKey"], "$OPENAI_API_KEY");
        assert_eq!(gateway["models"][0]["id"], "default");

        let mut state = driver.state.lock().await;
        let command = |state: &DeclarativeInner| {
            driver.build_effective_turn_command("prompt", Some("gateway/default"), state, None)
        };
        let initial = command(&state);
        assert_eq!(initial.program, "pi");
        assert_eq!(initial.env["PI_OFFLINE"], "1");
        assert_eq!(
            initial.args,
            [
                "--mode",
                "json",
                "-p",
                "--no-extensions",
                "--no-themes",
                "--no-mcp",
                "--approve",
                "prompt",
                "--model",
                "gateway/default"
            ]
        );
        let turn_args_len = driver.manifest.turn_args.len();
        state.pending_native_fork_parent_id = Some("parent".into());
        let fork = command(&state);
        assert_eq!(
            &fork.args[turn_args_len..],
            ["--fork", "parent", "--model", "gateway/default"]
        );
        state.pending_native_fork_parent_id = None;
        state.has_executed_session_turn = true;
        state.session_id = "child".into();
        let resume = command(&state);
        assert_eq!(
            &resume.args[turn_args_len..],
            ["--session", "child", "--model", "gateway/default"]
        );
    }

    #[test]
    fn headless_cli_flags_and_opencode_provider_config() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let claude = builtin_driver(&tmp.path().join("claude"), "claude-code");
        let cmd = claude.build_turn_command("prompt", None, None, &claude.ctx);
        assert_eq!(
            cmd.args,
            [
                "--bare",
                "-p",
                "prompt",
                "--output-format",
                "stream-json",
                "--verbose",
                "--dangerously-skip-permissions"
            ]
        );

        let opencode = builtin_driver(&tmp.path().join("opencode"), "opencode");
        let cmd = opencode.build_turn_command("prompt", None, None, &opencode.ctx);
        assert_eq!(
            cmd.args,
            ["run", "--format", "json", "--auto", "--pure", "prompt"]
        );
        for key in [
            "OPENCODE_DISABLE_MODELS_FETCH",
            "OPENCODE_DISABLE_AUTOUPDATE",
            "OPENCODE_DISABLE_LSP_DOWNLOAD",
            "OPENCODE_DISABLE_DEFAULT_PLUGINS",
        ] {
            assert_eq!(cmd.env[key], "1", "{key}");
        }
        let config = read_config(&opencode, ".config/opencode/opencode.json", None);
        let providers = &config["provider"];
        for name in ["openai", "anthropic"] {
            assert_eq!(
                providers[name]["options"]["baseURL"],
                "http://198.18.0.1/v1"
            );
        }
        let gateway = &providers["gateway"];
        assert_eq!(gateway["npm"], "@ai-sdk/openai-compatible");
        assert_eq!(
            gateway["options"]["baseURL"],
            "http://198.18.0.1/providers/gateway/v1"
        );
        assert_eq!(gateway["options"]["apiKey"], "{env:OPENAI_API_KEY}");
        assert!(gateway["models"]["default"].is_object());
    }

    #[cfg(unix)]
    async fn replay(driver: &DeclarativeDriver, path: &Path) -> SubprocessTurnResult {
        let turn = driver
            .run_subprocess_turn_with_launcher(
                "Reply PROBE_OK",
                SubprocessTurnOptions::default(),
                |mut spec| {
                    spec.program = "cat".into();
                    spec.args = vec![path.to_string_lossy().into_owned()];
                    spawn_host_turn_process(spec)
                },
                None,
                None,
                |_| {},
            )
            .await
            .expect("replay CLI output");
        assert_eq!(turn.exit_code, 0);
        turn
    }

    #[cfg(unix)]
    async fn fork_child(parent: &DeclarativeDriver, resume: bool) -> DeclarativeDriver {
        let saved = parent
            .quiesce_for_fork(Duration::from_secs(1))
            .await
            .expect("checkpoint parent");
        let ctx = DriverBootstrapCtx {
            capsule_id: karyon_schema::CapsuleId::new("child"),
            epoch: parent.ctx.epoch,
            workspace_dir: parent.ctx.workspace_dir.with_file_name("child-workspace"),
            home_dir: parent
                .ctx
                .home_dir
                .with_file_name(format!("child-{resume}")),
        };
        let rel = saved.checkpoint_path.as_deref().expect("session path");
        fs::create_dir_all(ctx.home_dir.join(".karyon-state")).expect("child state directory");
        fs::copy(parent.ctx.home_dir.join(rel), ctx.home_dir.join(rel)).expect("copy checkpoint");
        let child = DeclarativeDriver::new(
            parent.manifest.clone(),
            parent.resolved_binary.clone(),
            ctx.clone(),
        )
        .expect("load forked home");
        if resume {
            let branch = BranchContext {
                capsule_id: ctx.capsule_id,
                epoch: ctx.epoch,
                workspace_dir: ctx.workspace_dir,
                home_dir: ctx.home_dir,
            };
            let session = child.resume(&saved, &branch).await.expect("resume child");
            let bytes = fs::read(branch.home_dir.join(rel)).expect("child checkpoint");
            let doc: SessionStateFile = serde_json::from_slice(&bytes).expect("session state");
            assert_eq!(doc.owner_capsule_id, branch.capsule_id.0);
            assert_eq!(doc.session_id, session.session_id);
            assert_eq!(session.turn_seq, saved.turn_seq);
            assert_eq!(
                doc.parent_session_id,
                saved.session_id.filter(|_| saved.turn_seq > 0)
            );
        }
        child
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn zero_turn_fork_starts_a_fresh_child_without_resume_or_handoff() {
        for name in ["pi", "claude-code", "codex", "opencode"] {
            let tmp = tempfile::tempdir().expect("tempdir");
            let parent = builtin_driver(tmp.path(), name);
            for resume in [false, true] {
                let child = fork_child(&parent, resume).await;
                assert_eq!(
                    child.current_session_id().await,
                    format!("sess_{name}_child")
                );
                assert!(child.state.lock().await.parent_session_id.is_none());
                let turn = replay(&child, Path::new("/dev/null")).await;
                let fresh = child.build_turn_command("Reply PROBE_OK", None, None, &child.ctx);
                assert_eq!(turn.invoked_args, fresh.args, "{name}, resume={resume}");
                assert!(turn.handoff_file_used.is_none());
                let seed = child.ctx.home_dir.join(".karyon-state/fork-seed.md");
                assert!(!seed.exists());
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn post_turn_fork_uses_the_parent_session_or_transcript() {
        for (name, version) in [
            ("pi", "1.12.0"),
            ("claude-code", "2.1.358"),
            ("codex", "0.180.0"),
            ("opencode", "1.19.6"),
        ] {
            let tmp = tempfile::tempdir().expect("tempdir");
            let parent = builtin_driver(tmp.path(), name);
            let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(format!("tests/fixtures/{name}-{version}.jsonl"));
            let parent_turn = replay(&parent, &fixture).await;
            let sid = parent_turn.session_id.as_str();
            for resume in [false, true] {
                let child = fork_child(&parent, resume).await;
                let turn = replay(&child, Path::new("/dev/null")).await;
                let extra = &turn.invoked_args[child.manifest.turn_args.len()..];
                match name {
                    "pi" => assert_eq!(extra, ["--fork", sid]),
                    "claude-code" => assert_eq!(extra, ["--resume", sid, "--fork-session"]),
                    "opencode" => assert_eq!(extra, ["--session", "sess_opencode_child"]),
                    "codex" => {
                        assert!(extra.is_empty());
                        let seed = turn.handoff_file_used.expect("transcript handoff");
                        let md = fs::read_to_string(seed).expect("read transcript");
                        assert!(md.contains(sid) && md.contains("PROBE_OK"));
                        assert!(turn.invoked_args.iter().any(|arg| arg.contains(&md)));
                    }
                    _ => unreachable!(),
                }
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn only_claude_success_summaries_that_echo_the_assistant_are_suppressed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("output.jsonl");
        fs::write(
            &path,
            r#"{"type":"assistant","text":"ok"}
{"type":"assistant","text":"ok"}
{"type":"result","subtype":"success","result":"ok"}
{"type":"result","subtype":"success","result":"ok"}
{"type":"assistant","text":"draft"}
{"type":"result","subtype":"success","result":"final"}"#,
        )
        .expect("write stream");
        let mut driver = builtin_driver(tmp.path(), "claude-code");
        assert_eq!(
            replay(&driver, &path).await.response,
            "ok\nok\nok\ndraft\nfinal"
        );
        driver.manifest.name = "custom".into();
        assert_eq!(
            replay(&driver, &path).await.response,
            "ok\nok\nok\nok\ndraft\nfinal"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_cli_streams_capture_the_session_and_emit_one_answer() {
        // Replay selected stdout lines captured from the Linux CLIs with a loopback provider.
        for (name, version, sid) in [
            ("codex", "0.180.0", "01a2d5ee-40fb-7002-97e5-7eeae21d8cda"),
            (
                "claude-code",
                "2.1.358",
                "2fa08866-02f4-4ed8-9876-0bc33f177348",
            ),
            ("opencode", "1.19.6", "ses_d2a125c23ffeA4i2b5idLJQJ2M"),
            ("pi", "1.12.0", "01a2d5ed-aa4c-7373-a1f6-9c3dee1790a5"),
        ] {
            let tmp = tempfile::tempdir().expect("tempdir");
            let driver = builtin_driver(tmp.path(), name);
            let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(format!("tests/fixtures/{name}-{version}.jsonl"));
            let lines = fs::read_to_string(&fixture).expect("read CLI fixture");
            let first = lines.lines().next().expect("session event");
            assert_eq!(extract_session_id_from_line(first).as_deref(), Some(sid));
            let expected = if name == "opencode" {
                Vec::new() // step_start carries the session ID, but isn't a checkpoint.
            } else {
                vec![KaryonAgentEvent::CheckpointSaved {
                    turn_seq: 0,
                    session_id: Some(sid.into()),
                }]
            };
            assert_eq!(driver.parse_output_line(first), expected, "{name}");
            let turn = replay(&driver, &fixture).await;
            assert_eq!(turn.session_id, sid, "{name}");
            assert_eq!(turn.response, "PROBE_OK", "{name}");
        }
    }

    #[test]
    fn materialize_config_files_preserves_ownership_and_selects_karyon_broker() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut driver = builtin_driver(tmp.path(), "codex");
        driver.manifest.config_files.insert(
            ".codex/profiles/default.toml".into(),
            "capsule = '{{capsule_id}}'".into(),
        );
        driver.materialize_config_files().expect("write config");
        let home = &driver.ctx.home_dir;
        let contents = fs::read_to_string(home.join(".codex/config.toml")).expect("Codex config");
        let config: toml::Table = toml::from_str(&contents).expect("valid rendered Codex config");
        assert_eq!(
            fs::read_to_string(home.join(".codex/profiles/default.toml")).expect("profile"),
            "capsule = 'cap_codex'"
        );

        assert_eq!(config["model_provider"].as_str(), Some("karyon"));
        let provider = &config["model_providers"]["karyon"];
        assert_eq!(provider["base_url"].as_str(), Some("http://198.18.0.1/v1"));
        assert_eq!(provider["env_key"].as_str(), Some("OPENAI_API_KEY"));
        assert_eq!(provider["wire_api"].as_str(), Some("responses"));
        let gateway = &config["model_providers"]["gateway"];
        assert_eq!(
            gateway["base_url"].as_str(),
            Some("http://198.18.0.1/providers/gateway/v1")
        );
        assert_eq!(gateway["env_key"].as_str(), Some("OPENAI_API_KEY"));
        assert_eq!(gateway["wire_api"].as_str(), Some("responses"));

        #[cfg(target_os = "linux")]
        // SAFETY: geteuid takes no arguments.
        if unsafe { libc::geteuid() } == 0 {
            use std::os::unix::fs::MetadataExt;
            for rel in [
                ".codex",
                ".codex/config.toml",
                ".codex/profiles",
                ".codex/profiles/default.toml",
            ] {
                let meta = fs::symlink_metadata(home.join(rel)).expect("config metadata");
                assert_eq!((meta.uid(), meta.gid()), (1000, 1000), "{rel}");
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn materialize_config_files_refuses_symlinked_config_directory() {
        use std::os::unix::fs::{MetadataExt, symlink};

        let tmp = tempfile::tempdir().expect("tempdir");
        let driver = builtin_driver(tmp.path(), "codex");
        let home = &driver.ctx.home_dir;
        let outside = tmp.path().join("outside");
        let target = outside.join("config.toml");
        fs::create_dir(&outside).expect("outside directory");
        fs::write(&target, "untouched").expect("outside file");
        symlink(&outside, home.join(".codex")).expect("symlink");
        assert!(driver.materialize_config_files().is_err());

        // Also exercise the ownership walk if the symlink appears after the atomic write.
        // SAFETY: geteuid takes no arguments.
        if unsafe { libc::geteuid() } == 0 {
            assert!(align_config_ownership(home, Path::new(".codex/config.toml")).is_err());
            for path in [&outside, &target] {
                let meta = fs::symlink_metadata(path).expect("outside metadata");
                assert_eq!(meta.uid(), 0);
            }
        }
        assert_eq!(
            fs::read_to_string(target).expect("outside config"),
            "untouched"
        );
    }

    #[test]
    fn rendering_rejects_host_keys_and_malformed_broker_inputs() {
        let manifest = DriverManifest::from_toml_str(include_str!("../manifests/codex.toml"))
            .expect("codex manifest");
        for token in [
            "sk-ant-real-secret",
            "sk-proj-real-secret",
            "",
            "kry_cap_a b",
            "kry_cap_a\0b",
            "kry_cap_a\n",
        ] {
            assert!(
                manifest
                    .render_broker_env(DEFAULT_BROKER_BASE_URL, token)
                    .is_err()
            );
        }
        for url in [
            "",
            " ",
            "ftp://broker",
            "broker",
            "http://broker\r",
            "http://broker\nx",
            "https://broker\0",
        ] {
            assert!(manifest.render_broker_env(url, TOKEN).is_err());
        }
    }

    #[test]
    fn forbidden_names_fail_in_every_broker_mapping_field() {
        for name in [
            "LD_PRELOAD",
            "pAtH",
            " Node_Options ",
            "node_options",
            "",
            "A=B",
            "A\0B",
        ] {
            let key = serde_json::to_string(name).expect("quoted TOML string");
            for mapping in [
                format!("[broker_env]\ntoken_env = [{key}]"),
                format!("[broker_env]\ntoken_file_env = {key}"),
                format!("[broker_env.base_url_env]\n{key} = 'url'"),
            ] {
                assert!(
                    DriverManifest::from_toml_str(&format!("{CUSTOM_DRIVER}{mapping}")).is_err()
                );
            }
        }
    }

    #[test]
    fn base_url_templates_reject_control_characters() {
        for template in ["url\r", "url\nsecond", "url\0x"] {
            let value = serde_json::to_string(template).expect("quoted TOML string");
            let raw = format!("{CUSTOM_DRIVER}[broker_env.base_url_env]\nBASE_URL = {value}");
            assert!(DriverManifest::from_toml_str(&raw).is_err());
        }
    }
}
