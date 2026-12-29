use crate::{AgentDriver, DriverError};
use async_trait::async_trait;
use karyon_schema::{CapsuleId, DriverCheckpoint, Epoch, KaryonAgentEvent};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

pub const PINNED_DRIVER_NAME: &str = "karyon-pinned-session";
pub const PINNED_DRIVER_VERSION: &str = "0.1.0-m1";
pub const PINNED_BINARY_VERSION: &str = "karyon-0.1.0";
pub const PINNED_SESSION_FORMAT_VERSION: &str = "karyon.session.v1";

#[derive(Clone, Debug)]
pub struct DriverBootstrapCtx {
    pub capsule_id: CapsuleId,
    pub epoch: Epoch,
    pub workspace_dir: PathBuf,
    pub home_dir: PathBuf,
}

#[derive(Clone, Debug)]
pub struct DriverCommand {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub env: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub struct BranchContext {
    pub capsule_id: CapsuleId,
    pub epoch: Epoch,
    pub workspace_dir: PathBuf,
    pub home_dir: PathBuf,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TurnEntry {
    pub turn_seq: u64,
    pub capsule_id: String,
    pub prompt: String,
    pub response: String,
    pub workspace_digest: String,
    pub timestamp_ms: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionStateFile {
    pub format_version: String,
    pub driver_name: String,
    pub driver_version: String,
    pub session_id: String,
    pub parent_session_id: Option<String>,
    pub owner_capsule_id: String,
    pub turn_seq: u64,
    pub workspace_digest: String,
    pub turns: Vec<TurnEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TurnOutput {
    pub turn_seq: u64,
    pub session_id: String,
    pub workspace_digest: String,
    pub response: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DriverSession {
    pub capsule_id: CapsuleId,
    pub session_id: String,
    pub turn_seq: u64,
    pub checkpoint: DriverCheckpoint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum QuiesceFaultMode {
    #[default]
    Normal,
    /// Simulate a resident driver hanging longer than timeout during quiesce_for_fork.
    HangMs(u64),
    /// Simulate an application-level save/flush error during quiesce_for_fork.
    SaveError,
    /// Simulate a driver that claims saved but refuses to close/exit its writer process.
    RefuseExit,
}

/// Real pinned-version session-capable Driver that persists turns & checkpoints atomically into
/// `<home_dir>/.karyon-state/session.json` and computes workspace digests at each quiescent turn
/// boundary. Can operate either via an OS child worker subprocess (`worker_bin`) or direct
/// supervised process handles.
pub struct PinnedSessionDriver {
    capsule_id: CapsuleId,
    epoch: Epoch,
    workspace_dir: PathBuf,
    home_dir: PathBuf,
    worker_bin: Option<PathBuf>,
    state: Arc<Mutex<PinnedDriverInner>>,
}

struct PinnedDriverInner {
    session_id: String,
    parent_session_id: Option<String>,
    turn_seq: u64,
    turns: Vec<TurnEntry>,
    last_valid_checkpoint: Option<DriverCheckpoint>,
    resident_child: Option<tokio::process::Child>,
    fault_mode: QuiesceFaultMode,
    writer_active: bool,
}

impl PinnedSessionDriver {
    pub fn new(ctx: DriverBootstrapCtx, worker_bin: Option<PathBuf>) -> Result<Self, DriverError> {
        let state_dir = ctx.home_dir.join(".karyon-state");
        fs::create_dir_all(&state_dir)?;
        fs::create_dir_all(&ctx.workspace_dir)?;

        let session_path = state_dir.join("session.json");
        let (session_id, parent_session_id, turn_seq, turns, last_valid_checkpoint) =
            if session_path.exists() {
                let raw = fs::read(&session_path)?;
                let loaded: SessionStateFile = serde_json::from_slice(&raw)?;
                if loaded.format_version != PINNED_SESSION_FORMAT_VERSION {
                    return Err(DriverError::InvalidCheckpoint(format!(
                        "unsupported session format '{}'",
                        loaded.format_version
                    )));
                }
                let (eff_sid, eff_parent_sid) = if loaded.owner_capsule_id == ctx.capsule_id.0 {
                    (loaded.session_id, loaded.parent_session_id)
                } else {
                    (
                        format!("sess_{}", ctx.capsule_id.0),
                        Some(loaded.session_id),
                    )
                };
                let ckpt = DriverCheckpoint {
                    driver_name: PINNED_DRIVER_NAME.to_owned(),
                    driver_version: PINNED_DRIVER_VERSION.to_owned(),
                    binary_version: PINNED_BINARY_VERSION.to_owned(),
                    session_format_version: loaded.format_version.clone(),
                    session_id: Some(eff_sid.clone()),
                    turn_seq: loaded.turn_seq,
                    workspace_digest: loaded.workspace_digest.clone(),
                    checkpoint_path: Some(".karyon-state/session.json".to_owned()),
                    sessionless: false,
                    saved_at_ms: now_ms(),
                };
                (
                    eff_sid,
                    eff_parent_sid,
                    loaded.turn_seq,
                    loaded.turns,
                    Some(ckpt),
                )
            } else {
                (
                    format!("sess_{}", ctx.capsule_id.0),
                    None,
                    0,
                    Vec::new(),
                    None,
                )
            };

        Ok(Self {
            capsule_id: ctx.capsule_id,
            epoch: ctx.epoch,
            workspace_dir: ctx.workspace_dir,
            home_dir: ctx.home_dir,
            worker_bin,
            state: Arc::new(Mutex::new(PinnedDriverInner {
                session_id,
                parent_session_id,
                turn_seq,
                turns,
                last_valid_checkpoint,
                resident_child: None,
                fault_mode: QuiesceFaultMode::Normal,
                writer_active: false,
            })),
        })
    }

    pub async fn set_fault_mode(&self, mode: QuiesceFaultMode) {
        let mut inner = self.state.lock().await;
        inner.fault_mode = mode;
    }

    pub async fn last_valid_checkpoint(&self) -> Option<DriverCheckpoint> {
        let inner = self.state.lock().await;
        inner.last_valid_checkpoint.clone()
    }

    pub fn load_persisted_session(&self) -> Result<SessionStateFile, DriverError> {
        let path = self.home_dir.join(".karyon-state/session.json");
        let raw = fs::read(path)?;
        Ok(serde_json::from_slice(&raw)?)
    }

    /// Runs one deterministic agent turn: optionally applies a workspace file write, persists
    /// session turn `k`, updates the lock/WAL marker, and keeps a lightweight resident process
    /// (if `worker_bin` is set) until `quiesce_for_fork` cleanly stops it.
    pub async fn run_turn(
        &self,
        prompt: &str,
        write_file: Option<(&str, &[u8])>,
    ) -> Result<TurnOutput, DriverError> {
        let mut inner = self.state.lock().await;
        inner.writer_active = true;

        // If configured with a real worker binary, ensure a resident child process is alive
        // holding an open handle in home_dir so quiesce_for_fork exercises real process shutdown.
        if let Some(bin) = &self.worker_bin
            && inner.resident_child.is_none()
        {
            let child = tokio::process::Command::new(bin)
                .arg("internal-driver-worker")
                .arg("--home")
                .arg(&self.home_dir)
                .arg("--workspace")
                .arg(&self.workspace_dir)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()?;
            inner.resident_child = Some(child);
        }

        if let Some((rel, bytes)) = write_file {
            write_atomic_under_root(&self.workspace_dir, rel, bytes)?;
        }

        let next_seq = inner.turn_seq + 1;
        let prev_tok = inner
            .last_valid_checkpoint
            .as_ref()
            .map(|c| c.workspace_digest.as_str());
        let ws_digest = compute_workspace_cut_token(&self.workspace_dir, prev_tok, write_file);
        let response = format!(
            "capsule={} session={} turn={} ack={}",
            self.capsule_id.0, inner.session_id, next_seq, prompt
        );
        let ts = now_ms();
        let entry = TurnEntry {
            turn_seq: next_seq,
            capsule_id: self.capsule_id.0.clone(),
            prompt: prompt.to_owned(),
            response: response.clone(),
            workspace_digest: ws_digest.clone(),
            timestamp_ms: ts,
        };
        inner.turn_seq = next_seq;
        inner.turns.push(entry);

        let doc = SessionStateFile {
            format_version: PINNED_SESSION_FORMAT_VERSION.to_owned(),
            driver_name: PINNED_DRIVER_NAME.to_owned(),
            driver_version: PINNED_DRIVER_VERSION.to_owned(),
            session_id: inner.session_id.clone(),
            parent_session_id: inner.parent_session_id.clone(),
            owner_capsule_id: self.capsule_id.0.clone(),
            turn_seq: inner.turn_seq,
            workspace_digest: ws_digest.clone(),
            turns: inner.turns.clone(),
        };
        persist_session_doc(&self.home_dir, &doc)?;

        inner.last_valid_checkpoint = Some(DriverCheckpoint {
            driver_name: PINNED_DRIVER_NAME.to_owned(),
            driver_version: PINNED_DRIVER_VERSION.to_owned(),
            binary_version: PINNED_BINARY_VERSION.to_owned(),
            session_format_version: PINNED_SESSION_FORMAT_VERSION.to_owned(),
            session_id: Some(inner.session_id.clone()),
            turn_seq: inner.turn_seq,
            workspace_digest: ws_digest.clone(),
            checkpoint_path: Some(".karyon-state/session.json".to_owned()),
            sessionless: false,
            saved_at_ms: ts,
        });
        inner.writer_active = false;

        Ok(TurnOutput {
            turn_seq: inner.turn_seq,
            session_id: inner.session_id.clone(),
            workspace_digest: ws_digest,
            response,
        })
    }

    /// Restores the parent driver after an aborted/timed-out Fork attempt using the last valid
    /// persisted checkpoint (ADR-0005, ADR-0006). Never seals an incomplete branch.
    pub async fn abort_and_recover_parent(&self) -> Result<DriverCheckpoint, DriverError> {
        let mut inner = self.state.lock().await;
        if let Some(mut child) = inner.resident_child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        inner.fault_mode = QuiesceFaultMode::Normal;
        inner.writer_active = false;

        let path = self.home_dir.join(".karyon-state/session.json");
        if path.exists() {
            let raw = fs::read(&path)?;
            let loaded: SessionStateFile = serde_json::from_slice(&raw)?;
            inner.session_id = loaded.session_id.clone();
            inner.parent_session_id = loaded.parent_session_id.clone();
            inner.turn_seq = loaded.turn_seq;
            inner.turns = loaded.turns;
            let ckpt = DriverCheckpoint {
                driver_name: PINNED_DRIVER_NAME.to_owned(),
                driver_version: PINNED_DRIVER_VERSION.to_owned(),
                binary_version: PINNED_BINARY_VERSION.to_owned(),
                session_format_version: loaded.format_version,
                session_id: Some(loaded.session_id),
                turn_seq: loaded.turn_seq,
                workspace_digest: loaded.workspace_digest,
                checkpoint_path: Some(".karyon-state/session.json".to_owned()),
                sessionless: false,
                saved_at_ms: now_ms(),
            };
            inner.last_valid_checkpoint = Some(ckpt.clone());
            Ok(ckpt)
        } else {
            let ws_digest = compute_workspace_cut_token(&self.workspace_dir, None, None);
            let ckpt = DriverCheckpoint {
                driver_name: PINNED_DRIVER_NAME.to_owned(),
                driver_version: PINNED_DRIVER_VERSION.to_owned(),
                binary_version: PINNED_BINARY_VERSION.to_owned(),
                session_format_version: PINNED_SESSION_FORMAT_VERSION.to_owned(),
                session_id: Some(inner.session_id.clone()),
                turn_seq: 0,
                workspace_digest: ws_digest,
                checkpoint_path: None,
                sessionless: false,
                saved_at_ms: now_ms(),
            };
            inner.last_valid_checkpoint = Some(ckpt.clone());
            Ok(ckpt)
        }
    }

    pub fn epoch(&self) -> Epoch {
        self.epoch
    }
}

#[async_trait]
impl AgentDriver for PinnedSessionDriver {
    fn name(&self) -> &str {
        PINNED_DRIVER_NAME
    }

    fn driver_version(&self) -> &str {
        PINNED_DRIVER_VERSION
    }

    fn binary_version(&self) -> &str {
        PINNED_BINARY_VERSION
    }

    fn session_format_version(&self) -> &str {
        PINNED_SESSION_FORMAT_VERSION
    }

    fn config_files(&self, _ctx: &DriverBootstrapCtx) -> BTreeMap<PathBuf, String> {
        let mut files = BTreeMap::new();
        files.insert(
            PathBuf::from(".karyon-state/driver.toml"),
            format!(
                "driver = \"{PINNED_DRIVER_NAME}\"\nversion = \"{PINNED_DRIVER_VERSION}\"\nformat = \"{PINNED_SESSION_FORMAT_VERSION}\"\n"
            ),
        );
        files
    }

    fn build_turn_command(
        &self,
        prompt: &str,
        resume_id: Option<&str>,
        _model: Option<&str>,
        ctx: &DriverBootstrapCtx,
    ) -> DriverCommand {
        let mut args = vec![
            "internal-driver-worker".to_owned(),
            "--prompt".to_owned(),
            prompt.to_owned(),
        ];
        if let Some(rid) = resume_id {
            args.push("--resume".to_owned());
            args.push(rid.to_owned());
        }
        DriverCommand {
            program: "karyon".to_owned(),
            args,
            cwd: ctx.workspace_dir.clone(),
            env: BTreeMap::new(),
        }
    }

    fn parse_output_line(&self, line: &str) -> Vec<KaryonAgentEvent> {
        if let Ok(evt) = serde_json::from_str::<KaryonAgentEvent>(line) {
            return vec![evt];
        }
        vec![KaryonAgentEvent::OutputText {
            text: line.to_owned(),
        }]
    }

    async fn quiesce_for_fork(&self, timeout: Duration) -> Result<DriverCheckpoint, DriverError> {
        let fut = async {
            let mut inner = self.state.lock().await;
            match inner.fault_mode {
                QuiesceFaultMode::HangMs(ms) => {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                }
                QuiesceFaultMode::SaveError => {
                    return Err(DriverError::CheckpointSaveFailed(
                        "injected checkpoint write/fsync failure".into(),
                    ));
                }
                QuiesceFaultMode::RefuseExit => {
                    return Err(DriverError::WriterNotDrained(
                        "injected resident writer refused clean exit".into(),
                    ));
                }
                QuiesceFaultMode::Normal => {}
            }

            if inner.writer_active {
                return Err(DriverError::WriterNotDrained(
                    "driver writer still active at quiesce boundary".into(),
                ));
            }

            // If a real child worker process is running, ask it cleanly to flush & exit and wait
            // for exit status 0; never substitute SIGKILL for a confirmed checkpoint save!
            if let Some(mut child) = inner.resident_child.take() {
                use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as TokioBufReader};
                if let Some(mut stdin) = child.stdin.take() {
                    stdin.write_all(b"{\"cmd\":\"quiesce\"}\n").await?;
                    stdin.flush().await?;
                }
                if let Some(stdout) = child.stdout.take() {
                    let mut lines = TokioBufReader::new(stdout).lines();
                    let ack = lines.next_line().await?;
                    if !ack.as_deref().is_some_and(|l| l.contains("\"quiesced\"")) {
                        inner.resident_child = Some(child);
                        return Err(DriverError::CheckpointSaveFailed(format!(
                            "missing quiesced ack from driver worker: {ack:?}"
                        )));
                    }
                }
                let status = child.wait().await?;
                if !status.success() {
                    return Err(DriverError::WriterNotDrained(format!(
                        "resident driver exited non-zero: {status}"
                    )));
                }
            }

            // Reuse an already-verified, durably persisted turn-end checkpoint in O(1) without
            // scanning or hashing the workspace tree on the Fork critical path.
            if let Some(existing) = &inner.last_valid_checkpoint
                && existing.turn_seq == inner.turn_seq
                && self.home_dir.join(".karyon-state/session.json").exists()
            {
                return Ok(existing.clone());
            }

            let prev_tok = inner
                .last_valid_checkpoint
                .as_ref()
                .map(|c| c.workspace_digest.as_str());
            let ws_digest = compute_workspace_cut_token(&self.workspace_dir, prev_tok, None);

            let doc = SessionStateFile {
                format_version: PINNED_SESSION_FORMAT_VERSION.to_owned(),
                driver_name: PINNED_DRIVER_NAME.to_owned(),
                driver_version: PINNED_DRIVER_VERSION.to_owned(),
                session_id: inner.session_id.clone(),
                parent_session_id: inner.parent_session_id.clone(),
                owner_capsule_id: self.capsule_id.0.clone(),
                turn_seq: inner.turn_seq,
                workspace_digest: ws_digest.clone(),
                turns: inner.turns.clone(),
            };
            persist_session_doc(&self.home_dir, &doc)?;

            let ckpt = DriverCheckpoint {
                driver_name: PINNED_DRIVER_NAME.to_owned(),
                driver_version: PINNED_DRIVER_VERSION.to_owned(),
                binary_version: PINNED_BINARY_VERSION.to_owned(),
                session_format_version: PINNED_SESSION_FORMAT_VERSION.to_owned(),
                session_id: Some(inner.session_id.clone()),
                turn_seq: inner.turn_seq,
                workspace_digest: ws_digest,
                checkpoint_path: Some(".karyon-state/session.json".to_owned()),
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
        if saved.sessionless {
            return Err(DriverError::InvalidCheckpoint(
                "cannot resume sessionless checkpoint into PinnedSessionDriver".into(),
            ));
        }
        if saved.session_format_version != PINNED_SESSION_FORMAT_VERSION {
            return Err(DriverError::InvalidCheckpoint(format!(
                "incompatible session format '{}'",
                saved.session_format_version
            )));
        }
        let session_path = branch.home_dir.join(".karyon-state/session.json");
        let raw = fs::read(&session_path).map_err(|e| {
            DriverError::InvalidCheckpoint(format!(
                "missing persisted session at {}: {e}",
                session_path.display()
            ))
        })?;
        let mut loaded: SessionStateFile = serde_json::from_slice(&raw)?;
        if loaded.turn_seq != saved.turn_seq {
            return Err(DriverError::InvalidCheckpoint(format!(
                "session turn_seq mismatch: file {} vs checkpoint {}",
                loaded.turn_seq, saved.turn_seq
            )));
        }

        // Branch-specific independent session identity: deterministically derived from the
        // target branch's CapsuleId and persisted into the branch's own upper layer on its first
        // post-Fork write (pre-turn state is already durably preserved in the sealed lower layer).
        let is_same_owner = loaded.owner_capsule_id == branch.capsule_id.0;
        let new_session_id = if is_same_owner {
            loaded.session_id.clone()
        } else {
            let parent_sid = loaded.session_id.clone();
            loaded.parent_session_id = Some(parent_sid);
            loaded.owner_capsule_id = branch.capsule_id.0.clone();
            loaded.session_id = format!("sess_{}", branch.capsule_id.0);
            loaded.session_id.clone()
        };

        let mut inner = self.state.lock().await;
        inner.session_id = new_session_id.clone();
        inner.parent_session_id = loaded.parent_session_id;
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

/// Sessionless `exec` driver that explicitly reports `sessionless: true` at Fork checkpoints.
pub struct ExecSessionlessDriver {
    workspace_dir: PathBuf,
}

impl ExecSessionlessDriver {
    pub fn new(workspace_dir: PathBuf) -> Self {
        Self { workspace_dir }
    }
}

#[async_trait]
impl AgentDriver for ExecSessionlessDriver {
    fn name(&self) -> &str {
        "exec"
    }

    fn driver_version(&self) -> &str {
        "0.1.0"
    }

    fn binary_version(&self) -> &str {
        "exec-builtin"
    }

    fn session_format_version(&self) -> &str {
        "none"
    }

    fn config_files(&self, _ctx: &DriverBootstrapCtx) -> BTreeMap<PathBuf, String> {
        BTreeMap::new()
    }

    fn build_turn_command(
        &self,
        prompt: &str,
        _resume_id: Option<&str>,
        _model: Option<&str>,
        ctx: &DriverBootstrapCtx,
    ) -> DriverCommand {
        DriverCommand {
            program: "/bin/sh".to_owned(),
            args: vec!["-lc".to_owned(), prompt.to_owned()],
            cwd: ctx.workspace_dir.clone(),
            env: BTreeMap::new(),
        }
    }

    fn parse_output_line(&self, line: &str) -> Vec<KaryonAgentEvent> {
        vec![KaryonAgentEvent::OutputText {
            text: line.to_owned(),
        }]
    }

    async fn quiesce_for_fork(&self, _timeout: Duration) -> Result<DriverCheckpoint, DriverError> {
        let ws_digest = compute_workspace_cut_token(&self.workspace_dir, None, None);
        Ok(DriverCheckpoint {
            driver_name: "exec".to_owned(),
            driver_version: "0.1.0".to_owned(),
            binary_version: "exec-builtin".to_owned(),
            session_format_version: "none".to_owned(),
            session_id: None,
            turn_seq: 0,
            workspace_digest: ws_digest,
            checkpoint_path: None,
            sessionless: true,
            saved_at_ms: now_ms(),
        })
    }

    async fn resume(
        &self,
        saved: &DriverCheckpoint,
        branch: &BranchContext,
    ) -> Result<DriverSession, DriverError> {
        Ok(DriverSession {
            capsule_id: branch.capsule_id.clone(),
            session_id: format!("exec_{}", branch.capsule_id.0),
            turn_seq: 0,
            checkpoint: saved.clone(),
        })
    }
}

/// Entrypoint invoked by `karyon internal-driver-worker` when running as a real resident child
/// process supervised by `internal-shim` / `PinnedSessionDriver`.
pub fn run_worker_stdio_loop(home_dir: &Path, _workspace_dir: &Path) -> Result<(), DriverError> {
    let lock_path = home_dir.join(".karyon-state/worker.lock");
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut lock_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&lock_path)?;
    writeln!(lock_file, "pid={}", std::process::id())?;
    lock_file.sync_all()?;

    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line_res in BufReader::new(stdin.lock()).lines() {
        let line = line_res?;
        if line.contains("\"quiesce\"") {
            lock_file.sync_all()?;
            drop(lock_file);
            let _ = fs::remove_file(&lock_path);
            writeln!(stdout, "{{\"event\":\"quiesced\"}}")?;
            stdout.flush()?;
            return Ok(());
        }
    }
    Ok(())
}

fn persist_session_doc(home_dir: &Path, doc: &SessionStateFile) -> Result<(), DriverError> {
    let state_dir = home_dir.join(".karyon-state");
    fs::create_dir_all(&state_dir)?;
    let bytes = serde_json::to_vec_pretty(doc)?;
    let final_path = state_dir.join("session.json");
    write_atomic_synced(&final_path, &bytes)?;
    Ok(())
}

pub fn write_atomic_synced(dest: &Path, bytes: &[u8]) -> Result<(), DriverError> {
    let parent = dest
        .parent()
        .ok_or_else(|| DriverError::CheckpointSaveFailed("missing parent directory".into()))?;
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(
        ".{}.tmp-{}",
        dest.file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "file".to_owned()),
        uuid::Uuid::new_v4()
    ));
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, dest)?;
    #[cfg(unix)]
    {
        let d = File::open(parent)?;
        d.sync_all()?;
    }
    Ok(())
}

/// O(1) Fork/turn workspace cut token that avoids recursive directory scanning or full-file
/// SHA-256 reads on the hot path (independent of repo size).
///
/// - When `write_op` is `Some((rel, bytes))`, hashes `(prev_token, rel, bytes)` so independent
///   branches with different writes produce distinct tokens immediately.
/// - When `write_op` is `None`, reuses `prev_token` if present (preserving `StallDetector`
///   identical-turn detection) or derives a cheap root-directory metadata token.
pub fn compute_workspace_cut_token(
    root: &Path,
    prev_token: Option<&str>,
    write_op: Option<(&str, &[u8])>,
) -> String {
    if let Some((rel, bytes)) = write_op {
        let mut hasher = Sha256::new();
        hasher.update(b"karyon-ws-cut-v2\0");
        if let Some(prev) = prev_token {
            hasher.update(prev.as_bytes());
        }
        hasher.update(b"\0");
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
        return format!("cut:{}", hex::encode(hasher.finalize()));
    }
    if let Some(prev) = prev_token {
        return prev.to_owned();
    }
    let mut hasher = Sha256::new();
    hasher.update(b"karyon-ws-cut-init-v2\0");
    if let Ok(meta) = fs::metadata(root)
        && let Ok(mtime) = meta.modified()
        && let Ok(dur) = mtime.duration_since(UNIX_EPOCH)
    {
        hasher.update(dur.as_nanos().to_le_bytes());
    }
    format!("cut:{}", hex::encode(hasher.finalize()))
}

pub fn compute_dir_digest(root: &Path) -> Result<String, DriverError> {
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    if root.exists() {
        collect_files(root, root, &mut entries)?;
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut hasher = Sha256::new();
    hasher.update(b"karyon-dir-digest-v1\0");
    for (rel, content) in entries {
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        hasher.update((content.len() as u64).to_le_bytes());
        hasher.update(&content);
    }
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

fn collect_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), DriverError> {
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_dir() {
            collect_files(root, &path, out)?;
        } else if ft.is_file() {
            let rel = path
                .strip_prefix(root)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            let bytes = fs::read(&path)?;
            out.push((rel, bytes));
        }
    }
    Ok(())
}

/// Atomically writes `bytes` to relative path `rel` strictly inside `root`, pinning every
/// directory component by descriptor (`openat` + `O_DIRECTORY | O_NOFOLLOW` on Unix) so
/// absolute paths, `..`, symlinked parent directories, symlink leaves, and concurrent renames
/// can NEVER write outside `root` (K01).
pub fn write_atomic_under_root(root: &Path, rel: &str, bytes: &[u8]) -> Result<(), DriverError> {
    use std::path::Component;
    if rel.trim().is_empty() || rel.contains('\0') {
        return Err(DriverError::TurnFailed(format!("unsafe relative path '{rel}'")));
    }
    let mut segments: Vec<std::ffi::OsString> = Vec::new();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(seg) => segments.push(seg.to_os_string()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(DriverError::TurnFailed(format!("unsafe relative path '{rel}'")));
            }
        }
    }
    if segments.is_empty() {
        return Err(DriverError::TurnFailed(format!("unsafe relative path '{rel}'")));
    }

    fs::create_dir_all(root)?;

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;

        let root_c = CString::new(root.as_os_str().as_bytes())
            .map_err(|_| DriverError::TurnFailed("NUL in root path".into()))?;
        // SAFETY: `root_c` is a valid NUL-terminated path.
        let root_raw = unsafe {
            libc::open(
                root_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if root_raw < 0 {
            return Err(DriverError::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: Kernel returned a newly owned directory FD.
        let mut dir_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };

        let (leaf_seg, parent_segs) = segments
            .split_last()
            .ok_or_else(|| DriverError::TurnFailed(format!("unsafe relative path '{rel}'")))?;

        for seg in parent_segs {
            let seg_c = CString::new(seg.as_bytes())
                .map_err(|_| DriverError::TurnFailed(format!("unsafe relative path '{rel}'")))?;
            let open_flags =
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            // SAFETY: Valid dirfd and NUL-terminated single path component.
            let mut next_raw = unsafe { libc::openat(dir_fd.as_raw_fd(), seg_c.as_ptr(), open_flags) };
            if next_raw < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOENT) {
                    // SAFETY: Valid dirfd and single path component.
                    let mk = unsafe { libc::mkdirat(dir_fd.as_raw_fd(), seg_c.as_ptr(), 0o755) };
                    if mk != 0 {
                        let mk_err = std::io::Error::last_os_error();
                        if mk_err.raw_os_error() != Some(libc::EEXIST) {
                            return Err(DriverError::Io(mk_err));
                        }
                    }
                    // SAFETY: Re-open with O_DIRECTORY | O_NOFOLLOW to defeat TOCTOU symlink swap.
                    next_raw = unsafe { libc::openat(dir_fd.as_raw_fd(), seg_c.as_ptr(), open_flags) };
                } else if err.raw_os_error() == Some(libc::ELOOP)
                    || err.raw_os_error() == Some(libc::ENOTDIR)
                {
                    return Err(DriverError::TurnFailed(format!(
                        "path '{rel}' traverses symlink or non-directory"
                    )));
                } else {
                    return Err(DriverError::Io(err));
                }
            }
            if next_raw < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ELOOP)
                    || err.raw_os_error() == Some(libc::ENOTDIR)
                {
                    return Err(DriverError::TurnFailed(format!(
                        "path '{rel}' traverses symlink or non-directory"
                    )));
                }
                return Err(DriverError::Io(err));
            }
            // SAFETY: Kernel returned a newly owned directory FD.
            dir_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
        }

        let leaf_c = CString::new(leaf_seg.as_bytes())
            .map_err(|_| DriverError::TurnFailed(format!("unsafe relative path '{rel}'")))?;

        // Reject if leaf already exists as a symlink or directory.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: Valid dirfd, single component, and stat buffer.
        let st_rc = unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                leaf_c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if st_rc == 0 {
            let ftype = st.st_mode & libc::S_IFMT;
            if ftype == libc::S_IFLNK || ftype == libc::S_IFDIR {
                return Err(DriverError::TurnFailed(format!(
                    "refusing to overwrite symlink or directory at '{rel}'"
                )));
            }
        }

        let tmp_name = format!(
            ".{}.tmp-{}",
            leaf_seg.to_string_lossy(),
            uuid::Uuid::new_v4().simple()
        );
        let tmp_c = CString::new(tmp_name.as_bytes())
            .map_err(|_| DriverError::TurnFailed("NUL in temp filename".into()))?;
        // SAFETY: Valid dirfd and unique temp filename with O_EXCL | O_NOFOLLOW.
        let tmp_raw = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                tmp_c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o644,
            )
        };
        if tmp_raw < 0 {
            return Err(DriverError::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: Kernel returned a newly owned regular file FD.
        let mut tmp_file = unsafe { File::from_raw_fd(tmp_raw) };
        if let Err(e) = tmp_file.write_all(bytes).and_then(|()| tmp_file.sync_all()) {
            drop(tmp_file);
            unsafe {
                let _ = libc::unlinkat(dir_fd.as_raw_fd(), tmp_c.as_ptr(), 0);
            }
            return Err(DriverError::Io(e));
        }
        drop(tmp_file);

        // SAFETY: Atomic same-directory rename anchored to verified `dir_fd`.
        let rn = unsafe {
            libc::renameat(
                dir_fd.as_raw_fd(),
                tmp_c.as_ptr(),
                dir_fd.as_raw_fd(),
                leaf_c.as_ptr(),
            )
        };
        if rn != 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                let _ = libc::unlinkat(dir_fd.as_raw_fd(), tmp_c.as_ptr(), 0);
            }
            return Err(DriverError::Io(err));
        }
        // SAFETY: Valid directory FD.
        unsafe {
            let _ = libc::fsync(dir_fd.as_raw_fd());
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let mut cur = root.to_path_buf();
        let (leaf_seg, parent_segs) = segments
            .split_last()
            .ok_or_else(|| DriverError::TurnFailed(format!("unsafe relative path '{rel}'")))?;
        for seg in parent_segs {
            cur.push(seg);
            if let Ok(meta) = fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(DriverError::TurnFailed(format!(
                        "path '{rel}' traverses symlink or non-directory"
                    )));
                }
            } else {
                fs::create_dir(&cur)?;
            }
        }
        cur.push(leaf_seg);
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && (meta.file_type().is_symlink() || meta.is_dir())
        {
            return Err(DriverError::TurnFailed(format!(
                "refusing to overwrite symlink or directory at '{rel}'"
            )));
        }
        write_atomic_synced(&cur, bytes)
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
