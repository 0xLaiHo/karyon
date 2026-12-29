use crate::session_driver::{
    BranchContext, DriverBootstrapCtx, DriverCommand, DriverSession, QuiesceFaultMode,
    SessionStateFile, TurnEntry, TurnOutput, compute_workspace_cut_token, write_atomic_synced,
};
use crate::{AgentDriver, DriverError};
use async_trait::async_trait;
use karyon_schema::{CapsuleId, DriverCheckpoint, KaryonAgentEvent};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

pub const ACP_DRIVER_NAME: &str = "acp-jsonl";
pub const ACP_DRIVER_VERSION: &str = "0.1.0";
pub const ACP_BINARY_VERSION: &str = "acp-jsonl-1.0";
pub const ACP_SESSION_FORMAT_VERSION: &str = "acp.jsonl.v1";

/// Built-in Agent Client Protocol (ACP) JSONL driver (ADR-0005).
///
/// Supports structured JSONL event streaming, atomic turn-end checkpointing, clean
/// timeout/save-error abort + parent recovery, and branch-independent `resume`.
pub struct AcpJsonlDriver {
    capsule_id: CapsuleId,
    workspace_dir: PathBuf,
    home_dir: PathBuf,
    binary: String,
    state: Arc<Mutex<AcpDriverInner>>,
}

struct AcpDriverInner {
    session_id: String,
    parent_session_id: Option<String>,
    turn_seq: u64,
    turns: Vec<TurnEntry>,
    last_valid_checkpoint: Option<DriverCheckpoint>,
    fault_mode: QuiesceFaultMode,
}

impl AcpJsonlDriver {
    pub fn new(ctx: DriverBootstrapCtx, binary: impl Into<String>) -> Result<Self, DriverError> {
        let state_dir = ctx.home_dir.join(".karyon-state");
        fs::create_dir_all(&state_dir)?;
        fs::create_dir_all(&ctx.workspace_dir)?;

        let ckpt_path = state_dir.join("acp-session.json");
        let (session_id, parent_session_id, turn_seq, turns, last_valid_checkpoint) =
            if ckpt_path.exists() {
                let raw = fs::read(&ckpt_path)?;
                let loaded: SessionStateFile = serde_json::from_slice(&raw)?;
                if loaded.format_version != ACP_SESSION_FORMAT_VERSION {
                    return Err(DriverError::InvalidCheckpoint(format!(
                        "unsupported ACP session format '{}'",
                        loaded.format_version
                    )));
                }
                let (sid, psid) = if loaded.owner_capsule_id == ctx.capsule_id.0 {
                    (loaded.session_id, loaded.parent_session_id)
                } else {
                    (
                        format!("acp_{}", ctx.capsule_id.0),
                        Some(loaded.session_id),
                    )
                };
                let ckpt = DriverCheckpoint {
                    driver_name: ACP_DRIVER_NAME.to_owned(),
                    driver_version: ACP_DRIVER_VERSION.to_owned(),
                    binary_version: ACP_BINARY_VERSION.to_owned(),
                    session_format_version: loaded.format_version,
                    session_id: Some(sid.clone()),
                    turn_seq: loaded.turn_seq,
                    workspace_digest: loaded.workspace_digest,
                    checkpoint_path: Some(".karyon-state/acp-session.json".to_owned()),
                    sessionless: false,
                    saved_at_ms: now_ms(),
                };
                (sid, psid, loaded.turn_seq, loaded.turns, Some(ckpt))
            } else {
                (
                    format!("acp_{}", ctx.capsule_id.0),
                    None,
                    0,
                    Vec::new(),
                    None,
                )
            };

        Ok(Self {
            capsule_id: ctx.capsule_id,
            workspace_dir: ctx.workspace_dir,
            home_dir: ctx.home_dir,
            binary: binary.into(),
            state: Arc::new(Mutex::new(AcpDriverInner {
                session_id,
                parent_session_id,
                turn_seq,
                turns,
                last_valid_checkpoint,
                fault_mode: QuiesceFaultMode::Normal,
            })),
        })
    }

    pub async fn set_fault_mode(&self, mode: QuiesceFaultMode) {
        self.state.lock().await.fault_mode = mode;
    }

    pub async fn run_turn(
        &self,
        prompt: &str,
        write_file: Option<(&str, &[u8])>,
    ) -> Result<TurnOutput, DriverError> {
        let mut inner = self.state.lock().await;
        if let Some((rel, bytes)) = write_file {
            let dest = self.workspace_dir.join(rel);
            write_atomic_synced(&dest, bytes)?;
        }
        let next_seq = inner.turn_seq + 1;
        let prev_tok = inner
            .last_valid_checkpoint
            .as_ref()
            .map(|c| c.workspace_digest.as_str());
        let ws_digest = compute_workspace_cut_token(&self.workspace_dir, prev_tok, write_file);
        let response = format!(
            "acp capsule={} session={} turn={} prompt={}",
            self.capsule_id.0, inner.session_id, next_seq, prompt
        );
        let ts = now_ms();
        inner.turn_seq = next_seq;
        inner.turns.push(TurnEntry {
            turn_seq: next_seq,
            capsule_id: self.capsule_id.0.clone(),
            prompt: prompt.to_owned(),
            response: response.clone(),
            workspace_digest: ws_digest.clone(),
            timestamp_ms: ts,
        });

        let doc = SessionStateFile {
            format_version: ACP_SESSION_FORMAT_VERSION.to_owned(),
            driver_name: ACP_DRIVER_NAME.to_owned(),
            driver_version: ACP_DRIVER_VERSION.to_owned(),
            session_id: inner.session_id.clone(),
            parent_session_id: inner.parent_session_id.clone(),
            owner_capsule_id: self.capsule_id.0.clone(),
            turn_seq: inner.turn_seq,
            workspace_digest: ws_digest.clone(),
            turns: inner.turns.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&doc)?;
        write_atomic_synced(&self.home_dir.join(".karyon-state/acp-session.json"), &bytes)?;

        inner.last_valid_checkpoint = Some(DriverCheckpoint {
            driver_name: ACP_DRIVER_NAME.to_owned(),
            driver_version: ACP_DRIVER_VERSION.to_owned(),
            binary_version: ACP_BINARY_VERSION.to_owned(),
            session_format_version: ACP_SESSION_FORMAT_VERSION.to_owned(),
            session_id: Some(inner.session_id.clone()),
            turn_seq: inner.turn_seq,
            workspace_digest: ws_digest.clone(),
            checkpoint_path: Some(".karyon-state/acp-session.json".to_owned()),
            sessionless: false,
            saved_at_ms: ts,
        });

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
        let path = self.home_dir.join(".karyon-state/acp-session.json");
        if path.exists() {
            let loaded: SessionStateFile = serde_json::from_slice(&fs::read(&path)?)?;
            inner.session_id = loaded.session_id.clone();
            inner.parent_session_id = loaded.parent_session_id;
            inner.turn_seq = loaded.turn_seq;
            inner.turns = loaded.turns;
            let ckpt = DriverCheckpoint {
                driver_name: ACP_DRIVER_NAME.to_owned(),
                driver_version: ACP_DRIVER_VERSION.to_owned(),
                binary_version: ACP_BINARY_VERSION.to_owned(),
                session_format_version: loaded.format_version,
                session_id: Some(loaded.session_id),
                turn_seq: loaded.turn_seq,
                workspace_digest: loaded.workspace_digest,
                checkpoint_path: Some(".karyon-state/acp-session.json".to_owned()),
                sessionless: false,
                saved_at_ms: now_ms(),
            };
            inner.last_valid_checkpoint = Some(ckpt.clone());
            Ok(ckpt)
        } else {
            let ckpt = DriverCheckpoint {
                driver_name: ACP_DRIVER_NAME.to_owned(),
                driver_version: ACP_DRIVER_VERSION.to_owned(),
                binary_version: ACP_BINARY_VERSION.to_owned(),
                session_format_version: ACP_SESSION_FORMAT_VERSION.to_owned(),
                session_id: Some(inner.session_id.clone()),
                turn_seq: 0,
                workspace_digest: compute_workspace_cut_token(&self.workspace_dir, None, None),
                checkpoint_path: None,
                sessionless: false,
                saved_at_ms: now_ms(),
            };
            inner.last_valid_checkpoint = Some(ckpt.clone());
            Ok(ckpt)
        }
    }
}

/// Extracts an emitted session identifier from a JSONL driver output line (supporting Claude
/// `stream-json`, Codex/OpenCode JSONL `session_id`/`sessionId`/`thread_id`, and ACP `checkpoint`).
pub fn extract_session_id_from_line(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() || !trimmed.starts_with('{') {
        return None;
    }
    let val: Value = serde_json::from_str(trimmed).ok()?;
    val.get("session_id")
        .or_else(|| val.get("sessionId"))
        .or_else(|| val.get("thread_id"))
        .or_else(|| val.get("session").and_then(|s| s.get("id")))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Parses one ACP / Claude `stream-json` / Codex JSONL stdout line into normalized `KaryonAgentEvent` items.
pub fn parse_acp_jsonl_line(line: &str) -> Vec<KaryonAgentEvent> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if let Ok(evt) = serde_json::from_str::<KaryonAgentEvent>(trimmed) {
        return vec![evt];
    }
    if let Ok(val) = serde_json::from_str::<Value>(trimmed)
        && let Some(kind) = val.get("type").and_then(Value::as_str)
    {
        match kind {
            "turn_started" => {
                return vec![KaryonAgentEvent::TurnStarted {
                    turn_seq: val.get("turn_seq").and_then(Value::as_u64).unwrap_or(0),
                    prompt: val
                        .get("prompt")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned(),
                }];
            }
            "text" | "assistant" | "output_text" | "result" => {
                let text = val
                    .get("text")
                    .or_else(|| val.get("content"))
                    .or_else(|| val.get("result"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                if !text.is_empty() {
                    return vec![KaryonAgentEvent::OutputText { text }];
                }
                return Vec::new();
            }
            "tool_error" => {
                return vec![KaryonAgentEvent::ToolError {
                    tool: val
                        .get("tool")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_owned(),
                    command: val
                        .get("command")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned(),
                    error_fingerprint: val
                        .get("error_fingerprint")
                        .or_else(|| val.get("error"))
                        .and_then(Value::as_str)
                        .unwrap_or("unknown_error")
                        .to_owned(),
                }];
            }
            "tool_result" if val.get("is_error").and_then(Value::as_bool) == Some(true) => {
                return vec![KaryonAgentEvent::ToolError {
                    tool: val
                        .get("tool")
                        .or_else(|| val.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or("tool")
                        .to_owned(),
                    command: val
                        .get("command")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned(),
                    error_fingerprint: val
                        .get("error_fingerprint")
                        .or_else(|| val.get("error"))
                        .or_else(|| val.get("content"))
                        .and_then(Value::as_str)
                        .unwrap_or("tool_error")
                        .to_owned(),
                }];
            }
            "stall_detected" => {
                return vec![KaryonAgentEvent::StallDetected {
                    reason: val
                        .get("reason")
                        .and_then(Value::as_str)
                        .unwrap_or("stall detected")
                        .to_owned(),
                }];
            }
            "turn_completed" => {
                return vec![KaryonAgentEvent::TurnCompleted {
                    turn_seq: val.get("turn_seq").and_then(Value::as_u64).unwrap_or(0),
                    workspace_digest: val
                        .get("workspace_digest")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned(),
                }];
            }
            "checkpoint" | "system" => {
                if let Some(sid) = extract_session_id_from_line(trimmed) {
                    return vec![KaryonAgentEvent::CheckpointSaved {
                        turn_seq: val.get("turn_seq").and_then(Value::as_u64).unwrap_or(0),
                        session_id: Some(sid),
                    }];
                }
                if kind == "checkpoint" {
                    return vec![KaryonAgentEvent::CheckpointSaved {
                        turn_seq: val.get("turn_seq").and_then(Value::as_u64).unwrap_or(0),
                        session_id: None,
                    }];
                }
                return Vec::new();
            }
            _ => {}
        }
    }
    vec![KaryonAgentEvent::OutputText {
        text: trimmed.to_owned(),
    }]
}

#[async_trait]
impl AgentDriver for AcpJsonlDriver {
    fn name(&self) -> &str {
        ACP_DRIVER_NAME
    }

    fn driver_version(&self) -> &str {
        ACP_DRIVER_VERSION
    }

    fn binary_version(&self) -> &str {
        ACP_BINARY_VERSION
    }

    fn session_format_version(&self) -> &str {
        ACP_SESSION_FORMAT_VERSION
    }

    fn config_files(&self, ctx: &DriverBootstrapCtx) -> BTreeMap<PathBuf, String> {
        let mut files = BTreeMap::new();
        files.insert(
            PathBuf::from(".karyon-acp/agent.json"),
            format!(
                "{{\"protocol\":\"acp-jsonl-v1\",\"capsuleId\":\"{}\"}}",
                ctx.capsule_id.0
            ),
        );
        files
    }

    fn build_turn_command(
        &self,
        prompt: &str,
        resume_id: Option<&str>,
        model: Option<&str>,
        ctx: &DriverBootstrapCtx,
    ) -> DriverCommand {
        let mut args = vec!["--acp".to_owned(), "--prompt".to_owned(), prompt.to_owned()];
        if let Some(rid) = resume_id {
            args.push("--resume".to_owned());
            args.push(rid.to_owned());
        }
        if let Some(m) = model {
            args.push("--model".to_owned());
            args.push(m.to_owned());
        }
        DriverCommand {
            program: self.binary.clone(),
            args,
            cwd: ctx.workspace_dir.clone(),
            env: BTreeMap::new(),
        }
    }

    fn parse_output_line(&self, line: &str) -> Vec<KaryonAgentEvent> {
        parse_acp_jsonl_line(line)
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
                        "ACP checkpoint save failed".into(),
                    ));
                }
                QuiesceFaultMode::RefuseExit => {
                    return Err(DriverError::WriterNotDrained(
                        "ACP writer process refused clean exit".into(),
                    ));
                }
                QuiesceFaultMode::Normal => {}
            }

            let prev_tok = inner
                .last_valid_checkpoint
                .as_ref()
                .map(|c| c.workspace_digest.as_str());
            let ws_digest = compute_workspace_cut_token(&self.workspace_dir, prev_tok, None);
            let doc = SessionStateFile {
                format_version: ACP_SESSION_FORMAT_VERSION.to_owned(),
                driver_name: ACP_DRIVER_NAME.to_owned(),
                driver_version: ACP_DRIVER_VERSION.to_owned(),
                session_id: inner.session_id.clone(),
                parent_session_id: inner.parent_session_id.clone(),
                owner_capsule_id: self.capsule_id.0.clone(),
                turn_seq: inner.turn_seq,
                workspace_digest: ws_digest.clone(),
                turns: inner.turns.clone(),
            };
            let bytes = serde_json::to_vec_pretty(&doc)?;
            write_atomic_synced(&self.home_dir.join(".karyon-state/acp-session.json"), &bytes)?;

            let ckpt = DriverCheckpoint {
                driver_name: ACP_DRIVER_NAME.to_owned(),
                driver_version: ACP_DRIVER_VERSION.to_owned(),
                binary_version: ACP_BINARY_VERSION.to_owned(),
                session_format_version: ACP_SESSION_FORMAT_VERSION.to_owned(),
                session_id: Some(inner.session_id.clone()),
                turn_seq: inner.turn_seq,
                workspace_digest: ws_digest,
                checkpoint_path: Some(".karyon-state/acp-session.json".to_owned()),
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
        if saved.sessionless || saved.session_format_version != ACP_SESSION_FORMAT_VERSION {
            return Err(DriverError::InvalidCheckpoint(format!(
                "incompatible ACP checkpoint format '{}'",
                saved.session_format_version
            )));
        }
        let session_path = branch.home_dir.join(".karyon-state/acp-session.json");
        let mut loaded: SessionStateFile = serde_json::from_slice(&fs::read(&session_path)?)?;
        if loaded.turn_seq != saved.turn_seq {
            return Err(DriverError::InvalidCheckpoint(format!(
                "ACP turn_seq mismatch: file {} vs checkpoint {}",
                loaded.turn_seq, saved.turn_seq
            )));
        }

        let new_session_id = if loaded.owner_capsule_id == branch.capsule_id.0 {
            loaded.session_id.clone()
        } else {
            loaded.parent_session_id = Some(loaded.session_id.clone());
            loaded.owner_capsule_id = branch.capsule_id.0.clone();
            loaded.session_id = format!("acp_{}", branch.capsule_id.0);
            let bytes = serde_json::to_vec_pretty(&loaded)?;
            write_atomic_synced(&session_path, &bytes)?;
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

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
