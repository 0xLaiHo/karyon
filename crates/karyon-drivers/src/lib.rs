#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod acp_jsonl;
pub mod installer;
pub mod manifest;
pub mod session_driver;
pub mod stall;

pub use acp_jsonl::{
    ACP_BINARY_VERSION, ACP_DRIVER_NAME, ACP_DRIVER_VERSION, ACP_SESSION_FORMAT_VERSION,
    AcpJsonlDriver, extract_session_id_from_line, parse_acp_jsonl_line,
};
pub use installer::{DriverInstaller, InstalledDriver};
pub use manifest::{
    DEFAULT_SYSTEM_DRIVERS_DIR, DeclarativeDriver, DriverManager, DriverManifest, ForkStrategy,
    SubprocessTurnResult,
};
pub use session_driver::{
    BranchContext, DriverBootstrapCtx, DriverCommand, DriverSession, ExecSessionlessDriver,
    PinnedSessionDriver, QuiesceFaultMode, SessionStateFile, TurnOutput, run_worker_stdio_loop,
    write_atomic_under_root,
};
pub use stall::{
    DEFAULT_IDENTICAL_TURN_THRESHOLD, DEFAULT_STALL_WINDOW_SIZE, DEFAULT_TOOL_ERROR_THRESHOLD,
    StallDetector,
};

use async_trait::async_trait;
use karyon_schema::{DriverCheckpoint, KaryonAgentEvent};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DriverError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("driver '{0}' not found")]
    DriverNotFound(String),
    #[error("invalid driver manifest: {0}")]
    InvalidManifest(String),
    #[error("checksum mismatch installing driver '{driver}': expected {expected}, got {actual}")]
    ChecksumMismatch {
        driver: String,
        expected: String,
        actual: String,
    },
    #[error("driver '{driver}' does not support resumable session Fork checkpoints")]
    SessionForkUnsupported { driver: String },
    #[error("quiesce_for_fork timed out after {timeout_ms} ms; parent must abort and recover")]
    QuiesceTimeout { timeout_ms: u64 },
    #[error("driver failed to save checkpoint cleanly: {0}")]
    CheckpointSaveFailed(String),
    #[error("driver writer process did not exit cleanly: {0}")]
    WriterNotDrained(String),
    #[error("checkpoint incompatible or missing: {0}")]
    InvalidCheckpoint(String),
    #[error("driver turn failed: {0}")]
    TurnFailed(String),
}

/// Adapter contract between Karyon's turn/fork lifecycle and a specific agent harness (ADR-0005).
/// An instance is bound to a single Capsule, shim, and session.
#[async_trait]
pub trait AgentDriver: Send + Sync {
    fn name(&self) -> &str;
    fn driver_version(&self) -> &str;
    fn binary_version(&self) -> &str;
    fn session_format_version(&self) -> &str;
    fn config_files(&self, ctx: &DriverBootstrapCtx) -> BTreeMap<PathBuf, String>;
    fn build_turn_command(
        &self,
        prompt: &str,
        resume_id: Option<&str>,
        model: Option<&str>,
        ctx: &DriverBootstrapCtx,
    ) -> DriverCommand;
    fn parse_output_line(&self, line: &str) -> Vec<KaryonAgentEvent>;
    async fn quiesce_for_fork(&self, timeout: Duration) -> Result<DriverCheckpoint, DriverError>;
    async fn resume(
        &self,
        saved: &DriverCheckpoint,
        branch: &BranchContext,
    ) -> Result<DriverSession, DriverError>;
}
