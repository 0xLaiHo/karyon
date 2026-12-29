use karyon_schema::KaryonAgentEvent;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;

pub const DEFAULT_STALL_WINDOW_SIZE: usize = 8;
pub const DEFAULT_TOOL_ERROR_THRESHOLD: usize = 4;
pub const DEFAULT_IDENTICAL_TURN_THRESHOLD: usize = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
enum WindowEntry {
    ToolError(String),
    Progress,
}

/// Detects unproductive agent loops (sliding window of `8` tool observations triggering on `4`
/// identical tool errors, or `3` consecutive identical turn outputs).
#[derive(Clone, Debug)]
pub struct StallDetector {
    window_size: usize,
    tool_error_threshold: usize,
    identical_turn_threshold: usize,
    recent_tools: VecDeque<WindowEntry>,
    last_turn_hash: Option<[u8; 32]>,
    consecutive_identical_turns: usize,
}

impl Default for StallDetector {
    fn default() -> Self {
        Self::new(
            DEFAULT_STALL_WINDOW_SIZE,
            DEFAULT_TOOL_ERROR_THRESHOLD,
            DEFAULT_IDENTICAL_TURN_THRESHOLD,
        )
    }
}

impl StallDetector {
    pub fn new(
        window_size: usize,
        tool_error_threshold: usize,
        identical_turn_threshold: usize,
    ) -> Self {
        Self {
            window_size: window_size.max(1),
            tool_error_threshold: tool_error_threshold.max(1),
            identical_turn_threshold: identical_turn_threshold.max(1),
            recent_tools: VecDeque::with_capacity(window_size.max(1)),
            last_turn_hash: None,
            consecutive_identical_turns: 0,
        }
    }

    /// Records a tool error inside the sliding window and returns `true` if the identical
    /// `(tool, command, error_fingerprint)` count in the window has reached the stall threshold.
    pub fn observe_tool_error(
        &mut self,
        tool: &str,
        command: &str,
        error_fingerprint: &str,
    ) -> bool {
        let key = format!("{tool}\0{command}\0{error_fingerprint}");
        if self.recent_tools.len() >= self.window_size {
            self.recent_tools.pop_front();
        }
        self.recent_tools.push_back(WindowEntry::ToolError(key.clone()));

        let count = self
            .recent_tools
            .iter()
            .filter(|e| matches!(e, WindowEntry::ToolError(k) if k == &key))
            .count();
        count >= self.tool_error_threshold
    }

    /// Records a successful tool call or workspace mutation so older errors age out of the window.
    pub fn observe_tool_success(&mut self) {
        if self.recent_tools.len() >= self.window_size {
            self.recent_tools.pop_front();
        }
        self.recent_tools.push_back(WindowEntry::Progress);
    }

    /// Records one completed turn's output and returns `true` when `identical_turn_threshold`
    /// (default `3`) consecutive turns produce identical normalized output.
    pub fn observe_turn_output(&mut self, output: &str) -> bool {
        let normalized = output.trim();
        let digest: [u8; 32] = Sha256::digest(normalized.as_bytes()).into();
        if self.last_turn_hash == Some(digest) {
            self.consecutive_identical_turns += 1;
        } else {
            self.last_turn_hash = Some(digest);
            self.consecutive_identical_turns = 1;
        }
        self.consecutive_identical_turns >= self.identical_turn_threshold
    }

    /// Convenience adapter ingesting a `KaryonAgentEvent` directly, returning `Some(reason)`
    /// whenever a stall threshold is crossed.
    pub fn observe_event(&mut self, event: &KaryonAgentEvent) -> Option<String> {
        match event {
            KaryonAgentEvent::ToolError {
                tool,
                command,
                error_fingerprint,
            } => {
                if self.observe_tool_error(tool, command, error_fingerprint) {
                    Some(format!(
                        "repeated identical tool error ({}x in last {} steps): {tool} `{command}` -> {error_fingerprint}",
                        self.tool_error_threshold, self.window_size
                    ))
                } else {
                    None
                }
            }
            KaryonAgentEvent::TurnCompleted {
                workspace_digest, ..
            } => {
                if self.observe_turn_output(workspace_digest) {
                    Some(format!(
                        "{} consecutive turns produced identical workspace digest {}",
                        self.identical_turn_threshold, workspace_digest
                    ))
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    pub fn reset(&mut self) {
        self.recent_tools.clear();
        self.last_turn_hash = None;
        self.consecutive_identical_turns = 0;
    }
}
