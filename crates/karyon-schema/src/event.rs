use crate::capsule::{CapsuleId, Epoch, ForkKey, Namespace};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum KaryonAgentEvent {
    TurnStarted {
        turn_seq: u64,
        prompt: String,
    },
    OutputText {
        text: String,
    },
    ToolError {
        tool: String,
        command: String,
        error_fingerprint: String,
    },
    TurnCompleted {
        turn_seq: u64,
        workspace_digest: String,
    },
    CheckpointSaved {
        turn_seq: u64,
        session_id: Option<String>,
    },
    StallDetected {
        reason: String,
    },
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum KaryonEventPayload {
    Agent(KaryonAgentEvent),
    ForkCommitted {
        fork_key: ForkKey,
        child_id: CapsuleId,
    },
    ForkReady {
        fork_key: ForkKey,
        child_id: CapsuleId,
    },
    EvictionGap {
        dropped_before_seq: u64,
    },
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KaryonEvent {
    pub seq: u64,
    pub namespace: Namespace,
    pub capsule_id: CapsuleId,
    pub epoch: Epoch,
    pub timestamp_ms: i64,
    pub payload: KaryonEventPayload,
}
