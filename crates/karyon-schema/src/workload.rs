use crate::capsule::{CapsuleSpec, Namespace, WorkloadId};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Delivery authority and the last coalesced inbox sequence carried by a RunTurn.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceDelivery {
    pub epoch: crate::Epoch,
    pub through: u64,
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AgentServiceSpec {
    pub workload_id: WorkloadId,
    pub namespace: Namespace,
    pub template: CapsuleSpec,
    pub dedup_key_expression: String,
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AgentJobSpec {
    pub verify_command: Vec<String>,
    /// Workspace-relative paths pinned from the family initial baseline and mounted read-only
    /// into the isolated verifier Capsule.
    #[serde(rename = "protectedTestPaths", default)]
    pub protected_test_paths: Vec<String>,
}

/// Node operations for an immutable job baseline and a fresh, credential-free Verifier Capsule.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum JobNodeOperation {
    SeedFile {
        path: String,
        offset: u64,
        total: u64,
        data: Vec<u8>,
    },
    RunCandidateTurn {
        index: usize,
        prompt: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        driver: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        args: Option<Vec<String>>,
    },
    PinBaseline {
        protected_test_paths: Vec<String>,
    },
    PrepareVerifier {
        verifier_id: crate::CapsuleId,
    },
    RunIsolatedVerification {
        candidate_index: usize,
        verifier_id: crate::CapsuleId,
        spec: AgentJobSpec,
        baseline_digest: String,
    },
    ReadArtifact {
        report: bool,
        index: usize,
        offset: u64,
    },
    ReleaseArtifacts,
}
