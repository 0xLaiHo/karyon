use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use utoipa::ToSchema;

macro_rules! string_newtype {
    ($name:ident) => {
        #[derive(
            Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq, PartialOrd,
            Ord, Hash,
        )]
        #[serde(transparent)]
        pub struct $name(pub String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Self {
                Self(value.into())
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl From<String> for $name {
            fn from(value: String) -> Self {
                Self(value)
            }
        }

        impl From<&str> for $name {
            fn from(value: &str) -> Self {
                Self(value.to_owned())
            }
        }
    };
}

string_newtype!(CapsuleId);
string_newtype!(WorkloadId);
string_newtype!(NodeId);
string_newtype!(Namespace);
string_newtype!(BudgetPoolId);
string_newtype!(BudgetSliceId);
string_newtype!(OperationId);

impl Default for Namespace {
    fn default() -> Self {
        Self("default".to_owned())
    }
}

#[derive(
    Serialize, Deserialize, JsonSchema, ToSchema, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord,
    Hash, Default,
)]
#[serde(transparent)]
pub struct Epoch(pub u64);

impl Epoch {
    pub fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

impl fmt::Display for Epoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Compound idempotency key carried across API, Control commands, wire frames, Node journal,
/// receipts, and recovery queries (ADR-0013).
#[derive(
    Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq, PartialOrd, Ord,
    Hash,
)]
#[serde(rename_all = "camelCase")]
pub struct ForkKey {
    pub namespace: Namespace,
    pub request_id: String,
}

impl ForkKey {
    pub fn new(namespace: Namespace, request_id: impl Into<String>) -> Self {
        Self {
            namespace,
            request_id: request_id.into(),
        }
    }

    pub fn canonical_key(&self) -> String {
        format!("{}:{}", self.namespace.0, self.request_id)
    }
}

#[derive(
    Serialize, Deserialize, JsonSchema, ToSchema, Clone, Copy, Debug, PartialEq, Eq, Default,
)]
#[serde(rename_all = "kebab-case")]
pub enum IsolationClass {
    #[default]
    LinuxNative,
    Microvm,
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum CapsuleLifecycle {
    Acquiring,
    Ready,
    Forking,
    Recovering,
    Releasing,
    Released,
    Faulted,
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AgentSpec {
    pub driver: String,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub session_capable: bool,
}

impl Default for AgentSpec {
    fn default() -> Self {
        Self {
            driver: "exec".to_owned(),
            model: None,
            args: Vec::new(),
            session_capable: false,
        }
    }
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceMountSpec {
    #[serde(default)]
    pub snapshot_id: Option<String>,
    #[serde(default = "default_guest_workspace")]
    pub guest_path: String,
}

fn default_guest_workspace() -> String {
    "/workspace".to_owned()
}

impl Default for WorkspaceMountSpec {
    fn default() -> Self {
        Self {
            snapshot_id: None,
            guest_path: default_guest_workspace(),
        }
    }
}

/// Admin-registered host volume that non-admin callers may mount by `volume_name` (K04).
#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RegisteredHostVolume {
    pub name: String,
    pub host_path: String,
    #[serde(default)]
    pub allowed_namespaces: Vec<Namespace>,
    #[serde(default)]
    pub allow_rw: bool,
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExtraMountSpec {
    #[serde(default)]
    pub host_path: String,
    #[serde(default)]
    pub volume_name: Option<String>,
    pub guest_path: String,
    #[serde(default = "default_true")]
    pub read_only: bool,
    /// Caller hint; in v0.1 any writable external mount still rejects Fork unconditionally.
    #[serde(default)]
    pub forkable_hint: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq)]
#[serde(default, rename_all = "camelCase")]
pub struct ResourceLimits {
    pub cpu_millicores: u32,
    pub memory_mb: u64,
    pub max_pids: u32,
    /// Strictly denominated in MiB (2^20 bytes), bounding the Capsule's writable filesystem root.
    pub disk_quota_mb: u64,
    pub ttl_seconds: u64,
    pub max_tokens: Option<u64>,
    pub max_cost_usd: Option<f64>,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            cpu_millicores: 1_000,
            memory_mb: 512,
            max_pids: 128,
            disk_quota_mb: 512,
            ttl_seconds: 3_600,
            max_tokens: None,
            max_cost_usd: None,
        }
    }
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityPolicy {
    #[serde(default)]
    pub pre_mounted: Vec<String>,
    #[serde(default)]
    pub on_demand: Vec<String>,
    #[serde(default)]
    pub approval_required: Vec<String>,
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct SecurityPolicy {
    #[serde(default)]
    pub isolation: IsolationClass,
    #[serde(default)]
    pub allow_guest_root: bool,
    #[serde(default)]
    pub egress: Vec<String>,
    #[serde(default)]
    pub capabilities: CapabilityPolicy,
    /// When `true`, Control and Node require kernel-enforced hard disk quota backing
    /// (`dm-thin`, XFS/ext4 project quota, or loopback ext4) and refuse `DirectoryTracked` (`K14`).
    #[serde(default)]
    pub require_hard_disk_quota: bool,
}

impl SecurityPolicy {
    pub fn with_egress(rules: &[&str]) -> Self {
        Self {
            egress: rules.iter().map(|s| (*s).to_owned()).collect(),
            ..Self::default()
        }
    }
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapsuleStorageBackend {
    #[serde(rename = "overlayfs", alias = "OverlayFs")]
    OverlayFs,
    #[serde(rename = "dm-thin", alias = "DmThin")]
    DmThin,
}

impl CapsuleStorageBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OverlayFs => "overlayfs",
            Self::DmThin => "dm-thin",
        }
    }
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CapsuleSpec {
    /// Optional storage engine required for this Capsule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_backend: Option<CapsuleStorageBackend>,
    #[serde(default)]
    pub namespace: Namespace,
    pub image: String,
    #[serde(default)]
    pub agent: AgentSpec,
    #[serde(default)]
    pub workspace: WorkspaceMountSpec,
    #[serde(default)]
    pub agent_code: Option<ExtraMountSpec>,
    #[serde(default)]
    pub mounts: Vec<ExtraMountSpec>,
    #[serde(default)]
    pub resources: ResourceLimits,
    #[serde(default)]
    pub budget_pool_id: Option<BudgetPoolId>,
    #[serde(default)]
    pub security: SecurityPolicy,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

impl CapsuleSpec {
    pub fn minimal_for_test(image: impl Into<String>) -> Self {
        Self {
            storage_backend: None,
            namespace: Namespace::default(),
            image: image.into(),
            agent: AgentSpec::default(),
            workspace: WorkspaceMountSpec::default(),
            agent_code: None,
            mounts: Vec::new(),
            resources: ResourceLimits::default(),
            budget_pool_id: None,
            security: SecurityPolicy::default(),
            env: BTreeMap::new(),
        }
    }
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ForkRequestParams {
    pub parent_id: CapsuleId,
    #[serde(default = "default_fork_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub label: Option<String>,
}

fn default_fork_timeout_ms() -> u64 {
    5_000
}

fn validate_fork_label(label: Option<&str>) -> Result<(), &'static str> {
    if let Some(label) = label
        && (!(1..=128).contains(&label.trim().chars().count())
            || label.chars().any(char::is_control))
    {
        return Err(
            "label must be 1 to 128 characters after trimming and contain no control characters",
        );
    }
    Ok(())
}

impl ForkRequestParams {
    pub fn validate_label(&self) -> Result<(), &'static str> {
        validate_fork_label(self.label.as_deref())
    }

    /// Deterministic SHA-256 hex digest of canonical fork parameters used to reject
    /// same-key / different-parameter replays with `409 Conflict` (ADR-0013).
    pub fn canonical_digest(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"karyon-fork-params-v1\0");
        hasher.update(self.parent_id.0.as_bytes());
        hasher.update(b"\0");
        hasher.update(self.timeout_ms.to_le_bytes());
        hasher.update(b"\0");
        if let Some(label) = &self.label {
            hasher.update(b"1:");
            hasher.update(label.as_bytes());
        } else {
            hasher.update(b"0:");
        }
        hex::encode(hasher.finalize())
    }
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ForkDecisionStatus {
    Queued,
    Prepared,
    Committed,
    Aborted,
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DriverCheckpoint {
    pub driver_name: String,
    pub driver_version: String,
    pub binary_version: String,
    pub session_format_version: String,
    pub session_id: Option<String>,
    pub turn_seq: u64,
    pub workspace_digest: String,
    pub checkpoint_path: Option<String>,
    pub sessionless: bool,
    pub saved_at_ms: i64,
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ForkStorageReceipt {
    pub fork_key: ForkKey,
    pub parent_id: CapsuleId,
    pub child_id: CapsuleId,
    pub parent_generation: u64,
    pub parent_epoch: Epoch,
    pub node_id: NodeId,
    pub sealed_generation_id: String,
    pub parent_next_generation_id: String,
    pub child_generation_id: String,
    pub family_baseline_id: String,
    pub backend_kind: String,
    pub effective_mount_options: String,
    pub checkpoint: DriverCheckpoint,
    pub receipt_digest: String,
}

impl ForkStorageReceipt {
    #[allow(clippy::too_many_arguments)]
    pub fn compute_digest(
        fork_key: &ForkKey,
        parent_id: &CapsuleId,
        child_id: &CapsuleId,
        parent_generation: u64,
        parent_epoch: Epoch,
        sealed_generation_id: &str,
        parent_next_generation_id: &str,
        child_generation_id: &str,
        checkpoint: &DriverCheckpoint,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"karyon-fork-receipt-v1\0");
        hasher.update(fork_key.canonical_key().as_bytes());
        hasher.update(b"\0");
        hasher.update(parent_id.0.as_bytes());
        hasher.update(b"\0");
        hasher.update(child_id.0.as_bytes());
        hasher.update(parent_generation.to_le_bytes());
        hasher.update(parent_epoch.0.to_le_bytes());
        hasher.update(sealed_generation_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(parent_next_generation_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(child_generation_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(checkpoint.turn_seq.to_le_bytes());
        hasher.update(checkpoint.workspace_digest.as_bytes());
        hex::encode(hasher.finalize())
    }
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ForkStageTimingsUs {
    pub queue_wait_us: u64,
    pub quiesce_us: u64,
    pub sync_seal_us: u64,
    pub stage_mount_us: u64,
    pub journal_us: u64,
    pub control_commit_rtt_us: u64,
    pub activate_us: u64,
    pub total_node_us: u64,
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ForkOutcome {
    pub fork_key: ForkKey,
    pub status: ForkDecisionStatus,
    pub parent_id: CapsuleId,
    pub child_id: CapsuleId,
    pub budget_pool_id: BudgetPoolId,
    pub decision_seq: u64,
    pub child_lifecycle: Option<CapsuleLifecycle>,
    pub parent_lifecycle: CapsuleLifecycle,
    pub ready: bool,
    pub error_reason: Option<String>,
    pub node_timings_us: Option<ForkStageTimingsUs>,
}

/// Request parameters for native single-seal batch `POST /v1/capsules/{id}/fork-many`.
#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ForkManyRequestParams {
    pub parent_id: CapsuleId,
    pub count: u32,
    pub timeout_ms: u64,
    #[serde(default)]
    pub label: Option<String>,
}

impl ForkManyRequestParams {
    pub fn validate_label(&self) -> Result<(), &'static str> {
        validate_fork_label(self.label.as_deref())
    }

    pub fn canonical_digest(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"karyon-fork-many-v1\0");
        hasher.update(self.parent_id.0.as_bytes());
        hasher.update(b"\0");
        hasher.update(self.count.to_le_bytes());
        hasher.update(self.timeout_ms.to_le_bytes());
        if let Some(label) = &self.label {
            hasher.update(b"\x01");
            hasher.update(label.as_bytes());
        } else {
            hasher.update(b"\x00");
        }
        hex::encode(hasher.finalize())
    }
}

/// Durable response for native single-seal `fork_many(N)`: one sealed parent generation,
/// `N` independent child `Capsule`s sharing the parent's `BudgetPool`.
#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ForkManyOutcome {
    pub fork_key: ForkKey,
    pub parent_id: CapsuleId,
    pub sealed_generation_id: String,
    pub budget_pool_id: BudgetPoolId,
    pub children: Vec<ForkOutcome>,
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CapsuleRecord {
    pub capsule_id: CapsuleId,
    pub namespace: Namespace,
    pub node_id: NodeId,
    pub parent_id: Option<CapsuleId>,
    /// Fork label or, for a batch, its prefix followed by a zero-based child index.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_label: Option<String>,
    pub family_baseline_id: String,
    pub generation: u64,
    pub current_generation_id: String,
    pub epoch: Epoch,
    pub budget_pool_id: BudgetPoolId,
    pub lifecycle: CapsuleLifecycle,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}
