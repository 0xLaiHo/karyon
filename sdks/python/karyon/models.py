from __future__ import annotations

from typing import Any, Optional
from pydantic import BaseModel, ConfigDict, Field, JsonValue
from pydantic.alias_generators import to_camel


class CamelModel(BaseModel):
    model_config = ConfigDict(
        alias_generator=to_camel,
        populate_by_name=True,
        extra="allow",
    )


class KaryonAPIError(Exception):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(f"Karyon API error (HTTP {status_code}): {message}")
        self.status_code = status_code
        self.message = message

    def is_capsule_busy(self) -> bool:
        return self.status_code == 409 and "busy" in self.message.lower()

    def is_conflict(self) -> bool:
        return self.status_code == 409


class SseFrame(BaseModel):
    id: Optional[str] = None
    event: Optional[str] = None
    data: str = ""


class CapsuleMount(CamelModel):
    host_path: str
    guest_path: str
    read_only: bool = False
    forkable_hint: bool = False


class CapsuleSpec(CamelModel):
    namespace: str
    image: str
    driver: Optional[str] = None
    working_dir: Optional[str] = None
    mounts: list[CapsuleMount] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    budget_pool_id: Optional[str] = None


class CapsuleRecord(CamelModel):
    capsule_id: str
    namespace: str
    node_id: str
    parent_id: Optional[str] = None
    branch_label: Optional[str] = Field(default=None, alias="branchLabel")
    family_baseline_id: Optional[str] = None
    generation: Optional[int] = None
    current_generation_id: Optional[str] = None
    epoch: int
    lifecycle: str
    budget_pool_id: Optional[str] = None
    created_at_ms: Optional[int] = None
    updated_at_ms: Optional[int] = None


class AcquireResponse(CamelModel):
    record: CapsuleRecord
    capsule_token: Optional[str] = None
    node_elapsed_us: Optional[int] = None


class ForkKey(CamelModel):
    namespace: str
    request_id: str


class ForkRequestParams(CamelModel):
    parent_id: str
    timeout_ms: Optional[int] = None
    label: Optional[str] = None


class ForkManyRequestParams(CamelModel):
    parent_id: str
    count: int
    timeout_ms: int
    label: Optional[str] = None


class ForkOutcome(CamelModel):
    fork_key: ForkKey
    status: str
    parent_id: str
    child_id: str
    budget_pool_id: Optional[str] = None
    decision_seq: int
    child_lifecycle: Optional[str] = None
    parent_lifecycle: str
    ready: bool
    error_reason: Optional[str] = None
    node_timings_us: Any = None


class ForkManyOutcome(CamelModel):
    fork_key: ForkKey
    parent_id: str
    sealed_generation_id: str
    budget_pool_id: str
    children: list[ForkOutcome]


class KaryonEventPayload(BaseModel):
    model_config = ConfigDict(extra="allow")
    type: str
    dropped_before_seq: Optional[int] = None
    kind: Optional[str] = None
    text: Optional[str] = None
    turn_seq: Optional[int] = None
    workspace_digest: Optional[str] = None


class KaryonEvent(CamelModel):
    seq: int
    namespace: str
    capsule_id: str
    epoch: int
    timestamp_ms: int
    payload: KaryonEventPayload

    def eviction_gap_before(self) -> Optional[int]:
        if self.payload.type == "evictionGap":
            return self.payload.dropped_before_seq
        return None


class SnapshotUploadResponse(CamelModel):
    snapshot_id: str
    sha256: str
    bytes: int
    preserved_git: bool


class AgentJobSpec(CamelModel):
    verify_command: list[str]
    protected_test_paths: list[str] = Field(default_factory=list)


class CandidateTurn(CamelModel):
    prompt: str
    label: Optional[str] = None
    driver: Optional[str] = None
    model: Optional[str] = None
    args: Optional[list[str]] = None


class CandidateVerification(CamelModel):
    candidate_index: int
    candidate_capsule_id: str
    verifier_capsule_id: str
    exit_code: int
    passed: bool
    stdout: str
    stderr: str
    tamper_attempts: list[str | dict[str, Any]] = Field(default_factory=list)
    mounted_ro_verified: bool
    label: Optional[str] = None
    score: Optional[float] = None
    metrics: dict[str, float] = Field(default_factory=dict)
    spent_micro_usd: int = 0


class SubmitJobRequest(CamelModel):
    name: Optional[str] = None
    spec: AgentJobSpec
    candidate_count: int = 2
    shared_budget_micro_usd: int = 5_000_000
    parent_capsule_id: Optional[str] = None
    baseline_workspace_dir: Optional[str] = None
    template: Optional[CapsuleSpec | dict[str, Any]] = None
    baseline_files: dict[str, str] = Field(default_factory=dict)
    candidate_turns: list[CandidateTurn] = Field(default_factory=list)


class JobRunRecord(CamelModel):
    job_id: str
    namespace: str
    revision: int = 0
    name: Optional[str] = None
    status: str
    budget_pool_id: str
    spec: AgentJobSpec
    candidate_count: int
    candidate_capsule_ids: list[str] = Field(default_factory=list)
    verifications: list[CandidateVerification] = Field(default_factory=list)
    winning_candidate_index: Optional[int] = None
    winner_archive: Optional[dict[str, Any]] = None
    winner_files: dict[str, str] = Field(default_factory=dict)
    created_at_ms: Optional[int] = None
    updated_at_ms: Optional[int] = None
    execution: dict[str, Any] = Field(default_factory=dict)


class JobEvent(CamelModel):
    seq: int
    job_id: str
    kind: str
    detail: dict[str, Any] = Field(default_factory=dict)
    timestamp_ms: int


class JobArchiveResponse(CamelModel):
    job_id: str
    winning_candidate_index: int
    workspace_digest: str
    diff: dict[str, Any]
    files: dict[str, str]


class ApprovalEvent(CamelModel):
    seq: int
    approval_id: str
    capsule_id: str
    namespace: str
    capability_id: str
    kind: str
    status: str
    detail: JsonValue
    timestamp_ms: int


class ApprovalRequest(CamelModel):
    approval_id: str
    capsule_id: str
    namespace: str
    capability_id: str
    scope: dict[str, Any]
    status: str
    created_at_ms: int


class ParkedJobApproval(CamelModel):
    request: ApprovalRequest
    job_id: Optional[str] = None
    epoch: int


class CapabilityGrant(CamelModel):
    grant_id: str
    capsule_id: str
    namespace: str
    capability_id: str
    scope: dict[str, Any]
    epoch: int
    created_at_ms: int
    expires_at_ms: Optional[int] = None
    revoked: bool = False


class BudgetPoolSpec(CamelModel):
    pool_id: str
    namespace: str
    max_cost_micro_usd: int
    pricing_version: str


class BudgetPoolState(BudgetPoolSpec):
    spent_micro_usd: int
    held_micro_usd: int
    available_micro_usd: Optional[int] = None
    pending_unknown_micro_usd: Optional[int] = None
    pending_unknown_spends: list[dict[str, Any]] = Field(default_factory=list)
    active_slices: list[dict[str, Any]] = Field(default_factory=list)


class AuditChainCheckpoint(CamelModel):
    archived_through_seq: int
    checkpoint_hash: str
    archived_at_ms: int
    archive_cutpoint_id: Optional[str] = None


class GovernanceAuditEvent(CamelModel):
    seq: int
    timestamp_ms: int
    namespace: str
    capsule_id: Optional[str] = None
    actor: str
    kind: str
    traceparent: Optional[str] = None
    subject_fingerprint: Optional[str] = None
    detail: JsonValue
    prev_hash: str
    entry_hash: str


class AuditListResponse(CamelModel):
    events: list[GovernanceAuditEvent]
    checkpoint: Optional[AuditChainCheckpoint] = None
    chain_valid: bool
    head_hash: Optional[str] = None
    chain_error: Optional[str] = None
