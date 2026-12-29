from __future__ import annotations

from typing import Any, Optional
from pydantic import BaseModel, ConfigDict, Field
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
    epoch: int
    lifecycle: str
    budget_pool_id: Optional[str] = None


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


class ForkOutcome(CamelModel):
    fork_key: ForkKey
    status: str
    parent_id: str
    child_id: str
    budget_pool_id: Optional[str] = None
    decision_seq: int
    child_lifecycle: str
    parent_lifecycle: str
    ready: bool
    error_reason: Optional[str] = None
    node_timings_us: Any = None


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


class SubmitJobRequest(CamelModel):
    name: Optional[str] = None
    spec: AgentJobSpec
    candidate_count: int = 2
    shared_budget_micro_usd: int = 5_000_000
    parent_capsule_id: Optional[str] = None
    baseline_workspace_dir: Optional[str] = None


class JobRunRecord(CamelModel):
    job_id: str
    namespace: str
    name: Optional[str] = None
    status: str
    budget_pool_id: str
    spec: AgentJobSpec
    candidate_count: int
    candidate_capsule_ids: list[str] = Field(default_factory=list)
    winning_candidate_index: Optional[int] = None
    winner_files: dict[str, str] = Field(default_factory=dict)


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


class BudgetPoolState(CamelModel):
    pool_id: str
    namespace: str
    max_cost_micro_usd: int
    spent_micro_usd: int
    held_micro_usd: int
    pricing_version: str
