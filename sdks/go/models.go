package karyon

import (
	"fmt"
	"strings"
)

// APIError represents a non-2xx HTTP response from the Karyon Control Plane.
type APIError struct {
	StatusCode int
	Message    string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("karyon API error (HTTP %d): %s", e.StatusCode, e.Message)
}

// IsCapsuleBusy reports whether the server rejected the request because the Capsule
// currently has an active turn or lease conflict (HTTP 409 CapsuleBusy).
func (e *APIError) IsCapsuleBusy() bool {
	return e.StatusCode == 409 && strings.Contains(strings.ToLower(e.Message), "busy")
}

// IsConflict reports whether the server returned HTTP 409 Conflict.
func (e *APIError) IsConflict() bool {
	return e.StatusCode == 409
}

type CapsuleMount struct {
	HostPath     string `json:"hostPath"`
	GuestPath    string `json:"guestPath"`
	ReadOnly     bool   `json:"readOnly"`
	ForkableHint bool   `json:"forkableHint"`
}

type CapsuleSpec struct {
	Namespace      string            `json:"namespace"`
	Image          string            `json:"image"`
	Driver         string            `json:"driver,omitempty"`
	WorkingDir     string            `json:"workingDir,omitempty"`
	Mounts         []CapsuleMount    `json:"mounts,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	BudgetPoolID   string            `json:"budgetPoolId,omitempty"`
	IdleTimeoutSec *uint64           `json:"idleTimeoutSec,omitempty"`
}

type CapsuleRecord struct {
	CapsuleID    string `json:"capsuleId"`
	Namespace    string `json:"namespace"`
	NodeID       string `json:"nodeId"`
	Epoch        uint64 `json:"epoch"`
	Lifecycle    string `json:"lifecycle"`
	BudgetPoolID string `json:"budgetPoolId,omitempty"`
}

type AcquireResponse struct {
	Record        CapsuleRecord `json:"record"`
	CapsuleToken  string        `json:"capsuleToken,omitempty"`
	NodeElapsedUs uint64        `json:"nodeElapsedUs,omitempty"`
}

type ForkKey struct {
	Namespace string `json:"namespace"`
	RequestID string `json:"requestId"`
}

type ForkRequestParams struct {
	ParentID  string `json:"parentId"`
	TimeoutMs uint64 `json:"timeoutMs,omitempty"`
	Label     string `json:"label,omitempty"`
}

type ForkOutcome struct {
	ForkKey         ForkKey `json:"forkKey"`
	Status          string  `json:"status"`
	ParentID        string  `json:"parentId"`
	ChildID         string  `json:"childId"`
	BudgetPoolID    string  `json:"budgetPoolId,omitempty"`
	DecisionSeq     uint64  `json:"decisionSeq"`
	ChildLifecycle  string  `json:"childLifecycle"`
	ParentLifecycle string  `json:"parentLifecycle"`
	Ready           bool    `json:"ready"`
	ErrorReason     *string `json:"errorReason"`
	NodeTimingsUs   any     `json:"nodeTimingsUs"`
}

type TurnResponse struct {
	CapsuleID       string `json:"capsuleId"`
	TurnSeq         uint64 `json:"turnSeq"`
	WorkspaceDigest string `json:"workspaceDigest"`
	OutputText      string `json:"outputText,omitempty"`
}

type ExecResponse struct {
	ExitCode int    `json:"exitCode"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
}

type ReleaseResponse struct {
	CapsuleID string `json:"capsuleId"`
	Released  bool   `json:"released"`
}

type KaryonEventPayload struct {
	Type             string  `json:"type"`
	DroppedBeforeSeq *uint64 `json:"dropped_before_seq,omitempty"`
	Kind             string  `json:"kind,omitempty"`
	Text             string  `json:"text,omitempty"`
	TurnSeq          *uint64 `json:"turn_seq,omitempty"`
	WorkspaceDigest  string  `json:"workspace_digest,omitempty"`
	ChildID          string  `json:"child_id,omitempty"`
}

type KaryonEvent struct {
	Seq         uint64             `json:"seq"`
	Namespace   string             `json:"namespace"`
	CapsuleID   string             `json:"capsuleId"`
	Epoch       uint64             `json:"epoch"`
	TimestampMs int64              `json:"timestampMs"`
	Payload     KaryonEventPayload `json:"payload"`
}

// EvictionGapBefore returns (droppedBeforeSeq, true) if this event is an explicit
// evictionGap marker informing the client that earlier events were evicted.
func (e KaryonEvent) EvictionGapBefore() (uint64, bool) {
	if e.Payload.Type == "evictionGap" && e.Payload.DroppedBeforeSeq != nil {
		return *e.Payload.DroppedBeforeSeq, true
	}
	return 0, false
}

type SnapshotUploadResponse struct {
	SnapshotID   string `json:"snapshotId"`
	Sha256       string `json:"sha256"`
	Bytes        uint64 `json:"bytes"`
	PreservedGit bool   `json:"preservedGit"`
}

type AgentJobSpec struct {
	VerifyCommand      []string `json:"verifyCommand"`
	ProtectedTestPaths []string `json:"protectedTestPaths"`
}

type SubmitJobRequest struct {
	Name                 string       `json:"name,omitempty"`
	Spec                 AgentJobSpec `json:"spec"`
	CandidateCount       int          `json:"candidateCount,omitempty"`
	SharedBudgetMicroUsd uint64       `json:"sharedBudgetMicroUsd,omitempty"`
	ParentCapsuleID      string       `json:"parentCapsuleId,omitempty"`
	BaselineWorkspaceDir string       `json:"baselineWorkspaceDir,omitempty"`
}

// JobExecution includes the durable artifact and retry links returned by Control.
type JobExecution struct {
	ParentCapsuleID   *string `json:"parentCapsuleId,omitempty"`
	NodeID            *string `json:"nodeId,omitempty"`
	SnapshotSHA256    *string `json:"snapshotSha256,omitempty"`
	DiffSHA256        *string `json:"diffSha256,omitempty"`
	Failure           *string `json:"failure,omitempty"`
	LostNodeID        *string `json:"lostNodeId,omitempty"`
	InterruptedOnNode *string `json:"interruptedOnNode,omitempty"`
	RetryOf           *string `json:"retryOf,omitempty"`
	RetriedBy         *string `json:"retriedBy,omitempty"`
}

type JobRunRecord struct {
	Execution             *JobExecution     `json:"execution,omitempty"`
	Revision              uint64            `json:"revision,omitempty"`
	JobID                 string            `json:"jobId"`
	Namespace             string            `json:"namespace"`
	Name                  *string           `json:"name,omitempty"`
	Status                string            `json:"status"`
	BudgetPoolID          string            `json:"budgetPoolId"`
	Spec                  AgentJobSpec      `json:"spec"`
	CandidateCount        int               `json:"candidateCount"`
	CandidateCapsuleIDs   []string          `json:"candidateCapsuleIds"`
	WinningCandidateIndex *int              `json:"winningCandidateIndex"`
	WinnerFiles           map[string]string `json:"winnerFiles,omitempty"`
	CreatedAtMs           int64             `json:"createdAtMs"`
	UpdatedAtMs           int64             `json:"updatedAtMs"`
}

type JobEvent struct {
	Seq         uint64         `json:"seq"`
	JobID       string         `json:"jobId"`
	Kind        string         `json:"kind"`
	Detail      map[string]any `json:"detail"`
	TimestampMs int64          `json:"timestampMs"`
}

type JobArchiveResponse struct {
	JobID                 string            `json:"jobId"`
	WinningCandidateIndex int               `json:"winningCandidateIndex"`
	WorkspaceDigest       string            `json:"workspaceDigest"`
	Diff                  map[string]any    `json:"diff"`
	Files                 map[string]string `json:"files"`
}

type ApprovalRequest struct {
	ApprovalID   string         `json:"approvalId"`
	CapsuleID    string         `json:"capsuleId"`
	Namespace    string         `json:"namespace"`
	CapabilityID string         `json:"capabilityId"`
	Scope        map[string]any `json:"scope"`
	Status       string         `json:"status"`
	CreatedAtMs  int64          `json:"createdAtMs"`
}

type ParkedJobApproval struct {
	Request ApprovalRequest `json:"request"`
	JobID   *string         `json:"jobId,omitempty"`
	Epoch   uint64          `json:"epoch"`
}

type CapabilityGrant struct {
	GrantID      string         `json:"grantId"`
	CapsuleID    string         `json:"capsuleId"`
	Namespace    string         `json:"namespace"`
	CapabilityID string         `json:"capabilityId"`
	Scope        map[string]any `json:"scope"`
	Epoch        uint64         `json:"epoch"`
	CreatedAtMs  int64          `json:"createdAtMs"`
	ExpiresAtMs  *int64         `json:"expiresAtMs,omitempty"`
	Revoked      bool           `json:"revoked"`
}

type BudgetPoolSpec struct {
	PoolID          string `json:"poolId"`
	Namespace       string `json:"namespace"`
	MaxCostMicroUsd uint64 `json:"maxCostMicroUsd"`
	PricingVersion  string `json:"pricingVersion"`
}

type BudgetPoolState struct {
	PoolID          string `json:"poolId"`
	Namespace       string `json:"namespace"`
	MaxCostMicroUsd uint64 `json:"maxCostMicroUsd"`
	SpentMicroUsd   uint64 `json:"spentMicroUsd"`
	HeldMicroUsd    uint64 `json:"heldMicroUsd"`
	PricingVersion  string `json:"pricingVersion"`
}
