package karyon

import (
	"encoding/json"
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
	CapsuleID           string  `json:"capsuleId"`
	Namespace           string  `json:"namespace"`
	NodeID              string  `json:"nodeId"`
	ParentID            *string `json:"parentId,omitempty"`
	BranchLabel         *string `json:"branchLabel,omitempty"`
	FamilyBaselineID    string  `json:"familyBaselineId,omitempty"`
	Generation          uint64  `json:"generation,omitempty"`
	CurrentGenerationID string  `json:"currentGenerationId,omitempty"`
	Epoch               uint64  `json:"epoch"`
	Lifecycle           string  `json:"lifecycle"`
	BudgetPoolID        string  `json:"budgetPoolId,omitempty"`
	CreatedAtMs         int64   `json:"createdAtMs,omitempty"`
	UpdatedAtMs         int64   `json:"updatedAtMs,omitempty"`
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

type ForkManyRequestParams struct {
	ParentID  string `json:"parentId"`
	Count     uint32 `json:"count"`
	TimeoutMs uint64 `json:"timeoutMs"`
	Label     string `json:"label,omitempty"`
}

type ForkManyOutcome struct {
	ForkKey            ForkKey       `json:"forkKey"`
	ParentID           string        `json:"parentId"`
	SealedGenerationID string        `json:"sealedGenerationId"`
	BudgetPoolID       string        `json:"budgetPoolId"`
	Children           []ForkOutcome `json:"children"`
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
	Name                 string            `json:"name,omitempty"`
	Spec                 AgentJobSpec      `json:"spec"`
	CandidateCount       int               `json:"candidateCount,omitempty"`
	SharedBudgetMicroUsd uint64            `json:"sharedBudgetMicroUsd,omitempty"`
	ParentCapsuleID      string            `json:"parentCapsuleId,omitempty"`
	BaselineWorkspaceDir string            `json:"baselineWorkspaceDir,omitempty"`
	Template             *CapsuleSpec      `json:"template,omitempty"`
	BaselineFiles        map[string]string `json:"baselineFiles,omitempty"`
	CandidateTurns       []CandidateTurn   `json:"candidateTurns,omitempty"`
}

// MarshalJSON retains the original compact job request and emits the nullable
// source fields of a matrix submission without changing the public string fields.
func (r SubmitJobRequest) MarshalJSON() ([]byte, error) {
	type request SubmitJobRequest
	if r.CandidateTurns == nil && r.BaselineFiles == nil && r.Template == nil {
		return json.Marshal(request(r))
	}
	optional := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	return json.Marshal(struct {
		request
		ParentCapsuleID      *string      `json:"parentCapsuleId"`
		BaselineWorkspaceDir *string      `json:"baselineWorkspaceDir"`
		Template             *CapsuleSpec `json:"template"`
	}{request(r), optional(r.ParentCapsuleID), optional(r.BaselineWorkspaceDir), r.Template})
}

type CandidateTurn struct {
	Prompt string   `json:"prompt"`
	Label  *string  `json:"label,omitempty"`
	Driver *string  `json:"driver,omitempty"`
	Model  *string  `json:"model,omitempty"`
	Args   []string `json:"args,omitempty"`
}

// MarshalJSON distinguishes inheriting template arguments (nil) from clearing them ([]).
func (t CandidateTurn) MarshalJSON() ([]byte, error) {
	type turn CandidateTurn
	if t.Args == nil {
		return json.Marshal(turn(t))
	}
	return json.Marshal(struct {
		turn
		Args []string `json:"args"`
	}{turn(t), t.Args})
}

type CandidateVerification struct {
	CandidateIndex     int                `json:"candidateIndex"`
	CandidateCapsuleID string             `json:"candidateCapsuleId"`
	VerifierCapsuleID  string             `json:"verifierCapsuleId"`
	ExitCode           int                `json:"exitCode"`
	Passed             bool               `json:"passed"`
	Stdout             string             `json:"stdout"`
	Stderr             string             `json:"stderr"`
	TamperAttempts     []json.RawMessage  `json:"tamperAttempts"`
	MountedROVerified  bool               `json:"mountedRoVerified"`
	Label              *string            `json:"label,omitempty"`
	Score              *float64           `json:"score,omitempty"`
	Metrics            map[string]float64 `json:"metrics,omitempty"`
	SpentMicroUSD      uint64             `json:"spentMicroUsd"`
}

// JobExecution includes the durable artifact and retry links returned by Control.
type JobExecution struct {
	Submission         *SubmitJobRequest `json:"submission,omitempty"`
	ParentCapsuleID    *string           `json:"parentCapsuleId,omitempty"`
	NodeID             *string           `json:"nodeId,omitempty"`
	BaselineDigest     *string           `json:"baselineDigest,omitempty"`
	ProtectedDigests   map[string]string `json:"protectedDigests,omitempty"`
	VerifierCapsuleIDs []string          `json:"verifierCapsuleIds,omitempty"`
	CandidateErrors    map[int]string    `json:"candidateErrors,omitempty"`
	SnapshotSHA256     *string           `json:"snapshotSha256,omitempty"`
	DiffSHA256         *string           `json:"diffSha256,omitempty"`
	Failure            *string           `json:"failure,omitempty"`
	LostNodeID         *string           `json:"lostNodeId,omitempty"`
	InterruptedOnNode  *string           `json:"interruptedOnNode,omitempty"`
	RetryOf            *string           `json:"retryOf,omitempty"`
	RetriedBy          *string           `json:"retriedBy,omitempty"`
}

type JobRunRecord struct {
	Execution             *JobExecution           `json:"execution,omitempty"`
	Revision              uint64                  `json:"revision,omitempty"`
	JobID                 string                  `json:"jobId"`
	Namespace             string                  `json:"namespace"`
	Name                  *string                 `json:"name,omitempty"`
	Status                string                  `json:"status"`
	BudgetPoolID          string                  `json:"budgetPoolId"`
	Spec                  AgentJobSpec            `json:"spec"`
	CandidateCount        int                     `json:"candidateCount"`
	CandidateCapsuleIDs   []string                `json:"candidateCapsuleIds"`
	Verifications         []CandidateVerification `json:"verifications"`
	WinningCandidateIndex *int                    `json:"winningCandidateIndex"`
	WinnerArchive         *WinnerArchive          `json:"winnerArchive"`
	WinnerFiles           map[string]string       `json:"winnerFiles"`
	CreatedAtMs           int64                   `json:"createdAtMs"`
	UpdatedAtMs           int64                   `json:"updatedAtMs"`
}

type WinnerArchive struct {
	JobID                 string        `json:"jobId"`
	WinningCandidateIndex int           `json:"winningCandidateIndex"`
	SnapshotDir           string        `json:"snapshotDir"`
	ManifestPath          string        `json:"manifestPath"`
	DiffPath              string        `json:"diffPath"`
	WorkspaceDigest       string        `json:"workspaceDigest"`
	Diff                  WorkspaceDiff `json:"diff"`
}

type WorkspaceDiff struct {
	Entries    []DiffEntry `json:"entries"`
	DiffDigest string      `json:"diffDigest"`
}

type DiffEntry struct {
	RelPath      string  `json:"relPath"`
	Kind         string  `json:"kind"`
	BeforeSHA256 *string `json:"beforeSha256"`
	AfterSHA256  *string `json:"afterSha256"`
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
	ApprovalID   string `json:"approvalId"`
	CapsuleID    string `json:"capsuleId"`
	Namespace    string `json:"namespace"`
	CapabilityID string `json:"capabilityId"`
	// Scope can be passed directly to ApproveScoped as the scope override.
	Scope       map[string]any `json:"scope"`
	Status      string         `json:"status"`
	CreatedAtMs int64          `json:"createdAtMs"`
}

// ApprovalEvent records one committed approval transition.
type ApprovalEvent struct {
	Seq          uint64         `json:"seq"`
	ApprovalID   string         `json:"approvalId"`
	CapsuleID    string         `json:"capsuleId"`
	Namespace    string         `json:"namespace"`
	CapabilityID string         `json:"capabilityId"`
	Kind         string         `json:"kind"`
	Status       string         `json:"status"`
	Detail       map[string]any `json:"detail"`
	TimestampMs  int64          `json:"timestampMs"`
}

type ParkedJobApproval struct {
	Request ApprovalRequest `json:"request"`
	JobID   *string         `json:"jobId,omitempty"`
	Epoch   uint64          `json:"epoch"`
}

// GrantScope is either a generic resource/action scope or a Git repository scope.
type GrantScope struct {
	Kind        string   `json:"kind"`
	Resource    string   `json:"resource,omitempty"`
	Actions     []string `json:"actions,omitempty"`
	Repo        string   `json:"repo,omitempty"`
	RefPatterns []string `json:"refPatterns,omitempty"`
	AllowForce  bool     `json:"allowForce,omitempty"`
	AllowDelete bool     `json:"allowDelete,omitempty"`
}

// MarshalJSON includes required false flags on Git scopes and keeps the
// variant-specific fields out of generic scopes.
func (s GrantScope) MarshalJSON() ([]byte, error) {
	switch s.Kind {
	case "git":
		return json.Marshal(struct {
			Kind        string   `json:"kind"`
			Repo        string   `json:"repo"`
			RefPatterns []string `json:"refPatterns"`
			AllowForce  bool     `json:"allowForce"`
			AllowDelete bool     `json:"allowDelete"`
		}{s.Kind, s.Repo, s.RefPatterns, s.AllowForce, s.AllowDelete})
	case "generic":
		return json.Marshal(struct {
			Kind     string   `json:"kind"`
			Resource string   `json:"resource"`
			Actions  []string `json:"actions"`
		}{s.Kind, s.Resource, s.Actions})
	default:
		return nil, fmt.Errorf("unknown grant scope kind %q", s.Kind)
	}
}

type CapabilityGrant struct {
	GrantID      string     `json:"grantId"`
	CapsuleID    string     `json:"capsuleId"`
	Namespace    string     `json:"namespace"`
	CapabilityID string     `json:"capabilityId"`
	Scope        GrantScope `json:"scope"`
	Epoch        uint64     `json:"epoch"`
	CreatedAtMs  int64      `json:"createdAtMs"`
	ExpiresAtMs  *int64     `json:"expiresAtMs"`
	Revoked      bool       `json:"revoked"`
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
	// GetBudgetPool also returns the current balance and outstanding holds.
	AvailableMicroUsd      uint64                     `json:"availableMicroUsd,omitempty"`
	PendingUnknownMicroUsd uint64                     `json:"pendingUnknownMicroUsd,omitempty"`
	PendingUnknownSpends   []BudgetUnknownSpendRecord `json:"pendingUnknownSpends,omitempty"`
	ActiveSlices           []BudgetSliceHoldSummary   `json:"activeSlices,omitempty"`
}

type BudgetUnknownSpendRecord struct {
	Namespace        string  `json:"namespace"`
	OperationID      string  `json:"operationId"`
	PoolID           string  `json:"poolId"`
	CapsuleID        *string `json:"capsuleId"`
	SliceID          *string `json:"sliceId"`
	NodeID           *string `json:"nodeId"`
	Source           string  `json:"source"`
	ReservedMicroUsd uint64  `json:"reservedMicroUsd"`
	ActualMicroUsd   *uint64 `json:"actualMicroUsd"`
	ReleasedMicroUsd *uint64 `json:"releasedMicroUsd"`
	Status           string  `json:"status"`
	RequestDigestHex *string `json:"requestDigestHex"`
	Reason           string  `json:"reason"`
	ExternalBillRef  *string `json:"externalBillRef"`
	ResolvedBy       *string `json:"resolvedBy"`
	ReportedAtMs     int64   `json:"reportedAtMs"`
	ResolvedAtMs     *int64  `json:"resolvedAtMs"`
}

type BudgetSliceHoldSummary struct {
	SliceID                string  `json:"sliceId"`
	NodeID                 string  `json:"nodeId"`
	CapsuleID              *string `json:"capsuleId"`
	GrantedMicroUsd        uint64  `json:"grantedMicroUsd"`
	SpentMicroUsd          uint64  `json:"spentMicroUsd"`
	ReturnedMicroUsd       uint64  `json:"returnedMicroUsd"`
	HeldMicroUsd           uint64  `json:"heldMicroUsd"`
	Returning              bool    `json:"returning"`
	NodeEpoch              uint64  `json:"nodeEpoch"`
	PendingUnknownMicroUsd uint64  `json:"pendingUnknownMicroUsd"`
	Active                 bool    `json:"active"`
}

type AuditChainCheckpoint struct {
	ArchivedThroughSeq uint64  `json:"archivedThroughSeq"`
	CheckpointHash     string  `json:"checkpointHash"`
	ArchivedAtMs       int64   `json:"archivedAtMs"`
	ArchiveCutpointID  *string `json:"archiveCutpointId,omitempty"`
}

type GovernanceAuditEvent struct {
	Seq                uint64         `json:"seq"`
	TimestampMs        int64          `json:"timestampMs"`
	Namespace          string         `json:"namespace"`
	CapsuleID          *string        `json:"capsuleId,omitempty"`
	Actor              string         `json:"actor"`
	Kind               string         `json:"kind"`
	Traceparent        *string        `json:"traceparent,omitempty"`
	SubjectFingerprint *string        `json:"subjectFingerprint,omitempty"`
	Detail             map[string]any `json:"detail"`
	PrevHash           string         `json:"prevHash"`
	EntryHash          string         `json:"entryHash"`
}

type AuditListResponse struct {
	Events     []GovernanceAuditEvent `json:"events"`
	Checkpoint *AuditChainCheckpoint  `json:"checkpoint"`
	ChainValid bool                   `json:"chainValid"`
	HeadHash   *string                `json:"headHash"`
	ChainError *string                `json:"chainError"`
}
