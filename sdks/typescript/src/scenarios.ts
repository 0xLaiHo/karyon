export type GrantScope =
  | { kind: "generic"; resource: string; actions: string[] }
  | { kind: "git"; repo: string; refPatterns: string[]; allowForce: boolean; allowDelete: boolean };

export interface CapabilityGrant {
  grantId: string;
  capsuleId: string;
  namespace: string;
  capabilityId: string;
  scope: GrantScope;
  epoch: number;
  createdAtMs: number;
  expiresAtMs?: number | null;
  revoked: boolean;
}

export type ApprovalStatus = "PENDING" | "APPROVED" | "DENIED" | "CANCELLED";

export interface ApprovalRequest {
  approvalId: string;
  capsuleId: string;
  namespace: string;
  capabilityId: string;
  scope: GrantScope;
  status: ApprovalStatus;
  createdAtMs: number;
}

export interface ParkedJobApproval extends Record<string, unknown> {
  request: ApprovalRequest;
  jobId: string | null;
  epoch: number;
}

export interface ApprovalEvent {
  seq: number;
  approvalId: string;
  capsuleId: string;
  namespace: string;
  capabilityId: string;
  kind: string;
  status: ApprovalStatus;
  detail: { jobId?: string | null; grantId?: string; [key: string]: unknown };
  timestampMs: number;
}

export interface BudgetPoolSpec {
  poolId: string;
  namespace: string;
  maxCostMicroUsd: number;
  pricingVersion: string;
}

export interface BudgetPoolState extends BudgetPoolSpec, Record<string, unknown> {
  spentMicroUsd: number;
  heldMicroUsd: number;
  // GET includes the outstanding holds and available balance. Creation returns the base state.
  availableMicroUsd?: number;
  pendingUnknownMicroUsd?: number;
  pendingUnknownSpends?: BudgetUnknownSpendRecord[];
  activeSlices?: BudgetSliceHoldSummary[];
}

export interface BudgetUnknownSpendRecord {
  namespace: string;
  operationId: string;
  poolId: string;
  capsuleId: string | null;
  sliceId: string | null;
  nodeId: string | null;
  source: "slice_op" | "reservation" | "node_disk_loss";
  reservedMicroUsd: number;
  actualMicroUsd: number | null;
  releasedMicroUsd: number | null;
  status: "pending" | "resolved";
  requestDigestHex: string | null;
  reason: string;
  externalBillRef: string | null;
  resolvedBy: string | null;
  reportedAtMs: number;
  resolvedAtMs: number | null;
}

export interface BudgetSliceHoldSummary {
  sliceId: string;
  nodeId: string;
  capsuleId: string | null;
  grantedMicroUsd: number;
  spentMicroUsd: number;
  returnedMicroUsd: number;
  heldMicroUsd: number;
  returning: boolean;
  nodeEpoch: number;
  pendingUnknownMicroUsd: number;
  active: boolean;
}

export interface AuditChainCheckpoint {
  archivedThroughSeq: number;
  checkpointHash: string;
  archivedAtMs: number;
  archiveCutpointId?: string;
}

export type AuditEventKind =
  | "grantIssued" | "grantRevoked" | "vaultCredentialUsed" | "gitPush" | "budgetSettled"
  | "apiKeyCreated" | "apiKeyRevoked" | "nodeCordoned" | "nodeDrained";

export interface GovernanceAuditEvent {
  seq: number;
  timestampMs: number;
  namespace: string;
  capsuleId?: string;
  actor: string;
  kind: AuditEventKind;
  traceparent?: string;
  subjectFingerprint?: string;
  detail: Record<string, unknown>;
  prevHash: string;
  entryHash: string;
}

export interface AuditListResponse {
  events: GovernanceAuditEvent[];
  checkpoint: AuditChainCheckpoint | null;
  chainValid: boolean;
  headHash: string | null;
  chainError: string | null;
}

export interface CandidateTurn {
  prompt: string;
  label?: string;
  driver?: string;
  model?: string;
  args?: string[];
}

// Serde renames the enum variants to camelCase but keeps their inner fields in snake_case.
export type ProtectedPathTamper =
  | { symlinkAliasOrEscape: { path: string; detail: string } }
  | { hardLinkAlias: { path: string; protected_path: string } }
  | { whiteoutOrCharDevice: { path: string } }
  | "gitConfigurationChanged"
  | { deletedProtectedCopy: { protected_path: string } }
  | { parentDirectoryReplaced: { ancestor: string; protected_path: string } }
  | { fileTypeReplaced: { protected_path: string; detail: string } }
  | { protectedContentModified: { protected_path: string } };

export interface CandidateVerification {
  candidateIndex: number;
  candidateCapsuleId: string;
  verifierCapsuleId: string;
  exitCode: number;
  passed: boolean;
  stdout: string;
  stderr: string;
  tamperAttempts: ProtectedPathTamper[];
  mountedRoVerified: boolean;
  label?: string;
  score?: number;
  metrics?: Record<string, number>;
  spentMicroUsd?: number;
}

export interface WorkspaceDiff {
  entries: Array<{
    relPath: string;
    kind: "ADDED" | "MODIFIED" | "DELETED";
    beforeSha256: string | null;
    afterSha256: string | null;
  }>;
  diffDigest: string;
}

export interface WinnerArchive {
  jobId: string;
  winningCandidateIndex: number;
  snapshotDir: string;
  manifestPath: string;
  diffPath: string;
  workspaceDigest: string;
  diff: WorkspaceDiff;
}
