pub mod job;
pub mod service;
pub mod service_ledger;
mod service_controller;

pub use job::{
    AgentJobRequest, AgentJobResult, CandidateInput, CandidateVerification,
    DiffEntry, DiffKind, PinnedProtectedPath, ProtectedPathTamper, WinnerArchive,
    WorkspaceDiff, compute_hook_free_workspace_diff,
};
pub use service::{
    AgentServiceReconciler, CoalesceOutcome, ServiceAlertEvent, ServiceBindingState,
    ServiceCapsuleRuntime,
};
