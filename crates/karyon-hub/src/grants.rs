use crate::HubError;
use karyon_schema::{
    ApprovalRequest, ApprovalStatus, CapabilityGrant, CapsuleId, Epoch, GitGrantScope, GrantScope,
    Namespace,
};
use std::collections::HashMap;
use std::sync::RwLock;

#[derive(Clone, Debug)]
struct CapsuleGrantState {
    namespace: Namespace,
    epoch: Epoch,
    released: bool,
}

#[derive(Default)]
struct GrantStoreInner {
    capsules: HashMap<CapsuleId, CapsuleGrantState>,
    grants: HashMap<String, CapabilityGrant>,
    approvals: HashMap<String, ApprovalRequest>,
}

/// Manages reusable, scoped `CapabilityGrant`s and parked `ApprovalRequest`s bound strictly to
/// a single `CapsuleId` (ADR-0010, Review Focus #4).
///
/// - Grants NEVER transfer across `Fork`.
/// - Releasing or expiring a Capsule revokes all of its grants AND cancels every parked
///   `ApprovalRequest`, rejecting any late human click from minting an active grant.
#[derive(Default)]
pub struct GrantManager {
    inner: RwLock<GrantStoreInner>,
}

impl GrantManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_capsule(&self, capsule_id: CapsuleId, namespace: Namespace, epoch: Epoch) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.capsules.insert(
            capsule_id,
            CapsuleGrantState {
                namespace,
                epoch,
                released: false,
            },
        );
    }

    pub fn is_capsule_live(&self, capsule_id: &CapsuleId) -> bool {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard
            .capsules
            .get(capsule_id)
            .map(|c| !c.released)
            .unwrap_or(true)
    }

    /// Parks a new `ApprovalRequest` for a live Capsule. Fails if the Capsule is already released.
    pub fn request_approval(
        &self,
        capsule_id: CapsuleId,
        namespace: Namespace,
        capability_id: impl Into<String>,
        scope: GrantScope,
        now_ms: i64,
    ) -> Result<ApprovalRequest, HubError> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(cap) = guard.capsules.get(&capsule_id) {
            if cap.released {
                return Err(HubError::CapsuleReleased(capsule_id.0));
            }
            if cap.namespace != namespace {
                return Err(HubError::Forbidden(format!(
                    "capsule '{}' belongs to namespace '{}', not '{}'",
                    capsule_id.0, cap.namespace.0, namespace.0
                )));
            }
        } else {
            guard.capsules.insert(
                capsule_id.clone(),
                CapsuleGrantState {
                    namespace: namespace.clone(),
                    epoch: Epoch(1),
                    released: false,
                },
            );
        }

        let approval_id = format!("apr_{}", uuid::Uuid::new_v4().simple());
        let req = ApprovalRequest {
            approval_id: approval_id.clone(),
            capsule_id,
            namespace,
            capability_id: capability_id.into(),
            scope,
            status: ApprovalStatus::Pending,
            created_at_ms: now_ms,
        };
        guard.approvals.insert(approval_id, req.clone());
        Ok(req)
    }

    /// Approves a parked `ApprovalRequest` and mints a reusable scoped `CapabilityGrant`.
    /// Rejects any late approval click after the Capsule was released/expired or the request was
    /// cancelled/denied (Review Focus #4).
    pub fn approve_request(
        &self,
        approval_id: &str,
        expires_at_ms: Option<i64>,
        now_ms: i64,
    ) -> Result<CapabilityGrant, HubError> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let req = guard
            .approvals
            .get(approval_id)
            .cloned()
            .ok_or_else(|| HubError::NotFound(format!("approval request '{approval_id}'")))?;

        if req.status != ApprovalStatus::Pending {
            return Err(HubError::ApprovalNotPending {
                approval_id: approval_id.to_owned(),
                status: req.status,
            });
        }

        let Some(cap_state) = guard.capsules.get(&req.capsule_id).cloned() else {
            if let Some(r) = guard.approvals.get_mut(approval_id) {
                r.status = ApprovalStatus::Cancelled;
            }
            return Err(HubError::CapsuleReleased(req.capsule_id.0));
        };
        if cap_state.released {
            if let Some(r) = guard.approvals.get_mut(approval_id) {
                r.status = ApprovalStatus::Cancelled;
            }
            return Err(HubError::CapsuleReleased(req.capsule_id.0));
        }

        if let Some(r) = guard.approvals.get_mut(approval_id) {
            r.status = ApprovalStatus::Approved;
        }

        let grant = CapabilityGrant {
            grant_id: format!("grt_{}", uuid::Uuid::new_v4().simple()),
            capsule_id: req.capsule_id,
            namespace: req.namespace,
            capability_id: req.capability_id,
            scope: req.scope,
            epoch: cap_state.epoch,
            created_at_ms: now_ms,
            expires_at_ms,
            revoked: false,
        };
        guard.grants.insert(grant.grant_id.clone(), grant.clone());
        Ok(grant)
    }

    pub fn deny_request(&self, approval_id: &str) -> Result<ApprovalRequest, HubError> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let req = guard
            .approvals
            .get_mut(approval_id)
            .ok_or_else(|| HubError::NotFound(format!("approval request '{approval_id}'")))?;
        if req.status != ApprovalStatus::Pending {
            return Err(HubError::ApprovalNotPending {
                approval_id: approval_id.to_owned(),
                status: req.status,
            });
        }
        req.status = ApprovalStatus::Denied;
        Ok(req.clone())
    }

    pub fn get_approval(&self, approval_id: &str) -> Option<ApprovalRequest> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.approvals.get(approval_id).cloned()
    }

    pub fn list_pending_approvals(&self, namespace: Option<&Namespace>) -> Vec<ApprovalRequest> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard
            .approvals
            .values()
            .filter(|a| {
                a.status == ApprovalStatus::Pending
                    && namespace.map(|ns| &a.namespace == ns).unwrap_or(true)
            })
            .cloned()
            .collect()
    }

    pub fn issue_grant(&self, grant: CapabilityGrant) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard
            .capsules
            .entry(grant.capsule_id.clone())
            .or_insert_with(|| CapsuleGrantState {
                namespace: grant.namespace.clone(),
                epoch: grant.epoch,
                released: false,
            });
        guard.grants.insert(grant.grant_id.clone(), grant);
    }

    pub fn revoke_grant(&self, grant_id: &str) -> bool {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(g) = guard.grants.get_mut(grant_id) {
            g.revoked = true;
            true
        } else {
            false
        }
    }

    /// Marks the Capsule released/expired, revokes all of its `CapabilityGrant`s, AND cancels
    /// every parked `ApprovalRequest` for that Capsule (Review Focus #4).
    pub fn revoke_all_for_capsule(&self, capsule_id: &CapsuleId) -> Vec<String> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(cap) = guard.capsules.get_mut(capsule_id) {
            cap.released = true;
        } else {
            guard.capsules.insert(
                capsule_id.clone(),
                CapsuleGrantState {
                    namespace: Namespace::default(),
                    epoch: Epoch(0),
                    released: true,
                },
            );
        }
        for g in guard.grants.values_mut() {
            if &g.capsule_id == capsule_id {
                g.revoked = true;
            }
        }
        let mut cancelled = Vec::new();
        for a in guard.approvals.values_mut() {
            if &a.capsule_id == capsule_id && a.status == ApprovalStatus::Pending {
                a.status = ApprovalStatus::Cancelled;
                cancelled.push(a.approval_id.clone());
            }
        }
        cancelled
    }

    pub fn has_active_grant(
        &self,
        bound_capsule_id: &CapsuleId,
        namespace: &Namespace,
        capability_id: &str,
        now_ms: i64,
    ) -> bool {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        if guard
            .capsules
            .get(bound_capsule_id)
            .is_some_and(|c| c.released)
        {
            return false;
        }
        guard.grants.values().any(|g| {
            &g.capsule_id == bound_capsule_id
                && &g.namespace == namespace
                && g.capability_id == capability_id
                && g.is_active(now_ms)
        })
    }

    /// Returns `true` if `bound_capsule_id` holds at least one active, unrevoked, unexpired
    /// `GrantScope::Git` grant covering `repo` at `epoch` (`O2`: authorizes `info/refs` reads).
    pub fn has_active_git_repo_grant(
        &self,
        bound_capsule_id: &CapsuleId,
        namespace: &Namespace,
        epoch: Epoch,
        repo: &str,
        now_ms: i64,
    ) -> bool {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        if guard
            .capsules
            .get(bound_capsule_id)
            .is_some_and(|c| c.released)
        {
            return false;
        }
        guard.grants.values().any(|g| {
            &g.capsule_id == bound_capsule_id
                && &g.namespace == namespace
                && g.epoch == epoch
                && g.is_active(now_ms)
                && matches!(&g.scope, GrantScope::Git(scope) if scope.repo == repo)
        })
    }

    /// Validates whether `bound_capsule_id` holds an active reusable Git `CapabilityGrant`
    /// covering `(repo, full_ref)` with the required `needs_force` and independent `needs_delete`
    /// permissions (ADR-0010).
    #[allow(clippy::too_many_arguments)]
    pub fn find_matching_git_grant(
        &self,
        bound_capsule_id: &CapsuleId,
        namespace: &Namespace,
        epoch: Epoch,
        repo: &str,
        full_ref: &str,
        needs_force: bool,
        needs_delete: bool,
        now_ms: i64,
    ) -> Option<CapabilityGrant> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        if guard
            .capsules
            .get(bound_capsule_id)
            .is_some_and(|c| c.released)
        {
            return None;
        }
        guard
            .grants
            .values()
            .find(|g| {
                &g.capsule_id == bound_capsule_id
                    && &g.namespace == namespace
                    && g.epoch == epoch
                    && g.is_active(now_ms)
                    && match &g.scope {
                        GrantScope::Git(scope) => {
                            git_scope_allows(scope, repo, full_ref, needs_force, needs_delete)
                        }
                        GrantScope::Generic { .. } => false,
                    }
            })
            .cloned()
    }

    pub fn list_active_for_capsule(
        &self,
        capsule_id: &CapsuleId,
        now_ms: i64,
    ) -> Vec<CapabilityGrant> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        if guard.capsules.get(capsule_id).is_some_and(|c| c.released) {
            return Vec::new();
        }
        guard
            .grants
            .values()
            .filter(|g| &g.capsule_id == capsule_id && g.is_active(now_ms))
            .cloned()
            .collect()
    }
}

pub fn git_scope_allows(
    scope: &GitGrantScope,
    repo: &str,
    full_ref: &str,
    needs_force: bool,
    needs_delete: bool,
) -> bool {
    if scope.repo != repo {
        return false;
    }
    if needs_delete && !scope.allow_delete {
        return false;
    }
    if needs_force && !scope.allow_force {
        return false;
    }
    scope
        .ref_patterns
        .iter()
        .any(|pat| ref_matches_pattern(pat, full_ref))
}

/// Strictly validates a Git ref name against a scoped pattern (exact or `*` wildcard).
pub fn ref_matches_pattern(pattern: &str, full_ref: &str) -> bool {
    if !full_ref.starts_with("refs/")
        || full_ref.contains("..")
        || full_ref.contains("@{")
        || full_ref.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    if let Some(prefix) = pattern.strip_suffix("/*") {
        let slash_prefix = format!("{prefix}/");
        return full_ref.starts_with(&slash_prefix) && full_ref.len() > slash_prefix.len();
    }
    if !pattern.contains('*') {
        return pattern == full_ref;
    }
    wildcard_match(pattern.as_bytes(), full_ref.as_bytes())
}

fn wildcard_match(pat: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;
    while t < text.len() {
        if p < pat.len() && pat[p] == text[t] {
            p += 1;
            t += 1;
        } else if p < pat.len() && pat[p] == b'*' {
            star_idx = Some(p);
            match_idx = t;
            p += 1;
        } else if let Some(s) = star_idx {
            p = s + 1;
            match_idx += 1;
            t = match_idx;
        } else {
            return false;
        }
    }
    while p < pat.len() && pat[p] == b'*' {
        p += 1;
    }
    p == pat.len()
}
