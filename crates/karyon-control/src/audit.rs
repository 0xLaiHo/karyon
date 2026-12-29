//! Tamper-evident hash-chained governance audit log (Ticket 09).
//!
//! Every privileged governance action (`GrantIssued`, `GrantRevoked`, `VaultCredentialUsed`,
//! `GitPush`, `BudgetSettled`, `ApiKeyCreated`, `ApiKeyRevoked`, `NodeCordoned`, `NodeDrained`)
//! is persisted deterministically in SQLite (`audit_events`) chained via:
//! `entry_hash = SHA-256(seq || timestamp_ms || prev_hash || canonical_fields)`.

use karyon_schema::{AuditEventKind, AuditRecordInput, GovernanceAuditEvent};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Deterministic 32-byte all-zero genesis hash anchoring audit sequence #1.
pub const GENESIS_AUDIT_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuditChainCheckpoint {
    pub archived_through_seq: u64,
    pub checkpoint_hash: String,
    pub archived_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_cutpoint_id: Option<String>,
}

pub fn verify_audit_chain_from_checkpoint(
    events: &[GovernanceAuditEvent],
    checkpoint: Option<&AuditChainCheckpoint>,
) -> Result<(), String> {
    let (archived_seq, anchor) = match checkpoint {
        Some(cp) => {
            if cp.archived_through_seq == 0
                || cp.checkpoint_hash.len() != 64
                || !cp
                    .checkpoint_hash
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                return Err("invalid audit archive checkpoint".into());
            }
            (cp.archived_through_seq, cp.checkpoint_hash.as_str())
        }
        None => (0, GENESIS_AUDIT_HASH),
    };
    if let Some(first) = events.first()
        && archived_seq.checked_add(1) != Some(first.seq)
    {
        return Err(format!(
            "audit chain sequence gap after {archived_seq}: got {}",
            first.seq
        ));
    }
    verify_audit_chain(events, anchor)
}

/// Computes the deterministic SHA-256 chain hash for a single governance audit event.
#[allow(clippy::too_many_arguments)]
pub fn compute_audit_entry_hash(
    seq: u64,
    timestamp_ms: i64,
    prev_hash: &str,
    namespace: &str,
    capsule_id: Option<&str>,
    actor: &str,
    kind: AuditEventKind,
    traceparent: Option<&str>,
    subject_fingerprint: Option<&str>,
    detail_json: &str,
) -> String {
    let kind_str = serde_json::to_string(&kind).unwrap_or_else(|_| "\"unknown\"".to_owned());
    let mut hasher = Sha256::new();
    hasher.update(b"karyon.audit.v1\0");
    hasher.update(seq.to_be_bytes());
    hasher.update(timestamp_ms.to_be_bytes());
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"\0");
    hasher.update(namespace.as_bytes());
    hasher.update(b"\0");
    hasher.update(capsule_id.unwrap_or("").as_bytes());
    hasher.update(b"\0");
    hasher.update(actor.as_bytes());
    hasher.update(b"\0");
    hasher.update(kind_str.as_bytes());
    hasher.update(b"\0");
    hasher.update(traceparent.unwrap_or("").as_bytes());
    hasher.update(b"\0");
    hasher.update(subject_fingerprint.unwrap_or("").as_bytes());
    hasher.update(b"\0");
    hasher.update(detail_json.as_bytes());
    hex::encode(hasher.finalize())
}

/// Builds a sealed `GovernanceAuditEvent` linked to `prev_hash`.
pub fn seal_audit_event(
    seq: u64,
    timestamp_ms: i64,
    prev_hash: &str,
    input: AuditRecordInput,
) -> GovernanceAuditEvent {
    let detail_json = serde_json::to_string(&input.detail).unwrap_or_else(|_| "{}".to_owned());
    let entry_hash = compute_audit_entry_hash(
        seq,
        timestamp_ms,
        prev_hash,
        &input.namespace.0,
        input.capsule_id.as_ref().map(|c| c.0.as_str()),
        &input.actor,
        input.kind,
        input.traceparent.as_deref(),
        input.subject_fingerprint.as_deref(),
        &detail_json,
    );
    GovernanceAuditEvent {
        seq,
        timestamp_ms,
        namespace: input.namespace,
        capsule_id: input.capsule_id,
        actor: input.actor,
        kind: input.kind,
        traceparent: input.traceparent,
        subject_fingerprint: input.subject_fingerprint,
        detail: input.detail,
        prev_hash: prev_hash.to_owned(),
        entry_hash,
    }
}

/// Verifies integrity of a contiguous audit chain slice starting from `expected_initial_prev_hash`
/// (pass `GENESIS_AUDIT_HASH` when verifying from sequence 1).
pub fn verify_audit_chain(
    events: &[GovernanceAuditEvent],
    expected_initial_prev_hash: &str,
) -> Result<(), String> {
    let mut prev = expected_initial_prev_hash.to_owned();
    let mut last_seq: Option<u64> = None;

    for ev in events {
        if let Some(prev_seq) = last_seq
            && ev.seq != prev_seq + 1
        {
            return Err(format!(
                "audit chain sequence gap: expected {}, got {}",
                prev_seq + 1,
                ev.seq
            ));
        }
        if ev.prev_hash != prev {
            return Err(format!(
                "audit chain prev_hash mismatch at seq {}: expected '{}', got '{}'",
                ev.seq, prev, ev.prev_hash
            ));
        }
        let detail_json = serde_json::to_string(&ev.detail).unwrap_or_else(|_| "{}".to_owned());
        let expected_hash = compute_audit_entry_hash(
            ev.seq,
            ev.timestamp_ms,
            &ev.prev_hash,
            &ev.namespace.0,
            ev.capsule_id.as_ref().map(|c| c.0.as_str()),
            &ev.actor,
            ev.kind,
            ev.traceparent.as_deref(),
            ev.subject_fingerprint.as_deref(),
            &detail_json,
        );
        if ev.entry_hash != expected_hash {
            return Err(format!(
                "audit chain entry_hash tampered at seq {}: expected '{}', got '{}'",
                ev.seq, expected_hash, ev.entry_hash
            ));
        }
        prev = ev.entry_hash.clone();
        last_seq = Some(ev.seq);
    }
    Ok(())
}
