use crate::capsule::{CapsuleId, Namespace};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

/// Standard W3C Trace Context HTTP header name.
pub const TRACEPARENT_HEADER: &str = "traceparent";

/// Parsed W3C Trace Context (`00-<32-hex trace-id>-<16-hex parent-id>-<2-hex flags>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceContext {
    pub trace_id: String,
    pub parent_id: String,
    pub flags: u8,
}

impl TraceContext {
    /// Generates a fresh sampled W3C Trace Context (`flags = 0x01`).
    pub fn generate() -> Self {
        let trace_uuid = uuid::Uuid::new_v4().simple().to_string();
        let span_uuid = uuid::Uuid::new_v4().simple().to_string();
        Self {
            trace_id: trace_uuid,
            parent_id: span_uuid[..16].to_owned(),
            flags: 0x01,
        }
    }

    /// Parses a W3C `traceparent` header value, validating version `00`, non-zero trace/parent IDs,
    /// and strict lowercase hex format.
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let mut parts = trimmed.split('-');
        let version = parts.next()?;
        let trace_id = parts.next()?;
        let parent_id = parts.next()?;
        let flags_hex = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        if version != "00" || trace_id.len() != 32 || parent_id.len() != 16 || flags_hex.len() != 2
        {
            return None;
        }
        if !trace_id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            || !parent_id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            || !flags_hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return None;
        }
        if trace_id.bytes().all(|b| b == b'0') || parent_id.bytes().all(|b| b == b'0') {
            return None;
        }
        let flags = u8::from_str_radix(flags_hex, 16).ok()?;
        Some(Self {
            trace_id: trace_id.to_owned(),
            parent_id: parent_id.to_owned(),
            flags,
        })
    }

    /// Parses `raw` if valid, otherwise generates a new sampled `TraceContext`.
    pub fn parse_or_generate(raw: Option<&str>) -> Self {
        raw.and_then(Self::parse).unwrap_or_else(Self::generate)
    }

    /// Derives a child span context preserving `trace_id` and `flags` while minting a new span ID.
    pub fn child_span(&self) -> Self {
        let span_uuid = uuid::Uuid::new_v4().simple().to_string();
        Self {
            trace_id: self.trace_id.clone(),
            parent_id: span_uuid[..16].to_owned(),
            flags: self.flags,
        }
    }

    /// Formats as a canonical W3C `traceparent` header value.
    pub fn to_header_value(&self) -> String {
        format!("00-{}-{}-{:02x}", self.trace_id, self.parent_id, self.flags)
    }
}

/// Computes a non-reversible SHA-256 fingerprint prefix (`sha256:<16-hex>`) for secrets/credentials
/// recorded in tamper-evident governance audit logs (never storing raw secret bytes).
pub fn audit_secret_fingerprint(raw_secret: &str) -> String {
    let digest = hex::encode(Sha256::digest(raw_secret.as_bytes()));
    format!("sha256:{}", &digest[..16])
}

/// Classification of tamper-evident governance audit events recorded in the hash chain.
#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum AuditEventKind {
    GrantIssued,
    GrantRevoked,
    VaultCredentialUsed,
    GitPush,
    BudgetSettled,
    ApiKeyCreated,
    ApiKeyRevoked,
    NodeCordoned,
    NodeDrained,
}

/// Input payload used to append a new entry into the tamper-evident governance audit chain.
#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuditRecordInput {
    pub namespace: Namespace,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capsule_id: Option<CapsuleId>,
    pub actor: String,
    pub kind: AuditEventKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_fingerprint: Option<String>,
    pub detail: serde_json::Value,
}

/// Single persisted, hash-chained governance audit event (`entry_hash = SHA-256(prev_hash || ...)`).
#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GovernanceAuditEvent {
    pub seq: u64,
    pub timestamp_ms: i64,
    pub namespace: Namespace,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capsule_id: Option<CapsuleId>,
    pub actor: String,
    pub kind: AuditEventKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_fingerprint: Option<String>,
    pub detail: serde_json::Value,
    pub prev_hash: String,
    pub entry_hash: String,
}
