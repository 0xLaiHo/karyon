use karyon_schema::CapsuleId;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CapsuleActivitySnapshot {
    pub capsule_id: CapsuleId,
    pub last_active_ms: i64,
    pub in_flight_ops: u64,
    pub total_turns: u64,
}

/// Tracks per-Capsule in-flight execution state and last-activity timestamps so active Capsules
/// are never idle-reaped while expired idle Capsules are deterministically surfaced for logical
/// release (`<5ms`).
#[derive(Default)]
pub struct ActivityTracker {
    entries: Mutex<HashMap<CapsuleId, CapsuleActivitySnapshot>>,
}

impl ActivityTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, capsule_id: CapsuleId, now_ms: i64) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                capsule_id.clone(),
                CapsuleActivitySnapshot {
                    capsule_id,
                    last_active_ms: now_ms,
                    in_flight_ops: 0,
                    total_turns: 0,
                },
            );
    }

    pub fn remove(&self, capsule_id: &CapsuleId) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(capsule_id);
    }

    pub fn touch(&self, capsule_id: &CapsuleId, now_ms: i64) {
        if let Some(e) = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(capsule_id)
        {
            e.last_active_ms = now_ms;
        }
    }

    pub fn begin_op(&self, capsule_id: &CapsuleId, now_ms: i64) {
        if let Some(e) = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(capsule_id)
        {
            e.in_flight_ops = e.in_flight_ops.saturating_add(1);
            e.last_active_ms = now_ms;
        }
    }

    pub fn end_op(&self, capsule_id: &CapsuleId, count_turn: bool, now_ms: i64) {
        if let Some(e) = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(capsule_id)
        {
            e.in_flight_ops = e.in_flight_ops.saturating_sub(1);
            if count_turn {
                e.total_turns = e.total_turns.saturating_add(1);
            }
            e.last_active_ms = now_ms;
        }
    }

    /// Returns Capsules that have ZERO in-flight ops AND have been idle for `>= idle_ttl_ms`.
    pub fn find_idle_expired(&self, idle_ttl_ms: i64, now_ms: i64) -> Vec<CapsuleId> {
        let g = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        g.values()
            .filter(|e| e.in_flight_ops == 0 && now_ms.saturating_sub(e.last_active_ms) >= idle_ttl_ms)
            .map(|e| e.capsule_id.clone())
            .collect()
    }

    pub fn snapshot(&self) -> Vec<CapsuleActivitySnapshot> {
        let mut out: Vec<CapsuleActivitySnapshot> = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        out.sort_by(|a, b| a.capsule_id.0.cmp(&b.capsule_id.0));
        out
    }
}
