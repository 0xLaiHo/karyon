use crate::ControlError;
use karyon_schema::NodeId;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "PascalCase")]
pub enum NodeTaint {
    DiskPressure,
    MemoryPressure,
    ThinPoolMetadataPressure,
    Cordoned,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NodeCapacitySnapshot {
    pub node_id: NodeId,
    #[serde(default)]
    pub cached_images: HashSet<String>,
    #[serde(default)]
    pub cached_repos: HashSet<String>,
    pub free_memory_mb: u64,
    pub total_memory_mb: u64,
    #[serde(default)]
    pub active_capsules: usize,
    #[serde(default)]
    pub taints: Vec<NodeTaint>,
    #[serde(default = "default_true")]
    pub online: bool,
    #[serde(default)]
    pub supports_hard_disk_quota: bool,
}

fn default_true() -> bool {
    true
}

impl NodeCapacitySnapshot {
    pub fn has_blocking_taint(&self) -> bool {
        self.taints.iter().any(|t| {
            matches!(
                t,
                NodeTaint::DiskPressure
                    | NodeTaint::MemoryPressure
                    | NodeTaint::ThinPoolMetadataPressure
                    | NodeTaint::Cordoned
            )
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SchedulingRequest {
    pub image: String,
    pub repo: Option<String>,
    pub required_memory_mb: u64,
    pub require_hard_disk_quota: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ScheduledNodeChoice {
    pub node_id: NodeId,
    pub score: f64,
    pub image_hit: bool,
    pub repo_hit: bool,
    pub memory_ratio: f64,
}

/// Deterministic locality-aware scheduler (Plan Task 9).
///
/// Score formula:
/// `50 * image_hit + 30 * repo_hit + 20 * (free_mem / total_mem)`
///
/// Unconditionally skips offline nodes, nodes with insufficient free memory, and nodes carrying
/// `DiskPressure`, `MemoryPressure`, or `Cordoned` taints.
#[derive(Clone, Copy, Debug, Default)]
pub struct LocalityScheduler;

impl LocalityScheduler {
    pub const IMAGE_WEIGHT: f64 = 50.0;
    pub const REPO_WEIGHT: f64 = 30.0;
    pub const MEMORY_WEIGHT: f64 = 20.0;

    pub fn new() -> Self {
        Self
    }

    pub fn score_node(
        &self,
        node: &NodeCapacitySnapshot,
        req: &SchedulingRequest,
    ) -> Option<ScheduledNodeChoice> {
        if !node.online || node.has_blocking_taint() {
            return None;
        }
        if req.require_hard_disk_quota && !node.supports_hard_disk_quota {
            return None;
        }
        if node.total_memory_mb == 0 || node.free_memory_mb < req.required_memory_mb {
            return None;
        }

        let image_hit = node.cached_images.contains(&req.image);
        let repo_hit = req
            .repo
            .as_deref()
            .is_some_and(|r| node.cached_repos.contains(r));
        let ratio = (node.free_memory_mb.min(node.total_memory_mb) as f64)
            / (node.total_memory_mb as f64);

        let score = if image_hit { Self::IMAGE_WEIGHT } else { 0.0 }
            + if repo_hit { Self::REPO_WEIGHT } else { 0.0 }
            + Self::MEMORY_WEIGHT * ratio;

        Some(ScheduledNodeChoice {
            node_id: node.node_id.clone(),
            score,
            image_hit,
            repo_hit,
            memory_ratio: ratio,
        })
    }

    pub fn select_node(
        &self,
        nodes: &[NodeCapacitySnapshot],
        req: &SchedulingRequest,
    ) -> Result<ScheduledNodeChoice, ControlError> {
        self.select_with_headroom(nodes, req, |_| 0.0)
    }

    pub(crate) fn select_with_headroom(
        &self,
        nodes: &[NodeCapacitySnapshot],
        req: &SchedulingRequest,
        headroom: impl Fn(&NodeId) -> f64,
    ) -> Result<ScheduledNodeChoice, ControlError> {
        let mut eligible: Vec<(&NodeCapacitySnapshot, ScheduledNodeChoice)> = nodes
            .iter()
            .filter_map(|n| {
                self.score_node(n, req).map(|mut choice| {
                    choice.score += 10.0 * headroom(&n.node_id);
                    (n, choice)
                })
            })
            .collect();

        if eligible.is_empty() {
            return Err(ControlError::NodeUnavailable(format!(
                "no healthy untainted node can schedule image '{}' (required_memory_mb={})",
                req.image, req.required_memory_mb
            )));
        }

        eligible.sort_by(|(na, ca), (nb, cb)| {
            // 1. Higher locality score wins
            cb.score
                .partial_cmp(&ca.score)
                .unwrap_or(Ordering::Equal)
                // 2. More free memory wins
                .then_with(|| nb.free_memory_mb.cmp(&na.free_memory_mb))
                // 3. Fewer active capsules wins
                .then_with(|| na.active_capsules.cmp(&nb.active_capsules))
                // 4. Deterministic lexicographic node_id tie-break
                .then_with(|| na.node_id.0.cmp(&nb.node_id.0))
        });

        Ok(eligible[0].1.clone())
    }
}
