use karyon_control::NodeTaint;
use serde::{Deserialize, Serialize};

pub const SOFT_WATERMARK_PCT: u8 = 80;
pub const HARD_WATERMARK_PCT: u8 = 90;
pub const RECOVERY_HYSTERESIS_PCT: u8 = 85;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ResourceUsageSample {
    pub disk_used_bytes: u64,
    pub disk_total_bytes: u64,
    pub mem_used_mb: u64,
    pub mem_total_mb: u64,
}

impl ResourceUsageSample {
    pub fn disk_pct(&self) -> u8 {
        if self.disk_total_bytes == 0 {
            return 0;
        }
        ((self.disk_used_bytes.saturating_mul(100)) / self.disk_total_bytes).min(100) as u8
    }

    pub fn mem_pct(&self) -> u8 {
        if self.mem_total_mb == 0 {
            return 0;
        }
        ((self.mem_used_mb.saturating_mul(100)) / self.mem_total_mb).min(100) as u8
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WatermarkStatus {
    pub disk_pct: u8,
    pub mem_pct: u8,
    pub should_evict_cold_cache: bool,
    pub taints: Vec<NodeTaint>,
}

#[cfg(target_os = "linux")]
pub(crate) fn sample_node(
    path: &std::path::Path,
) -> Result<
    (
        ResourceUsageSample,
        u8,
        Option<karyon_substrate::ThinPoolStatus>,
    ),
    crate::NodeError,
> {
    use std::fs;
    let stats = rustix::fs::statvfs(path).map_err(std::io::Error::from)?;
    let inode_pct = stats
        .f_files
        .saturating_sub(stats.f_favail)
        .saturating_mul(100)
        .checked_div(stats.f_files)
        .unwrap_or(0) as u8;
    let meminfo = fs::read_to_string("/proc/meminfo")?;
    let mem_mb = |key: &str| -> std::io::Result<u64> {
        meminfo
            .lines()
            .find_map(|l| l.strip_prefix(key))
            .and_then(|s| s.split_whitespace().next()?.parse::<u64>().ok())
            .map(|n| n / 1024)
            .ok_or_else(|| std::io::Error::other(format!("missing /proc/meminfo {key}")))
    };
    let mut total = mem_mb("MemTotal:")?;
    let mut free = mem_mb("MemAvailable:")?;
    let cgroup = fs::read_to_string("/proc/self/cgroup")?;
    if let Some(rel) = cgroup.lines().find_map(|s| s.strip_prefix("0::")) {
        let mut path = std::path::PathBuf::from("/sys/fs/cgroup").join(rel.trim_start_matches('/'));
        loop {
            if let Ok(limit) = fs::read_to_string(path.join("memory.max"))
                && let Ok(bytes) = limit.trim().parse::<u64>()
            {
                let current: u64 = fs::read_to_string(path.join("memory.current"))?
                    .trim()
                    .parse()
                    .map_err(std::io::Error::other)?;
                free = free.min(bytes.saturating_sub(current) >> 20);
                total = total.min(bytes >> 20);
            }
            if path == std::path::Path::new("/sys/fs/cgroup") || !path.pop() {
                break;
            }
        }
    }
    let thin = if let Ok(pool) = std::env::var("KARYON_THIN_POOL") {
        let result = std::process::Command::new("dmsetup")
            .args(["status", "--", &pool])
            .output()?;
        if !result.status.success() {
            return Err(std::io::Error::other("dmsetup status failed").into());
        }
        Some(karyon_substrate::ThinPoolStatus::parse_dmsetup_status(
            &pool,
            &String::from_utf8_lossy(&result.stdout),
        )?)
    } else {
        None
    };
    Ok((
        ResourceUsageSample {
            disk_total_bytes: stats.f_blocks.saturating_mul(stats.f_frsize),
            disk_used_bytes: stats
                .f_blocks
                .saturating_sub(stats.f_bavail)
                .saturating_mul(stats.f_frsize),
            mem_total_mb: total,
            mem_used_mb: total.saturating_sub(free),
        },
        inode_pct,
        thin,
    ))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn sample_node(
    _: &std::path::Path,
) -> Result<
    (
        ResourceUsageSample,
        u8,
        Option<karyon_substrate::ThinPoolStatus>,
    ),
    crate::NodeError,
> {
    // The CLI preflight only admits the explicit FakeMemorySubstrate development
    // mode here. Keep that substrate's unbounded scheduling capacity and Lease
    // heartbeat on platforms without Linux cgroup or thin-pool telemetry.
    Ok((
        ResourceUsageSample {
            disk_used_bytes: 0,
            disk_total_bytes: 0,
            mem_used_mb: 0,
            mem_total_mb: u64::MAX,
        },
        0,
        None,
    ))
}

/// Evaluates Node disk & memory watermarks (`80%` soft cold-cache GC trigger, `90%` hard
/// `DiskPressure` / `MemoryPressure` admission-blocking taints with `85%` recovery hysteresis).
#[derive(Clone, Debug)]
pub struct WatermarkMonitor {
    soft_pct: u8,
    hard_pct: u8,
    hysteresis_pct: u8,
    disk_tainted: bool,
    mem_tainted: bool,
    thin_meta_tainted: bool,
}

impl Default for WatermarkMonitor {
    fn default() -> Self {
        Self::new(
            SOFT_WATERMARK_PCT,
            HARD_WATERMARK_PCT,
            RECOVERY_HYSTERESIS_PCT,
        )
    }
}

impl WatermarkMonitor {
    pub fn new(soft_pct: u8, hard_pct: u8, hysteresis_pct: u8) -> Self {
        Self {
            soft_pct,
            hard_pct,
            hysteresis_pct,
            disk_tainted: false,
            mem_tainted: false,
            thin_meta_tainted: false,
        }
    }

    pub fn evaluate(&mut self, sample: ResourceUsageSample) -> WatermarkStatus {
        self.evaluate_storage(sample, 0, None, None)
    }

    pub fn production() -> Self {
        Self::new(SOFT_WATERMARK_PCT, HARD_WATERMARK_PCT, 75)
    }

    pub fn evaluate_storage(
        &mut self,
        sample: ResourceUsageSample,
        inode_pct: u8,
        thin_data_pct: Option<u8>,
        thin_metadata_pct: Option<u8>,
    ) -> WatermarkStatus {
        let disk_pct = sample
            .disk_pct()
            .max(inode_pct)
            .max(thin_data_pct.unwrap_or(0));
        let mem_pct = sample.mem_pct();

        if disk_pct >= self.hard_pct {
            self.disk_tainted = true;
        } else if disk_pct <= self.hysteresis_pct {
            self.disk_tainted = false;
        }

        if mem_pct >= self.hard_pct {
            self.mem_tainted = true;
        } else if mem_pct <= self.hysteresis_pct {
            self.mem_tainted = false;
        }

        let metadata = thin_metadata_pct.unwrap_or(0);
        if metadata >= self.hard_pct {
            self.thin_meta_tainted = true;
        } else if metadata <= self.hysteresis_pct {
            self.thin_meta_tainted = false;
        }
        let taints = self.current_taints();

        WatermarkStatus {
            disk_pct,
            mem_pct,
            should_evict_cold_cache: disk_pct.max(mem_pct).max(metadata) >= self.soft_pct,
            taints,
        }
    }

    pub fn current_taints(&self) -> Vec<NodeTaint> {
        let mut taints = Vec::new();
        if self.thin_meta_tainted {
            taints.push(NodeTaint::ThinPoolMetadataPressure);
        }
        if self.disk_tainted {
            taints.push(NodeTaint::DiskPressure);
        }
        if self.mem_tainted {
            taints.push(NodeTaint::MemoryPressure);
        }
        taints
    }
}
