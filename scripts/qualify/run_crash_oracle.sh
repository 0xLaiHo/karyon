#!/usr/bin/env bash
# Reproducible Crash & Power-Loss Storage Consistency Oracle (Gate S2: P / O / V Tiers)
# Uses kernel dm-flakey (drop_writes) on native Linux when available, or dm-error + raw-block
# power-cut snapshot + e2fsck journal replay + SQLite PRAGMA integrity_check on WSL2.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: run_crash_oracle.sh must run as root (for device-mapper and ext4 loopback mounts)" >&2
  exit 1
fi

echo "==> [Gate S2] Available device-mapper targets:"
dmsetup targets 2>/dev/null || true

cargo test --release -p karyon-cli --test chaos_and_scale_qualification \
  gate_s2_crash_power_loss_storage_oracle_p_o_v -- --exact --nocapture

echo "==> [Gate S2] Verifying 0 leftover ks2_oracle dm devices..."
LEFT="$(dmsetup ls 2>/dev/null | grep -c '^ks2_oracle_' || true)"
if [[ "$LEFT" -ne 0 ]]; then
  echo "ERROR: leftover ks2_oracle dm devices: $LEFT" >&2
  exit 1
fi
echo "GATE S2 CRASH/POWER-LOSS ORACLE PASSED."
