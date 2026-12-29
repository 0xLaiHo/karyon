#!/usr/bin/env bash
# Reproducible Production Chaos Qualification Runner (Task 10: Gates C1, C2, C3)
# Must be executed as root on Linux / WSL2 with native ext4/XFS under /var/tmp.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: run_chaos_suite.sh must run as root (for Linux cgroup.freeze, netns, and mounts)" >&2
  exit 1
fi

PROFILE="${KARYON_PROFILE:-release}"
CARGO_FLAGS=()
if [[ "$PROFILE" == "release" ]]; then
  CARGO_FLAGS+=(--release)
fi

echo "==> [Gate C1/C2/C3] Building karyon single binary ($PROFILE)..."
cargo build "${CARGO_FLAGS[@]}" --bin karyon

echo "==> [Gate C1] 5-Node OpenRaft Partition & Leader Kill Chaos (10 injected faults)..."
cargo test "${CARGO_FLAGS[@]}" -p karyon-cli --test chaos_and_scale_qualification \
  gate_c1_five_node_openraft_partition_and_leader_kill_chaos -- --exact --nocapture

echo "==> [Gate C2] Daemonless karyon-node Hot-Upgrade Chaos (50 Live Detached Capsules x 2)..."
cargo test "${CARGO_FLAGS[@]}" -p karyon-cli --test chaos_and_scale_qualification \
  gate_c2_daemonless_node_hot_upgrade_50_capsules -- --exact --nocapture

echo "==> [Gate C3] Node Lease Expiry, Real cgroup.freeze & AgentService Takeover..."
cargo test "${CARGO_FLAGS[@]}" -p karyon-cli --test chaos_and_scale_qualification \
  gate_c3_node_lease_expiry_cgroup_freeze_and_service_takeover -- --exact --nocapture

echo "==> [Audit] Checking host cleanliness..."
LEAKED_SHIMS="$(pgrep -f 'karyon internal-shim' || true)"
if [[ -n "$LEAKED_SHIMS" ]]; then
  echo "ERROR: leaked internal-shim processes detected: $LEAKED_SHIMS" >&2
  exit 1
fi
echo "ALL CHAOS GATES (C1, C2, C3) PASSED WITH ZERO LEAKS."
