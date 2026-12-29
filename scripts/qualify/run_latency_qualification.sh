#!/usr/bin/env bash
# Reproducible 200-500 Concurrency & Arrival-Decoupled Dual-Storage Tail-Latency Runner (Gate S1)
# Pass KARYON_QUALIFY_FULL=1 for sustained 3x10,000 open-loop sweeps (500 concurrent Capsules).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: run_latency_qualification.sh must run as root (for dm-thin, OverlayFS, open_tree, netns)" >&2
  exit 1
fi

export KARYON_QUALIFY_FULL="${KARYON_QUALIFY_FULL:-0}"
echo "==> [Gate S1] Environment manifest:"
echo "    kernel : $(uname -r)"
echo "    arch   : $(uname -m)"
echo "    dmsetup: $(dmsetup --version 2>/dev/null | head -n 1 || echo unavailable)"
echo "    mkfs.xfs: $(command -v mkfs.xfs || echo unavailable)"
echo "    mode   : KARYON_QUALIFY_FULL=${KARYON_QUALIFY_FULL}"

cargo test --release -p karyon-cli --test chaos_and_scale_qualification \
  gate_s1_200_500_concurrency_and_open_loop_dual_storage_latency -- --exact --nocapture

echo "==> [Gate S1] Host kernel resource audit:"
echo "    active dm devices matching ks1pool: $(dmsetup ls 2>/dev/null | grep -c '^ks1pool_' || true)"
echo "    active /var/tmp karyon mounts    : $(grep -c '/var/tmp/.tmp' /proc/self/mountinfo || true)"
echo "GATE S1 QUALIFICATION PASSED."
