#!/usr/bin/env bash
# Run Q1 release tests against the current worktree and retain one log per gate.
set -euo pipefail
umask 077
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repo"
bootstrap="${1:-}"
if (( $# > 1 )) || [[ -n "$bootstrap" && "$bootstrap" != --bootstrap ]]; then
    echo "Usage: bash $0 [--bootstrap]" >&2
    exit 2
fi
if [[ "$(uname -s)" != Linux || "$EUID" != 0 ]]; then
    echo "The Node and storage fixtures require a Linux root session." >&2
    exit 1
fi

mkdir -p target/q1-wsl-results
report="$(mktemp -d "$repo/target/q1-wsl-results/$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")"
echo "Q1 results: $report"
exec > >(tee "$report/run.log") 2>&1
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.cache/karyon/q1-linux-target}"
if [[ "$CARGO_TARGET_DIR" != /* ]]; then
    CARGO_TARGET_DIR="$repo/$CARGO_TARGET_DIR"
fi
export TMPDIR=/var/tmp
echo "Distribution: ${WSL_DISTRO_NAME:-Linux}"
uname -a
if [[ "$bootstrap" == --bootstrap ]]; then
    packages=()
    if ! command -v cc >/dev/null || ! command -v ar >/dev/null || ! command -v make >/dev/null; then
        packages+=(build-essential)
    fi
    [[ -x /usr/bin/curl ]] || packages+=(curl)
    [[ -s /etc/ssl/certs/ca-certificates.crt ]] || packages+=(ca-certificates)
    [[ -x /usr/sbin/dmsetup ]] || packages+=(dmsetup)
    [[ -x /usr/sbin/mkfs.ext4 ]] || packages+=(e2fsprogs)
    [[ -x /usr/sbin/losetup ]] || packages+=(util-linux)
    if (( ${#packages[@]} )); then
        echo "Installing missing Ubuntu prerequisites: ${packages[*]}"
        apt-get update
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-remove --no-install-recommends "${packages[@]}"
    fi
fi
findmnt -T /var/tmp
linux_rust_ready() {
    local rust_info cargo_info version
    rust_info="$(rustc -vV 2>/dev/null)" && cargo_info="$(cargo -vV 2>/dev/null)" || return 1
    [[ "$rust_info" == *'host: '*linux* && "$cargo_info" == *'host: '*linux* ]] || return 1
    version="$(awk '/^release: / {print $2}' <<< "$rust_info")"
    # The locked uuid 1.29.3 requires Rust 1.89 even though the workspace declares 1.85.
    [[ -n "$version" ]] && printf '%s\n' 1.89.0 "$version" | sort -VC
}
if ! linux_rust_ready; then
    # Keep this fallback independent of other users' toolchains and shell profiles.
    tool_dir="$HOME/.cache/karyon/q1-rust"
    export CARGO_HOME="$tool_dir/cargo" RUSTUP_HOME="$tool_dir/rustup" RUSTUP_TOOLCHAIN=stable
    export PATH="$CARGO_HOME/bin:$PATH"
    if ! linux_rust_ready; then
        if [[ "$bootstrap" != --bootstrap ]]; then
            echo "No usable Linux Rust/Cargo (rustc >= 1.89) for $(id -un). Rerun this script with --bootstrap."
            exit 1
        fi
        mkdir -p "$tool_dir"
        if [[ -x "$CARGO_HOME/bin/rustup" ]]; then
            "$CARGO_HOME/bin/rustup" toolchain install stable --profile minimal
        else
            echo "Installing Linux Rust stable in $tool_dir"
            installer="$(mktemp "$tool_dir/rustup-init.XXXXXX")"
            trap 'rm -f -- "$installer"' EXIT
            curl --proto '=https' --tlsv1.2 --retry 2 -fsSL https://sh.rustup.rs -o "$installer"
            sh "$installer" -y --profile minimal --default-toolchain stable --no-modify-path
        fi
        if ! linux_rust_ready; then
            echo "Bootstrap did not yield a usable Linux toolchain. See $report/run.log."
            exit 1
        fi
    fi
fi
cargo --version
rustc -vV
export KARYON_RELEASE_BINARY="$CARGO_TARGET_DIR/release/karyon"
cargo build --locked --release -p karyon-cli --bin karyon
sha256sum "$KARYON_RELEASE_BINARY"

failed=0
gate() {
    local name="$1" log="$report/$1.log"
    shift
    echo "Running $name"
    if cargo test --locked --release "$@" 2>&1 | tee "$log" &&
        awk '/^test result: ok[.] / { passed += $4 } END { exit (passed == 0) }' "$log"; then
        echo "PASS $name" | tee -a "$report/summary.txt"
    else
        echo "FAIL $name" | tee -a "$report/summary.txt"
        failed=1
    fi
}

gate control -p karyon-control --lib --test q1_disk_identity --test batch_activation_authority \
    --test workload_storage_loss --test raft_snapshot_recovery --test raft_log_recovery --test openraft_ha_and_quota_slices -- --test-threads=1
gate quorum -p karyon-control --test q1_server_quorum -- --ignored --nocapture --test-threads=1
gate snapshot -p karyon-cli --test workspace_snapshot_recovery -- --test-threads=1
gate broker -p karyon-broker --test proxy_origin_and_ssrf -- --test-threads=1
gate guest-permissions -p karyon-oci --test unpack_and_cache \
    implicit_directories_preserve_guest_modes_under_private_umask -- --exact
gate fork-many -p karyon-node --test fork_many_e2e -- --test-threads=1
# This suite has its own main and returns nonzero on any failed assertion.
if cargo test --locked --release -p karyon-node --test shim_hot_upgrade_and_real_drivers \
    2>&1 | tee "$report/node-restart.log" &&
    grep -qx 'Shim and driver integration suite passed.' "$report/node-restart.log"; then
    echo "PASS node-restart" | tee -a "$report/summary.txt"
else
    echo "FAIL node-restart" | tee -a "$report/summary.txt"
    failed=1
fi
gate node-fencing -p karyon-node --test full_daemon_wiring_and_drain \
    expired_lease_closes_broker_and_hub_and_freezes_the_live_shim -- --exact --test-threads=1
gate overlay -p karyon-substrate --test overlay_same_disk -- --ignored --test-threads=1
gate dmthin-and-project-quota -p karyon-substrate --test dmthin_and_xfs_quota -- --test-threads=1

cat "$report/summary.txt"
exit "$failed"
