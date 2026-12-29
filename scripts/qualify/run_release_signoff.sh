#!/usr/bin/env bash
# Run from a native Linux checkout. Keep failed gates and their logs in the bundle.
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: run_release_signoff.sh --out-dir DIR [options]
  --profile smoke|release   Default smoke (short S1, 1 pair, 15s soak).
                            Release runs full S1, 10 pairs and a 72h soak.
  --out-dir DIR             New or empty evidence directory.
  --binary PATH             Use this executable instead of building karyon.
  --skip-build              Require --binary. S1 still builds its Cargo test.
  --soak-seconds N          Override the soak duration (positive integer).
  --member-pairs N          Override the number of A/B pairs (positive integer).
  --help                    Show this help.

Run as root on Linux with ext4/XFS and a single target SSD for /var/tmp.
The existing control_lifecycle.py soak needs Python 3.11+ and OpenSSL.
For final acceptance run verify_signoff_bundle.py --verify DIR --require-release.
EOF
}

die() { printf 'signoff: %s\n' "$*" >&2; exit 2; }

profile=smoke
out_dir=
binary=
soak_seconds=
member_pairs=
skip_build=0
while (( $# )); do
    case "$1" in
        --help) usage; exit 0 ;;
        --skip-build) skip_build=1; shift; continue ;;
        --profile|--out-dir|--binary|--soak-seconds|--member-pairs)
            [[ -n ${2:-} && $2 != --* ]] || die "missing value for $1" ;;
        *) die "unknown argument: $1" ;;
    esac
    case "$1" in
        --profile) profile=$2 ;;
        --out-dir) out_dir=$2 ;;
        --binary) binary=$2 ;;
        --soak-seconds) soak_seconds=$2 ;;
        --member-pairs) member_pairs=$2 ;;
    esac
    shift 2
done

case "$profile" in
    smoke)   full=0; writes=60;  soak_seconds=${soak_seconds:-15}; member_pairs=${member_pairs:-1} ;;
    release) full=1; writes=200; soak_seconds=${soak_seconds:-259200}; member_pairs=${member_pairs:-10} ;;
    *) die "--profile must be smoke or release" ;;
esac
[[ -n $out_dir ]] || die "--out-dir is required"
[[ $soak_seconds =~ ^[1-9][0-9]*$ ]] || die "invalid --soak-seconds"
[[ $member_pairs =~ ^[1-9][0-9]*$ ]] || die "invalid --member-pairs"
[[ $skip_build == 0 || -n $binary ]] || die "--skip-build requires --binary"
[[ "$(id -u)" -eq 0 && "$(uname -s)" == Linux ]] || die "must run as root on Linux"

require_native() {
    local fs
    fs=$(findmnt -n -o FSTYPE -T "$1") || die "cannot determine filesystem of $1"
    [[ $fs == ext4 || $fs == xfs ]] || die "$1 requires ext4 or XFS (found $fs)"
}

umask 022
REPO_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
require_native "$REPO_ROOT"
require_native /var/tmp
for tool in python3 openssl pgrep nproc sha256sum; do
    command -v "$tool" >/dev/null || die "missing prerequisite: $tool"
done
python3 -c 'import hashlib, sys; sys.exit(not hasattr(hashlib, "file_digest"))' ||
    die "the lifecycle soak requires Python 3.11+"
if [[ -n $binary ]]; then
    [[ -f $binary && -x $binary ]] || die "not an executable: $binary"
    binary=$(realpath -- "$binary")
fi
[[ ! -L $out_dir ]] || die "--out-dir cannot be a symlink"
mkdir -p -- "$out_dir"
out_dir=$(realpath -- "$out_dir")
[[ -z $(find "$out_dir" -mindepth 1 -print -quit) ]] || die "--out-dir must be empty"
chmod 0755 -- "$out_dir"
cd -- "$REPO_ROOT"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"
mkdir -p -- "$CARGO_TARGET_DIR"
require_native "$CARGO_TARGET_DIR"
scratch=$(mktemp -d /var/tmp/karyon-signoff-XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
export TMPDIR="$scratch" PYTHONDONTWRITEBYTECODE=1
helper=scripts/qualify/verify_signoff_bundle.py
if [[ -z $binary ]]; then
    cargo build --locked --release -p karyon-cli --bin karyon 2>&1 | tee "$out_dir/build.log"
    binary=$(realpath -- "$CARGO_TARGET_DIR/release/karyon")
    [[ -f $binary && -x $binary ]] || die "missing release executable: $binary"
fi
timestamp=$(date -u +%FT%TZ)
digest=$(sha256sum < "$binary")
digest=${digest%% *}

run_gate() {
    local name=$1 start=$SECONDS rc=0
    shift
    printf '==> %s (%s/%s.log)\n' "$name" "$out_dir" "$name"
    "$@" > "$out_dir/$name.log" 2>&1 || rc=$?
    printf '%d %d\n' "$rc" "$((SECONDS - start))" > "$scratch/$name.result"
}

# The integration test builds CARGO_BIN_EXE_karyon with test dependencies.
# Keep Cargo from replacing the release artifact after it has been hashed.
run_gate s1 env CARGO_TARGET_DIR="$CARGO_TARGET_DIR/signoff-s1" KARYON_QUALIFY_FULL="$full" \
    bash scripts/qualify/run_latency_qualification.sh
python3 "$helper" --parse-s1-log "$out_dir/s1.log" > "$scratch/s1.json" 2>> "$out_dir/s1.log" ||
    printf '{}\n' > "$scratch/s1.json"
run_gate member-pairs python3 -u "$helper" --run-member-pairs --binary "$binary" \
    --pairs "$member_pairs" --writes-per-phase "$writes" --out "$scratch/member-pairs.json"
run_gate soak python3 -u scripts/qualify/control_lifecycle.py "$binary" --soak-seconds "$soak_seconds"

python3 -c 'from scripts.qualify.verify_signoff_bundle import write_bundle
import sys
write_bundle(*sys.argv[1:])' "$out_dir" "$scratch" "$profile" "$timestamp" "$binary" "$digest" \
    "$(findmnt -n -o FSTYPE -T "$REPO_ROOT")"
python3 "$helper" --verify "$out_dir"
