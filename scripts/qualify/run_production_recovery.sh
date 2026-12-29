#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."
: "${KARYON_PREVIOUS_BINARY:?set the absolute path to the previous release}"
[[ $EUID = 0 && $(uname -s) = Linux && -x $KARYON_PREVIOUS_BINARY ]]
export TMPDIR=/var/tmp
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
mkdir -p "$CARGO_TARGET_DIR"
for dir in "$PWD" "$TMPDIR" "$CARGO_TARGET_DIR"; do
    [[ $(findmnt -n -o FSTYPE -T "$dir") =~ ^(ext4|xfs)$ ]] || exit 2
done
cargo build --locked --release -p karyon-cli --bin karyon
export KARYON_RELEASE_BINARY="$CARGO_TARGET_DIR/release/karyon"
sha256sum "$KARYON_RELEASE_BINARY" "$KARYON_PREVIOUS_BINARY"
control_test() {
    cargo test --locked --release -p karyon-control "$@"
}
control_test --test production_recovery -- --test-threads=1
control_test --lib -- --test-threads=1 raft::log_store:: store::checkpoint:: store::memory::
for test in raft::log_store::crash::raw_ext4_after_interrupted_publication \
            store::checkpoint::tests::oversized_snapshot_releases_wal_at_production_limit; do
    control_test --lib -- --ignored --exact "$test" --nocapture | tee /dev/stderr |
        grep -F "test result: ok. 1 passed"
done
python3 scripts/qualify/control_lifecycle.py "$KARYON_RELEASE_BINARY" --previous "$KARYON_PREVIOUS_BINARY"
python3 scripts/qualify/control_lifecycle.py "$KARYON_RELEASE_BINARY" --leader-kills 10
