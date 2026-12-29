#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

usage() {
    cat <<'USAGE'
Usage: bash scripts/build_portable_linux.sh [--mode musl|glibc] [--glibc-version X.Y]
                                       [--out-dir DIR] [--verify-only BINARY]

Build a locked Linux x86_64 release, or inspect an existing ELF without building
or executing it. Options override MODE (musl), GLIBC_VERSION (2.31), OUT_DIR
(dist) and VERIFY_ONLY. Verification requires GNU binutils, file and coreutils.
USAGE
}

die() { printf 'build-portable: %s\n' "$*" >&2; exit 1; }

MODE=${MODE:-musl}
GLIBC_VERSION=${GLIBC_VERSION:-2.31}
OUT_DIR=${OUT_DIR:-dist}
VERIFY_ONLY=${VERIFY_ONLY:-}
while (($#)); do
    case $1 in
        -h|--help) usage; exit 0 ;;
        --mode|--glibc-version|--out-dir|--verify-only)
            [[ -n ${2:-} && $2 != --* ]] || die "$1 requires a value"
            case $1 in
                --mode) MODE=$2 ;;
                --glibc-version) GLIBC_VERSION=$2 ;;
                --out-dir) OUT_DIR=$2 ;;
                --verify-only) VERIFY_ONLY=$2 ;;
            esac
            shift 2
            ;;
        *) die "unknown argument: $1 (see --help)" ;;
    esac
done
[[ $MODE == musl || $MODE == glibc ]] || die "expected --mode musl or glibc"
[[ $GLIBC_VERSION =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] || die "invalid glibc version: $GLIBC_VERSION"
command -v readelf >/dev/null || die "install binutils for readelf"
command -v file >/dev/null || die "install file for ELF identification"

verify_abi() {
    local binary=$1 description headers dynamic highest
    [[ -f $binary && -r $binary ]] || die "cannot read binary: $binary"
    description=$(file -Lb -- "$binary")
    printf '%s (%s bytes): %s\n' "$binary" "$(stat -Lc %s -- "$binary")" "$description"
    [[ $description == "ELF 64-bit LSB "*executable*", x86-64,"* ]] ||
        die "expected a Linux x86_64 ELF executable"

    if [[ $MODE == musl ]]; then
        # Static PIE may have a dynamic section, but needs no loader or shared libraries.
        headers=$(readelf -lW -- "$binary")
        dynamic=$(readelf -dW -- "$binary")
        [[ $headers == *LOAD* ]] || die "ELF has no loadable segments"
        [[ $headers != *INTERP* && $dynamic != *"(NEEDED)"* ]] ||
            die "musl requires a static binary without INTERP or NEEDED entries"
        printf 'ABI: static, no INTERP or NEEDED entries\n'
    else
        # Only imported versions constrain the host. Ignore definitions and symbol indices.
        highest=$(readelf -V --wide -- "$binary" |
            awk '/^Version / { needs = ($2 == "needs") }
                 needs && $2 == "Name:" && $3 ~ /^GLIBC_/ {
                     if ($3 !~ /^GLIBC_[0-9]+(\.[0-9]+)+$/) {
                         print "Unsupported glibc requirement: " $3 > "/dev/stderr"
                         exit 1
                     }
                     print substr($3, 7)
                 }' | sort -V | tail -n 1)
        [[ -n $highest ]] || die "no glibc version requirements found"
        printf '%s\n' "$highest" "$GLIBC_VERSION" | sort -V -C ||
            die "requires GLIBC_$highest, exceeds GLIBC_$GLIBC_VERSION"
        printf 'ABI: highest required GLIBC_%s (limit GLIBC_%s)\n' "$highest" "$GLIBC_VERSION"
    fi
}

if [[ -n $VERIFY_ONLY ]]; then
    verify_abi "$VERIFY_ONLY"
    exit 0
fi

command -v cargo >/dev/null || die "install Rust and Cargo with rustup"
OUT_DIR=$(realpath -m -- "$OUT_DIR")
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
# Keep Cargo and the verifier on the same target directory even with local Cargo config.
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-target}
if [[ $MODE == musl ]]; then
    target=x86_64-unknown-linux-musl
    command -v rustup >/dev/null || die "install rustup and run: rustup target add $target"
    rustup target list --installed | grep -Fx "$target" >/dev/null ||
        die "missing Rust target; run: rustup target add $target"
    command -v musl-gcc >/dev/null || die "missing musl-gcc; run: sudo apt-get install musl-tools"
    CC_x86_64_unknown_linux_musl=musl-gcc RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-C target-feature=+crt-static" \
        cargo build --release --locked --target "$target" -p karyon-cli --bin karyon
else
    # cargo-zigbuild removes the glibc suffix from Cargo's output directory.
    target=x86_64-unknown-linux-gnu
    command -v cargo-zigbuild >/dev/null || die "run: cargo install --locked cargo-zigbuild"
    command -v zig >/dev/null || die "install Zig and put zig on PATH"
    cargo zigbuild --release --locked --target "$target.$GLIBC_VERSION" -p karyon-cli --bin karyon
fi

binary=$CARGO_TARGET_DIR/$target/release/karyon
verify_abi "$binary"
name=karyon-linux-amd64
install -Dm0755 -- "$binary" "$OUT_DIR/$name"
cd -- "$OUT_DIR"
sha256sum "$name" > "$name.sha256"
cp -- "$name.sha256" SHA256SUMS
printf 'Wrote %s/%s, %s.sha256 and SHA256SUMS\n' "$OUT_DIR" "$name" "$name"
