#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

# Check directories as well as files, including untracked and hidden entries.
find . -type d \( -name .git -o -name target -o -name node_modules -o -name .venv -o -name .pytest_cache \) -prune -o -print0 |
    while IFS= read -r -d '' path; do
        name=${path##*/}
        stem=${name%%.*}
        case ${stem,,} in
            con|prn|aux|nul|com[1-9]|lpt[1-9])
                printf 'Windows reserved name: %s\n' "$path" >&2
                exit 1
                ;;
        esac
        [[ -f $path ]] || continue
        case $path in
            *.sh|*.service)
                if LC_ALL=C grep -q $'\r' -- "$path"; then
                    printf 'Carriage return in %s\n' "$path" >&2
                    exit 1
                elif [[ $? -ne 1 ]]; then
                    exit 1
                fi
                ;;
        esac
        if [[ $path == *.sh ]]; then
            bash -n -- "$path"
        fi
    done

if cargo -Vv | grep -q '^host: .*linux'; then
    cargo clippy --workspace --all-targets -- -A clippy::too_many_arguments -D warnings
fi
cargo test -p karyon-schema --test repo_invariants
cargo test -p karyon-node --lib shim
cargo test -p karyon-node --test p0_p1_hardening acknowledged_turn_without_reconnection_reports_unknown_outcome
cargo test -p karyon-control --test strict_mtls
cargo test --locked -p karyon-control --test production_recovery
cargo test -p karyon-control --test openraft_ha_and_quota_slices budget_pool_
cargo test -p karyon-control --lib -- raft:: store::checkpoint:: http_api::pool_reads:: http_api::pool_writes::
cargo test -p karyon-sdk --test budget_write_recovery
cargo test -p karyon-control --test state_engine_authority --test raft_snapshot_recovery --test raft_log_recovery
cargo test -p karyon-broker --test slice_journal_invariants
