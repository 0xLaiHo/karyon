#!/usr/bin/env bash
# Shared by the two PR07 live probes. Source only from a smoke.sh entrypoint.
set -euo pipefail
umask 077

runtime=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
dev=()
binary=
while (($#)); do
    case "$1" in
        --binary) binary=$(realpath -e -- "${2:?missing binary path}"); shift 2 ;;
        --dev-unisolated)
            [[ $scenario == aiops ]] || { echo "Port forwarding requires containment" >&2; exit 2; }
            dev=(--dev-unisolated); shift ;;
        *) echo "Unexpected argument: $1" >&2; exit 2 ;;
    esac
done
[[ -f $binary && -x $binary ]] || { echo "Expected --binary /path/to/release/karyon" >&2; exit 2; }
[[ $(uname -s) == Linux && $EUID == 0 ]] || { echo "Run as root on Linux" >&2; exit 2; }
for path in "$runtime" "$binary" /var/tmp; do
    case $(findmnt -n -o FSTYPE -T "$path") in
        ext4|xfs) ;;
        *) echo "Use native ext4/XFS for the checkout, binary and state: $path" >&2; exit 2 ;;
    esac
done

scratch=$(mktemp -d /var/tmp/p7.XXXXXXXX)
export KARYON_STATE_DIR="$scratch/s" KARYON_NAMESPACE=default PYTHONDONTWRITEBYTECODE=1
export KARYON_API_KEY KARYON_URL KARYON_URLS
unset KARYON_THIN_POOL KARYON_PROJECT_QUOTA_MOUNT KARYON_CA_CERT
app_pid= up_pid= probe_pid=

stop_process() {
    local pid=$1
    [[ -n $pid ]] || return 0
    kill -TERM "$pid" 2>/dev/null || :
    for ((i=0; i<100; i++)); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
    done
    kill -KILL "$pid" 2>/dev/null || :
    wait "$pid" 2>/dev/null || :
}

cleanup() {
    local rc=$?
    trap - EXIT INT TERM HUP
    set +e
    stop_process "$probe_pid"
    stop_process "$app_pid"
    if [[ -n $up_pid ]] && kill -0 "$up_pid" 2>/dev/null; then
        python3 "$runtime/smoke_runtime.py" release || rc=1
    fi
    stop_process "$up_pid"
    if (( rc )); then
        for log in "$scratch"/*.log; do [[ ! -f $log ]] || tail -n 25 "$log" >&2; done
    fi
    if grep -Fq " $scratch/" /proc/self/mountinfo; then
        echo "Mount still present under $scratch, preserving state" >&2
        rc=1
    else
        rm -rf -- "$scratch" || rc=1
    fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

mkdir "$KARYON_STATE_DIR"
KARYON_API_KEY=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
port=$(/usr/bin/python3 -I "$runtime/smoke_runtime.py" image "$scratch/image.tar")
KARYON_URL="http://127.0.0.1:$port"
KARYON_URLS=$KARYON_URL
"$binary" image load "$scratch/image.tar" --image-ref local/pr07:1 --state-dir "$KARYON_STATE_DIR"
if [[ $scenario == aiops ]]; then
    cp "$runtime/config/mcp-servers.example.json" "$KARYON_STATE_DIR/mcp-servers.json"
fi
(umask 022; export RUST_LOG=warn; exec "$binary" up --listen "127.0.0.1:$port" --raft-listen 127.0.0.1:0 \
    --state-dir "$KARYON_STATE_DIR" --node-id "pr07-$port" "${dev[@]}") >"$scratch/up.log" 2>&1 &
up_pid=$!
python3 "$runtime/smoke_runtime.py" ready "$up_pid" "pr07-$port"
