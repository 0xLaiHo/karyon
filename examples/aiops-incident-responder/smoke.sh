#!/usr/bin/env bash
set -euo pipefail
scenario=aiops
source "$(dirname -- "${BASH_SOURCE[0]}")/smoke_runtime.sh"
export CALLBACK_SECRET CHATOPS_WEBHOOK_URL
CALLBACK_SECRET=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
python3 -u "$runtime/smoke.py" "$scratch" "${dev[@]}" &
probe_pid=$!
for ((i=0; i<200; i++)); do
    [[ ! -s $scratch/receiver ]] || break
    kill -0 "$probe_pid" 2>/dev/null || break
    sleep 0.05
done
[[ -s $scratch/receiver ]] || { echo "Mock receiver failed to start" >&2; exit 1; }
CHATOPS_WEBHOOK_URL=$(<"$scratch/receiver")
python3 -u "$runtime/approval_chatops_bridge.py" --port 0 >"$scratch/bridge.log" 2>&1 &
app_pid=$!
wait "$probe_pid"
probe_pid=
