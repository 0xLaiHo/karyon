#!/usr/bin/env bash
set -euo pipefail
scenario=workbench
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
source "$here/../aiops-incident-responder/smoke_runtime.sh"
WORKBENCH_PORT=0 node "$here/server.mjs" >"$scratch/server.log" 2>&1 &
app_pid=$!
for ((i=0; i<200; i++)); do
    grep -q '^Workbench http://' "$scratch/server.log" && break
    kill -0 "$app_pid" 2>/dev/null || break
    sleep 0.05
done
url=$(awk '/^Workbench http:/{print $2; exit}' "$scratch/server.log")
[[ -n $url ]] || { echo "Workbench failed to start" >&2; exit 1; }
node "$here/smoke.mjs" "$url" "$scratch/winner.tar.gz" &
probe_pid=$!
wait "$probe_pid"
probe_pid=
