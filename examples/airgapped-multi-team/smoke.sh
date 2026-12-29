#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$here/../cve-remediation-factory/smoke_common.sh"
SMOKE_SERVER_ONLY=1 smoke_init "$@"
export PYTHON="$python" PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$here${PYTHONPATH:+:$PYTHONPATH}"
port=$(smoke_port)
export KARYON_API_URL="https://127.0.0.1:$port" KARYON_CA_CERT="$state/tls/ca.cert.der"

"$binary" cert init-ca --out-dir "$tmp/ca" >/dev/null
"$binary" cert issue-server --ca-dir "$tmp/ca" --out-dir "$state/tls" --ip 127.0.0.1 >/dev/null
"$binary" cert issue-raft-peer --ca-dir "$tmp/ca" --out-dir "$state/tls" --raft-id 1 --ip 127.0.0.1 >/dev/null
smoke_start "$tmp/server.log" "$binary" server --state-dir "$state" --http-tls \
    --http-listen "127.0.0.1:$port" --tunnel-listen 127.0.0.1:0 --raft-listen 127.0.0.1:0 \
    --tenant-rate-limit-rps 40 --tenant-rate-limit-burst 40 --max-inflight-requests 256
"$python" - "$smoke_pid" <<'PY'
import os, sys, time
from control import connection
for _ in range(150):
    os.kill(int(sys.argv[1]), 0)
    client = connection()
    try:
        client.request("GET", "/readyz")
        if client.getresponse().status == 200:
            break
    except ConnectionRefusedError:
        pass
    finally:
        client.close()
    time.sleep(0.1)
else:
    raise SystemExit("TLS server did not become ready")
PY

cat >"$tmp/depts.json" <<'JSON'
{"departments":[
  {"namespace":"dept-a","tokenLabel":"team-a","budgetPool":{"poolId":"pool-a","maxCostMicroUsd":1000000}},
  {"namespace":"dept-b","tokenLabel":"team-b","budgetPool":{"poolId":"pool-b","maxCostMicroUsd":2000000}}
]}
JSON
for run in 1 2; do
    bash "$here/provision_departments.sh" --binary "$binary" --config "$tmp/depts.json" --output-dir "$tmp/tokens"
done
bash "$here/audit_verify_cron.sh" --binary "$binary" --output-dir "$tmp/audit" | tee "$tmp/receipt.json"
"$python" - "$tmp" <<'PY'
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
receipt = json.loads((root / "receipt.json").read_bytes())
# Each Raft-backed token creation adds an event. A second run must reuse both.
if receipt["status"] != "VERIFIED" or receipt["eventCount"] != 2:
    raise SystemExit("unexpected audit receipt")
export = json.loads(Path(receipt["export"]).read_bytes())
export["events"][0]["actor"] += "-altered"
(root / "altered.json").write_text(json.dumps(export))
PY
if "$binary" audit verify --file "$tmp/altered.json" >"$tmp/rejected.log" 2>&1; then
    echo "tampered audit was accepted" >&2
    exit 1
fi
grep -q 'tampered' "$tmp/rejected.log"
"$python" "$here/probe.py" "$tmp/tokens"
