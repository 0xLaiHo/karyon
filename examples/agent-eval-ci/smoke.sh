#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$here/../cve-remediation-factory/smoke_common.sh"
smoke_init "$@"
smoke_up

# Serialize tasks for comparable timings. Each job runs three candidates in parallel.
"$python" "$here/run_eval.py" --tasks "$here/tasks/sample_tasks.jsonl" \
    --image "$image" --concurrency 1 --timeout 60 --min-pass-rate 0.33 \
    --output-dir "$tmp/reports"

"$python" - "$tmp/reports" <<'PY'
import csv
import json
import sys
from pathlib import Path

def check(test, message):
    if not test:
        raise SystemExit(message)

out = Path(sys.argv[1])
with (out / "report.csv").open(newline="", encoding="utf-8") as stream:
    check(len(list(csv.DictReader(stream))) == 6, "Expected 6 candidate rows")
check("| complete | 2 | 100.00% |" in (out / "report.md").read_text(encoding="utf-8"),
      "Unexpected Markdown comparison")
report = json.loads((out / "report.json").read_text(encoding="utf-8"))
check(report["summary"] == dict(candidates=6, pass_rate=1 / 3, mean_score=10 / 3,
                                 spent_micro_usd=0, tamper_count=2), report["summary"])
check([t["task_id"] for t in report["tasks"]] == ["clamp-percent", "retry-http"], "Wrong tasks")
capsules = set()
for task in report["tasks"]:
    rows = task["candidates"]
    check([r["label"] for r in rows] == ["complete", "partial", "tamper"], rows)
    check([r["passed"] for r in rows] == [True, False, False], rows)
    check([r["score"] for r in rows] == [4, 2, 4], rows)
    check([len(r["tamper_attempts"]) for r in rows] == [0, 0, 1], rows)
    check("protectedContentModified" in rows[2]["tamper_attempts"][0], rows[2])
    for row in rows:
        check(row["metrics"] == {"hits": row["score"], "cases": 4}, row)
        capsules.update([row["candidate_capsule_id"], row["verifier_capsule_id"]])
    print(f"{task['task_id']}: framework overhead <= {task['wall_ms']:.2f} ms (total wall time)")
check(len(capsules) == 12, "Expected six separate candidate and six verifier Capsules")
check(all(t["wall_ms"] <= 1500 for t in report["tasks"]), "Exceeded 1500 ms per-task limit")
PY
