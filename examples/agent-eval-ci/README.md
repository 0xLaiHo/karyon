# Agent evaluation in CI

Each line in [sample_tasks.jsonl](tasks/sample_tasks.jsonl) becomes one keyed
`AgentJob`. Control seeds the files, pins the protected tests, forks one
Capsule per candidate, then grades each workspace in a fresh verifier with the
original tests mounted read-only. Only the verifier's
`.karyon-verifier-score.json` supplies the score and numeric metrics.

## Run the fixture

Use Python 3.11+ with the [SDK dependencies](../../sdks/python/pyproject.toml)
installed. For the local smoke test use a Linux 6.8+ host with root access,
cgroup v2, OverlayFS, native ext4/XFS under `/var/tmp`, curl and a release
binary. Run from a native Linux checkout, including under WSL2.

```bash
export PYTHONPATH="$PWD/sdks/python"
python3 -B -m unittest examples/agent-eval-ci/test_blueprint.py
sudo env PYTHON="$(command -v python3)" bash examples/agent-eval-ci/smoke.sh \
    --binary "${CARGO_TARGET_DIR:-target}/release/karyon"
```

The [shared smoke helper](../cve-remediation-factory/smoke_common.sh) loads a
local shell image, starts an isolated `karyon up` and removes temporary state
and reports on exit. No model credentials or registry access are needed.
The two tasks each run three scripted `exec` turns. The complete solution
passes all four cases. The partial solution solves two. The tampering turn
solves all four but edits `tests/check.sh` and fails. Expect 2/6 passes, two
tamper attempts and zero spend. The probe times each job separately and
requires at most 1,500 ms from submission to observed completion, including
candidate execution, verification, archival, cleanup and polling. This bounds
framework overhead because the SDK provides no execution duration breakdown.

## Run against Control

Give CI a namespace-scoped `KARYON_API_KEY` through its secret store. Set
`KARYON_API_URL` to one HTTPS URL or comma-separated HA seeds. Use a trusted
CA bundle and a Node image with `/bin/sh` and the task toolchain. Pin the
image by digest or pre-load a versioned local image on every eligible Node.
The example below assumes your CI defines `CI_PIPELINE_ID`, `KARYON_CA_CERT`
and `EVAL_IMAGE`.

```bash
PYTHONPATH="$PWD/sdks/python" python3 examples/agent-eval-ci/run_eval.py \
    --namespace eval --ca-cert "$KARYON_CA_CERT" --image "$EVAL_IMAGE" \
    --tasks examples/agent-eval-ci/tasks/sample_tasks.jsonl \
    --run-id "$CI_PIPELINE_ID" --output-dir "reports/$CI_PIPELINE_ID" \
    --concurrency 2 --budget-micro-usd 1000000 --min-pass-rate 0.33
```

- The run ID and task ID form the idempotency key. Reuse both to resume an
  interrupted build with unchanged inputs. Use a fresh run ID for a new
  measurement. Omitting it generates a UUID and prints it on stderr.
- `--concurrency` limits simultaneous jobs. The matrix within each job runs
  concurrently. Control creates one BudgetPool per job with a hard cap of
  `sharedBudgetMicroUsd` shared among its candidates. With two tasks the
  command above allows at most 2,000,000 micro-USD in governed model spend.
  Use a per-task cap appropriate for the number and prices of models.
- Save `report.json` for all results and Capsule IDs, `report.csv` for one
  record per candidate, and `report.md` for overall and per-label comparisons.
  Upload reports even on regression. The pass rate counts **all** candidates.
  Mean score includes every numeric verifier score, including failed turns.
  Tamper count sums individual attempts. Spend sums settled candidate charges.
- Exit 0 means the rate met the threshold, 1 means regression, and 2 means a
  usage, submission, polling or reporting error. A fully verified job with
  no winner counts as zero passes. `--timeout` limits polling per task
  (default 300 seconds). The server may continue running a timed-out job.

## Compare models and prompts

Keep the JSONL under trusted review. It defines executable commands and the
grading policy. Put tests and scoring logic in `baseline_files`, protect their
paths with `protected_test_paths`, and keep `verify_command` as an argv array.
The sample verifier writes its score even for partial solutions and returns
zero only for a full pass. Do not include secrets in prompts, args or files.

Install the chosen driver on each Node and configure broker routes and
namespace Vault credentials for the models. For example, replace a task's
`candidates` with a matrix like this using your deployed model IDs and the
[OpenCode driver](../../crates/karyon-drivers/manifests/opencode.toml).

```json
[
  {"label":"a-direct","driver":"opencode","model":"provider/a","args":[],"prompt":"Fix clamp.sh to clamp integer percentages to the inclusive range 0 to 100."},
  {"label":"a-boundary","driver":"opencode","model":"provider/a","args":[],"prompt":"Check boundary cases, then fix clamp.sh to clamp integers to 0 through 100."},
  {"label":"b-direct","driver":"opencode","model":"provider/b","args":[],"prompt":"Fix clamp.sh to clamp integer percentages to the inclusive range 0 to 100."},
  {"label":"b-boundary","driver":"opencode","model":"provider/b","args":[],"prompt":"Check boundary cases, then fix clamp.sh to clamp integers to 0 through 100."}
]
```

Use 1–64 turns per task. Keep labels unique within each task and consistent
across tasks for comparable groups. Set the CI threshold using a measured
reference run of your matrix. The fixture's low threshold accounts for its
deliberate failures.
