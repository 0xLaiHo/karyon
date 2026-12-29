#!/usr/bin/env python3
"""Submit one keyed AgentJob per JSONL task and gate CI on candidate pass rate."""
import argparse
import csv
import hashlib
import json
import os
import re
import sys
import time
import uuid
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from statistics import mean

from karyon import AgentJobSpec, CandidateTurn, KaryonClient, SubmitJobRequest

SAMPLES = Path(__file__).resolve().parent / "tasks/sample_tasks.jsonl"
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ./_:+-]{0,127}")


def strings(value):
    return isinstance(value, list) and all(isinstance(v, str) and "\0" not in v for v in value)


def validate_task(task):
    if not isinstance(task, dict) or not NAME.fullmatch(task.get("task_id") or ""):
        raise ValueError("expected task_id")
    files = task.get("baseline_files")
    if not isinstance(files, dict) or not files or not all(isinstance(v, str) for v in files.values()):
        raise ValueError("baseline_files must map paths to text")
    paths = task.get("protected_test_paths")
    if not strings(paths) or not paths or len(set(paths)) != len(paths):
        raise ValueError("expected distinct protected_test_paths")
    for path in [*files, *paths]:
        parts = path.split("/")
        if ({"", "..", "."}.intersection(parts) or "\\" in path or "\0" in path
                or parts[0] == ".karyon-verifier-score.json"):
            raise ValueError(f"invalid workspace path {path!r}")
    for path in paths:
        if not any(file == path or file.startswith(path + "/") for file in files):
            raise ValueError(f"protected path {path!r} missing from baseline")
    command = task.get("verify_command")
    if not strings(command) or not command or not command[0].strip():
        raise ValueError("expected verify_command argv")
    turns = task.get("candidates")
    if not isinstance(turns, list) or not 1 <= len(turns) <= 64:
        raise ValueError("expected 1 to 64 candidates")
    labels = set()
    for item in turns:
        turn = CandidateTurn.model_validate(item, strict=True)
        if turn.model_extra or not NAME.fullmatch(turn.label or "") or turn.label in labels:
            raise ValueError("expected a unique candidate label and known fields")
        labels.add(turn.label)
        if (not re.fullmatch(r"[\w.-]{1,255}", turn.driver or "", re.ASCII)
                or turn.driver == "." or ".." in turn.driver):
            raise ValueError("invalid candidate driver")
        if turn.model is not None and (not turn.model.strip() or len(turn.model) > 256
                                       or re.search(r"[\r\n\x00]", turn.model)):
            raise ValueError("invalid model")
        if (not turn.prompt.strip() or "\0" in turn.prompt or not strings(turn.args)
                or len(turn.args) > 64 or any(len(s.encode()) > 4096 for s in turn.args)):
            raise ValueError("invalid candidate prompt or args")


def load_tasks(path):
    tasks = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            task = json.loads(line)
            validate_task(task)
            if task["task_id"] in tasks:
                raise ValueError("duplicate task_id")
            tasks[task["task_id"]] = task
        except (TypeError, ValueError) as error:
            raise ValueError(f"{path}:{number}: {error}") from error
    if not tasks:
        raise ValueError(f"{path}: no tasks")
    return list(tasks.values())


def evaluate(task, args):
    request = SubmitJobRequest(
        name=task["task_id"],
        template={"image": args.image, "agent": {"driver": "exec", "sessionCapable": True}},
        spec=AgentJobSpec(verify_command=task["verify_command"],
                          protected_test_paths=task["protected_test_paths"]),
        baseline_files=task["baseline_files"],
        candidate_turns=task["candidates"],
        candidate_count=len(task["candidates"]),
        shared_budget_micro_usd=args.budget_micro_usd,
    )
    # Reusing a run ID retries the original jobs. Control rejects changed parameters.
    key = hashlib.sha256(f"{args.run_id}\0{request.name}".encode()).hexdigest()
    with KaryonClient(args.api_url.split(","), args.namespace, os.getenv("KARYON_API_KEY"),
                      ca_cert_path=args.ca_cert) as client:
        start = time.monotonic()
        job = client.submit_job(request, idempotency_key=f"eval-{key}")
        while job.status not in {"COMPLETED", "FAILED"}:
            if time.monotonic() - start >= args.timeout:
                raise TimeoutError(f"{request.name}: timed out waiting for {job.job_id}")
            time.sleep(0.025)
            job = client.get_job(job.job_id)
        wall_ms = (time.monotonic() - start) * 1000

    # A fully verified matrix with no winner is a valid all-failed observation.
    if job.execution.get("failure"):
        raise RuntimeError(f"{job.job_id}: {job.execution['failure']}")
    results = sorted(job.verifications, key=lambda v: v.candidate_index)
    if len(results) != request.candidate_count or job.candidate_count != request.candidate_count:
        raise RuntimeError(f"{job.job_id}: incomplete matrix")
    rows = []
    for index, result in enumerate(results):
        if result.candidate_index != index or result.label != request.candidate_turns[index].label:
            raise RuntimeError(f"{job.job_id}: unexpected candidate identity")
        if not result.mounted_ro_verified or "tamper_attempts" not in result.model_fields_set:
            raise RuntimeError(f"{job.job_id}: missing protected-test verification evidence")
        rows.append({
            "label": result.label,
            "candidate_capsule_id": result.candidate_capsule_id,
            "verifier_capsule_id": result.verifier_capsule_id,
            "passed": result.passed and not result.tamper_attempts and result.exit_code == 0,
            "score": result.score,
            "metrics": result.metrics,
            "spent_micro_usd": result.spent_micro_usd,
            "tamper_attempts": result.tamper_attempts,
        })
    return {"task_id": request.name, "job_id": job.job_id, "budget_pool_id": job.budget_pool_id,
            "wall_ms": wall_ms, "candidates": rows}


def summarize(rows):
    scores = [row["score"] for row in rows if row["score"] is not None]
    return {
        "candidates": len(rows),
        "pass_rate": mean(row["passed"] for row in rows),
        "mean_score": mean(scores) if scores else None,
        "spent_micro_usd": sum(row["spent_micro_usd"] for row in rows),
        "tamper_count": sum(len(row["tamper_attempts"]) for row in rows),
    }


def write_reports(out, run_id, tasks):
    rows = [dict(task_id=t["task_id"], job_id=t["job_id"], **c)
            for t in tasks for c in t["candidates"]]
    groups = defaultdict(list)
    for row in rows:
        groups[row["label"]].append(row)
    by_label = {key: summarize(group) for key, group in sorted(groups.items())}
    summary = summarize(rows)
    report = {"run_id": run_id, "summary": summary, "by_label": by_label, "tasks": tasks}
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(report, indent=2, allow_nan=False) + "\n",
                                     encoding="utf-8", newline="\n")
    with (out / "report.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=rows[0].keys(), lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({**row, "metrics": json.dumps(row["metrics"]),
                             "tamper_attempts": json.dumps(row["tamper_attempts"])})
    lines = ["# Agent evaluation", "",
             "| Label | Candidates | Pass rate | Mean score | Spend (micro-USD) | Tamper attempts |",
             "| --- | ---: | ---: | ---: | ---: | ---: |"]
    for label, stats in [("**Overall**", summary), *by_label.items()]:
        score = stats["mean_score"]
        avg = "n/a" if score is None else f"{score:.4g}"
        lines.append(f"| {label} | {stats['candidates']} | {stats['pass_rate']:.2%} | {avg} "
                     f"| {stats['spent_micro_usd']} | {stats['tamper_count']} |")
    lines.extend(["", "| Task | Job | Wall time (ms) |", "| --- | --- | ---: |"])
    for task in tasks:
        lines.append(f"| {task['task_id']} | {task['job_id']} | {task['wall_ms']:.2f} |")
    (out / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tasks", type=Path, default=SAMPLES)
    parser.add_argument("--output-dir", type=Path, default=Path("."))
    parser.add_argument("--api-url", default=os.getenv("KARYON_API_URL", "http://127.0.0.1:7788"),
                        help="comma-separated Control URLs in failover order")
    parser.add_argument("--ca-cert", type=Path, default=os.getenv("KARYON_CA_CERT"))
    parser.add_argument("--namespace", default="default")
    parser.add_argument("--image", default="alpine:3.20")
    parser.add_argument("--run-id", default=uuid.uuid4().hex)
    parser.add_argument("--concurrency", type=int, default=2)
    parser.add_argument("--budget-micro-usd", type=int, default=5_000_000, help="per task")
    parser.add_argument("--timeout", type=int, default=300, help="polling timeout per task in seconds")
    parser.add_argument("--min-pass-rate", type=float, default=0.0)
    args = parser.parse_args(argv)
    if not 0 <= args.min_pass_rate <= 1:
        parser.error("--min-pass-rate must be between 0 and 1")
    if min(args.concurrency, args.timeout, args.budget_micro_usd) <= 0:
        parser.error("concurrency, timeout and budget must be positive")
    if args.budget_micro_usd >= 2**64:
        parser.error("budget must fit an unsigned 64-bit integer")
    if not args.run_id.strip() or not args.image.strip():
        parser.error("run ID and image must be non-empty")
    try:
        tasks = load_tasks(args.tasks)
        print(f"Evaluation run {args.run_id}", file=sys.stderr, flush=True)
        with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
            results = list(pool.map(lambda task: evaluate(task, args), tasks))
        summary = write_reports(args.output_dir, args.run_id, results)
    except Exception as error:
        print(f"Evaluation error: {error}", file=sys.stderr)
        return 2
    print(json.dumps(summary))
    return int(summary["pass_rate"] < args.min_pass_rate)


if __name__ == "__main__":
    sys.exit(main())
