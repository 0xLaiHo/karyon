import csv
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1] / "sdks/python")]
import run_eval
from karyon import JobRunRecord


class BlueprintTests(unittest.TestCase):
    def setUp(self):
        output = tempfile.TemporaryDirectory()
        self.addCleanup(output.cleanup)
        self.out = Path(output.name)
        self.tasks = run_eval.load_tasks(run_eval.SAMPLES)

    def test_sample_tasks(self):
        self.assertEqual(len(self.tasks), 2)
        for task in self.tasks:
            self.assertEqual([t["label"] for t in task["candidates"]], ["complete", "partial", "tamper"])
            self.assertIn(".karyon-verifier-score.json", task["baseline_files"]["tests/check.sh"])
            self.assertEqual(task["protected_test_paths"], ["tests"])

    def test_invalid_jsonl_rejected_before_submission(self):
        task = self.tasks[0]
        original = json.dumps(task)
        invalid_rows = ["", "{", "[]", original + "\n" + original]
        for change in [
            {"task_id": None}, {"baseline_files": {"../x": "unsafe"}},
            {"protected_test_paths": ["absent"]}, {"protected_test_paths": []},
            {"verify_command": "/bin/sh"}, {"candidates": []},
            {"candidates": [task["candidates"][0]] * 2},
            {"candidates": [{**task["candidates"][0], "driver": "../bad"}]},
            {"candidates": [{**task["candidates"][0], "args": "args"}]},
        ]:
            invalid_rows.append(json.dumps({**task, **change}))
        path = self.out / "invalid.jsonl"
        for row in invalid_rows:
            with self.subTest(row=row), self.assertRaises(ValueError):
                path.write_text(row, encoding="utf-8")
                run_eval.load_tasks(path)

    def fake_job(self, request, *, idempotency_key):
        self.assertTrue(idempotency_key)
        self.assertEqual(request.shared_budget_micro_usd, 12345)
        self.assertEqual(request.candidate_count, 3)
        self.assertEqual(request.spec.protected_test_paths, ["tests"])
        results = []
        for i, turn in enumerate(request.candidate_turns):
            results.append(dict(
                candidate_index=i, label=turn.label, candidate_capsule_id=f"c{i}",
                verifier_capsule_id=f"v{i}", exit_code=int(i == 1), passed=i != 1,
                mounted_ro_verified=True, stdout="", stderr="", spent_micro_usd=i + 1,
                score=[4, 2, 4][i], metrics={"cases": 4},
                # Even an inconsistent upstream 'passed' flag must not credit tampering.
                tamper_attempts=[{"protectedContentModified": {"protected_path": "tests"}}]
                if i == 2 else [],
            ))
        return JobRunRecord(job_id="job_" + request.name, namespace="default", spec=request.spec,
                            budget_pool_id="pool", candidate_count=3, status="COMPLETED",
                            verifications=results[::-1])

    def run_ci(self, threshold):
        with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
            return run_eval.main(["--output-dir", str(self.out), "--api-url", "http://a,http://b",
                                  "--concurrency", "1", "--budget-micro-usd", "12345",
                                  "--run-id", "build-20", "--min-pass-rate", str(threshold)])

    @patch("run_eval.KaryonClient")
    def test_matrix_reports_polling_and_gate(self, sdk):
        client = sdk.return_value.__enter__.return_value
        finished = {}

        def submit(request, *, idempotency_key):
            job = self.fake_job(request, idempotency_key=idempotency_key)
            finished[job.job_id] = job
            return job.model_copy(update={"status": "VERIFYING", "verifications": []})

        client.submit_job.side_effect = submit
        client.get_job.side_effect = finished.__getitem__
        self.assertEqual(self.run_ci(1 / 3), 0)
        self.assertEqual(sdk.call_args.args[0], ["http://a", "http://b"])
        self.assertEqual(client.get_job.call_count, 2)
        self.assertEqual(self.run_ci(0.34), 1)
        keys = [call.kwargs["idempotency_key"] for call in client.submit_job.call_args_list]
        self.assertEqual(keys[:2], keys[2:])
        self.assertNotEqual(keys[0], keys[1])
        report = json.loads((self.out / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["summary"], dict(candidates=6, pass_rate=1 / 3, mean_score=10 / 3,
                                                 spent_micro_usd=12, tamper_count=2))
        self.assertEqual(report["by_label"]["tamper"]["pass_rate"], 0)
        self.assertEqual(report["by_label"]["partial"]["mean_score"], 2)
        self.assertGreater(report["tasks"][0]["wall_ms"], 0)
        with (self.out / "report.csv").open(encoding="utf-8", newline="") as stream:
            rows = list(csv.DictReader(stream))
        self.assertEqual(len(rows), 6)
        self.assertTrue(json.loads(rows[2]["tamper_attempts"]))
        self.assertEqual(json.loads(rows[0]["metrics"]), {"cases": 4})
        markdown = (self.out / "report.md").read_text(encoding="utf-8")
        self.assertIn("| complete | 2 | 100.00% |", markdown)
        self.assertIn("| **Overall** | 6 | 33.33% |", markdown)

    @patch("run_eval.KaryonClient")
    def test_no_winner_vs_incomplete_job(self, sdk):
        def failed(request, *, idempotency_key):
            job = self.fake_job(request, idempotency_key=idempotency_key)
            job.status = "FAILED"
            for result in job.verifications:
                result.passed = False
            if incomplete:
                job.verifications.pop()
            return job

        sdk.return_value.__enter__.return_value.submit_job.side_effect = failed
        incomplete = False
        self.assertEqual(self.run_ci(0.1), 1)
        incomplete = True
        self.assertEqual(self.run_ci(0), 2)

    def test_invalid_gate(self):
        for value in [-1, 1.01, "nan"]:
            with self.assertRaises(SystemExit) as exc:
                self.run_ci(value)
            self.assertEqual(exc.exception.code, 2)

    @patch("run_eval.KaryonClient")
    def test_missing_tamper_evidence_cannot_pass(self, sdk):
        def incomplete(request, *, idempotency_key):
            job = self.fake_job(request, idempotency_key=idempotency_key)
            result = job.verifications[-1]
            data = result.model_dump(exclude={"tamper_attempts"})
            job.verifications[-1] = type(result).model_validate(data)
            return job

        sdk.return_value.__enter__.return_value.submit_job.side_effect = incomplete
        self.assertEqual(self.run_ci(0), 2)
        self.assertFalse((self.out / "report.json").exists())


if __name__ == "__main__":
    unittest.main()
