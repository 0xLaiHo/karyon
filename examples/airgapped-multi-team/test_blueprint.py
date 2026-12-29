import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import control


def config(name):
    return json.loads((HERE / "config" / (name + ".example.json")).read_bytes())


class ConfigTests(unittest.TestCase):
    def check_url(self, url, host, path):
        parsed = urlsplit(url)
        self.assertEqual((parsed.scheme, parsed.netloc, parsed.path), ("https", host, path))
        self.assertFalse(parsed.query or parsed.fragment or parsed.username or parsed.password)

    def test_broker_routes(self):
        overlay = config("broker-routes")
        self.assertEqual(set(overlay), {"providers", "routes"})
        self.assertEqual(set(overlay["providers"]), {"anthropic", "openai"})
        for name, provider in overlay["providers"].items():
            self.check_url(provider.pop("upstreamBaseUrl"), "llm-gw.corp.internal", "")
            if name == "anthropic":
                self.assertEqual(provider.pop("extraHeaders"), {"anthropic-version": "2023-06-01"})
            self.assertEqual(provider, {
                "authScheme": "x-api-key" if name == "anthropic" else "bearer",
                "credentialId": "corp-" + name,
            })
        routes = {"/v1/" + path: {"provider": "openai"}
                  for path in ("chat/completions", "responses", "embeddings", "rerank")}
        routes["/v1/messages"] = {"provider": "anthropic"}
        self.assertEqual(overlay["routes"], routes)

    def test_git_remote(self):
        remotes = config("git-remotes")
        self.assertEqual(set(remotes), {"platform"})
        repo = remotes["platform"]
        self.check_url(repo.pop("url"), "gitlab.corp.internal", "/platform/runtime.git")
        self.assertIs(repo.pop("allowPrivateNetwork"), True)
        self.assertEqual(repo, {
            "vaultCredentialId": "corp-git", "authScheme": "basic", "username": "karyon-bot",
            "caCertPath": "/etc/karyon/git-ca.pem", "objectFormat": "sha1",
        })

    def test_departments(self):
        departments = control.departments(config("departments"))
        self.assertEqual({d["namespace"] for d in departments}, {"finops", "core-eng", "secops"})
        for item in departments:
            self.assertEqual(item["tokenLabel"], item["namespace"] + "-ci")

    def test_reject_invalid_spec_before_issuing(self):
        for value in ("../token", "", "Team Name", None):
            bad = config("departments")
            bad["departments"][0]["namespace"] = value
            with self.assertRaises(ValueError):
                control.departments(bad)
        for value in (-1, 0, True, 2**63, 1.2, "1"):
            bad = config("departments")
            bad["departments"][0]["budgetPool"]["maxCostMicroUsd"] = value
            with self.assertRaises(ValueError):
                control.departments(bad)
        bad = config("departments")
        bad["departments"][1]["budgetPool"] = bad["departments"][0]["budgetPool"]
        with self.assertRaises(ValueError):
            control.departments(bad)
        bad = config("departments")
        bad["departments"][0]["isAdmin"] = True
        with self.assertRaises(ValueError):
            control.departments(bad)

    def test_no_embedded_credentials_or_unisolated_mode(self):
        for folder in ("systemd", "config"):
            for path in (HERE / folder).iterdir():
                data = path.read_text(encoding="utf-8").lower()
                self.assertNotRegex(data, r'kry_api_|begin .*private key|--dev-unisolated|--api-key')
                self.assertNotRegex(data, r'karyon_api_key\s*=|"(password|secret|token|authorization)"\s*:')

    def test_systemd_admission(self):
        server = (HERE / "systemd/karyon-server-airgapped.env.example").read_text()
        for setting in ("MAX_INFLIGHT_REQUESTS=256", "TENANT_RATE_LIMIT_RPS=40",
                        "TENANT_RATE_LIMIT_BURST=40"):
            self.assertIn("KARYON_" + setting, server)
        self.assertIn("--peers 1=10.20.0.11:7790,2=10.20.0.12:7790,3=10.20.0.13:7790", server)


class OperatorTests(unittest.TestCase):
    def test_bad_api_origin(self):
        for url in ("http://server", "https://user@server", "https://server/?key=oops", "https:///api"):
            with patch.dict(os.environ, KARYON_API_URL=url), self.assertRaises(ValueError):
                control.connection()

    @patch("control.request")
    def test_export_keeps_checkpoint_and_pages(self, request):
        checkpoint = {"archivedThroughSeq": 12}
        request.side_effect = [
            {"checkpoint": checkpoint, "events": [{"seq": 13}]},
            {"checkpoint": checkpoint, "events": [{"seq": 14}]},
        ]
        result = control.export_chain(2)
        self.assertEqual(result, {"checkpoint": checkpoint, "events": [{"seq": 13}, {"seq": 14}]})
        self.assertIn("after_seq=13&limit=1", request.call_args[0][0])

    @patch("control.request")
    def test_export_rejects_missing_events_or_checkpoint_change(self, request):
        first = {"checkpoint": None, "events": [{"seq": 1}]}
        for page in ({"checkpoint": None, "events": []}, first,
                     {"checkpoint": {"archivedThroughSeq": 1}, "events": [{"seq": 2}]}):
            request.side_effect = [first, page]
            with self.assertRaises(SystemExit):
                control.export_chain(2)

    @patch("control.request")
    def test_no_duplicate_key_on_lost_receipt(self, request):
        request.return_value = [{"label": "finops-ci", "revoked": False}]
        with tempfile.TemporaryDirectory() as folder:
            args = SimpleNamespace(offline_state_dir=None, output_dir=Path(folder))
            with self.assertRaisesRegex(SystemExit, "reconcile"):
                control.token_for(args, "finops", "finops-ci")
            request.assert_called_once_with("/v1/tokens", "finops")

    @patch("control.token_for", return_value="mock")
    @patch("control.cli")
    def test_fail_on_existing_cap_drift(self, cli, token_for):
        cli.return_value = {"poolId": "finops-build", "maxCostMicroUsd": 1, "namespace": "finops"}
        args = SimpleNamespace(config=control.DEFAULT_SPEC, offline_state_dir=None, binary="karyon")
        with self.assertRaisesRegex(SystemExit, "differs"):
            control.provision(args)
        token_for.assert_called_once()
        self.assertEqual(cli.call_args_list[0][0][1:3], ("budget", "create"))
        self.assertEqual(cli.call_args[1], {"token": "mock"})


if __name__ == "__main__":
    unittest.main()
