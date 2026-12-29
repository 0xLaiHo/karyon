"""Exercise the wire contracts on ephemeral loopback listeners, without a cluster."""

import hashlib
import hmac
import http.client
import json
import sys
import threading
import time
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.parse import urlencode, urlsplit

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import approval_chatops_bridge as bridge
import webhook_adapter as adapter
from aiops_http import local_server
from karyon import ApprovalEvent, ApprovalRequest, KaryonAPIError, KaryonClient, ParkedJobApproval


@contextmanager
def running(server):
    with server:
        thread = threading.Thread(target=server.serve_forever, args=(0.01,))
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


def post(port, path, raw, headers):
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        client.request("POST", path, raw, headers)
        response = client.getresponse()
        return response.status, json.loads(response.read())
    finally:
        client.close()


def digest(key, raw):
    return hmac.new(key.encode(), raw, hashlib.sha256).hexdigest()


class ConfigurationTests(unittest.TestCase):
    def test_service_and_registry_agree(self):
        config = HERE / "config"
        spec = json.loads((config / "agent-service.example.json").read_text())
        self.assertEqual(set(spec), {"workloadId", "namespace", "template", "webhookSecret",
                                    "idleTtlMs", "maxCostMicroUsd", "dedupKeyExpression"})
        for key in ("workloadId", "namespace", "webhookSecret"):
            self.assertIsInstance(spec[key], str)
            self.assertTrue(spec[key].strip())
        for key in ("idleTtlMs", "maxCostMicroUsd"):
            self.assertIs(type(spec[key]), int)
            self.assertTrue(0 < spec[key] < 2**63)
        self.assertEqual(spec["dedupKeyExpression"], "$.alert.fingerprint")
        template = spec["template"]
        self.assertEqual(set(template), {"image", "agent", "security"})
        self.assertTrue(template["image"].strip())
        self.assertEqual(template["agent"]["driver"], "exec")
        args = template["agent"]["args"]
        self.assertEqual(args[0], "-c")
        self.assertIn('"$1"', args[1])
        self.assertEqual(len(args), 3)
        registry = json.loads((config / "mcp-servers.example.json").read_text())
        self.assertIsInstance(registry, list)
        self.assertCountEqual([s["name"] for s in registry], ["prom", "loki", "ops"])
        modes = {}
        for server in registry:
            self.assertEqual(set(server), {"name", "url", "tools", "vaultCredentialId",
                                           "authScheme", "allowPrivateNetwork"})
            self.assertEqual(server["authScheme"], {"kind": "bearer"})
            self.assertTrue(server["vaultCredentialId"].strip())
            url = urlsplit(server["url"])
            self.assertEqual((url.scheme, url.hostname, url.path), ("https", "127.0.0.1", "/mcp"))
            self.assertTrue(url.port and not (url.username or url.password or url.query or url.fragment))
            self.assertIs(server["allowPrivateNetwork"], True)
            for tool in server["tools"]:
                self.assertEqual(set(tool), {"name", "description", "mode"})
                capability = f"mcp:{server['name']}.{tool['name']}"
                self.assertNotIn(capability, modes)
                modes[capability] = tool["mode"]
        expected = {"onDemand": ["mcp:ops.read_metrics", "mcp:prom.query_range", "mcp:loki.tail_logs"],
                    "approvalRequired": ["mcp:ops.rollback_deploy", "mcp:ops.create_hotfix_pr"]}
        self.assertEqual(template["security"], {"capabilities": expected})
        self.assertEqual(modes, {**dict.fromkeys(expected["onDemand"], "on_demand"),
                                 **dict.fromkeys(expected["approvalRequired"], "approval_required")})


class AdapterTests(unittest.TestCase):
    def test_alertmanager_group_identity_and_resolution(self):
        alert = {"status": "firing", "fingerprint": "fp-1", "startsAt": "2026-12-12T12:34:00Z"}
        group = {"alerts": [alert, {"fingerprint": "fp-2"}]}
        first, second = adapter.normalize("alertmanager", group)
        self.assertNotEqual(first[0], second[0])
        self.assertEqual(first[1]["alert"], alert)
        self.assertEqual(first[1]["$"]["alert"]["fingerprint"], "fp-1")
        single = {"alerts": [dict(reversed(list(alert.items())))]}
        self.assertEqual(adapter.normalize("alertmanager", single), [first])
        single["alerts"][0]["status"] = "resolved"
        self.assertNotEqual(adapter.normalize("alertmanager", single)[0][0], first[0])

    def test_bad_member_rejects_whole_group(self):
        client = Mock()
        for bad in ({}, {"fingerprint": " "}, {"fingerprint": "fp", "body": "x" * 32768}):
            with self.assertRaises(ValueError):
                adapter.deliver(client, "svc", "key", "alertmanager", {"alerts": [{"fingerprint": "a"}, bad]})
        client.ingest_service_webhook.assert_not_called()

    def test_pagerduty_incident_and_ping(self):
        event = {"id": "evt", "event_type": "incident.triggered", "data": {"id": "inc", "title": "DB"}}
        event_id, payload = adapter.normalize("pagerduty", {"event": event})[0]
        self.assertEqual((event_id, payload["alert"]["fingerprint"]), ("evt", "inc"))
        event["data"]["incident_key"] = "cluster-b"
        self.assertEqual(adapter.normalize("pagerduty", {"event": event})[0][1]["alert"]["fingerprint"], "cluster-b")
        self.assertEqual(adapter.normalize("pagerduty", {"event": {"event_type": "pagey.ping"}}), [])
        with self.assertRaises(ValueError):
            adapter.normalize("pagerduty", {"event": {"id": "evt", "data": {}}})

    def test_authenticated_sources_and_real_sdk_hmac(self):
        received = []

        def control(headers, body):
            received.append((headers, body))
            return 202, {"seq": len(received), "replay": False}

        with running(local_server(0, {"/v1/services/responder/events": control})) as upstream, \
                KaryonClient(f"http://127.0.0.1:{upstream}", "ops") as client, \
                running(adapter.adapter_server(client, "responder", "key", 0, "token", "pd")) as port:
            alerts = b'{"alerts":[{"fingerprint":"db"}]}'
            pager = b'{"event":{"id":"evt", "data":{"id":"db"}}}'
            self.assertEqual(post(port, "/alertmanager", alerts, {})[0], 401)
            self.assertEqual(post(port, "/pagerduty", pager, {})[0], 401)
            status, receipts = post(port, "/alertmanager", alerts, {"Authorization": "Bearer token"})
            self.assertEqual((status, receipts), (200, [{"seq": 1, "replay": False}]))
            headers = {"X-PagerDuty-Signature": "v1=old, v1=" + digest("pd", pager)}
            self.assertEqual(post(port, "/pagerduty", pager + b" ", headers)[0], 401)
            self.assertEqual(post(port, "/pagerduty", pager, headers)[0], 200)
        self.assertEqual(len(received), 2)
        for headers, body in received:
            self.assertEqual(headers["X-Karyon-Namespace"], "ops")
            self.assertEqual(headers["X-Karyon-Signature"], "sha256=" + digest("key", body))
            data = json.loads(body)
            self.assertEqual(set(data), {"eventId", "payload"})
            self.assertEqual(data["payload"]["$"]["alert"]["fingerprint"], "db")
        self.assertEqual(json.loads(received[1][1])["eventId"], "evt")


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        self.client = Mock(spec=KaryonClient)
        fields = dict(approvalId="apr_1", capsuleId="cap_2", namespace="ops",
                      capabilityId="mcp:ops.rollback_deploy", status="PENDING")
        self.request = ApprovalRequest(**fields, createdAtMs=1, scope={
            "kind": "generic", "resource": "ops.rollback_deploy", "actions": ["tools/call"]})
        self.client.list_approvals.return_value = [ParkedJobApproval(request=self.request, epoch=1)]
        self.event = ApprovalEvent(**fields, kind="approvalParked", seq=4, timestampMs=1, detail={"jobId": None})

    def test_cards_include_live_scope_and_operator_commands(self):
        for platform in ("generic", "slack", "feishu"):
            card = bridge.render_card(self.request, platform, slack_buttons=True)
            encoded = json.dumps(card)
            for value in ("approvalId", "apr_1", "capsuleId", "cap_2", "capabilityId",
                          "mcp:ops.rollback_deploy", "scope", "tools/call",
                          "karyon approvals approve apr_1 --namespace ops",
                          "karyon approvals deny apr_1 --namespace ops"):
                self.assertIn(value, encoded)
            if platform == "slack":
                self.assertEqual([item["action_id"] for item in card["blocks"][-1]["elements"]],
                                 ["karyon_approve", "karyon_deny"])
            elif platform == "feishu":
                self.assertEqual(card["msg_type"], "interactive")
                self.assertTrue(card["card"]["elements"])
            else:
                self.assertEqual(card["scope"], self.request.scope)

    def test_failed_card_delivery_replays_before_advancing(self):
        self.client.iter_approval_events_ha.side_effect = [[self.event], [self.event], KeyboardInterrupt]
        send = Mock(side_effect=[OSError, None])
        with patch.object(bridge.time, "sleep"), self.assertRaises(KeyboardInterrupt):
            bridge.follow(self.client, send, after_seq=3)
        self.assertEqual([call.kwargs["after_seq"] for call in self.client.iter_approval_events_ha.call_args_list],
                         [3, 3, 4])
        self.assertEqual(send.call_count, 2)
        self.request.status = "APPROVED"
        bridge.forward_event(self.client, self.event, send)
        self.assertEqual(send.call_count, 2)

    def test_signed_decisions_invalid_signature_and_expiry(self):
        with running(bridge.callback_server(self.client, "secret", 0)) as port:
            def click(action, key="secret", age=0):
                raw = json.dumps({"approvalId": "apr_1", "action": action,
                                  "timestamp": int(time.time()) - age}).encode()
                return post(port, "/callback", raw, {"X-Karyon-Signature": "sha256=" + digest(key, raw)})

            self.assertEqual(click("approve", key="wrong")[0], 401)
            self.assertEqual(click("approve", age=310)[0], 401)
            self.assertEqual(click("other")[0], 400)
            self.client.approve_approval.assert_not_called()
            self.client.deny_approval.assert_not_called()
            self.assertEqual(click("approve")[0], 200)
            self.assertEqual(click("deny")[0], 200)
            self.client.approve_approval.assert_called_once_with("apr_1")
            self.client.deny_approval.assert_called_once_with("apr_1")
            for code in (404, 409, 410):
                self.client.deny_approval.side_effect = KaryonAPIError(code, "internal detail")
                status, reply = click("deny")
                self.assertEqual(status, code)
                self.assertIn("already decided or expired", reply["error"])

    def test_slack_button_authorization(self):
        with running(bridge.callback_server(self.client, "secret", 0,
                                            slack_secret="app", slack_users={"U1"})) as port:
            def click(user, key="app"):
                payload = {"type": "block_actions", "user": {"id": user},
                           "actions": [{"action_id": "karyon_deny", "value": "apr_1"}]}
                body = urlencode({"payload": json.dumps(payload)}).encode()
                ts = str(int(time.time()))
                sig = "v0=" + digest(key, f"v0:{ts}:".encode() + body)
                return post(port, "/slack", body, {"X-Slack-Request-Timestamp": ts, "X-Slack-Signature": sig})[0]

            self.assertEqual(click("U1", key="wrong"), 401)
            self.assertEqual(click("U2"), 403)
            self.assertEqual(click("U1"), 200)
            self.client.deny_approval.assert_called_once_with("apr_1")


if __name__ == "__main__":
    unittest.main()
