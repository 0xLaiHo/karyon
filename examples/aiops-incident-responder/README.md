# AIOps incident responder

Alertmanager and PagerDuty send notifications to [the adapter](webhook_adapter.py).
It authenticates each source, splits alert groups, and uses the Python SDK to sign
`POST /v1/services/{id}/events`. Control assigns each fingerprint to one active
Capsule and delivers batches to your triage worker. The worker reads diagnostics
through the Node's MCP relay. Remediation parks an approval. [The bridge](approval_chatops_bridge.py)
posts it to the on-call channel and relays signed decisions back to Control.

Run both processes under supervision with automatic restart. Give this service a
dedicated namespace and approver group. The bridge sees **all** approvals in that
namespace. Bindings last 15 minutes after draining by default in this example.
The service shares a 50,000,000 micro-USD budget across incidents. Monitor remaining
budget, delivery retries and pending approvals before relying on it on call.

## Prepare the Nodes

Use native Linux containment on ext4 or XFS. The [Karyon quickstart](../../README.md)
covers single-host and HA deployment. The following setup assumes an existing
Control endpoint and an operator-supplied worker, MCP servers and credentials.
The smoke test below needs none of those external integrations.

1. On each eligible Node, adapt [mcp-servers.example.json](config/mcp-servers.example.json).
   The examples point at local HTTPS MCP gateways, with explicit private-network
   access. Replace the URLs with endpoints resolvable from that host. Use trusted
   certificates matching the URL, or add each server's `caCertPath` for a private CA.
   For public gateways, remove `allowPrivateNetwork`. The endpoints must implement
   JSON-RPC `tools/call`. A Prometheus or Loki REST endpoint alone is insufficient.
2. Import a protected JSON array of Vault entries, one per credential ID in the
   registry, shaped like `{"credentialId":"prom-reader","provider":"token","secret":"..."}`.
   Use read-only upstream identities for diagnostics. Limit the operations bot to
   the intended deployment targets and repos. Ensure its read tool cannot mutate
   state. Enforce argument checks and idempotency in the upstream operations tools.
3. Supply a Docker-save archive with `/bin/sh` and `/opt/aiops/triage` or edit
   [agent-service.example.json](config/agent-service.example.json) to select your
   own image and driver. Run these commands from this example directory on a new
   Node, adjusting the state directory and namespace. Merge into any existing
   registry before installing. The Node loads the registry at startup.

```bash
export KARYON_NAMESPACE=default
state=/var/lib/karyon
sudo install -d -m 0700 "$state"
sudo install -m 0600 config/mcp-servers.example.json "$state/mcp-servers.json"
sudo karyon auth import /run/secrets/incident-vault.json --namespace "$KARYON_NAMESPACE" --state-dir "$state"
sudo karyon image load /srv/images/incident-responder.tar --image-ref local/incident-responder:1 --state-dir "$state"
```

The registry declares bare tool names. The Hub adds the server prefix. The
Capsule allowlist under `template.security.capabilities` uses the full `mcp:`
capability names. Either layer can require approval.

| Hub tool | Registry mode | Capsule policy |
| --- | --- | --- |
| `prom.query_range`, `loki.tail_logs`, `ops.read_metrics` | `on_demand` | `onDemand` |
| `ops.rollback_deploy`, `ops.create_hotfix_pr` | `approval_required` | `approvalRequired` |

The exec driver passes one JSON batch as the worker's first argument. It contains
`serviceId`, `dedupKey`, `epoch` and `alerts[]` with `seq`, `eventId` and `payload`.
Treat labels and annotations as untrusted data. Never evaluate them as commands.
Use JSON-RPC over HTTP `POST /v1/mcp` on `/run/karyon/hub.sock` in the Capsule.
For example, a diagnostic request could be

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ops.read_metrics","arguments":{"service":"checkout"}}}
```

On HTTP 202 with `PENDING_APPROVAL`, record the proposed change, arguments and
`approvalId` in the incident log. Await a decision before retrying. Approval issues
a capability grant. **The worker must retry the call after the Node receives the
grant.** A grant can authorize repeated calls to the tool, and the MCP scope
covers the tool and `tools/call` action. Verify the intended arguments separately.
Stop on denial, cancellation or timeout. Never include Vault material in alerts.

## Create the service and start ingestion

Use Python 3.11+ with the [SDK](../../sdks/python/pyproject.toml) dependencies.
From the repository root, prepare a virtual environment, then enter this directory.

```bash
python3 -m venv "$HOME/.venvs/incident"
source "$HOME/.venvs/incident/bin/activate"
python -m pip install ./sdks/python
cd examples/aiops-incident-responder
export KARYON_URL=http://127.0.0.1:7788
export KARYON_NAMESPACE=default SERVICE_ID=incident-responder
export KARYON_API_KEY="$(cat /run/secrets/incident-api-key)"
export WEBHOOK_SECRET="$(cat /run/secrets/incident-webhook)"
python webhook_adapter.py create
```

Supply independent random secrets through a secret manager. The create command
replaces the template placeholder, namespace and workload ID in memory. For HA,
set `KARYON_URL` to comma-separated HTTPS seed URLs and `KARYON_CA_CERT` to the
cluster CA PEM file if needed. Use a namespace-scoped API key only for service
creation and the bridge. In the adapter's environment, keep `WEBHOOK_SECRET` and
the connection settings, remove the API key, and enable the desired source(s).

```bash
unset KARYON_API_KEY
export ALERTMANAGER_TOKEN="$(cat /run/secrets/alertmanager-token)"
export PAGERDUTY_SECRET="$(cat /run/secrets/pagerduty-signing-secret)"
python webhook_adapter.py serve --port 8090
```

Omitting a source secret disables that route. Put a rate-limited TLS reverse proxy
in front of `127.0.0.1:8090`. Forward only the two paths below, preserving raw
request bytes, authentication headers and Content-Length. Limit groups to 1 MiB.
Each normalized Control body must fit 32 KiB.

### Alertmanager

Add this [webhook receiver](https://prometheus.io/docs/alerting/latest/notification_examples/)
and route the relevant alerts to it. The token file must contain the adapter's
`ALERTMANAGER_TOKEN`. Check the merged configuration with `amtool check-config`
and reload Alertmanager.

```yaml
route:
  receiver: incident-responder
receivers:
  - name: incident-responder
    webhook_configs:
      - url: https://alerts.example.org/alertmanager
        send_resolved: true
        http_config:
          authorization:
            type: Bearer
            credentials_file: /etc/alertmanager/secrets/incident-token
```

Each member needs `alerts[].fingerprint`. Its sorted JSON determines a stable
event ID across retries, independent of group order. A changed alert, including a
resolution, creates a new event for the same fingerprint.

### PagerDuty

In [Generic Webhooks v3](https://docs.pagerduty.com/integrations/webhooks), select
the service under Service Directory → Integrations → Webhooks. Create a new
subscription for incident triggered and resolved events at
`https://alerts.example.org/pagerduty`. Save the generated signing secret as
`PAGERDUTY_SECRET` and restart the adapter. Use **Send Test Event** to verify
delivery. The adapter checks [X-PagerDuty-Signature](https://docs.pagerduty.com/developer/verifying-webhook-signatures)
against the original body and acknowledges `pagey.ping` without creating an
incident. For incidents, it uses `event.id` and groups by `event.data.incident_key`
with `event.data.id` as fallback.

### Verify ingestion

Send a trusted fixture directly from stdin. Both CLI modes bypass inbound HTTP
authentication and still sign the Control request.

```bash
echo '{"alerts":[{"fingerprint":"db-7","status":"firing"}]}' | python webhook_adapter.py alertmanager
echo '{"event":{"id":"evt-1","event_type":"incident.triggered","data":{"id":"inc-7"}}}' | python webhook_adapter.py pagerduty
```

Repeat a fixture and look for the same sequence and `"replay": true`. Control
distinguishes exact event replay from grouping multiple updates in one Capsule.
The SDK signs the exact `{"eventId":...,"payload":...}` bytes with HMAC-SHA256
in `X-Karyon-Signature: sha256=<hex>`. The adapter includes both
`payload.alert.fingerprint` and a compact `payload["$"].alert.fingerprint` alias.
The current [dedup evaluator](../../crates/karyon-control/src/reconciler/service.rs)
treats the leading dollar in `$.alert.fingerprint` as a literal key.

## Configure ChatOps

Start the bridge separately with the same Control settings, namespace and API
key. Keep the webhook URL and the independent callback key private. Create a
writable private state directory for a single active bridge in this namespace.

```bash
export CHATOPS_WEBHOOK_URL="$(cat /run/secrets/incident-channel-url)"
export CALLBACK_SECRET="$(cat /run/secrets/incident-callback-key)"
install -d -m 0700 "$HOME/.local/state/aiops"
python approval_chatops_bridge.py --format slack --port 8091 --cursor "$HOME/.local/state/aiops/approval.seq"
```

- **Slack** — Enable [Incoming Webhooks](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/)
  in a dedicated Slack app, add the on-call channel and use its webhook URL.
  To enable buttons, set `SLACK_SIGNING_SECRET` to the app's signing secret and
  `SLACK_APPROVERS` to comma-separated Slack user IDs before starting. Enable
  [Interactivity](https://docs.slack.dev/interactivity/handling-user-interaction/)
  with the Request URL `https://alerts.example.org/slack`. Proxy only that path
  to `127.0.0.1:8091/slack` with the original form bytes and
  [Slack signature and timestamp](https://docs.slack.dev/authentication/verifying-requests-from-slack/).
  Allow only the intended workspace to install the app. Decisions are synchronous.
  If a slow Control response exceeds Slack's three-second window, check the
  approval queue before retrying. Without the signing secret, use the card's CLI commands.
- **Feishu** — In the private on-call group add a [custom bot](https://open.feishu.cn/document/client-docs/bot-v3/add-custom-bot?lang=en-US),
  restrict posting to the bridge's egress IP, set the bot webhook URL and use
  `--format feishu`. [Custom bot cards](https://open.feishu.cn/document/feishu-cards/quick-start/send-message-cards-with-custom-bot)
  support links only for interaction. The card includes both CLI commands. For
  clicks through your own authenticated app, use the generic callback contract.
- **Generic** — Use `--format generic` with an HTTPS relay or local loopback
  receiver. It receives `approvalId`, `capsuleId`, `namespace`, `capabilityId`,
  `scope`, `commands` and `actions`. Authenticate the SRE and check authorization
  at the relay, then add the current Unix timestamp in seconds to the selected
  action and send a signed JSON POST to the **local-only** `/callback` endpoint.
  Never put the secret or a pre-signed decision in the card.

Example relay code after an authenticated click, with `action` selected from the
card's `actions` array and the callback secret available to the relay process

```python
import hashlib, hmac, json, os, time
from urllib.request import Request, urlopen

def submit(action):
    body = json.dumps({**action, "timestamp": int(time.time())}).encode()
    digest = hmac.new(os.environ["CALLBACK_SECRET"].encode(), body, hashlib.sha256).hexdigest()
    request = Request("http://127.0.0.1:8091/callback", body, headers={
        "Content-Type": "application/json", "X-Karyon-Signature": "sha256=" + digest,
    })
    with urlopen(request, timeout=10) as response:
        return json.load(response)
```

The bridge rejects bad signatures or clocks skewed over five minutes with 401.
Control decides once per approval ID. Check the queue after a conflict, expiration
or ambiguous network error. The SDK follows `/v1/approvals/events?follow=true`
with `Last-Event-ID` on failover. Since parked events carry only the job ID in
their detail, the bridge fetches the current scope from `list_approvals()`. It
skips stale cards and checkpoints after successful delivery. A crash can cause
a duplicate card. A failed webhook stalls the cursor until delivery succeeds.
Watch stderr for retries and use the CLI if chat is unavailable.

## On-call handoff

1. Verify the approval ID, active Capsule, tool, requested scope and intended
   change against the incident log. Set `KARYON_API_URL` to one reachable Control
   endpoint and use your own `KARYON_API_KEY`.
2. List the queue and attach to the live Capsule before the idle timeout. Replace
   the placeholders in `karyon exec -it <capsule-id> -- /bin/sh` as shown below.
3. Choose **one** decision and verify `approvalApproved` or `approvalDenied` in the
   bridge log. Confirm the worker observed the outcome and check the service
   health after remediation.

```bash
karyon approvals list --namespace "$KARYON_NAMESPACE"
karyon exec -it --namespace "$KARYON_NAMESPACE" "$CAPSULE_ID" -- /bin/sh
# After leaving the shell, uncomment one command
# karyon approvals approve "$APPROVAL_ID" --namespace "$KARYON_NAMESPACE"
# karyon approvals deny "$APPROVAL_ID" --namespace "$KARYON_NAMESPACE"
```

## Verify the blueprint

From the repo root with the SDK environment active, run

```bash
python -m unittest examples/aiops-incident-responder/test_blueprint.py
sudo env PATH="$PATH" bash examples/aiops-incident-responder/smoke.sh --binary /absolute/path/to/release/karyon
```

Use a trusted PATH, native ext4/XFS for the checkout, binary and `/var/tmp`, and
`/usr/bin/python3` (3.11+), `ldd` and `findmnt`. The [smoke test](smoke.sh) builds
an offline fixture image. It checks that 20 identical deliveries produce one
guest execution, requests a gated MCP tool from the guest, then verifies both
approval events through the bridge and a local mock receiver. It stops before
retrying the tool, so no external remediation or Vault credentials are needed.

The latency probe sends 100 **distinct** signed updates for the same fingerprint
on 100 connected loopback sockets. It times each POST from first write through
the full response, checks p95 ≤ 100 ms, and waits for the original Capsule to
acknowledge all updates. Cold connection setup and worker execution time are
outside that measurement. With the optional `--dev-unisolated` flag, the development
substrate can check inbox replay and direct Control approvals only. Use the default
native run to verify guest execution, MCP parking and delivery acknowledgements.
