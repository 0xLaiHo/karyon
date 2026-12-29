"""Convert Alertmanager groups and PagerDuty v3 notifications to AgentService events."""

import argparse
import hashlib
import hmac
import json
import os
import sys
from pathlib import Path

from aiops_http import control_client, local_server, required, signature


def object_value(value):
    if not isinstance(value, dict):
        raise ValueError("expected an object")
    return value


def identifier(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("missing or empty identifier")
    return value


def normalize(source, notification):
    """Return (event_id, payload) pairs. Validate a group before submitting any member."""
    notification = object_value(notification)
    events = []
    if source == "alertmanager":
        alerts = notification.get("alerts")
        if not isinstance(alerts, list) or not alerts:
            raise ValueError("expected a non-empty alerts array")
        for alert in alerts:
            identifier(object_value(alert).get("fingerprint"))
            # Alertmanager has no per-delivery ID. Ignore group order and sibling changes.
            stable = json.dumps(alert, sort_keys=True, allow_nan=False).encode()
            event_id = "am-" + hashlib.sha256(stable).hexdigest()
            events.append((event_id, {"source": source, "alert": alert}))
    elif source == "pagerduty":
        event = object_value(notification.get("event"))
        if event.get("event_type") == "pagey.ping":
            return []
        data = object_value(event.get("data"))
        fingerprint = identifier(data.get("incident_key") or data.get("id"))
        alert = {**data, "fingerprint": fingerprint}
        events.append((identifier(event.get("id")), {
            "source": source, "alert": alert, "eventType": event.get("event_type"),
            "occurredAt": event.get("occurred_at"),
        }))
    else:
        raise ValueError("unsupported source")

    for event_id, payload in events:
        # Current Control splits dotted keys literally, including the leading '$'.
        payload["$"] = {"alert": {"fingerprint": payload["alert"]["fingerprint"]}}
        wire = json.dumps({"eventId": event_id, "payload": payload}, allow_nan=False)
        if len(wire.encode()) > 32 * 1024:
            raise ValueError("event exceeds the Control 32 KiB body limit")
    return events


def deliver(client, service_id, secret, source, notification):
    # The SDK signs precisely the bytes it sends, including eventId and payload.
    return [client.ingest_service_webhook(service_id, secret, event_id, payload)
            for event_id, payload in normalize(source, notification)]


def adapter_server(client, service_id, secret, port, token, pagerduty_secret):
    def alertmanager(headers, body):
        given = headers.get("Authorization", "").encode()
        if not token or not hmac.compare_digest(given, f"Bearer {token}".encode()):
            return 401, {"error": "invalid Alertmanager token"}
        return 200, deliver(client, service_id, secret, "alertmanager", json.loads(body))

    def pagerduty(headers, body):
        if not pagerduty_secret:
            return 401, {"error": "PagerDuty disabled"}
        expected = signature(pagerduty_secret, body, "v1=").encode()
        signatures = headers.get("X-PagerDuty-Signature", "").split(",")
        if not any(hmac.compare_digest(item.strip().encode(), expected) for item in signatures):
            return 401, {"error": "invalid PagerDuty signature"}
        return 200, deliver(client, service_id, secret, "pagerduty", json.loads(body))

    return local_server(port, {"/alertmanager": alertmanager, "/pagerduty": pagerduty}, limit=1024**2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("create", "serve", "alertmanager", "pagerduty"))
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument("--config", type=Path,
                        default=Path(__file__).parent / "config/agent-service.example.json")
    args = parser.parse_args()
    secret = required("WEBHOOK_SECRET")
    if secret == "REPLACE_BEFORE_CREATE":
        parser.error("use a unique WEBHOOK_SECRET")
    service_id = os.getenv("SERVICE_ID", "incident-responder")
    with control_client(authenticated=args.mode == "create") as client:
        if args.mode == "create":
            spec = json.loads(args.config.read_text(encoding="utf-8"))
            spec.update(webhookSecret=secret, namespace=client.namespace, workloadId=service_id)
            client.create_service(spec)
            print(f"created {service_id}")
        elif args.mode == "serve":
            token = os.getenv("ALERTMANAGER_TOKEN")
            pagerduty_secret = os.getenv("PAGERDUTY_SECRET")
            if not (token or pagerduty_secret):
                parser.error("set ALERTMANAGER_TOKEN and/or PAGERDUTY_SECRET")
            with adapter_server(client, service_id, secret, args.port, token, pagerduty_secret) as server:
                print(f"adapter http://127.0.0.1:{server.server_port}", flush=True)
                server.serve_forever()
        else:
            print(json.dumps(deliver(client, service_id, secret, args.mode, json.load(sys.stdin))))


if __name__ == "__main__":
    main()
