"""Relay parked approvals to ChatOps and accept authenticated SRE decisions."""

import argparse
import hmac
import http.client
import json
import os
import re
import shlex
import sys
import threading
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from aiops_http import KaryonAPIError, control_client, local_server, required, signature


def render_card(request, platform, *, slack_buttons=False):
    details = {
        "approvalId": request.approval_id, "capsuleId": request.capsule_id,
        "namespace": request.namespace, "capabilityId": request.capability_id,
        "scope": request.scope,
    }
    commands = {
        action: shlex.join(["karyon", "approvals", action, request.approval_id,
                            "--namespace", request.namespace])
        for action in ("approve", "deny")
    }
    if platform == "generic":
        return {**details, "kind": "approvalParked", "commands": commands,
                "actions": [{"approvalId": request.approval_id, "action": a} for a in commands]}

    title = "Karyon · Review requested capability"
    lines = [f"{key}: {json.dumps(value, ensure_ascii=False)}" for key, value in details.items()]
    # Render untrusted scope as plain text, never as mentions, links or command arguments.
    text = "\n".join([*lines, "", *commands.values()])
    if platform == "slack":
        blocks = [{"type": "header", "text": {"type": "plain_text", "text": title}}]
        if len(text) > 2800:
            text = (f"Scope too long to display for {request.approval_id}. "
                    f"Review with karyon approvals list --namespace {shlex.quote(request.namespace)}")
            slack_buttons = False
        blocks.append({"type": "section", "text": {"type": "plain_text", "text": text}})
        if slack_buttons:
            blocks.append({"type": "actions", "elements": [
                {"type": "button", "text": {"type": "plain_text", "text": action.title()},
                 "action_id": f"karyon_{action}", "value": request.approval_id,
                 "style": "primary" if action == "approve" else "danger"}
                for action in commands
            ]})
        return {"text": title, "blocks": blocks}
    if platform == "feishu":
        return {"msg_type": "interactive", "card": {
            "header": {"title": {"tag": "plain_text", "content": title}},
            "elements": [{"tag": "div", "text": {"tag": "plain_text", "content": text}}],
        }}
    raise ValueError("unsupported ChatOps format")


def post_card(url, card):
    target = urlsplit(url)
    if target.scheme == "https":
        connection = http.client.HTTPSConnection
    elif target.scheme == "http" and target.hostname in {"127.0.0.1", "::1", "localhost"}:
        connection = http.client.HTTPConnection
    else:
        raise ValueError("ChatOps needs HTTPS or a loopback receiver")
    client = connection(target.hostname, target.port, timeout=10)
    try:
        path = target.path or "/"
        if target.query:
            path += "?" + target.query
        client.request("POST", path, json.dumps(card).encode(), {"Content-Type": "application/json"})
        response = client.getresponse()
        if not 200 <= response.status < 300:
            raise RuntimeError(f"ChatOps HTTP {response.status}")
        if card.get("msg_type") == "interactive":
            reply = json.loads(response.read(16384))
            if reply.get("code", reply.get("StatusCode")) != 0:
                raise RuntimeError("Feishu rejected the card")
    finally:
        client.close()


def decide(client, approval_id, action):
    if not isinstance(approval_id, str) or not re.fullmatch(r"[A-Za-z0-9][\w.-]{0,255}", approval_id):
        return 400, {"error": "invalid approvalId"}
    if action not in ("approve", "deny"):
        return 400, {"error": "action must be approve or deny"}
    try:
        if action == "approve":
            client.approve_approval(approval_id)
        else:
            client.deny_approval(approval_id)
    except KaryonAPIError as error:
        if error.status_code in (404, 409, 410):
            return error.status_code, {"error": "approval unavailable, already decided or expired"}
        raise
    return 200, {"approvalId": approval_id, "action": action}


def callback_server(client, secret, port, *, slack_secret=None, slack_users=()):
    def callback(headers, body):
        given = headers.get("X-Karyon-Signature", "").encode()
        if not secret or not hmac.compare_digest(given, signature(secret, body).encode()):
            return 401, {"error": "invalid callback signature"}
        data = json.loads(body)
        if not isinstance(data, dict):
            raise ValueError("expected an object")
        ts = data.get("timestamp")
        if type(ts) is not int or abs(int(time.time()) - ts) > 300:
            return 401, {"error": "expired or missing callback timestamp"}
        return decide(client, data.get("approvalId"), data.get("action"))

    def slack(headers, body):
        ts = headers.get("X-Slack-Request-Timestamp", "")
        given = headers.get("X-Slack-Signature", "").encode()
        signed = f"v0:{ts}:".encode() + body
        if (not hmac.compare_digest(given, signature(slack_secret, signed, "v0=").encode())
                or not ts.isdecimal() or abs(int(time.time()) - int(ts)) > 300):
            return 401, {"error": "invalid or expired Slack signature"}
        payload = json.loads(parse_qs(body.decode()).get("payload", [""])[0])
        if payload.get("user", {}).get("id") not in slack_users:
            return 403, {"error": "Slack user is not an authorized approver"}
        actions = payload.get("actions", [])
        if payload.get("type") != "block_actions" or len(actions) != 1:
            return 400, {"error": "expected a single Slack button click"}
        action = {"karyon_approve": "approve", "karyon_deny": "deny"}.get(actions[0].get("action_id"))
        return decide(client, actions[0].get("value"), action)

    routes = {"/callback": callback}
    if slack_secret and slack_users:
        routes["/slack"] = slack
    return local_server(port, routes, limit=65536)


def forward_event(client, event, send):
    if event.kind == "approvalParked":
        # The SSE detail contains jobId only. Read the authoritative scope and current status.
        request = next((record.request for record in client.list_approvals()
                        if record.request.approval_id == event.approval_id), None)
        if request is None:
            raise RuntimeError("approval not yet visible")
        if request.status == "PENDING":
            send(request)
    print(event.kind, event.approval_id, flush=True)


def follow(client, send, after_seq=0, cursor=None):
    if cursor and cursor.exists():
        after_seq = int(cursor.read_text(encoding="ascii"))
    delay = 1
    while True:
        try:
            for event in client.iter_approval_events_ha(after_seq=after_seq):
                forward_event(client, event, send)
                # At-least-once delivery. Never advance past a failed ChatOps POST.
                if cursor:
                    tmp = cursor.with_name(cursor.name + ".tmp")
                    tmp.write_text(str(event.seq), encoding="ascii")
                    tmp.replace(cursor)
                after_seq = event.seq
                delay = 1
        except Exception as error:
            reason = f"HTTP {error.status_code}" if isinstance(error, KaryonAPIError) else type(error).__name__
            print(f"bridge retry after seq {after_seq} ({reason})", file=sys.stderr, flush=True)
        time.sleep(delay)
        delay = min(delay * 2, 30)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--format", choices=("generic", "slack", "feishu"), default="generic")
    parser.add_argument("--port", type=int, default=8091)
    parser.add_argument("--after-seq", type=int, default=0)
    parser.add_argument("--cursor", type=Path)
    args = parser.parse_args()
    url = required("CHATOPS_WEBHOOK_URL")
    secret = required("CALLBACK_SECRET")
    slack_secret = os.getenv("SLACK_SIGNING_SECRET") if args.format == "slack" else None
    users = {user.strip() for user in os.getenv("SLACK_APPROVERS", "").split(",") if user.strip()}
    if slack_secret and not users:
        parser.error("set SLACK_APPROVERS to the allowed Slack user IDs")

    def send(request):
        post_card(url, render_card(request, args.format, slack_buttons=bool(slack_secret)))

    with control_client() as client, callback_server(
        client, secret, args.port, slack_secret=slack_secret, slack_users=users
    ) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        print(f"callback http://127.0.0.1:{server.server_port}/callback", flush=True)
        try:
            follow(client, send, args.after_seq, args.cursor)
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
