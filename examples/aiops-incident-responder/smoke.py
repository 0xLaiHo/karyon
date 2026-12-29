"""Exercise a fresh, local AgentService through the SDK, bridge and real Control."""
import asyncio
import json
import os
from pathlib import Path
from queue import Queue
import secrets
import sys
from threading import Thread
import time
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener

from aiops_http import control_client, local_server, signature
from webhook_adapter import deliver, normalize


def require(ok, detail):
    if not ok:
        raise RuntimeError(detail)


def wait_for(read, description, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = read()
        if result:
            return result
        time.sleep(0.05)
    raise TimeoutError(description)


def post(url, body, headers):
    request = Request(url, body, {"Content-Type": "application/json", **headers})
    with build_opener(ProxyHandler({})).open(request, timeout=10) as response:
        return json.load(response)


def park(client, request, dev):
    if dev:
        # FakeMemorySubstrate has no guest network or native exec.
        return post(os.environ["KARYON_URL"] + "/v1/approvals", json.dumps(request).encode(),
                    {"Authorization": "Bearer " + os.environ["KARYON_API_KEY"]})
    # Ask the real Hub from inside this Capsule. Never retry the mutating call
    # after approval. The smoke requires neither a Vault entry nor a live target.
    guest = """
import http.client, json, socket
conn = http.client.HTTPConnection("localhost")
conn.sock = socket.socket(socket.AF_UNIX)
conn.sock.settimeout(5)
conn.sock.connect("/run/karyon/hub.sock")
rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
       "params": {"name": "ops.rollback_deploy", "arguments": {"incident": "smoke"}}}
conn.request("POST", "/v1/mcp", json.dumps(rpc), {"Content-Type": "application/json"})
response = conn.getresponse()
print(response.status, response.read().decode())
"""
    result = client.exec_command(request["capsuleId"], ["/usr/bin/python3", "-ISB", "-c", guest])
    require(result["exitCode"] == 0 and result["stdout"].startswith("202 "), result)
    parked = json.loads(result["stdout"][4:])["result"]
    require(parked["status"] == "PENDING_APPROVAL", parked)
    return parked


def chatops(client, scratch, cards, capsule_id, dev):
    def line(prefix):
        log = scratch / "bridge.log"
        if log.exists():
            return next((s for s in log.read_text().splitlines() if s.startswith(prefix)), None)

    callback = wait_for(lambda: line("callback "), "bridge startup").split()[1]
    scope = {"kind": "generic", "resource": "ops.rollback_deploy", "actions": ["tools/call"]}
    request = {"capsuleId": capsule_id, "capabilityId": "mcp:ops.rollback_deploy", "scope": scope}
    parked = park(client, request, dev)
    approval = parked["approvalId"]
    card = cards.get(timeout=20)
    require(card["approvalId"] == approval and all(card[k] == v for k, v in request.items()), card)
    wait_for(lambda: line("approvalParked " + approval), "approvalParked SSE")
    click = next(action for action in card["actions"] if action["action"] == "approve")
    body = json.dumps({**click, "timestamp": int(time.time())}).encode()
    signed = signature(os.environ["CALLBACK_SECRET"], body)
    require(post(callback, body, {"X-Karyon-Signature": signed}) == click, "approval callback")
    wait_for(lambda: line("approvalApproved " + approval), "approvalApproved SSE")
    print(f"approvalParked -> ChatOps -> signed approve -> approvalApproved {approval}")


async def probe(service_id, secret):
    # Time the service from first write to full response on 100 connected sockets.
    # Building a cold HTTP client pool in the timed region can dominate this probe.
    url = urlsplit(os.environ["KARYON_URL"])
    ready = asyncio.Barrier(100)

    async def send(index):
        [(event_id, payload)] = normalize("alertmanager", {
            "alerts": [{"fingerprint": "payments", "annotations": {"sample": str(index)}}],
        })
        body = json.dumps({"eventId": event_id, "payload": payload}).encode()
        wire = (f"POST /v1/services/{service_id}/events HTTP/1.1\r\nHost: {url.netloc}\r\n"
                f"X-Karyon-Signature: {signature(secret, body)}\r\nContent-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body
        reader, writer = await asyncio.open_connection(url.hostname, url.port)
        try:
            await ready.wait()
            start = time.perf_counter()
            writer.write(wire)
            await writer.drain()
            response = await reader.read()
            elapsed = (time.perf_counter() - start) * 1000
            require(response.startswith(b"HTTP/1.1 202 "), response)
            return json.loads(response.split(b"\r\n\r\n", 1)[1]), elapsed
        finally:
            writer.close()

    async with asyncio.timeout(15):
        samples = await asyncio.gather(*(send(i) for i in range(100)))
    require(all(not r["replay"] for r, _ in samples), "probe webhook replay")
    require({r["seq"] for r, _ in samples} == set(range(2, 102)), "lost probe events")
    times = sorted(ms for _, ms in samples)
    print(f"webhooks=100 p50_ms={times[49]:.2f} p95_ms={times[94]:.2f}")
    require(times[94] <= 100, "webhook p95 exceeded 100 ms (use a release binary)")


def exercise(client, spec, cards, scratch, dev):
    service, secret = spec["workloadId"], spec["webhookSecret"]
    alert = {"alerts": [{"status": "firing", "fingerprint": "payments"}]}
    with control_client(authenticated=False) as sender:
        results = [deliver(sender, service, secret, "alertmanager", alert)[0] for _ in range(20)]
    require(results == [{"seq": 1, "replay": False}] + [{"seq": 1, "replay": True}] * 19, results)

    def bound():
        [binding] = client.get_service(service)["bindings"]
        require(binding["dedupKey"] == "payments" and binding["receivedSeq"] == 1, binding)
        if binding["active"] and (dev or binding["ackSeq"] == 1):
            return binding["capsuleId"]

    cid = wait_for(bound, "no acknowledged service turn")
    require([cap.capsule_id for cap in client.list_capsules()] == [cid], "expected one Capsule")
    if dev:
        print("DEV ONLY: verified one inbox event. Guest turns require native containment.")
    else:
        result = client.exec_command(cid, ["/bin/cat", "/workspace/turns.jsonl"])
        require(result["exitCode"] == 0, result)
        [turn] = result["stdout"].splitlines()
        require(json.loads(turn)["dedupKey"] == "payments", turn)
        print("20 duplicate alerts -> 1 accepted event, 19 replays, 1 Capsule, 1 guest turn")
    chatops(client, scratch, cards, cid, dev)
    asyncio.run(probe(service, secret))
    if not dev:
        def drained():
            [binding] = client.get_service(service)["bindings"]
            require(binding["capsuleId"] == cid, "unexpected replacement Capsule")
            return binding["ackSeq"] == 101

        wait_for(drained, "not all 100 distinct updates reached the original Capsule")


def main(scratch, dev):
    spec = json.loads(Path(__file__).with_name("config").joinpath("agent-service.example.json").read_text())
    spec["webhookSecret"] = secrets.token_hex(32)
    spec["template"]["image"] = "local/pr07:1"
    spec["template"]["agent"]["args"] = [
        "-c", """printf '%s\\n' "$1" >> /workspace/turns.jsonl""", "triage",
    ]
    cards = Queue()

    def receive(_headers, body):
        cards.put(json.loads(body))
        return 200, {}

    with local_server(0, {"/card": receive}) as server, control_client() as client:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        (scratch / "receiver").write_text(f"http://127.0.0.1:{server.server_port}/card")
        client.create_service(spec)
        try:
            exercise(client, spec, cards, scratch, dev)
        finally:
            server.shutdown()
            client.delete_service(spec["workloadId"])


if __name__ == "__main__":
    main(Path(sys.argv[1]), "--dev-unisolated" in sys.argv)
