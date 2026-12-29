from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import inspect
import io
import json
import socket
import ssl
import struct
import subprocess
import tarfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from karyon.client import SnapshotChecksumError

from karyon import (
    ApprovalEvent,
    AsyncKaryonClient,
    CapsuleSpec,
    DEFAULT_HUB_SOCKET,
    ForkRequestParams,
    KaryonAPIError,
    KaryonClient,
    KaryonGuestClient,
    SnapshotTooLargeError,
    SubmitJobRequest,
)

FIXTURES_PATH = Path(__file__).resolve().parents[2] / "fixtures" / "contract_fixtures.json"
FX = json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))


def _make_contract_handler():
    seen_forks: dict[str, bytes] = {}
    seen_jobs: dict[str, dict] = {}
    queue_idx = {"n": 0}
    captured = {"last_event_id": None}

    def handler(request: httpx.Request) -> httpx.Response:
        ns = request.headers.get("X-Karyon-Namespace", "")
        idem = request.headers.get("Idempotency-Key", "")

        if request.method == "POST" and request.url.path.endswith("/fork"):
            if idem == FX["namespaceReplay"]["idempotencyKey"]:
                key = f"{ns}:{idem}"
                if key in seen_forks and seen_forks[key] != request.content:
                    return httpx.Response(
                        FX["namespaceReplay"]["conflictStatus"],
                        json=FX["namespaceReplay"]["conflictBody"],
                    )
                seen_forks[key] = request.content
                return httpx.Response(200, json=FX["namespaceReplay"]["responseBody"])
            child_id = FX["queuedSameParentFork"]["expectedChildIds"][queue_idx["n"]]
            queue_idx["n"] += 1
            body = dict(FX["namespaceReplay"]["responseBody"])
            body["forkKey"] = {"namespace": ns, "requestId": idem}
            body["childId"] = child_id
            return httpx.Response(200, json=body)

        if request.method == "POST" and request.url.path == "/v1/capsules/cap_parent_1/turns":
            return httpx.Response(FX["capsuleBusy"]["status"], json=FX["capsuleBusy"]["body"])

        if request.method == "POST" and request.url.path == "/v1/capsules":
            return httpx.Response(
                FX["writableExternalMountRejection"]["status"],
                json=FX["writableExternalMountRejection"]["body"],
            )

        if request.method == "GET" and request.url.path.endswith("/events"):
            captured["last_event_id"] = request.headers.get("Last-Event-ID")
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                content=FX["sseCursorAndEvictionGap"]["rawStream"].encode("utf-8"),
            )

        if request.method == "POST" and request.url.path == "/v1/jobs":
            key = f"{ns}:{idem}"
            if key not in seen_jobs:
                parsed = json.loads(request.content.decode("utf-8"))
                seen_jobs[key] = {
                    "jobId": "job_best_1",
                    "namespace": ns,
                    "status": "PENDING",
                    "budgetPoolId": "pool_job_best_1",
                    "spec": parsed["spec"],
                    "candidateCount": parsed["candidateCount"],
                    "candidateCapsuleIds": [],
                    "winningCandidateIndex": None,
                }
            return httpx.Response(200, json=seen_jobs[key])

        return httpx.Response(404, json={"error": "not found"})

    return handler, captured


def test_sync_client_shared_contract_fixtures_and_sse() -> None:
    handler, captured = _make_contract_handler()
    transport = httpx.MockTransport(handler)
    with KaryonClient(
        "http://karyon.local",
        namespace=FX["namespaceReplay"]["namespace"],
        api_key="kry_test_token",
        transport=transport,
    ) as client:
        # 1. (Namespace, request_id) idempotent replay + 409 conflict
        params = ForkRequestParams.model_validate(FX["namespaceReplay"]["requestBody"])
        f1 = client.fork_capsule(
            FX["namespaceReplay"]["parentId"],
            FX["namespaceReplay"]["idempotencyKey"],
            params,
        )
        f2 = client.fork_capsule(
            FX["namespaceReplay"]["parentId"],
            FX["namespaceReplay"]["idempotencyKey"],
            params,
        )
        assert f1.child_id == f2.child_id
        assert f1.decision_seq == FX["namespaceReplay"]["responseBody"]["decisionSeq"]

        with pytest.raises(KaryonAPIError) as conflict_exc:
            client.fork_capsule(
                FX["namespaceReplay"]["parentId"],
                FX["namespaceReplay"]["idempotencyKey"],
                params.model_copy(update={"label": "branch-conflict"}),
            )
        assert conflict_exc.value.is_conflict()

        # 2. Queued same-parent Fork
        for key, expected_child in zip(
            FX["queuedSameParentFork"]["keys"],
            FX["queuedSameParentFork"]["expectedChildIds"],
        ):
            out = client.fork_capsule(
                FX["queuedSameParentFork"]["parentId"],
                key,
                ForkRequestParams(parent_id=FX["queuedSameParentFork"]["parentId"], label=key),
            )
            assert out.child_id == expected_child

        # 3. CapsuleBusy
        with pytest.raises(KaryonAPIError) as busy_exc:
            client.run_turn("cap_parent_1", "hello")
        assert busy_exc.value.is_capsule_busy()

        # 4. Writable external mount rejection
        bad_spec = CapsuleSpec.model_validate(FX["writableExternalMountRejection"]["spec"])
        with pytest.raises(KaryonAPIError) as mount_exc:
            client.spawn_capsule(bad_spec)
        assert mount_exc.value.status_code == 400

        # 5. Streaming SSE cursor & evictionGap
        events = list(
            client.iter_capsule_events("cap_child_1", after_seq=FX["sseCursorAndEvictionGap"]["afterSeq"])
        )
        assert captured["last_event_id"] == "0"
        assert events[0].eviction_gap_before() == FX["sseCursorAndEvictionGap"]["expectedDroppedBeforeSeq"]
        assert events[-1].seq == FX["sseCursorAndEvictionGap"]["expectedLastSeq"]

        # 6. protectedTestPaths job submit idempotency
        job_req = SubmitJobRequest.model_validate(FX["protectedTestPathsJob"]["requestBody"])
        j1 = client.submit_job(job_req, FX["protectedTestPathsJob"]["idempotencyKey"])
        j2 = client.submit_job(job_req, FX["protectedTestPathsJob"]["idempotencyKey"])
        assert j1.job_id == j2.job_id
        assert j1.spec.protected_test_paths == ["tests"]


def test_async_client_fork_and_streaming_sse() -> None:
    handler, captured = _make_contract_handler()

    async def run() -> None:
        transport = httpx.MockTransport(handler)
        async with AsyncKaryonClient(
            "http://karyon.local",
            namespace=FX["namespaceReplay"]["namespace"],
            transport=transport,
        ) as client:
            params = ForkRequestParams.model_validate(FX["namespaceReplay"]["requestBody"])
            out = await client.fork_capsule(
                FX["namespaceReplay"]["parentId"],
                FX["namespaceReplay"]["idempotencyKey"],
                params,
            )
            assert out.child_id == "cap_child_1"

            seen = []
            async for ev in client.aiter_capsule_events("cap_child_1", after_seq=0):
                seen.append(ev)
            assert captured["last_event_id"] == "0"
            assert seen[0].eviction_gap_before() == 2
            assert seen[-1].seq == 4

    asyncio.run(run())


def test_upload_snapshot_dir_preserves_git_filters_artifacts_and_enforces_cap(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    (tmp_path / "src").mkdir()
    (tmp_path / "target" / "debug").mkdir(parents=True)
    (tmp_path / "build_tmp").mkdir()

    (tmp_path / ".gitignore").write_text("build_tmp/\n", encoding="utf-8")
    (tmp_path / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (tmp_path / "src" / "app.py").write_text("print('ok')\n", encoding="utf-8")
    (tmp_path / "target" / "debug" / "bin").write_text("skip", encoding="utf-8")
    (tmp_path / "build_tmp" / "cache.o").write_text("skip", encoding="utf-8")

    uploaded = {"body": b""}

    def handler(request: httpx.Request) -> httpx.Response:
        uploaded["body"] = request.content
        return httpx.Response(
            200,
            json={
                "snapshotId": "snap_py_1",
                "sha256": "cafebabe",
                "bytes": len(request.content),
                "preservedGit": True,
            },
        )

    with KaryonClient(
        "http://karyon.local",
        namespace="team-sdk",
        transport=httpx.MockTransport(handler),
    ) as client:
        res = client.upload_snapshot_dir(tmp_path)
        assert res.preserved_git is True

        with tarfile.open(fileobj=io.BytesIO(uploaded["body"]), mode="r:gz") as tf:
            names = set(tf.getnames())
        assert ".git/HEAD" in names
        assert "src/app.py" in names
        assert "target/debug/bin" not in names
        assert "build_tmp/cache.o" not in names

        with pytest.raises(SnapshotTooLargeError):
            client.upload_snapshot_dir(tmp_path, max_bytes=16)


def test_timeout_and_guest_uds_client() -> None:
    def timeout_handler(_req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("simulated timeout")

    with KaryonClient(
        "http://karyon.local",
        namespace="team-sdk",
        timeout=0.05,
        transport=httpx.MockTransport(timeout_handler),
    ) as client:
        with pytest.raises(httpx.ReadTimeout):
            client.list_capsules()

    def hub_handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/v1/capabilities":
            return httpx.Response(200, json={"capsuleId": "cap_py_guest", "activeGrants": []})
        if request.method == "POST" and request.url.path == "/v1/plugins/activate":
            return httpx.Response(
                202,
                json={
                    "capabilityId": "git.push",
                    "status": "pending_approval",
                    "approvalId": "apr_py_1",
                },
            )
        return httpx.Response(404)

    assert DEFAULT_HUB_SOCKET == "/run/karyon/hub.sock"
    with KaryonGuestClient(transport=httpx.MockTransport(hub_handler)) as guest:
        caps = guest.list_capabilities()
        assert caps["capsuleId"] == "cap_py_guest"
        act = guest.activate_capability("git.push", {"type": "custom", "detail": "refs/heads/agent/*"})
        assert act["status"] == "pending_approval"
        assert act["approvalId"] == "apr_py_1"


def test_k21_gitignore_snapshot_packing_contract(tmp_path: Path) -> None:
    from karyon.client import pack_dir_preserving_git

    gi = FX["gitignoreSnapshotPacking"]
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / ".gitignore").write_text(gi["rootGitignore"], encoding="utf-8")
    for rel, content in gi["nestedGitignores"].items():
        p = repo_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    for rel in gi["files"]:
        p = repo_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(f"content:{rel}", encoding="utf-8")

    archive_bytes = pack_dir_preserving_git(repo_dir)
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as tf:
        names = set(tf.getnames())

    for inc in gi["expectedIncluded"]:
        assert inc in names, f"K21 Python SDK must include {inc!r}, got {sorted(names)}"
    for exc in gi["expectedExcluded"]:
        assert exc not in names, f"K21 Python SDK must exclude {exc!r}, got {sorted(names)}"


def _echo_pty(conn: socket.socket, path_part: str, sec_key: str) -> None:
    def send_frame(conn: socket.socket, opcode: int, payload: bytes) -> None:
        hdr = bytearray([0x80 | opcode])
        if len(payload) < 126:
            hdr.append(len(payload))
        else:
            hdr.append(126)
            hdr.extend(struct.pack("!H", len(payload)))
        conn.sendall(bytes(hdr) + payload)

    def recv_exact(conn: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                raise EOFError
            buf.extend(chunk)
        return bytes(buf)

    accept = base64.b64encode(
        hashlib.sha1((sec_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
    ).decode()
    conn.sendall(
        (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
        ).encode("ascii")
    )
    send_frame(conn, 0x2, f"INIT:{path_part}".encode("utf-8"))
    try:
        while True:
            h = recv_exact(conn, 2)
            op = h[0] & 0x0F
            masked = (h[1] & 0x80) != 0
            plen = h[1] & 0x7F
            if plen == 126:
                plen = struct.unpack("!H", recv_exact(conn, 2))[0]
            mask = recv_exact(conn, 4) if masked else b""
            data = recv_exact(conn, plen) if plen else b""
            if masked and data:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if op == 0x8:
                return
            prefix = b"CTRL:" if op == 0x1 else b"STDIN:"
            send_frame(conn, 0x2, prefix + data)
    except EOFError:
        return


def _start_mock_ws_pty_server() -> tuple[str, threading.Thread, socket.socket]:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]

    def serve() -> None:
        try:
            conn, _ = srv.accept()
        except OSError:
            return
        with conn:
            req = b""
            while b"\r\n\r\n" not in req:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                req += chunk
            lines = req.decode("iso-8859-1").split("\r\n")
            path_part = lines[0].split(" ")[1]
            headers = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            _echo_pty(conn, path_part, headers["sec-websocket-key"])

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return f"http://127.0.0.1:{port}", t, srv


@pytest.fixture(params=[False, True], ids=["sync", "async"])
def election_client(request, monkeypatch: pytest.MonkeyPatch):
    """Advance a client-local clock without affecting the asyncio event loop."""
    sleeps: list[float] = []

    async def asleep(delay: float) -> None:
        sleeps.append(delay)

    monkeypatch.setattr("karyon.client.time", SimpleNamespace(
        monotonic=lambda: sum(sleeps), sleep=sleeps.append,
    ))
    monkeypatch.setattr("karyon.client.asyncio", SimpleNamespace(sleep=asleep))

    def invoke(handler, operation, seeds=("http://a.local", "http://b.local"), **options):
        transport = httpx.MockTransport(handler)
        if request.param:
            async def run():
                async with AsyncKaryonClient(seeds, "team", transport=transport, **options) as client:
                    return await operation(client)
            return asyncio.run(run())
        with KaryonClient(seeds, "team", transport=transport, **options) as client:
            return operation(client)

    return invoke, sleeps


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_election_recovers_after_failed_sweeps(election_client, method) -> None:
    invoke, sleeps = election_client
    fx = FX["namespaceReplay"]
    hosts = []
    bodies = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == method
        hosts.append(request.url.host)
        if method == "POST":
            assert request.headers["Idempotency-Key"] == fx["idempotencyKey"]
            bodies.append(request.content)
        if len(hosts) <= 10:
            if request.url.host == "a.local":
                return httpx.Response(503, headers={"Retry-After": "1"})
            raise httpx.ConnectError("offline", request=request)
        return httpx.Response(200, json=fx["responseBody"])

    if method == "GET":
        assert invoke(handler, lambda c: c.get_openapi()) == fx["responseBody"]
    else:
        params = ForkRequestParams.model_validate(fx["requestBody"])
        result = invoke(handler, lambda c: c.fork_capsule(fx["parentId"], fx["idempotencyKey"], params))
        assert result.child_id == fx["responseBody"]["childId"]
        assert len(set(bodies)) == 1
    assert hosts == ["a.local", "b.local"] * 5 + ["a.local"]
    assert sleeps[:4] == [0.5] * 4
    assert len(sleeps) == 5 and 0.6 <= sleeps[-1] <= 1.0


def test_election_single_seed_backoff_and_cap(election_client) -> None:
    invoke, sleeps = election_client
    failures = iter([502, 504, 503, 503, 503, 503, 200])

    def handler(request):
        return httpx.Response(next(failures), json={"ok": True})

    assert invoke(handler, lambda c: c.get_openapi(), seeds="http://lb.local") == {"ok": True}
    for delay, base in zip(sleeps, [0.05, 0.1, 0.2, 0.4, 0.8, 0.8], strict=True):
        assert base * 0.75 <= delay <= base * 1.25


def test_election_snapshot_retries_before_first_byte(election_client) -> None:
    invoke, sleeps = election_client
    payload = b"snapshot"
    out = io.BytesIO()
    digest = hashlib.sha256(payload).hexdigest()
    attempts = iter([503, 200])

    def handler(request):
        if next(attempts) == 503:
            return httpx.Response(503, headers={"Retry-After": "1"})
        return httpx.Response(200, headers={"X-Karyon-Sha256": digest}, content=payload)

    result = invoke(handler, lambda c: c.download_snapshot("snap", out), seeds="http://lb.local")
    assert result == (digest, len(payload)) and out.getvalue() == payload
    assert sleeps == [0.5]


def _collect_live_events(client, **options):
    if isinstance(client, AsyncKaryonClient):
        async def collect():
            return [event.seq async for event in client.aiter_capsule_events_ha("cap", **options)]
        return collect()
    return [event.seq for event in client.iter_capsule_events_ha("cap", **options)]


@pytest.mark.parametrize("max_reconnects", [None, 2])
def test_election_live_stream_restarts_budget_and_resumes_cursor(election_client, max_reconnects) -> None:
    invoke, sleeps = election_client
    cursors = []

    def frame(seq: int) -> bytes:
        event = {"seq": seq, "namespace": "team", "capsuleId": "cap", "epoch": 1,
                 "timestampMs": 1, "payload": {"type": "agent"}}
        return f"data: {json.dumps(event)}\n\n".encode()

    class DroppedStream(httpx.SyncByteStream, httpx.AsyncByteStream):
        def __iter__(self):
            yield frame(1)
            raise httpx.ReadError("connection dropped")

        async def __aiter__(self):
            for chunk in self:
                yield chunk

    def handler(request):
        assert request.extensions["timeout"]["read"] == 60
        cursors.append(request.headers["Last-Event-ID"])
        if len(cursors) in (1, 3):
            return httpx.Response(503, headers={"Retry-After": "1"})
        if len(cursors) == 2:
            return httpx.Response(200, stream=DroppedStream())
        return httpx.Response(200, content=frame(2))

    result = invoke(
        handler, lambda c: _collect_live_events(c, max_reconnects=max_reconnects, reconnect_delay=0.1),
        seeds="http://lb.local", failover_budget=0.6,
    )
    assert result == [1, 2]
    assert cursors == ["0", "0", "1", "1"]
    assert sleeps == [0.5, 0.1, 0.5]


def test_election_live_stream_respects_reconnect_limit(election_client) -> None:
    invoke, sleeps = election_client
    hosts = []

    def handler(request):
        hosts.append(request.url.host)
        raise httpx.ConnectError("no server", request=request)

    with pytest.raises(httpx.ConnectError, match="no server"):
        invoke(handler, lambda c: _collect_live_events(c, max_reconnects=1))
    assert hosts == ["a.local", "b.local"] and not sleeps


def test_election_live_stream_survives_six_transport_sweeps(election_client) -> None:
    invoke, sleeps = election_client
    hosts = []

    def handler(request):
        hosts.append(request.url.host)
        if len(hosts) <= 18:
            raise httpx.ConnectError("no server", request=request)
        return httpx.Response(200, content=FX["sseCursorAndEvictionGap"]["rawStream"].encode())

    def first_event(client):
        if isinstance(client, AsyncKaryonClient):
            return anext(client.aiter_capsule_events_ha("cap"))
        return next(client.iter_capsule_events_ha("cap"))

    result = invoke(handler, first_event, seeds=["http://a", "http://b", "http://c"])
    assert result.seq > 0
    assert hosts == ["a", "b", "c"] * 6 + ["a"]
    assert len(sleeps) == 6


def _collect_approvals(client, *, ha=False, **options):
    if isinstance(client, AsyncKaryonClient):
        async def collect():
            stream = client.aiter_approval_events_ha if ha else client.aiter_approval_events
            return [event async for event in stream(**options)]
        return collect()
    stream = client.iter_approval_events_ha if ha else client.iter_approval_events
    return list(stream(**options))


def test_approval_events(election_client) -> None:
    invoke, sleeps = election_client
    fx = FX["scenarioParity"]["approvalEvents"]

    def handler(request):
        assert request.method == fx["method"]
        assert request.url.raw_path.decode() == fx["path"]
        assert request.headers["Accept"] == "text/event-stream"
        assert request.headers["Last-Event-ID"] == str(fx["afterSeq"])
        return httpx.Response(200, text=": keepalive\n\n" + fx["rawStream"])

    events = invoke(handler, lambda c: _collect_approvals(c, after_seq=fx["afterSeq"]))
    assert all(isinstance(event, ApprovalEvent) for event in events)
    assert [event.kind for event in events] == ["approvalParked", "approvalApproved"]
    assert [event.status for event in events] == ["PENDING", "APPROVED"]
    assert events[0].approval_id == events[1].approval_id == "approval_1"
    assert events[1].detail == {"grantId": "grant_approved"}
    assert not sleeps


@pytest.mark.parametrize("interruption", ["disconnect", "evictionGap", "eof"])
def test_approval_events_ha_resumes_after_last_delivered_event(election_client, interruption) -> None:
    invoke, sleeps = election_client
    fx = FX["scenarioParity"]["approvalEvents"]
    attempts = []

    class Interrupted(httpx.SyncByteStream, httpx.AsyncByteStream):
        def __iter__(self):
            first = fx["rawStream"].split("\n\n")[0]
            yield (first + "\n\n").encode()
            if interruption == "disconnect":
                raise httpx.ReadError("server stopped")
            if interruption == "evictionGap":
                yield b'id: 9\nevent: evictionGap\ndata: {"droppedCount":8}\n\n'

        async def __aiter__(self):
            for chunk in self:
                yield chunk

    def handler(request):
        assert request.url.raw_path.decode() == fx["path"]
        assert request.extensions["timeout"]["read"] == 60
        attempts.append((request.url.host, request.headers["Last-Event-ID"]))
        if len(attempts) <= 2:
            return httpx.Response(503, headers={"Retry-After": "1"})
        if len(attempts) == 3:
            return httpx.Response(200, stream=Interrupted())
        assert len(attempts) == 4
        # A resuming server may replay the last durable decision.
        return httpx.Response(200, text=fx["rawStream"])

    events = invoke(
        handler,
        lambda c: _collect_approvals(c, ha=True, max_reconnects=3, reconnect_delay=0.1),
        failover_budget=0.6,
    )
    assert [event.seq for event in events] == [1, 2]
    assert attempts == [("a.local", "0"), ("b.local", "0"), ("a.local", "0"), ("b.local", "1")]
    assert sleeps == [0.5, 0.1]


def test_election_immediate_seed_switch(election_client) -> None:
    invoke, sleeps = election_client
    hosts = []

    def handler(request):
        hosts.append(request.url.host)
        if request.url.host == "a.local":
            raise httpx.ConnectError("offline", request=request)
        return httpx.Response(200, json={"ok": True})

    assert invoke(handler, lambda c: c.get_openapi()) == {"ok": True}
    assert hosts == ["a.local", "b.local"]
    assert not sleeps


@pytest.mark.parametrize("method", ["POST", "PATCH", "DELETE"])
def test_election_unkeyed_write_is_never_retried(election_client, method) -> None:
    invoke, sleeps = election_client
    calls = []

    def handler(request):
        calls.append(request.method)
        return httpx.Response(503, headers={"Retry-After": "1"}, json={"error": "electing"})

    with pytest.raises(KaryonAPIError, match="electing"):
        invoke(handler, lambda c: c._request_with_failover(method, "/v1/services"))
    assert calls == [method] and not sleeps


@pytest.mark.parametrize("status", [400, 401, 402, 403, 404, 409, 422, 500])
def test_election_permanent_errors_are_never_retried(election_client, status) -> None:
    invoke, sleeps = election_client
    hosts = []

    def handler(request):
        hosts.append(request.url.host)
        return httpx.Response(status, json={"error": "turn_outcome_unknown"})

    with pytest.raises(KaryonAPIError, match="turn_outcome_unknown") as error:
        invoke(handler, lambda c: c.get_openapi())
    assert error.value.status_code == status
    assert hosts == ["a.local"] and not sleeps


@pytest.mark.parametrize("timeout,budget", [(1.0, 0.15), (0.15, 1.0)])
def test_election_deadline_clamps_sleep_and_stops_retries(election_client, timeout, budget) -> None:
    invoke, sleeps = election_client
    timeouts = []

    def handler(request):
        timeouts.append(request.extensions["timeout"]["read"])
        return httpx.Response(503, headers={"Retry-After": "1"}, json={"error": "electing"})

    with pytest.raises(KaryonAPIError, match="electing"):
        invoke(handler, lambda c: c.get_openapi(), timeout=timeout, failover_budget=budget)
    assert timeouts == [timeout, 0.15]
    assert sleeps == [0.15]


def test_multi_server_failover_live_sse_services_and_pty() -> None:
    captured = {"s2_lei": None, "s2_sig": None, "s2_body": b"", "s2_tp": None}
    s1_killed = {"dead": False}

    class _DroppingStream(httpx.SyncByteStream):
        def __iter__(self):
            yield (
                'id: 1\nevent: agent\ndata: {"seq":1,"namespace":"team-ha","capsuleId":"cap_ha_1","epoch":1,"timestampMs":1000,"payload":{"type":"agent","kind":"outputText","text":"s1-1"}}\n\n'
            ).encode("utf-8")
            yield (
                'id: 2\nevent: agent\ndata: {"seq":2,"namespace":"team-ha","capsuleId":"cap_ha_1","epoch":1,"timestampMs":2000,"payload":{"type":"agent","kind":"outputText","text":"s1-2"}}\n\n'
            ).encode("utf-8")
            s1_killed["dead"] = True
            raise httpx.RemoteProtocolError("primary server SIGKILL mid-stream")

    def ha_handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if host == "srv1.local":
            if s1_killed["dead"]:
                raise httpx.ConnectError("srv1 down after SIGKILL")
            if request.url.path.endswith("/events"):
                return httpx.Response(
                    200,
                    headers={"Content-Type": "text/event-stream"},
                    stream=_DroppingStream(),
                )
            return httpx.Response(503, json={"error": "leader stepped down"})

        if host == "srv2.local":
            captured["s2_tp"] = request.headers.get("traceparent")
            if request.url.path == "/v1/health":
                return httpx.Response(200, text="ok")
            if request.url.path.endswith("/fork"):
                return httpx.Response(200, json=FX["namespaceReplay"]["responseBody"])
            if request.method == "GET" and request.url.path.endswith("/events"):
                captured["s2_lei"] = request.headers.get("Last-Event-ID")
                body = (
                    'id: 3\nevent: agent\ndata: {"seq":3,"namespace":"team-ha","capsuleId":"cap_ha_1","epoch":1,"timestampMs":3000,"payload":{"type":"agent","kind":"outputText","text":"s2-3"}}\n\n'
                    'id: 4\nevent: agent\ndata: {"seq":4,"namespace":"team-ha","capsuleId":"cap_ha_1","epoch":1,"timestampMs":4000,"payload":{"type":"agent","kind":"outputText","text":"s2-4"}}\n\n'
                ).encode("utf-8")
                return httpx.Response(200, headers={"Content-Type": "text/event-stream"}, content=body)
            if request.method == "POST" and request.url.path == "/v1/services":
                return httpx.Response(201, content=request.content, headers={"Content-Type": "application/json"})
            if request.method == "POST" and request.url.path == "/v1/services/svc-alerts/events":
                captured["s2_sig"] = request.headers.get("X-Karyon-Signature")
                captured["s2_body"] = request.content
                return httpx.Response(202, json={"accepted": True})
        return httpx.Response(404)

    tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    with KaryonClient(
        ["http://srv1.local", "http://srv2.local"],
        namespace="team-ha",
        api_key="kry_ha_py",
        traceparent=tp,
        transport=httpx.MockTransport(ha_handler),
    ) as client:
        # 1. Live SSE stream receives 1, 2 from srv1 -> srv1 dies -> seamlessly resumes on srv2 with Last-Event-ID: 2!
        seqs: list[int] = []
        for ev in client.iter_capsule_events_ha("cap_ha_1", after_seq=0, reconnect_delay=0.0):
            seqs.append(ev.seq)
            if len(seqs) >= 4:
                break
        assert seqs == [1, 2, 3, 4]
        assert captured["s2_lei"] == "2"
        assert client.active_base_url == "http://srv2.local"

        # 2. Idempotent Fork & health probe failover across srv1 -> srv2
        client._set_active_seed(0)
        params = ForkRequestParams.model_validate(FX["namespaceReplay"]["requestBody"])
        out = client.fork_capsule(
            FX["namespaceReplay"]["parentId"],
            FX["namespaceReplay"]["idempotencyKey"],
            params,
        )
        assert out.child_id == FX["namespaceReplay"]["responseBody"]["childId"]
        assert client.probe_healthy_seed() == "http://srv2.local"
        assert captured["s2_tp"] == tp

        # 3. Services CRUD + RFC 2104 HMAC-SHA256 webhook signature
        svc = client.create_service({"workloadId": "svc-alerts"})
        assert svc["workloadId"] == "svc-alerts"
        secret = "whsec-contract-test"
        wh = client.ingest_service_webhook("svc-alerts", secret, "evt-py-1", {"ok": True})
        assert wh["accepted"] is True
        expected_sig = "sha256=" + hmac.new(secret.encode(), captured["s2_body"], hashlib.sha256).hexdigest()
        assert captured["s2_sig"] == expected_sig

    # 4. AsyncKaryonClient failover check
    async def run_async() -> None:
        async with AsyncKaryonClient(
            ["http://srv1.local", "http://srv2.local"],
            namespace="team-ha",
            traceparent=tp,
            transport=httpx.MockTransport(ha_handler),
        ) as aclient:
            assert await aclient.probe_healthy_seed() == "http://srv2.local"
            aclient._set_active_seed(0)
            params = ForkRequestParams.model_validate(FX["namespaceReplay"]["requestBody"])
            out = await aclient.fork_capsule(
                FX["namespaceReplay"]["parentId"],
                FX["namespaceReplay"]["idempotencyKey"],
                params,
            )
            assert out.child_id == FX["namespaceReplay"]["responseBody"]["childId"]

    asyncio.run(run_async())

    # 5. Pure-stdlib RFC 6455 WebSocket PTY with failover (dead port -> live WS server)
    ws_url, thread, srv_sock = _start_mock_ws_pty_server()
    try:
        with KaryonClient(
            ["http://127.0.0.1:1", ws_url],
            namespace="team-ha",
            api_key="kry_ha_py",
            timeout=2.0,
        ) as pty_client:
            with pty_client.open_pty("cap_ha_1", command=["/bin/sh"], cols=100, rows=30) as pty:
                init = pty.read()
                assert init is not None and b"cols=100" in init and b"rows=30" in init
                pty.resize(132, 42)
                ctrl = pty.read()
                assert ctrl is not None and b'"cols": 132' in ctrl
                pty.write(b"py-pty-ok")
                echoed = pty.read()
                assert echoed == b"STDIN:py-pty-ok"
    finally:
        srv_sock.close()
        thread.join(timeout=2.0)


def _contract_openapi_response() -> dict:
    return {
        "openapi": "3.1.0",
        "paths": {
            path: {method: {"responses": {"200": {"description": "OK"}}} for method in methods}
            for path, methods in FX["openapiRequiredEndpoints"].items()
        },
        "components": {"schemas": {name: {} for name in FX["openapiRequiredSchemas"]}},
    }


def _assert_openapi_contract(doc: dict) -> None:
    for path, methods in FX["openapiRequiredEndpoints"].items():
        assert set(methods) <= doc["paths"][path].keys(), path
    assert set(FX["openapiRequiredSchemas"]) <= doc["components"]["schemas"].keys()


class _SnapshotChunks(httpx.SyncByteStream, httpx.AsyncByteStream):
    def __init__(self, payload: bytes) -> None:
        self.payload = payload

    def __iter__(self):
        for start in range(0, len(self.payload), 5):
            yield self.payload[start:start + 5]

    async def __aiter__(self):
        for chunk in self:
            yield chunk


@pytest.mark.parametrize("asynchronous", [False, True], ids=["sync", "async"])
def test_recovery_contract_and_failover(asynchronous: bool, tmp_path: Path) -> None:
    fx = FX["recoveryAndSnapshots"]
    capsule = "/v1/capsules/" + fx["capsuleId"]
    node = "/v1/nodes/node%2Feast-1"
    job = "/v1/jobs/" + fx["retryJobId"]
    snapshot = fx["snapshotUploadResponse"]
    payload = fx["sampleSnapshotUtf8"].encode()
    receipt = snapshot["sha256"], snapshot["bytes"]
    assert receipt == (hashlib.sha256(payload).hexdigest(), len(payload))
    expected_exec = {"exitCode": 0, "stdout": "ok", "stderr": ""}
    seeds = ["http://stepped-down.local", "http://dead.local", "http://healthy.local"]
    requests = []
    bodies = []

    class InterruptedTransfer(_SnapshotChunks):
        def __iter__(self):
            yield self.payload[:4]
            raise httpx.ReadError("stream interrupted after the first chunk")

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request.url.host)
        if request.url.host == "stepped-down.local":
            return httpx.Response(503)
        if request.url.host == "dead.local":
            raise httpx.ConnectError("seed offline", request=request)
        path = request.url.raw_path.decode("ascii")
        assert request.headers["X-Karyon-Namespace"] == "team-sdk"
        if request.method == "GET":
            if path == node + "/recovery":
                return httpx.Response(200, json=fx["nodeRecovery"])
            if path == capsule + "/recovery":
                return httpx.Response(200, json=fx["capsuleRecovery"])
            if path == "/v1/openapi.json":
                return httpx.Response(200, json=_contract_openapi_response())
            if path.startswith("/v1/snapshots/") or path.endswith("/archive/snapshot"):
                identifier = path.split("/")[3]
                allowed = {snapshot["snapshotId"], fx["retryJobId"], "tampered", "missing", "invalid", "interrupted"}
                assert identifier in allowed
                checksum = "oops" if identifier == "invalid" else receipt[0].upper()
                header = {} if identifier == "missing" else {fx["snapshotChecksumHeader"]: checksum}
                if identifier == "interrupted":
                    stream = InterruptedTransfer(payload)
                else:
                    stream = _SnapshotChunks(payload + b"?" if identifier == "tampered" else payload)
                return httpx.Response(200, headers=header, stream=stream)
        elif request.method == "POST":
            if path == node + "/disk-loss":
                assert json.loads(request.content) == fx["diskLossDeclaration"]
                return httpx.Response(200, json=fx["diskLossReceipt"])
            if path == capsule + "/snapshots":
                return httpx.Response(200, json=snapshot)
            if path == job + "/retry":
                bodies.append(json.loads(request.content))
                return httpx.Response(200, json=fx["retryJobResponse"])
            if path == capsule + "/exec":
                assert json.loads(request.content) == {"command": ["echo", "ok"]}
                return httpx.Response(200, json=expected_exec)
            if path == capsule + "/release":
                return httpx.Response(200, json={"released": True})
            if path == "/v1/snapshots/upload":
                assert request.headers["Content-Type"] == "application/gzip"
                return httpx.Response(200, json=snapshot)
        raise AssertionError((request.method, path))

    async def exercise(client):
        async def call(method, *args, replayable=True, **kwargs):
            requests.clear()
            client._set_active_seed(0 if replayable else 2)
            result = method(*args, **kwargs)
            if inspect.isawaitable(result):
                result = await result
            expected = ["stepped-down.local", "dead.local", "healthy.local"] if replayable else ["healthy.local"]
            assert requests == expected
            assert client.active_base_url == seeds[-1]
            return result

        _assert_openapi_contract(await call(client.get_openapi))
        recovered = await call(client.get_node_recovery, fx["escapedNodeId"])
        assert recovered.model_dump(by_alias=True) == fx["nodeRecovery"]
        declaration = fx["diskLossDeclaration"]
        loss = await call(client.confirm_node_disk_loss, fx["escapedNodeId"],
                          declaration["expectedEpoch"], declaration["reason"])
        assert loss.model_dump(by_alias=True) == fx["diskLossReceipt"]
        recovered = await call(client.get_capsule_recovery, fx["capsuleId"])
        assert recovered.model_dump(by_alias=True) == fx["capsuleRecovery"]
        uploaded = await call(client.snapshot_capsule, fx["capsuleId"])
        assert uploaded.model_dump(by_alias=True) == snapshot
        for fn, identifier in ((client.download_snapshot, snapshot["snapshotId"]),
                               (client.download_job_snapshot, fx["retryJobId"])):
            buffer = io.BytesIO()
            assert await call(fn, identifier, buffer, chunk_size=4) == receipt
            assert buffer.getvalue() == payload
            target = tmp_path / "valid.tar.gz"
            assert await call(fn, identifier, target, chunk_size=3) == receipt
            assert target.read_bytes() == payload
            for bad in ("tampered", "missing", "invalid"):
                target = tmp_path / bad
                with pytest.raises(SnapshotChecksumError):
                    await call(fn, bad, target, chunk_size=4)
                assert not target.exists()
            prefix = io.BytesIO()
            with pytest.raises(httpx.ReadError):
                await call(fn, "interrupted", prefix, chunk_size=4, replayable=False)
            assert prefix.getvalue() == payload[:4]
            assert requests == ["healthy.local"]
        assert sorted(p.name for p in tmp_path.iterdir()) == ["valid.tar.gz"]
        for args in [(), (fx["replacementParentId"],)]:
            retry = await call(client.retry_lost_job, fx["retryJobId"], *args)
            assert retry.job_id == fx["retryJobResponse"]["jobId"]
            assert retry.execution == fx["retryJobResponse"]["execution"]
        assert bodies == [{}, {"parentCapsuleId": fx["replacementParentId"]}]
        assert await call(client.exec_command, fx["capsuleId"], ["echo", "ok"], replayable=False) == expected_exec
        assert (await call(client.release_capsule, fx["capsuleId"]))["released"]
        assert (await call(client.upload_snapshot_dir, tmp_path)).snapshot_id == snapshot["snapshotId"]

    transport = httpx.MockTransport(handler)
    if asynchronous:
        async def run():
            async with AsyncKaryonClient(seeds, "team-sdk", transport=transport) as client:
                await exercise(client)
        asyncio.run(run())
    else:
        with KaryonClient(seeds, "team-sdk", transport=transport) as client:
            asyncio.run(exercise(client))


def _cluster_tls_context(directory: Path) -> tuple[ssl.SSLContext, Path, Path]:
    def openssl(*args: str) -> bytes:
        return subprocess.run(["openssl", *args], cwd=directory, check=True, capture_output=True).stdout

    curve = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    # OpenSSL may add AKI automatically when the directive is omitted.
    openssl("req", "-x509", *curve, "-sha256", "-days", "2", "-subj", "/CN=Karyon test CA",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash", "-addext", "authorityKeyIdentifier=none",
            "-keyout", "ca.key", "-out", "ca.pem")
    openssl("req", "-new", *curve, "-sha256", "-subj", "/CN=localhost",
            "-keyout", "leaf.key", "-out", "leaf.csr")
    (directory / "leaf.ext").write_text(
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n"
        "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=none\n",
        encoding="ascii",
    )
    openssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-set_serial", "2", "-days", "2", "-sha256", "-extfile", "leaf.ext", "-out", "leaf.pem")
    for cert in ("ca.pem", "leaf.pem"):
        assert b"X509v3 Authority Key Identifier" not in openssl("x509", "-in", cert, "-noout", "-text")
    ca = directory / "ca.pem"
    der = directory / "ca.cert.der"
    der.write_bytes(ssl.PEM_cert_to_DER_cert(ca.read_text(encoding="ascii")))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(directory / "leaf.pem", directory / "leaf.key")
    return context, ca, der


def test_private_ca_https_wss_and_async_download(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Exercise the Python 3.13+ verification defaults on earlier supported versions too.
    create_default_context = ssl.create_default_context

    def strict_context(*args, **kwargs):
        ctx = create_default_context(*args, **kwargs)
        ctx.verify_flags |= ssl.VERIFY_X509_STRICT
        return ctx

    monkeypatch.setattr(ssl, "create_default_context", strict_context)
    fx = FX["recoveryAndSnapshots"]
    snapshot = fx["snapshotUploadResponse"]
    payload = fx["sampleSnapshotUtf8"].encode()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            if self.headers.get("Upgrade", "").lower() == "websocket":
                self.close_connection = True
                _echo_pty(self.connection, self.path, self.headers["Sec-WebSocket-Key"])
                return
            if self.path == "/v1/openapi.json":
                data = json.dumps(_contract_openapi_response()).encode()
                headers = {"Content-Type": "application/json"}
            elif self.path == "/v1/snapshots/" + snapshot["snapshotId"]:
                data = payload
                headers = {"Content-Type": "application/gzip", fx["snapshotChecksumHeader"]: snapshot["sha256"]}
            else:
                self.send_error(404)
                return
            self.send_response(200)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    context, pem, der = _cluster_tls_context(tmp_path)
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server, socket.socket() as offline:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        offline.bind(("127.0.0.1", 0))
        dead_proxy = f"http://127.0.0.1:{offline.getsockname()[1]}"
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
            monkeypatch.setenv(name, dead_proxy)
        for name in ("NO_PROXY", "no_proxy"):
            monkeypatch.delenv(name, raising=False)
        healthy = f"https://127.0.0.1:{server.server_port}"
        seeds = [f"https://127.0.0.1:{offline.getsockname()[1]}", healthy]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with KaryonClient(healthy, "team-sdk", timeout=3, failover_budget=0) as client:
                with pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
                    client.get_openapi()
                with pytest.raises(ConnectionError) as error:
                    client.open_pty(fx["capsuleId"])
                assert isinstance(error.value.__cause__, ssl.SSLCertVerificationError)

            with KaryonClient(healthy, "team-sdk", ca_cert_path=der, trust_env=True,
                              timeout=3, failover_budget=0) as client:
                with pytest.raises(httpx.ConnectError):
                    client.get_openapi()

            with KaryonClient(["https://[invalid", healthy], "team-sdk", ca_cert_path=der, timeout=3) as client:
                with client.open_pty(fx["capsuleId"]) as session:
                    assert session.read().startswith(b"INIT:")
                    session.write("live")
                    assert session.read() == b"STDIN:live"
                assert client.active_base_url == healthy
                with client.open_port_forward(fx["capsuleId"], 8080) as tunnel:
                    assert tunnel.read().endswith(b"/port-forward?port=8080")
                    tunnel.write(b"\x00\xff")
                    assert tunnel.read() == b"STDIN:\x00\xff"

            for options in [
                {"ca_cert_pem": pem.read_text(encoding="ascii")},
                {"ca_cert_path": pem}, {"ca_cert_path": der}, {"ca_cert_pem": der.read_bytes()},
            ]:
                with KaryonClient(seeds, "team-sdk", timeout=3, **options) as client:
                    _assert_openapi_contract(client.get_openapi())
                    output = io.BytesIO()
                    assert client.download_snapshot(snapshot["snapshotId"], output, chunk_size=3) == (
                        snapshot["sha256"], len(payload)
                    )
                    assert output.getvalue() == payload
                    client._set_active_seed(0)
                    with client.open_pty(fx["capsuleId"], cols=100, rows=40) as pty:
                        assert pty.read() == f"INIT:/v1/capsules/{fx['capsuleId']}/pty?cols=100&rows=40".encode()
                        pty.write("hello")
                        assert pty.read() == b"STDIN:hello"
                        pty.resize(81, 25)
                        assert json.loads(pty.read().removeprefix(b"CTRL:")) == {
                            "type": "resize", "cols": 81, "rows": 25
                        }
                    assert client.active_base_url == healthy

            async def run():
                async with AsyncKaryonClient(healthy, "team-sdk", timeout=3, failover_budget=0) as client:
                    with pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
                        await client.get_openapi()
                async with AsyncKaryonClient(
                    healthy, "team-sdk", ca_cert_path=der, trust_env=True, timeout=3, failover_budget=0
                ) as client:
                    with pytest.raises(httpx.ConnectError):
                        await client.get_openapi()
                for options in [{"ca_cert_path": der}, {"ca_cert_pem": pem.read_text(encoding="ascii")}]:
                    async with AsyncKaryonClient(seeds, "team-sdk", timeout=3, **options) as client:
                        _assert_openapi_contract(await client.get_openapi())
                        target = tmp_path / "snapshot.tar.gz"
                        assert await client.download_snapshot(snapshot["snapshotId"], target, chunk_size=3) == (
                            snapshot["sha256"], len(payload)
                        )
                        assert target.read_bytes() == payload
                        async with await client.open_port_forward(fx["capsuleId"], 8080) as tunnel:
                            assert (await tunnel.aread()).endswith(b"/port-forward?port=8080")
                            await tunnel.awrite(b"\x00\xff")
                            assert await tunnel.aread() == b"STDIN:\x00\xff"

            asyncio.run(run())
        finally:
            server.shutdown()
            thread.join()
