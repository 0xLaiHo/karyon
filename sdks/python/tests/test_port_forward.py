from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import socket
from concurrent.futures import ThreadPoolExecutor
from http.client import parse_headers
from pathlib import Path

import pytest

from karyon import AsyncKaryonClient, KaryonAPIError, KaryonClient, PortForwardSession, PtySession

FIXTURES_PATH = Path(__file__).resolve().parents[2] / "fixtures" / "contract_fixtures.json"
PORT_FORWARD = json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))["scenarioParity"]["portForward"]
TRACEPARENT = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"
CLIENT_OPTIONS = dict(namespace="team-sdk", api_key="test-key", traceparent=TRACEPARENT, timeout=3)


def _listen(listener: socket.socket) -> str:
    listener.settimeout(3)
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    return f"http://127.0.0.1:{listener.getsockname()[1]}"


def _serve_seed(listener: socket.socket, status: int) -> None:
    conn, _ = listener.accept()
    with conn, conn.makefile("rb") as stream:
        conn.settimeout(3)
        assert stream.readline().decode().split() == [
            PORT_FORWARD["method"], PORT_FORWARD["path"], "HTTP/1.1"
        ]
        headers = parse_headers(stream)
        assert headers["Upgrade"] == PORT_FORWARD["upgrade"]
        assert headers["Authorization"] == "Bearer test-key"
        assert headers["X-Karyon-Namespace"] == "team-sdk"
        assert headers["traceparent"] == TRACEPARENT
        if status != 101:
            conn.sendall(f"HTTP/1.1 {status} Rejected\r\nContent-Length: 0\r\n\r\n".encode())
            return

        key = headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        accept = base64.b64encode(hashlib.sha1(key.encode()).digest()).decode()
        conn.sendall((
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
        ).encode())

        size = len(PORT_FORWARD["payloadBytes"])
        assert stream.read(2) == bytes([0x82, 0x80 | size])  # masked binary message
        mask = stream.read(4)
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(stream.read(size)))
        assert payload == bytes(PORT_FORWARD["payloadBytes"])
        # Echo as a fragmented binary message, with a ping between fragments.
        conn.sendall(
            b"\x02\x01" + payload[:1] + b"\x89\x00"
            + bytes([0x80, size - 1]) + payload[1:] + b"\x88\x00"
        )
        assert stream.read(6)[:2] == b"\x8a\x80"  # masked pong
        assert stream.read(6)[:2] == b"\x88\x80"  # context manager closes the tunnel


@pytest.mark.parametrize("use_async", [False, True], ids=["sync", "async"])
def test_port_forward_failover_and_binary_echo(use_async: bool) -> None:
    payload = bytes(PORT_FORWARD["payloadBytes"])

    def serve(listener: socket.socket, next_status: int) -> None:
        # Neither seed has a leader during the first sweep.
        _serve_seed(listener, 503)
        _serve_seed(listener, next_status)

    with socket.socket() as first, socket.socket() as second, ThreadPoolExecutor() as pool:
        seeds = [_listen(first), _listen(second)]
        failed = pool.submit(serve, first, 503)
        healthy = pool.submit(serve, second, 101)

        async def run() -> None:
            async with AsyncKaryonClient(seeds, **CLIENT_OPTIONS) as client:
                for port in (0, 65536):
                    with pytest.raises(ValueError):
                        await client.open_port_forward("cap_child_1", port)
                async with await client.open_port_forward("cap_child_1", 8080) as tunnel:
                    assert isinstance(tunnel, PortForwardSession)
                    assert client.active_base_url == seeds[1]
                    await tunnel.awrite(payload)
                    assert await tunnel.aread() == payload
                    assert await tunnel.aread() is None

        if use_async:
            asyncio.run(run())
        else:
            with KaryonClient(seeds, **CLIENT_OPTIONS) as client:
                for port in (0, 65536):
                    with pytest.raises(ValueError):
                        client.open_port_forward("cap_child_1", port)
                with client.open_port_forward("cap_child_1", 8080) as tunnel:
                    assert isinstance(tunnel, PortForwardSession)
                    assert client.active_base_url == seeds[1]
                    tunnel.write(payload)
                    assert tunnel.read() == payload
                    assert tunnel.read() is None
        failed.result()
        healthy.result()


def test_port_forward_forbidden_stops_failover() -> None:
    with socket.socket() as first, socket.socket() as second, ThreadPoolExecutor() as pool:
        seeds = [_listen(first), _listen(second)]
        rejected = pool.submit(_serve_seed, first, 403)
        with KaryonClient(seeds, **CLIENT_OPTIONS) as client:
            with pytest.raises(KaryonAPIError) as error:
                client.open_port_forward("cap_child_1", 8080)
            assert error.value.status_code == 403
        rejected.result()
        second.setblocking(False)
        with pytest.raises(BlockingIOError):
            second.accept()


def test_port_forward_rejects_text_frames() -> None:
    client, server = socket.socketpair()
    with server, PortForwardSession(PtySession(client)) as tunnel:
        server.sendall(b"\x81\x02hi")
        with pytest.raises(OSError, match="binary"):
            tunnel.read()
