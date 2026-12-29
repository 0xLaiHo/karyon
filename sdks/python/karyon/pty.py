from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import os
import socket
import ssl
import struct
import threading
from http.client import HTTPConnection, parse_headers
from typing import Optional, Sequence
from urllib.parse import urlsplit

_WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class WebSocketUpgradeError(ConnectionError):
    def __init__(self, status_code: int, retry_after: str = "") -> None:
        super().__init__(f"WebSocket upgrade rejected (HTTP {status_code})")
        self.status_code = status_code
        self.retry_after = retry_after


class PtySession:
    """Pure-stdlib RFC 6455 WebSocket client session for Karyon interactive PTY
    endpoints (`/v1/capsules/{id}/pty`). Zero third-party dependencies."""

    def __init__(self, sock: socket.socket, initial_buf: bytes = b"") -> None:
        self._sock = sock
        self._buf = bytearray(initial_buf)
        self._wlock = threading.Lock()
        self._closed = False

    def __enter__(self) -> PtySession:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self._sock.recv(max(4096, n - len(self._buf)))
            if not chunk:
                raise EOFError("PTY WebSocket closed")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _write_frame(self, opcode: int, payload: bytes) -> None:
        mask = os.urandom(4)
        length = len(payload)
        hdr = bytearray([0x80 | (opcode & 0x0F)])
        if length < 126:
            hdr.append(0x80 | length)
        elif length <= 65535:
            hdr.append(0x80 | 126)
            hdr.extend(struct.pack("!H", length))
        else:
            hdr.append(0x80 | 127)
            hdr.extend(struct.pack("!Q", length))
        hdr.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        with self._wlock:
            self._sock.sendall(bytes(hdr) + masked)

    def write(self, data: bytes | str) -> None:
        """Sends raw stdin bytes over a masked WebSocket binary frame."""
        raw = data.encode("utf-8") if isinstance(data, str) else data
        self._write_frame(0x02, raw)

    def resize(self, cols: int, rows: int) -> None:
        """Sends a JSON TIOCSWINSZ resize control frame over a masked WebSocket text frame."""
        raw = json.dumps({"type": "resize", "cols": int(cols), "rows": int(rows)}).encode("utf-8")
        self._write_frame(0x01, raw)

    def read(self) -> Optional[bytes]:
        """Reads the next PTY output payload chunk, returning None on WebSocket close."""
        return self._read_message(allow_text=True)

    def _read_message(self, *, allow_text: bool) -> Optional[bytes]:
        fragments: Optional[bytearray] = None
        while True:
            try:
                hdr = self._read_exact(2)
            except EOFError:
                return None
            opcode = hdr[0] & 0x0F
            masked = (hdr[1] & 0x80) != 0
            plen = hdr[1] & 0x7F
            if plen == 126:
                plen = struct.unpack("!H", self._read_exact(2))[0]
            elif plen == 127:
                plen = struct.unpack("!Q", self._read_exact(8))[0]
            mask_key = self._read_exact(4) if masked else b""
            payload = self._read_exact(plen) if plen > 0 else b""
            if masked and payload:
                payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
            if opcode == 0x01 and not allow_text:
                raise OSError("expected a binary port-forward frame")
            if opcode in (0x01, 0x02):
                if fragments is not None:
                    raise OSError("expected a WebSocket continuation frame")
                if hdr[0] & 0x80:
                    return payload
                fragments = bytearray(payload)
            if opcode == 0x00:
                if fragments is None:
                    raise OSError("unexpected WebSocket continuation frame")
                fragments.extend(payload)
                if hdr[0] & 0x80:
                    return bytes(fragments)
            if opcode == 0x08:
                return None
            if opcode == 0x09:  # Ping -> Pong
                try:
                    self._write_frame(0x0A, payload)
                except OSError:
                    return None

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._write_frame(0x08, b"")
        except OSError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass


class PortForwardSession:
    """A binary WebSocket tunnel. Use aread/awrite for nonblocking asyncio I/O."""

    def __init__(self, session: PtySession) -> None:
        self._session = session

    def __enter__(self) -> PortForwardSession:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def read(self) -> Optional[bytes]:
        """Read the next binary message, or None when the peer closes the tunnel."""
        return self._session._read_message(allow_text=False)

    def write(self, data: bytes) -> None:
        if not isinstance(data, bytes):
            raise TypeError("port forwarding requires bytes")
        self._session.write(data)

    def close(self) -> None:
        self._session.close()

    async def __aenter__(self) -> PortForwardSession:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()

    async def aread(self) -> Optional[bytes]:
        return await asyncio.to_thread(self.read)

    async def awrite(self, data: bytes) -> None:
        await asyncio.to_thread(self.write, data)

    async def aclose(self) -> None:
        await asyncio.to_thread(self.close)


def dial_pty_websocket(
    base_url: str,
    path_and_query: str,
    headers: dict[str, str],
    timeout: float = 30.0,
    *,
    ssl_context: Optional[ssl.SSLContext] = None,
    session_timeout: Optional[float] = None,
) -> PtySession:
    """Perform the shared PTY and port-forward handshake, preserving buffered frames."""
    parsed = urlsplit(f"{base_url.rstrip('/')}{path_and_query}")
    if parsed.scheme not in ("http", "https", "ws", "wss") or not parsed.hostname:
        raise ValueError("invalid WebSocket server URL")
    use_tls = parsed.scheme in ("https", "wss")
    host = parsed.hostname
    port = parsed.port or (443 if use_tls else 80)
    req_path = parsed.path or "/"
    if parsed.query:
        req_path = f"{req_path}?{parsed.query}"

    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        if use_tls:
            ctx = ssl_context if ssl_context is not None else ssl.create_default_context()
            sock = ctx.wrap_socket(sock, server_hostname=host)

        sec_key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((sec_key + _WS_MAGIC_GUID).encode("ascii")).digest()
        ).decode("ascii")

        # Use the standard HTTP serializer to validate the request target and headers.
        request = HTTPConnection(host, port)
        request.sock = sock
        request.request("GET", req_path, headers={
            **headers, "Host": parsed.netloc, "Upgrade": "websocket", "Connection": "Upgrade",
            "Sec-WebSocket-Key": sec_key, "Sec-WebSocket-Version": "13",
        })
        request.sock = None  # The upgrade reader and then PtySession own the connection.
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk or len(buf) >= 65536:
                raise ConnectionError("incomplete or oversized WebSocket upgrade response")
            buf.extend(chunk)
        head, _, remainder = buf.partition(b"\r\n\r\n")
        status_line, _, header_bytes = head.partition(b"\r\n")
        status = status_line.split()
        if len(status) < 2 or not status[1].isdigit():
            raise ConnectionError("invalid WebSocket upgrade response")
        response_headers = parse_headers(io.BytesIO(header_bytes))
        if status[1] != b"101":
            raise WebSocketUpgradeError(int(status[1]), response_headers.get("Retry-After", ""))
        connections = ",".join(response_headers.get_all("Connection", [])).lower().split(",")
        if (
            status[0] != b"HTTP/1.1"
            or response_headers.get_all("Sec-WebSocket-Accept") != [expected_accept]
            or response_headers.get("Upgrade", "").strip().lower() != "websocket"
            or "upgrade" not in [token.strip() for token in connections]
            or "Sec-WebSocket-Extensions" in response_headers
            or "Sec-WebSocket-Protocol" in response_headers
        ):
            raise ConnectionError("invalid WebSocket upgrade headers")
        # A shortened election timeout applies only to the handshake.
        if session_timeout is not None:
            sock.settimeout(session_timeout)
        return PtySession(sock, bytes(remainder))
    except BaseException:
        sock.close()
        raise


def open_pty_with_failover(
    seeds: Sequence[str],
    start_idx: int,
    path_and_query: str,
    headers: dict[str, str],
    timeout: float = 30.0,
    *,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> tuple[PtySession, int]:
    last_err: Optional[Exception] = None
    count = len(seeds)
    for off in range(count):
        idx = (start_idx + off) % count
        try:
            sess = dial_pty_websocket(
                seeds[idx], path_and_query, headers, timeout, ssl_context=ssl_context
            )
            return sess, idx
        except Exception as exc:
            last_err = exc
    raise ConnectionError(f"open PTY failed across {count} server seeds: {last_err}") from last_err
