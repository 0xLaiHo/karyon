from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import ssl
import struct
import threading
from typing import Optional, Sequence
from urllib.parse import urlparse

_WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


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
            if opcode in (0x01, 0x02):
                return payload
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


def dial_pty_websocket(
    base_url: str,
    path_and_query: str,
    headers: dict[str, str],
    timeout: float = 30.0,
) -> PtySession:
    parsed = urlparse(f"{base_url.rstrip('/')}{path_and_query}")
    use_tls = parsed.scheme in ("https", "wss")
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if use_tls else 80)
    req_path = parsed.path or "/"
    if parsed.query:
        req_path = f"{req_path}?{parsed.query}"

    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        if use_tls:
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(sock, server_hostname=host)

        sec_key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((sec_key + _WS_MAGIC_GUID).encode("ascii")).digest()
        ).decode("ascii")

        lines = [
            f"GET {req_path} HTTP/1.1",
            f"Host: {parsed.netloc}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {sec_key}",
            "Sec-WebSocket-Version: 13",
        ]
        for k, v in headers.items():
            lines.append(f"{k}: {v}")
        raw_req = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8")
        sock.sendall(raw_req)

        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                raise ConnectionError("EOF before WebSocket upgrade response")
            buf.extend(chunk)

        sep = buf.index(b"\r\n\r\n")
        header_block = bytes(buf[:sep]).decode("iso-8859-1")
        remainder = bytes(buf[sep + 4 :])
        header_lines = header_block.split("\r\n")
        status_parts = header_lines[0].split(" ", 2)
        status_code = int(status_parts[1]) if len(status_parts) >= 2 else 0
        if status_code != 101:
            raise ConnectionError(f"WebSocket upgrade rejected (HTTP {status_code})")

        resp_headers: dict[str, str] = {}
        for line in header_lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                resp_headers[k.strip().lower()] = v.strip()
        if resp_headers.get("sec-websocket-accept") != expected_accept:
            raise ConnectionError("invalid Sec-WebSocket-Accept header")

        return PtySession(sock, remainder)
    except Exception:
        try:
            sock.close()
        except OSError:
            pass
        raise


def open_pty_with_failover(
    seeds: Sequence[str],
    start_idx: int,
    path_and_query: str,
    headers: dict[str, str],
    timeout: float = 30.0,
) -> tuple[PtySession, int]:
    last_err: Optional[Exception] = None
    count = len(seeds)
    for off in range(count):
        idx = (start_idx + off) % count
        try:
            sess = dial_pty_websocket(seeds[idx], path_and_query, headers, timeout=timeout)
            return sess, idx
        except Exception as exc:
            last_err = exc
    raise ConnectionError(f"open PTY failed across {count} server seeds: {last_err}") from last_err
