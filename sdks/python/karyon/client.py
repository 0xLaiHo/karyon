from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import io
import json
import os
import random
import re
import socket
import ssl
import tarfile
import tempfile
import time
from collections.abc import AsyncIterator, Iterator, Sequence
from contextlib import contextmanager
from http.client import HTTPConnection, HTTPException, parse_headers
from pathlib import Path
from typing import Any, BinaryIO, Optional
from urllib.parse import quote, urlencode, urlsplit

import httpx
from pydantic import Field

from .models import (
    AcquireResponse,
    BudgetPoolState,
    CamelModel,
    CapabilityGrant,
    CapsuleRecord,
    CapsuleSpec,
    ForkOutcome,
    ForkRequestParams,
    JobArchiveResponse,
    JobRunRecord,
    KaryonAPIError,
    KaryonEvent,
    ParkedJobApproval,
    SnapshotUploadResponse,
    SseFrame,
    SubmitJobRequest,
)
from .pty import PtySession, dial_pty_websocket, open_pty_with_failover

DEFAULT_SNAPSHOT_MAX_BYTES = 512 * 1024 * 1024
_RETRYABLE_STATUSES = frozenset({502, 503, 504})


class SnapshotChecksumError(ValueError):
    """The server supplied an invalid checksum or the received bytes differ."""


class DiskLossReceipt(CamelModel):
    node_id: str
    node_epoch: int
    confirmed_at_ms: int
    reason: str


class NodeRecovery(CamelModel):
    node_id: str
    epoch: int
    state: str
    lease_deadline_ms: int
    disk_loss: Optional[DiskLossReceipt] = None


class WorkspaceArtifactRef(CamelModel):
    snapshot_id: str
    sha256: str
    bytes: int
    download_path: str
    recorded_at_ms: int


class CapsuleRecovery(CamelModel):
    capsule_id: str
    node_id: str
    node_epoch: int
    lifecycle: str
    workspace_state: str
    artifacts: list[WorkspaceArtifactRef] = Field(default_factory=list)


def _build_ssl_context(
    ca_cert_pem: Optional[str | bytes], ca_cert_path: Optional[str | Path]
) -> Optional[ssl.SSLContext]:
    certificates = []
    if ca_cert_pem is not None:
        certificates.append(ca_cert_pem)
    if ca_cert_path is not None:
        certificates.append(Path(ca_cert_path).read_bytes())
    if not certificates:
        return None
    pem = []
    for cert in certificates:
        if isinstance(cert, str):
            pem.append(cert)
        elif b"-----BEGIN CERTIFICATE-----" in cert:
            pem.append(cert.decode("ascii"))
        else:
            pem.append(ssl.DER_cert_to_PEM_cert(cert))
    ctx = ssl.create_default_context(cadata="\n".join(pem))
    # Karyon's cluster certificates may omit the Authority Key Identifier.
    ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
    return ctx


def _open_pty_with_ssl_context(
    base: str, path: str, headers: dict[str, str], timeout: float, context: ssl.SSLContext
) -> PtySession:
    url = urlsplit(base + path)
    if url.scheme in ("http", "ws"):
        return dial_pty_websocket(base, path, headers, timeout)
    if url.scheme not in ("https", "wss"):
        raise ValueError(f"unsupported PTY URL scheme: {url.scheme}")
    host = url.hostname
    if not host:
        raise ValueError("missing PTY server hostname")
    # wrap_socket transfers the connected descriptor to the SSLSocket on success.
    with socket.create_connection((host, url.port or 443), timeout=timeout) as raw:
        sock = context.wrap_socket(raw, server_hostname=host)
    try:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        # Use the standard HTTP serializer to validate the request target and headers.
        request = HTTPConnection(host, url.port or 443)
        request.sock = sock
        request.request("GET", url.path + "?" + url.query, headers={
            **headers, "Host": url.netloc, "Upgrade": "websocket", "Connection": "Upgrade",
            "Sec-WebSocket-Key": key, "Sec-WebSocket-Version": "13",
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
        if status_line.split()[:2] != [b"HTTP/1.1", b"101"]:
            raise ConnectionError(f"WebSocket upgrade rejected ({status_line.decode('iso-8859-1')})")
        response_headers = parse_headers(io.BytesIO(header_bytes))
        expected = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
        ).decode()
        connections = ",".join(response_headers.get_all("Connection", [])).lower().split(",")
        if (
            response_headers.get_all("Sec-WebSocket-Accept") != [expected]
            or response_headers.get("Upgrade", "").strip().lower() != "websocket"
            or "upgrade" not in [token.strip() for token in connections]
            or "Sec-WebSocket-Extensions" in response_headers
            or "Sec-WebSocket-Protocol" in response_headers
        ):
            raise ConnectionError("invalid WebSocket upgrade headers")
        return PtySession(sock, bytes(remainder))
    except BaseException:
        sock.close()
        raise


@contextmanager
def _snapshot_destination(dst: BinaryIO | str | Path) -> Iterator[BinaryIO]:
    if not isinstance(dst, (str, Path)):
        yield dst
        return
    # Publish the file only after checksum verification, including on overwrite.
    target = Path(dst)
    output = tempfile.NamedTemporaryFile(dir=target.parent, delete=False)
    temporary = Path(output.name)
    try:
        with output:
            yield output
        temporary.replace(target)
    finally:
        temporary.unlink(missing_ok=True)


class _SnapshotVerifier:
    def __init__(self, response: httpx.Response) -> None:
        self.path = response.request.url.path
        expected = response.headers.get("X-Karyon-Sha256", "")
        if not re.fullmatch(r"[0-9a-fA-F]{64}", expected):
            raise SnapshotChecksumError(f"{self.path}: missing or invalid X-Karyon-Sha256")
        self.expected = expected.lower()
        self.digest = hashlib.sha256()
        self.size = 0

    def write(self, dst: BinaryIO, chunk: bytes) -> None:
        remaining = memoryview(chunk)
        while remaining:
            count = dst.write(remaining)
            if count is None or not 0 < count <= len(remaining):
                raise OSError("snapshot destination failed to write the received bytes")
            remaining = remaining[count:]
        self.digest.update(chunk)
        self.size += len(chunk)

    def finish(self) -> tuple[str, int]:
        actual = self.digest.hexdigest()
        if actual != self.expected:
            raise SnapshotChecksumError(f"{self.path}: expected SHA-256 {self.expected}, got {actual}")
        return actual, self.size


class SnapshotTooLargeError(ValueError):
    def __init__(self, limit: int, actual: int) -> None:
        super().__init__(f"snapshot upload exceeded {limit} byte limit (got {actual} bytes)")
        self.limit = limit
        self.actual = actual


def _normalize_seeds(
    base_url: str | Sequence[str],
    base_urls: Optional[Sequence[str]] = None,
) -> list[str]:
    raw: list[str] = []
    if base_urls:
        raw.extend(base_urls)
    elif isinstance(base_url, str):
        raw.append(base_url)
    else:
        raw.extend(base_url)
    cleaned = [u.strip().rstrip("/") for u in raw if u and u.strip()]
    if not cleaned:
        raise ValueError("KaryonClient requires at least one non-empty server base_url")
    return cleaned


def _default_headers(
    namespace: str,
    api_key: Optional[str],
    traceparent: Optional[str] = None,
) -> dict[str, str]:
    headers = {"X-Karyon-Namespace": namespace}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    if traceparent and traceparent.strip():
        headers["traceparent"] = traceparent.strip()
    return headers


def _is_idempotent_call(method: str, headers: Optional[dict[str, str]]) -> bool:
    if method.upper() in ("GET", "HEAD", "OPTIONS", "PUT"):
        return True
    if headers:
        for k, v in headers.items():
            if k.lower() == "idempotency-key" and str(v).strip():
                return True
    return False


class _Failover:
    """Per-request seed cursor. Only a completely failed sweep incurs a delay."""

    def __init__(self, client: KaryonClient | AsyncKaryonClient) -> None:
        self._size = len(client.base_urls)
        self.index = client._active_seed % self._size
        # Keep the normal timeout on the first attempt, including long-running operations.
        self.timeout = client.timeout
        self._deadline = time.monotonic() + min(client.timeout, client.failover_budget)
        self._seeds_left = self._size
        self._base_delay = 0.05
        self._retry_after = 0.0

    def _delay(self, response: Optional[httpx.Response]) -> float:
        if response is not None:
            seconds = response.headers.get("Retry-After", "").strip()
            if re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", seconds):
                self._retry_after = max(self._retry_after, min(float(seconds), 0.5))
        self._seeds_left -= 1
        if self._seeds_left:
            return 0.0

        delay = max(self._retry_after, self._base_delay * random.uniform(0.75, 1.25))
        self._seeds_left = self._size
        self._retry_after = 0.0
        self._base_delay = min(self._base_delay * 2, 0.8)
        return min(delay, self._deadline - time.monotonic())

    def _advance(self) -> bool:
        self.timeout = self._deadline - time.monotonic()
        if self.timeout <= 0:
            return False
        self.index = (self.index + 1) % self._size
        return True

    def retry(self, response: Optional[httpx.Response] = None) -> bool:
        delay = self._delay(response)
        if delay > 0:
            time.sleep(delay)
        return self._advance()

    async def aretry(self, response: Optional[httpx.Response] = None) -> bool:
        delay = self._delay(response)
        if delay > 0:
            await asyncio.sleep(delay)
        return self._advance()

    def retry_stream(self, response: httpx.Response) -> bool:
        if response.is_success:
            return False
        if response.status_code in _RETRYABLE_STATUSES:
            response.close()
            if self.retry(response):
                return True
        raise KaryonAPIError(response.status_code, f"{response.request.url.path}: {response.reason_phrase}")

    async def aretry_stream(self, response: httpx.Response) -> bool:
        if response.is_success:
            return False
        if response.status_code in _RETRYABLE_STATUSES:
            await response.aclose()
            if await self.aretry(response):
                return True
        raise KaryonAPIError(response.status_code, f"{response.request.url.path}: {response.reason_phrase}")


def _sign_webhook_payload(webhook_secret: str, raw_body: bytes) -> str:
    digest = hmac.new(webhook_secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _raise_for_api_error(resp: httpx.Response) -> None:
    if 200 <= resp.status_code < 300:
        return
    msg = resp.text
    try:
        parsed = resp.json()
        if isinstance(parsed, dict) and isinstance(parsed.get("error"), str):
            msg = parsed["error"]
    except Exception:
        pass
    raise KaryonAPIError(resp.status_code, msg)


def _iter_sse_frames_from_lines(lines: Iterator[str]) -> Iterator[SseFrame]:
    frame_id: Optional[str] = None
    event: Optional[str] = None
    data_lines: list[str] = []

    for raw_line in lines:
        line = raw_line.rstrip("\r")
        if line == "":
            if frame_id is not None or event is not None or data_lines:
                yield SseFrame(id=frame_id, event=event, data="\n".join(data_lines))
                frame_id, event, data_lines = None, None, []
            continue
        if line.startswith(":"):
            continue
        if line.startswith("id:"):
            frame_id = line[3:].strip()
        elif line.startswith("event:"):
            event = line[6:].strip()
        elif line.startswith("data:"):
            data_lines.append(line[5:].lstrip(" "))

    if frame_id is not None or event is not None or data_lines:
        yield SseFrame(id=frame_id, event=event, data="\n".join(data_lines))


async def _aiter_sse_frames_from_lines(lines: AsyncIterator[str]) -> AsyncIterator[SseFrame]:
    frame_id: Optional[str] = None
    event: Optional[str] = None
    data_lines: list[str] = []

    async for raw_line in lines:
        line = raw_line.rstrip("\r")
        if line == "":
            if frame_id is not None or event is not None or data_lines:
                yield SseFrame(id=frame_id, event=event, data="\n".join(data_lines))
                frame_id, event, data_lines = None, None, []
            continue
        if line.startswith(":"):
            continue
        if line.startswith("id:"):
            frame_id = line[3:].strip()
        elif line.startswith("event:"):
            event = line[6:].strip()
        elif line.startswith("data:"):
            data_lines.append(line[5:].lstrip(" "))

    if frame_id is not None or event is not None or data_lines:
        yield SseFrame(id=frame_id, event=event, data="\n".join(data_lines))


class _GitIgnoreRule:
    __slots__ = ("base_dir", "pattern", "negated", "dir_only", "anchored")

    def __init__(
        self, base_dir: str, pattern: str, negated: bool, dir_only: bool, anchored: bool
    ) -> None:
        self.base_dir = base_dir
        self.pattern = pattern
        self.negated = negated
        self.dir_only = dir_only
        self.anchored = anchored


def _parse_gitignore_rules(base_dir: str, content: str) -> list[_GitIgnoreRule]:
    rules: list[_GitIgnoreRule] = []
    for raw_line in content.splitlines():
        line = raw_line.rstrip("\r")
        while line.endswith(" ") and not line.endswith("\\ "):
            line = line[:-1]
        line = line.replace("\\ ", " ")
        if not line or line.startswith("#"):
            continue
        negated = False
        rest = line
        if line.startswith("!"):
            negated = True
            rest = line[1:]
        elif line.startswith("\\#") or line.startswith("\\!"):
            rest = line[1:]
        dir_only = rest.endswith("/")
        rest = rest.rstrip("/")
        has_leading_slash = rest.startswith("/")
        pat = rest.lstrip("/")
        if not pat or pat == ".git":
            continue
        anchored = has_leading_slash or ("/" in pat)
        rules.append(_GitIgnoreRule(base_dir, pat, negated, dir_only, anchored))
    return rules


def _glob_match_segment(pat: str, text: str) -> bool:
    m, n = len(pat), len(text)
    dp = [[False] * (n + 1) for _ in range(m + 1)]
    dp[m][n] = True
    for i in range(m - 1, -1, -1):
        if pat[i] == "*":
            dp[i][n] = dp[i + 1][n]
    for i in range(m - 1, -1, -1):
        ch = pat[i]
        for j in range(n - 1, -1, -1):
            if ch == "*":
                dp[i][j] = dp[i + 1][j] or dp[i][j + 1]
            elif ch == "?":
                dp[i][j] = dp[i + 1][j + 1]
            elif ch == "[":
                close_idx = pat.find("]", i + 1)
                if close_idx > i + 1:
                    cls = pat[i + 1 : close_idx]
                    neg = False
                    if cls and cls[0] in ("!", "^"):
                        neg = True
                        cls = cls[1:]
                    matched = False
                    k = 0
                    while k < len(cls):
                        if k + 2 < len(cls) and cls[k + 1] == "-":
                            if cls[k] <= text[j] <= cls[k + 2]:
                                matched = True
                            k += 3
                        else:
                            if text[j] == cls[k]:
                                matched = True
                            k += 1
                    if neg:
                        matched = not matched
                    dp[i][j] = matched and dp[close_idx + 1][j + 1]
                else:
                    dp[i][j] = ch == text[j] and dp[i + 1][j + 1]
            else:
                dp[i][j] = ch == text[j] and dp[i + 1][j + 1]
    return dp[0][0]


def _glob_match_path(pat: str, rel: str) -> bool:
    p_segs = pat.split("/")
    t_segs = rel.split("/")
    m, n = len(p_segs), len(t_segs)
    dp = [[False] * (n + 1) for _ in range(m + 1)]
    dp[m][n] = True
    for i in range(m - 1, -1, -1):
        if p_segs[i] == "**":
            dp[i][n] = dp[i + 1][n]
    for i in range(m - 1, -1, -1):
        for j in range(n - 1, -1, -1):
            if p_segs[i] == "**":
                dp[i][j] = dp[i + 1][j] or dp[i][j + 1]
            else:
                dp[i][j] = _glob_match_segment(p_segs[i], t_segs[j]) and dp[i + 1][j + 1]
    return dp[0][0]


def _rule_matches(rule: _GitIgnoreRule, rel_posix: str, is_dir: bool) -> bool:
    if rule.dir_only and not is_dir:
        return False
    if not rule.base_dir:
        sub_rel = rel_posix
    else:
        prefix = rule.base_dir + "/"
        if not rel_posix.startswith(prefix):
            return False
        sub_rel = rel_posix[len(prefix) :]
    if rule.anchored:
        return _glob_match_path(rule.pattern, sub_rel)
    if rule.pattern == "**":
        return True
    base = sub_rel.rsplit("/", 1)[-1]
    return _glob_match_segment(rule.pattern, base)


def _is_ignored_by_rules(rules: list[_GitIgnoreRule], rel_posix: str, is_dir: bool) -> bool:
    if rel_posix == ".git" or rel_posix.startswith(".git/"):
        return False
    ignored = False
    for rule in rules:
        if _rule_matches(rule, rel_posix, is_dir):
            ignored = not rule.negated
    return ignored


def pack_dir_preserving_git(root: str | Path, max_bytes: int = DEFAULT_SNAPSHOT_MAX_BYTES) -> bytes:
    """Packs `root` into a .tar.gz archive respecting root and nested `.gitignore` rules
    (wildcards `*`/`?`/`**`, anchored `/`, relative paths, trailing `/`, `!` negation) while
    strictly preserving `.git/` and never dereferencing symlinks (`K21`)."""
    root_path = Path(root)
    base_rules = _parse_gitignore_rules("", "target/\nnode_modules/\n__pycache__/\n.venv/\ndist/\n")

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=1) as tf:
        def _walk(cur_dir: Path, rel_dir_posix: str, inherited: list[_GitIgnoreRule]) -> None:
            rules = list(inherited)
            if rel_dir_posix != ".git" and not rel_dir_posix.startswith(".git/"):
                gi_path = cur_dir / ".gitignore"
                if not gi_path.is_symlink() and gi_path.is_file():
                    rules.extend(
                        _parse_gitignore_rules(
                            rel_dir_posix, gi_path.read_text(encoding="utf-8", errors="ignore")
                        )
                    )
            entries = sorted(os.scandir(cur_dir), key=lambda e: e.name)
            for entry in entries:
                if entry.is_symlink():
                    continue
                rel_posix = entry.name if not rel_dir_posix else f"{rel_dir_posix}/{entry.name}"
                is_dir = entry.is_dir(follow_symlinks=False)
                if _is_ignored_by_rules(rules, rel_posix, is_dir):
                    continue
                full = Path(entry.path)
                if is_dir:
                    _walk(full, rel_posix, rules)
                elif entry.is_file(follow_symlinks=False):
                    tf.add(full, arcname=rel_posix, recursive=False)

        _walk(root_path, "", base_rules)

    data = buf.getvalue()
    if len(data) > max_bytes:
        raise SnapshotTooLargeError(limit=max_bytes, actual=len(data))
    return data


class KaryonClient:
    """Official synchronous Python SDK client for the Karyon Control Plane API,
    supporting multi-Server seed failover, Last-Event-ID SSE auto-reconnect, Services, and PTY.
    `failover_budget` limits retry time in seconds, including the initial attempt."""

    def __init__(
        self,
        base_url: str | Sequence[str],
        namespace: str,
        api_key: Optional[str] = None,
        timeout: float = 60.0,
        transport: Optional[httpx.BaseTransport] = None,
        *,
        base_urls: Optional[Sequence[str]] = None,
        failover_budget: float = 5.0,
        traceparent: Optional[str] = None,
        ca_cert_pem: Optional[str | bytes] = None,
        ca_cert_path: Optional[str | Path] = None,
        trust_env: bool = False,
    ) -> None:
        self.base_urls: list[str] = _normalize_seeds(base_url, base_urls)
        self._active_seed: int = 0
        self.namespace = namespace
        self.api_key = api_key
        self.traceparent = traceparent
        self.timeout = timeout
        self.failover_budget = failover_budget
        self._ssl_context = _build_ssl_context(ca_cert_pem, ca_cert_path)
        self._client = httpx.Client(
            verify=self._ssl_context if self._ssl_context is not None else True,
            trust_env=trust_env,
            headers=_default_headers(namespace, api_key, traceparent),
            timeout=timeout,
            transport=transport,
        )

    @property
    def base_url(self) -> str:
        return self.active_base_url

    @property
    def active_base_url(self) -> str:
        return self.base_urls[self._active_seed % len(self.base_urls)]

    def _set_active_seed(self, idx: int) -> None:
        self._active_seed = idx % len(self.base_urls)

    def probe_healthy_seed(self) -> str:
        self._request_with_failover("GET", "/v1/health")
        return self.active_base_url

    def _request_with_failover(
        self,
        method: str,
        path: str,
        *,
        headers: Optional[dict[str, str]] = None,
        json_body: Any = None,
        content: Optional[bytes] = None,
        params: Optional[dict[str, Any]] = None,
        force_failover: Optional[bool] = None,
    ) -> httpx.Response:
        retryable = (
            force_failover
            if force_failover is not None
            else _is_idempotent_call(method, headers)
        )
        failover = _Failover(self)
        while True:
            base = self.base_urls[failover.index]
            try:
                resp = self._client.request(
                    method,
                    f"{base}{path}",
                    headers=headers,
                    json=json_body,
                    content=content,
                    params=params,
                    timeout=failover.timeout,
                )
            except httpx.TransportError:
                if not retryable or not failover.retry():
                    raise
                continue

            if retryable and resp.status_code in _RETRYABLE_STATUSES and failover.retry(resp):
                continue

            self._set_active_seed(failover.index)
            _raise_for_api_error(resp)
            return resp

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> KaryonClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def spawn_capsule(
        self, spec: CapsuleSpec, idempotency_key: Optional[str] = None
    ) -> AcquireResponse:
        headers = {"Idempotency-Key": idempotency_key} if idempotency_key else None
        resp = self._request_with_failover(
            "POST",
            "/v1/capsules",
            json_body=spec.model_dump(by_alias=True, exclude_none=True),
            headers=headers,
        )
        return AcquireResponse.model_validate(resp.json())

    def get_capsule(self, capsule_id: str) -> CapsuleRecord:
        resp = self._request_with_failover("GET", f"/v1/capsules/{quote(capsule_id, safe='')}")
        return CapsuleRecord.model_validate(resp.json())

    def get_openapi(self) -> dict[str, Any]:
        resp = self._request_with_failover("GET", "/v1/openapi.json")
        return resp.json()

    def get_node_recovery(self, node_id: str) -> NodeRecovery:
        resp = self._request_with_failover("GET", f"/v1/nodes/{quote(node_id, safe='')}/recovery")
        return NodeRecovery.model_validate(resp.json())

    def confirm_node_disk_loss(self, node_id: str, expected_epoch: int, reason: str) -> DiskLossReceipt:
        resp = self._request_with_failover(
            "POST", f"/v1/nodes/{quote(node_id, safe='')}/disk-loss",
            json_body={"expectedEpoch": expected_epoch, "reason": reason}, force_failover=True,
        )
        return DiskLossReceipt.model_validate(resp.json())

    def get_capsule_recovery(self, capsule_id: str) -> CapsuleRecovery:
        resp = self._request_with_failover(
            "GET", f"/v1/capsules/{quote(capsule_id, safe='')}/recovery",
        )
        return CapsuleRecovery.model_validate(resp.json())

    def snapshot_capsule(self, capsule_id: str) -> SnapshotUploadResponse:
        resp = self._request_with_failover(
            "POST", f"/v1/capsules/{quote(capsule_id, safe='')}/snapshots", force_failover=True,
        )
        return SnapshotUploadResponse.model_validate(resp.json())

    def retry_lost_job(self, job_id: str, replacement_parent_id: Optional[str] = None) -> JobRunRecord:
        body = {} if replacement_parent_id is None else {"parentCapsuleId": replacement_parent_id}
        resp = self._request_with_failover(
            "POST", f"/v1/jobs/{quote(job_id, safe='')}/retry", json_body=body, force_failover=True,
        )
        return JobRunRecord.model_validate(resp.json())

    def get_job(self, job_id: str) -> JobRunRecord:
        resp = self._request_with_failover("GET", f"/v1/jobs/{quote(job_id, safe='')}")
        return JobRunRecord.model_validate(resp.json())

    def exec_command(self, capsule_id: str, command: Sequence[str]) -> dict[str, Any]:
        resp = self._request_with_failover(
            "POST", f"/v1/capsules/{quote(capsule_id, safe='')}/exec",
            json_body={"command": list(command)},
        )
        return resp.json()

    def download_snapshot(
        self, snapshot_id: str, dst: BinaryIO | str | Path, *, chunk_size: int = 65536
    ) -> tuple[str, int]:
        return self._download(f"/v1/snapshots/{quote(snapshot_id, safe='')}", dst, chunk_size)

    def download_job_snapshot(
        self, job_id: str, dst: BinaryIO | str | Path, *, chunk_size: int = 65536
    ) -> tuple[str, int]:
        return self._download(f"/v1/jobs/{quote(job_id, safe='')}/archive/snapshot", dst, chunk_size)

    def _download(self, path: str, dst: BinaryIO | str | Path, chunk_size: int) -> tuple[str, int]:
        if chunk_size < 1:
            raise ValueError("chunk_size must be positive")
        failover = _Failover(self)
        while True:
            url = self.base_urls[failover.index] + path
            can_retry = True
            try:
                with self._client.stream(
                    "GET", url, headers={"Accept-Encoding": "identity"}, timeout=failover.timeout
                ) as resp:
                    if failover.retry_stream(resp):
                        continue
                    self._set_active_seed(failover.index)
                    verifier = _SnapshotVerifier(resp)
                    with _snapshot_destination(dst) as output:
                        for chunk in resp.iter_bytes(chunk_size):
                            # Retrying after a write would duplicate bytes in a caller-owned stream.
                            can_retry = False
                            verifier.write(output, chunk)
                        return verifier.finish()
            except httpx.TransportError:
                if not can_retry or not failover.retry():
                    raise

    def list_capsules(self) -> list[CapsuleRecord]:
        resp = self._request_with_failover("GET", "/v1/capsules")
        return [CapsuleRecord.model_validate(x) for x in resp.json()]

    def fork_capsule(
        self, parent_id: str, idempotency_key: str, params: ForkRequestParams
    ) -> ForkOutcome:
        resp = self._request_with_failover(
            "POST",
            f"/v1/capsules/{quote(parent_id, safe='')}/fork",
            json_body=params.model_dump(by_alias=True, exclude_none=True),
            headers={"Idempotency-Key": idempotency_key},
        )
        return ForkOutcome.model_validate(resp.json())

    def run_turn(self, capsule_id: str, prompt: str) -> dict[str, Any]:
        resp = self._request_with_failover(
            "POST",
            f"/v1/capsules/{quote(capsule_id, safe='')}/turns",
            json_body={"prompt": prompt},
        )
        return resp.json()

    def iter_capsule_events(self, capsule_id: str, after_seq: int = 0) -> Iterator[KaryonEvent]:
        path = f"/v1/capsules/{quote(capsule_id, safe='')}/events"
        failover = _Failover(self)
        while True:
            base = self.base_urls[failover.index]
            try:
                with self._client.stream(
                    "GET",
                    f"{base}{path}",
                    headers={"Accept": "text/event-stream", "Last-Event-ID": str(after_seq)},
                    timeout=failover.timeout,
                ) as resp:
                    if failover.retry_stream(resp):
                        continue
                    self._set_active_seed(failover.index)
                    for frame in _iter_sse_frames_from_lines(resp.iter_lines()):
                        if frame.data.strip():
                            event = KaryonEvent.model_validate(json.loads(frame.data))
                            after_seq = max(after_seq, event.seq)
                            yield event
                    return
            except httpx.TransportError:
                if not failover.retry():
                    raise

    def iter_capsule_events_ha(
        self,
        capsule_id: str,
        after_seq: int = 0,
        *,
        max_reconnects: Optional[int] = None,
        reconnect_delay: float = 0.05,
    ) -> Iterator[KaryonEvent]:
        """Streams live pushed events (`?follow=true`) with automatic multi-Server failover
        and lossless `Last-Event-ID` resume when the active Server crashes mid-stream.
        The default retry limit allows 16 sweeps. An explicit limit counts individual reconnects."""
        if max_reconnects is None:
            max_reconnects = 16 * len(self.base_urls)
        cursor = after_seq
        path = f"/v1/capsules/{quote(capsule_id, safe='')}/events?follow=true"
        consecutive_failures = 0
        failover = _Failover(self)

        while True:
            base = self.base_urls[failover.index]
            connected = False
            try:
                with self._client.stream(
                    "GET",
                    f"{base}{path}",
                    headers={"Accept": "text/event-stream", "Last-Event-ID": str(cursor)},
                    timeout=httpx.Timeout(failover.timeout, read=self.timeout),
                ) as resp:
                    if resp.status_code in _RETRYABLE_STATUSES:
                        consecutive_failures += 1
                        if consecutive_failures > max_reconnects:
                            raise KaryonAPIError(resp.status_code, f"HTTP {resp.status_code} from {base}")
                    if failover.retry_stream(resp):
                        continue
                    self._set_active_seed(failover.index)
                    connected = True
                    consecutive_failures = 0
                    for frame in _iter_sse_frames_from_lines(resp.iter_lines()):
                        if not frame.data.strip():
                            continue
                        ev = KaryonEvent.model_validate(json.loads(frame.data))
                        if ev.seq > cursor:
                            cursor = ev.seq
                        elif frame.id and frame.id.isdigit() and int(frame.id) > cursor:
                            cursor = int(frame.id)
                        yield ev
                # Clean EOF (server shutdown / upgrade)
                if len(self.base_urls) <= 1 or consecutive_failures >= max_reconnects:
                    return
                consecutive_failures += 1
            except httpx.TransportError:
                consecutive_failures += 1
                if consecutive_failures > max_reconnects:
                    raise
                if not connected:
                    if not failover.retry():
                        raise
                    continue
            # A dropped live stream starts a fresh election window at its saved cursor.
            self._set_active_seed(failover.index + 1)
            time.sleep(reconnect_delay)
            failover = _Failover(self)

    def open_pty(
        self,
        capsule_id: str,
        command: Optional[Sequence[str]] = None,
        cols: int = 80,
        rows: int = 24,
    ) -> PtySession:
        """Opens an interactive RFC 6455 WebSocket PTY session to `/v1/capsules/{id}/pty`
        with automatic failover across configured Server seeds."""
        q: dict[str, str] = {
            "cols": str(cols if cols > 0 else 80),
            "rows": str(rows if rows > 0 else 24),
        }
        if command:
            q["cmd"] = json.dumps(list(command))
        path = f"/v1/capsules/{quote(capsule_id, safe='')}/pty?{urlencode(q)}"
        headers = _default_headers(self.namespace, self.api_key, self.traceparent)
        if self._ssl_context is not None:
            start = self._active_seed
            for offset in range(len(self.base_urls)):
                idx = (start + offset) % len(self.base_urls)
                try:
                    session = _open_pty_with_ssl_context(
                        self.base_urls[idx], path, headers, self.timeout, self._ssl_context
                    )
                except (OSError, HTTPException, ValueError) as exc:
                    if offset + 1 == len(self.base_urls):
                        raise ConnectionError("open PTY failed across all server seeds") from exc
                    continue
                self._set_active_seed(idx)
                return session
        sess, idx = open_pty_with_failover(
            self.base_urls,
            self._active_seed,
            path,
            headers,
            timeout=self.timeout,
        )
        self._set_active_seed(idx)
        return sess

    def release_capsule(self, capsule_id: str) -> dict[str, Any]:
        resp = self._request_with_failover(
            "POST", f"/v1/capsules/{quote(capsule_id, safe='')}/release", force_failover=True
        )
        return resp.json()

    def upload_snapshot_dir(
        self, directory: str | Path, max_bytes: int = DEFAULT_SNAPSHOT_MAX_BYTES
    ) -> SnapshotUploadResponse:
        archive = pack_dir_preserving_git(directory, max_bytes=max_bytes)
        resp = self._request_with_failover(
            "POST",
            "/v1/snapshots/upload",
            content=archive,
            headers={"Content-Type": "application/gzip"},
            force_failover=True,
        )
        return SnapshotUploadResponse.model_validate(resp.json())

    def submit_job(self, req: SubmitJobRequest, idempotency_key: str) -> JobRunRecord:
        resp = self._request_with_failover(
            "POST",
            "/v1/jobs",
            json_body=req.model_dump(by_alias=True, exclude_none=True),
            headers={"Idempotency-Key": idempotency_key},
        )
        return JobRunRecord.model_validate(resp.json())

    def get_job_archive(self, job_id: str) -> JobArchiveResponse:
        resp = self._request_with_failover("GET", f"/v1/jobs/{quote(job_id, safe='')}/archive")
        return JobArchiveResponse.model_validate(resp.json())

    def list_approvals(self, job_id: Optional[str] = None) -> list[ParkedJobApproval]:
        params = {"jobId": job_id} if job_id else None
        resp = self._request_with_failover("GET", "/v1/approvals", params=params)
        return [ParkedJobApproval.model_validate(x) for x in resp.json()]

    def approve_scoped(
        self, approval_id: str, scope_override: Optional[dict[str, Any]] = None
    ) -> CapabilityGrant:
        resp = self._request_with_failover(
            "POST",
            f"/v1/approvals/{quote(approval_id, safe='')}/approve",
            json_body={"scopeOverride": scope_override},
        )
        return CapabilityGrant.model_validate(resp.json()["grant"])

    def get_budget_pool(self, pool_id: str) -> BudgetPoolState:
        resp = self._request_with_failover("GET", f"/v1/budget-pools/{quote(pool_id, safe='')}")
        return BudgetPoolState.model_validate(resp.json())

    def create_service(self, body: dict[str, Any]) -> dict[str, Any]:
        resp = self._request_with_failover("POST", "/v1/services", json_body=body)
        return resp.json()

    def list_services(self) -> list[dict[str, Any]]:
        resp = self._request_with_failover("GET", "/v1/services")
        return resp.json()

    def get_service(self, service_id: str) -> dict[str, Any]:
        resp = self._request_with_failover("GET", f"/v1/services/{quote(service_id, safe='')}")
        return resp.json()

    def delete_service(self, service_id: str) -> None:
        self._request_with_failover("DELETE", f"/v1/services/{quote(service_id, safe='')}")

    def ingest_service_webhook(
        self,
        service_id: str,
        webhook_secret: str,
        event_id: str,
        payload: Any,
    ) -> dict[str, Any]:
        raw = json.dumps({"eventId": event_id, "payload": payload}).encode("utf-8")
        resp = self._request_with_failover(
            "POST",
            f"/v1/services/{quote(service_id, safe='')}/events",
            content=raw,
            headers={
                "Content-Type": "application/json",
                "X-Karyon-Signature": _sign_webhook_payload(webhook_secret, raw),
            },
            force_failover=True,
        )
        return resp.json()


class AsyncKaryonClient:
    """Official asynchronous Python SDK client for the Karyon Control Plane API,
    supporting multi-Server seed failover, Last-Event-ID SSE auto-reconnect, and Services.
    `failover_budget` limits retry time in seconds, including the initial attempt."""

    def __init__(
        self,
        base_url: str | Sequence[str],
        namespace: str,
        api_key: Optional[str] = None,
        timeout: float = 60.0,
        transport: Optional[httpx.AsyncBaseTransport] = None,
        *,
        base_urls: Optional[Sequence[str]] = None,
        failover_budget: float = 5.0,
        traceparent: Optional[str] = None,
        ca_cert_pem: Optional[str | bytes] = None,
        ca_cert_path: Optional[str | Path] = None,
        trust_env: bool = False,
    ) -> None:
        self.base_urls: list[str] = _normalize_seeds(base_url, base_urls)
        self._active_seed: int = 0
        self.namespace = namespace
        self.api_key = api_key
        self.traceparent = traceparent
        self.timeout = timeout
        self.failover_budget = failover_budget
        self._ssl_context = _build_ssl_context(ca_cert_pem, ca_cert_path)
        self._client = httpx.AsyncClient(
            verify=self._ssl_context if self._ssl_context is not None else True,
            trust_env=trust_env,
            headers=_default_headers(namespace, api_key, traceparent),
            timeout=timeout,
            transport=transport,
        )

    @property
    def base_url(self) -> str:
        return self.active_base_url

    @property
    def active_base_url(self) -> str:
        return self.base_urls[self._active_seed % len(self.base_urls)]

    def _set_active_seed(self, idx: int) -> None:
        self._active_seed = idx % len(self.base_urls)

    async def probe_healthy_seed(self) -> str:
        await self._request_with_failover("GET", "/v1/health")
        return self.active_base_url

    async def _request_with_failover(
        self,
        method: str,
        path: str,
        *,
        headers: Optional[dict[str, str]] = None,
        json_body: Any = None,
        content: Optional[bytes] = None,
        params: Optional[dict[str, Any]] = None,
        force_failover: Optional[bool] = None,
    ) -> httpx.Response:
        retryable = (
            force_failover
            if force_failover is not None
            else _is_idempotent_call(method, headers)
        )
        failover = _Failover(self)
        while True:
            base = self.base_urls[failover.index]
            try:
                resp = await self._client.request(
                    method,
                    f"{base}{path}",
                    headers=headers,
                    json=json_body,
                    content=content,
                    params=params,
                    timeout=failover.timeout,
                )
            except httpx.TransportError:
                if not retryable or not await failover.aretry():
                    raise
                continue

            if retryable and resp.status_code in _RETRYABLE_STATUSES and await failover.aretry(resp):
                continue

            self._set_active_seed(failover.index)
            _raise_for_api_error(resp)
            return resp

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> AsyncKaryonClient:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()

    async def get_openapi(self) -> dict[str, Any]:
        resp = await self._request_with_failover("GET", "/v1/openapi.json")
        return resp.json()

    async def get_node_recovery(self, node_id: str) -> NodeRecovery:
        resp = await self._request_with_failover("GET", f"/v1/nodes/{quote(node_id, safe='')}/recovery")
        return NodeRecovery.model_validate(resp.json())

    async def confirm_node_disk_loss(self, node_id: str, expected_epoch: int, reason: str) -> DiskLossReceipt:
        resp = await self._request_with_failover(
            "POST", f"/v1/nodes/{quote(node_id, safe='')}/disk-loss",
            json_body={"expectedEpoch": expected_epoch, "reason": reason}, force_failover=True,
        )
        return DiskLossReceipt.model_validate(resp.json())

    async def get_capsule_recovery(self, capsule_id: str) -> CapsuleRecovery:
        resp = await self._request_with_failover(
            "GET", f"/v1/capsules/{quote(capsule_id, safe='')}/recovery",
        )
        return CapsuleRecovery.model_validate(resp.json())

    async def snapshot_capsule(self, capsule_id: str) -> SnapshotUploadResponse:
        resp = await self._request_with_failover(
            "POST", f"/v1/capsules/{quote(capsule_id, safe='')}/snapshots", force_failover=True,
        )
        return SnapshotUploadResponse.model_validate(resp.json())

    async def retry_lost_job(self, job_id: str, replacement_parent_id: Optional[str] = None) -> JobRunRecord:
        body = {} if replacement_parent_id is None else {"parentCapsuleId": replacement_parent_id}
        resp = await self._request_with_failover(
            "POST", f"/v1/jobs/{quote(job_id, safe='')}/retry", json_body=body, force_failover=True,
        )
        return JobRunRecord.model_validate(resp.json())

    async def get_job(self, job_id: str) -> JobRunRecord:
        resp = await self._request_with_failover("GET", f"/v1/jobs/{quote(job_id, safe='')}")
        return JobRunRecord.model_validate(resp.json())

    async def exec_command(self, capsule_id: str, command: Sequence[str]) -> dict[str, Any]:
        resp = await self._request_with_failover(
            "POST", f"/v1/capsules/{quote(capsule_id, safe='')}/exec",
            json_body={"command": list(command)},
        )
        return resp.json()

    async def download_snapshot(
        self, snapshot_id: str, dst: BinaryIO | str | Path, *, chunk_size: int = 65536
    ) -> tuple[str, int]:
        return await self._download(f"/v1/snapshots/{quote(snapshot_id, safe='')}", dst, chunk_size)

    async def download_job_snapshot(
        self, job_id: str, dst: BinaryIO | str | Path, *, chunk_size: int = 65536
    ) -> tuple[str, int]:
        return await self._download(f"/v1/jobs/{quote(job_id, safe='')}/archive/snapshot", dst, chunk_size)

    async def _download(self, path: str, dst: BinaryIO | str | Path, chunk_size: int) -> tuple[str, int]:
        if chunk_size < 1:
            raise ValueError("chunk_size must be positive")
        failover = _Failover(self)
        while True:
            url = self.base_urls[failover.index] + path
            can_retry = True
            try:
                async with self._client.stream(
                    "GET", url, headers={"Accept-Encoding": "identity"}, timeout=failover.timeout
                ) as resp:
                    if await failover.aretry_stream(resp):
                        continue
                    self._set_active_seed(failover.index)
                    verifier = _SnapshotVerifier(resp)
                    with _snapshot_destination(dst) as output:
                        async for chunk in resp.aiter_bytes(chunk_size):
                            # Retrying after a write would duplicate bytes in a caller-owned stream.
                            can_retry = False
                            verifier.write(output, chunk)
                        return verifier.finish()
            except httpx.TransportError:
                if not can_retry or not await failover.aretry():
                    raise

    async def list_capsules(self) -> list[CapsuleRecord]:
        resp = await self._request_with_failover("GET", "/v1/capsules")
        return [CapsuleRecord.model_validate(x) for x in resp.json()]

    async def spawn_capsule(
        self, spec: CapsuleSpec, idempotency_key: Optional[str] = None
    ) -> AcquireResponse:
        headers = {"Idempotency-Key": idempotency_key} if idempotency_key else None
        resp = await self._request_with_failover(
            "POST", "/v1/capsules", json_body=spec.model_dump(by_alias=True, exclude_none=True),
            headers=headers,
        )
        return AcquireResponse.model_validate(resp.json())

    async def get_capsule(self, capsule_id: str) -> CapsuleRecord:
        resp = await self._request_with_failover("GET", f"/v1/capsules/{quote(capsule_id, safe='')}")
        return CapsuleRecord.model_validate(resp.json())

    async def release_capsule(self, capsule_id: str) -> dict[str, Any]:
        resp = await self._request_with_failover(
            "POST", f"/v1/capsules/{quote(capsule_id, safe='')}/release", force_failover=True
        )
        return resp.json()

    async def run_turn(self, capsule_id: str, prompt: str) -> dict[str, Any]:
        resp = await self._request_with_failover(
            "POST", f"/v1/capsules/{quote(capsule_id, safe='')}/turns", json_body={"prompt": prompt}
        )
        return resp.json()

    async def get_job_archive(self, job_id: str) -> JobArchiveResponse:
        resp = await self._request_with_failover("GET", f"/v1/jobs/{quote(job_id, safe='')}/archive")
        return JobArchiveResponse.model_validate(resp.json())

    async def fork_capsule(
        self, parent_id: str, idempotency_key: str, params: ForkRequestParams
    ) -> ForkOutcome:
        resp = await self._request_with_failover(
            "POST",
            f"/v1/capsules/{quote(parent_id, safe='')}/fork",
            json_body=params.model_dump(by_alias=True, exclude_none=True),
            headers={"Idempotency-Key": idempotency_key},
        )
        return ForkOutcome.model_validate(resp.json())

    async def aiter_capsule_events(
        self, capsule_id: str, after_seq: int = 0
    ) -> AsyncIterator[KaryonEvent]:
        path = f"/v1/capsules/{quote(capsule_id, safe='')}/events"
        failover = _Failover(self)
        while True:
            base = self.base_urls[failover.index]
            try:
                async with self._client.stream(
                    "GET",
                    f"{base}{path}",
                    headers={"Accept": "text/event-stream", "Last-Event-ID": str(after_seq)},
                    timeout=failover.timeout,
                ) as resp:
                    if await failover.aretry_stream(resp):
                        continue
                    self._set_active_seed(failover.index)
                    async for frame in _aiter_sse_frames_from_lines(resp.aiter_lines()):
                        if frame.data.strip():
                            event = KaryonEvent.model_validate(json.loads(frame.data))
                            after_seq = max(after_seq, event.seq)
                            yield event
                    return
            except httpx.TransportError:
                if not await failover.aretry():
                    raise

    async def aiter_capsule_events_ha(
        self,
        capsule_id: str,
        after_seq: int = 0,
        *,
        max_reconnects: Optional[int] = None,
        reconnect_delay: float = 0.05,
    ) -> AsyncIterator[KaryonEvent]:
        if max_reconnects is None:
            max_reconnects = 16 * len(self.base_urls)
        cursor = after_seq
        path = f"/v1/capsules/{quote(capsule_id, safe='')}/events?follow=true"
        consecutive_failures = 0
        failover = _Failover(self)

        while True:
            base = self.base_urls[failover.index]
            connected = False
            try:
                async with self._client.stream(
                    "GET",
                    f"{base}{path}",
                    headers={"Accept": "text/event-stream", "Last-Event-ID": str(cursor)},
                    timeout=httpx.Timeout(failover.timeout, read=self.timeout),
                ) as resp:
                    if resp.status_code in _RETRYABLE_STATUSES:
                        consecutive_failures += 1
                        if consecutive_failures > max_reconnects:
                            raise KaryonAPIError(resp.status_code, f"HTTP {resp.status_code} from {base}")
                    if await failover.aretry_stream(resp):
                        continue
                    self._set_active_seed(failover.index)
                    connected = True
                    consecutive_failures = 0
                    async for frame in _aiter_sse_frames_from_lines(resp.aiter_lines()):
                        if not frame.data.strip():
                            continue
                        ev = KaryonEvent.model_validate(json.loads(frame.data))
                        if ev.seq > cursor:
                            cursor = ev.seq
                        elif frame.id and frame.id.isdigit() and int(frame.id) > cursor:
                            cursor = int(frame.id)
                        yield ev
                if len(self.base_urls) <= 1 or consecutive_failures >= max_reconnects:
                    return
                consecutive_failures += 1
            except httpx.TransportError:
                consecutive_failures += 1
                if consecutive_failures > max_reconnects:
                    raise
                if not connected:
                    if not await failover.aretry():
                        raise
                    continue
            self._set_active_seed(failover.index + 1)
            await asyncio.sleep(reconnect_delay)
            failover = _Failover(self)

    async def upload_snapshot_dir(
        self, directory: str | Path, max_bytes: int = DEFAULT_SNAPSHOT_MAX_BYTES
    ) -> SnapshotUploadResponse:
        archive = pack_dir_preserving_git(directory, max_bytes=max_bytes)
        resp = await self._request_with_failover(
            "POST",
            "/v1/snapshots/upload",
            content=archive,
            headers={"Content-Type": "application/gzip"},
            force_failover=True,
        )
        return SnapshotUploadResponse.model_validate(resp.json())

    async def submit_job(self, req: SubmitJobRequest, idempotency_key: str) -> JobRunRecord:
        resp = await self._request_with_failover(
            "POST",
            "/v1/jobs",
            json_body=req.model_dump(by_alias=True, exclude_none=True),
            headers={"Idempotency-Key": idempotency_key},
        )
        return JobRunRecord.model_validate(resp.json())

    async def create_service(self, body: dict[str, Any]) -> dict[str, Any]:
        resp = await self._request_with_failover("POST", "/v1/services", json_body=body)
        return resp.json()

    async def list_services(self) -> list[dict[str, Any]]:
        resp = await self._request_with_failover("GET", "/v1/services")
        return resp.json()

    async def get_service(self, service_id: str) -> dict[str, Any]:
        resp = await self._request_with_failover("GET", f"/v1/services/{quote(service_id, safe='')}")
        return resp.json()

    async def delete_service(self, service_id: str) -> None:
        await self._request_with_failover("DELETE", f"/v1/services/{quote(service_id, safe='')}")

    async def ingest_service_webhook(
        self,
        service_id: str,
        webhook_secret: str,
        event_id: str,
        payload: Any,
    ) -> dict[str, Any]:
        raw = json.dumps({"eventId": event_id, "payload": payload}).encode("utf-8")
        resp = await self._request_with_failover(
            "POST",
            f"/v1/services/{quote(service_id, safe='')}/events",
            content=raw,
            headers={
                "Content-Type": "application/json",
                "X-Karyon-Signature": _sign_webhook_payload(webhook_secret, raw),
            },
            force_failover=True,
        )
        return resp.json()
