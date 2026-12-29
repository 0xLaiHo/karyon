from __future__ import annotations

import asyncio
import hashlib
import hmac
import io
import json
import os
import random
import re
import ssl
import tarfile
import tempfile
import time
from collections.abc import AsyncIterator, Iterator, Sequence
from contextlib import contextmanager
from http.client import HTTPException
from pathlib import Path
from typing import Any, BinaryIO, Generic, Optional, TypeVar
from urllib.parse import quote, urlencode

import httpx
from pydantic import Field, ValidationError
from pydantic.alias_generators import to_camel

from .models import (
    AcquireResponse,
    ApprovalEvent,
    ApprovalRequest,
    AuditListResponse,
    BudgetPoolSpec,
    BudgetPoolState,
    CamelModel,
    CapabilityGrant,
    CapsuleRecord,
    CapsuleSpec,
    ForkManyOutcome,
    ForkManyRequestParams,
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
from .pty import (
    PortForwardSession,
    PtySession,
    WebSocketUpgradeError,
    dial_pty_websocket,
    open_pty_with_failover,
)

DEFAULT_SNAPSHOT_MAX_BYTES = 512 * 1024 * 1024
_RETRYABLE_STATUSES = frozenset({502, 503, 504})
_APPROVAL_EVENTS_PATH = "/v1/approvals/events?follow=true"
_EventT = TypeVar("_EventT", KaryonEvent, ApprovalEvent)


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

    def _delay(self, retry_after: str) -> float:
        seconds = retry_after.strip()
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

    def retry(self, retry_after: str = "") -> bool:
        delay = self._delay(retry_after)
        if delay > 0:
            time.sleep(delay)
        return self._advance()

    async def aretry(self, retry_after: str = "") -> bool:
        delay = self._delay(retry_after)
        if delay > 0:
            await asyncio.sleep(delay)
        return self._advance()

    def retry_stream(self, response: httpx.Response) -> bool:
        if response.is_success:
            return False
        if response.status_code in _RETRYABLE_STATUSES:
            response.close()
            if self.retry(response.headers.get("Retry-After", "")):
                return True
        raise KaryonAPIError(response.status_code, f"{response.request.url.path}: {response.reason_phrase}")

    async def aretry_stream(self, response: httpx.Response) -> bool:
        if response.is_success:
            return False
        if response.status_code in _RETRYABLE_STATUSES:
            await response.aclose()
            if await self.aretry(response.headers.get("Retry-After", "")):
                return True
        raise KaryonAPIError(response.status_code, f"{response.request.url.path}: {response.reason_phrase}")


def _open_port_forward(
    client: KaryonClient | AsyncKaryonClient, capsule_id: str, remote_port: int
) -> PortForwardSession:
    if type(remote_port) is not int or not 1 <= remote_port <= 65535:
        raise ValueError("remote_port must be an integer between 1 and 65535")
    path = f"/v1/capsules/{quote(capsule_id, safe='')}/port-forward?port={remote_port}"
    headers = _default_headers(client.namespace, client.api_key, client.traceparent)
    failover = _Failover(client)
    while True:
        base = client.base_urls[failover.index]
        try:
            session = dial_pty_websocket(
                base, path, headers, failover.timeout,
                ssl_context=client._ssl_context, session_timeout=client.timeout,
            )
        except WebSocketUpgradeError as exc:
            if exc.status_code in _RETRYABLE_STATUSES and failover.retry(exc.retry_after):
                continue
            raise KaryonAPIError(exc.status_code, str(exc)) from exc
        except (OSError, HTTPException, ValueError) as exc:
            if failover.retry():
                continue
            raise ConnectionError("open port forward failed across all server seeds") from exc
        client._set_active_seed(failover.index)
        return PortForwardSession(session)


def _job_body(req: SubmitJobRequest) -> dict[str, Any]:
    # Mutable defaults may have been filled in place without setting the field.
    body = req.model_dump(by_alias=True, exclude_none=True)
    for name in ("baseline_files", "candidate_turns"):
        if name not in req.model_fields_set and not getattr(req, name):
            body.pop(to_camel(name))
    # Preserve explicit nulls in the submission, but omit absent turn overrides.
    for name in ("name", "parent_capsule_id", "baseline_workspace_dir", "template"):
        if name in req.model_fields_set:
            body.setdefault(to_camel(name), None)
    return body


def _approval_body(
    scope_override: Optional[dict[str, Any]], expires_at_ms: Optional[int]
) -> dict[str, Any]:
    body: dict[str, Any] = {"scopeOverride": scope_override}
    if expires_at_ms is not None:
        body["expiresAtMs"] = expires_at_ms
    return body


def _audit_params(
    after_seq: Optional[int], limit: Optional[int], verify: Optional[bool]
) -> dict[str, Any]:
    params = {"after_seq": after_seq, "limit": limit, "verify": verify}
    return {key: value for key, value in params.items() if value is not None}


def _unknown_pool_outcome(spec: BudgetPoolSpec) -> KaryonAPIError:
    return KaryonAPIError(503, f"Budget pool write outcome unknown for {spec.pool_id!r}")


def _verify_pool(namespace: str, spec: BudgetPoolSpec, pool: BudgetPoolState) -> BudgetPoolState:
    if pool.pool_id != spec.pool_id or pool.namespace != namespace:
        raise _unknown_pool_outcome(spec)
    if (pool.max_cost_micro_usd, pool.pricing_version) != (spec.max_cost_micro_usd, spec.pricing_version):
        raise KaryonAPIError(409, "poolId already bound to different creation parameters")
    return pool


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


class _LiveEventCursor(Generic[_EventT]):
    """Shared resume and reconnect policy for sync and async live streams."""

    def __init__(
        self, event_type: type[_EventT], after_seq: int, max_reconnects: Optional[int], seeds: int
    ) -> None:
        self.event_type: type[_EventT] = event_type
        self.seq = after_seq
        self._limit = 16 * seeds if max_reconnects is None else max_reconnects
        self._reset_on_progress = max_reconnects is None
        self._remaining = self._limit

    def connected(self) -> None:
        # Capsule streams have always counted consecutive connection failures.
        if self.event_type is KaryonEvent:
            self._remaining = self._limit

    def take_retry(self) -> bool:
        if self._remaining <= 0:
            return False
        self._remaining -= 1
        return True

    def parse(self, frame: SseFrame) -> Optional[_EventT]:
        if self.event_type is ApprovalEvent and frame.event == "evictionGap":
            # Approval transitions are durable. Resume without advancing past the gap.
            raise httpx.ReadError("approval stream evicted events")
        if not frame.data.strip():
            return None
        event = self.event_type.model_validate(json.loads(frame.data))
        if event.seq > self.seq:
            self.seq = event.seq
        elif self.event_type is ApprovalEvent:
            return None  # A seed replayed an already delivered approval.
        elif frame.id and frame.id.isdigit():
            self.seq = max(self.seq, int(frame.id))
        if self._reset_on_progress:
            self._remaining = self._limit
        return event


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

            if retryable and resp.status_code in _RETRYABLE_STATUSES:
                if failover.retry(resp.headers.get("Retry-After", "")):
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

    def fork_many_capsule(
        self, parent_id: str, idempotency_key: str, params: ForkManyRequestParams
    ) -> ForkManyOutcome:
        resp = self._request_with_failover(
            "POST",
            f"/v1/capsules/{quote(parent_id, safe='')}/fork-many",
            json_body=params.model_dump(by_alias=True, exclude_none=True),
            headers={"Idempotency-Key": idempotency_key},
        )
        return ForkManyOutcome.model_validate(resp.json())

    def issue_grant(self, capsule_id: str, grant: CapabilityGrant | dict[str, Any]) -> None:
        self._request_with_failover(
            "POST",
            f"/v1/capsules/{quote(capsule_id, safe='')}/grants",
            json_body=CapabilityGrant.model_validate(grant).model_dump(by_alias=True),
        )

    def revoke_grant(self, capsule_id: str, grant_id: str) -> None:
        self._request_with_failover(
            "POST",
            f"/v1/capsules/{quote(capsule_id, safe='')}/grants/{quote(grant_id, safe='')}/revoke",
        )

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

    def iter_approval_events(self, after_seq: int = 0) -> Iterator[ApprovalEvent]:
        """Follow approval transitions after the given sequence until the stream ends."""
        return self._iter_live_events(
            _APPROVAL_EVENTS_PATH, ApprovalEvent, after_seq, reconnect_on_eof=False
        )

    def iter_approval_events_ha(
        self,
        after_seq: int = 0,
        *,
        max_reconnects: Optional[int] = None,
        reconnect_delay: float = 0.05,
    ) -> Iterator[ApprovalEvent]:
        """Resume durable approval transitions across seeds from the last delivered sequence."""
        return self._iter_live_events(
            _APPROVAL_EVENTS_PATH, ApprovalEvent, after_seq,
            max_reconnects=max_reconnects, reconnect_delay=reconnect_delay,
        )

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
        path = f"/v1/capsules/{quote(capsule_id, safe='')}/events?follow=true"
        return self._iter_live_events(
            path, KaryonEvent, after_seq,
            max_reconnects=max_reconnects, reconnect_delay=reconnect_delay,
        )

    def _iter_live_events(
        self,
        path: str,
        event_type: type[_EventT],
        after_seq: int,
        *,
        max_reconnects: Optional[int] = None,
        reconnect_delay: float = 0.05,
        reconnect_on_eof: bool = True,
    ) -> Iterator[_EventT]:
        cursor = _LiveEventCursor(event_type, after_seq, max_reconnects, len(self.base_urls))
        failover = _Failover(self)

        while True:
            base = self.base_urls[failover.index]
            connected = False
            try:
                with self._client.stream(
                    "GET",
                    f"{base}{path}",
                    headers={"Accept": "text/event-stream", "Last-Event-ID": str(cursor.seq)},
                    timeout=httpx.Timeout(failover.timeout, read=self.timeout),
                ) as resp:
                    if resp.status_code in _RETRYABLE_STATUSES and not cursor.take_retry():
                        raise KaryonAPIError(resp.status_code, f"HTTP {resp.status_code} from {base}")
                    if failover.retry_stream(resp):
                        continue
                    self._set_active_seed(failover.index)
                    connected = True
                    cursor.connected()
                    for frame in _iter_sse_frames_from_lines(resp.iter_lines()):
                        event = cursor.parse(frame)
                        if event is not None:
                            yield event
                if not reconnect_on_eof or len(self.base_urls) == 1 or not cursor.take_retry():
                    return
            except httpx.TransportError:
                if not cursor.take_retry():
                    raise
                if not connected:
                    if not failover.retry():
                        raise
                    continue
            # A dropped live stream starts a fresh election window at its saved cursor.
            self._set_active_seed(failover.index + 1)
            time.sleep(reconnect_delay)
            failover = _Failover(self)

    def open_port_forward(self, capsule_id: str, remote_port: int) -> PortForwardSession:
        """Open a binary TCP tunnel, failing over only during the WebSocket handshake."""
        return _open_port_forward(self, capsule_id, remote_port)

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
        sess, idx = open_pty_with_failover(
            self.base_urls,
            self._active_seed,
            path,
            headers,
            timeout=self.timeout,
            ssl_context=self._ssl_context,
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
            json_body=_job_body(req),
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
        return self.approve_approval(approval_id, scope_override)

    def approve_approval(
        self,
        approval_id: str,
        scope_override: Optional[dict[str, Any]] = None,
        expires_at_ms: Optional[int] = None,
    ) -> CapabilityGrant:
        resp = self._request_with_failover(
            "POST",
            f"/v1/approvals/{quote(approval_id, safe='')}/approve",
            json_body=_approval_body(scope_override, expires_at_ms),
        )
        return CapabilityGrant.model_validate(resp.json()["grant"])

    def deny_approval(self, approval_id: str) -> ApprovalRequest:
        resp = self._request_with_failover(
            "POST", f"/v1/approvals/{quote(approval_id, safe='')}/deny"
        )
        return ApprovalRequest.model_validate(resp.json())

    def create_budget_pool(self, spec: BudgetPoolSpec | dict[str, Any]) -> BudgetPoolState:
        """Submit once. If the acknowledgement is lost, reconcile by reading the pool."""
        spec = BudgetPoolSpec.model_validate(spec)
        try:
            resp = self._request_with_failover(
                "POST", "/v1/budget-pools", json_body=spec.model_dump(by_alias=True)
            )
            pool = BudgetPoolState.model_validate_json(resp.content)
        except (httpx.TransportError, httpx.DecodingError, KaryonAPIError, ValidationError) as exc:
            if isinstance(exc, KaryonAPIError) and not 500 <= exc.status_code < 600:
                raise
            try:
                pool = self.get_budget_pool(spec.pool_id)
            except (httpx.TransportError, httpx.DecodingError, KaryonAPIError, ValueError) as read_error:
                raise _unknown_pool_outcome(spec) from read_error
        return _verify_pool(self.namespace, spec, pool)

    def get_budget_pool(self, pool_id: str) -> BudgetPoolState:
        resp = self._request_with_failover("GET", f"/v1/budget-pools/{quote(pool_id, safe='')}")
        return BudgetPoolState.model_validate(resp.json())

    def list_audit_events(
        self,
        after_seq: Optional[int] = None,
        limit: Optional[int] = None,
        verify: Optional[bool] = None,
    ) -> AuditListResponse:
        resp = self._request_with_failover(
            "GET", "/v1/audit", params=_audit_params(after_seq, limit, verify)
        )
        return AuditListResponse.model_validate(resp.json())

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

            if retryable and resp.status_code in _RETRYABLE_STATUSES:
                if await failover.aretry(resp.headers.get("Retry-After", "")):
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

    async def fork_many_capsule(
        self, parent_id: str, idempotency_key: str, params: ForkManyRequestParams
    ) -> ForkManyOutcome:
        resp = await self._request_with_failover(
            "POST",
            f"/v1/capsules/{quote(parent_id, safe='')}/fork-many",
            json_body=params.model_dump(by_alias=True, exclude_none=True),
            headers={"Idempotency-Key": idempotency_key},
        )
        return ForkManyOutcome.model_validate(resp.json())

    async def issue_grant(self, capsule_id: str, grant: CapabilityGrant | dict[str, Any]) -> None:
        await self._request_with_failover(
            "POST",
            f"/v1/capsules/{quote(capsule_id, safe='')}/grants",
            json_body=CapabilityGrant.model_validate(grant).model_dump(by_alias=True),
        )

    async def revoke_grant(self, capsule_id: str, grant_id: str) -> None:
        await self._request_with_failover(
            "POST",
            f"/v1/capsules/{quote(capsule_id, safe='')}/grants/{quote(grant_id, safe='')}/revoke",
        )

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

    def aiter_approval_events(self, after_seq: int = 0) -> AsyncIterator[ApprovalEvent]:
        """Follow approval transitions after the given sequence until the stream ends."""
        return self._aiter_live_events(
            _APPROVAL_EVENTS_PATH, ApprovalEvent, after_seq, reconnect_on_eof=False
        )

    def aiter_approval_events_ha(
        self,
        after_seq: int = 0,
        *,
        max_reconnects: Optional[int] = None,
        reconnect_delay: float = 0.05,
    ) -> AsyncIterator[ApprovalEvent]:
        """Resume durable approval transitions across seeds from the last delivered sequence."""
        return self._aiter_live_events(
            _APPROVAL_EVENTS_PATH, ApprovalEvent, after_seq,
            max_reconnects=max_reconnects, reconnect_delay=reconnect_delay,
        )

    def aiter_capsule_events_ha(
        self,
        capsule_id: str,
        after_seq: int = 0,
        *,
        max_reconnects: Optional[int] = None,
        reconnect_delay: float = 0.05,
    ) -> AsyncIterator[KaryonEvent]:
        path = f"/v1/capsules/{quote(capsule_id, safe='')}/events?follow=true"
        return self._aiter_live_events(
            path, KaryonEvent, after_seq,
            max_reconnects=max_reconnects, reconnect_delay=reconnect_delay,
        )

    async def _aiter_live_events(
        self,
        path: str,
        event_type: type[_EventT],
        after_seq: int,
        *,
        max_reconnects: Optional[int] = None,
        reconnect_delay: float = 0.05,
        reconnect_on_eof: bool = True,
    ) -> AsyncIterator[_EventT]:
        cursor = _LiveEventCursor(event_type, after_seq, max_reconnects, len(self.base_urls))
        failover = _Failover(self)

        while True:
            base = self.base_urls[failover.index]
            connected = False
            try:
                async with self._client.stream(
                    "GET",
                    f"{base}{path}",
                    headers={"Accept": "text/event-stream", "Last-Event-ID": str(cursor.seq)},
                    timeout=httpx.Timeout(failover.timeout, read=self.timeout),
                ) as resp:
                    if resp.status_code in _RETRYABLE_STATUSES and not cursor.take_retry():
                        raise KaryonAPIError(resp.status_code, f"HTTP {resp.status_code} from {base}")
                    if await failover.aretry_stream(resp):
                        continue
                    self._set_active_seed(failover.index)
                    connected = True
                    cursor.connected()
                    async for frame in _aiter_sse_frames_from_lines(resp.aiter_lines()):
                        event = cursor.parse(frame)
                        if event is not None:
                            yield event
                if not reconnect_on_eof or len(self.base_urls) == 1 or not cursor.take_retry():
                    return
            except httpx.TransportError:
                if not cursor.take_retry():
                    raise
                if not connected:
                    if not await failover.aretry():
                        raise
                    continue
            self._set_active_seed(failover.index + 1)
            await asyncio.sleep(reconnect_delay)
            failover = _Failover(self)

    async def open_port_forward(self, capsule_id: str, remote_port: int) -> PortForwardSession:
        """Open a binary TCP tunnel. Use aread/awrite on the session for asyncio I/O."""
        return await asyncio.to_thread(_open_port_forward, self, capsule_id, remote_port)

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
            json_body=_job_body(req),
            headers={"Idempotency-Key": idempotency_key},
        )
        return JobRunRecord.model_validate(resp.json())

    async def list_approvals(self, job_id: Optional[str] = None) -> list[ParkedJobApproval]:
        params = {"jobId": job_id} if job_id else None
        resp = await self._request_with_failover("GET", "/v1/approvals", params=params)
        return [ParkedJobApproval.model_validate(x) for x in resp.json()]

    async def approve_scoped(
        self, approval_id: str, scope_override: Optional[dict[str, Any]] = None
    ) -> CapabilityGrant:
        return await self.approve_approval(approval_id, scope_override)

    async def approve_approval(
        self,
        approval_id: str,
        scope_override: Optional[dict[str, Any]] = None,
        expires_at_ms: Optional[int] = None,
    ) -> CapabilityGrant:
        resp = await self._request_with_failover(
            "POST",
            f"/v1/approvals/{quote(approval_id, safe='')}/approve",
            json_body=_approval_body(scope_override, expires_at_ms),
        )
        return CapabilityGrant.model_validate(resp.json()["grant"])

    async def deny_approval(self, approval_id: str) -> ApprovalRequest:
        resp = await self._request_with_failover(
            "POST", f"/v1/approvals/{quote(approval_id, safe='')}/deny"
        )
        return ApprovalRequest.model_validate(resp.json())

    async def create_budget_pool(self, spec: BudgetPoolSpec | dict[str, Any]) -> BudgetPoolState:
        """Submit once. If the acknowledgement is lost, reconcile by reading the pool."""
        spec = BudgetPoolSpec.model_validate(spec)
        try:
            resp = await self._request_with_failover(
                "POST", "/v1/budget-pools", json_body=spec.model_dump(by_alias=True)
            )
            pool = BudgetPoolState.model_validate_json(resp.content)
        except (httpx.TransportError, httpx.DecodingError, KaryonAPIError, ValidationError) as exc:
            if isinstance(exc, KaryonAPIError) and not 500 <= exc.status_code < 600:
                raise
            try:
                pool = await self.get_budget_pool(spec.pool_id)
            except (httpx.TransportError, httpx.DecodingError, KaryonAPIError, ValueError) as read_error:
                raise _unknown_pool_outcome(spec) from read_error
        return _verify_pool(self.namespace, spec, pool)

    async def get_budget_pool(self, pool_id: str) -> BudgetPoolState:
        resp = await self._request_with_failover("GET", f"/v1/budget-pools/{quote(pool_id, safe='')}")
        return BudgetPoolState.model_validate(resp.json())

    async def list_audit_events(
        self,
        after_seq: Optional[int] = None,
        limit: Optional[int] = None,
        verify: Optional[bool] = None,
    ) -> AuditListResponse:
        resp = await self._request_with_failover(
            "GET", "/v1/audit", params=_audit_params(after_seq, limit, verify)
        )
        return AuditListResponse.model_validate(resp.json())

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
