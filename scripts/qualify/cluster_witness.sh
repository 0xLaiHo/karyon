#!/usr/bin/env bash
set -euo pipefail
exec python3 - "$@" <<'PY'
import argparse
import asyncio
import json
import math
import ssl
import sys
import time
import uuid
from contextlib import nullcontext
from datetime import datetime, timezone
from http.client import HTTPException
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import (
    HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener,
)


def http_url(value):
    url = urlsplit(value)
    if url.scheme not in ("http", "https") or not url.hostname:
        raise argparse.ArgumentTypeError("expected an HTTP or HTTPS URL")
    return value


def node_server_map(value):
    routes = {}
    for pair in value.split(","):
        node, sep, url = pair.partition("=")
        if not sep or not node or node in routes:
            raise argparse.ArgumentTypeError("expected unique node=url entries")
        routes[node] = http_url(url).rstrip("/")
    return routes


def arguments():
    parser = argparse.ArgumentParser(prog="cluster_witness.sh")
    sub = parser.add_subparsers(dest="op", required=True)
    probe = sub.add_parser("probe")
    probe.add_argument("--server-url", type=http_url, action="append", default=[])
    probe.add_argument("--node-url", type=http_url, action="append", default=[])
    probe.add_argument("--allow-not-ready", action="store_true")
    lifecycle = sub.add_parser("record-lifecycle")
    lifecycle.add_argument("--budget-pool")
    lifecycle.add_argument("--image", default="alpine:3.20")
    lifecycle.add_argument("--node-server-map", type=node_server_map, default={})
    lifecycle.add_argument("--keep-capsule", action="store_true")
    execute = sub.add_parser("exec")
    release = sub.add_parser("release")
    for p in (execute, release):
        p.add_argument("--capsule-id", required=True)
    for p in (lifecycle, execute):
        p.add_argument("--cmd", action="append", help="one command argument (repeatable)")
    for p in (lifecycle, execute, release):
        p.add_argument("--server-url", type=http_url, required=True)
        p.add_argument("--api-key")
        p.add_argument("--namespace", default="default")
    bench = sub.add_parser("bench-readyz")
    bench.add_argument("--url", type=http_url, required=True)
    bench.add_argument("--concurrency", type=int, default=100)
    bench.add_argument("--requests", type=int, default=100)
    bench.add_argument("--max-p95-ms", type=float, default=20.0)
    bench.add_argument("--cold", action="store_true", help="include a fresh connection per probe")
    for p in (probe, lifecycle, execute, release, bench):
        p.add_argument("--out", required=p is not bench)
        p.add_argument("--ca-cert", type=Path)

    # Preserve dash-prefixed argv elements such as "--cmd -c".
    argv = iter(sys.argv[1:])
    normalized = []
    for arg in argv:
        if arg == "--cmd":
            value = next(argv, None)
            if value is None:
                parser.error("--cmd requires an argument")
            arg = "--cmd=" + value
        normalized.append(arg)
    a = parser.parse_args(normalized)
    if a.op == "probe" and not (a.server_url or a.node_url):
        parser.error("probe requires at least one --server-url or --node-url")
    if a.op == "bench-readyz" and (
        min(a.concurrency, a.requests) < 1 or not math.isfinite(a.max_p95_ms) or a.max_p95_ms < 0
    ):
        parser.error("invalid concurrency, request count or p95 limit")
    return a


class NoRedirects(HTTPRedirectHandler):
    # The witness records the status of the addressed server itself.
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def ssl_context(ca_cert):
    ca = ca_cert.read_bytes() if ca_cert else None
    if ca is not None and b"-----BEGIN CERTIFICATE-----" in ca:
        ca = ca.decode("ascii")
    return ssl.create_default_context(cadata=ca)


class Client:
    def __init__(self, args):
        context = ssl_context(args.ca_cert)
        self.opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context), NoRedirects())
        self.headers = {"Accept": "application/json"}
        if getattr(args, "namespace", None):
            self.headers["X-Karyon-Namespace"] = args.namespace
        if getattr(args, "api_key", None):
            self.headers["Authorization"] = "Bearer " + args.api_key

    def request(self, url, method="GET", payload=None, headers=None):
        data = None if payload is None else json.dumps(payload).encode()
        req = Request(url, method=method, data=data, headers=self.headers)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        for key, value in (headers or {}).items():
            req.add_header(key, value)
        start = time.perf_counter()
        try:
            try:
                response = self.opener.open(req, timeout=30)
            except HTTPError as error:
                response = error
            with response:
                status = response.status
                raw = response.read()
        except (OSError, HTTPException, ValueError) as error:
            status, raw = 0, str(error).encode()
        ms = (time.perf_counter() - start) * 1000
        try:
            body = json.loads(raw)
        except (ValueError, UnicodeError):
            body = raw.decode(errors="replace")
        return status, ms, body


def record(out, op, **fields):
    row = dict(ts=datetime.now(timezone.utc).isoformat(), op=op, **fields)
    if out is not None:
        print(json.dumps(row), file=out, flush=True)
    return row


def probe_all(a, client, out):
    failures = 0
    checks = 0
    for kind, urls in (("server", a.server_url), ("node", a.node_url)):
        for base in urls:
            for probe in ("livez", "readyz"):
                url = base.rstrip("/") + "/" + probe
                status, ms, body = client.request(url)
                record(out, "probe", kind=kind, probe=probe, url=url,
                       httpStatus=status, latencyMs=ms, body=body)
                checks += 1
                failures += status != 200
    return {"checks": checks, "failures": failures}, not failures or a.allow_not_ready


async def read_probe_response(reader):
    while True:
        head = await reader.readuntil(b"\r\n\r\n")
        status_line, *lines = head[:-4].split(b"\r\n")
        version, code, *_ = status_line.split()
        status = int(code)
        if status == 101 or version not in (b"HTTP/1.0", b"HTTP/1.1"):
            raise ValueError("expected an HTTP/1.x probe response")
        if not 100 <= status < 200:
            break

    headers = {}
    for line in lines:
        name, value = line.split(b":", 1)
        headers[name.lower()] = value.strip().lower()
    connection = [token.strip() for token in headers.get(b"connection", b"").split(b",")]
    reusable = b"close" not in connection and (version == b"HTTP/1.1" or b"keep-alive" in connection)
    if status in (204, 304):
        return status, reusable

    transfer = headers.get(b"transfer-encoding")
    if transfer and transfer.split(b",")[-1].strip() == b"chunked":
        while True:
            line = await reader.readuntil(b"\r\n")
            size = int(line.split(b";", 1)[0], 16)
            if size == 0:
                while await reader.readuntil(b"\r\n") != b"\r\n":
                    pass  # Consume any trailers before reusing the connection.
                break
            await reader.readexactly(size)
            if await reader.readexactly(2) != b"\r\n":
                raise ValueError("invalid chunk terminator")
    elif not transfer and b"content-length" in headers:
        await reader.readexactly(int(headers[b"content-length"]))
    else:
        await reader.read()
        reusable = False
    return status, reusable


async def probe_connections(a, workers):
    url = urlsplit(a.url)
    host = url.hostname.encode("idna").decode("ascii")
    ctx = ssl_context(a.ca_cert) if url.scheme == "https" else None
    port = url.port if url.port is not None else (443 if ctx else 80)
    authority = f"[{host}]" if ":" in host else host
    if url.port is not None:
        authority += f":{port}"
    target = url.path or "/"
    if url.query:
        target += "?" + url.query
    target = quote(target, safe="/%?:@!$&'()*+,;=")
    policy = "close" if a.cold else "keep-alive"
    request = (f"GET {target} HTTP/1.1\r\nHost: {authority}\r\nAccept: application/json\r\n"
               f"Connection: {policy}\r\n\r\n").encode("ascii")

    async def connect():
        started = time.perf_counter()
        try:
            stream = await asyncio.wait_for(asyncio.open_connection(
                host, port, ssl=ctx, server_hostname=host if ctx else None), timeout=30)
        except (OSError, asyncio.TimeoutError):
            stream = None
        return stream, (time.perf_counter() - started) * 1000

    async def exchange(reader, writer):
        writer.write(request)
        await writer.drain()
        return await read_probe_response(reader)

    async def close(writer):
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=5)
        except (OSError, asyncio.TimeoutError):
            pass

    async def worker(index, initial):
        results = []
        stream = None
        try:
            for _ in range(index, a.requests, workers):
                started = time.perf_counter()
                if stream is None:
                    stream, setup_ms = initial if initial is not None else await connect()
                    initial = None
                    if stream is None:
                        results.append((0, setup_ms))
                        continue
                    if not a.cold:
                        started = time.perf_counter()
                reader, writer = stream
                try:
                    status, reusable = await asyncio.wait_for(exchange(reader, writer), timeout=30)
                except (OSError, EOFError, ValueError, asyncio.LimitOverrunError, asyncio.TimeoutError):
                    status, reusable = 0, False
                ms = (time.perf_counter() - started) * 1000
                results.append((status, ms))
                if a.cold or not reusable or reader.at_eof():
                    await close(writer)
                    stream = None
        finally:
            if stream is not None:
                await close(stream[1])
        return results

    initial = [None] * workers
    if not a.cold:
        initial = await asyncio.gather(*(connect() for _ in range(workers)))
    batches = await asyncio.gather(*(worker(i, conn) for i, conn in enumerate(initial)))
    return [result for batch in batches for result in batch]


def bench_readyz(a, out):
    workers = min(a.concurrency, a.requests)
    results = asyncio.run(probe_connections(a, workers))
    latencies = sorted(ms for _, ms in results)
    failures = sum(status != 200 for status, _ in results)
    p95 = latencies[math.ceil(0.95 * len(latencies)) - 1]
    ok = failures == 0 and p95 <= a.max_p95_ms
    return record(out, "bench_readyz", url=a.url, requests=a.requests, concurrency=workers,
                  failures=failures, unit="ms", min=latencies[0], max=latencies[-1],
                  p50=latencies[(len(latencies) - 1) // 2], p95=p95,
                  maxP95Ms=a.max_p95_ms, mode="cold" if a.cold else "warm", ok=ok), ok


def capsule_url(server, capsule_id):
    return server + "/v1/capsules/" + quote(capsule_id, safe="")


def check(status, body):
    if not 200 <= status < 300:
        raise ValueError(f"HTTP {status}: {body}")


def run_exec(a, client, out, server, capsule_id, node):
    url = capsule_url(server, capsule_id) + "/exec"
    command = a.cmd or ["/bin/echo", "karyon-witness"]
    status, ms, body = client.request(url, "POST", {"command": command})
    result = body if isinstance(body, dict) else {}
    row = record(out, "exec", serverUrl=server, capsuleId=capsule_id, nodeId=node,
                 httpStatus=status, latencyMs=ms, exitCode=result.get("exitCode"),
                 stdout=result.get("stdout"), stderr=result.get("stderr"))
    check(status, body)
    return row, row["exitCode"] == 0


def run_release(client, out, server, capsule_id):
    url = capsule_url(server, capsule_id) + "/release"
    status, ms, body = client.request(url, "POST")
    row = record(out, "release", serverUrl=server, capsuleId=capsule_id,
                 httpStatus=status, latencyMs=ms)
    check(status, body)
    return row


def lifecycle(a, client, out, server):
    pool = a.budget_pool or ("witness-" + a.namespace)
    status, _, body = client.request(server + "/v1/budget-pools", "POST", {
        "poolId": pool, "namespace": a.namespace, "maxCostMicroUsd": 1000000,
        "pricingVersion": "2026-11-v1",
    })
    check(status, body)
    key = str(uuid.uuid4())
    status, ms, body = client.request(server + "/v1/capsules", "POST", {
        "namespace": a.namespace, "image": a.image, "budgetPoolId": pool,
    }, {"Idempotency-Key": key})
    cap = body.get("record") if isinstance(body, dict) else None
    if not isinstance(cap, dict):
        cap = {}
    capsule_id, node, epoch = (cap.get(k) for k in ("capsuleId", "nodeId", "epoch"))
    record(out, "acquire", serverUrl=server, idempotencyKey=key, httpStatus=status,
           latencyMs=ms, capsuleId=capsule_id, nodeId=node, epoch=epoch)
    check(status, body)
    if not capsule_id:
        raise ValueError("acquire response is missing capsuleId")
    host = a.node_server_map.get(node, server)
    summary = dict(capsuleId=capsule_id, nodeId=node, epoch=epoch, execStdout=None, released=False)
    try:
        if node is None or epoch is None:
            raise ValueError("acquire response is missing nodeId or epoch")
        execution, ok = run_exec(a, client, out, host, capsule_id, node)
        summary["execStdout"] = execution["stdout"]
    except ValueError as error:
        ok = False
        summary["error"] = str(error)
    finally:
        if not a.keep_capsule:
            try:
                run_release(client, out, host, capsule_id)
                summary["released"] = True
            except ValueError as error:
                ok = False
                summary["releaseError"] = str(error)
    return summary, ok


def run(a, out):
    if a.op == "bench-readyz":
        return bench_readyz(a, out)
    client = Client(a)
    if a.op == "probe":
        return probe_all(a, client, out)
    server = a.server_url.rstrip("/")
    if a.op == "record-lifecycle":
        return lifecycle(a, client, out, server)
    if a.op == "release":
        return run_release(client, out, server, a.capsule_id), True
    status, _, body = client.request(capsule_url(server, a.capsule_id))
    node = body.get("nodeId") if status == 200 and isinstance(body, dict) else None
    return run_exec(a, client, out, server, a.capsule_id, node)


if __name__ == "__main__":
    args = arguments()
    try:
        with open(args.out, "a", encoding="utf-8") if args.out else nullcontext() as output:
            result, success = run(args, output)
    except (OSError, ValueError) as error:
        result, success = {"op": args.op, "error": str(error)}, False
    print(json.dumps(result))
    sys.exit(0 if success else 1)
PY
