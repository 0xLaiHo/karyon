#!/usr/bin/env python3
"""Run on a test Node with /etc/karyon/{cluster.json,tls/ca.pem,admin.key}.

python3 budget_pool_stress.py --prefix lab-run01 --concurrency 24 --count 3000 --timeout 2 > run01.jsonl

Use a fresh prefix. Pools persist. Add --allow-transient only during fault injection.
Resume paused guests within 60 seconds. The script never changes VM state.
"""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import http.client
import ipaddress
import json
import math
from pathlib import Path
import re
import secrets
import ssl
import threading
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", required=True)
    parser.add_argument("--concurrency", type=int, default=16)
    parser.add_argument("--count", type=int, default=2000)
    parser.add_argument("--timeout", type=float, default=2)
    parser.add_argument("--allow-transient", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,48}", args.prefix):
        parser.error("use 1-48 letters, digits, underscores or hyphens for --prefix")
    if args.count < 1 or not 1 <= args.concurrency <= 256 or not 0 < args.timeout <= 60:
        parser.error("expected positive count, concurrency 1-256 and timeout in (0, 60]")
    cfg = Path("/etc/karyon")
    cluster = json.loads((cfg / "cluster.json").read_text())
    nodes = ["c1", "c2", "c3"]
    hosts = {r: str(ipaddress.IPv4Address(cluster[r])) for r in nodes}
    if len(set(hosts.values())) != 3:
        parser.error("three distinct Control addresses required")
    tls = ssl.create_default_context(cafile=str(cfg / "tls/ca.pem"))
    tls.verify_flags |= ssl.VERIFY_X509_STRICT
    token = (cfg / "admin.key").read_text().strip()
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
    local = threading.local()
    lock = threading.Lock()
    counts = Counter()
    pricing = "stress-" + secrets.token_hex(8)

    def log(event, **data):
        with lock:
            if event == "request":
                counts[f"{data['phase']}/{data['status']}"] += 1
            print(json.dumps(dict(event=event, ts_ms=time.time_ns() // 1000000, **data)), flush=True)

    def request(node, phase, spec, method, expected, allow_missing=False):
        url = "/v1/budget-pools"
        body = json.dumps(spec) if method == "POST" else None
        if method == "GET":
            url += "/" + spec["poolId"]
        if not hasattr(local, "connections"):
            local.connections = {}
        if node not in local.connections:
            local.connections[node] = http.client.HTTPSConnection(hosts[node], 8080, timeout=args.timeout, context=tls)
        conn = local.connections[node]
        start = time.perf_counter()
        try:
            conn.request(method, url, body, headers)
            response = conn.getresponse()
            raw = response.read()
            status = response.status
        except (TimeoutError, ConnectionError, http.client.IncompleteRead, ssl.SSLEOFError) as exc:
            conn.close()
            status = type(exc).__name__
        transient = isinstance(status, str) or status in (503, 504)
        log("request", phase=phase, target=node, pool=spec["poolId"], method=method,
            status=status, unknown=transient and method == "POST", ms=round(1000*(time.perf_counter()-start), 3))
        if transient:
            if method == "POST" and isinstance(status, int):
                error = json.loads(raw)
                if (error.get("code") != "write_outcome_unknown" or error.get("safeToRetry") is not False
                        or error.get("poolId") != spec["poolId"]):
                    raise RuntimeError(f"{phase} {node} HTTP {status} invalid outcome contract")
            return None
        if status != expected and not (allow_missing and status == 404):
            raise RuntimeError(f"{phase} {node} {spec['poolId']} unexpected HTTP {status}")
        if status == 200:
            actual = json.loads(raw)
            fields = dict(spec, spentMicroUsd=0, heldMicroUsd=0)
            if any(actual.get(k) != v for k, v in fields.items()):
                raise RuntimeError(f"{phase} {node} {spec['poolId']} incorrect result")
        return status

    def write(i):
        spec = dict(poolId=f"{args.prefix}-{i:06}", namespace="default",
                    maxCostMicroUsd=12121+i, pricingVersion=pricing)
        start = time.perf_counter()
        phase = "create"
        while time.perf_counter() - start < 60:
            node = nodes[i % 3]
            method = "GET" if phase == "resolve" else "POST"
            status = request(node, phase, spec, method, 200, method == "GET")
            if status == 200:
                return spec, (time.perf_counter()-start)*1000, phase
            # A missing pool is not proof of rejection. Only replay this exact command.
            phase = "replay" if status == 404 else "resolve"
            i += 1
            time.sleep(.05)
        raise RuntimeError(f"unknown outcome for {spec['poolId']}")

    def read_all(spec):
        for node in nodes:
            deadline = time.monotonic() + 60
            while request(node, "verify", spec, "GET", 200) is None:
                if time.monotonic() >= deadline:
                    raise RuntimeError(f"{node} unavailable during final verification")
                time.sleep(.2)

    log("begin", **vars(args), pricingVersion=pricing)
    try:
        with ThreadPoolExecutor(max_workers=args.concurrency) as executor:
            start = time.perf_counter()
            results = list(executor.map(write, range(args.count)))
            seconds = time.perf_counter() - start
            times = sorted(ms for _, ms, _ in results)
            log("writes", confirmed=len(results), seconds=round(seconds, 3), pools_per_sec=round(len(times)/seconds, 2),
                outcomes=dict(Counter(phase for _, _, phase in results)),
                **{f"p{p}_ms": round(times[math.ceil(p*len(times)/100)-1], 3) for p in (50, 95, 99)})
            list(executor.map(read_all, (spec for spec, _, _ in results)))
            for i, (spec, _, _) in enumerate(results[:3]):
                for phase, change in (("repeat", {}), ("conflict_cost", {"maxCostMicroUsd": 1}),
                                      ("conflict_version", {"pricingVersion": pricing + "-other"})):
                    status = request(nodes[(i+1) % 3], phase, spec | change, "POST", 409 if change else 200)
                    if status is None:
                        raise RuntimeError(f"{phase} not acknowledged")
                read_all(spec)
        if not args.allow_transient and any(k.endswith(("/503", "/504")) or not k.split("/")[1].isdigit()
                                            for k in counts):
            raise RuntimeError("transient failure outside fault-injection mode")
    except Exception as exc:
        log("failed", error=type(exc).__name__, reason=str(exc).replace(token, "[redacted]")[:180], counts=counts)
        return 1
    log("pass", verified=args.count, replicas=3, counts=counts)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
