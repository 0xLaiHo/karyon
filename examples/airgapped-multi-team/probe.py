"""Run only against the disposable TLS server created by smoke.sh."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
from pathlib import Path
import sys
from threading import Barrier
import time

from control import connection


def get(client, token, pool):
    client.request("GET", "/v1/budget-pools/" + pool, headers={"Authorization": "Bearer " + token})
    response = client.getresponse()
    response.read()
    return response.status


def p95(client, token, sync=None):
    samples = []
    for _ in range(50):
        # B remains below its sustained limit. Neither pacing nor synchronization is timed.
        time.sleep(0.03)
        if sync:
            sync.wait()
        start = time.perf_counter_ns()
        status = get(client, token, "pool-b")
        samples.append((time.perf_counter_ns() - start) / 1e6)
        if status != 200:
            raise SystemExit(f"dept-b received HTTP {status}")
    return sorted(samples)[47]  # nearest rank, ceil(0.95 * 50)


def burst(client, token, sync):
    statuses = Counter()
    for _ in range(50):
        sync.wait()
        for _ in range(20):
            statuses[get(client, token, "pool-a")] += 1
    return statuses


def run(directory):
    a, b = (json.loads((directory / f"dept-{team}.json").read_bytes())["token"] for team in "ab")
    if a == b:
        raise SystemExit("duplicate department tokens")
    with closing(connection()) as busy, closing(connection()) as quiet:
        if get(busy, a, "pool-b") not in (403, 404) or get(quiet, b, "pool-a") not in (403, 404):
            raise SystemExit("cross-namespace pool access allowed")
        if get(busy, a, "pool-a") != 200 or get(quiet, b, "pool-b") != 200:
            raise SystemExit("same-namespace pool access failed")

        baseline = p95(quiet, b)
        sync = Barrier(2, timeout=15)
        with ThreadPoolExecutor(max_workers=1) as executor:
            load = executor.submit(burst, busy, a, sync)
            try:
                loaded = p95(quiet, b, sync)
                statuses = load.result()
            finally:
                sync.abort()
    ratio = loaded / baseline
    print(f"dept-a {dict(statuses)} | dept-b 50/50 OK per phase | "
          f"baseline p95 {baseline:.6f} ms | under burst p95 {loaded:.6f} ms | {ratio:.3f}x")
    if sum(statuses.values()) != 1000 or set(statuses) != {200, 429}:
        raise SystemExit("expected 1,000 dept-a requests with throttling and no other errors")
    if ratio > 2.5:
        raise SystemExit("dept-b p95 exceeded 2.5x baseline")


if __name__ == "__main__":
    run(Path(sys.argv[1]))
