#!/usr/bin/env python3
"""Exercise real TLS servers in an isolated temporary Linux state tree."""

import argparse
import concurrent.futures
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import ssl
import subprocess
import tempfile
import time


VOTERS = range(1, 4)
POOLS = "/v1/budget-pools"
MEMBERS = "/v1/cluster/members"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def report(event, **data):
    print(json.dumps(dict(event=event, utc=time.time(), **data)), flush=True)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def spec(index):
    return dict(poolId=f"probe-{index:09}", namespace="default",
                maxCostMicroUsd=12000 + index, pricingVersion="lifecycle")


class Cluster:
    def __init__(self, root, binary):
        self.root = root
        self.processes = []
        self.secret = secrets.token_hex(32)
        self.ips = {n: f"127.91.{os.getpid() % 230 + 1}.{n}" for n in VOTERS}
        ca = root / "ca"
        subprocess.run([binary, "cert", "init-ca", "--out-dir", ca],
                       check=True, stdout=subprocess.DEVNULL)
        private = subprocess.check_output(["openssl", "genpkey", "-algorithm",
                                           "ED25519", "-outform", "DER"])
        public = subprocess.check_output(["openssl", "pkey", "-inform", "DER",
                                          "-pubout", "-outform", "DER"], input=private)
        for n in VOTERS:
            tls = root / f"tls-{n}"
            tls.mkdir(mode=0o700)
            (tls / "capsule-token.ed25519.key").write_bytes(private[-32:])
            (tls / "capsule-token.ed25519.pub").write_bytes(public[-32:])
            for args in [["issue-server"], ["issue-raft-peer", "--raft-id", str(n)]]:
                subprocess.run([binary, "cert", *args, "--ca-dir", ca, "--out-dir", tls,
                                "--ip", self.ips[n] + ",127.0.0.1", "--dns", "localhost"],
                               check=True, stdout=subprocess.DEVNULL)
        self.context = ssl.create_default_context(cadata=(ca / "ca.cert.der").read_bytes())

    def start(self, binary, generation):
        self.path = self.root / generation
        peers = ",".join(f"{n}={self.ips[n]}:7790" for n in VOTERS)
        for n in VOTERS:
            ip = self.ips[n]
            args = [binary, "server", "--state-dir", self.path / str(n), "--tls-dir",
                    self.root / f"tls-{n}", "--raft-id", str(n), "--raft-listen", ip + ":7790",
                    "--peers", peers, "--http-listen", ip + ":8080", "--http-tls",
                    "--tunnel-listen", ip + ":7789"]
            with (self.root / f"{n}.log").open("ab") as log:
                self.processes.append(subprocess.Popen(
                    args, env={**os.environ, "RUST_LOG": "warn", "KARYON_API_KEY": self.secret},
                    stdout=log, stderr=subprocess.STDOUT))
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            require(all(p.poll() is None for p in self.processes), "server exited")
            try:
                views = [self.request(n, MEMBERS) for n in VOTERS]
                ids = {(v["leaderId"], v["clusterId"], v["currentTerm"]) for v in views}
                full = all(v["selfRaftId"] == n and sorted(v["voters"]) == list(VOTERS)
                           and v["learners"] == [] for n, v in zip(VOTERS, views))
                if full and len(ids) == 1 and views[0]["leaderId"]:
                    if hasattr(self, "cluster_id"):
                        require(self.cluster_id == views[0]["clusterId"], "cluster identity changed")
                    self.leader, self.cluster_id, self.term = ids.pop()
                    report("ready", binary=digest(binary), generation=generation,
                           leader=self.leader, cluster=self.cluster_id, term=self.term)
                    return
            except (OSError, RuntimeError, http.client.HTTPException):
                pass
            time.sleep(0.1)
        raise RuntimeError("voters did not converge")

    def stop(self):
        for process in self.processes:
            process.kill()
        for process in self.processes:
            process.wait(timeout=15)
        self.processes.clear()

    def request(self, n, path, obj=None, expected=200):
        conn = http.client.HTTPSConnection(self.ips[n], 8080, timeout=60, context=self.context)
        try:
            body = None if obj is None else json.dumps(obj)
            conn.request("GET" if body is None else "POST", path, body,
                         {"Authorization": "Bearer " + self.secret, "Content-Type": "application/json"})
            response = conn.getresponse()
            raw = response.read()
            require(response.status == expected, f"{n} {path} HTTP {response.status}")
            return json.loads(raw) if expected == 200 else None
        finally:
            conn.close()

    def verify(self, index, write=False):
        row = spec(index)
        for n in ([index % 3 + 1] if write else VOTERS):
            response = (self.request(n, POOLS, row) if write else
                        self.request(n, POOLS + "/" + row["poolId"]))
            require(all(response[k] == v for k, v in row.items()) and
                    response["spentMicroUsd"] == response["heldMicroUsd"] == 0,
                    f"wrong state for {index} on {n}")

    def backup(self):
        manifest = self.request(self.leader, "/v1/cluster/backup-cutpoint", {})
        source = self.path / str(self.leader) / "backup-cutpoints" / manifest["cutpointId"]
        pin = digest(source / "manifest.json")
        require(json.loads((source / "manifest.json").read_bytes()) == manifest and
                manifest["clusterId"] == self.cluster_id, "backup metadata mismatch")
        image = source / "snapshot" / ("generation-" + manifest["snapshotZstSha256"] + ".zst")
        require(digest(image) == manifest["snapshotZstSha256"], "snapshot mismatch")
        report("backup", index=manifest["lastApplied"]["index"], pin=pin)
        return source, pin


def rollback(cluster, candidate, previous):
    require(digest(previous) != digest(candidate), "rollback must use distinct binaries")
    cluster.start(previous, "live")
    identity = cluster.cluster_id
    cluster.verify(1, write=True)
    source, pin = cluster.backup()
    copy = shutil.copytree(source, cluster.root / "archive")
    cluster.stop()
    cluster.start(candidate, "live")
    require(identity == cluster.cluster_id, "upgrade changed cluster identity")
    cluster.verify(1)
    journal = cluster.root / "acknowledged.jsonl"
    with journal.open("w") as output:
        for i in range(2, 34):
            cluster.verify(i, write=True)
            output.write(json.dumps(spec(i)) + "\n")
            output.flush()
            os.fsync(output.fileno())
    cluster.stop()
    for n in VOTERS:
        target = cluster.root / "restored" / str(n)
        cmd = [candidate, "restore-cutpoint", "--state-dir", target, "--cutpoint-dir", copy,
               "--raft-id", str(n), "--cluster-id", identity, "--manifest-sha256"]
        invalid = subprocess.run([*cmd, "0" * 64], capture_output=True)
        require(invalid.returncode and not target.exists() and b"digest mismatch" in invalid.stderr,
                "wrong pin accepted or validation failed")
        subprocess.run([*cmd, pin], check=True, stdout=subprocess.DEVNULL)
    cluster.start(previous, "restored")
    require(identity == cluster.cluster_id, "rollback changed cluster identity")
    cluster.verify(1)
    entries = [json.loads(line) for line in journal.read_text().splitlines()]
    require(entries == [spec(i) for i in range(2, 34)], "incomplete client journal")
    for row in entries:
        cluster.request(cluster.leader, POOLS + "/" + row["poolId"], expected=404)
        for _ in range(2):
            cluster.request(cluster.leader, POOLS, row)
    for i in range(1, 34):
        cluster.verify(i)
    report("rollback-verified", voters=3, acknowledged_suffix=len(entries), replays=2)


def check_survivors(cluster, failed):
    voters = [n for n in VOTERS if n != failed]
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        try:
            views = [cluster.request(n, MEMBERS) for n in voters]
            if all(v["leaderId"] == views[0]["leaderId"] and v["leaderId"] in voters and
                   v["currentTerm"] == views[0]["currentTerm"] > cluster.term and
                   v["clusterId"] == cluster.cluster_id for v in views):
                return views[0]
        except (RuntimeError, OSError, http.client.HTTPException):
            pass
        time.sleep(0.03)
    raise RuntimeError("survivors failed to elect")


def failover(cluster, binary, rounds):
    require(rounds > 0, "positive rounds required")
    outages = []
    for i in range(rounds):
        cluster.start(binary, "live")
        cluster.verify(i, write=True)
        old = cluster.leader
        t = time.monotonic()
        process = cluster.processes[old - 1]
        process.kill()
        require(process.wait(timeout=3) == -9, "leader kill failed")
        view = check_survivors(cluster, old)
        row = spec(i + 1)
        status = cluster.request(view["leaderId"], POOLS, row)
        require(status["poolId"] == row["poolId"], "no new majority write")
        outages.append(time.monotonic() - t)
        report("leader-replaced", seconds=outages[-1], old=old, new=view["leaderId"],
               terms=[cluster.term, view["currentTerm"]])
        cluster.stop()
    cluster.start(binary, "live")
    for i in range(rounds + 1):
        cluster.verify(i)
    require(max(outages) <= 3, "leader outage over 3 seconds")
    report("leader-loss-verified", trials=rounds, worst=max(outages))


def check_health(cluster):
    nodes = []
    for n in VOTERS:
        d = cluster.path / str(n)
        view = cluster.request(n, MEMBERS)
        require(view["selfRaftId"] == n and sorted(view["voters"]) == list(VOTERS)
                and view["learners"] == [], "membership changed")
        require((view["clusterId"], view["leaderId"], view["currentTerm"]) ==
                (cluster.cluster_id, cluster.leader, cluster.term), "unexpected election")
        pid = cluster.processes[n - 1].pid
        stat = Path(f"/proc/{pid}/status").read_text().splitlines()
        rss = int(next(line for line in stat if line.startswith("VmRSS:")).split()[1])
        wal = d / "control.sqlite-wal"
        size = wal.stat().st_size if wal.exists() else 0
        nodes.append(dict(voter=n, applied=view["lastAppliedIndex"], rssKiB=rss,
                          sqliteWalBytes=size, fds=len(list(Path(f"/proc/{pid}/fd").iterdir()))))
    free = shutil.disk_usage(cluster.root).free
    report("health", nodes=nodes, freeBytes=free, term=cluster.term)
    require(free >= 10 * 2**30, "less than 10 GiB free")
    require(max(row["rssKiB"] for row in nodes) < 6 * 2**20, "server RSS over 6 GiB")
    require(max(row["fds"] for row in nodes) < 4096, "server FD limit")
    require(max(row["sqliteWalBytes"] for row in nodes) < 2**30, "SQLite WAL over 1 GiB")


def verify_rows(cluster, count):
    for n in VOTERS:
        path = cluster.path / str(n) / "control.sqlite"
        with sqlite3.connect(path.as_uri() + "?mode=ro") as conn:
            require(conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "integrity")
            found = 0
            for i, row in enumerate(conn.execute(
                    "SELECT pool_id, namespace, max_cost_micro_usd, pricing_version, "
                    "spent_micro_usd, held_micro_usd FROM budget_pools ORDER BY pool_id")):
                expected = spec(i)
                require(row == (*expected.values(), 0, 0), f"mismatch on voter {n} row {i}")
                found += 1
            require(found == count, f"voter {n} missing rows: {found}/{count}")
        report("verified", voter=n, rows=found)


def soak(cluster, binary, seconds):
    require(seconds >= 1, "positive duration required")
    cluster.start(binary, "live")
    start = last = due = time.monotonic()
    health = backup = burst = start
    count = 0
    regular = 0
    samples = []

    def progress():
        samples.sort()
        report("progress", seconds=time.monotonic()-start, acknowledged=count,
               steady=regular, p99ms=samples[int(len(samples)*.99)], maxms=max(samples))
        samples.clear()

    def timed_write(index):
        t = time.monotonic()
        cluster.verify(index, write=True)
        return (time.monotonic() - t) * 1000

    with concurrent.futures.ThreadPoolExecutor(64) as pool:
        while time.monotonic() - start < seconds:
            now = time.monotonic()
            require(now - last < 90, "workload interrupted for 90 seconds")
            last = now
            if now >= burst:
                times = sorted(pool.map(timed_write, range(count, count + 64)))
                report("burst", count=len(times), p95ms=times[60], maxms=times[-1])
                count += 64
                burst = now + 3600
            samples.append(timed_write(count))
            regular += 1
            count += 1
            if now >= health:
                cluster.verify(count - 1)
                check_health(cluster)
                progress()
                health = now + 60
            if now >= backup:
                cut, _ = cluster.backup()
                require(cut.resolve().parent == cluster.path / str(cluster.leader) /
                        "backup-cutpoints" and cut.name.startswith("bcp_"), "unsafe backup path")
                shutil.rmtree(cut)
                backup = now + 3600
            due = max(due + 0.125, time.monotonic())
            time.sleep(max(0, due - time.monotonic()))
    elapsed = time.monotonic() - start
    if samples:
        progress()
    require(regular >= int(seconds * 7.8), "steady write rate too low")
    check_health(cluster)
    cluster.verify(count - 1)
    cluster.stop()
    cluster.start(binary, "live")
    cluster.verify(count - 1)
    for n in VOTERS:
        deadline = time.monotonic() + 300
        path = cluster.path / str(n) / "control.sqlite"
        while time.monotonic() < deadline:
            with sqlite3.connect(path.as_uri() + "?mode=ro") as conn:
                if conn.execute("SELECT count(*) FROM budget_pools").fetchone()[0] == count:
                    break
            time.sleep(1)
    verify_rows(cluster, count)
    report("soak-verified", seconds=elapsed, acknowledged=count, binary=digest(binary))



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--previous", type=Path)
    modes.add_argument("--soak-seconds", type=int)
    modes.add_argument("--leader-kills", type=int)
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="karyon-lifecycle-") as tmp:
        binary = args.candidate.resolve(strict=True)
        cluster = Cluster(Path(tmp), binary)
        try:
            if args.previous:
                rollback(cluster, binary, args.previous.resolve(strict=True))
            elif args.leader_kills is not None:
                failover(cluster, binary, args.leader_kills)
            else:
                soak(cluster, binary, args.soak_seconds)
        except BaseException as exc:
            report("alert", reason=str(exc))
            raise
        finally:
            cluster.stop()


if __name__ == "__main__":
    main()
