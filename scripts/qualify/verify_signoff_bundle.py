#!/usr/bin/env python3
"""Collect release gate evidence and verify a portable sign-off bundle offline."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
import hashlib
import http.client
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import ssl
import statistics
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch


MANIFEST = "signoff-manifest.json"
MEMBER_LIMIT = 10.0
BACKENDS = {"overlay": "overlay_fork_p95_us", "dm_thin": "dmthin_fork_p95_us"}
ROWS = {
    "Warm Acquire": ("warm_acquire", "ms"),
    "Quiescent Fork": ("fork", "ms"),
    "Hot-Mount": ("hot_mount", "us"),
    "Logical Rel": ("release", "ms"),
}
PERCENTILES = (50, 95, 99)
LEAKS = ("leaked_dm_devices", "leaked_mounts", "leaked_shims")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_s1_log(lines):
    """Read the four contiguous rows emitted per backend by chaos_and_scale_qualification."""
    lines = iter(lines)
    result = {}
    for line in lines:
        if "[GATE S1 METRICS]" not in line:
            continue
        match = re.search(r'\[GATE S1 METRICS\]\s+backend="(OverlayFsBackend|DmThinBackend)'
                          r'\b[^"]*"\s+concurrency=(\d+)\s+n=(\d+)\b', line)
        require(match, "bad S1 header")
        name = "overlay" if match[1] == "OverlayFsBackend" else "dm_thin"
        require(name not in result, f"duplicate S1 block: {name}")
        metrics = {"concurrency": int(match[2]), "samples": int(match[3])}
        for label, (field, unit) in ROWS.items():
            pattern = r"\s+".join(rf"p{p}=(\d+(?:\.\d+)?){unit}" for p in PERCENTILES)
            match = re.match(rf"\s*{label}\s*:\s*{pattern}\b", next(lines, ""))
            require(match, f"missing or invalid {name} {label}")
            for p, value in zip(PERCENTILES, match.groups()):
                metrics[f"{field}_p{p}_{unit}"] = int(value) if unit == "us" else float(value)
        result[name] = metrics
        # Rust prints milliseconds to two decimals. Do not truncate binary float error.
        result[BACKENDS[name]] = round(metrics["fork_p95_ms"] * 1000)
    require(BACKENDS.keys() <= result.keys(), "expected both S1 backends")
    return result


def read_soak(lines):
    verified = {}
    for line in lines:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if isinstance(event, dict) and event.get("event") == "soak-verified":
            verified = {k: event.get(k) for k in ("acknowledged", "seconds", "binary")}
    return verified


def host_info(fstype):
    version = Path("/proc/version").read_text()
    return dict(kernel=os.uname().release, arch=os.uname().machine, fstype=fstype,
                wsl2=bool(re.search("microsoft|wsl", version, re.I)),
                cpu_count=int(subprocess.check_output(["nproc"])))


def audit_host():
    dm = 0
    if shutil.which("dmsetup"):
        devices = subprocess.run(["dmsetup", "ls"], capture_output=True, text=True)
        dm = (sum(line.startswith("ks1pool_") for line in devices.stdout.splitlines())
              if devices.returncode == 0 else -1)
    with open("/proc/self/mountinfo", encoding="utf-8", errors="replace") as f:
        mounts = sum(bool(re.search(r"/var/tmp/(?:\.tmp|karyon-signoff)", line)) for line in f)
    shims = subprocess.run(["pgrep", "-f", "karyon internal-shim"], capture_output=True)
    count = len(shims.stdout.splitlines()) if shims.returncode in (0, 1) else -1
    return dict(leaked_dm_devices=dm, leaked_mounts=mounts, leaked_shims=count,
                clean=dm == mounts == count == 0)


def write_sums(root):
    paths = [root / MANIFEST, *sorted(root.rglob("*.log"))]
    with (root / "SHA256SUMS").open("w", encoding="utf-8", newline="\n") as f:
        for path in paths:
            f.write(f"{sha256(path)}  {path.relative_to(root).as_posix()}\n")


def write_bundle(out_dir, scratch, profile, timestamp, binary, digest, fstype):
    root, work = Path(out_dir), Path(scratch)

    def gate(name):
        rc, duration = map(int, (work / f"{name}.result").read_text().split())
        log = root / f"{name}.log"
        if name == "soak":
            with log.open(encoding="utf-8", errors="replace") as stream:
                data = read_soak(stream)
            ok = (data.get("binary") == digest and type(data.get("acknowledged")) is int
                  and data["acknowledged"] > 0)
        else:
            try:
                data = json.loads((work / f"{name}.json").read_text(encoding="utf-8"))
            except (OSError, ValueError):
                data = {}
            ok = bool(data) if name == "s1" else data.get("status") == "pass"
        data.update(status="pass" if rc == 0 and ok else "fail",
                    duration_sec=duration, exit_code=rc, log_file=log.name)
        return data

    manifest = dict(schema_version=1, profile=profile, timestamp_utc=timestamp,
                    binary_path=binary, binary_sha256=digest, host=host_info(fstype),
                    gates=dict(s1_dual_backend=gate("s1"), member_pairs=gate("member-pairs"),
                               lifecycle_soak=gate("soak")),
                    host_cleanliness=audit_host())
    (root / MANIFEST).write_text(json.dumps(manifest, indent=2, allow_nan=False) + "\n",
                                 encoding="utf-8", newline="\n")
    write_sums(root)


def check_sums(root):
    sums = root / "SHA256SUMS"
    require(sums.is_file() and not sums.is_symlink(), "missing or unsafe SHA256SUMS")
    checked = set()
    for line in sums.read_text(encoding="utf-8").splitlines():
        entry = re.fullmatch(r"([0-9a-fA-F]{64}) [ *](.+)", line)
        require(entry, "malformed SHA256SUMS")
        expected, name = entry.groups()
        path = root / name
        require(not Path(name).anchor and "\\" not in name and ".." not in Path(name).parts
                and Path(name).as_posix() == name and name not in checked,
                f"unsafe or duplicate checksum path: {name}")
        require(path.resolve() == path and path.is_file(), f"missing or unsafe file: {name}")
        require(sha256(path) == expected.lower(), f"checksum mismatch: {name}")
        checked.add(name)
    required = {MANIFEST, *(p.relative_to(root).as_posix() for p in root.rglob("*.log"))}
    require(required <= checked, f"unhashed files: {sorted(required - checked)}")
    return checked


def count(obj, key, minimum=1):
    value = obj[key]
    require(type(value) is int and value >= minimum, f"invalid {key}")
    return value


def number(obj, key, minimum=0):
    value = obj[key]
    require(type(value) in (int, float) and math.isfinite(value) and value >= minimum,
            f"invalid {key}")
    return value


def check_s1(gate, limits, release):
    for name, field in BACKENDS.items():
        metrics = gate[name]
        count(metrics, "concurrency")
        count(metrics, "samples", 30000 if release else 1)
        for op, unit in ROWS.values():
            series = [number(metrics, f"{op}_p{p}_{unit}") for p in PERCENTILES]
            require(series == sorted(series), f"unordered {name} {op} percentiles")
        us = count(gate, field, 0)
        require(us == round(metrics["fork_p95_ms"] * 1000), f"inconsistent {field}")
        limit = limits[name]
        require(limit is None or us <= limit, f"{field} exceeds {limit}")


def degradation(baseline, treatment):
    return round(100 * (treatment - baseline) / baseline, 6)


def check_pairs(gate, limit, release):
    n = count(gate, "pairs_completed", 10 if release else 1)
    require(count(gate, "total_write_errors", 0) == 0, "member write errors")
    pairs = gate["pairs"]
    require(isinstance(pairs, list) and len(pairs) == n, "wrong pair count")
    values = []
    if "writes_per_phase" in gate:
        expected = 2 * n * count(gate, "writes_per_phase")
        require(count(gate, "acknowledged") == expected, "incomplete member writes")
    for i, pair in enumerate(pairs):
        if "order" in pair:
            require(pair["order"] == ("BA" if i % 2 else "AB"), "wrong phase order")
        require(count(pair, "write_errors", 0) == 0, "pair write errors")
        number(pair, "replace_ms")
        for phase in ("baseline", "treatment"):
            require(0 < number(pair, phase + "_p50_ms") <= number(pair, phase + "_p95_ms"),
                    f"invalid {phase} latency")
        pct = number(pair, "degradation_pct", -100)
        require(math.isclose(pct, degradation(pair["baseline_p95_ms"], pair["treatment_p95_ms"]),
                             abs_tol=1e-6), "inconsistent pair degradation")
        values.append(pct)
    median = number(gate, "median_degradation_pct", -100)
    require(math.isclose(median, statistics.median(values), abs_tol=1e-6), "inconsistent median")
    require(math.isfinite(limit) and median <= limit, f"member degradation exceeds {limit}%")


def verify(root, *, require_release=False, max_overlay_fork_p95_us=None,
           max_dmthin_fork_p95_us=None, max_member_degradation_pct=MEMBER_LIMIT):
    root = Path(root).resolve(strict=True)
    checked = check_sums(root)
    manifest = json.loads((root / MANIFEST).read_text(encoding="utf-8"))
    require(count(manifest, "schema_version") == 1, "unsupported schema_version")
    profile = manifest["profile"]
    require(profile in ("smoke", "release"), "invalid profile")
    require(isinstance(manifest["timestamp_utc"], str), "invalid timestamp_utc")
    timestamp = datetime.fromisoformat(manifest["timestamp_utc"].replace("Z", "+00:00"))
    require(timestamp.utcoffset() == timedelta(0), "timestamp_utc must be UTC")
    digest = manifest["binary_sha256"]
    require(re.fullmatch("[0-9a-f]{64}", digest), "invalid binary_sha256")
    host = manifest["host"]
    for value in (manifest["binary_path"], host["kernel"], host["arch"]):
        require(isinstance(value, str) and value.strip(), "missing binary path, kernel or arch")
    require(host["fstype"] in ("ext4", "xfs") and type(host["wsl2"]) is bool, "invalid host")
    count(host, "cpu_count")
    if require_release:
        require(profile == "release" and not host["wsl2"], "need a native release run")
    gates = manifest["gates"]
    for key, log in (("s1_dual_backend", "s1.log"), ("member_pairs", "member-pairs.log"),
                     ("lifecycle_soak", "soak.log")):
        gate = gates[key]
        require(gate["status"] == "pass" and gate.get("exit_code", 0) == 0, f"{key} failed")
        number(gate, "duration_sec")
        require(gate["log_file"] == log and log in checked, f"missing {log}")
    check_s1(gates["s1_dual_backend"], {"overlay": max_overlay_fork_p95_us,
                                       "dm_thin": max_dmthin_fork_p95_us}, require_release)
    check_pairs(gates["member_pairs"], max_member_degradation_pct, require_release)
    soak = gates["lifecycle_soak"]
    count(soak, "acknowledged")
    require(number(soak, "seconds", 259200 if require_release else 0) > 0, "empty soak")
    require(soak["binary"] == digest, "soak binary digest mismatch")
    audit = manifest["host_cleanliness"]
    require(audit["clean"] is True and all(count(audit, k, 0) == 0 for k in LEAKS), "host leaks")
    return {"status": "pass", "profile": profile, "binary_sha256": digest}


# Each phase writes a disjoint range, so an idempotent replay cannot count as a new write.
def pool_spec(i):
    return dict(poolId=f"signoff-{i:09}", namespace="default", maxCostMicroUsd=12000 + i,
                pricingVersion="signoff")


class MemberProbe:
    def __init__(self, root, binary):
        self.root, self.binary = root, binary
        self.ca = root / "ca"
        self.voters = {1, 2, 3}
        subnet = f"127.{secrets.randbelow(220) + 10}.{secrets.randbelow(250)}"
        self.base_ip = ipaddress.IPv4Address(subnet + ".0")
        self.env = {**os.environ, "RUST_LOG": "warn", "KARYON_API_KEY": secrets.token_hex(32)}
        self.processes = {}
        self.connections = {}
        self.acknowledged = []
        self.errors = 0
        self.index = 0
        self.identity = None
        self.cert("init-ca", "--out-dir", self.ca)
        self.ca_cert = self.ca / "ca.cert.der"
        self.context = ssl.create_default_context(cadata=self.ca_cert.read_bytes())
        # Share the same capsule signing identity, as in control_lifecycle.py.
        self.key = subprocess.check_output(["openssl", "genpkey", "-algorithm", "ED25519",
                                            "-outform", "DER"])
        self.pub = subprocess.check_output(["openssl", "pkey", "-inform", "DER", "-pubout",
                                            "-outform", "DER"], input=self.key)

    def cert(self, *args):
        subprocess.run([self.binary, "cert", *args], check=True, stdout=subprocess.DEVNULL,
                       timeout=30)

    def ip(self, n):
        address = self.base_ip + n
        require(address.is_loopback, "exhausted local probe addresses")
        return str(address)

    def start(self, n):
        ip = self.ip(n)
        tls = self.root / f"tls-{n}"
        tls.mkdir(mode=0o700)
        (tls / "capsule-token.ed25519.key").write_bytes(self.key[-32:])
        (tls / "capsule-token.ed25519.pub").write_bytes(self.pub[-32:])
        for args in (["issue-server"], ["issue-raft-peer", "--raft-id", str(n)]):
            self.cert(*args, "--ca-dir", self.ca, "--out-dir", tls, "--ip", ip + ",127.0.0.1",
                      "--dns", "localhost")
        peers = ",".join(f"{v}={self.ip(v)}:7790" for v in sorted(self.voters))
        args = [self.binary, "server", "--state-dir", self.root / str(n), "--tls-dir", tls,
                "--raft-id", str(n), "--raft-listen", ip + ":7790", "--peers", peers,
                "--http-listen", ip + ":8080", "--http-tls", "--tunnel-listen", ip + ":7789",
                "--bootstrap=true" if n == 1 else "--bootstrap=false"]
        self.connections[n] = http.client.HTTPSConnection(ip, 8080, timeout=10, context=self.context)
        self.processes[n] = subprocess.Popen(args, env=self.env, stdout=sys.stderr)

    def stop(self, n):
        self.connections.pop(n).close()
        process = self.processes.pop(n)
        process.kill()
        process.wait(timeout=15)

    def request(self, n, path, obj=None):
        conn = self.connections[n]
        try:
            conn.request("GET" if obj is None else "POST", path,
                         None if obj is None else json.dumps(obj),
                         {"Authorization": "Bearer " + self.env["KARYON_API_KEY"],
                          "Content-Type": "application/json"})
            response = conn.getresponse()
            body = response.read()
            require(response.status == 200, f"server {n} {path}: HTTP {response.status}")
            return json.loads(body)
        except (OSError, http.client.HTTPException, ValueError):
            conn.close()
            raise

    def ready(self, standby=None):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            for n, proc in self.processes.items():
                require(proc.poll() is None, f"server {n} exited")
            try:
                if standby is not None:
                    # An uninitialized standby cannot yet serve linearizable membership reads.
                    if self.request(standby, "/livez")["status"] == "alive":
                        return
                else:
                    views = {n: self.request(n, "/v1/cluster/members") for n in self.voters}
                    ids = {(v["leaderId"], v["clusterId"], v["currentTerm"]) for v in views.values()}
                    if len(ids) == 1 and all(
                        v["selfRaftId"] == n and sorted(v["voters"]) == sorted(self.voters)
                        and v["learners"] == [] for n, v in views.items()
                    ):
                        identity = ids.pop()
                        leader, cluster, _ = identity
                        if leader in self.voters and cluster:
                            # An election would change the write target and confound the A/B result.
                            if self.identity is not None and self.identity != identity:
                                raise RuntimeError("cluster, leader or term changed during probe")
                            self.leader, self.identity = leader, identity
                            return
            except (OSError, http.client.HTTPException, ValueError):
                pass
            time.sleep(0.1)
        raise ValueError(f"standby {standby} unavailable" if standby else "voters did not converge")

    def replace(self, old, new):
        # Clap reads --api-key from KARYON_API_KEY, keeping the key out of argv and logs.
        cmd = [self.binary, "cluster", "member", "replace", "--remove-raft-id", str(old),
               "--add-raft-id", str(new), "--rpc-addr", self.ip(new) + ":7790",
               "--api-url", f"https://{self.ip(self.leader)}:8080", "--ca-cert", self.ca_cert,
               "--timeout-ms", "30000"]
        start = time.perf_counter_ns()
        subprocess.run(cmd, env=self.env, check=True, timeout=75, stdout=subprocess.PIPE)
        return start, time.perf_counter_ns()

    def burst(self, writes):
        samples = []
        start = time.perf_counter_ns()
        for _ in range(writes):
            row = pool_spec(self.index)
            self.index += 1
            t = time.perf_counter_ns()
            try:
                response = self.request(self.leader, "/v1/budget-pools", row)
                elapsed = time.perf_counter_ns() - t
                require(matches_pool(response, row), f"incorrect response for {row['poolId']}")
            except (OSError, http.client.HTTPException, ValueError) as exc:
                self.errors += 1
                print(f"write {row['poolId']} failed: {exc}", file=sys.stderr)
                continue
            samples.append(elapsed / 1e6)
            self.acknowledged.append(row)
        end = time.perf_counter_ns()
        require(samples, "no writes acknowledged")
        samples.sort()
        p50, p95 = (samples[math.ceil(len(samples) * p / 100) - 1] for p in (50, 95))
        return p50, p95, start, end

    def pair(self, i, writes):
        self.ready()
        old, new = max(self.voters - {self.leader}), i + 4
        errors = self.errors
        if i % 2 == 0:
            b50, b95, _, _ = self.burst(writes)
        self.start(new)
        self.ready(standby=new)
        self.ready()
        with ThreadPoolExecutor(max_workers=1) as worker:
            replacing = worker.submit(self.replace, old, new)
            t50, t95, start, end = self.burst(writes)
            before, after = replacing.result()
        require(before < end and start < after, "writes did not overlap replacement")
        self.voters = self.voters - {old} | {new}
        self.ready()
        self.stop(old)
        if i % 2:
            b50, b95, _, _ = self.burst(writes)
            self.ready()
        return dict(order="BA" if i % 2 else "AB", removed=old, added=new,
                    baseline_p50_ms=b50, baseline_p95_ms=b95, treatment_p50_ms=t50,
                    treatment_p95_ms=t95, degradation_pct=degradation(b95, t95),
                    replace_ms=(after - before) / 1e6, write_errors=self.errors - errors)

    def read_back(self):
        for n in sorted(self.voters):
            for row in self.acknowledged:
                response = self.request(n, "/v1/budget-pools/" + row["poolId"])
                require(matches_pool(response, row), f"lost {row['poolId']} on voter {n}")


def matches_pool(response, row):
    expected = dict(row, spentMicroUsd=0, heldMicroUsd=0)
    return isinstance(response, dict) and all(response.get(k) == v for k, v in expected.items())


def run_member_pairs(binary, pairs, writes, out):
    results = []
    summary = dict(status="fail", pairs=results, writes_per_phase=writes,
                   total_write_errors=0, median_degradation_pct=None)
    try:
        with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="karyon-signoff-pairs-") as tmp:
            probe = MemberProbe(Path(tmp), binary.resolve(strict=True))
            try:
                for n in (2, 3, 1):
                    probe.start(n)
                for i in range(pairs):
                    result = probe.pair(i, writes)
                    results.append(result)
                    print(json.dumps(result), flush=True)
                probe.read_back()
            finally:
                for n in list(probe.processes):
                    probe.stop(n)
                summary.update(total_write_errors=probe.errors, acknowledged=len(probe.acknowledged))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError,
            http.client.HTTPException, KeyError) as exc:
        summary["error"] = str(exc)
    summary["pairs_completed"] = len(results)
    if results:
        median = statistics.median(r["degradation_pct"] for r in results)
        summary["median_degradation_pct"] = median
        if "error" not in summary and median <= MEMBER_LIMIT and not summary["total_write_errors"]:
            summary["status"] = "pass"
    out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8", newline="\n")
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--verify", metavar="DIR", type=Path)
    modes.add_argument("--parse-s1-log", metavar="LOG", type=Path)
    modes.add_argument("--run-member-pairs", action="store_true")
    parser.add_argument("--max-overlay-fork-p95-us", type=int)
    parser.add_argument("--max-dmthin-fork-p95-us", type=int)
    parser.add_argument("--max-member-degradation-pct", type=float, default=MEMBER_LIMIT)
    parser.add_argument("--require-release", action="store_true")
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--pairs", type=int)
    parser.add_argument("--writes-per-phase", type=int)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.verify:
            result = verify(args.verify, require_release=args.require_release,
                            max_overlay_fork_p95_us=args.max_overlay_fork_p95_us,
                            max_dmthin_fork_p95_us=args.max_dmthin_fork_p95_us,
                            max_member_degradation_pct=args.max_member_degradation_pct)
        elif args.parse_s1_log:
            with args.parse_s1_log.open(encoding="utf-8", errors="replace") as stream:
                result = parse_s1_log(stream)
        else:
            require(args.binary and args.binary.is_file() and os.access(args.binary, os.X_OK),
                    "an executable --binary is required")
            require(args.out and (args.pairs or 0) > 0 and (args.writes_per_phase or 0) > 0,
                    "provide --out, positive --pairs and --writes-per-phase")
            os.umask(0o077)
            signal.signal(signal.SIGTERM, signal.default_int_handler)
            result = run_member_pairs(args.binary, args.pairs, args.writes_per_phase, args.out)
        print(json.dumps(result, allow_nan=False))
        return int(result.get("status") == "fail")
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError,
            RuntimeError, subprocess.SubprocessError) as exc:
        print(json.dumps({"status": "fail", "error": str(exc)}),
              file=sys.stderr if args.parse_s1_log else sys.stdout)
        return 1


class SignoffTests(unittest.TestCase):
    S1 = """running 1 test
[GATE S1 METRICS] backend="OverlayFsBackend (DirectoryTracked)" concurrency=500 n=30000 wsl2=false
  Warm Acquire : p50=1.01ms p95=5.20ms p99=6.10ms (SLO < 30ms)
  Quiescent Fork: p50=1.00ms p95=8.19ms p99=9.70ms (SLO < 25ms native Linux; sync+snap p50/p95=None/Noneus)
  Hot-Mount    : p50=43us p95=69us p99=100us (SLO < 1000us)
  Logical Rel  : p50=0.02ms p95=1.10ms p99=1.11ms (SLO < 5ms)
[GATE S1 METRICS] backend="DmThinBackend (kernel dm-thin-pool, direct /dev/mapper/control ioctl)" concurrency=250 n=30000 wsl2=false
  Warm Acquire : p50=1.00ms p95=1.20ms p99=1.40ms (SLO < 30ms)
  Quiescent Fork: p50=4.30ms p95=16.38ms p99=18.80ms (SLO < 25ms native Linux; sync+snap p50/p95=Some(5)/Some(12)us)
  Hot-Mount    : p50=100us p95=115us p99=173us (SLO < 1000us)
  Logical Rel  : p50=0.01ms p95=0.30ms p99=0.50ms (SLO < 5ms)
test result: ok. 1 passed
"""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.sums = self.root / "SHA256SUMS"
        self.manifest = self.root / MANIFEST
        self.digest = "a" * 64
        self.s1 = dict(parse_s1_log(self.S1.splitlines()), status="pass",
                       duration_sec=600, log_file="s1.log")
        self.member = dict(status="pass", log_file="member-pairs.log", duration_sec=300,
                           pairs_completed=10, total_write_errors=0, median_degradation_pct=10,
                           pairs=[dict(baseline_p50_ms=1, baseline_p95_ms=10, treatment_p50_ms=2,
                                       treatment_p95_ms=11, degradation_pct=10, replace_ms=84,
                                       write_errors=0) for _ in range(10)])
        self.soak = dict(status="pass", seconds=259200.5, acknowledged=1000, binary=self.digest,
                         duration_sec=259240, log_file="soak.log")
        self.gates = dict(s1_dual_backend=self.s1, member_pairs=self.member, lifecycle_soak=self.soak)
        self.audit = dict.fromkeys(LEAKS, 0)
        self.audit["clean"] = True
        self.host = dict(kernel="6.8", arch="x86_64", fstype="ext4", wsl2=False, cpu_count=8)
        self.data = dict(schema_version=1, profile="release", timestamp_utc="2026-12-29T09:00:00Z",
                         binary_path="/opt/karyon", binary_sha256=self.digest, host=self.host,
                         gates=self.gates, host_cleanliness=self.audit)
        (self.root / "s1.log").write_text(self.S1)
        (self.root / "soak.log").write_text(json.dumps(dict(event="soak-verified", **self.soak)))
        (self.root / "member-pairs.log").write_text(json.dumps(self.member))
        self.save()

    def save(self):
        self.manifest.write_text(json.dumps(self.data))
        write_sums(self.root)

    def reject(self, **limits):
        with self.assertRaises((ValueError, KeyError, TypeError, OSError)):
            verify(self.root, **limits)

    def test_s1_units_and_thresholds(self):
        self.assertEqual(self.s1["overlay_fork_p95_us"], 8190)
        self.assertEqual(self.s1["dmthin_fork_p95_us"], 16380)
        self.assertEqual(self.s1["dm_thin"]["hot_mount_p95_us"], 115)
        self.assertEqual(self.s1["overlay"]["release_p99_ms"], 1.11)
        verify(self.root, max_overlay_fork_p95_us=8190, max_dmthin_fork_p95_us=16380)
        self.reject(max_overlay_fork_p95_us=8189)
        self.reject(max_dmthin_fork_p95_us=16379)

    def test_s1_malformed(self):
        for text in ("", self.S1 + self.S1, self.S1.replace("115us", "115ms"),
                     self.S1.replace("Logical Rel", "other"), self.S1.splitlines()[:6]):
            with self.assertRaises(ValueError):
                parse_s1_log(text.splitlines() if isinstance(text, str) else text)

    def test_final_soak_event(self):
        lines = ["noise", '{"event":"soak-verified","acknowledged":4}',
                 '{"event":"progress"}', (self.root / "soak.log").read_text()]
        self.assertEqual(read_soak(lines), dict(seconds=259200.5, acknowledged=1000,
                                                binary=self.digest))

    def test_bundle_assembly_preserves_failed_gate(self):
        work = self.root / "work"
        work.mkdir()
        for name in ("s1", "soak", "member-pairs"):
            (work / f"{name}.result").write_text("0 600")
        (work / "member-pairs.json").write_text(json.dumps(self.member))
        parsed = subprocess.check_output([sys.executable, "-B", __file__, "--parse-s1-log",
                                          self.root / "s1.log"])
        (work / "s1.json").write_bytes(parsed)
        with patch(__name__ + ".host_info", return_value=self.host), \
             patch(__name__ + ".audit_host", return_value=self.audit):
            args = (self.root, work, "release", self.data["timestamp_utc"],
                    "/opt/karyon", self.digest, "ext4")
            write_bundle(*args)
            verify(self.root, require_release=True)
            # S1 prints metrics before Rust asserts the SLOs.
            (work / "s1.result").write_text("101 601")
            write_bundle(*args)
            self.reject()
            s1 = json.loads(self.manifest.read_bytes())["gates"]["s1_dual_backend"]
            self.assertEqual((s1["status"], s1["exit_code"], s1["duration_sec"]), ("fail", 101, 601))
            self.assertEqual(s1["overlay_fork_p95_us"], 8190)

    def test_release_and_smoke(self):
        self.assertEqual(verify(self.root, require_release=True)["status"], "pass")
        self.data["profile"] = "smoke"
        self.save()
        self.reject(require_release=True)
        self.soak["seconds"] = 15.5
        for name in BACKENDS:
            self.s1[name]["samples"] = 200
        self.member.update(pairs_completed=1, pairs=self.member["pairs"][:1])
        self.save()
        self.assertEqual(verify(self.root)["profile"], "smoke")

    def test_release_minima(self):
        for obj, key, value in [(self.host, "wsl2", True), (self.soak, "seconds", 259199.9),
                                (self.s1["overlay"], "samples", 29999),
                                (self.s1["dm_thin"], "samples", 29999)]:
            with self.subTest(key=key):
                original, obj[key] = obj[key], value
                self.save()
                verify(self.root)
                self.reject(require_release=True)
                obj[key] = original
        self.member.update(pairs_completed=9, pairs=self.member["pairs"][:9])
        self.save()
        verify(self.root)
        self.reject(require_release=True)

    def test_modification_or_removal(self):
        for path in (self.sums, self.manifest, self.root / "s1.log", self.root / "soak.log"):
            with self.subTest(path=path):
                content = path.read_bytes()
                path.write_bytes(content + b" ")
                self.reject()
                path.unlink()
                self.reject()
                path.write_bytes(content)

    def test_hash_coverage_and_paths(self):
        sums = self.sums.read_text()
        for line in sums.splitlines(keepends=True):
            self.sums.write_text(sums.replace(line, ""))
            self.reject()
        for name in ("../escape", "/absolute", "s1.log"):
            self.sums.write_text(sums + f"{self.digest}  {name}\n")
            self.reject()
        self.sums.write_text(sums)
        extra = self.root / "extra.log"
        extra.write_bytes(b"log")
        self.reject()
        write_sums(self.root)
        verify(self.root)
        extra.write_bytes(b"changed")
        self.reject()

    def test_required_fields(self):
        for obj in (self.data, self.host, self.audit, self.gates, self.soak, self.s1,
                    self.s1["overlay"], self.member, self.member["pairs"][0]):
            for key in list(obj):
                with self.subTest(key=key):
                    original = obj.pop(key)
                    self.save()
                    self.reject()
                    obj[key] = original

    def test_invalid_evidence(self):
        cases = [(self.audit, k, 1) for k in LEAKS]
        cases.extend((g, "status", "fail") for g in self.gates.values())
        cases.extend([(self.audit, "clean", False), (self.host, "wsl2", 0),
                      (self.soak, "acknowledged", 0), (self.soak, "binary", "b" * 64),
                      (self.s1, "overlay_fork_p95_us", 1), (self.s1["overlay"], "samples", True),
                      (self.s1["dm_thin"], "concurrency", 0), (self.member, "pairs_completed", 11),
                      (self.member, "total_write_errors", 1), (self.member["pairs"][0], "write_errors", 1),
                      (self.member, "median_degradation_pct", float("nan"))])
        for obj, key, value in cases:
            with self.subTest(key=key):
                original, obj[key] = obj[key], value
                self.save()
                self.reject()
                obj[key] = original

    def test_degradation_limit(self):
        for pair in self.member["pairs"]:
            pair.update(treatment_p95_ms=12, degradation_pct=20)
        self.member["median_degradation_pct"] = 20
        self.save()
        self.reject()
        verify(self.root, max_member_degradation_pct=20)
        self.member["median_degradation_pct"] = 0
        self.save()
        self.reject()

    def test_member_evidence(self):
        self.member.update(writes_per_phase=200, acknowledged=4000)
        for i, pair in enumerate(self.member["pairs"]):
            pair["order"] = "BA" if i % 2 else "AB"
        self.save()
        verify(self.root, require_release=True)
        self.member["acknowledged"] -= 1
        self.save()
        self.reject()
        self.member["acknowledged"] += 1
        self.member["pairs"][3]["order"] = "AB"
        self.save()
        self.reject()

    def test_verify_cli(self):
        cmd = [sys.executable, "-B", __file__, "--verify", str(self.root), "--require-release"]
        for expected in (0, 1, 1):
            result = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(result.returncode, expected, result.stderr)
            self.assertEqual(json.loads(result.stdout)["status"], ("pass", "fail")[expected])
            if expected:
                self.sums.write_text("invalid\n")
            else:
                self.data["timestamp_utc"] = None
                self.save()


if __name__ == "__main__":
    raise SystemExit(main())
