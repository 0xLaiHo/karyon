"""Linux operator helpers. Keep credentials out of argv and stdout."""

import argparse
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

DEFAULT_SPEC = Path(__file__).with_name("config") / "departments.example.json"


def departments(spec):
    if (not isinstance(spec, dict) or set(spec) != {"departments"}
            or not isinstance(spec["departments"], list) or not spec["departments"]):
        raise ValueError("expected a nonempty departments list")
    namespaces, pools = set(), set()
    for item in spec["departments"]:
        if not isinstance(item, dict) or set(item) != {"namespace", "tokenLabel", "budgetPool"}:
            raise ValueError("invalid department fields")
        pool = item["budgetPool"]
        if not isinstance(pool, dict) or set(pool) != {"poolId", "maxCostMicroUsd"}:
            raise ValueError("invalid budgetPool fields")
        ns, pool_id = item["namespace"], pool["poolId"]
        for name in (ns, pool_id, item["tokenLabel"]):
            if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", name):
                raise ValueError("expected a lowercase identifier")
        cap = pool["maxCostMicroUsd"]
        if type(cap) is not int or not 0 < cap < 2**63:
            raise ValueError("invalid maxCostMicroUsd")
        if ns in namespaces or pool_id in pools:
            raise ValueError("duplicate namespace or poolId")
        namespaces.add(ns)
        pools.add(pool_id)
    return spec["departments"]


def connection():
    url = urlsplit(os.environ["KARYON_API_URL"])
    if (url.scheme != "https" or not url.hostname or url.username is not None
            or url.query or url.fragment or url.path not in ("", "/")):
        raise ValueError("KARYON_API_URL must be an HTTPS origin without credentials")
    ca = Path(os.environ["KARYON_CA_CERT"]).read_bytes()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cadata=ca.decode() if ca.lstrip().startswith(b"-----BEGIN") else ca)
    return http.client.HTTPSConnection(url.hostname, url.port, context=context, timeout=10)


def request(path, namespace=None, body=None):
    headers = {"Authorization": "Bearer " + os.environ["KARYON_API_KEY"]}
    if namespace:
        headers["X-Karyon-Namespace"] = namespace
    client = connection()
    try:
        if body is None:
            client.request("GET", path, headers=headers)
        else:
            headers["Content-Type"] = "application/json"
            client.request("POST", path, json.dumps(body), headers)
        response = client.getresponse()
        if response.status != 200:
            raise SystemExit(f"{path} returned HTTP {response.status}")
        return json.load(response)
    finally:
        client.close()


def cli(*args, token=None):
    env = os.environ.copy()
    if token is not None:
        env["KARYON_API_KEY"] = token
    return json.loads(subprocess.check_output(args, env=env, timeout=300))


def token_for(args, ns, label):
    path = args.output_dir / f"{ns}.json"
    if path.is_symlink() or (path.exists() and path.stat().st_mode & 0o077):
        raise SystemExit(f"unsafe token file {path}")
    if args.offline_state_dir:
        # Local token create takes the exclusive Control lock. Never edit a Raft replica.
        if any(args.offline_state_dir.glob("raft-node-*")):
            raise SystemExit("use online provisioning for Raft state")
        active = None
    else:
        active = [r for r in request("/v1/tokens", ns) if r["label"] == label and not r["revoked"]]
        if len(active) != int(path.exists()):
            raise SystemExit(f"{ns}: reconcile missing, revoked or duplicate credentials before retrying")

    if path.exists():
        data = json.loads(path.read_bytes())
    else:
        # Reserve the name before issuance. An ambiguous failure requires operator review.
        with path.open("x", encoding="utf-8") as out:
            if args.offline_state_dir:
                data = cli(args.binary, "token", "create", "--state-dir", args.offline_state_dir,
                           "--namespace", ns, "--label", label)
            else:
                data = request("/v1/tokens", ns, {"namespace": ns, "label": label, "isAdmin": False})
            json.dump(data, out)
            out.flush()
            os.fsync(out.fileno())
    record = data["record"]
    if (record["namespace"] != ns or record["label"] != label or record["isAdmin"]
            or record["revoked"] or not data["token"]
            or (active and active[0]["keyId"] != record["keyId"])):
        raise SystemExit(f"{ns}: token record mismatch")
    return data["token"]


def provision(args):
    items = departments(json.loads(args.config.read_bytes()))
    for item in items:
        ns = item["namespace"]
        token = token_for(args, ns, item["tokenLabel"])
        if args.offline_state_dir:
            print(f"{ns}: offline token prepared, rerun online to provision the pool")
            continue
        pool = item["budgetPool"]
        # The server inserts or returns the existing pool. Never silently accept cap drift.
        cli(args.binary, "budget", "create", "--namespace", ns, "--pool-id", pool["poolId"],
            "--max-cost-micro-usd", str(pool["maxCostMicroUsd"]))
        actual = cli(args.binary, "budget", "get", "--pool-id", pool["poolId"], token=token)
        if any(actual[k] != v for k, v in dict(pool, namespace=ns).items()):
            raise SystemExit(f"{ns}: existing pool differs from requested spec")
        print(f"{ns}: verified {pool['poolId']} with a non-admin token")


def export_chain(count):
    # Pin the verified prefix. Appends after verification can wait until tomorrow.
    events = []
    cursor = 0
    while True:
        limit = min(1000, max(1, count - len(events)))
        page = request(f"/v1/audit?after_seq={cursor}&limit={limit}&verify=false")
        if not events:
            checkpoint = page["checkpoint"]
        elif checkpoint != page["checkpoint"]:
            raise SystemExit("audit checkpoint changed during export")
        if len(events) == count:
            break
        batch = page["events"]
        if not batch or batch[-1]["seq"] <= cursor or len(batch) > limit:
            raise SystemExit("audit export incomplete or cursor stalled")
        events.extend(batch)
        cursor = batch[-1]["seq"]
        if len(events) == count:
            break
    return {"events": events, "checkpoint": checkpoint}


def audit(args):
    live = cli(args.binary, "audit", "verify", "--api-url", os.environ["KARYON_API_URL"])
    if live["status"] != "VERIFIED":
        raise SystemExit("live audit verification failed")
    export = export_chain(live["eventCount"])
    with tempfile.NamedTemporaryFile(mode="w", dir=args.output_dir) as out:
        json.dump(export, out)
        out.flush()
        os.fsync(out.fileno())
        if cli(args.binary, "audit", "verify", "--file", out.name) != live:
            raise SystemExit("exported audit head or count differs from verified live chain")
        path = args.output_dir / f"audit-{time.time_ns()}.json"
        os.link(out.name, path)
    print(json.dumps(dict(live, export=str(path))))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    setup = commands.add_parser("provision")
    setup.add_argument("--config", type=Path, default=DEFAULT_SPEC)
    setup.add_argument("--offline-state-dir", type=Path, help="tokens only, before first single-host boot")
    for cmd in (setup, commands.add_parser("audit")):
        cmd.add_argument("--binary", default="karyon")
        cmd.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    if not getattr(args, "offline_state_dir", None):
        if not os.environ.get("KARYON_API_KEY"):
            parser.error("set KARYON_API_KEY to an administrator key")
        connection().close()  # Validate the origin and trust root before invoking the CLI.
    out = args.output_dir
    out.mkdir(parents=True, exist_ok=True, mode=0o700)
    if out.is_symlink() or out.stat().st_uid != os.geteuid() or out.stat().st_mode & 0o077:
        parser.error("output directory must be private and owned by the operator (0700)")
    if args.command == "provision":
        provision(args)
    else:
        audit(args)


if __name__ == "__main__":
    os.umask(0o077)
    main()
