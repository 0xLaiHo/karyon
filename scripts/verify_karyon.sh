#!/usr/bin/env bash
set -euo pipefail
umask 077

usage() {
    cat <<'USAGE'
verify_karyon.sh build
verify_karyon.sh launch --run-id ID [--skip-build] [--namespace NAME]
verify_karyon.sh doctor --run-id ID [--save]
verify_karyon.sh exec-capture --run-id ID --feature NAME --step NAME -- COMMAND [ARG ...]
verify_karyon.sh host-check --run-id ID [--strict-global]
verify_karyon.sh cleanup --run-id ID
verify_karyon.sh help

Run from WSL2 or native Linux as root. Use a distinct run ID per instance.
KARYON_VERIFY_TARGET_DIR, KARYON_VERIFY_BINARY and KARYON_VERIFY_EVIDENCE_ROOT
override the build directory, executable and persistent evidence location.
USAGE
}

die() { printf 'verify-karyon: %s\n' "$*" >&2; exit 1; }

valid_id() {
    local LC_ALL=C
    [[ $1 =~ ^[A-Za-z0-9._-]+$ && $1 != . && $1 != .. ]] ||
        die "invalid $2: use a single path component made of letters, digits, '.', '_' or '-'"
}

run_root=/var/tmp/kv
# Launch and cleanup may span creation and deletion of the run directory.
lock_root=/var/tmp/kvl

configure_build() {
    REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
    export CARGO_TARGET_DIR
    CARGO_TARGET_DIR=$(realpath -m -- "${KARYON_VERIFY_TARGET_DIR:-${CARGO_TARGET_DIR:-/var/tmp/karyon-verify-target}}")
    case "$CARGO_TARGET_DIR/" in /mnt/*) die "Cargo target must use a native Linux filesystem: $CARGO_TARGET_DIR" ;; esac
    KARYON_BIN=$(realpath -m -- "${KARYON_VERIFY_BINARY:-$CARGO_TARGET_DIR/release/karyon}")
}

usable_toolchain() {
    command -v rustc >/dev/null && command -v cargo >/dev/null &&
        cargo -V >/dev/null 2>&1 && rustc -vV 2>/dev/null | python3 -c '
import re, sys
info = sys.stdin.read()
host = re.search(r"^host: (\S+)", info, re.M)
release = re.search(r"^release: (\d+)\.(\d+)\.(\d+)([-\w.]*)", info, re.M)
if not (host and "linux" in host[1] and release):
    sys.exit(1)
version = tuple(map(int, release.groups()[:3]))
sys.exit(0 if version > (1, 89, 0) or (version == (1, 89, 0) and not release[4]) else 1)'
}

find_toolchain() {
    if usable_toolchain; then return 0; fi
    local cargo_home rustup_home original_path=$PATH
    for cargo_home in "$HOME/.cargo" /root/.cache/karyon/q1-rust/cargo /home/*/.cargo; do
        [[ -x $cargo_home/bin/cargo && -x $cargo_home/bin/rustc ]] || continue
        rustup_home=${cargo_home%/*}/.rustup
        [[ $cargo_home != /root/.cache/karyon/q1-rust/cargo ]] || rustup_home=${cargo_home%/*}/rustup
        export CARGO_HOME="$cargo_home" RUSTUP_HOME="$rustup_home" PATH="$cargo_home/bin:$original_path"
        if usable_toolchain; then return 0; fi
    done
    die 'build needs working Linux cargo and rustc >= 1.89.0'
}

binary_sha() {
    local digest
    digest=$(sha256sum < "$KARYON_BIN")
    printf '%s\n' "${digest%% *}"
}

build() {
    find_toolchain
    (cd "$REPO_ROOT" && cargo build --locked --release -p karyon-cli --bin karyon) >&2
    [[ -x $KARYON_BIN ]] || die "binary is missing or not executable: $KARYON_BIN"
    local version digest compiler
    version=$("$KARYON_BIN" --version)
    digest=$(binary_sha)
    compiler=$(rustc --version)
    python3 - "$KARYON_BIN" "$version" "$digest" "$compiler" "$CARGO_TARGET_DIR" <<'PY'
import json, sys
print(json.dumps(dict(zip(("binary", "version", "sha256", "rustc", "targetDir"), sys.argv[1:])),
                 separators=(",", ":")))
PY
}

# /var/tmp is shared by all users. Only root-owned, private directories may
# supply shell exports, PID records, or paths for recursive removal.
private_dir() {
    local dir=$1 forbidden=${3:-077}
    if [[ ${2:-} == create && ! -e $dir ]]; then
        mkdir -m 700 -- "$dir" 2>/dev/null || [[ -d $dir ]] || die "cannot create $dir"
    fi
    [[ -d $dir && ! -L $dir && -O $dir ]] || die "expected root-owned directory: $dir"
    local mode
    mode=$(stat -c '%a' -- "$dir")
    (( (8#$mode & forbidden) == 0 )) || die "unsafe directory mode $mode: $dir"
}

run_paths() {
    export RUN_ID RUN_DIR="$run_root/$RUN_ID" EVIDENCE_DIR
    export KARYON_STATE_DIR="$RUN_DIR/s"
    (( ${#KARYON_STATE_DIR} <= 40 )) ||
        die 'to fit Linux AF_UNIX sun_path (108 bytes), use --state-dir <= 40 bytes (--run-id <= 26 characters under /var/tmp/kv/<id>/s)'
    local evidence_root=${KARYON_VERIFY_EVIDENCE_ROOT:-/var/tmp/karyon-verify-evidence}
    if [[ ${evidence_root%/} == /var/tmp/karyon-verify-evidence &&
          ( -e /var/tmp/karyon-verify-evidence || -L /var/tmp/karyon-verify-evidence ) ]]; then
        private_dir /var/tmp/karyon-verify-evidence check 022
    fi
    evidence_root=$(realpath -m -- "$evidence_root")
    EVIDENCE_DIR="${evidence_root%/}/$RUN_ID"
    [[ ! -L $EVIDENCE_DIR ]] || die "evidence directory is a symlink: $EVIDENCE_DIR"
    check_evidence_path
    if [[ -e $run_root || -L $run_root ]]; then private_dir "$run_root" check 022; fi
    if [[ -e $RUN_DIR || -L $RUN_DIR ]]; then private_dir "$RUN_DIR"; fi
}

check_evidence_path() {
    case "$EVIDENCE_DIR/" in "$run_root/"*|"$lock_root/"*) die "evidence overlaps verification scratch: $EVIDENCE_DIR" ;; esac
    case "$run_root/" in "$EVIDENCE_DIR/"*) die "evidence encloses the run root: $EVIDENCE_DIR" ;; esac
}

prepare_evidence() {
    local parent
    parent=$(dirname -- "$EVIDENCE_DIR")
    if [[ $parent == /var/tmp/karyon-verify-evidence ]]; then
        private_dir "$parent" create 022
    else
        mkdir -p -- "$parent" || return 1
    fi
    private_dir "$EVIDENCE_DIR" create
}

lock_run() {
    private_dir "$lock_root" create
    exec 9>>"$lock_root/$RUN_ID"
    flock -x 9
}

load_env() {
    [[ -f $RUN_DIR/env.sh && ! -L $RUN_DIR/env.sh ]] || die "missing $RUN_DIR/env.sh; launch this run first"
    local expected_id=$RUN_ID expected_dir=$RUN_DIR
    # This file is generated with printf %q in a private directory.
    source "$RUN_DIR/env.sh"
    [[ $RUN_ID == "$expected_id" && $RUN_DIR == "$expected_dir" ]] || die 'run identity in env.sh is inconsistent'
    [[ $EVIDENCE_DIR == "$(realpath -m -- "$EVIDENCE_DIR")" ]] || die 'evidence path has changed since launch'
    check_evidence_path
}

make_image() {
    python3 - "$RUN_DIR/verify-image.tar" <<'PY'
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile

def add(archive, name, data=None, mode=0o644):
    entry = tarfile.TarInfo(str(name))
    entry.mode = mode
    if data is None:
        entry.type = tarfile.DIRTYPE
        archive.addfile(entry)
    else:
        entry.size = len(data)
        archive.addfile(entry, io.BytesIO(data))

files = set()
for name in ("/bin/sh", "/bin/cat", "/bin/ls", "/bin/echo", "/bin/uname", "/usr/bin/id",
             "/bin/sleep", "/bin/mkdir", "/bin/rm", "/bin/touch"):
    path = Path(name)
    if not path.is_file():
        if name == "/bin/sh":
            sys.exit("offline image requires /bin/sh")
        continue
    files.add(path)
    deps = subprocess.run(["ldd", name], capture_output=True, text=True)
    if "not found" in deps.stdout:
        sys.exit(f"missing shared library for {name}: {deps.stdout.strip()}")
    if deps.returncode and "not a dynamic executable" not in deps.stderr + deps.stdout:
        sys.exit(f"ldd failed on {name}: {deps.stderr.strip()}")
    files.update(Path(p) for p in deps.stdout.split() if p.startswith("/") and Path(p).is_file())

layer = io.BytesIO()
with tarfile.open(fileobj=layer, mode="w") as tar:
    directories = {p for file in files for p in file.relative_to("/").parents if str(p) != "."}
    for path in sorted(directories, key=lambda p: (len(p.parts), str(p))):
        add(tar, path, mode=0o755)
    for path in sorted(files):
        add(tar, path.relative_to("/"), path.read_bytes(), 0o755)
    add(tar, "workspace", mode=0o755)
    add(tar, "tmp", mode=0o1777)
    add(tar, "workspace/baseline", b"initial\n")

manifest = [{"Config": "config.json", "RepoTags": ["local/verify:1"], "Layers": ["layer.tar"]}]
config = {"config": {"Env": ["PATH=/bin:/usr/bin"], "WorkingDir": "/workspace"}}
with tarfile.open(sys.argv[1], "w") as tar:
    add(tar, "manifest.json", json.dumps(manifest).encode())
    add(tar, "config.json", json.dumps(config).encode())
    add(tar, "layer.tar", layer.getvalue())
PY
}

# These checks use the same health and node predicates during startup and diagnosis.
wait_ready() {
    runtime_checks ready
}

doctor() {
    runtime_checks doctor "$@"
}

runtime_checks() {
    python3 - "$@" <<'PY_RUNTIME'
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

env = os.environ
run_dir = Path(env["RUN_DIR"])
pid = int(env["UP_PID"])
node = env["KARYON_NODE_ID"]
port = env["HTTP_PORT"]
base = "http://127.0.0.1:" + port
ready = sys.argv[1] == "ready"
deadline = time.monotonic() + 30


def process_matches():
    try:
        os.kill(pid, 0)
        argv = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
    except OSError:
        return False
    executable = os.fsencode(env["KARYON_BIN"])
    return (bool(argv) and executable in argv[:2] and b"up" in argv
            and os.fsencode(run_dir / "s") in argv)


def owns_port():
    try:
        sockets = subprocess.run(["ss", "-H", "-ltnp", f"sport = :{port}"], capture_output=True,
                                 timeout=1)
        return sockets.returncode == 0 and f"pid={pid},".encode() in sockets.stdout
    except (OSError, subprocess.TimeoutExpired):
        return False


def request(path, key=None):
    # Keep credentials out of curl's argv and ignore user curl/proxy settings.
    timeout = max(0.01, min(0.4, deadline - time.monotonic())) if ready else 2
    args = ["curl", "--disable", "--silent", "--noproxy", "*", "--max-time", str(timeout),
            "--write-out", "\n%{http_code}"]
    if key:
        args.extend(["--header", "@-"])
    result = subprocess.run(args + [base + path], capture_output=True,
                            input=f"Authorization: Bearer {key}\n".encode() if key else b"")
    if result.returncode:
        return 0, b""
    body, _, status = result.stdout.rpartition(b"\n")
    return int(status), body


def field(body, name):
    try:
        doc = json.loads(body)
    except (ValueError, UnicodeError):
        return None
    return doc.get(name) if isinstance(doc, dict) else None


def health_check():
    status, body = request("/v1/health")
    match = body == b"ok"
    return status == 200 and match, f"HTTP {status}, body matches ok={match}"


def node_check():
    key = env["KARYON_ADMIN_KEY"]
    status, body = request("/v1/nodes", key)
    nodes = field(body, "connectedNodes")
    attached = isinstance(nodes, list) and node in nodes
    recovery, body = request(f"/v1/nodes/{node}/recovery", key)
    available = field(body, "state") == "available"
    detail = f"nodes HTTP {status}, connected={attached}, recovery HTTP {recovery}, available={available}"
    return status == 200 and attached and recovery == 200 and available, detail


if ready:
    last = "no response"
    while time.monotonic() < deadline:
        if not process_matches():
            print(f"karyon up (PID {pid}) exited or lost its run identity", file=sys.stderr)
            subprocess.run(["tail", "-n", "30", run_dir / "logs/karyon-up.log"], stdout=sys.stderr)
            sys.exit(1)
        ok, last = health_check()
        if ok and owns_port():
            ok, last = node_check()
            if ok and process_matches() and time.monotonic() <= deadline:
                sys.exit(0)
        time.sleep(max(0, min(0.2, deadline - time.monotonic())))
    sys.exit(f"karyon readiness timed out after 30s ({last})")

checks = {}


def record(name, ok, detail):
    checks[name] = {"ok": ok, "detail": detail}


def output(*command):
    try:
        result = subprocess.run(command, capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return False, b""
    return result.returncode == 0, result.stdout


alive, owned = process_matches(), owns_port()
record("pidAlive", alive, f"PID {pid}, expected state directory {run_dir / 's'}")
record("portOwned", owned, f"expected PID {pid} on TCP port {port}")

binary = env["KARYON_BIN"]
ok, digest_line = output("sha256sum", "--zero", "--", binary)
digest = digest_line[:64].decode("ascii", errors="replace")
version_ok, _ = output(binary, "--version")
record("binaryMatch", ok and digest == env["KARYON_BIN_SHA256"] and version_ok,
       f"expected {env['KARYON_BIN_SHA256']}, observed {digest}, version command succeeded={version_ok}")
record("healthOk", *health_check())
status, _ = request("/v1/capsules")
record("authFailClosed", status == 401, f"unauthenticated GET returned HTTP {status}")
if alive and owned:
    status, _ = request("/v1/capsules", env["KARYON_API_KEY"])
    record("tenantAuthOk", status == 200, f"tenant GET returned HTTP {status}")
    record("nodeAvailable", *node_check())
else:
    for name in ("tenantAuthOk", "nodeAvailable"):
        record(name, False, "cannot verify that the launched process owns this endpoint")

try:
    metadata = json.loads((run_dir / "meta.json").read_bytes())
    metadata_ok = isinstance(metadata, dict) and metadata.get("runId") == env["RUN_ID"]
except (OSError, ValueError):
    metadata_ok = False
report = {"runId": env["RUN_ID"], "healthy": metadata_ok and all(c["ok"] for c in checks.values()),
          "metadataOk": metadata_ok, "checks": checks}
data = json.dumps(report, separators=(",", ":")) + "\n"
if "--save" in sys.argv[2:]:
    directory = Path(env["EVIDENCE_DIR"])
    with tempfile.NamedTemporaryFile(mode="w", dir=directory, delete=False) as temp:
        temp.write(data)
    os.replace(temp.name, directory / "doctor.json")
sys.stdout.write(data)
sys.exit(0 if report["healthy"] else 1)
PY_RUNTIME
}

# Keep the same resource selectors for the read-only audit and teardown.
host_resources() {
    HOST_PID_START="${HOST_PID_START:-}" HOST_RECORDED_PIDS="${HOST_RECORDED_PIDS:-}" \
        HOST_CAPSULE_IDS="${HOST_CAPSULE_IDS:-}" \
        python3 - "$RUN_DIR" "$1" "${2:-0}" <<'PY'
import json
import os
import re
import errno
import select
import signal
import subprocess
import sys
import time
from pathlib import Path

run = Path(sys.argv[1])
mode, strict = sys.argv[2:]
proc = Path("/proc")
# Accept a path argument or an embedded option/shell argument. A longer sibling
# run ID shares a prefix with this path, but never ends at its component boundary.
run_arg = re.compile(rb"(?:^|[\x00\s=:'\",])" + re.escape(bytes(run)) +
                     rb"(?=$|[/\x00\s:'\",])")

def records(name, variable):
    try:
        text = (run / name).read_text()
    except FileNotFoundError:
        text = ""
    return set((text + "\n" + os.environ.get(variable, "")).splitlines()) - {""}

recorded = {int(p) for p in records("pids", "HOST_RECORDED_PIDS") if p.isdecimal()}
starts = {}
for identity in records("pid-start", "HOST_PID_START"):
    fields = identity.split()
    if len(fields) == 2 and all(field.isdecimal() for field in fields):
        starts[int(fields[0])] = fields[1].encode("ascii")
capsules = records("capsules-seen.txt", "HOST_CAPSULE_IDS")

def stat(pid):
    # comm may contain spaces and parentheses. Fields after the final ')' start
    # at field 3 (state), followed by ppid and, at index 19, starttime.
    try:
        return (proc / str(pid) / "stat").read_bytes().rsplit(b") ", 1)[1].split()
    except (FileNotFoundError, ProcessLookupError):
        return []

ancestors = {0, 1}
pid = os.getpid()
while pid not in ancestors:
    ancestors.add(pid)
    fields = stat(pid)
    if not fields:
        break
    pid = int(fields[1])

def processes():
    found, shims = {}, 0
    for directory in proc.glob("[0-9]*"):
        pid = int(directory.name)
        if pid in ancestors:
            continue
        fields = stat(pid)
        if not fields or fields[0] in (b"Z", b"X"):
            continue
        try:
            cmd = (directory / "cmdline").read_bytes()
        except (FileNotFoundError, ProcessLookupError):
            continue
        argv = cmd.split(b"\0")
        if len(argv) > 1 and argv[1] == b"internal-shim":
            shim_flags = {b"--capsule", b"--epoch", b"--sock", b"--config"}
            shims += os.path.basename(argv[0]) == b"karyon" or shim_flags.issubset(argv[2:])
        is_recorded = pid in recorded and fields[19] == starts.get(pid, fields[19])
        if is_recorded or run_arg.search(cmd):
            found[pid] = fields[19]
    return found, shims

def mounts():
    targets = []
    for entry in Path("/proc/self/mounts").read_bytes().splitlines():
        source, target = (re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]), f)
                          for f in entry.split()[:2])
        if any(f == bytes(run) or f.startswith(bytes(run) + b"/") for f in (source, target)):
            targets.append(os.fsdecode(target))
    return sorted(targets, key=lambda target: len(Path(target).parts), reverse=True)

def cgroups():
    base = Path("/sys/fs/cgroup/karyon.slice")
    return sorted((Path(root) / name for root, dirs, _ in os.walk(base)
                   for name in dirs if any(cap in name for cap in capsules)),
                  key=lambda group: len(group.parts), reverse=True)

def signal_processes():
    watched = select.poll()
    handles = {}
    try:
        for pid, started in processes()[0].items():
            try:
                fd = os.pidfd_open(pid)
                handles[fd] = pid
                if stat(pid)[19:20] != [started]:
                    os.close(fd)
                    del handles[fd]
                    continue
                watched.register(fd, select.POLLIN)
                signal.pidfd_send_signal(fd, signal.SIGTERM)
            except ProcessLookupError:
                continue
        for timeout in (3, 2):
            if timeout == 2:
                for fd in handles:
                    try:
                        signal.pidfd_send_signal(fd, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
            deadline = time.monotonic() + timeout
            while handles and time.monotonic() < deadline:
                for fd, _ in watched.poll(max(1, int((deadline - time.monotonic()) * 1000))):
                    watched.unregister(fd)
                    os.close(fd)
                    del handles[fd]
    finally:
        for fd in handles:
            os.close(fd)

if mode == "reap":
    signal_processes()
    for target in mounts():
        if subprocess.run(["umount", "--", target]).returncode:
            subprocess.run(["umount", "-l", "--", target])
    for group in cgroups():
        try:
            kill = group / "cgroup.kill"
            if kill.exists():
                kill.write_text("1\n")
            deadline = time.monotonic() + 2
            while True:
                try:
                    group.rmdir()
                    break
                except OSError as exc:
                    if exc.errno != errno.EBUSY or time.monotonic() >= deadline:
                        raise
                    time.sleep(0.05)
        except FileNotFoundError:
            pass
        except OSError as exc:
            print(exc, file=sys.stderr)

pids, shims = processes()
leaked_mounts = mounts()
groups = [str(g) for g in cgroups()]
clean = not (pids or leaked_mounts or groups or (strict == "1" and shims))
if mode == "check":
    print(json.dumps(dict(clean=clean, leakedRunPids=sorted(pids), leakedRunMounts=leaked_mounts,
                          leakedRunCgroups=groups, globalStrayShims=shims)))
sys.exit(0 if clean else 1)
PY
}

release_capsules() {
    python3 - <<'PY_RELEASE'
import http.client
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
from urllib.parse import quote

env = os.environ
run = Path(env["RUN_DIR"])
namespaces = {"default", env["KARYON_NAMESPACE"]}
seen_file = run / "capsules-seen.txt"
known = set(seen_file.read_text().splitlines()) if seen_file.exists() else set()

def remember(cid):
    if not isinstance(cid, str) or not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", cid):
        raise ValueError("invalid capsule ID in cleanup response")
    if cid not in known:
        with seen_file.open("a") as file:
            file.write(cid + "\n")
        known.add(cid)

# Admin list and release requests are both namespace-scoped. The local
# projection also identifies cgroups when a crashed server cannot answer.
database = run / "s/control.sqlite"
if database.is_file():
    try:
        with sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=2) as db:
            for ns, cid in db.execute("SELECT namespace, capsule_id FROM capsules"):
                namespaces.add(ns)
                remember(cid)
    except sqlite3.Error as exc:
        print(f"could not enumerate capsule namespaces: {exc}", file=sys.stderr)

def request(method, path, headers):
    conn = http.client.HTTPConnection("127.0.0.1", int(env["HTTP_PORT"]), timeout=5)
    try:
        conn.request(method, path, headers=headers)
        response = conn.getresponse()
        body = response.read()
        if response.status == 200:
            return body
        print(f"{method} {path} returned HTTP {response.status}", file=sys.stderr)
    except (OSError, ValueError, http.client.HTTPException) as exc:
        print(f"{method} {path} failed: {exc}", file=sys.stderr)
    finally:
        conn.close()
    return None

if env["RELEASE_VIA_API"] != "yes" or request("GET", "/v1/health", {}) != b"ok":
    sys.exit(0)
tenant = env["KARYON_NAMESPACE"]
sessions = [(tenant, {"Authorization": "Bearer " + env["KARYON_API_KEY"]})]
sessions.extend((ns, {"Authorization": "Bearer " + env["KARYON_ADMIN_KEY"],
                      "X-Karyon-Namespace": ns}) for ns in sorted(namespaces))
released = set()
for ns, headers in sessions:
    body = request("GET", "/v1/capsules", headers)
    if body is None:
        continue
    for capsule in json.loads(body):
        cid = capsule["capsuleId"]
        remember(cid)
        if capsule["lifecycle"] != "released" and (ns, cid) not in released:
            path = "/v1/capsules/" + quote(cid, safe="") + "/release"
            if request("POST", path, headers) is not None:
                released.add((ns, cid))
PY_RELEASE
}

cleanup() {
    local evidence_expected=0 archive_ok=1 release_via_api=no report status=0
    if [[ -f $RUN_DIR/env.sh ]]; then
        load_env
        if kill -0 "$UP_PID" 2>/dev/null &&
           grep -Fzxq -- "$RUN_DIR/s" "/proc/$UP_PID/cmdline" 2>/dev/null &&
           [[ $(ss -H -ltnp "sport = :$HTTP_PORT") == *"pid=$UP_PID,"* ]]; then
            release_via_api=yes
        fi
        RELEASE_VIA_API=$release_via_api release_capsules ||
            printf 'capsule release did not finish; continuing run-scoped cleanup\n' >&2
    fi
    if [[ -d $EVIDENCE_DIR || -f $RUN_DIR/env.sh || -f $RUN_DIR/meta.json || -f $RUN_DIR/logs/karyon-up.log ]]; then
        evidence_expected=1
        if (prepare_evidence); then
            if [[ -f $RUN_DIR/meta.json ]]; then
                cp -- "$RUN_DIR/meta.json" "$EVIDENCE_DIR/run-meta.json" || archive_ok=0
            fi
            if [[ -f $RUN_DIR/logs/karyon-up.log ]]; then
                cp -- "$RUN_DIR/logs/karyon-up.log" "$EVIDENCE_DIR/karyon-up.log" || archive_ok=0
            fi
        else
            archive_ok=0
        fi
    fi

    # Keep the recorded identities for the final audit after the directory is gone.
    local HOST_RECORDED_PIDS='' HOST_CAPSULE_IDS='' HOST_PID_START=''
    if [[ -f $RUN_DIR/pids ]]; then HOST_RECORDED_PIDS=$(<"$RUN_DIR/pids"); fi
    if [[ -f $RUN_DIR/pid-start ]]; then HOST_PID_START=$(<"$RUN_DIR/pid-start"); fi
    if [[ -f $RUN_DIR/capsules-seen.txt ]]; then HOST_CAPSULE_IDS=$(<"$RUN_DIR/capsules-seen.txt"); fi

    if host_resources reap || host_resources check >/dev/null; then
        if (( archive_ok )); then rm -rf -- "$RUN_DIR" || status=1; fi
    fi
    if [[ -d $RUN_DIR ]]; then
        printf 'preserving %s for cleanup retry\n' "$RUN_DIR" >&2
        status=1
    fi
    report=$(host_resources check) || status=1
    printf '%s\n' "$report"
    if (( evidence_expected )); then
        (( archive_ok )) && [[ -d $EVIDENCE_DIR ]] || status=1
        if [[ -d $EVIDENCE_DIR && ! -L $EVIDENCE_DIR ]]; then
            printf '%s\n' "$report" >"$EVIDENCE_DIR/cleanup-host-check.json" || status=1
        fi
    fi
    return "$status"
}

save_env() {
    local name
    local -a names=(RUN_ID RUN_DIR KARYON_STATE_DIR EVIDENCE_DIR KARYON_BIN KARYON_BIN_SHA256 KARYON_API_URL
                    KARYON_SERVER KARYON_ADMIN_KEY KARYON_API_KEY KARYON_API_KEY_ID
                    KARYON_NAMESPACE KARYON_NODE_ID KARYON_VERIFY_IMAGE HTTP_PORT RAFT_PORT UP_PID)
    for name in "${names[@]}"; do
        export "$name"
        printf 'export %s=%q\n' "$name" "${!name}"
    done >"$RUN_DIR/env.sh.tmp"
    mv -- "$RUN_DIR/env.sh.tmp" "$RUN_DIR/env.sh"
}

write_meta() {
    local fs_type version
    fs_type=$(findmnt -no FSTYPE -T "$RUN_DIR")
    version=$("$KARYON_BIN" --version)
    python3 - "$fs_type" "$version" <<'PY'
import json
import os
from pathlib import Path
import platform
import sys

e = os.environ
meta = dict(runId=e["RUN_ID"], runDir=e["RUN_DIR"], stateDir=e["KARYON_STATE_DIR"], evidenceDir=e["EVIDENCE_DIR"],
            binary=e["KARYON_BIN"], sha256=e["KARYON_BIN_SHA256"], apiUrl=e["KARYON_API_URL"],
            namespace=e["KARYON_NAMESPACE"], nodeId=e["KARYON_NODE_ID"], image=e["KARYON_VERIFY_IMAGE"],
            httpPort=int(e["HTTP_PORT"]), raftPort=int(e["RAFT_PORT"]), upPid=int(e["UP_PID"]),
            kernel=os.uname().release, distro=platform.freedesktop_os_release()["PRETTY_NAME"],
            fsType=sys.argv[1], karyonVersion=sys.argv[2], startedAtUtc=e["started_at"])
Path(e["RUN_DIR"], "meta.json").write_text(json.dumps(meta, separators=(",", ":")) + "\n")
PY
    cp -- "$RUN_DIR/meta.json" "$EVIDENCE_DIR/run-meta.json"
    cat -- "$RUN_DIR/meta.json"
}

launch_failed() {
    local rc=$1
    trap - EXIT INT TERM HUP
    set +e
    if [[ -f $RUN_DIR/logs/karyon-up.log ]]; then
        cp -- "$RUN_DIR/logs/karyon-up.log" "$EVIDENCE_DIR/launch-failed.log"
    fi
    cleanup >&2
    exit "$rc"
}

launch() {
    local live_pid tokens started_at
    if [[ -f $RUN_DIR/pids ]]; then
        while read -r live_pid || [[ -n $live_pid ]]; do
            if [[ $live_pid =~ ^[1-9][0-9]*$ ]] && kill -0 "$live_pid" 2>/dev/null; then
                die "PID $live_pid is alive; run cleanup --run-id $RUN_ID or choose a new --run-id"
            fi
        done <"$RUN_DIR/pids"
    fi
    if [[ -d $RUN_DIR ]]; then
        (cleanup) >&2
        [[ ! -e $RUN_DIR ]] || die "stale run could not be cleaned up: $RUN_DIR"
    fi
    if (( !skip_build )) || [[ ! -x $KARYON_BIN ]]; then build >&2; fi

    private_dir "$run_root" create 022
    prepare_evidence
    private_dir "$RUN_DIR" create
    trap 'launch_failed "$?"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
    mkdir -- "$RUN_DIR/s" "$RUN_DIR/logs"
    export started_at
    started_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    KARYON_VERIFY_IMAGE=local/verify:1
    make_image
    "$KARYON_BIN" image load "$RUN_DIR/verify-image.tar" --image-ref "$KARYON_VERIFY_IMAGE" \
        --state-dir "$RUN_DIR/s" >&2
    KARYON_ADMIN_KEY=verify-admin-$(python3 -c 'import secrets; print(secrets.token_hex(12))')
    tokens=$("$KARYON_BIN" token create --namespace "$KARYON_NAMESPACE" --label "verify-$RUN_ID" \
        --state-dir "$RUN_DIR/s" | python3 -c '
import json, sys
record = json.load(sys.stdin)
token, key_id = record["token"], record["record"]["keyId"]
if not all(isinstance(v, str) and v and not any(c.isspace() for c in v) for v in (token, key_id)):
    sys.exit("token create returned an invalid token or key ID")
print(token, key_id)')
    read -r KARYON_API_KEY KARYON_API_KEY_ID <<<"$tokens"
    read -r HTTP_PORT RAFT_PORT < <(python3 - <<'PY'
import socket
with socket.socket() as http, socket.socket() as raft:
    for sock in (http, raft):
        sock.bind(("127.0.0.1", 0))
    print(http.getsockname()[1], raft.getsockname()[1])
PY
    )
    KARYON_API_URL="http://127.0.0.1:$HTTP_PORT"
    KARYON_SERVER=$KARYON_API_URL
    KARYON_NODE_ID="verify-node-$RUN_ID"
    KARYON_BIN_SHA256=$(binary_sha)
    (
        umask 022
        exec "$KARYON_BIN" up --listen "127.0.0.1:$HTTP_PORT" --raft-listen "127.0.0.1:$RAFT_PORT" \
            --state-dir "$RUN_DIR/s" --node-id "$KARYON_NODE_ID" --api-key "$KARYON_ADMIN_KEY"
    ) 9>&- </dev/null >"$RUN_DIR/logs/karyon-up.log" 2>&1 &
    UP_PID=$!
    printf '%s\n' "$UP_PID" >"$RUN_DIR/pids"
    if [[ -r /proc/$UP_PID/stat ]]; then
        # Strip the parenthesized comm field before counting kernel stat fields.
        awk -v pid="$UP_PID" '{ sub(/^.*\) /,""); print pid, $20 }' "/proc/$UP_PID/stat" \
            >"$RUN_DIR/pid-start" || :
    fi
    save_env
    wait_ready
    write_meta
    trap - EXIT INT TERM HUP
}

exec_capture() {
    local dir="$EVIDENCE_DIR/$feature" capture prefix rc suffix
    mkdir -p -- "$dir"
    # Each manifest row retains its own files even when a step is retried.
    capture=$(mktemp -d -- "$dir/.capture.XXXXXXXX")
    prefix="$capture/$step"
    {
        printf '%q' "$1"
        if (($# > 1)); then printf ' %q' "${@:2}"; fi
        printf '\n'
    } >"$prefix.cmd"
    if ( "$@" ) >"$prefix.stdout" 2>"$prefix.stderr"; then rc=0; else rc=$?; fi
    printf '%d\n' "$rc" >"$prefix.rc"
    (
        flock -x 8
        for suffix in cmd stdout stderr rc; do
            ln -fT -- "$prefix.$suffix" "$dir/$step.$suffix" 2>/dev/null ||
                cp --remove-destination -- "$prefix.$suffix" "$dir/$step.$suffix"
        done
        python3 - "$feature" "$step" "$rc" "$prefix" <<'PY'
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import sys

feature, step, rc, prefix = sys.argv[1:]
entry = dict(timestampUtc=datetime.now(timezone.utc).isoformat(), runId=os.environ["RUN_ID"],
             feature=feature, step=step, exitCode=int(rc), cmdFile=prefix + ".cmd",
             stdoutFile=prefix + ".stdout", stderrFile=prefix + ".stderr")
with (Path(os.environ["EVIDENCE_DIR"]) / "manifest.jsonl").open("a") as file:
    fcntl.flock(file, fcntl.LOCK_EX)
    file.write(json.dumps(entry, separators=(",", ":")) + "\n")
    file.flush()
PY
    ) 8<"$dir"
    cat -- "$prefix.stdout"
    cat -- "$prefix.stderr" >&2
    return "$rc"
}

main() {
    local action=${1:-help}
    case $action in help|-h|--help) usage; return 0 ;; esac
    [[ $(uname -s) == Linux && $EUID == 0 ]] || die 'run this command as root on Linux (or WSL2)'
    shift
    if [[ $action == build ]]; then
        (($# == 0)) || die 'build takes no arguments'
        configure_build
        build
        return
    fi
    case $action in launch|doctor|exec-capture|host-check|cleanup) ;; *) die "unknown command: $action" ;; esac
    unset HOST_RECORDED_PIDS HOST_CAPSULE_IDS HOST_PID_START
    # EXIT traps can run after Bash unwinds locals on an errexit path.
    RUN_ID=''
    local feature='' step='' skip_build=0 strict=0 save='' has_command=0
    local KARYON_NAMESPACE=verify-ns
    while (($#)); do
        case "$1" in
            --run-id|--feature|--step|--namespace)
                (($# >= 2)) || die "$1 needs a value"
                case "$action/$1" in
                    */--run-id) RUN_ID=$2 ;;
                    launch/--namespace) KARYON_NAMESPACE=$2 ;;
                    exec-capture/--feature) feature=$2 ;;
                    exec-capture/--step) step=$2 ;;
                    *) die "unexpected $1 for $action" ;;
                esac
                shift 2 ;;
            --skip-build) [[ $action == launch ]] || die "unexpected $1"; skip_build=1; shift ;;
            --save) [[ $action == doctor ]] || die "unexpected $1"; save=--save; shift ;;
            --strict-global) [[ $action == host-check ]] || die "unexpected $1"; strict=1; shift ;;
            --) [[ $action == exec-capture ]] || die "unexpected $1"; has_command=1; shift; break ;;
            *) die "unexpected argument: $1" ;;
        esac
    done
    valid_id "$RUN_ID" 'run ID'
    run_paths
    case $action in
        launch)
            [[ -n $KARYON_NAMESPACE ]] || die 'namespace must not be empty'
            configure_build
            lock_run
            launch ;;
        doctor)
            load_env
            if [[ -n $save ]]; then doctor --save; else doctor; fi ;;
        exec-capture)
            valid_id "$feature" feature
            valid_id "$step" step
            ((has_command && $# > 0)) || die 'exec-capture needs -- followed by a command'
            load_env
            exec_capture "$@" ;;
        host-check) host_resources check "$strict" ;;
        cleanup) lock_run; cleanup ;;
    esac
}

main "$@"

