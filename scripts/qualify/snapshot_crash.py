#!/usr/bin/env python3
"""Crash a disposable Karyon lab follower inside SnapshotDiskStore::publish.

Linux root, pidfd and fanotify permission events are required. Run --preflight
on each test host first. No production failpoint or binary changes are needed.
"""
import argparse
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import struct
import subprocess
import tempfile
import time
from contextlib import contextmanager


# linux/fanotify.h, plain metadata records (no FID/PIDFD extensions).
FAN_CLOEXEC, FAN_NONBLOCK, FAN_CLASS_CONTENT = 1, 2, 4
FAN_MARK_ADD, FAN_MARK_ONLYDIR = 1, 8
FAN_OPEN_PERM, FAN_ONDIR, FAN_ALLOW = 0x10000, 0x40000000, 1
RECORD = struct.Struct("=IBBHQii")


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


@contextmanager
def directory_gate(root):
    """Mark only the directory inode, never its children or the whole mount."""
    libc = ctypes.CDLL(None, use_errno=True)
    group = libc.fanotify_init(FAN_CLOEXEC | FAN_NONBLOCK | FAN_CLASS_CONTENT,
                               os.O_RDONLY | os.O_CLOEXEC)
    if group < 0:
        raise OSError(ctypes.get_errno(), "fanotify_init needs CAP_SYS_ADMIN")
    try:
        mask = ctypes.c_uint64(FAN_OPEN_PERM | FAN_ONDIR)
        if libc.fanotify_mark(group, FAN_MARK_ADD | FAN_MARK_ONLYDIR, mask,
                              -100, os.fsencode(root)) < 0:
            raise OSError(ctypes.get_errno(), "fanotify_mark failed")
        yield group
    finally:
        # On all errors the kernel releases any pending permission requests.
        os.close(group)


def publication(root, pid):
    # At the first directory sync the data file has its final name and
    # publish() still owns the *open* temporary JSON index. No directory
    # traversal of the gated inode or network/service calls in this section.
    for handle in Path(f"/proc/{pid}/fd").iterdir():
        try:
            tmp = Path(os.readlink(handle))
            if tmp.parent != root or not tmp.name.startswith(".tmp"):
                continue
            stat = handle.stat()
            if not 0 < stat.st_size <= 8 * 1024 * 1024 or not handle.samefile(tmp):
                continue
            with handle.open("rb") as stream:
                if stream.read(1) != b"{":
                    continue
                stream.seek(0)
                index = json.load(stream)
            delta = index.get("delta")
            if delta is None:
                digest = bytes(index["sha256"]).hex()
                data = root / f"generation-{digest}.zst"
            else:
                digest = bytes(delta["patch_sha256"]).hex()
                data = root / f"delta-{digest}.bin"
            if len(digest) != 64 or not index.get("meta") or not data.is_file():
                continue
            old = (root / "current.manifest.json").read_bytes()
            if json.loads(old)["meta"] == index["meta"]:
                continue
            return tmp, stat.st_ino, data, digest, old, index
        except (FileNotFoundError, UnicodeDecodeError, json.JSONDecodeError):
            continue
    return None


def interrupt(root, pid, seconds, armed, authorized):
    """Kill exactly the watched process while its directory open is pending."""
    root = root.resolve(strict=True)
    require(pid > 1 and pid != os.getpid(), "invalid test process")
    pidfd = os.pidfd_open(pid)
    try:
        with directory_gate(root) as group:
            armed()
            deadline = time.monotonic() + seconds
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError("no snapshot publication observed")
                readable = select.select([group, pidfd], [], [], left)[0]
                require(pidfd not in readable, "target exited before injection")
                if group not in readable:
                    continue
                try:
                    record = os.read(group, RECORD.size)
                except BlockingIOError:
                    continue
                size, version, _, header, mask, fd, owner = RECORD.unpack(record)
                require(fd >= 0, "fanotify queue overflow")
                try:
                    require(version == 3 and size == header == RECORD.size
                            and mask & FAN_OPEN_PERM, "unexpected fanotify record")
                    if owner != pid or not os.path.samefile(fd, root):
                        continue
                    candidate = publication(root, pid)
                    if candidate is None:
                        continue
                    require(authorized(), "lost evidence of follower identity")
                    signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                    killed_ms = time.time_ns() // 1_000_000
                    break
                finally:
                    try:
                        os.write(group, struct.pack("=iI", fd, FAN_ALLOW))
                    except OSError as error:
                        if error.errno != errno.ENOENT:  # killed task canceled its open
                            raise
                    finally:
                        os.close(fd)
        require(select.select([pidfd], [], [], 5)[0], "target survived injection")
    finally:
        os.close(pidfd)
    tmp, inode, data, digest, old, index = candidate
    require((root / "current.manifest.json").read_bytes() == old,
            "manifest advanced before crash")
    require(tmp.stat().st_ino == inode and json.loads(tmp.read_bytes()) == index,
            "staged manifest changed")
    with data.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == digest,
                "published data does not match staged manifest")
    return dict(temp=tmp.name, inode=inode, size=data.stat().st_size,
                staged=[[tmp.name, inode]], data=data.name, boundary="before-manifest-rename",
                old_meta=json.loads(old)["meta"], pending_meta=index["meta"],
                signal_ms=killed_ms)


def preflight():
    # Exercise the kernel path without sending a signal or touching a server.
    with tempfile.TemporaryDirectory() as tmp:
        child = None
        try:
            with directory_gate(tmp) as group:
                child = subprocess.Popen([
                    "python3", "-c",
                    "import os, sys; os.close(os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY))",
                    tmp,
                ])
                require(select.select([group], [], [], 2)[0], "directory open event timed out")
                size, version, _, header, mask, fd, owner = RECORD.unpack(
                    os.read(group, RECORD.size))
                require(fd >= 0, "fanotify queue overflow")
                try:
                    require(version == 3 and size == header == RECORD.size
                            and mask & FAN_OPEN_PERM, "unexpected fanotify record")
                    require(owner == child.pid and os.path.samefile(fd, tmp),
                            "unexpected directory open")
                    os.write(group, struct.pack("=iI", fd, FAN_ALLOW))
                finally:
                    os.close(fd)
                require(child.wait(timeout=2) == 0, "directory open failed")
        finally:
            # Close the group before reaping a child blocked on a permission event.
            if child is not None and child.poll() is None:
                child.kill()
                child.wait()
        pidfd = os.pidfd_open(os.getpid())
        try:
            signal.pidfd_send_signal(pidfd, 0)
        finally:
            os.close(pidfd)
    print("fanotify and pidfd available", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preflight", action="store_true")
    if parser.parse_args().preflight:
        preflight()
        return
    # Only the disposable, systemd-managed GCE lab provides control.py.
    import control as lab

    def service_pid():
        return int(subprocess.check_output(
            ["systemctl", "show", "-p", "MainPID", "--value", lab.svc], timeout=4))

    require(lab.me in lab.controls and os.geteuid() == 0, "not a control node")
    pid = service_pid()
    binary = Path("/usr/local/bin/karyon")
    root = lab.state / f"raft-node-{lab.me[-1]}" / "snapshots"
    proc = Path(f"/proc/{pid}")
    before = lab.view(lab.me)
    require(pid > 1 and (proc / "exe").samefile(binary)
            and not before["is_leader"] and before["leader"] in (1, 2, 3)
            and before["leader"] != int(lab.me[-1]), "target is not a follower")
    prior = json.loads((root / "current.manifest.json").read_bytes())["meta"]
    lab.log("watch", pid=pid, metadata=prior.get("last_log_id"))
    proof = interrupt(root, pid, 62, lambda: None, lambda: (proc / "exe").samefile(binary))
    lab.log("killed", pid=pid, **proof)
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        time.sleep(.25)
        new_pid = service_pid()
        if new_pid <= 1 or new_pid == pid:
            continue
        try:
            info = lab.view(lab.me)
        except Exception:
            continue
        if info["applied"] < before["applied"]:
            continue
        require(info["id"] == before["id"] and info["term"] == before["term"]
                and info["leader"] == before["leader"] and not info["is_leader"]
                and Path(f"/proc/{new_pid}/exe").samefile(binary), "unexpected recovery")
        current = json.loads((root / "current.manifest.json").read_bytes())["meta"]
        lab.log("recovered", pid=new_pid, view=info, unchanged=current == proof["old_meta"])
        return
    raise RuntimeError("snapshot recovery timeout")


if __name__ == "__main__":
    main()
