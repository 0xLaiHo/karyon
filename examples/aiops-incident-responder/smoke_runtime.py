"""Offline Docker-save fixture and run-local Control lifecycle for the PR07 smoke tests."""
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import sysconfig
import tarfile
import time
from urllib.request import ProxyHandler, Request, build_opener


def image(destination):
    # Use the host's interpreter and stdlib only. Never package site packages.
    files = {Path("/bin/sh"), Path("/bin/cat"), Path(sys.executable)}
    library = Path(sysconfig.get_path("stdlib"))
    for directory, dirs, names in os.walk(library):
        dirs[:] = [d for d in dirs if d not in {
            "site-packages", "dist-packages", "test", "tests", "__pycache__",
        }]
        files.update(Path(directory, f) for f in names if f.endswith((".py", ".so")))
    for path in list(files):
        if path.suffix == ".py":
            continue
        deps = subprocess.run(["ldd", path], capture_output=True, text=True)
        if "not found" in deps.stdout:
            raise RuntimeError(deps.stdout)
        files.update(Path(p) for p in deps.stdout.split() if p.startswith("/") and Path(p).is_file())

    def add(tar, name, data=None, mode=0o644):
        entry = tarfile.TarInfo(str(name))
        entry.mode = mode
        if data is None:
            entry.type = tarfile.DIRTYPE
            tar.addfile(entry)
        else:
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))

    layer = io.BytesIO()
    with tarfile.open(fileobj=layer, mode="w") as tar:
        directories = {p for f in files for p in f.relative_to("/").parents if str(p) != "."}
        for path in sorted(directories | {Path("workspace"), Path("tmp")}):
            add(tar, path, mode=0o755)
        for path in sorted(files):
            add(tar, path.relative_to("/"), path.read_bytes(), 0o755)
    manifest = [{"Config": "config.json", "RepoTags": ["local/pr07:1"], "Layers": ["layer.tar"]}]
    with tarfile.open(destination, "w") as tar:
        add(tar, "manifest.json", json.dumps(manifest).encode())
        add(tar, "config.json", b'{"config":{"Env":["PATH=/bin:/usr/bin"],"WorkingDir":"/workspace"}}')
        add(tar, "layer.tar", layer.getvalue())
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        print(sock.getsockname()[1])


def control(path, method="GET"):
    headers = {"Authorization": "Bearer " + os.environ["KARYON_API_KEY"]}
    req = Request(os.environ["KARYON_URL"] + "/v1/" + path, method=method, headers=headers)
    with build_opener(ProxyHandler({})).open(req, timeout=5) as response:
        return json.load(response)


def ready(pid, node):
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        os.kill(int(pid), 0)
        try:
            if node in control("nodes")["connectedNodes"]:
                if control(f"nodes/{node}/recovery")["state"] == "available":
                    return
        except OSError:
            pass
        time.sleep(0.1)
    raise TimeoutError(f"Node {node} did not become available")


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["image", destination]:
            image(destination)
        case ["ready", pid, node]:
            ready(pid, node)
        case ["release"]:
            for cap in reversed(control("capsules")):
                if cap["lifecycle"] != "released":
                    control(f"capsules/{cap['capsuleId']}/release", "POST")
        case _:
            raise SystemExit("expected image, ready or release")
