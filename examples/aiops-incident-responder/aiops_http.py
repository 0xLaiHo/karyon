"""Shared loopback HTTP plumbing for the two independent processes."""

import hmac
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sdks/python"))
from karyon import KaryonAPIError, KaryonClient


def control_client(*, authenticated=True):
    urls = os.getenv("KARYON_URL", os.getenv("KARYON_API_URL", "http://127.0.0.1:7788"))
    return KaryonClient(urls.split(","), os.getenv("KARYON_NAMESPACE", "default"),
                        api_key=os.getenv("KARYON_API_KEY") if authenticated else None,
                        ca_cert_path=os.getenv("KARYON_CA_CERT"))


def required(name):
    value = os.getenv(name)
    if not value:
        raise SystemExit(f"Set {name} before starting.")
    return value


def signature(secret, body, prefix="sha256="):
    return prefix + hmac.new(secret.encode(), body, "sha256").hexdigest()


def local_server(port, routes, limit=16384):
    class Handler(BaseHTTPRequestHandler):
        timeout = 10

        def log_message(self, *args):
            pass  # Keep URLs, headers and alert content out of access logs.

        def dispatch(self):
            if self.path not in routes:
                return 404, {"error": "unknown route"}
            if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length", [])) != 1:
                return 411, {"error": "one Content-Length required"}
            length = int(self.headers["Content-Length"])
            if not 0 < length <= limit:
                return 413, {"error": f"expected 1..{limit} bytes"}
            body = self.rfile.read(length)
            if len(body) != length:
                raise ValueError("incomplete body")
            return routes[self.path](self.headers, body)

        def do_POST(self):
            try:
                status, result = self.dispatch()
            except (ValueError, RecursionError):
                status, result = 400, {"error": "invalid request body"}
            except KaryonAPIError as error:
                status = error.status_code if 400 <= error.status_code < 500 else 502
                result = {"error": f"Control returned HTTP {error.status_code}"}
            except Exception as error:
                # Includes SDK transport problems. Never leak keys or payloads.
                status, result = 502, {"error": f"request failed ({type(error).__name__})"}
            if status >= 400:
                print(status, result["error"], file=sys.stderr, flush=True)
            raw = json.dumps(result).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)
