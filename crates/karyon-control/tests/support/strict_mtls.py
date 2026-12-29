"""Verify both certificate chains with the Python standard library and OpenSSL."""

import base64
import socket
import ssl
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def context(protocol, stem):
    ctx = ssl.SSLContext(protocol)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.verify_flags |= ssl.VERIFY_X509_STRICT
    ctx.load_verify_locations(cadata=Path("ca.cert.der").read_bytes())
    cert = Path(stem + ".cert.der").read_bytes()
    key = Path(stem + ".key.der").read_bytes()
    with tempfile.NamedTemporaryFile(dir=".") as pem:
        pem.write(ssl.DER_cert_to_PEM_cert(cert).encode("ascii"))
        pem.write(b"-----BEGIN PRIVATE KEY-----\n")
        pem.write(base64.encodebytes(key))
        pem.write(b"-----END PRIVATE KEY-----\n")
        pem.flush()
        ctx.load_cert_chain(pem.name)
    return ctx


server, client, hostname = sys.argv[1:]
accept = context(ssl.PROTOCOL_TLS_SERVER, server)
connect = context(ssl.PROTOCOL_TLS_CLIENT, client)
left, right = socket.socketpair()
left.settimeout(5)
right.settimeout(5)


def respond():
    with accept.wrap_socket(left, server_side=True) as peer:
        peer.sendall(b"ok")


with ThreadPoolExecutor(max_workers=1) as worker:
    response = worker.submit(respond)
    with connect.wrap_socket(right, server_hostname=hostname) as peer:
        assert peer.recv(2) == b"ok"
    response.result()
