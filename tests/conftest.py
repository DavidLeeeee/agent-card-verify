from __future__ import annotations

import http.server
import json
import ssl
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any, ClassVar

import pytest

FIXTURES = Path(__file__).parent / "fixtures"
SERVER_CERT = str(FIXTURES / "server-cert.pem")
SERVER_KEY = str(FIXTURES / "server-key.pem")
# Computed independently with: openssl x509 -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256
PINS = {
    "server": "sha256//5hOyOzZ096L7CMf3z05D4HFv9fslLljyCSgFNcSRmCo=",
    "other": "sha256//ti8/MJYabdAwgk9exozJPEHFtEmHy97se7v+BmbdgE0=",
    "rsa": "sha256//V026Y33802EAZQoDzUJf9PAeaClqKY6dN4ecTF8ZNF0=",
}
CARD: dict[str, Any] = {"name": "Billing agent", "url": "https://billing.example", "skills": [{"id": "refund"}]}


def der(name: str) -> bytes:
    return ssl.PEM_cert_to_DER_cert((FIXTURES / f"{name}-cert.pem").read_text())


class Handler(http.server.BaseHTTPRequestHandler):
    routes: ClassVar[dict[str, bytes]] = {
        "/.well-known/agent-card.json": json.dumps(CARD).encode(),
        "/big": b"x" * (300 * 1024),
        "/notjson": b"{not json",
        "/array": b"[1, 2]",
    }

    def do_GET(self) -> None:
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = self.routes.get(self.path)
        self.send_response(200 if body is not None else 404)
        self.send_header("Content-Length", str(len(body or b"")))
        self.end_headers()
        self.wfile.write(body or b"")

    def log_message(self, *args: Any) -> None:
        pass


class QuietServer(http.server.ThreadingHTTPServer):
    def handle_error(self, request: Any, client_address: Any) -> None:
        pass  # clients in these tests drop connections on purpose (size limit, rejected certificate)


def _serve(tls: bool) -> Iterator[str]:
    httpd = QuietServer(("127.0.0.1", 0), Handler)
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(SERVER_CERT, SERVER_KEY)
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"{'https' if tls else 'http'}://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture
def tls_server() -> Iterator[str]:
    yield from _serve(True)


@pytest.fixture
def plain_server() -> Iterator[str]:
    yield from _serve(False)
