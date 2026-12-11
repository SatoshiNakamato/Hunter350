"""Self-hosted loopback fixture contract service for Hunter350.

This service exercises the fixture adapter protocol using synthetic, deterministic
records. It does NOT emulate real vulnerabilities and its output is never a finding.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .class_validators import CLASS_SPECS

HOST = "127.0.0.1"
PORT = 8765
PATH = "/__hunter350__/v1/validate"
MAX_REQUEST_BYTES = 4096


class _FixtureHandler(BaseHTTPRequestHandler):
    server_version = "Hunter350Fixture/1.0"
    sys_version = ""

    def log_message(self, fmt: str, *args: Any) -> None:
        # Keep synthetic fixture traffic out of normal worker logs.
        return

    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self._send(200, {"status": "ok", "mode": "synthetic_contract_self_test"})
            return
        self._send(404, {"error": "not_found"})

    def do_POST(self) -> None:
        if self.path != PATH:
            self._send(404, {"error": "not_found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send(400, {"error": "invalid_content_length"})
            return
        if length <= 0 or length > MAX_REQUEST_BYTES:
            self._send(413, {"error": "request_size_rejected"})
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send(400, {"error": "invalid_json"})
            return
        if not isinstance(payload, dict):
            self._send(400, {"error": "invalid_payload"})
            return
        kind = str(payload.get("class") or "")
        token = str(payload.get("correlation_token") or "")
        if (kind not in CLASS_SPECS or not token.startswith("h350-fixture-")
                or payload.get("data_policy") != "synthetic_only"
                or payload.get("execution_policy") != "fixture_local_only"):
            self._send(400, {"error": "fixture_contract_rejected"})
            return

        # This intentionally satisfies only the adapter's evidence-schema contract.
        # It is not evidence that a vulnerability exists or that a class validator
        # can exploit/confirm a real target.
        evidence = {field: True for field in CLASS_SPECS[kind].evidence}
        self._send(200, {
            "status": "FIXTURE_CONTRACT_RESPONSE",
            "mode": "synthetic_contract_self_test",
            "correlation_token": token,
            "researcher_owned_test_data": True,
            "reproducible": True,
            "evidence": evidence,
            "evidence_artifact": f"synthetic://hunter350/contract/{kind}",
            "impact_statement": "Synthetic fixture contract only; no vulnerability or live-target impact asserted.",
        })


_server: ThreadingHTTPServer | None = None
_thread: threading.Thread | None = None
_lock = threading.Lock()


def start_fixture_service() -> str:
    """Start once, bound strictly to IPv4 loopback; return the local base URL."""
    global _server, _thread
    with _lock:
        if _server is None:
            _server = ThreadingHTTPServer((HOST, PORT), _FixtureHandler)
            _server.daemon_threads = True
            _thread = threading.Thread(
                target=_server.serve_forever, name="hunter350-fixture", daemon=True
            )
            _thread.start()
        return f"http://{HOST}:{PORT}"


def stop_fixture_service() -> None:
    """Stop the service; intended for tests and orderly shutdown."""
    global _server, _thread
    with _lock:
        server, thread = _server, _thread
        _server = None
        _thread = None
    if server is not None:
        server.shutdown()
        server.server_close()
    if thread is not None and thread.is_alive():
        thread.join(timeout=2)
