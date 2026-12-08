"""Low-rate, non-destructive observations on explicitly allowlisted hosts."""
from __future__ import annotations

import json
import os
import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .findings import STOP_EVENT

SENSITIVE_HEADERS = {"set-cookie", "authorization", "proxy-authorization"}


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Never follow a redirect to a hostname outside the explicit allowlist.
        return None


def _safe_headers(headers) -> dict:
    return {k: ("[REDACTED]" if k.lower() in SENSITIVE_HEADERS else v) for k, v in headers.items()}


def observe(host: str, timeout: int = 12) -> dict:
    url = f"https://{host}/"
    request = Request(url, headers={"User-Agent": "Hunter-350/0.1 security research", "Accept": "text/html,application/json"})
    started = time.monotonic()
    opener = build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as response:
            status = response.status
            headers = _safe_headers(response.headers)
    except HTTPError as exc:
        status = exc.code
        headers = _safe_headers(exc.headers)
    except (URLError, TimeoutError, socket.timeout, ssl.SSLError) as exc:
        return {"target": host, "error": type(exc).__name__, "observed_at": datetime.now(timezone.utc).isoformat()}
    return {
        "target": host, "url": url, "status": status, "headers": headers,
        "body_bytes_collected": 0,
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "observed_at": datetime.now(timezone.utc).isoformat(),
    }


def run_cycle(hosts: list[str], timeout: int, delay: float, evidence_path: str) -> bool:
    """Return True when stopped by a finding; no further hosts are touched."""
    os.makedirs(os.path.dirname(evidence_path), exist_ok=True)
    for host in hosts:
        if STOP_EVENT.is_set():
            return True
        item = observe(host, timeout)
        with open(evidence_path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(item, sort_keys=True) + "\\n")
        if STOP_EVENT.is_set():
            return True
        time.sleep(delay)
    return STOP_EVENT.is_set()
