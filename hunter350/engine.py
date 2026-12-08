"""Low-rate, non-destructive observations on explicitly allowlisted hosts."""
from __future__ import annotations

import json
import os
import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .alerts import send_alert

SENSITIVE_HEADERS = {"set-cookie", "authorization", "proxy-authorization"}


def _safe_headers(headers) -> dict:
    return {k: ("[REDACTED]" if k.lower() in SENSITIVE_HEADERS else v) for k, v in headers.items()}


def observe(host: str, timeout: int = 12) -> dict:
    url = f"https://{host}/"
    request = Request(url, headers={"User-Agent": "Hunter-350/0.1 security research", "Accept": "text/html,application/json"})
    started = time.monotonic()
    try:
        with urlopen(request, timeout=timeout) as response:
            status = response.status
            headers = _safe_headers(response.headers)
            # Read no response body; this avoids collecting user/customer content.
            body_bytes = 0
    except HTTPError as exc:
        status = exc.code
        headers = _safe_headers(exc.headers)
        body_bytes = 0
    except (URLError, TimeoutError, socket.timeout, ssl.SSLError) as exc:
        return {"target": host, "error": type(exc).__name__, "observed_at": datetime.now(timezone.utc).isoformat()}
    elapsed = round(time.monotonic() - started, 3)
    return {
        "target": host, "url": url, "status": status, "headers": headers,
        "body_bytes_collected": body_bytes, "elapsed_seconds": elapsed,
        "observed_at": datetime.now(timezone.utc).isoformat(),
    }


def run_cycle(hosts: list[str], timeout: int, delay: float, evidence_path: str) -> bool:
    """Return True when a signal is found; stop immediately after the first signal."""
    os.makedirs(os.path.dirname(evidence_path), exist_ok=True)
    for host in hosts:
        item = observe(host, timeout)
        with open(evidence_path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(item, sort_keys=True) + "\n")
        # This foundation deliberately does not classify generic headers/status as bounty bugs.
        # A signal from a future approved module must use this pause-and-alert path.
        time.sleep(delay)
    return False
