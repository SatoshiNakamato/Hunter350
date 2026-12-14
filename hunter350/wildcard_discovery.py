"""Passive wildcard-host discovery using paginated Certificate Transparency data.

Only names returned by the CT index are candidates. Every candidate is checked
against the exact wildcard scope pattern before it is added to the active target
inventory. This module never resolves or connects to discovered target hosts.
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request

from .safe_http import safe_https_opener

API_URL = "https://api.certspotter.com/v1/issuances"
USER_AGENT = "Hunter-350/1.0 (passive-scope-discovery)"
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
DEFAULT_TIMEOUT = 20


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _root_domain(wildcard_identifier: str) -> str:
    value = str(wildcard_identifier or "").strip()
    if not value.startswith("*.") or value.count("*") != 1 or "/" in value:
        raise ValueError("A single-label wildcard domain is required")
    root = value[2:].rstrip(".").lower()
    try:
        root = root.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Invalid wildcard domain") from exc
    labels = root.split(".")
    if (len(root) > 253 or len(labels) < 2
            or any(not label or len(label) > 63
                   or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
                   for label in labels)):
        raise ValueError("Invalid wildcard domain")
    return root


def _normalize_candidate(value: str, root: str) -> str | None:
    candidate = str(value or "").strip().rstrip(".").lower()
    if not candidate or candidate.startswith("*.") or "*" in candidate:
        return None
    try:
        candidate = candidate.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    if len(candidate) > 253 or candidate == root or not candidate.endswith("." + root):
        return None
    labels = candidate.split(".")
    if any(not label or len(label) > 63
           or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
           for label in labels):
        return None
    return candidate


def _retry_after(headers) -> int:
    raw = headers.get("Retry-After", "300") if headers else "300"
    try:
        return max(1, min(int(raw), 86400))
    except (TypeError, ValueError):
        return 300


def discover_wildcard_hosts(
    wildcard_identifier: str,
    cursor: dict | None = None,
    *,
    timeout: int = DEFAULT_TIMEOUT,
    api_key: str = "",
    authorization_check=None,
) -> dict:
    """Fetch exactly one CT page; persist its opaque issuance ID for continuation.

    An empty page is the only successful end-of-index signal. The saved after-ID
    is retained so later calls poll only for newly indexed certificate issuances.
    """
    root = _root_domain(wildcard_identifier)
    state = cursor if isinstance(cursor, dict) else {}
    after = str(state.get("after") or "").strip()
    retry_until = str(state.get("retry_after_until") or "").strip()
    if retry_until:
        try:
            retry_at = datetime.fromisoformat(retry_until.replace("Z", "+00:00"))
            if retry_at.tzinfo is None:
                retry_at = retry_at.replace(tzinfo=timezone.utc)
            remaining = int((retry_at - datetime.now(timezone.utc)).total_seconds())
            if remaining > 0:
                return {
                    "status": "WAITING_RETRY", "hosts": [], "after": after,
                    "page_complete": state.get("page_complete") is True,
                    "rate_limited": False, "retry_after_seconds": remaining,
                    "retry_after_until": retry_at.astimezone(timezone.utc).isoformat(),
                    "source": "SSLMATE_CERTSPOTTER_CT",
                }
        except (TypeError, ValueError, OverflowError):
            pass
    if os.getenv("HUNTER350_AUTOMATION_APPROVED", "false").strip().lower() != "true":
        return {"status": "BLOCKED_GLOBAL_AUTOMATION_APPROVAL_DISABLED", "hosts": [],
                "after": after, "page_complete": False, "rate_limited": False,
                "source": "SSLMATE_CERTSPOTTER_CT"}
    if callable(authorization_check) and not authorization_check():
        return {"status": "BLOCKED_AUTHORIZATION", "hosts": [], "after": after,
                "page_complete": False, "rate_limited": False,
                "authorization_revoked": True, "source": "SSLMATE_CERTSPOTTER_CT"}
    if len(after) > 128 or any(ord(char) < 33 or ord(char) > 126 for char in after):
        after = ""
    params = [
        ("domain", root),
        ("include_subdomains", "true"),
        ("expand", "dns_names"),
    ]
    if after:
        params.append(("after", after))
    url = API_URL + "?" + urlencode(params)
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
    }
    if str(api_key or "").strip():
        headers["Authorization"] = "Bearer " + str(api_key).strip()
    request = Request(url, headers=headers)
    try:
        with safe_https_opener(url, _NoRedirect()).open(request, timeout=max(5, min(int(timeout), 30))) as response:
            status = int(response.status)
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            retry_after = _retry_after(response.headers)
    except HTTPError as exc:
        status = int(exc.code)
        if status == 429 or status == 503:
            return {
                "status": "RATE_LIMITED", "hosts": [], "after": after,
                "page_complete": False, "rate_limited": True,
                "retry_after_seconds": _retry_after(exc.headers),
                "source": "SSLMATE_CERTSPOTTER_CT",
            }
        return {
            "status": "HTTP_ERROR", "hosts": [], "after": after,
            "page_complete": False, "rate_limited": False,
            "error_code": status, "source": "SSLMATE_CERTSPOTTER_CT",
        }
    except (URLError, OSError, ValueError, TypeError) as exc:
        return {
            "status": "FETCH_ERROR", "hosts": [], "after": after,
            "page_complete": False, "rate_limited": False,
            "error_type": type(exc).__name__, "source": "SSLMATE_CERTSPOTTER_CT",
        }

    if callable(authorization_check) and not authorization_check():
        return {"status": "BLOCKED_AUTHORIZATION", "hosts": [], "after": after,
                "page_complete": False, "rate_limited": False,
                "authorization_revoked": True, "source": "SSLMATE_CERTSPOTTER_CT"}

    if status != 200:
        return {
            "status": "HTTP_ERROR", "hosts": [], "after": after,
            "page_complete": False, "rate_limited": status in {429, 503},
            "retry_after_seconds": retry_after,
            "error_code": status, "source": "SSLMATE_CERTSPOTTER_CT",
        }
    if len(raw) > MAX_RESPONSE_BYTES:
        return {
            "status": "RESPONSE_TOO_LARGE", "hosts": [], "after": after,
            "page_complete": False, "rate_limited": False,
            "source": "SSLMATE_CERTSPOTTER_CT",
        }
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {
            "status": "INVALID_JSON", "hosts": [], "after": after,
            "page_complete": False, "rate_limited": False,
            "source": "SSLMATE_CERTSPOTTER_CT",
        }
    if not isinstance(payload, list):
        return {
            "status": "INVALID_RESPONSE", "hosts": [], "after": after,
            "page_complete": False, "rate_limited": False,
            "source": "SSLMATE_CERTSPOTTER_CT",
        }
    if not payload:
        return {
            "status": "INDEX_CAUGHT_UP", "hosts": [], "after": after,
            "page_complete": True, "rate_limited": False,
            "retry_after_seconds": retry_after,
            "source": "SSLMATE_CERTSPOTTER_CT",
        }

    last_id = str(payload[-1].get("id") or "").strip() if isinstance(payload[-1], dict) else ""
    if not last_id or len(last_id) > 128 or any(ord(char) < 33 or ord(char) > 126 for char in last_id):
        return {
            "status": "INVALID_CURSOR", "hosts": [], "after": after,
            "page_complete": False, "rate_limited": False,
            "source": "SSLMATE_CERTSPOTTER_CT",
        }

    hosts = set()
    for issuance in payload:
        if not isinstance(issuance, dict) or not isinstance(issuance.get("dns_names"), list):
            return {
                "status": "INVALID_ISSUANCE", "hosts": [], "after": after,
                "page_complete": False, "rate_limited": False,
                "source": "SSLMATE_CERTSPOTTER_CT",
            }
        for name in issuance["dns_names"]:
            candidate = _normalize_candidate(name, root)
            if candidate:
                hosts.add(candidate)

    return {
        "status": "PAGE_FETCHED", "hosts": sorted(hosts), "after": last_id,
        "page_complete": False, "rate_limited": False,
        "retry_after_seconds": 0,
        "source": "SSLMATE_CERTSPOTTER_CT",
        "issuances_in_page": len(payload),
    }
