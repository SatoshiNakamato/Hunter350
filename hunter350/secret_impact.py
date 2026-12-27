"""Minimal, non-destructive impact proof for leaked credentials.

A reported key alone is a low-severity disclosure that rarely gets paid. This
module demonstrates consequence instead - what an attacker could do with the
found credential - using the least access necessary:

- Static classification is always safe and stores only a SHA-256 fingerprint.
- Optional Tier 1 validation is disabled by default. It requires an explicit
  operator acknowledgement and an exact allowlist of researcher-owned synthetic
  endpoints; each endpoint is checked against current program scope by caller.
- No credential is ever sent to a third-party provider API. Response bodies are
  never read or retained; only HTTP status metadata is observed.

The raw credential is ephemeral and never written to results, logs or research
memory. HUNTER350_SECRET_IMPACT_PROOF defaults to off.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request

from .safe_http import safe_https_opener


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

MAX_TIER1_ENDPOINTS = 3

_SECRET_TOKEN_RE = re.compile(
    r"(?i)(bearer\s+)[^\s'\"]+|\b(?:sk|rk|xox[baprs]|ghp|gho|ghu|ghs|ghr|AKIA|ASIA)"
    r"[A-Za-z0-9_\-]{6,}\b|\bgithub_pat_[A-Za-z0-9_]{6,}\b"
)

_FAMILY_PATTERNS = [
    ("stripe_live", re.compile(r"^(?:sk|rk)_live_[A-Za-z0-9]{8,}$")),
    ("slack", re.compile(r"^xox[baprs]-[A-Za-z0-9\-]{10,}$")),
    ("github", re.compile(r"^(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}$|^github_pat_[A-Za-z0-9_]{20,}$")),
    ("openai", re.compile(r"^sk-(?!ant-)[A-Za-z0-9_\-]{20,}$")),
    ("aws_access_key_id", re.compile(r"^(?:AKIA|ASIA)[A-Z0-9]{16}$")),
]

# Provider families are classified for triage only. Their APIs are never contacted.
_FAMILY_PATTERNS = [
    ("stripe_live", re.compile(r"^(?:sk|rk)_live_[A-Za-z0-9]{8,}$")),
    ("slack", re.compile(r"^xox[baprs]-[A-Za-z0-9\\-]{10,}$")),
    ("github", re.compile(r"^(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}$|^github_pat_[A-Za-z0-9_]{20,}$")),
    ("openai", re.compile(r"^sk-(?!ant-)[A-Za-z0-9_\\-]{20,}$")),
    ("aws_access_key_id", re.compile(r"^(?:AKIA|ASIA)[A-Z0-9]{16}$")),
]

def key_sha256(value: str) -> str:
    return hashlib.sha256((value or "").encode()).hexdigest()


def classify(value: str) -> str:
    candidate = (value or "").strip()
    for family, pattern in _FAMILY_PATTERNS:
        if pattern.match(candidate):
            return family
    return ""


def _redact(text: str, value: str) -> str:
    if value:
        text = text.replace(value, "[REDACTED]")
    return _SECRET_TOKEN_RE.sub("[REDACTED]", text)


def _probe_disabled() -> bool:
    """Live credential validation is opt-in, never enabled by default."""
    return os.getenv("HUNTER350_SECRET_IMPACT_PROOF", "off").strip().lower() not in {
        "on", "1", "true", "yes",
    }


def _synthetic_fixture_acknowledged() -> bool:
    return os.getenv("HUNTER350_SECRET_IMPACT_SYNTHETIC_FIXTURE_ACK", "").strip() == (
        "I_OWN_OR_HAVE_WRITTEN_PERMISSION"
    )


def _synthetic_endpoint_allowlist() -> set[str]:
    """Parse exact HTTPS endpoints explicitly designated for synthetic test data."""
    raw = os.getenv("HUNTER350_SECRET_IMPACT_SYNTHETIC_ENDPOINTS_JSON", "")
    try:
        values = json.loads(raw)
    except (TypeError, ValueError):
        return set()
    if not isinstance(values, list) or len(values) > 20:
        return set()
    allowed = set()
    for value in values:
        if not isinstance(value, str):
            continue
        try:
            allowed.add(_safe_read_url(value))
        except ValueError:
            continue
    return allowed


def _safe_read_url(url: str) -> str:
    parts = urlsplit((url or "").strip())
    if parts.scheme != "https" or parts.username or parts.password:
        raise ValueError("BLOCKED_URL")
    if not parts.hostname or parts.port not in (None, 443):
        raise ValueError("BLOCKED_URL")
    return parts._replace(fragment="").geturl()


def _send(
    url: str, method: str, value: str, header: str, timeout: int,
    authorization_check=None,
) -> dict:
    if authorization_check is None:
        return {"status": -1, "error": "AUTHORIZATION_GUARD_REQUIRED"}
    try:
        if not authorization_check():
            return {"status": -1, "error": "AUTHORIZATION_REVOKED"}
    except Exception:  # noqa: BLE001 - authorization uncertainty must fail closed
        return {"status": -1, "error": "AUTHORIZATION_CHECK_FAILED"}
    headers = {} if value == "" else {
        header: ("Bearer " + value) if header == "Authorization" else value
    }
    request = Request(url, headers=headers, method=method)
    try:
        with safe_https_opener(request.full_url, _NoRedirect()).open(
            request, timeout=timeout
        ) as response:
            status = int(getattr(response, "status", 200) or 200)
    except HTTPError as exc:
        status = int(exc.code)
    except Exception as exc:  # noqa: BLE001 - transport boundary
        return {"status": -1, "error": _redact(f"{type(exc).__name__}: {exc}", value)[:160]}
    # Do not read response bodies: even a GET response may contain customer data.
    return {"status": status, "response_body_read": False}



def _tier1(value: str, endpoints: list[str], timeout: int, authorization_check) -> dict:
    rows, accepted = [], []
    for raw_url in endpoints[:MAX_TIER1_ENDPOINTS]:
        try:
            url = _safe_read_url(raw_url)
        except ValueError:
            continue
        anonymous = _send(url, "GET", "", "Authorization", timeout, authorization_check)
        bearer = _send(url, "GET", value, "Authorization", timeout, authorization_check)
        x_api = None
        if bearer.get("status") in (401, 403):
            x_api = _send(url, "GET", value, "X-API-Key", timeout, authorization_check)
        key_status = bearer.get("status")
        if x_api and x_api.get("status") in range(200, 300):
            key_status = x_api.get("status")
        anon_status = anonymous.get("status")
        row = {
            "url": url.split("?", 1)[0].split("#", 1)[0],
            "anonymous_status": anon_status,
            "key_status": key_status,
        }
        rows.append(row)
        if key_status in range(200, 300) and anon_status in (401, 403, 404):
            accepted.append(url)
    return {"rows": rows, "accepted_endpoints": accepted}


def prove_key_impact(
    value: str, in_scope_endpoints: list[str] | None = None, *, timeout: int = 20,
    authorization_check=None,
) -> dict:
    """Classify a key; optionally validate only against explicitly allowlisted synthetic endpoints."""
    value = (value or "").strip()
    if not value:
        return {"status": "NO_INPUT"}
    base = {
        "key_sha256": key_sha256(value),
        "key_persisted": False,
        "family": classify(value) or "unknown_first_party",
        "read_only": True,
    }
    if _probe_disabled():
        return {**base, "status": "SKIPPED_DISABLED", "impact_observed": False}
    if not _synthetic_fixture_acknowledged():
        return {
            **base, "status": "SKIPPED_SYNTHETIC_FIXTURE_ACK_REQUIRED",
            "impact_observed": False,
        }
    if authorization_check is None:
        return {
            **base, "status": "SKIPPED_AUTHORIZATION_GUARD_REQUIRED",
            "impact_observed": False,
        }
    allowed = _synthetic_endpoint_allowlist()
    selected = []
    for raw_url in in_scope_endpoints or []:
        try:
            url = _safe_read_url(str(raw_url))
        except ValueError:
            continue
        if url in allowed and url not in selected:
            selected.append(url)
    if not selected:
        return {
            **base, "status": "SKIPPED_NO_SYNTHETIC_ENDPOINT_ALLOWLIST",
            "impact_observed": False,
        }
    tier1 = _tier1(value, selected[:MAX_TIER1_ENDPOINTS], timeout, authorization_check)
    demonstrated = bool(tier1.get("accepted_endpoints"))
    return {
        **base,
        "status": "IMPACT_DEMONSTRATED" if demonstrated else "NO_ACCESS_DEMONSTRATED",
        "impact_observed": demonstrated,
        "requests_made": len(tier1.get("rows", [])) * 2,
        "tier1_synthetic_in_scope": tier1,
        "third_party_validation": "DISABLED_OUT_OF_SCOPE",
    }
