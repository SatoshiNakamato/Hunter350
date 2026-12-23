"""Minimal, non-destructive impact proof for leaked credentials.

A reported key alone is a low-severity disclosure that rarely gets paid. This
module demonstrates consequence instead - what an attacker could do with the
found credential - using the least access necessary:

- Tier 1 (in-scope, always first): replay the credential ONLY against the
  program's own discovered in-scope endpoints, read-only, with an anonymous
  baseline. Key accepted where anonymous is denied = demonstrated impact on
  the target's own surface.
- Tier 2 (recognized third-party families): exactly ONE read-only
  identity/scope request to the issuing service's documented identity
  endpoint, proving the credential is live and what it unlocks. Never
  destructive verbs, never bulk reads, never messages, writes or deletions.
  AWS access key IDs are detected but never probed (proof needs SigV4 with
  the secret half); guidance is returned instead.

The raw credential is ephemeral: it is never written to results, logs or
research memory - only its SHA-256, the family name and redacted response
excerpts leave this module. Kill switch: HUNTER350_SECRET_IMPACT_PROOF=off
disables all probing.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request

from .redaction import redact
from .safe_http import safe_https_opener


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

MAX_BODY_BYTES = 16384
EXCERPT_CHARS = 240
MAX_TIER1_ENDPOINTS = 3
MAX_SECRET_PROBES_PER_BUNDLE = 3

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

# Exactly one documented, side-effect-free identity/scope endpoint per family.
_FAMILY_PROBES = {
    "stripe_live": ("GET", "https://api.stripe.com/v1/account"),
    "slack": ("POST", "https://slack.com/api/auth.test"),
    "github": ("GET", "https://api.github.com/user"),
    "openai": ("GET", "https://api.openai.com/v1/models"),
}

_AWS_GUIDANCE = (
    "AWS access key IDs cannot be verified without the paired secret. Report the "
    "exposure; to demonstrate impact run 'aws sts get-caller-identity' and a minimal "
    "read-only scope check with the paired secret, or escalate as an unverified "
    "credential disclosure."
)


def key_sha256(value: str) -> str:
    return hashlib.sha256((value or "").encode()).hexdigest()


def classify(value: str) -> str:
    candidate = (value or "").strip()
    for family, pattern in _FAMILY_PATTERNS:
        if pattern.match(candidate):
            return family
    return ""


def _redact(text: str, value: str) -> str:
    text = redact(text)
    if value:
        text = text.replace(value, "[REDACTED]")
    return _SECRET_TOKEN_RE.sub("[REDACTED]", text)


def _probe_disabled() -> bool:
    # Static secret indicators remain available, but network proof is opt-in.
    return os.getenv("HUNTER350_SECRET_IMPACT_PROOF", "off").strip().lower() not in {
        "on", "1", "true", "yes",
    }


def _request_authorized(url: str, authorization_check, scope_check) -> bool:
    """Fail closed unless current authorization and exact-URL scope are rechecked."""
    if not callable(authorization_check) or not callable(scope_check):
        return False
    try:
        return authorization_check() is True and scope_check(url) is True
    except Exception:  # noqa: BLE001 - authorization callback is a hard boundary
        return False


def _tier2_enabled() -> bool:
    return os.getenv("HUNTER350_SECRET_IMPACT_TIER2", "off").strip().lower() in {
        "on", "1", "true", "yes",
    }


def _safe_read_url(url: str) -> str:
    try:
        parts = urlsplit((url or "").strip())
        port = parts.port
    except (TypeError, ValueError) as exc:
        raise ValueError("BLOCKED_URL") from exc
    if (parts.scheme.lower() != "https" or not parts.hostname
            or parts.username is not None or parts.password is not None
            or "@" in parts.netloc or port not in (None, 443)):
        raise ValueError("BLOCKED_URL")
    # Discovered query strings can contain session material; probes use only the path.
    return parts._replace(query="", fragment="").geturl()


def _send(url: str, method: str, value: str, header: str, timeout: int, *,
           authorization_check=None, scope_check=None) -> dict:
    if not _request_authorized(url, authorization_check, scope_check):
        return {"status": -1, "error": "AUTHORIZATION_OR_SCOPE_BLOCKED"}
    headers = {} if value == "" else {header: ("Bearer " + value) if header == "Authorization" else value}
    request = Request(url, headers=headers, method=method)
    try:
        with safe_https_opener(request.full_url, _NoRedirect()).open(request, timeout=timeout) as response:
            status = int(getattr(response, "status", 200) or 200)
            body = response.read(MAX_BODY_BYTES)
    except HTTPError as exc:
        status = int(exc.code)
        try:
            body = exc.read(MAX_BODY_BYTES)
        except Exception:  # noqa: BLE001 - error bodies are optional
            body = b""
        finally:
            exc.close()
    except Exception as exc:  # noqa: BLE001 - transport boundary
        return {"status": -1, "error": _redact(f"{type(exc).__name__}: {exc}", value)[:160]}
    if not isinstance(body, bytes):
        body = bytes(body or b"")
    text = body.decode("utf-8", errors="replace")
    return {
        "status": status,
        "body_sha256": hashlib.sha256(body).hexdigest(),
        "body_length": len(body),
        "excerpt": _redact(text, value)[:EXCERPT_CHARS],
    }


def _tier1(value: str, endpoints: list[str], timeout: int, *,
           authorization_check=None, scope_check=None) -> dict:
    rows, accepted = [], []
    requests_made = 0
    for raw_url in endpoints[:MAX_TIER1_ENDPOINTS]:
        try:
            url = _safe_read_url(raw_url)
        except ValueError:
            continue
        anonymous = _send(url, "GET", "", "Authorization", timeout,
                          authorization_check=authorization_check, scope_check=scope_check)
        requests_made += 1
        if anonymous.get("status") == -1:
            continue
        bearer = _send(url, "GET", value, "Authorization", timeout,
                       authorization_check=authorization_check, scope_check=scope_check)
        requests_made += 1
        x_api = None
        if bearer.get("status") in (401, 403):
            x_api = _send(url, "GET", value, "X-API-Key", timeout,
                          authorization_check=authorization_check, scope_check=scope_check)
            requests_made += 1
        key_status = bearer.get("status")
        if x_api and x_api.get("status") in range(200, 300):
            key_status = x_api.get("status")
        anon_status = anonymous.get("status")
        row = {
            "url": url,
            "anonymous_status": anon_status,
            "key_status": key_status,
            "key_excerpt": (x_api or bearer).get("excerpt", ""),
        }
        rows.append(row)
        if key_status in range(200, 300) and anon_status in (401, 403, 404):
            accepted.append(url)
    return {"rows": rows, "accepted_endpoints": accepted, "requests_made": requests_made}


def _tier2(value: str, family: str, timeout: int, *,
           authorization_check=None, scope_check=None) -> dict:
    if family == "aws_access_key_id":
        return {"status": "GUIDANCE", "guidance": _AWS_GUIDANCE}
    probe = _FAMILY_PROBES.get(family)
    if not probe:
        return {"status": "NO_FAMILY_PROBE"}
    method, url = probe
    if not _request_authorized(url, authorization_check, scope_check):
        return {"status": "SKIPPED_OUT_OF_SCOPE"}
    result = _send(url, method, value, "Authorization", timeout,
                   authorization_check=authorization_check, scope_check=scope_check)
    status = result.get("status")
    if family == "slack" and status in range(200, 300):
        try:
            slack_body = json.loads(result.get("excerpt") or "{}")
        except (TypeError, ValueError):
            slack_body = {}
        verdict = "VALID_WITH_SCOPE" if isinstance(slack_body, dict) and slack_body.get("ok") is True else "INVALID_OR_UNVERIFIED"
    elif status in range(200, 300):
        verdict = "VALID_WITH_SCOPE"
    elif status in (401, 403):
        verdict = "INVALID_OR_REVOKED"
    else:
        verdict = "UNVERIFIED"
    return {
        "status": verdict, "family": family, "endpoint": url, "method": method,
        "http_status": status, "excerpt": result.get("excerpt", ""),
    }


def prove_key_impact(
    value: str, in_scope_endpoints: list[str] | None = None, *, timeout: int = 20,
    authorization_check=None, scope_check=None,
) -> dict:
    """Demonstrate what a found credential can do, minimally and read-only."""
    value = (value or "").strip()
    if not value:
        return {"status": "NO_INPUT"}
    if _probe_disabled():
        return {"status": "SKIPPED_DISABLED", "key_sha256": key_sha256(value)}
    family = classify(value)
    if not callable(authorization_check) or not callable(scope_check):
        return {"status": "SKIPPED_AUTHORIZATION", "key_sha256": key_sha256(value),
                "key_persisted": False}
    # Recognized issuer credentials are never replayed against the bounty
    # target. Their issuer-specific identity probe remains separately opt-in.
    if family:
        tier1 = {
            "rows": [], "accepted_endpoints": [], "requests_made": 0,
            "status": "SKIPPED_RECOGNIZED_THIRD_PARTY_CREDENTIAL",
        }
    else:
        tier1 = _tier1(
            value, list(in_scope_endpoints or []), timeout,
            authorization_check=authorization_check, scope_check=scope_check,
        )
    tier2 = (
        _tier2(value, family, timeout, authorization_check=authorization_check,
               scope_check=scope_check)
        if family == "aws_access_key_id" or (family and _tier2_enabled()) else
        {"status": "SKIPPED_DISABLED" if family else "NO_FAMILY_PROBE"}
    )
    demonstrated = bool(tier1.get("accepted_endpoints")) or tier2.get("status") == "VALID_WITH_SCOPE"
    return {
        "status": "IMPACT_DEMONSTRATED" if demonstrated else "NO_ACCESS_DEMONSTRATED",
        "impact_observed": demonstrated,
        "family": family or "unknown_first_party",
        "key_sha256": key_sha256(value),
        "key_persisted": False,
        "read_only": True,
        "requests_made": int(tier1.get("requests_made", 0)) + (1 if tier2.get("http_status") is not None else 0),
        "tier1_in_scope": tier1,
        "tier2_identity": tier2,
    }
