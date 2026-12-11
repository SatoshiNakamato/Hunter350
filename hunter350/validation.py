"""Single-account, read-only authorization boundary validation.

Confirms exposure only when a researcher-owned synthetic resource is readable
with the researcher's token AND the same marker is returned without a token.
No writes, crawling, redirects, or cross-user data access.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import ssl
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .alerts import send_detailed_report
from .hackerone import discover_programs, fetch_structured_scopes
from .scope import scope_asset_from_api, url_is_in_scope

MAX_BODY = 65536
ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{1,80}$")
MARKER = re.compile(r"^[A-Za-z0-9._:-]{8,160}$")


class ValidationError(ValueError):
    pass


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def load_plan(path: str) -> dict:
    try:
        plan = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValidationError(f"Cannot read validation plan: {exc}") from exc
    if not isinstance(plan, dict):
        raise ValidationError("Validation plan must be a JSON object.")
    required = ("program_handle", "scope_reference", "target_url", "resource_id",
                "expected_synthetic_marker", "token_env")
    for key in required:
        if not isinstance(plan.get(key), str) or not plan[key].strip():
            raise ValidationError(f"Missing required plan field: {key}")
    if not MARKER.fullmatch(plan["expected_synthetic_marker"]):
        raise ValidationError("Synthetic marker must be 8–160 safe characters.")
    if not ENV_NAME.fullmatch(plan["token_env"]):
        raise ValidationError("Invalid token environment variable name.")
    if "{{resource_id}}" not in plan["target_url"]:
        raise ValidationError("target_url must contain the literal {{resource_id}} placeholder.")
    parsed = urlparse(plan["target_url"].replace("{{resource_id}}", "synthetic-id"))
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValidationError("Target template must be HTTPS without embedded credentials.")
    return plan


def _request_once(url: str, token: str | None) -> dict:
    headers = {
        "User-Agent": "Hunter-350/3.0 (authorized single-account read-only validation)",
        "Accept": "application/json, text/plain;q=0.9",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(url, method="GET", headers=headers)
    opener = build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=10) as response:
            status, response_headers = response.status, response.headers
            body = response.read(MAX_BODY + 1)
    except HTTPError as exc:
        status, response_headers = exc.code, exc.headers
        body = exc.read(MAX_BODY + 1)
    except (URLError, TimeoutError, socket.timeout, ssl.SSLError) as exc:
        raise ValidationError(f"Target request failed: {type(exc).__name__}") from exc
    if len(body) > MAX_BODY:
        raise ValidationError("Response exceeded 64 KiB safety cap; validation stopped.")
    text = body.decode("utf-8", errors="replace")
    safe_headers = {}
    for key in ("Content-Type", "Cache-Control", "Vary", "WWW-Authenticate"):
        value = response_headers.get(key)
        if value:
            safe_headers[key] = str(value)[:300]
    return {
        "status": status,
        "headers": safe_headers,
        "body_sha256": hashlib.sha256(body).hexdigest(),
        "marker_present": False,
        "body_bytes": len(body),
        "redirects_followed": False,
        "_body": text,
    }


def single_account_boundary_check(url: str, token: str, marker: str) -> dict:
    if not token:
        raise ValidationError("A non-empty researcher account token is required.")
    if not MARKER.fullmatch(marker):
        raise ValidationError("Invalid synthetic marker.")
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValidationError("Target must be an HTTPS URL without embedded credentials.")
    owner = _request_once(url, token)
    anonymous = _request_once(url, None)
    owner["marker_present"] = marker in owner.pop("_body")
    anonymous["marker_present"] = marker in anonymous.pop("_body")
    confirmed = (
        200 <= owner["status"] < 300 and owner["marker_present"]
        and 200 <= anonymous["status"] < 300 and anonymous["marker_present"]
    )
    return {
        "status": "CONFIRMED_UNAUTHENTICATED_READ" if confirmed else "NOT_CONFIRMED",
        "owner_authenticated": owner,
        "anonymous": anonymous,
        "marker": marker,
        "method": "GET",
        "request_count": 2,
        "response_bodies_retained": False,
    }


def run_validation_plan(path: str) -> int:
    plan = load_plan(path)
    programs = discover_programs(max_pages=10, page_size=100)
    program = next((p for p in programs if p["handle"] == plan["program_handle"]), None)
    if not program:
        raise ValidationError("Program is not currently public, open for submissions, and bounty-eligible.")
    if not program.get("policy", "").strip():
        raise ValidationError("Current program policy is missing; no target contacted.")
    from .engine import _automation_prohibited
    if _automation_prohibited(program["policy"]):
        raise ValidationError("Program policy appears to prohibit automated testing; no target contacted.")

    target = plan["target_url"].replace("{{resource_id}}", quote(plan["resource_id"], safe=""))
    assets = []
    for raw in fetch_structured_scopes(plan["program_handle"]):
        asset = scope_asset_from_api(raw, plan["program_handle"])
        if (asset and asset.eligible_for_submission and asset.eligible_for_bounty
                and asset.scope_reference == plan["scope_reference"]
                and url_is_in_scope(target, asset)):
            assets.append(asset)
    if not assets:
        raise ValidationError("Target is not in current eligible structured scope; no target contacted.")

    token = os.getenv(plan["token_env"], "")
    result = single_account_boundary_check(target, token, plan["expected_synthetic_marker"])
    confirmed = result["status"] == "CONFIRMED_UNAUTHENTICATED_READ"
    if not confirmed:
        print("Validation not confirmed; no vulnerability PoC email sent.")
        return 0

    report = [
        "# Hunter-350 — Validated unauthenticated resource exposure",
        "",
        f"Program: {program['name']} ({program['url']})",
        f"Target: {target}",
        f"Scope reference: {plan['scope_reference']}",
        "Bug type: Broken access control / unauthenticated read",
        "Severity assessment: Requires researcher assessment against the current program rubric",
        "Severity confidence: Impact demonstrated on one researcher-owned synthetic resource; broader impact untested",
        "Method: Two GET requests; one authenticated control and one unauthenticated comparison; redirects disabled.",
        "Test data: Researcher-owned resource and synthetic marker only.",
        "",
        "## Evidence",
        f"- Authenticated owner response: HTTP {result['owner_authenticated']['status']}; marker present: {result['owner_authenticated']['marker_present']}.",
        f"- Anonymous response: HTTP {result['anonymous']['status']}; same marker present: {result['anonymous']['marker_present']}.",
        f"- Synthetic marker: {plan['expected_synthetic_marker']}",
        f"- Authenticated response SHA-256: {result['owner_authenticated']['body_sha256']}",
        f"- Anonymous response SHA-256: {result['anonymous']['body_sha256']}",
        "- Response bodies were inspected in memory only and were not retained.",
        "",
        "## Reproduction / PoC",
        "1. Create a resource using the researcher's own authorized account and place the unique synthetic marker in it.",
        "2. Request the exact resource URL with the researcher's authenticated session; verify the marker is returned.",
        "3. Repeat the identical GET without any authentication header.",
        "4. Confirm the unauthenticated response returns the same synthetic marker.",
        "5. Recheck manually and preserve redacted request/response evidence.",
        "",
        "## Demonstrated impact",
        "The tested endpoint returned a researcher-owned resource marker to an unauthenticated request. This demonstrates an authentication/access-control boundary failure for this resource only; it does not establish exposure of other users' data.",
        "",
        "## Limitations and safety",
        "Exactly two read-only GET requests; no redirects, writes, deletes, brute force, crawling, or third-party data access.",
        "Severity is not guaranteed; assess against the current program rubric. No report was submitted to HackerOne.",
    ]
    send_detailed_report("\n".join(report),
        subject="[Hunter-350] VALIDATED unauthenticated read — manual review")
    print("Validation confirmed; detailed PoC emailed; no HackerOne submission.")
    return 0
