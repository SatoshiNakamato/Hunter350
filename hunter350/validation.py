"""Safe, evidence-limited differential authorization validation.

Only performs one GET per researcher-owned test account against one exact,
currently eligible HackerOne structured-scope URL. No crawling or mutation.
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
from .policy import automation_policy_status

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
    required = ("program_handle", "scope_url", "scope_reference", "target_url",
                "resource_id_b", "expected_synthetic_marker",
                "account_a_token_env", "account_b_token_env")
    for key in required:
        if not isinstance(plan.get(key), str) or not plan[key].strip():
            raise ValidationError(f"Missing required plan field: {key}")
    if not MARKER.fullmatch(plan["expected_synthetic_marker"]):
        raise ValidationError("Synthetic marker must be 8–160 safe characters.")
    for key in ("account_a_token_env", "account_b_token_env"):
        if not ENV_NAME.fullmatch(plan[key]):
            raise ValidationError(f"Invalid environment variable name: {key}")
    if plan["account_a_token_env"] == plan["account_b_token_env"]:
        raise ValidationError("Account A and B must use separate token environment variables.")
    if plan.get("accounts_are_distinct_researcher_owned") is not True:
        raise ValidationError("Plan must explicitly confirm two distinct researcher-owned test accounts.")
    if "{{resource_id_b}}" not in plan["target_url"]:
        raise ValidationError("target_url must contain the literal {{resource_id_b}} placeholder.")
    return plan


def _request_once(url: str, token: str) -> dict:
    request = Request(url, method="GET", headers={
        "User-Agent": "Hunter-350/2.0 (authorized synthetic-account validation)",
        "Accept": "application/json, text/plain;q=0.9",
        "Authorization": f"Bearer {token}",
    })
    opener = build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=10) as response:
            status = response.status
            headers = response.headers
            body = response.read(MAX_BODY + 1)
    except HTTPError as exc:
        status, headers = exc.code, exc.headers
        body = exc.read(MAX_BODY + 1)
    except (URLError, TimeoutError, socket.timeout, ssl.SSLError) as exc:
        raise ValidationError(f"Target request failed: {type(exc).__name__}") from exc
    if len(body) > MAX_BODY:
        raise ValidationError("Response exceeded 64 KiB safety cap; validation stopped.")
    text = body.decode("utf-8", errors="replace")
    safe_headers = {}
    for key in ("Content-Type", "Cache-Control", "Vary", "WWW-Authenticate"):
        value = headers.get(key)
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


def differential_check(url: str, token_a: str, token_b: str, marker: str) -> dict:
    if not token_a or not token_b or token_a == token_b:
        raise ValidationError("Two distinct non-empty researcher test-account tokens are required.")
    if not MARKER.fullmatch(marker):
        raise ValidationError("Invalid synthetic marker.")
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValidationError("Target must be an HTTPS URL without embedded credentials.")
    pairs = []
    for _ in range(2):
        result_a = _request_once(url, token_a)
        result_b = _request_once(url, token_b)
        result_a["marker_present"] = marker in result_a.pop("_body")
        result_b["marker_present"] = marker in result_b.pop("_body")
        pairs.append((result_a, result_b))
    confirmed = all(
        200 <= a["status"] < 300 and a["marker_present"]
        and 200 <= b["status"] < 300 and b["marker_present"]
        for a, b in pairs
    )
    return {
        "status": "CONFIRMED_CROSS_ACCOUNT_READ" if confirmed else "NOT_CONFIRMED",
        "account_a": pairs[-1][0],
        "account_b": pairs[-1][1],
        "repeated_pairs": [{"account_a": a, "account_b": b} for a, b in pairs],
        "marker": marker,
        "method": "GET",
        "request_count": 4,
        "reproducible": confirmed,
        "response_bodies_retained": False,
    }


def run_validation_plan(path: str) -> int:
    return run_validation_plan_data(load_plan(path))


def run_validation_plan_data(plan: dict) -> int:
    if not isinstance(plan, dict):
        raise ValidationError("Validation plan must be a JSON object.")
    programs = discover_programs(max_pages=10, page_size=100)
    program = next((p for p in programs if p["handle"] == plan["program_handle"]), None)
    if not program:
        raise ValidationError("Program is not currently public, open for submissions, and bounty-eligible.")
    if not program.get("policy", "").strip():
        raise ValidationError("Current program policy is missing; no target contacted.")
    policy_status = automation_policy_status(program["policy"])
    if policy_status in ("POLICY_MISSING", "AUTOMATION_PROHIBITED"):
        raise ValidationError("Program policy does not permit automated testing; no target contacted.")
    if policy_status == "PRIOR_APPROVAL_REQUIRED" and os.getenv("HUNTER350_PRIOR_APPROVAL_CONFIRMED", "").strip().lower() != "true":
        raise ValidationError("Program requires prior approval; no target contacted.")

    target = plan["target_url"].replace(
        "{{resource_id_b}}", quote(plan["resource_id_b"], safe="")
    )
    assets = []
    for raw in fetch_structured_scopes(plan["program_handle"]):
        asset = scope_asset_from_api(raw, plan["program_handle"])
        if (asset and asset.eligible_for_submission and asset.eligible_for_bounty
                and asset.scope_reference == plan["scope_reference"]
                and url_is_in_scope(target, asset)):
            assets.append(asset)
    if not assets:
        raise ValidationError("Target is not in the current eligible structured scope; no target contacted.")

    token_a = os.getenv(plan["account_a_token_env"], "")
    token_b = os.getenv(plan["account_b_token_env"], "")
    result = differential_check(target, token_a, token_b, plan["expected_synthetic_marker"])
    confirmed = result["status"] == "CONFIRMED_CROSS_ACCOUNT_READ"
    report = [
        "# Hunter-350 — Controlled authorization validation",
        "",
        f"Program: {program['name']} ({program['url']})",
        f"Target: {target}",
        f"Scope reference: {plan['scope_reference']}",
        "Method: GET only; exactly two requests; redirects disabled.",
        "Accounts: two researcher-controlled test accounts; synthetic test resource only.",
        f"Result: {result['status']}",
        "",
        "## Evidence",
        f"- Account B response: HTTP {result['account_b']['status']}; synthetic marker present: {result['account_b']['marker_present']}.",
        f"- Account A response: HTTP {result['account_a']['status']}; synthetic marker present: {result['account_a']['marker_present']}.",
        f"- Synthetic marker: {plan['expected_synthetic_marker']}",
        f"- Account A body SHA-256: {result['account_a']['body_sha256']}",
        f"- Account B body SHA-256: {result['account_b']['body_sha256']}",
        "- Response bodies were inspected in memory only and were not retained or emailed.",
        "",
        "## PoC steps",
        "1. Create two accounts controlled by the researcher in accordance with the program policy.",
        "2. Create a synthetic resource under Account B containing the unique marker shown above.",
        "3. Send the same read-only GET for that resource using Account B's token; verify the marker is returned.",
        "4. Send the identical GET using Account A's token; verify whether the same marker is returned.",
        "5. Recheck the result manually and preserve only redacted evidence.",
        "",
        "## Impact and confidence",
        ("Account A received the synthetic Account B marker despite using a distinct account token. "
         "This is evidence of a cross-account read authorization failure on the tested resource."
         if confirmed else
         "The controlled comparison did not demonstrate cross-account access. Do not report this as a confirmed vulnerability."),
        "This result applies only to the tested endpoint, resource, and account pair; it does not establish broader access or severity.",
        "",
        "## Safety and submission",
        "No writes, deletes, state changes, brute force, crawling, or real-user data access were performed.",
        "No report was submitted to HackerOne. This email is for researcher review and manual submission only.",
    ]
    send_detailed_report("\n".join(report),
        subject=("[Hunter-350] VALIDATED controlled authorization issue — manual review"
                 if confirmed else "[Hunter-350] Authorization check inconclusive — manual review"))
    print(f"Validation finished: {result['status']}; email sent; no HackerOne submission.")
    return 0
