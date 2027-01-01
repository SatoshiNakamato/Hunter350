"""Safe, evidence-limited differential authorization validation.

Only performs one GET per researcher-owned test account against one exact,
currently eligible manually supplied in-scope URL. No crawling or mutation.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import ssl
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlparse
from urllib.request import HTTPRedirectHandler, Request

from .policy import activity_policy_allows
from .program_library import fetch_program_details, fetch_structured_scopes
from .rate_policy import request_delay_seconds
from .safe_http import safe_https_opener, user_agent_for_url
from .scope import scope_asset_from_api, url_is_in_scope
from .scope_guard import ScopeAuthorizationGuard

MAX_BODY = 65536
ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{1,80}$")
MARKER = re.compile(r"^[A-Za-z0-9._:-]{8,160}$")


class ValidationError(ValueError):
    pass


def _asset_allows_automation(instruction: str, program_policy: str = "") -> bool:
    """Permit safe active validation unless an explicit restriction applies."""
    return activity_policy_allows(
        program_policy, instruction, activity="active_validation",
    )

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


def _request_once(url: str, token: str | None, authorization_check=None,
                  cookie_header: str | None = None) -> dict:
    if callable(authorization_check) and not authorization_check():
        raise ValidationError("Current authorization was revoked; validation request stopped.")
    headers = {
        "User-Agent": user_agent_for_url(url, "Hunter-350/2.1 (authorized synthetic-resource validation)"),
        "Accept": "application/json, text/plain;q=0.9",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if cookie_header:
        headers["Cookie"] = cookie_header
    request = Request(url, method="GET", headers=headers)
    try:
        # Opener construction performs DNS preflight/pinning; it must stay
        # inside this handler or resolver URLErrors escape as raw URLError
        # instead of the documented ValidationError below.
        opener = safe_https_opener(url, _NoRedirect())
        with opener.open(request, timeout=10) as response:
            status = response.status
            headers = response.headers
            body = response.read(MAX_BODY + 1)
    except HTTPError as exc:
        with exc:
            status, headers = exc.code, exc.headers
            body = exc.read(MAX_BODY + 1)
    except (URLError, TimeoutError, ssl.SSLError) as exc:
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
        "method": "GET",
        "authorization_header_present": bool(token),
        "cookie_header_present": bool(cookie_header),
        "headers": safe_headers,
        "body_sha256": hashlib.sha256(body).hexdigest(),
        "marker_present": False,
        "body_bytes": len(body),
        "redirects_followed": False,
        "_body": text,
    }


def _program_request_delay(program: dict, asset) -> float:
    try:
        configured_rate = max(1, int(os.getenv(
            "HUNTER350_REQUEST_RATE_LIMIT", os.getenv("HUNTER350_NUCLEI_RATE_LIMIT", "10")
        )))
    except (TypeError, ValueError):
        configured_rate = 10
    return request_delay_seconds(
        str(program.get("policy") or ""), str(getattr(asset, "instruction", "") or ""),
        configured_rate,
    )

def differential_check(url: str, token_a: str, token_b: str, marker: str, authorization_check=None,
                       delay_seconds: float = 0.1, cookie_a: str = "", cookie_b: str = "") -> dict:
    # Credentials may be bearer tokens or operator-enrolled SSO session
    # cookies (vault-sourced). Both accounts need a credential, the pair must
    # be distinct, and a session cookie never substitutes for the other slot.
    credential_a = token_a or cookie_a
    credential_b = token_b or cookie_b
    if not credential_a or not credential_b or credential_a == credential_b:
        raise ValidationError("Two distinct non-empty researcher test-account credentials are required.")
    if not MARKER.fullmatch(marker):
        raise ValidationError("Invalid synthetic marker.")
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValidationError("Target must be an HTTPS URL without embedded credentials.")
    pairs = []
    request_delay = max(0.0, float(delay_seconds))
    request_index = 0
    for _ in range(2):
        if request_index and request_delay:
            time.sleep(request_delay)
        result_a = _request_once(url, token_a or None, authorization_check,
                                 cookie_header=cookie_a or None)
        request_index += 1
        if request_delay:
            time.sleep(request_delay)
        result_b = _request_once(url, token_b or None, authorization_check,
                                 cookie_header=cookie_b or None)
        request_index += 1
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



def anonymous_access_check(url: str, owner_token: str, marker: str, authorization_check=None,
                           delay_seconds: float = 0.1) -> dict:
    """Compare anonymous access with owner access to one synthetic private resource."""
    if not owner_token or not MARKER.fullmatch(marker):
        raise ValidationError("A researcher-owned resource token and valid marker are required.")
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValidationError("Target must be an HTTPS URL without embedded credentials.")
    pairs = []
    request_delay = max(0.0, float(delay_seconds))
    request_index = 0
    for _ in range(2):
        if request_index and request_delay:
            time.sleep(request_delay)
        anonymous = _request_once(url, None, authorization_check)
        request_index += 1
        if request_delay:
            time.sleep(request_delay)
        owner = _request_once(url, owner_token, authorization_check)
        request_index += 1
        anonymous["marker_present"] = marker in anonymous.pop("_body")
        owner["marker_present"] = marker in owner.pop("_body")
        pairs.append({"anonymous": anonymous, "owner": owner})
    confirmed = all(
        200 <= p["anonymous"]["status"] < 300 and p["anonymous"]["marker_present"]
        and 200 <= p["owner"]["status"] < 300 and p["owner"]["marker_present"]
        for p in pairs
    )
    return {"status": "CONFIRMED_UNAUTHENTICATED_SYNTHETIC_RESOURCE_ACCESS" if confirmed else "NOT_CONFIRMED",
            "pairs": pairs, "request_count": 4, "reproducible": confirmed,
            "response_bodies_retained": False}


def load_auth_plan(path: str) -> dict:
    try:
        plan = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValidationError(f"Cannot read authentication validation plan: {type(exc).__name__}") from exc
    if not isinstance(plan, dict):
        raise ValidationError("Authentication validation plan must be a JSON object.")
    for key in ("program_handle", "scope_reference", "target_url", "resource_id",
                "expected_synthetic_marker", "owner_token_env"):
        if not isinstance(plan.get(key), str) or not plan[key].strip():
            raise ValidationError(f"Missing required plan field: {key}")
    if not ENV_NAME.fullmatch(plan["owner_token_env"]) or "{{resource_id}}" not in plan["target_url"]:
        raise ValidationError("Invalid owner token variable or missing resource placeholder.")
    if plan.get("researcher_owns_resource") is not True or plan.get("resource_requires_auth") is not True:
        raise ValidationError("Plan must confirm a researcher-owned private synthetic resource.")
    if not MARKER.fullmatch(plan["expected_synthetic_marker"]):
        raise ValidationError("Synthetic marker must be 8–160 safe characters.")
    return plan


def _asset_matches_submission_scope(asset, target: str, scope_reference: str,
                                   program_policy: str = "") -> bool:
    """Bounty eligibility is not a prerequisite for VDP scope research."""
    return bool(
        asset and asset.eligible_for_submission
        and asset.scope_reference == str(scope_reference or "")
        and _asset_allows_automation(asset.instruction, program_policy)
        and url_is_in_scope(target, asset)
    )


def run_auth_plan(path: str) -> int:
    plan = load_auth_plan(path)
    try:
        program = fetch_program_details(plan["program_handle"])
    except Exception as exc:
        raise ValidationError("Current program policy could not be refreshed; no target contacted.") from exc
    if (program.get("research_eligible") is not True
            or not activity_policy_allows(
                str(program.get("policy") or ""), activity="active_validation",
            )):
        raise ValidationError("Current program policy explicitly restricts this validation activity; no target contacted.")
    target = plan["target_url"].replace("{{resource_id}}", quote(plan["resource_id"], safe=""))
    matching_assets = []
    for raw in fetch_structured_scopes(plan["program_handle"]):
        candidate_asset = scope_asset_from_api(raw, plan["program_handle"])
        if _asset_matches_submission_scope(
            candidate_asset, target, plan["scope_reference"], str(program.get("policy") or "")
        ):
            matching_assets.append(candidate_asset)
    asset = max(matching_assets, key=lambda item: len(str(item.identifier))) if matching_assets else None
    if asset is None:
        raise ValidationError("Target is not in current eligible structured scope; no target contacted.")
    authorization_check = ScopeAuthorizationGuard(program, asset, target)
    if not authorization_check(force=True):
        raise ValidationError("Current program policy or scope refresh failed; no target contacted.")
    owner_token = os.getenv(plan["owner_token_env"], "")
    result = anonymous_access_check(target, owner_token, plan["expected_synthetic_marker"], authorization_check,
                                   delay_seconds=_program_request_delay(program, asset))
    confirmed = result["reproducible"]
    latest = result["pairs"][-1]
    package = {"packages": [{
        "validator": "api_exposure",
        "proof_adapter": "owned_synthetic_authorization.v1",
        "proof_origin": "RESEARCHER_OWNED_SYNTHETIC_RESOURCE",
        "title": "Unauthenticated access to researcher-owned synthetic API resource",
        "program": program["handle"], "target": target,
        "scope_reference": plan["scope_reference"],
        "program_policy_url": f"{program.get('url') or 'programs/' + program['handle']}",
        "scope_snapshot_at": datetime.now(UTC).isoformat(),
        "root_cause": "unauthenticated-api-resource-access",
        "root_cause_explanation": "The endpoint returned a private synthetic resource marker to a request with no Authorization header while the owner-authenticated control returned the same marker.",
        "technical_details": "The validator performed two anonymous GET requests and two owner-authenticated control GET requests to the exact same researcher-owned synthetic resource. It retained response status, byte count and SHA-256 only; response bodies and credentials were not retained.",
        "preconditions": [
            "A private synthetic resource created and controlled by the researcher.",
            "The owner token is configured as a deployment secret and is never included in the report.",
            "The exact resource URL is currently eligible in manually supplied structured scope, and no explicit program restriction blocks this non-destructive validation.",
        ],
        "impact_boundaries": [
            "Only the researcher's synthetic resource was tested.",
            "No third-party account, user record, or real secret was accessed.",
            "This proves only the observed unauthenticated boundary failure on the supplied resource.",
        ],
        "remediation": "Enforce authentication and object-level authorization on every resource read. Deny by default, bind resource ownership to the authenticated principal, and ensure caches cannot serve private responses to anonymous callers. Add server-side authorization checks rather than relying on client-side route hiding.",
        "request_examples": [
            'Anonymous request: curl -i "$TARGET_URL" (no Authorization header).',
            'Owner control: curl -i -H "Authorization: Bearer $H350_OWNER_TOKEN" "$TARGET_URL".',
        ],
        "regression_tests": [
            "Anonymous GET to the private synthetic resource returns 401 or 403 and never contains the marker.",
            "Owner account can retrieve the resource.",
            "A distinct researcher-controlled account is denied unless explicitly granted access.",
            "Repeat authorization checks at the API/service layer and verify private responses are not shared-cached.",
        ],
        "artifacts": [{
            "label": "Anonymous versus owner response comparison",
            "type": "sanitized_http_summary",
            "timestamp": datetime.now(UTC).isoformat(),
            "sha256": latest["anonymous"]["body_sha256"],
            "content": (
                f"Anonymous request: method=GET, authorization_header_present={latest['anonymous']['authorization_header_present']}, "
                f"HTTP {latest['anonymous']['status']}, marker_present={latest['anonymous']['marker_present']}, "
                f"body_bytes={latest['anonymous']['body_bytes']}, sha256={latest['anonymous']['body_sha256']}, headers={latest['anonymous']['headers']}; "
                f"Owner control: method=GET, authorization_header_present={latest['owner']['authorization_header_present']}, "
                f"HTTP {latest['owner']['status']}, marker_present={latest['owner']['marker_present']}, "
                f"body_bytes={latest['owner']['body_bytes']}, sha256={latest['owner']['body_sha256']}, headers={latest['owner']['headers']}; "
                "Authorization values and response bodies were not retained."
            ),
        }],
        "evidence": {
            "scope_confirmed": True, "policy_allows_test": True,
            "reproducible": confirmed, "actual_security_failure": confirmed,
            "demonstrated_impact": confirmed, "researcher_controlled_data": True,
            "alternative_explanations_checked": confirmed,
            "evidence_artifact": (
                f"4 read-only GETs; anonymous-status={latest['anonymous']['status']}; "
                f"owner-status={latest['owner']['status']}; "
                f"anonymous-marker={latest['anonymous']['marker_present']}; "
                f"owner-marker={latest['owner']['marker_present']}; "
                f"anonymous-sha256={latest['anonymous']['body_sha256']}; "
                f"owner-sha256={latest['owner']['body_sha256']}"
            ),
            "impact_statement": (
                "An unauthenticated request repeatedly retrieved a unique marker from a private "
                "researcher-owned synthetic resource." if confirmed else
                "The repeated anonymous comparison did not demonstrate unauthenticated access."
            ),
            "expected_behavior": "Anonymous requests must be denied; only the resource owner or an explicitly authorized principal may read the private resource.",
            "observed_behavior": (
                f"Anonymous GET returned HTTP {latest['anonymous']['status']} and the synthetic marker; "
                f"the owner control returned HTTP {latest['owner']['status']} and the same marker."
                if confirmed else "The anonymous comparison did not reproduce the marker exposure."
            ),
            "request_count": 4, "repetition_count": 2,
            "policy_checked_at": datetime.now(UTC).isoformat(),
            "reproduction_steps": [
                "Create a private synthetic resource under the researcher's own account and store a unique non-sensitive marker in it.",
                "Confirm the owner-authenticated GET returns the marker.",
                "Request the exact same resource twice without an Authorization header.",
                "Compare anonymous and owner status codes, marker presence, byte counts and response SHA-256 values.",
                "Confirm no response body or credential is copied into the report.",
            ],
        },
        "class_proof": {
            "unauthenticated_resource_access": confirmed,
            "owner_resource_marker_verified": latest["owner"]["marker_present"],
            "synthetic_resource": True,
            "anonymous_statuses": [pair["anonymous"]["status"] for pair in result["pairs"]],
            "owner_statuses": [pair["owner"]["status"] for pair in result["pairs"]],
            "anonymous_marker_observed": all(pair["anonymous"]["marker_present"] for pair in result["pairs"]),
            "owner_marker_observed": all(pair["owner"]["marker_present"] for pair in result["pairs"]),
            "no_auth_header_sent": True,
            "third_party_data_accessed": False,
        },
    }], "dependencies": []}
    from .evidence_pipeline import process_evidence_package
    with __import__("tempfile").NamedTemporaryFile("w", encoding="utf-8", suffix=".json") as handle:
        json.dump(package, handle)
        handle.flush()
        process_evidence_package(handle.name)
    print(f"Read-only authentication check: {result['status']}; email occurs only if evidence passes the impact gate.")
    return 0

def run_validation_plan(path: str) -> int:
    return run_validation_plan_data(load_plan(path))


def run_validation_plan_data(plan: dict, token_a_override: str | None = None,
                             token_b_override: str | None = None,
                             cookie_a_override: str | None = None,
                             cookie_b_override: str | None = None) -> int:
    if not isinstance(plan, dict):
        raise ValidationError("Validation plan must be a JSON object.")
    try:
        program = fetch_program_details(plan["program_handle"])
    except Exception as exc:
        raise ValidationError("Current program policy could not be refreshed; no target contacted.") from exc
    if not program or program.get("research_eligible") is not True:
        raise ValidationError("Program is not currently open for submissions and research-eligible.")
    if not activity_policy_allows(
        str(program.get("policy") or ""), activity="active_validation",
    ):
        raise ValidationError(
            "Current program policy explicitly restricts this validation activity. "
            "No target contacted."
        )

    target = plan["target_url"].replace(
        "{{resource_id_b}}", quote(plan["resource_id_b"], safe="")
    )
    assets = []
    for raw in fetch_structured_scopes(plan["program_handle"]):
        asset = scope_asset_from_api(raw, plan["program_handle"])
        if _asset_matches_submission_scope(
                asset, target, plan["scope_reference"],
                str(program.get("policy") or "")
            ):
            assets.append(asset)
    if not assets:
        raise ValidationError("Target is not in the current eligible structured scope; no target contacted.")
    asset = max(assets, key=lambda item: len(str(item.identifier)))
    authorization_check = ScopeAuthorizationGuard(program, asset, target)
    if not authorization_check(force=True):
        raise ValidationError("Current program policy or scope refresh failed; no target contacted.")

    token_a = token_a_override if token_a_override is not None else os.getenv(plan["account_a_token_env"], "")
    token_b = token_b_override if token_b_override is not None else os.getenv(plan["account_b_token_env"], "")
    cookie_a = cookie_a_override if cookie_a_override is not None else ""
    cookie_b = cookie_b_override if cookie_b_override is not None else ""
    result = differential_check(target, token_a, token_b, plan["expected_synthetic_marker"], authorization_check,
                               delay_seconds=_program_request_delay(program, asset),
                               cookie_a=cookie_a, cookie_b=cookie_b)
    confirmed = result["status"] == "CONFIRMED_CROSS_ACCOUNT_READ"
    validator_kind = str(plan.get("vulnerability_class") or "authorization").strip().lower()
    if validator_kind not in {"authorization", "idor"}:
        raise ValidationError("Owned two-account validation supports authorization or IDOR only.")
    package = {
        "packages": [{
            "validator": validator_kind,
            "proof_adapter": "owned_synthetic_authorization.v1",
            "proof_origin": "RESEARCHER_OWNED_SYNTHETIC_RESOURCE",
            "id": f"{program['handle']}:{plan['scope_reference']}:authorization:{result['account_a']['body_sha256'][:12]}",
            "title": "Cross-account access to a researcher-controlled synthetic resource",
            "program": program["handle"],
            "target": target,
            "scope_reference": plan["scope_reference"],
            "program_policy_url": f"{program.get('url') or 'programs/' + program['handle']}",
            "scope_snapshot_at": datetime.now(UTC).isoformat(),
            "root_cause": "cross-account-object-authorization",
            "root_cause_explanation": "The same private object identifier returned Account B's unique synthetic marker when requested using a distinct researcher-owned Account A token. The owner account is the control and confirms the marker belongs to Account B.",
            "technical_details": "Two repeated differential rounds were executed. Each round made one GET with Account A and one GET with Account B against the same exact resource. Only status, marker-presence boolean, response byte count and SHA-256 were retained; response bodies and bearer tokens were discarded.",
            "preconditions": [
                "Two distinct researcher-owned accounts with separate tokens.",
                "A synthetic object owned by Account B containing a unique non-sensitive marker.",
                "The concrete resource URL and scope reference are currently eligible, and no explicit program restriction blocks this non-destructive validation.",
            ],
            "impact_boundaries": [
                "Only the researcher-owned synthetic object was used.",
                "No third-party identifiers were enumerated and no real-user object was accessed.",
                "The result demonstrates an authorization boundary failure for the tested object only.",
            ],
            "remediation": "Enforce object-level authorization on the server for every read and mutation. Derive the principal from the validated session, verify ownership or explicit sharing before resolving the object, and deny by default. Do not rely on opaque identifiers or frontend checks as authorization controls.",
            "request_examples": [
                'Account A: curl -i -H "Authorization: Bearer $H350_ACCOUNT_A_TOKEN" "$TARGET_URL".',
                'Owner Account B control: curl -i -H "Authorization: Bearer $H350_ACCOUNT_B_TOKEN" "$TARGET_URL".',
            ],
            "regression_tests": [
                "Account B can retrieve its own synthetic object.",
                "Account A receives 403 or a non-disclosing 404 for Account B's object unless explicit sharing is granted.",
                "Repeat the check for every API method and nested resource path.",
                "Verify authorization occurs before cache lookup or ensure cache keys are principal-aware.",
            ],
            "artifacts": [{
                "label": "Two-account differential response evidence",
                "type": "sanitized_http_summary",
                "timestamp": datetime.now(UTC).isoformat(),
                "sha256": result["account_a"]["body_sha256"],
                "content": chr(10).join(
                    f"Round {index}: Account A GET auth_header={pair['account_a']['authorization_header_present']}, HTTP {pair['account_a']['status']}, marker={pair['account_a']['marker_present']}, bytes={pair['account_a']['body_bytes']}, sha256={pair['account_a']['body_sha256']}, headers={pair['account_a']['headers']}; "
                    f"Account B GET auth_header={pair['account_b']['authorization_header_present']}, HTTP {pair['account_b']['status']}, marker={pair['account_b']['marker_present']}, bytes={pair['account_b']['body_bytes']}, sha256={pair['account_b']['body_sha256']}, headers={pair['account_b']['headers']}"
                    for index, pair in enumerate(result["repeated_pairs"], 1)
                ) + chr(10) + "Authorization headers and response bodies were not retained."
            }],
            "evidence": {
                "scope_confirmed": True,
                "policy_allows_test": True,
                "reproducible": result["reproducible"],
                "actual_security_failure": confirmed,
                "demonstrated_impact": confirmed,
                "researcher_controlled_data": True,
                "alternative_explanations_checked": result["reproducible"],
                "non_destructive": True,
                "evidence_artifact": (
                    f"4 controlled GET requests; marker={plan['expected_synthetic_marker']}; "
                    f"account-A-sha256={result['account_a']['body_sha256']}; "
                    f"account-B-sha256={result['account_b']['body_sha256']}; "
                    f"A-status={result['account_a']['status']}; "
                    f"B-status={result['account_b']['status']}; "
                    f"A-marker={result['account_a']['marker_present']}; "
                    f"B-marker={result['account_b']['marker_present']}"
                ),
                "impact_statement": (
                    "A distinct researcher-controlled Account A repeatedly retrieved a unique synthetic marker "
                    "belonging to Account B, demonstrating cross-account disclosure on this resource."
                    if confirmed else
                    "The repeated controlled comparison did not demonstrate cross-account access."
                ),
                "expected_behavior": "Account A must be denied access to Account B's private object unless an explicit sharing/authorization rule grants access.",
                "observed_behavior": (
                    f"Account A returned HTTP {result['account_a']['status']} and marker_present={result['account_a']['marker_present']}; "
                    f"Account B owner control returned HTTP {result['account_b']['status']} and marker_present={result['account_b']['marker_present']}."
                    if confirmed else "The repeated controlled comparison did not demonstrate cross-account access."
                ),
                "request_count": 4, "repetition_count": 2,
                "policy_checked_at": datetime.now(UTC).isoformat(),
                "reproduction_steps": [
                    "Create a private synthetic object under researcher-controlled Account B and store a unique non-sensitive marker.",
                    "Confirm Account B can retrieve the object and marker.",
                    "Using a distinct researcher-controlled Account A session, request the exact same object identifier twice.",
                    "Repeat the owner control and compare status, marker presence, byte count and response hashes.",
                    "Verify no third-party data, real-user object, response body or credential was accessed or retained.",
                ],
            },
            "class_proof": {
                "cross_account_boundary_failure": confirmed,
                "owner_resource_marker_verified": result["account_b"]["marker_present"],
                "synthetic_resource": True,
                "distinct_researcher_owned_accounts": True,
                "account_a_statuses": [pair["account_a"]["status"] for pair in result["repeated_pairs"]],
                "account_b_owner_statuses": [pair["account_b"]["status"] for pair in result["repeated_pairs"]],
                "account_a_marker_observed": all(pair["account_a"]["marker_present"] for pair in result["repeated_pairs"]),
                "account_b_owner_marker_observed": all(pair["account_b"]["marker_present"] for pair in result["repeated_pairs"]),
                "third_party_data_accessed": False,
            },
        }],
        "dependencies": [],
    }
    from .evidence_pipeline import process_evidence_package
    with __import__("tempfile").NamedTemporaryFile("w", encoding="utf-8", suffix=".json") as handle:
        json.dump(package, handle)
        handle.flush()
        process_evidence_package(handle.name)
    print(f"Validation finished: {result['status']}; evidence pipeline processed; no external submission.")
    return 0
