"""Evidence-bound dependency-edge checks against approved researcher fixtures.

This adapter never claims a production chain from fixture success. It requires
independently captured component proofs, rechecks current program eligibility
and exact scope for both components, and accepts only a correlated,
artifact-hash-verified response from the researcher's fixture service.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import socket
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request

from .approved_fixture_validators import (
    ACK_VALUE,
    _fixture_endpoint,
    _fixture_map,
    _valid_service_base,
)
from .hackerone import fetch_structured_scopes
from .live_proof_registry import LIVE_PROOF_ADAPTERS, trusted_live_adapter
from .policy import asset_automation_policy_status, automation_policy_status
from .safe_http import _is_public_ip, safe_https_opener
from .scope import scope_asset_from_api, url_is_in_scope
from .scope_guard import ScopeAuthorizationGuard

ADAPTER_ID = "approved_chain_edge_fixture.v1"
PROTOCOL = "hunter350.approved-chain-edge.v1"
MAX_RESPONSE_BYTES = 32768
MAX_EDGE_CHECKS = 8


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def chain_fixture_readiness() -> dict:
    mapping = _fixture_map()
    service_url = str(mapping.get("service_url") or "").strip()
    ack_ok = __import__("os").getenv("HUNTER350_APPROVED_FIXTURE_ACK", "") == ACK_VALUE
    if service_url:
        valid = _valid_service_base(service_url)
        return {"adapter": ADAPTER_ID, "ready": bool(valid and ack_ok),
                "status": ("AUTO_CHAIN_EDGE_FIXTURE_SERVICE_READY" if valid and ack_ok
                           else "FIXTURE_SERVICE_ORIGIN_INVALID" if not valid
                           else "EXPLICIT_OWNERSHIP_ACK_REQUIRED"),
                "auto_configured": True, "configured_edges": "dynamic",
                "blocked_rows": [] if valid and ack_ok else ["SERVICE_OR_ACK_NOT_READY"]}
    rows = mapping.get("chain_edges", [])
    ready, blocked = [], []
    if not isinstance(rows, list):
        return {"adapter": ADAPTER_ID, "ready": False,
                "status": "CHAIN_EDGE_FIXTURE_MAPPING_INVALID", "configured_edges": 0}
    for row in rows:
        if not isinstance(row, dict):
            blocked.append("INVALID_ROW")
            continue
        try:
            parsed = urlsplit(str(row.get("url") or ""))
            port = parsed.port
        except (TypeError, ValueError):
            parsed = None
            port = -1
        if (parsed is None or parsed.scheme.lower() != "https" or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or "@" in parsed.netloc or port not in (None, 443)
                or parsed.query or parsed.fragment):
            blocked.append("FIXTURE_URL_INVALID")
        elif not all(str(row.get(key) or "").strip() for key in
                     ("fixture_id", "from_class", "to_class")):
            blocked.append("FIXTURE_BINDING_INCOMPLETE")
        else:
            ready.append({"from_class": str(row["from_class"]).lower(),
                          "to_class": str(row["to_class"]).lower()})
    return {"adapter": ADAPTER_ID, "ready": bool(ready) and ack_ok,
            "status": "APPROVED_CHAIN_EDGE_FIXTURES_CONFIGURED" if ready and ack_ok else
                      "APPROVED_CHAIN_EDGE_FIXTURES_MISSING" if not ready else
                      "EXPLICIT_OWNERSHIP_ACK_REQUIRED",
            "configured_edges": len(ready), "blocked_rows": blocked,
            "auto_configured": False}

def _public_host(host: str) -> bool:
    try:
        addresses = {item[4][0].split("%", 1)[0]
                     for item in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
        return bool(addresses) and all(_is_public_ip(value) for value in addresses)
    except (OSError, ValueError):
        return False


def _proof_artifact_digest(package: dict) -> str:
    artifact = str(package.get("evidence_artifact") or "")
    supplied = str(package.get("evidence_artifact_sha256") or "").strip().lower()
    if supplied and (
        len(supplied) != 64
        or any(char not in "0123456789abcdef" for char in supplied)
    ):
        return ""
    if not artifact:
        return supplied
    actual = hashlib.sha256(artifact.encode("utf-8")).hexdigest()
    if supplied and supplied != actual:
        return ""
    return actual


def _component_proofs(results: list[dict]) -> dict:
    proofs = {}
    for row in results or []:
        if (not isinstance(row, dict)
                or str(row.get("proof_status") or "").upper() != "EVIDENCE_CAPTURED"
                or row.get("fixture_only") is True
                or (
                    isinstance(row.get("evidence_package"), dict)
                    and (
                        row["evidence_package"].get("fixture_only") is True
                        or str(row["evidence_package"].get("proof_origin") or "").upper()
                           == "APPROVED_FIXTURE_ONLY"
                    )
                )
                or str(row.get("proof_origin") or "").upper() == "APPROVED_FIXTURE_ONLY"):
            continue
        package = row.get("evidence_package")
        if not isinstance(package, dict):
            continue
        # Fixture proof is keyed to its declared subject endpoint for adapter
        # compatibility checks, never treated as proof that the subject is vulnerable.
        target = str(row.get("target_url") or package.get("target") or row.get("url") or "")
        raw_kind = str(
            package.get("vulnerability_class") or package.get("class")
            or row.get("class") or package.get("validator") or ""
        ).strip().lower()
        kind = {
            "cors_preflight": "cors",
            "reflected_input_canary": "xss",
            "sql_syntax_error_canary": "sql_injection",
            "template_expression_canary": "template_injection",
            "open_redirect_canary": "open_redirect",
            "graphql_read_only": "graphql",
            "owned_synthetic_authorization": "authorization",
            "owned_callback_ssrf": "ssrf",
            "isolated_browser_xss_canary": "xss",
            "server_side_request_forgery": "ssrf",
            "cross_site_scripting": "xss",
            "cross_site_request_forgery": "csrf",
            "insecure_direct_object_reference": "idor",
            "xml_external_entity": "xxe",
            "remote_code_execution": "command_injection",
            "sql_injection": "sql_injection",
            "nosql_injection": "nosql_injection",
            "path_traversal": "path_traversal",
            "race_condition": "race_condition",
            "business_logic_abuse": "business_logic",
            "privilege_escalation": "privilege_escalation",
            "authentication_bypass": "authentication",
            "authorization_bypass": "authorization",
        }.get(raw_kind, raw_kind)
        scope_ref = str(package.get("scope_reference") or row.get("scope_reference") or "")
        adapter_id = str(row.get("proof_adapter") or package.get("proof_adapter") or "")
        adapter = LIVE_PROOF_ADAPTERS.get(adapter_id)
        origin_verified = bool(
            adapter
            and str(row.get("proof_adapter") or "") == adapter_id
            and str(package.get("proof_adapter") or "") == adapter_id
            and str(row.get("proof_origin") or "").upper() == adapter.evidence_origin
            and str(package.get("proof_origin") or "").upper() == adapter.evidence_origin
            and trusted_live_adapter(adapter_id, kind)
        )
        if target and kind and scope_ref and origin_verified:
            proofs[(target, kind, scope_ref)] = package
    return proofs


def run_approved_chain_edge_fixtures(program: dict, plans: list[dict],
                                     component_results: list[dict], *, limit: int = 4,
                                     start_offset: int = 0, cursor_digest: str = "") -> dict:
    """Page through approved fixture edge checks for independently proven components.

    The fixture service is researcher-owned infrastructure. Only in-scope component
    URLs are rechecked; contextual/out-of-scope nodes never enter this adapter.
    """
    handle = str((program or {}).get("handle") or "")
    if not handle:
        return {"status": "INVALID_PROGRAM_CONTEXT", "reason": "MISSING_PROGRAM_HANDLE",
                "checks_run": 0, "results": [], "coverage_complete": False,
                "cycle_complete": False}

    # No fixture edge can be constructed without independently captured component
    # proofs. Report this before policy gating so an empty proof inventory is not
    # mislabeled as a policy failure.
    proofs = _component_proofs(component_results)
    if not proofs:
        return {"status": "NO_INDEPENDENT_COMPONENT_PROOFS",
                "reason": "NO_COMPONENT_PROOFS_AVAILABLE",
                "checks_run": 0, "results": [], "coverage_complete": True,
                "cycle_complete": True, "candidate_edges": 0, "next_offset": 0,
                "inventory_digest": hashlib.sha256(b"[]").hexdigest()}

    fixture_config = _fixture_map()
    mapping = fixture_config.get("chain_edges", [])
    service_url = str(fixture_config.get("service_url") or "").strip()

    candidates, seen = [], set()
    for plan in plans or []:
        if not isinstance(plan, dict) or str(plan.get("program") or "") != handle:
            continue
        components = plan.get("components") if isinstance(plan.get("components"), list) else []
        for index, source in enumerate(components):
            if not isinstance(source, dict):
                continue
            for target in components[index + 1:]:
                if not isinstance(target, dict):
                    continue
                a = (str(source.get("endpoint") or ""),
                     str(source.get("class") or "").lower(),
                     str(source.get("scope_reference") or ""))
                b = (str(target.get("endpoint") or ""),
                     str(target.get("class") or "").lower(),
                     str(target.get("scope_reference") or ""))
                if a not in proofs or b not in proofs:
                    continue
                if service_url:
                    fixture_rows = [{
                        "url": _fixture_endpoint(service_url, "/hunter350/chain-edge"),
                        "fixture_id": "hunter350-edge-" + a[1] + "-" + b[1] + "-v1",
                        "from_class": a[1], "to_class": b[1],
                    }]
                else:
                    fixture_rows = mapping if isinstance(mapping, list) else []
                for fixture in fixture_rows:
                    if not isinstance(fixture, dict):
                        continue
                    if (str(fixture.get("from_class") or "").lower() != a[1]
                            or str(fixture.get("to_class") or "").lower() != b[1]):
                        continue
                    key = (str(plan.get("id") or ""), a, b,
                           str(fixture.get("fixture_id") or ""), str(fixture.get("url") or ""))
                    if key in seen:
                        continue
                    seen.add(key)
                    candidates.append((plan, a, b, fixture))

    inventory_digest = hashlib.sha256(json.dumps([
        [str(plan.get("id") or ""), list(a), list(b),
         str(fixture.get("fixture_id") or ""), str(fixture.get("url") or "")]
        for plan, a, b, fixture in candidates
    ], separators=(",", ":")).encode()).hexdigest()
    total = len(candidates)
    try:
        offset = max(0, int(start_offset or 0))
    except (TypeError, ValueError, OverflowError):
        offset = 0
    if cursor_digest and cursor_digest != inventory_digest:
        offset = 0
    if total and offset >= total:
        offset = 0

    if not candidates:
        return {"status": "NO_ELIGIBLE_PROVEN_COMPONENT_PAIRS",
                "reason": "NO_MATCHING_CHAIN_PLAN_WITH_TWO_INDEPENDENT_COMPONENT_PROOFS",
                "checks_run": 0, "results": [], "coverage_complete": True,
                "cycle_complete": True, "candidate_edges": 0,
                "processed_edges": 0, "next_offset": 0,
                "inventory_digest": inventory_digest}

    policy_text = str(program.get("policy") or "")
    program_policy_status = automation_policy_status(policy_text)
    if program_policy_status in {"AUTOMATION_PROHIBITED", "PRIOR_APPROVAL_REQUIRED"}:
        return {
            "status": "BLOCKED_POLICY", "policy_status": program_policy_status,
            "reason": "PROGRAM_POLICY_PROHIBITS_AUTOMATED_ACTIVITY",
            "checks_run": 0, "results": [], "coverage_complete": False,
            "cycle_complete": True,
        }
    if program.get("research_eligible") is not True:
        return {"status": "BLOCKED_POLICY", "policy_status": "PROGRAM_NOT_RESEARCH_ELIGIBLE",
                "reason": "PROGRAM_NOT_RESEARCH_ELIGIBLE",
                "checks_run": 0, "results": [], "coverage_complete": False,
                "cycle_complete": True, "inventory_digest": inventory_digest,
                "next_offset": offset}
    # Fixture traffic is sent only to the researcher's configured fixture service.
    # Program components are never sent fixture payloads; they are checked only
    # for current program eligibility and exact structured-scope membership.
    readiness = chain_fixture_readiness()
    if not readiness["ready"]:
        return {"status": readiness["status"], "checks_run": 0, "results": [],
                "readiness": readiness, "coverage_complete": False,
                "cycle_complete": True, "candidate_edges": len(candidates),
                "processed_edges": 0, "next_offset": offset,
                "inventory_digest": inventory_digest}
    try:
        scopes = fetch_structured_scopes(handle)
    except Exception:  # noqa: BLE001 - fail-closed external boundary; caller records status
        return {"status": "STRUCTURED_SCOPE_REFRESH_FAILED", "checks_run": 0,
                "results": [], "readiness": readiness, "coverage_complete": False,
                "cycle_complete": False, "inventory_digest": inventory_digest,
                "next_offset": offset}

    maximum = max(1, min(int(limit), MAX_EDGE_CHECKS))
    page = candidates[offset:offset + maximum]
    if not page:
        return {"status": "NO_ELIGIBLE_PROVEN_COMPONENT_PAIRS", "checks_run": 0,
                "results": [], "readiness": readiness, "coverage_complete": True,
                "cycle_complete": True, "candidate_edges": 0,
                "inventory_digest": inventory_digest, "next_offset": 0}

    rows, requests, processed = [], 0, 0
    rate_limited = False
    retry_after_seconds = 0
    for plan, a, b, fixture in page:
        fixture_url = str(fixture.get("url") or "")
        host = urlsplit(fixture_url).hostname or ""
        if not _public_host(host):
            rows.append({"status": "FIXTURE_HOST_NOT_PUBLIC",
                         "proof_status": "NOT_PROVEN", "plan_id": plan.get("id")})
            break

        # Re-fetch current scope and policy for both active components. The fixture
        # endpoint itself is never treated as a bounty asset.
        component_assets = {}
        for endpoint, kind, scope_ref in (a, b):
            asset = None
            for raw in scopes:
                candidate_asset = scope_asset_from_api(raw, handle)
                if (candidate_asset
                        and candidate_asset.scope_reference == scope_ref
                        and candidate_asset.eligible_for_submission
                        and url_is_in_scope(endpoint, candidate_asset)):
                    asset = candidate_asset
                    break
            if not asset:
                component_assets = {}
                break
            asset_policy_status = asset_automation_policy_status(
                str(asset.instruction or ""), policy_text
            )
            if asset_policy_status in {"AUTOMATION_PROHIBITED", "PRIOR_APPROVAL_REQUIRED"}:
                component_assets = {}
                break
            component_assets[(endpoint, kind, scope_ref)] = asset
        if len(component_assets) != 2:
            rows.append({"status": "COMPONENT_SCOPE_RECHECK_FAILED",
                         "proof_status": "NOT_PROVEN", "plan_id": plan.get("id")})
            processed += 1
            continue

        # The fixture endpoint is researcher-owned, but both production components
        # must still pass the shared live authorization guard immediately before the
        # POST. This rechecks current program policy and exact component scope.
        authorization_failure = None
        force_authorization_refresh = True
        for (endpoint, _kind, _scope_ref), asset in component_assets.items():
            guard = ScopeAuthorizationGuard(
                program, asset, endpoint,
                required_permission="SCOPE_ONLY",
            )
            if not guard(force=force_authorization_refresh):
                authorization_failure = str(guard.reason or "AUTHORIZATION_RECHECK_FAILED")
                break
            # The guard cache contains the full current scope inventory for this
            # program; reuse that same fresh snapshot for the second component.
            force_authorization_refresh = False
        if authorization_failure:
            rows.append({
                "status": "BLOCKED_AUTHORIZATION",
                "authorization_reason": authorization_failure,
                "proof_status": "NOT_PROVEN", "plan_id": plan.get("id"),
            })
            processed += 1
            continue

        nonce = secrets.token_hex(16)
        payload = {
            "protocol": PROTOCOL, "adapter": ADAPTER_ID,
            "correlation_id": nonce, "fixture_id": str(fixture.get("fixture_id") or ""),
            "program_handle": handle,
            "from_scope_reference": a[2], "to_scope_reference": b[2],
            "plan_id": str(plan.get("id") or ""),
            "components": [
                {"endpoint": a[0], "class": a[1], "scope_reference": a[2],
                 "proof_artifact_sha256": _proof_artifact_digest(proofs[a])},
                {"endpoint": b[0], "class": b[1], "scope_reference": b[2],
                 "proof_artifact_sha256": _proof_artifact_digest(proofs[b])},
            ],
            "safety": {"synthetic_data_only": True, "no_production_state_change": True,
                       "no_third_party_data": True, "no_arbitrary_payloads": True},
        }
        request = Request(
            fixture_url, data=json.dumps(payload, separators=(",", ":")).encode(),
            headers={"Content-Type": "application/json", "Accept": "application/json",
                     "User-Agent": "Hunter350-Approved-Chain-Edge/1.0",
                     "X-Hunter350-Correlation": nonce}, method="POST",
        )
        requests += 1
        try:
            with safe_https_opener(fixture_url, _NoRedirect()).open(request, timeout=12) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
                status = int(response.status)
        except HTTPError as exc:
            if exc.code in {429, 503}:
                rate_limited = True
                raw_retry = str((exc.headers or {}).get("Retry-After", "60"))
                try:
                    retry_after_seconds = max(1, min(int(raw_retry), 86400))
                except (TypeError, ValueError):
                    retry_after_seconds = 60
                rows.append({
                    "status": "EDGE_FIXTURE_RATE_LIMITED",
                    "http_status": int(exc.code),
                    "retry_after_seconds": retry_after_seconds,
                    "proof_status": "NOT_PROVEN", "plan_id": plan.get("id"),
                })
                break
            rows.append({"status": "EDGE_FIXTURE_REQUEST_FAILED",
                         "error_type": type(exc).__name__, "proof_status": "NOT_PROVEN",
                         "plan_id": plan.get("id")})
            break
        except (URLError, TimeoutError, OSError) as exc:
            rows.append({"status": "EDGE_FIXTURE_REQUEST_FAILED",
                         "error_type": type(exc).__name__, "proof_status": "NOT_PROVEN",
                         "plan_id": plan.get("id")})
            break
        if status != 200 or len(raw) > MAX_RESPONSE_BYTES:
            rows.append({"status": "EDGE_FIXTURE_RESPONSE_REJECTED",
                         "http_status": status, "proof_status": "NOT_PROVEN",
                         "plan_id": plan.get("id")})
            processed += 1
            continue
        try:
            result = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            result = {}
        if (not isinstance(result, dict) or result.get("protocol") != PROTOCOL
                or result.get("correlation_id") != nonce
                or result.get("fixture_id") != payload["fixture_id"]
                or result.get("program_handle") != handle
                or result.get("from_scope_reference") != a[2]
                or result.get("to_scope_reference") != b[2]):
            rows.append({"status": "EDGE_FIXTURE_BINDING_MISMATCH",
                         "proof_status": "NOT_PROVEN", "plan_id": plan.get("id")})
            processed += 1
            continue
        edge = result.get("chain_edge")
        if not isinstance(edge, dict):
            rows.append({"status": "EDGE_PROOF_MISSING", "proof_status": "NOT_PROVEN",
                         "plan_id": plan.get("id")})
            processed += 1
            continue
        expected = {
            "program": handle, "from_endpoint": a[0], "to_endpoint": b[0],
            "from_class": a[1], "to_class": b[1],
            "from_scope_reference": a[2], "to_scope_reference": b[2],
        }
        if any(edge.get(key) != value for key, value in expected.items()):
            rows.append({"status": "EDGE_COMPONENT_BINDING_MISMATCH",
                         "proof_status": "NOT_PROVEN", "plan_id": plan.get("id")})
            processed += 1
            continue
        artifact = str(edge.get("evidence_artifact") or "")
        digest = str(edge.get("evidence_sha256") or "").lower()
        if (not artifact or len(digest) != 64
                or hashlib.sha256(artifact.encode("utf-8")).hexdigest() != digest
                or edge.get("dependency_proven") is not True
                or edge.get("combined_impact_reproduced") is not True
                or edge.get("reproducible") is not True
                or not str(edge.get("dependency") or "").strip()
                or not str(edge.get("combined_impact") or "").strip()):
            rows.append({"status": "EDGE_PROOF_CONTRACT_INCOMPLETE",
                         "proof_status": "NOT_PROVEN", "plan_id": plan.get("id")})
            processed += 1
            continue
        edge["proof_origin"] = "APPROVED_FIXTURE_ONLY"
        rows.append({
            "url": fixture_url, "scope_reference": a[2],
            "check": "APPROVED_CHAIN_EDGE_FIXTURE", "status": "EDGE_FIXTURE_PROOF_CAPTURED",
            "proof_status": "FIXTURE_EVIDENCE_CAPTURED", "proof_adapter": ADAPTER_ID,
            "proof_origin": "APPROVED_FIXTURE_ONLY", "plan_id": plan.get("id"),
            "evidence_package": {"chain_edge": edge}, "fixture_only": True,
            "target_requests": 0, "fixture_requests": 1,
        })
        processed += 1
        if requests >= maximum:
            break

    next_offset = offset + processed
    cycle_complete = next_offset >= total
    if cycle_complete:
        next_offset = 0
    failed_statuses = {
        "FIXTURE_HOST_NOT_PUBLIC", "COMPONENT_SCOPE_RECHECK_FAILED",
        "BLOCKED_AUTHORIZATION", "EDGE_FIXTURE_REQUEST_FAILED",
        "EDGE_FIXTURE_RATE_LIMITED", "EDGE_FIXTURE_RESPONSE_REJECTED",
        "EDGE_FIXTURE_BINDING_MISMATCH", "EDGE_PROOF_MISSING",
        "EDGE_COMPONENT_BINDING_MISMATCH", "EDGE_PROOF_CONTRACT_INCOMPLETE",
    }
    validator_failed = any(str(row.get("status") or "") in failed_statuses for row in rows)
    return {
        "status": "COMPLETED" if rows else "NO_ELIGIBLE_PROVEN_COMPONENT_PAIRS",
        "checks_run": requests, "results": rows, "readiness": readiness,
        "candidate_edges": total, "processed_edges": processed,
        "inventory_digest": inventory_digest, "start_offset": offset,
        "next_offset": next_offset, "cycle_complete": cycle_complete,
        "coverage_complete": cycle_complete and not validator_failed and not rate_limited,
        "rate_limited": rate_limited,
        "retry_after_seconds": retry_after_seconds,
        "note": "Fixture-edge proof is synthetic-only and is never represented as a live-target chain finding.",
    }
