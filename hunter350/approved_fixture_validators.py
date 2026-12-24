"""Autonomous class-specific validation against explicitly approved fixtures.

Every configured class is scheduled independently of AI hypotheses. Fixtures must
be dedicated researcher-owned/approved endpoints in current eligible program scope.
No discovered production endpoint is substituted for a fixture.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import secrets
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request

from .class_proof_contracts import validate_class_proof
from .class_validators import CLASS_SPECS
from .hackerone import fetch_structured_scopes
from .impact_gate import evaluate_finding
from .policy import asset_automation_policy_status, automation_policy_status
from .safe_http import _is_public_ip, safe_https_opener
from .scope import scope_asset_from_api, url_is_in_scope
from .scope import target_url as scope_target_url
from .scope_guard import ScopeAuthorizationGuard

ADAPTER_ID = "approved_class_fixture.v1"
ACK_VALUE = "I_OWN_OR_HAVE_WRITTEN_PERMISSION"
MAX_RESPONSE_BYTES = 65536
TIMEOUT_SECONDS = 12
SUPPORTED_FIXTURES = {
    "sql_injection": ("sql_true_false_differential", "Fixed true/false predicates against synthetic rows; no extraction or writes."),
    "nosql_injection": ("nosql_operator_differential", "Fixed boolean operator semantics against synthetic documents only."),
    "xxe": ("xxe_synthetic_entity_callback", "Fixture-local synthetic entity and unique controlled callback; no file or internal-network entities."),
    "path_traversal": ("path_synthetic_boundary", "Fixture-provided synthetic marker path only; never host files."),
    "command_injection": ("command_fixed_marker", "Fixture-defined fixed non-sensitive marker; no caller-supplied command or output collection."),
    "dom_xss": ("dom_xss_source_sink", "Fixture-defined source-to-sink flow and inert DOM-only marker in isolated browser fixture."),
    "race_condition": ("race_synthetic_invariant", "Bounded concurrency against resettable synthetic state."),
    "request_smuggling": ("http_parser_differential", "Parser comparison inside isolated protocol fixture; no ambiguous framing to production."),
    "cache_poisoning": ("cache_unique_key_isolation", "Unique cache keys and two controlled fixture clients; no shared production cache mutation."),
    "cache_deception": ("cache_synthetic_private_resource", "Synthetic private resource in disposable isolated cache."),
    "file_handling": ("file_synthetic_upload_retrieval", "Generated synthetic file in approved upload/retrieval workflow."),
    "business_logic": ("business_logic_synthetic_invariant", "Synthetic state transitions with verified reset."),
    "authentication": ("authentication_owned_session_boundary", "Authenticated and anonymous session boundary checks using researcher-owned sessions only."),
    "api_exposure": ("api_exposure_synthetic_resource", "Anonymous versus owner access to a private synthetic API resource only."),
    "injection": ("injection_benign_fixture_differential", "Benign deterministic input differential against synthetic fixture records only."),
    "template_injection": ("template_injection_inert_arithmetic", "Inert arithmetic evaluation in an isolated researcher-owned template fixture only."),
    "authorization": ("authorization_two_owned_accounts", "Two distinct researcher-owned accounts access only a synthetic marker resource."),
    "idor": ("idor_two_owned_accounts", "Cross-account object authorization against a researcher-created synthetic object only."),
    "jwt": ("jwt_owned_token_validation", "Validation-boundary checks using only researcher-owned tokens; no live-account access."),
    "oauth": ("oauth_owned_client_state_redirect", "OAuth state and redirect checks using a researcher-owned client and accounts."),
    "privilege_escalation": ("privilege_two_owned_roles", "Role-boundary checks against synthetic resources using two researcher-owned roles."),
    "information_disclosure": ("disclosure_synthetic_secret", "Unauthorized-boundary checks against a synthetic secret marker only."),
    "prototype_pollution": ("prototype_pollution_isolated_marker", "Isolated fixture runtime marker and security-relevant gadget observation; no live runtime mutation."),
    "deserialization": ("deserialization_inert_type_marker", "Inert type-confusion marker in an isolated fixture; no gadget execution."),
    "websocket": ("websocket_owned_account_boundary", "Message authorization boundary using researcher-owned accounts and no third-party messages."),
    "csrf": ("csrf_owned_session_fixture", "Cross-origin request behavior confined to a researcher-owned disposable fixture session."),
    "http_host_header": ("host_header_owned_sink", "Host-input flow to a researcher-owned sink or mailbox; no real-user action."),
    "clickjacking": ("clickjacking_framing_fixture", "Framing policy and harmless synthetic sensitive-action context; no real action is triggered."),
}


def _fixture_map() -> dict:
    """Accept a single HTTPS service origin or the legacy per-class JSON map."""
    raw = os.getenv("HUNTER350_APPROVED_FIXTURES", "").strip()
    if not raw:
        return {}
    if raw.startswith("https://"):
        return {"service_url": raw}
    try:
        value = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def _valid_service_base(value: str) -> bool:
    try:
        parsed = urlsplit(str(value or ""))
        return bool(parsed.scheme == "https" and parsed.hostname
                    and not parsed.username and not parsed.password
                    and parsed.port in (None, 443)
                    and parsed.path in {"", "/"} and not parsed.query and not parsed.fragment)
    except ValueError:
        return False


def _fixture_endpoint(base: str, route: str) -> str:
    return str(base).rstrip("/") + route


def fixture_readiness() -> dict:
    mapping = _fixture_map()
    ack = os.getenv("HUNTER350_APPROVED_FIXTURE_ACK", "")
    service_url = str(mapping.get("service_url") or "").strip()
    if service_url:
        if not _valid_service_base(service_url):
            return {"adapter": ADAPTER_ID, "ready_classes": [],
                    "blocked_classes": {kind: "FIXTURE_SERVICE_ORIGIN_INVALID" for kind in SUPPORTED_FIXTURES},
                    "configured": False, "auto_configured": True,
                    "supported_classes": sorted(SUPPORTED_FIXTURES)}
        if ack != ACK_VALUE:
            return {"adapter": ADAPTER_ID, "ready_classes": [],
                    "blocked_classes": {kind: "EXPLICIT_OWNERSHIP_ACK_REQUIRED" for kind in SUPPORTED_FIXTURES},
                    "configured": False, "auto_configured": True,
                    "supported_classes": sorted(SUPPORTED_FIXTURES)}
        return {"adapter": ADAPTER_ID, "ready_classes": sorted(SUPPORTED_FIXTURES),
                "blocked_classes": {}, "configured": True, "auto_configured": True,
                "service_url": service_url, "supported_classes": sorted(SUPPORTED_FIXTURES)}

    ready, blocked = [], {}
    for kind in SUPPORTED_FIXTURES:
        row = mapping.get(kind)
        if not isinstance(row, dict):
            blocked[kind] = "FIXTURE_MAPPING_MISSING"
            continue
        url = str(row.get("url") or "")
        parsed = urlsplit(url)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
                or parsed.port not in (None, 443) or parsed.query or parsed.fragment):
            blocked[kind] = "FIXTURE_URL_INVALID"
        elif (not str(row.get("fixture_id") or "").strip()
              or not str(row.get("scope_reference") or "").strip()
              or not str(row.get("target_url") or "").strip()):
            blocked[kind] = "FIXTURE_ID_TARGET_URL_OR_SCOPE_REFERENCE_MISSING"
        else:
            target = urlsplit(str(row.get("target_url") or ""))
            if (target.scheme != "https" or not target.hostname
                    or "@" in target.netloc or target.username or target.password or target.fragment):
                blocked[kind] = "IN_SCOPE_TARGET_URL_INVALID"
            elif ack != ACK_VALUE:
                blocked[kind] = "EXPLICIT_OWNERSHIP_ACK_REQUIRED"
            else:
                ready.append(kind)
    return {"adapter": ADAPTER_ID, "ready_classes": ready, "blocked_classes": blocked,
            "configured": bool(ready), "auto_configured": False,
            "supported_classes": sorted(SUPPORTED_FIXTURES)}


def _auto_fixture_row(kind: str, service_url: str, program: dict,
                      raw_scopes: list[dict]) -> tuple[dict | None, object | None, str]:
    """Choose one currently eligible in-scope asset as context; never request it."""
    policy = str(program.get("policy") or "")
    if program.get("research_eligible") is not True:
        return None, None, "PROGRAM_NOT_RESEARCH_ELIGIBLE"
    if automation_policy_status(policy) not in {"AUTOMATION_ALLOWED", "AUTOMATED_SCANNING_ALLOWED"}:
        return None, None, "PROGRAM_POLICY_NOT_EXPLICITLY_ALLOWED"
    for raw in raw_scopes:
        asset = scope_asset_from_api(raw, str(program.get("handle") or ""))
        if (not asset or asset.asset_type == "WILDCARD"
                or not asset.eligible_for_submission
                or asset_automation_policy_status(asset.instruction, policy)
                   not in {"AUTOMATION_ALLOWED", "AUTOMATED_SCANNING_ALLOWED"}):
            continue
        try:
            subject = scope_target_url(asset)
        # Malformed scope assets are skipped; they must never widen active scope.
        except Exception:  # noqa: BLE001
            continue
        if not url_is_in_scope(subject, asset):
            continue
        return ({
            "url": _fixture_endpoint(service_url, "/hunter350/validate"),
            "fixture_id": "hunter350-" + kind + "-v1",
            "target_url": subject,
            "scope_reference": asset.scope_reference,
        }, asset, "")
    return None, None, "NO_CURRENT_ELIGIBLE_SCOPE_TARGET_FOR_FIXTURE_CONTEXT"

def _current_asset(program: dict, row: dict, raw_scopes: list[dict] | None = None):
    handle, policy = str(program.get("handle") or ""), str(program.get("policy") or "")
    if program.get("research_eligible") is not True:
        return None, "PROGRAM_NOT_RESEARCH_ELIGIBLE"
    if automation_policy_status(policy) not in {"AUTOMATION_ALLOWED", "AUTOMATED_SCANNING_ALLOWED"}:
        return None, "PROGRAM_POLICY_NOT_EXPLICITLY_ALLOWED"
    if raw_scopes is None:
        try:
            raw_scopes = fetch_structured_scopes(handle)
        except Exception:  # noqa: BLE001 - fail-closed external boundary; caller records status
            return None, "STRUCTURED_SCOPE_REFRESH_FAILED"
    for raw in raw_scopes:
        asset = scope_asset_from_api(raw, handle)
        if (asset and asset.eligible_for_submission
                and asset.scope_reference == str(row.get("scope_reference") or "")
                and asset_automation_policy_status(asset.instruction, policy)
                    in {"AUTOMATION_ALLOWED", "AUTOMATED_SCANNING_ALLOWED"}
                and url_is_in_scope(str(row.get("target_url") or ""), asset)):
            return asset, ""
    return None, "FIXTURE_NOT_IN_CURRENT_ELIGIBLE_SCOPE"


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _public_fixture_host(host: str) -> bool:
    try:
        addresses = {item[4][0].split("%", 1)[0]
                     for item in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
        return bool(addresses) and all(_is_public_ip(ipaddress.ip_address(value)) for value in addresses)
    except (OSError, ValueError):
        return False


def _request_fixture(kind: str, row: dict, program: dict, asset, authorization_check=None) -> dict:
    fixture_id, url = str(row.get("fixture_id") or "")[:120], str(row.get("url") or "")
    profile, purpose = SUPPORTED_FIXTURES[kind]
    if not _public_fixture_host(urlsplit(url).hostname or ""):
        return {"class": kind, "status": "FIXTURE_HOST_NOT_PUBLIC", "proof_status": "NOT_PROVEN"}
    nonce = secrets.token_hex(16)
    handle = str(program.get("handle") or "")
    body = {
        "protocol": "hunter350.approved-fixture.v1", "adapter": ADAPTER_ID,
        "class": kind, "fixture_id": fixture_id, "case_profile": profile,
        "case_purpose": purpose, "correlation_id": nonce,
        "program_handle": handle[:100], "scope_reference": asset.scope_reference,
        "target_url": str(row.get("target_url") or ""),
        "fixture_url": url,
        "safety": {"synthetic_data_only": True, "no_third_party_data": True,
                   "no_host_file_access": True, "no_internal_network_access": True,
                   "no_real_transactions": True, "no_shared_production_cache": True,
                   "no_arbitrary_commands": True,
                   "reset_required": kind in {"race_condition", "business_logic", "cache_poisoning", "cache_deception"}},
    }
    if callable(authorization_check) and not authorization_check():
        return {"class": kind, "status": "BLOCKED_AUTHORIZATION",
                "authorization_revoked": True, "proof_status": "NOT_PROVEN"}
    request = Request(url, data=json.dumps(body, separators=(",", ":")).encode(),
                      headers={"Content-Type": "application/json", "Accept": "application/json",
                               "User-Agent": "Hunter350-Approved-Fixture/1.1",
                               "X-Hunter350-Correlation": nonce}, method="POST")
    try:
        with safe_https_opener(url, _NoRedirect()).open(request, timeout=TIMEOUT_SECONDS) as response:
            status = int(response.status)
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except HTTPError as exc:
        with exc:
            if exc.code in {429, 503}:
                raw_retry = str((exc.headers or {}).get("Retry-After", "60"))
                try:
                    retry_after = max(1, min(int(raw_retry), 86400))
                except (TypeError, ValueError):
                    retry_after = 60
                return {
                    "class": kind, "status": "FIXTURE_RATE_LIMITED",
                    "http_status": int(exc.code), "rate_limited": True,
                    "retry_after_seconds": retry_after, "proof_status": "NOT_PROVEN",
                }
            return {"class": kind, "status": "FIXTURE_REQUEST_FAILED",
                    "error_type": type(exc).__name__, "http_status": int(exc.code),
                    "proof_status": "NOT_PROVEN"}
    except (URLError, TimeoutError, OSError) as exc:
        return {"class": kind, "status": "FIXTURE_REQUEST_FAILED",
                "error_type": type(exc).__name__, "proof_status": "NOT_PROVEN"}
    if status != 200:
        return {"class": kind, "status": "FIXTURE_HTTP_STATUS_NOT_SUCCESS",
                "http_status": status, "proof_status": "NOT_PROVEN"}
    if len(raw) > MAX_RESPONSE_BYTES:
        return {"class": kind, "status": "FIXTURE_RESPONSE_TOO_LARGE", "proof_status": "NOT_PROVEN"}
    try:
        result = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {"class": kind, "status": "FIXTURE_RESPONSE_INVALID_JSON", "proof_status": "NOT_PROVEN"}
    if not isinstance(result, dict) or result.get("protocol") != "hunter350.approved-fixture.v1":
        return {"class": kind, "status": "FIXTURE_PROTOCOL_MISMATCH", "proof_status": "NOT_PROVEN"}
    if (result.get("correlation_id") != nonce or result.get("fixture_id") != fixture_id
            or result.get("class") != kind or result.get("program_handle") != handle
            or result.get("scope_reference") != asset.scope_reference
            or result.get("target_url") != str(row.get("target_url") or "")
            or result.get("fixture_url") != url):
        return {"class": kind, "status": "FIXTURE_BINDING_MISMATCH", "proof_status": "NOT_PROVEN"}
    proof = result.get("class_proof")
    gate = validate_class_proof(kind, proof)
    if not gate.get("qualified"):
        return {"class": kind, "status": "CLASS_PROOF_INCOMPLETE",
                "proof_status": "NOT_PROVEN", "class_proof_gate": gate}
    package = result.get("evidence_package")
    if not isinstance(package, dict):
        return {"class": kind, "status": "FIXTURE_REPORT_PACKAGE_MISSING", "proof_status": "NOT_PROVEN"}
    if (package.get("proof_adapter") != ADAPTER_ID or package.get("program") != handle
            or package.get("target") != url or package.get("scope_reference") != asset.scope_reference
            or package.get("validator") != kind or package.get("class_proof") != proof):
        return {"class": kind, "status": "FIXTURE_REPORT_PACKAGE_BINDING_MISMATCH",
                "proof_status": "NOT_PROVEN", "class_proof_gate": gate}
    evidence = package.get("evidence")
    outer_evidence = result.get("evidence")
    if not isinstance(evidence, dict) or not isinstance(outer_evidence, dict):
        return {"class": kind, "status": "FIXTURE_EVIDENCE_MISSING", "proof_status": "NOT_PROVEN"}
    if outer_evidence != evidence:
        return {"class": kind, "status": "FIXTURE_EVIDENCE_MISMATCH", "proof_status": "NOT_PROVEN"}
    spec = CLASS_SPECS.get(kind)
    if spec and any(evidence.get(flag) is True or proof.get(flag) is True for flag in spec.forbidden):
        return {"class": kind, "status": "PROHIBITED_METHOD_REJECTED",
                "proof_status": "NOT_PROVEN", "class_proof_gate": gate}
    # Locally verified facts may be added; vulnerability impact/reproducibility flags
    # must originate in the returned evidence and pass the downstream evidence gate.
    evidence.update({"scope_rechecked": True, "program_authorized": True,
                     "researcher_owned_test_data": True})
    digest = hashlib.sha256(raw).hexdigest()
    existing_artifact = str(package.get("evidence_artifact") or evidence.get("evidence_artifact") or "")[:1800]
    package["evidence_artifact"] = (existing_artifact + "\nApproved fixture response SHA-256: " + digest).strip()
    evidence["evidence_artifact"] = package["evidence_artifact"]
    package["fixture_only"] = True
    package["proof_origin"] = "APPROVED_FIXTURE_ONLY"
    synthetic_ok = (
        evidence.get("fixture_only") is True
        and evidence.get("production_target_tested") is False
        and evidence.get("reproducible") is True
    )
    impact_gate = evaluate_finding(evidence)
    if not synthetic_ok and not impact_gate.reportable:
        return {"class": kind, "status": "FIXTURE_IMPACT_GATE_FAILED",
                "proof_status": "NOT_PROVEN", "impact_gate_reasons": list(impact_gate.reasons),
                "class_proof_gate": gate}
    return {"class": kind, "status": "FIXTURE_PROOF_CAPTURED", "proof_status": "EVIDENCE_CAPTURED",
            "check": "APPROVED_CLASS_FIXTURE_" + kind.upper(), "url": url,
            "fixture_url": url, "target_url": str(row.get("target_url") or ""),
            "scope_reference": asset.scope_reference, "proof_adapter": ADAPTER_ID,
            "fixture_only": True, "proof_origin": "APPROVED_FIXTURE_ONLY",
            "class_proof": proof, "class_proof_gate": gate, "evidence_package": package,
            "response_sha256": digest, "http_status": status, "fixture_id": fixture_id,
            "synthetic_data_only": True, "target_requests": 0, "fixture_requests": 1,
            "program_policy_rechecked": True, "structured_scope_rechecked": True}


def run_approved_fixture_validators(program: dict, tasks: list[dict] | None = None, *,
                                    limit: int = 12, start_offset: int = 0,
                                    cursor_digest: str = "") -> dict:
    """Sweep configured classes; a single service origin can auto-configure all profiles."""
    handle = str(program.get("handle") or "")
    requested_classes = sorted({
        str(task.get("class") or "").strip().lower()
        for task in (tasks or [])
        if isinstance(task, dict)
        and str(task.get("class") or "").strip().lower() in SUPPORTED_FIXTURES
    }) if tasks is not None else sorted(SUPPORTED_FIXTURES)
    readiness = fixture_readiness()
    mapping = _fixture_map()
    if not requested_classes:
        return {"status": "NO_RELEVANT_FIXTURE_CLASSES", "checks_run": 0,
                "results": [], "readiness": readiness, "coverage_complete": True,
                "cycle_complete": True, "candidate_classes": 0,
                "processed_classes": 0, "unconfigured_classes": [],
                "next_offset": 0}
    if not readiness["configured"]:
        return {"status": "NO_APPROVED_FIXTURES_CONFIGURED", "checks_run": 0,
                "results": [], "readiness": readiness, "coverage_complete": False,
                "cycle_complete": True, "candidate_classes": len(requested_classes),
                "processed_classes": 0, "unconfigured_classes": requested_classes,
                "next_offset": 0}
    ready_classes = set(readiness.get("ready_classes", []))
    scheduled = [{"class": kind, "program": handle}
                 for kind in requested_classes if kind in ready_classes]
    fixture_config = _fixture_map()
    service_url_cfg = str(fixture_config.get("service_url") or "")
    per_class_digest = {
        row["class"]: {
            "url": str((fixture_config.get(row["class"]) or {}).get("url") or ""),
            "fixture_id": str((fixture_config.get(row["class"]) or {}).get("fixture_id") or ""),
            "scope_reference": str((fixture_config.get(row["class"]) or {}).get("scope_reference") or ""),
        }
        for row in scheduled if not service_url_cfg and isinstance(fixture_config.get(row["class"]), dict)
    }
    inventory_digest = hashlib.sha256(json.dumps({
        "classes": [row["class"] for row in scheduled],
        "service_url": service_url_cfg,
        "per_class": per_class_digest,
    }, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    offset = max(0, int(start_offset or 0))
    if cursor_digest and cursor_digest != inventory_digest:
        offset = 0
    if scheduled:
        if offset >= len(scheduled):
            offset = 0
    else:
        offset = 0
    max_checks = max(1, min(int(limit), len(SUPPORTED_FIXTURES)))
    page = scheduled[offset:offset + max_checks]
    results, executed = [], set()
    fixture_requests = 0
    authorization_snapshot_refreshed = False
    try:
        current_scopes = fetch_structured_scopes(handle)
    except Exception:  # noqa: BLE001 - fail-closed external boundary; caller records status
        return {"status": "STRUCTURED_SCOPE_REFRESH_FAILED", "checks_run": 0,
                "results": [{"status": "STRUCTURED_SCOPE_REFRESH_FAILED", "proof_status": "NOT_PROVEN"}],
                "readiness": readiness}
    service_url = str(mapping.get("service_url") or "").strip()
    prepared = []
    # Resolve every class and refresh exact scope/authorization serially before
    # starting network work. This keeps authorization decisions deterministic.
    for task in page:
        kind = task["class"]
        if kind in executed or task["program"] != handle:
            continue
        if service_url:
            row, auto_asset, reason = _auto_fixture_row(kind, service_url, program, current_scopes)
            if not row or not auto_asset:
                results.append({"class": kind, "status": reason, "proof_status": "NOT_PROVEN"})
                executed.add(kind)
                continue
            asset, reason = _current_asset(program, row, current_scopes)
        else:
            row = mapping.get(kind)
            if not isinstance(row, dict):
                results.append({"class": kind, "status": "FIXTURE_MAPPING_MISSING",
                                "proof_status": "NOT_PROVEN"})
                executed.add(kind)
                continue
            asset, reason = _current_asset(program, row, current_scopes)
        if not asset:
            results.append({"class": kind, "status": reason, "proof_status": "NOT_PROVEN"})
            executed.add(kind)
            continue
        # Fixture POSTs go only to the researcher's configured fixture service;
        # target_url is metadata and is never contacted by this adapter.
        authorization_check = ScopeAuthorizationGuard(
            program, asset, str(row.get("target_url") or ""),
            interval_seconds=30.0,
            required_permission="SCOPE_ONLY",
        )
        force_refresh = not authorization_snapshot_refreshed
        authorization_snapshot_refreshed = True
        if not authorization_check(force=force_refresh):
            results.append({"class": kind, "status": "BLOCKED_AUTHORIZATION",
                            "authorization_reason": authorization_check.reason,
                            "proof_status": "NOT_PROVEN"})
            executed.add(kind)
            continue
        prepared.append((kind, row, asset, authorization_check))
        executed.add(kind)

    # Different vulnerability classes are independent fixture jobs. Execute them
    # concurrently with a conservative bound; each job rechecks its own live
    # authorization immediately before its fixture POST. No target is contacted.
    try:
        configured_workers = int(os.getenv("HUNTER350_FIXTURE_CONCURRENCY", "4"))
    except (TypeError, ValueError):
        configured_workers = 4
    max_workers = max(1, min(configured_workers, 2, len(prepared) or 1, max_checks))
    completed_results = []
    rate_limited = False
    if prepared:
        with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="h350-fixture") as pool:
            futures = {
                pool.submit(
                    _request_fixture, kind, row, program, asset,
                    authorization_check=authorization_check,
                ): kind
                for kind, row, asset, authorization_check in prepared
            }
            for future in as_completed(futures):
                kind = futures[future]
                try:
                    fixture_result = future.result()
                except Exception as exc:  # noqa: BLE001 - isolate one class adapter failure
                    fixture_result = {
                        "class": kind, "status": "FIXTURE_VALIDATOR_ERROR",
                        "error_type": type(exc).__name__, "proof_status": "NOT_PROVEN",
                    }
                attempted = fixture_result.get("status") not in {
                    "BLOCKED_AUTHORIZATION", "FIXTURE_HOST_NOT_PUBLIC",
                    "FIXTURE_VALIDATOR_ERROR",
                }
                fixture_result["fixture_request_attempted"] = attempted
                fixture_requests += int(attempted)
                completed_results.append(fixture_result)
                if fixture_result.get("rate_limited") is True:
                    rate_limited = True
        # Stable output ordering makes reports and cursor behavior reproducible.
        order = {kind: index for index, (kind, _, _, _) in enumerate(prepared)}
        completed_results.sort(key=lambda item: order.get(str(item.get("class") or ""), len(order)))
        results.extend(completed_results)
    rate_limited = rate_limited or any(
        isinstance(row, dict) and row.get("rate_limited") is True for row in results
    )
    retry_after_seconds = max((
        int(row.get("retry_after_seconds", 60) or 60)
        for row in results if isinstance(row, dict) and row.get("rate_limited") is True
    ), default=0)
    # If any concurrent class receives a server backoff, replay this page
    # after the persisted phase cooldown. This favors at-least-once execution
    # over silently skipping a class whose result may have been rate-limited.
    processed_classes = 0 if rate_limited else len(results)
    next_offset = offset + processed_classes
    cycle_complete = not rate_limited and next_offset >= len(scheduled)
    if cycle_complete:
        next_offset = 0
    unconfigured_classes = sorted(set(requested_classes) - ready_classes)
    fixture_checks_complete = (
        processed_classes == len(page)
        and all(row.get("status") == "FIXTURE_PROOF_CAPTURED" for row in results)
    )
    coverage_complete = (
        cycle_complete and not unconfigured_classes and fixture_checks_complete
    )
    proven = sum(1 for item in results if item.get("proof_status") == "EVIDENCE_CAPTURED")
    reason_counts = {}
    authorization_reason_counts = {}
    for item in results:
        reason = str(item.get("status") or "UNKNOWN")
        reason_counts[reason] = reason_counts.get(reason, 0) + 1
        if reason == "BLOCKED_AUTHORIZATION":
            auth_reason = str(item.get("authorization_reason") or "AUTHORIZATION_REASON_NOT_REPORTED")
            authorization_reason_counts[auth_reason] = authorization_reason_counts.get(auth_reason, 0) + 1
    return {"status": "COMPLETED" if results else "NO_CONFIGURED_CLASSES",
            "checks_run": fixture_requests, "fixture_requests": fixture_requests,
            "classes_attempted": [item.get("class") for item in results],
            "classes_proven": [item.get("class") for item in results if item.get("proof_status") == "EVIDENCE_CAPTURED"],
            "classes_not_proven": [item.get("class") for item in results if item.get("proof_status") != "EVIDENCE_CAPTURED"],
            "reason_counts": reason_counts,
            "authorization_reason_counts": authorization_reason_counts,
            "results": results, "readiness": readiness, "proven_count": proven,
            "candidate_classes": len(scheduled), "processed_classes": processed_classes,
            "unconfigured_classes": unconfigured_classes,
            "inventory_digest": inventory_digest, "start_offset": offset,
            "next_offset": next_offset, "cycle_complete": cycle_complete,
            "coverage_complete": coverage_complete,
            "execution_mode": "BOUNDED_PARALLEL_CLASS_VALIDATION",
            "max_workers": max_workers,
            "fixture_classes_scheduled": [kind for kind, _, _, _ in prepared],
            "rate_limited": rate_limited,
            "retry_after_seconds": retry_after_seconds,
            "note": "Auto-configured fixture results are synthetic protocol conformance only. They are never live-target vulnerability proof and remain excluded from production findings and report emails."}
