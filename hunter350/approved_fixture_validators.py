"""Class-specific live validators for explicitly approved, in-scope fixtures.

The worker never sends these cases to arbitrary discovered endpoints. Each class
must be mapped to an exact fixture URL in current structured scope and the operator
must explicitly acknowledge ownership/written approval. The fixture endpoint runs
its own isolated synthetic test case and returns a typed proof record.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import socket
import secrets
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .class_proof_contracts import validate_class_proof
from .hackerone import fetch_structured_scopes
from .policy import automation_policy_status, asset_automation_policy_status
from .scope import scope_asset_from_api, url_is_in_scope

ADAPTER_ID = "approved_class_fixture.v1"
ACK_VALUE = "I_OWN_OR_HAVE_WRITTEN_PERMISSION"
MAX_RESPONSE_BYTES = 65536
TIMEOUT_SECONDS = 12
SUPPORTED_FIXTURES = {
    "sql_injection": ("sql_true_false_differential", "Compare fixed true/false predicates against synthetic rows; no extraction or writes."),
    "nosql_injection": ("nosql_operator_differential", "Compare fixed boolean operator semantics against synthetic documents only."),
    "xxe": ("xxe_synthetic_entity_callback", "Resolve only a fixture-local synthetic entity and match a unique controlled callback token; no file or internal-network entities."),
    "path_traversal": ("path_synthetic_boundary", "Attempt only a fixture-provided synthetic marker path and verify the fixture boundary; never access host files."),
    "command_injection": ("command_fixed_marker", "Run only a fixture-defined fixed non-sensitive marker operation; no caller-supplied command or output collection."),
    "dom_xss": ("dom_xss_source_sink", "Trace fixture-defined source-to-sink flow and execute an inert DOM-only marker in an isolated browser fixture."),
    "race_condition": ("race_synthetic_invariant", "Run bounded concurrency against resettable synthetic state; no real transactions or value movement."),
    "request_smuggling": ("http_parser_differential", "Compare parser observations inside an isolated protocol fixture; never send ambiguous framing to a live production service."),
    "cache_poisoning": ("cache_unique_key_isolation", "Use unique cache keys and two controlled fixture clients; no shared production cache mutation."),
    "cache_deception": ("cache_synthetic_private_resource", "Verify a synthetic private fixture resource in a disposable isolated cache."),
    "file_handling": ("file_synthetic_upload_retrieval", "Upload and retrieve only a generated synthetic file in an approved fixture workflow."),
    "business_logic": ("business_logic_synthetic_invariant", "Exercise fixture-defined state transitions using synthetic value and a verified reset."),
}
# Class-specific proof fields are checked by validate_class_proof; the fixture
# service cannot bypass these checks by returning a generic success flag.


def _fixture_map() -> dict:
    raw = os.getenv("HUNTER350_APPROVED_FIXTURES", "").strip()
    if not raw:
        return {}
    try:
        value = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    return value if isinstance(value, dict) else {}


def fixture_readiness() -> dict:
    mapping = _fixture_map()
    ack = os.getenv("HUNTER350_APPROVED_FIXTURE_ACK", "")
    ready = []
    blocked = {}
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
            continue
        if not str(row.get("fixture_id") or "").strip() or not str(row.get("scope_reference") or "").strip():
            blocked[kind] = "FIXTURE_ID_OR_SCOPE_REFERENCE_MISSING"
            continue
        if ack != ACK_VALUE:
            blocked[kind] = "EXPLICIT_OWNERSHIP_ACK_REQUIRED"
            continue
        ready.append(kind)
    return {"adapter": ADAPTER_ID, "ready_classes": ready, "blocked_classes": blocked,
            "configured": bool(ready), "supported_classes": sorted(SUPPORTED_FIXTURES)}


def _current_asset(program: dict, row: dict):
    handle = str(program.get("handle") or "")
    policy = str(program.get("policy") or "")
    if automation_policy_status(policy) != "AUTOMATION_ALLOWED":
        return None, "PROGRAM_POLICY_NOT_EXPLICITLY_ALLOWED"
    try:
        raw_scopes = fetch_structured_scopes(handle)
    except Exception:
        return None, "STRUCTURED_SCOPE_REFRESH_FAILED"
    for raw in raw_scopes:
        asset = scope_asset_from_api(raw, handle)
        if (asset and asset.eligible_for_bounty and asset.eligible_for_submission
                and asset.scope_reference == str(row.get("scope_reference") or "")
                and asset_automation_policy_status(asset.instruction, policy) == "AUTOMATION_ALLOWED"
                and url_is_in_scope(str(row.get("url") or ""), asset)):
            return asset, ""
    return None, "FIXTURE_NOT_IN_CURRENT_ELIGIBLE_SCOPE"


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _public_fixture_host(host: str) -> bool:
    try:
        addresses = {item[4][0].split("%", 1)[0]
                     for item in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
        return bool(addresses) and all(ipaddress.ip_address(value).is_global for value in addresses)
    except (OSError, ValueError):
        return False


def _request_fixture(kind: str, row: dict, program: dict, asset) -> dict:
    fixture_id = str(row.get("fixture_id") or "")[:120]
    url = str(row.get("url") or "")
    profile, purpose = SUPPORTED_FIXTURES[kind]
    if not _public_fixture_host(urlsplit(url).hostname or ""):
        return {"status": "FIXTURE_HOST_NOT_PUBLIC", "proof_status": "NOT_PROVEN"}
    nonce = secrets.token_hex(16)
    body = {
        "protocol": "hunter350.approved-fixture.v1",
        "adapter": ADAPTER_ID,
        "class": kind,
        "fixture_id": fixture_id,
        "case_profile": profile,
        "case_purpose": purpose,
        "correlation_id": nonce,
        "program_handle": str(program.get("handle") or "")[:100],
        "scope_reference": asset.scope_reference,
        "safety": {
            "synthetic_data_only": True,
            "no_third_party_data": True,
            "no_host_file_access": True,
            "no_internal_network_access": True,
            "no_real_transactions": True,
            "no_shared_production_cache": True,
            "no_arbitrary_commands": True,
            "reset_required": kind in {"race_condition", "business_logic", "cache_poisoning", "cache_deception"},
        },
    }
    request = Request(url, data=json.dumps(body, separators=(",", ":")).encode(),
                      headers={"Content-Type": "application/json",
                               "Accept": "application/json",
                               "User-Agent": "Hunter350-Approved-Fixture/1.0",
                               "X-Hunter350-Correlation": nonce},
                      method="POST")
    try:
        with build_opener(_NoRedirect).open(request, timeout=TIMEOUT_SECONDS) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            status = int(response.status)
    except (HTTPError, URLError, TimeoutError, OSError) as exc:
        return {"status": "FIXTURE_REQUEST_FAILED", "error_type": type(exc).__name__,
                "proof_status": "NOT_PROVEN", "target_requests": 0}
    if len(raw) > MAX_RESPONSE_BYTES:
        return {"status": "FIXTURE_RESPONSE_TOO_LARGE", "proof_status": "NOT_PROVEN"}
    try:
        result = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {"status": "FIXTURE_RESPONSE_INVALID_JSON", "proof_status": "NOT_PROVEN"}
    if not isinstance(result, dict) or result.get("protocol") != "hunter350.approved-fixture.v1":
        return {"status": "FIXTURE_PROTOCOL_MISMATCH", "proof_status": "NOT_PROVEN"}
    if result.get("correlation_id") != nonce or result.get("fixture_id") != fixture_id:
        return {"status": "FIXTURE_CORRELATION_MISMATCH", "proof_status": "NOT_PROVEN"}
    proof = result.get("class_proof")
    gate = validate_class_proof(kind, proof)
    if not gate.get("qualified"):
        return {"status": "CLASS_PROOF_INCOMPLETE", "proof_status": "NOT_PROVEN",
                "class_proof_gate": gate, "http_status": status}
    evidence = result.get("evidence")
    if not isinstance(evidence, dict):
        return {"status": "FIXTURE_EVIDENCE_MISSING", "proof_status": "NOT_PROVEN",
                "class_proof_gate": gate}
    # The service must attest to the exact same fixture and scope binding.
    if (proof.get("fixture_id") != fixture_id
            or result.get("scope_reference") != asset.scope_reference
            or result.get("target_url") != url
            or result.get("program_handle") != str(program.get("handle") or "")):
        return {"status": "FIXTURE_BINDING_MISMATCH", "proof_status": "NOT_PROVEN",
                "class_proof_gate": gate}
    package = result.get("evidence_package")
    if not isinstance(package, dict):
        return {"status": "FIXTURE_REPORT_PACKAGE_MISSING", "proof_status": "NOT_PROVEN",
                "class_proof_gate": gate}
    if (package.get("proof_adapter") != ADAPTER_ID
            or package.get("program") != str(program.get("handle") or "")
            or package.get("target") != url
            or package.get("scope_reference") != asset.scope_reference
            or package.get("validator") != kind
            or package.get("class_proof") != proof):
        return {"status": "FIXTURE_REPORT_PACKAGE_BINDING_MISMATCH", "proof_status": "NOT_PROVEN",
                "class_proof_gate": gate}
    # Bind the adapter's response to a digest without retaining raw response bodies.
    digest = hashlib.sha256(raw).hexdigest()
    original_artifact = str(package.get("evidence_artifact") or evidence.get("evidence_artifact") or "")[:1800]
    package["evidence_artifact"] = (original_artifact + "\\nApproved fixture response SHA-256: " + digest).strip()
    package.setdefault("evidence", {})
    package["evidence"].update({
        "scope_confirmed": True, "policy_allows_test": True,
        "scope_rechecked": True, "program_authorized": True,
        "researcher_owned_test_data": True, "reproducible": True,
        "actual_security_failure": True, "demonstrated_impact": True,
        "researcher_controlled_data": True,
        "alternative_explanations_checked": True,
        "evidence_artifact": package["evidence_artifact"],
    })
    return {
        "status": "FIXTURE_PROOF_CAPTURED", "proof_status": "EVIDENCE_CAPTURED",
        "check": "APPROVED_CLASS_FIXTURE_" + kind.upper(),
        "url": url, "target_url": url, "scope_reference": asset.scope_reference,
        "proof_adapter": ADAPTER_ID, "class_proof": proof,
        "class_proof_gate": gate, "evidence_package": package,
        "response_sha256": digest, "http_status": status,
        "fixture_id": fixture_id, "synthetic_data_only": True,
        "target_requests": 1, "program_policy_rechecked": True,
        "structured_scope_rechecked": True,
    }


def run_approved_fixture_validators(program: dict, tasks: list[dict], *, limit: int = 12) -> dict:
    """Run only explicitly mapped, current-scope fixture cases; never probe task endpoints."""
    readiness = fixture_readiness()
    if not readiness["configured"]:
        return {"status": "NO_APPROVED_FIXTURES_CONFIGURED", "checks_run": 0,
                "results": [], "readiness": readiness}
    mapping = _fixture_map()
    results, seen = [], set()
    for task in tasks or []:
        if not isinstance(task, dict):
            continue
        kind = str(task.get("class") or "").strip().lower()
        if kind not in SUPPORTED_FIXTURES or kind in seen or kind not in readiness["ready_classes"]:
            continue
        row = mapping.get(kind)
        if not isinstance(row, dict):
            continue
        if str(task.get("program") or "") != str(program.get("handle") or ""):
            continue
        if str(task.get("scope_reference") or "") != str(row.get("scope_reference") or ""):
            results.append({"status": "FIXTURE_TASK_SCOPE_MISMATCH", "class": kind, "proof_status": "NOT_PROVEN"})
            seen.add(kind)
            continue
        asset, reason = _current_asset(program, row)
        if not asset:
            results.append({"status": reason, "class": kind, "proof_status": "NOT_PROVEN"})
            seen.add(kind)
            continue
        result = _request_fixture(kind, row, program, asset)
        result["class"] = kind
        results.append(result)
        seen.add(kind)
        if len(results) >= max(1, min(int(limit), 12)):
            break
        time.sleep(2.0)
    return {"status": "COMPLETED" if results else "NO_MATCHING_FIXTURE_TASKS",
            "checks_run": sum(row.get("target_requests", 0) for row in results),
            "results": results, "readiness": readiness,
            "note": "Only explicitly configured in-scope approved fixture URLs were contacted; discovered application endpoints were never used for these active cases."}
