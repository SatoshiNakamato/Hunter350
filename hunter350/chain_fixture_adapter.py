"""Evidence-bound dependency-edge checks against approved researcher fixtures.

This adapter never claims a production chain from fixture success. It requires
independently captured component proofs, rechecks current policy/scope for both
components and the dedicated edge fixture, and accepts only a correlated,
artifact-hash-verified fixture response.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import secrets
import socket
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .approved_fixture_validators import (ACK_VALUE, _current_asset, _fixture_map,
                                           _fixture_endpoint, _valid_service_base)
from .hackerone import fetch_structured_scopes
from .policy import automation_policy_status, asset_automation_policy_status
from .scope import scope_asset_from_api, url_is_in_scope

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
    for row in rows[:MAX_EDGE_CHECKS]:
        if not isinstance(row, dict):
            blocked.append("INVALID_ROW")
            continue
        parsed = urlsplit(str(row.get("url") or ""))
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username
                or parsed.password or parsed.port not in (None, 443)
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
        return bool(addresses) and all(ipaddress.ip_address(value).is_global for value in addresses)
    except (OSError, ValueError):
        return False


def _component_proofs(results: list[dict]) -> dict:
    proofs = {}
    for row in results or []:
        if (not isinstance(row, dict)
                or str(row.get("proof_status") or "").upper() != "EVIDENCE_CAPTURED"
                or row.get("fixture_only") is True
                or str(row.get("proof_origin") or "").upper() == "APPROVED_FIXTURE_ONLY"):
            continue
        package = row.get("evidence_package")
        if not isinstance(package, dict):
            continue
        # Fixture proof is keyed to its declared subject endpoint for adapter
        # compatibility checks, never treated as proof that the subject is vulnerable.
        target = str(row.get("target_url") or package.get("target") or row.get("url") or "")
        kind = str(package.get("validator") or row.get("class") or "").lower()
        scope_ref = str(package.get("scope_reference") or row.get("scope_reference") or "")
        if target and kind and scope_ref:
            proofs[(target, kind, scope_ref)] = package
    return proofs


def run_approved_chain_edge_fixtures(program: dict, plans: list[dict],
                                     component_results: list[dict], *, limit: int = 4) -> dict:
    """Execute only preconfigured edge fixtures for independently proven components."""
    handle = str((program or {}).get("handle") or "")
    if not handle or automation_policy_status(str(program.get("policy") or "")) != "AUTOMATION_ALLOWED":
        return {"status": "BLOCKED_POLICY", "checks_run": 0, "results": []}
    readiness = chain_fixture_readiness()
    if not readiness["ready"]:
        return {"status": readiness["status"], "checks_run": 0, "results": [],
                "readiness": readiness}
    fixture_config = _fixture_map()
    mapping = fixture_config.get("chain_edges", [])
    service_url = str(fixture_config.get("service_url") or "").strip()
    proofs = _component_proofs(component_results)
    if not proofs:
        return {"status": "NO_INDEPENDENT_COMPONENT_PROOFS", "checks_run": 0, "results": [],
                "readiness": readiness}
    try:
        scopes = fetch_structured_scopes(handle)
    except Exception:
        return {"status": "STRUCTURED_SCOPE_REFRESH_FAILED", "checks_run": 0, "results": [],
                "readiness": readiness}

    rows, seen, requests = [], set(), 0
    maximum = max(1, min(int(limit), MAX_EDGE_CHECKS))
    for plan in plans or []:
        if requests >= maximum or not isinstance(plan, dict) or str(plan.get("program") or "") != handle:
            continue
        components = plan.get("components") if isinstance(plan.get("components"), list) else []
        for index, source in enumerate(components):
            if requests >= maximum:
                break
            for target in components[index + 1:]:
                if not isinstance(source, dict) or not isinstance(target, dict):
                    continue
                a = (str(source.get("endpoint") or ""), str(source.get("class") or "").lower(),
                     str(source.get("scope_reference") or ""))
                b = (str(target.get("endpoint") or ""), str(target.get("class") or "").lower(),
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
                    fixture_rows = mapping[:MAX_EDGE_CHECKS]
                for fixture in fixture_rows:
                    if not isinstance(fixture, dict):
                        continue
                    if (str(fixture.get("from_class") or "").lower() != a[1]
                            or str(fixture.get("to_class") or "").lower() != b[1]):
                        continue
                    key = (plan.get("id"), a, b, str(fixture.get("fixture_id") or ""))
                    if key in seen:
                        continue
                    seen.add(key)
                    fixture_url = str(fixture.get("url") or "")
                    host = urlsplit(fixture_url).hostname or ""
                    if not _public_host(host):
                        rows.append({"status": "FIXTURE_HOST_NOT_PUBLIC",
                                     "proof_status": "NOT_PROVEN", "plan_id": plan.get("id")})
                        continue
                    # Fixture endpoints are researcher-owned infrastructure, not bounty
                    # assets. Recheck the actual component targets against fresh scope.
                    component_assets = {}
                    for endpoint, kind, scope_ref in (a, b):
                        asset = next((scope_asset_from_api(raw, handle) for raw in scopes
                                      if scope_asset_from_api(raw, handle)
                                      and scope_asset_from_api(raw, handle).scope_reference == scope_ref
                                      and scope_asset_from_api(raw, handle).eligible_for_bounty
                                      and scope_asset_from_api(raw, handle).eligible_for_submission
                                      and asset_automation_policy_status(
                                          scope_asset_from_api(raw, handle).instruction,
                                          str(program.get("policy") or "")
                                      ) == "AUTOMATION_ALLOWED"
                                      and url_is_in_scope(endpoint, scope_asset_from_api(raw, handle))), None)
                        if not asset:
                            component_assets = {}
                            break
                        component_assets[(endpoint, kind, scope_ref)] = asset
                    if len(component_assets) != 2:
                        rows.append({"status": "COMPONENT_SCOPE_RECHECK_FAILED",
                                     "proof_status": "NOT_PROVEN", "plan_id": plan.get("id")})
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
                             "proof_artifact_sha256": hashlib.sha256(
                                 str(proofs[a].get("evidence_artifact") or "").encode()).hexdigest()},
                            {"endpoint": b[0], "class": b[1], "scope_reference": b[2],
                             "proof_artifact_sha256": hashlib.sha256(
                                 str(proofs[b].get("evidence_artifact") or "").encode()).hexdigest()},
                        ],
                        "safety": {"synthetic_data_only": True, "no_production_state_change": True,
                                   "no_third_party_data": True, "no_arbitrary_payloads": True},
                    }
                    request = Request(fixture_url, data=json.dumps(payload, separators=(",", ":")).encode(),
                                      headers={"Content-Type": "application/json", "Accept": "application/json",
                                               "User-Agent": "Hunter350-Approved-Chain-Edge/1.0",
                                               "X-Hunter350-Correlation": nonce}, method="POST")
                    try:
                        with build_opener(_NoRedirect).open(request, timeout=12) as response:
                            raw = response.read(MAX_RESPONSE_BYTES + 1)
                            status = int(response.status)
                    except (HTTPError, URLError, TimeoutError, OSError) as exc:
                        rows.append({"status": "EDGE_FIXTURE_REQUEST_FAILED",
                                     "error_type": type(exc).__name__, "proof_status": "NOT_PROVEN",
                                     "plan_id": plan.get("id")})
                        continue
                    requests += 1
                    if status != 200 or len(raw) > MAX_RESPONSE_BYTES:
                        rows.append({"status": "EDGE_FIXTURE_RESPONSE_REJECTED",
                                     "http_status": status, "proof_status": "NOT_PROVEN",
                                     "plan_id": plan.get("id")})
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
                        continue
                    edge = result.get("chain_edge")
                    if not isinstance(edge, dict):
                        rows.append({"status": "EDGE_PROOF_MISSING", "proof_status": "NOT_PROVEN",
                                     "plan_id": plan.get("id")})
                        continue
                    expected = {
                        "program": handle, "from_endpoint": a[0], "to_endpoint": b[0],
                        "from_class": a[1], "to_class": b[1],
                        "from_scope_reference": a[2], "to_scope_reference": b[2],
                    }
                    if any(edge.get(k) != value for k, value in expected.items()):
                        rows.append({"status": "EDGE_COMPONENT_BINDING_MISMATCH",
                                     "proof_status": "NOT_PROVEN", "plan_id": plan.get("id")})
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
                        continue
                    edge["proof_origin"] = "APPROVED_FIXTURE_ONLY"
                    rows.append({
                        "url": fixture_url, "scope_reference": a[2],
                        "check": "APPROVED_CHAIN_EDGE_FIXTURE", "status": "EDGE_FIXTURE_PROOF_CAPTURED",
                        "proof_status": "FIXTURE_EVIDENCE_CAPTURED", "proof_adapter": ADAPTER_ID,
                        "proof_origin": "APPROVED_FIXTURE_ONLY",
                        "plan_id": plan.get("id"), "evidence_package": {"chain_edge": edge},
                        "fixture_only": True, "target_requests": 1,
                    })
                    break
                if requests >= maximum:
                    break
            if requests >= maximum:
                break
    return {"status": "COMPLETED" if rows else "NO_ELIGIBLE_PROVEN_COMPONENT_PAIRS",
            "checks_run": requests, "results": rows, "readiness": readiness,
            "note": "A fixture-proven edge demonstrates only the configured fixture behavior; it is not a live-target chain finding."}
