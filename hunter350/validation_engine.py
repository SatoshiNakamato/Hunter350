"""Scope-bound validation work queue.

This module converts AI/recon leads into automatic adapter-dispatch metadata.
It never treats AI output as evidence or permission.
"""
from __future__ import annotations

from .class_validators import CLASS_SPECS, coverage_catalog
from .policy import asset_automation_policy_status, automation_policy_status
from .scope import scope_asset_from_api, url_is_in_scope

__all__ = ["asset_automation_policy_status", "automation_policy_status",
           "build_validation_queue", "validate_task_binding"]

CLASS_REQUIREMENTS = {
    "authorization": "Use two distinct researcher-owned accounts and a synthetic resource. Compare owner access with the second account; never use another person's record.",
    "authentication": "Use only researcher-owned accounts and sessions. Verify a session boundary with a harmless authenticated/unauthenticated comparison.",
    "ssrf": "Use only a researcher-controlled callback domain and unique correlation token. Do not probe loopback, private networks, cloud metadata, or third-party services.",
    "injection": "Use a controlled test fixture and inert canary. Do not execute commands, alter records, extract data, or use destructive payloads.",
    "xss": "Use an inert researcher-owned canary in a controlled browser context. Reflection alone is not proof; do not access cookies, storage, or user data.",
    "business_logic": "Use a program-approved sandbox, researcher-owned test accounts, and synthetic value only. Do not move real funds or trigger irreversible actions.",
    "file_handling": "Use a harmless researcher-created file in an approved test workflow. Do not read server files, cloud metadata, or files belonging to others.",
    "api_exposure": "Use only researcher-owned test data and documented, in-scope read-only routes. Do not enumerate identifiers or access other users' data.",
    "open_redirect": "Use a reserved .invalid destination, never follow the redirect, and verify only the response Location header.",
    "cors": "Use a reserved .invalid Origin and preflight only; authenticated data exposure is not inferred.",
    "graphql": "Use a read-only __typename query only; never send mutations or broad introspection.",
    "template_injection": "Use one inert arithmetic expression in an observed query parameter; no file, environment, command, or object access.",
    "sql_injection": "Use only a researcher-owned isolated fixture and synthetic records; no extraction or mutation of live data.",
    "nosql_injection": "Use only a researcher-owned isolated fixture and synthetic records; no extraction or mutation of live data.",
    "command_injection": "Use an isolated fixture and fixed non-sensitive marker; never execute arbitrary commands on live targets.",
    "dom_xss": "Use an isolated researcher-owned browser fixture and inert DOM canary; no cookies, storage, or user data.",
    "xxe": "Use an isolated fixture and controlled callback; never read local files or probe internal networks.",
    "path_traversal": "Use a researcher-owned fixture with synthetic files and a harmless boundary marker.",
    "csrf": "Use a researcher-owned browser session and isolated fixture; never trigger live account changes.",
    "oauth": "Use researcher-owned OAuth clients and accounts in an approved fixture.",
    "jwt": "Use researcher-owned tokens and an isolated verifier fixture; never forge tokens against live accounts.",
    "websocket": "Use an isolated fixture and researcher-owned accounts; never send unauthorized live messages.",
    "race_condition": "Use a controlled fixture with resettable synthetic state; never race live transactions.",
    "cache_poisoning": "Use isolated cache fixtures and unique keys; never poison shared production caches.",
    "request_smuggling": "Use an isolated protocol fixture only; never send ambiguous framing to live services.",
    "prototype_pollution": "Use an isolated runtime fixture and inert marker; no live object mutation.",
    "deserialization": "Use an isolated fixture and inert serialized marker; no gadget execution.",
    "clickjacking": "Use framing-policy observation plus a controlled sensitive-action fixture; headers alone are not proof.",
    "idor": "Use two researcher-owned accounts and a synthetic object marker only.",
    "privilege_escalation": "Use two researcher-owned roles and synthetic resources only.",
    "information_disclosure": "Use a synthetic secret canary and prove an unauthorized boundary; never collect real secrets.",
    "http_host_header": "Use an isolated fixture and controlled URL-generation sink; no password-reset or real-user actions.",
    "cache_deception": "Use an isolated cache fixture and synthetic private resource only.",
    "ssrf_open_redirect_chain": "Use an in-scope redirector and researcher-controlled callback token only; no private-network probes.",
    "captcha_enforcement": "Use only a fixture you own. Never solve, bypass, or reuse tokens from real human challenges (including hCaptcha itself); compare a legitimate submission with omitted/empty/replayed-token submissions on your own fixture.",
    "account_recovery": "Use only researcher-owned accounts in an approved fixture; record token-boundary outcomes, never token values, and never touch a third-party account.",
    "rate_limiting": "Use a bounded, program-approved attempt budget against researcher-owned accounts/fixtures only; stop at the budget and never credential-stuff or target real accounts.",
}

AUTOMATED_ADAPTERS = {
    "authorization": "owned_synthetic_authorization",
    "authentication": "approved_class_fixture",
    "ssrf": "owned_callback_ssrf",
    "injection": "sql_syntax_error_canary",
    "xss": "isolated_browser_dom_canary",
    "business_logic": "approved_class_fixture",
    "file_handling": "approved_class_fixture",
    "api_exposure": "owned_synthetic_authorization",
    "open_redirect": "open_redirect_canary",
    "cors": "cors_preflight",
    "graphql": "graphql_read_only",
    "template_injection": "template_expression_canary",
    "idor": "owned_synthetic_authorization",
    "sql_injection": "approved_class_fixture", "nosql_injection": "approved_class_fixture", "command_injection": "approved_class_fixture",
    "dom_xss": "approved_class_fixture", "xxe": "approved_class_fixture",
    "path_traversal": "approved_class_fixture", "csrf": "approved_class_fixture",
    "oauth": "approved_class_fixture", "jwt": "approved_class_fixture",
    "websocket": "approved_class_fixture", "race_condition": "approved_class_fixture",
    "cache_poisoning": "approved_class_fixture", "request_smuggling": "approved_class_fixture",
    "prototype_pollution": "approved_class_fixture", "deserialization": "approved_class_fixture",
    "clickjacking": "approved_class_fixture", "privilege_escalation": "approved_class_fixture",
    "information_disclosure": "approved_class_fixture", "http_host_header": "approved_class_fixture",
    "cache_deception": "approved_class_fixture",
    "ssrf_open_redirect_chain": "owned_ssrf_open_redirect_chain",
    "captcha_enforcement": "approved_class_fixture",
    "account_recovery": "approved_class_fixture",
    "rate_limiting": "approved_class_fixture",
}


def _known_endpoints(scan_result: dict) -> dict[tuple[str, str], dict]:
    """Index observed routes by exact URL and exact structured-scope reference."""
    known = {}
    for observation in scan_result.get("observations", []):
        if not isinstance(observation, dict):
            continue
        manifest = observation.get("surface_manifest") or {}
        scope_ref = str(observation.get("scope_reference") or "")
        for endpoint in manifest.get("endpoints", []):
            if not isinstance(endpoint, dict):
                continue
            url = str(endpoint.get("url") or "")
            if url.startswith("https://") and scope_ref:
                row = known.setdefault((url, scope_ref), {
                    "scope_reference": scope_ref,
                    "source": str(endpoint.get("source") or "recon"),
                    "declared_methods": [],
                    "class_hints": [],
                    "query_parameter_names": [],
                })
                for field, values in (
                    ("declared_methods", endpoint.get("declared_methods", [])),
                    ("class_hints", endpoint.get("class_hints", [])),
                    ("query_parameter_names", endpoint.get("query_parameter_names", [])),
                ):
                    if not isinstance(values, list):
                        continue
                    for value in values:
                        normalized = str(value).strip().upper() if field == "declared_methods" else str(value).strip()
                        if normalized and normalized not in row[field]:
                            row[field].append(normalized[:80])
                if row["source"] != str(endpoint.get("source") or "recon"):
                    row["source"] = "merged_inventory"
    return known


def build_validation_queue(program: dict, scan_result: dict,
                           ai_result: dict | None = None, *, max_tasks: int = 100) -> dict:
    """Build all tasks, bound to an exact observed URL and scope reference."""
    known = _known_endpoints(scan_result)
    if not known:
        return {"status": "EMPTY", "tasks": [], "task_count": 0,
                "task_inventory_complete": True}
    tasks, seen = [], set()
    for recommendation in (ai_result or {}).get("recommendations", []):
        if not isinstance(recommendation, dict):
            continue
        endpoint = str(recommendation.get("endpoint") or "")
        scope_ref = str(recommendation.get("scope_reference") or "")
        if not scope_ref:
            matching_scopes = {known_key[1] for known_key in known if known_key[0] == endpoint}
            if len(matching_scopes) == 1:
                scope_ref = next(iter(matching_scopes))
        kind = str(recommendation.get("class") or "").lower()
        binding = (endpoint, scope_ref)
        if binding not in known or kind not in CLASS_REQUIREMENTS:
            continue
        key = (endpoint, scope_ref, kind)
        if key in seen:
            continue
        seen.add(key)
        row = known[binding]
        severity = str(recommendation.get("severity") or "").strip().lower()
        tasks.append({
            "id": f"{kind}:{len(tasks)+1}",
            "program": str(program.get("handle") or ""),
            "program_url": str(program.get("url") or ""),
            "endpoint": endpoint,
            "scope_reference": scope_ref,
            "source": row["source"],
            "declared_methods": list(row["declared_methods"]),
            "class": kind,
            "parameter": str(recommendation.get("parameter") or "")[:80],
            "query_parameter_names": row["query_parameter_names"],
            "severity": severity if severity in {"low", "medium", "high", "critical"} else "unrated",
            "priority": recommendation.get("priority") if recommendation.get("priority") in {"P1", "P2"} else "P2",
            "confidence": recommendation.get("confidence") if recommendation.get("confidence") in {"low", "medium", "high"} else "low",
            "rationale": str(recommendation.get("rationale") or "")[:700],
            "root_cause_hypothesis": str(recommendation.get("root_cause_hypothesis") or "")[:1200],
            "impact_hypothesis": str(recommendation.get("impact_hypothesis") or "")[:1200],
            "validation_steps": [str(x)[:500] for x in recommendation.get("validation_steps", [])[:8]],
            "evidence_needed": [str(x)[:500] for x in recommendation.get("evidence_needed", [])[:8]],
            "remediation": str(recommendation.get("remediation") or "")[:1800],
            "patch_example": str(recommendation.get("patch_example") or "")[:2500],
            "regression_tests": [str(x)[:500] for x in recommendation.get("regression_tests", [])[:8]],
            "safe_test_requirements": CLASS_REQUIREMENTS[kind],
            "adapter": AUTOMATED_ADAPTERS[kind],
            "adapter_mapping_status": "MAPPED_FOR_RESEARCH_ROUTING" if AUTOMATED_ADAPTERS[kind] else "NO_ADAPTER_MAPPING",
            "status": "QUEUED_NOT_EXECUTED",
            "coverage_mode": CLASS_SPECS.get(kind).mode if kind in CLASS_SPECS else "unclassified",
            "evidence_contract": list(CLASS_SPECS[kind].evidence) if kind in CLASS_SPECS else [],
            "evidence_status": "NO_PROOF",
            "proof_status": "NOT_PROVEN",
        })
    # Route hints independently enqueue every in-scope route/class combination.
    for (endpoint, scope_ref), row in known.items():
        for raw_kind in row.get("class_hints", []):
            kind = str(raw_kind or "").strip().lower()
            key = (endpoint, scope_ref, kind)
            if kind not in CLASS_REQUIREMENTS or key in seen:
                continue
            seen.add(key)
            adapter = AUTOMATED_ADAPTERS.get(kind)
            tasks.append({
                "id": f"{kind}:{len(tasks)+1}",
                "program": str(program.get("handle") or ""),
                "program_url": str(program.get("url") or ""),
                "endpoint": endpoint,
                "scope_reference": scope_ref,
                "source": row["source"],
                "declared_methods": list(row["declared_methods"]),
                "class": kind,
                "query_parameter_names": row["query_parameter_names"],
                "severity": "unrated",
                "priority": "P2",
                "confidence": "low",
                "rationale": "Automatically inferred from discovered route/browser metadata; hypothesis only.",
                "root_cause_hypothesis": "",
                "impact_hypothesis": "",
                "validation_steps": [],
                "evidence_needed": list(CLASS_SPECS[kind].evidence),
                "remediation": "",
                "patch_example": "",
                "regression_tests": [],
                "safe_test_requirements": CLASS_REQUIREMENTS[kind],
                "adapter": adapter,
                "adapter_mapping_status": "MAPPED_FOR_RESEARCH_ROUTING" if adapter else "NO_ADAPTER_MAPPING",
                "status": "QUEUED_NOT_EXECUTED",
                "coverage_mode": CLASS_SPECS[kind].mode if kind in CLASS_SPECS else "unclassified",
                "evidence_contract": list(CLASS_SPECS[kind].evidence) if kind in CLASS_SPECS else [],
                "evidence_status": "NO_PROOF",
                "proof_status": "NOT_PROVEN",
            })
    return {
        "status": "READY" if tasks else "EMPTY",
        "tasks": tasks,
        "task_count": len(tasks),
        "task_inventory_complete": True,
        "note": "AI recommendations are hypotheses. Execution-time activity authorization is checked by the relevant adapter; approved fixture profiles use only researcher-owned fixtures and never substitute for production proof.",
        "class_coverage": coverage_catalog(str(program.get("handle") or "")),
    }


def validate_task_binding(task: dict, program: dict, raw_scopes: list[dict]) -> bool:
    """Re-check current structured scope immediately before a researcher acts."""
    if not isinstance(task, dict) or not isinstance(program, dict):
        return False
    if str(task.get("program") or "") != str(program.get("handle") or ""):
        return False
    if program.get("research_eligible") is not True:
        return False
    target = str(task.get("endpoint") or "")
    for raw in raw_scopes:
        asset = scope_asset_from_api(raw, str(program.get("handle") or ""))
        if (asset and asset.eligible_for_submission
                and asset.scope_reference == str(task.get("scope_reference") or "")
                and url_is_in_scope(target, asset)):
            return True
    return False
