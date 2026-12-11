"""Autonomous, policy-gated live checks generated from discovered in-scope endpoints.

This runner does not require researcher-authored per-target plans. It executes only
non-mutating CORS preflight checks on endpoints independently rediscovered from
eligible HackerOne scope. Results are observations, never automatic vulnerability
proof; stronger classes require their own safe validator and evidence contract.
"""
from __future__ import annotations

import time
from urllib.parse import urlsplit

from .engine import probe_cors
from .hackerone import fetch_structured_scopes
from .policy import automation_policy_status
from .scope import scope_asset_from_api, url_is_in_scope

MAX_ENDPOINT_CHECKS = 10
MIN_DELAY_SECONDS = 2.0


def _current_assets(program: dict) -> list:
    handle = str(program.get("handle") or "")
    assets = []
    for raw in fetch_structured_scopes(handle):
        asset = scope_asset_from_api(raw, handle)
        if not asset or not asset.eligible_for_submission or not asset.eligible_for_bounty:
            continue
        instruction = automation_policy_status(asset.instruction)
        if instruction in {"AUTOMATION_PROHIBITED", "PRIOR_APPROVAL_REQUIRED"}:
            continue
        assets.append(asset)
    return assets


def run_autonomous_live_checks(program: dict, scan_result: dict, *, max_checks: int = MAX_ENDPOINT_CHECKS,
                               delay: float = MIN_DELAY_SECONDS) -> dict:
    """Generate and execute low-impact live checks without a manually authored plan.

    Active checks require explicit program-level permission for automated testing.
    Each endpoint is rebound to fresh structured scope immediately before OPTIONS.
    No request body, credentials, mutation, redirects, or exploit payloads are used.
    """
    if automation_policy_status(str(program.get("policy") or "")) != "AUTOMATION_ALLOWED":
        return {"status": "BLOCKED_POLICY", "checks_run": 0, "results": []}

    assets = _current_assets(program)
    endpoints = []
    seen = set()
    for observation in scan_result.get("observations", []):
        manifest = observation.get("surface_manifest") or {}
        scope_ref = str(observation.get("scope_reference") or "")
        for item in manifest.get("endpoints", []):
            url = str(item.get("url") or "")
            parsed = urlsplit(url)
            if parsed.scheme != "https" or not parsed.hostname or parsed.query or parsed.fragment:
                continue
            if url in seen:
                continue
            for asset in assets:
                if asset.scope_reference == scope_ref and url_is_in_scope(url, asset):
                    endpoints.append((url, asset.scope_reference))
                    seen.add(url)
                    break
            if len(endpoints) >= max(1, min(int(max_checks), MAX_ENDPOINT_CHECKS)):
                break
        if len(endpoints) >= max(1, min(int(max_checks), MAX_ENDPOINT_CHECKS)):
            break

    results = []
    pause = max(MIN_DELAY_SECONDS, min(float(delay), 10.0))
    for index, (url, scope_ref) in enumerate(endpoints):
        # Scope and policy are re-fetched immediately before every live request.
        current = next((a for a in _current_assets(program) if a.scope_reference == scope_ref
                        and url_is_in_scope(url, a)), None)
        if current is None:
            results.append({"url": url, "scope_reference": scope_ref, "status": "BLOCKED_SCOPE_RECHECK"})
            continue
        cors = probe_cors(url, timeout=8)
        results.append({
            "url": url,
            "scope_reference": scope_ref,
            "check": "CORS_PREFLIGHT",
            "http_status": cors.get("status"),
            "allow_origin": str(cors.get("allow_origin") or "")[:200],
            "allow_credentials": bool(cors.get("allow_credentials")),
            "observation": cors.get("observation"),
            "status": "OBSERVATION_ONLY",
            "proof_status": "NOT_PROVEN",
            "method": "OPTIONS",
            "request_body_sent": False,
        })
        if index + 1 < len(endpoints):
            time.sleep(pause)

    return {
        "status": "COMPLETED" if results else "NO_ELIGIBLE_ENDPOINTS",
        "checks_run": len(results),
        "results": results,
        "reportable_findings": 0,
        "note": "CORS preflight observations require independent browser-context and sensitive-response validation; no severity or bounty claim is inferred.",
    }
