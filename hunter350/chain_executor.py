"""Bounded execution of retained vulnerability-chain hypotheses.

This module revalidates component observations under the live program policy and
scope. It deliberately does not infer an edge or promote a chain to proof merely
because component checks returned signals.
"""
from __future__ import annotations

from urllib.parse import urlsplit


def _valid_component(row: dict, program_handle: str) -> bool:
    if not isinstance(row, dict):
        return False
    if str(row.get("program") or program_handle) != program_handle:
        return False
    url = str(row.get("endpoint") or "")
    parsed = urlsplit(url)
    return bool(
        parsed.scheme == "https" and parsed.hostname
        and not parsed.username and not parsed.password
        and parsed.port in (None, 443)
        and str(row.get("scope_reference") or "").strip()
    )


def execute_chain_revalidation(program: dict, plans: list[dict], validator,
                               *, max_endpoints: int = 4, delay: float = 3.0) -> dict:
    """Revisit unique chain components using the existing scope-gated validators.

    The caller supplies the validator to avoid a dependency cycle. Each synthetic
    inventory contains only a previously discovered endpoint and its original
    scope reference; the validator independently refreshes policy and structured
    scope before issuing any request.
    """
    handle = str((program or {}).get("handle") or "")
    if not handle or not isinstance(plans, list):
        return {
            "status": "NO_CHAIN_COMPONENTS", "components_revalidated": 0,
            "results": [], "note": "No valid program or chain plan inventory.",
        }

    components, seen = [], set()
    for plan in plans:
        if not isinstance(plan, dict) or str(plan.get("program") or "") != handle:
            continue
        for row in plan.get("components", []):
            if not _valid_component(row, handle):
                continue
            endpoint = str(row["endpoint"])
            scope_ref = str(row["scope_reference"])
            key = (endpoint, scope_ref)
            if key in seen:
                continue
            seen.add(key)
            components.append(dict(row))

    # Higher severity and then deterministic endpoint order; no severity is
    # treated as proof. A small cap keeps this follow-up from starving discovery.
    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    components.sort(key=lambda row: (
        -rank.get(str(row.get("severity") or "").lower(), 0),
        str(row.get("endpoint") or ""),
    ))
    limit = max(1, min(int(max_endpoints), 12))
    results = []
    for component in components[:limit]:
        endpoint = str(component["endpoint"])
        scope_ref = str(component["scope_reference"])
        parameter_names = [
            str(value).strip()[:80]
            for value in component.get("parameter_names", [])
            if str(value).strip()
        ][:10]
        inventory = {
            "status": "CHAIN_COMPONENT_REVALIDATION",
            "scanned": [],
            "observations": [{
                "url": endpoint,
                "scope_reference": scope_ref,
                "surface_manifest": {
                    "endpoints": [{
                        "url": endpoint,
                        "source": "chain_component_revalidation",
                        "query_parameter_names": parameter_names,
                        "class_hints": [str(component.get("class") or "")],
                    }],
                },
            }],
        }
        try:
            outcome = validator(program, inventory, max_checks=1, delay=delay)
            results.append({
                "endpoint": endpoint,
                "scope_reference": scope_ref,
                "class": str(component.get("class") or ""),
                "status": outcome.get("status", "UNKNOWN"),
                "checks_run": int(outcome.get("checks_run", 0) or 0),
                "results": outcome.get("results", [])[:12],
                "proof_status": "NOT_PROVEN",
                "edge_status": "NOT_EVALUATED",
            })
        except Exception as exc:
            results.append({
                "endpoint": endpoint,
                "scope_reference": scope_ref,
                "class": str(component.get("class") or ""),
                "status": "REVALIDATION_ERROR",
                "error_type": type(exc).__name__,
                "proof_status": "NOT_PROVEN",
                "edge_status": "NOT_EVALUATED",
            })

    return {
        "status": "COMPONENTS_REVALIDATED" if results else "NO_CHAIN_COMPONENTS",
        "components_revalidated": len(results),
        "candidate_components": len(components),
        "results": results,
        "note": (
            "Component checks were rerun after the validator refreshed program policy "
            "and structured scope. A chain remains unproven until an explicit dependency "
            "edge and reproducible combined security impact are independently demonstrated."
        ),
    }
