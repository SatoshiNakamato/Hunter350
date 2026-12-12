"""Evidence-gated dependency-edge assessment for multi-finding chains.

This module does not create exploit payloads or infer dependencies from co-occurrence.
It accepts only explicit, artifact-backed observations emitted by a validator that
has already rechecked current program policy and scope.
"""
from __future__ import annotations
import re
from urllib.parse import urlsplit

_SHA256 = re.compile(r"^[a-f0-9]{64}$")


def _https(value):
    p = urlsplit(str(value or ""))
    return bool(p.scheme == "https" and p.hostname and not p.username and not p.password
                and p.port in (None, 443))


def assess_chain_edges(program: dict, plans: list[dict], observations: list[dict]) -> dict:
    handle = str((program or {}).get("handle") or "")
    candidates = []
    for row in observations or []:
        if not isinstance(row, dict):
            continue
        package = row.get("evidence_package")
        edge = package.get("chain_edge") if isinstance(package, dict) else None
        if isinstance(edge, dict):
            candidates.append(edge)
    proven, rejected = [], []
    for plan in plans or []:
        if not isinstance(plan, dict) or plan.get("program") != handle:
            continue
        components = plan.get("components") if isinstance(plan.get("components"), list) else []
        by_endpoint = {(str(c.get("endpoint") or ""), str(c.get("class") or "").lower()): c
                       for c in components if isinstance(c, dict)}
        for edge in candidates:
            source = str(edge.get("from_endpoint") or "")
            target = str(edge.get("to_endpoint") or "")
            source_class = str(edge.get("from_class") or "").lower()
            target_class = str(edge.get("to_class") or "").lower()
            a, b = by_endpoint.get((source, source_class)), by_endpoint.get((target, target_class))
            artifact_hash = str(edge.get("evidence_sha256") or "").lower()
            checks = {
                "program_match": edge.get("program") == handle,
                "both_components_in_plan": bool(a and b and a is not b),
                "source_scope_match": bool(a and edge.get("from_scope_reference") == a.get("scope_reference")),
                "target_scope_match": bool(b and edge.get("to_scope_reference") == b.get("scope_reference")),
                "https_endpoints": _https(source) and _https(target),
                "dependency_explicitly_proven": edge.get("dependency_proven") is True,
                "combined_impact_reproduced": edge.get("combined_impact_reproduced") is True,
                "reproduction_repeatable": edge.get("reproducible") is True,
                "artifact_sha256_valid": bool(_SHA256.fullmatch(artifact_hash)),
                "dependency_description_present": bool(str(edge.get("dependency") or "").strip()),
                "impact_description_present": bool(str(edge.get("combined_impact") or "").strip()),
            }
            item = {"plan_id": plan.get("id"), "checks": checks,
                    "proof_status": "EVIDENCE_CAPTURED" if all(checks.values()) else "NOT_PROVEN"}
            if all(checks.values()):
                item.update({"from_endpoint": source, "to_endpoint": target,
                             "from_class": source_class, "to_class": target_class,
                             "dependency": str(edge["dependency"])[:1200],
                             "combined_impact": str(edge["combined_impact"])[:1200],
                             "evidence_sha256": artifact_hash})
                proven.append(item)
            else:
                rejected.append(item)
    return {
        "status": "CHAIN_EDGE_PROVEN" if proven else "CHAIN_EDGE_NOT_PROVEN",
        "proven_edges": proven, "rejected_edge_claims": rejected,
        "plans_assessed": len(plans or []),
        "note": ("A chain is reportable only when its components and dependency edge are independently "
                 "reproduced. Missing edge evidence remains a hypothesis; AI text and co-occurrence "
                 "never qualify as proof."),
    }
