"""Impact-chain hypothesis builder for every retained class of lead.

Low/unrated components remain eligible. Plans are research priorities, never proof
or permission; the live executor must re-check each asset's current program scope.
"""
from __future__ import annotations

from itertools import combinations
from urllib.parse import urlsplit

MAX_CHAIN_DEPTH = 4
MAX_CHAIN_PLANS = 250


def _valid_endpoint(value: str) -> bool:
    parsed = urlsplit(str(value or ""))
    return (parsed.scheme == "https" and bool(parsed.hostname)
            and not parsed.username and not parsed.password
            and parsed.port in (None, 443))


def _severity_rank(value: str) -> int:
    return {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(
        str(value or "").strip().lower(), 0
    )


def build_chain_validation_queue(tasks: list[dict], *, max_plans: int = MAX_CHAIN_PLANS,
                                 max_depth: int = MAX_CHAIN_DEPTH) -> dict:
    """Keep low-severity and unrated leads in the chain search.

    Components may span different in-scope HTTPS origins within the same program:
    shared identity, OAuth, API, and trust boundaries commonly cross origins.
    """
    if not isinstance(tasks, list):
        raise ValueError("tasks must be a list")
    candidates, seen = [], set()
    for task in tasks:
        if not isinstance(task, dict):
            continue
        kind = str(task.get("class") or "").strip().lower()
        endpoint = str(task.get("endpoint") or "")
        program = str(task.get("program") or "")
        scope_ref = str(task.get("scope_reference") or "")
        if not kind or not program or not scope_ref or not _valid_endpoint(endpoint):
            continue
        severity = str(task.get("severity") or "unrated").strip().lower()
        if severity not in {"low", "medium", "high", "critical", "unrated"}:
            severity = "unrated"
        key = (program, scope_ref, endpoint, kind)
        if key in seen:
            continue
        seen.add(key)
        candidates.append({**task, "severity": severity})

    candidates.sort(key=lambda row: (
        -_severity_rank(row.get("severity")),
        str(row.get("class") or ""),
        str(row.get("endpoint") or ""),
    ))
    depth_limit = max(2, min(int(max_depth), MAX_CHAIN_DEPTH))
    limit = max(1, min(int(max_plans), MAX_CHAIN_PLANS))
    plans = []
    truncated_hypotheses = False
    for depth in range(2, depth_limit + 1):
        for group in combinations(candidates, depth):
            if len({item["program"] for item in group}) != 1:
                continue
            # Repeated vulnerability classes are valid chain components too:
            # two independent authorization flaws can compose into one path.
            classes = [item["class"] for item in group]
            severities = [item["severity"] for item in group]
            if len(plans) >= limit:
                truncated_hypotheses = True
                break
            plans.append({
                "id": "chain-" + str(len(plans) + 1),
                "program": group[0]["program"],
                "scope_references": sorted({item["scope_reference"] for item in group}),
                "component_task_ids": [str(item.get("id") or "") for item in group],
                "component_classes": classes,
                "component_severities": severities,
                "components": [{
                    "task_id": str(item.get("id") or ""),
                    "endpoint": item["endpoint"],
                    "scope_reference": item["scope_reference"],
                    "class": item["class"],
                    "severity": item["severity"],
                    "parameter_names": (
                        [str(item.get("parameter"))[:80]]
                        if item.get("parameter") else
                        [str(value)[:80] for value in item.get("query_parameter_names", [])
                         if str(value).strip()][:10]
                    ),
                } for item in group],
                "endpoints": [item["endpoint"] for item in group],
                "origins": sorted({
                    (urlsplit(item["endpoint"]).scheme + "://" +
                     urlsplit(item["endpoint"]).netloc).lower()
                    for item in group
                }),
                "status": "CHAIN_HYPOTHESIS_REQUIRES_COMPONENT_AND_EDGE_VALIDATION",
                "proof_status": "NOT_PROVEN",
                "severity_assessment": "UNRATED_PENDING_COMBINED_IMPACT_EVIDENCE",
                "priority_score": sum(_severity_rank(value) for value in severities),
                "test_objective": (
                    "Investigate whether the components share a trust boundary or form "
                    "a reproducible path to greater confidentiality, integrity, or "
                    "availability impact. Re-check each asset and policy before action."
                ),
                "required_evidence": [
                    "Current program eligibility, policy, and scope for every component",
                    "Independent reproduction of each component",
                    "A demonstrated dependency or shared trust boundary between components",
                    "A reproducible combined security consequence",
                    "Alternative explanations and duplicate/root-cause overlap reviewed",
                    "Combined severity assessed against the program rubric",
                ],
            })
        if truncated_hypotheses:
            break

    # The hypothesis-combination budget must never discard an in-scope endpoint
    # from component revalidation. Add a one-component plan for every candidate
    # not already represented in the prioritized multi-component hypotheses.
    represented = {
        (str(component.get("endpoint") or ""), str(component.get("scope_reference") or ""))
        for plan in plans for component in plan.get("components", [])
        if isinstance(component, dict)
    }
    for item in candidates:
        key = (str(item["endpoint"]), str(item["scope_reference"]))
        if key in represented:
            continue
        plans.append({
            "id": "component-" + str(len(plans) + 1),
            "program": item["program"],
            "scope_references": [item["scope_reference"]],
            "component_task_ids": [str(item.get("id") or "")],
            "component_classes": [item["class"]],
            "component_severities": [item["severity"]],
            "components": [{
                "task_id": str(item.get("id") or ""),
                "endpoint": item["endpoint"],
                "scope_reference": item["scope_reference"],
                "class": item["class"],
                "severity": item["severity"],
                "parameter_names": (
                    [str(item.get("parameter"))[:80]]
                    if item.get("parameter") else
                    [str(value)[:80] for value in item.get("query_parameter_names", [])
                     if str(value).strip()][:10]
                ),
            }],
            "endpoints": [item["endpoint"]],
            "status": "COMPONENT_REVALIDATION_ONLY",
            "proof_status": "NOT_PROVEN",
        })
        represented.add(key)
    return {"status": "READY" if plans else "EMPTY", "plans": plans,
            "candidate_count": len(candidates),
            "low_and_unrated_included": True,
            "hypothesis_combinations_truncated": truncated_hypotheses,
            "all_candidates_retained_for_component_revalidation": len(represented) == len({
                (str(item["endpoint"]), str(item["scope_reference"])) for item in candidates
            })}
