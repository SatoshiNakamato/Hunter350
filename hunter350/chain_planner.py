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
                                 max_depth: int | None = None, start_offset: int = 0,
                                 cursor_digest: str = "", context_nodes: list[dict] | None = None) -> dict:
    """Page through every same-program component combination without dropping candidates.

    The per-call plan count is a throughput budget, not a total search ceiling.
    Component inventory is returned separately so its own revalidation cursor can
    advance independently of the hypothesis-combination frontier.
    """
    import hashlib
    import json
    from itertools import islice
    from math import comb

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
        str(row.get("program") or ""),
        str(row.get("class") or ""),
        str(row.get("endpoint") or ""),
        str(row.get("scope_reference") or ""),
    ))
    canonical = [
        [str(row["program"]), str(row["scope_reference"]), str(row["endpoint"]), str(row["class"])]
        for row in candidates
    ]
    candidate_digest = hashlib.sha256(
        json.dumps(canonical, separators=(",", ":"), ensure_ascii=True).encode()
    ).hexdigest()
    if cursor_digest and cursor_digest != candidate_digest:
        start_offset = 0
    offset = max(0, int(start_offset or 0))
    limit = max(1, min(int(max_plans), MAX_CHAIN_PLANS))
    grouped: dict[str, list[dict]] = {}
    for item in candidates:
        grouped.setdefault(str(item["program"]), []).append(item)

    if max_depth is None:
        depth_limit = max((len(rows) for rows in grouped.values()), default=1)
    else:
        depth_limit = max(2, int(max_depth))
    total_hypotheses = 0
    for rows in grouped.values():
        for depth in range(2, min(depth_limit, len(rows)) + 1):
            total_hypotheses += comb(len(rows), depth)

    def hypothesis_groups():
        for program in sorted(grouped):
            rows = grouped[program]
            for depth in range(2, min(depth_limit, len(rows)) + 1):
                yield from combinations(rows, depth)

    selected_groups = list(islice(hypothesis_groups(), offset, offset + limit))
    next_offset = offset + len(selected_groups)
    cycle_complete = next_offset >= total_hypotheses
    if cycle_complete:
        next_offset = 0

    context_by_scope: dict[str, list[dict]] = {}
    for node in context_nodes or []:
        if not isinstance(node, dict):
            continue
        program = str(node.get("program") or "")
        scope_ref = str(node.get("source_scope_reference") or "")
        host = str(node.get("host") or "").lower().rstrip(".")
        if (not program or not scope_ref or not host
                or node.get("context_only") is not True
                or node.get("interaction_allowed") is not False
                or node.get("scope_status") not in {"OUT_OF_SCOPE", "IN_SCOPE_OTHER_ASSET"}):
            continue
        safe = {
            "host": host[:253],
            "scheme": "https",
            "source": str(node.get("source") or "reference")[:40],
            "source_scope_reference": scope_ref[:120],
            "scope_status": str(node.get("scope_status")),
            "context_only": True,
            "interaction_allowed": False,
            "relationship": "PASSIVE_REFERENCE_ONLY",
        }
        context_by_scope.setdefault(program + "::" + scope_ref, []).append(safe)

    plans = []
    represented = set()
    for group in selected_groups:
        classes = [item["class"] for item in group]
        severities = [item["severity"] for item in group]
        scope_references = sorted({item["scope_reference"] for item in group})
        dependencies = []
        for scope_ref in scope_references:
            dependencies.extend(context_by_scope.get(group[0]["program"] + "::" + scope_ref, []))
        plans.append({
            "id": "chain-" + str(offset + len(plans) + 1),
            "program": group[0]["program"],
            "scope_references": scope_references,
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
                    [str(item.get("parameter"))[:80]] if item.get("parameter") else
                    [str(value)[:80] for value in item.get("query_parameter_names", [])
                     if str(value).strip()][:10]
                ),
            } for item in group],
            "endpoints": [item["endpoint"] for item in group],
            "contextual_dependencies": dependencies,
            "status": "CHAIN_HYPOTHESIS_REQUIRES_COMPONENT_AND_EDGE_VALIDATION",
            "proof_status": "NOT_PROVEN",
            "severity_assessment": "UNRATED_PENDING_COMBINED_IMPACT_EVIDENCE",
            "priority_score": sum(_severity_rank(value) for value in severities),
            "test_objective": (
                "Investigate whether the components share a trust boundary or form "
                "a reproducible path to greater confidentiality, integrity, or "
                "availability impact. Re-check each asset and policy before action. "
                "Contextual dependency nodes are passive-only and are never targets."
            ),
            "required_evidence": [
                "Current program eligibility, policy, and scope for every active component",
                "Independent reproduction of each component",
                "A demonstrated dependency or shared trust boundary between components",
                "A reproducible combined security consequence",
                "Alternative explanations and duplicate/root-cause overlap reviewed",
                "Combined severity assessed against the program rubric",
            ],
        })
        represented.update(
            (item["program"], item["scope_reference"], item["endpoint"])
            for item in group
        )

    # Component-only rows preserve every candidate independently of the
    # paginated combination frontier. They are never treated as chain proof.
    for item in candidates:
        key = (item["program"], item["scope_reference"], item["endpoint"])
        if key in represented:
            continue
        plans.append({
            "id": "component-" + hashlib.sha256("|".join(key).encode()).hexdigest()[:16],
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
                    [str(item.get("parameter"))[:80]] if item.get("parameter") else
                    [str(value)[:80] for value in item.get("query_parameter_names", [])
                     if str(value).strip()][:10]
                ),
            }],
            "endpoints": [item["endpoint"]],
            "contextual_dependencies": context_by_scope.get(
                item["program"] + "::" + item["scope_reference"], []
            ),
            "status": "COMPONENT_REVALIDATION_ONLY",
            "proof_status": "NOT_PROVEN",
        })
        represented.add(key)

    component_inventory = [{
        "program": item["program"],
        "endpoint": item["endpoint"],
        "scope_reference": item["scope_reference"],
        "class": item["class"],
        "severity": item["severity"],
        "parameter_names": (
            [str(item.get("parameter"))[:80]] if item.get("parameter") else
            [str(value)[:80] for value in item.get("query_parameter_names", [])
             if str(value).strip()][:10]
        ),
    } for item in candidates]
    return {
        "status": "READY" if plans else "EMPTY",
        "plans": plans,
        "component_inventory": component_inventory,
        "candidate_count": len(candidates),
        "candidate_digest": candidate_digest,
        "hypothesis_offset": offset,
        "next_hypothesis_offset": next_offset,
        "total_hypotheses": total_hypotheses,
        "hypotheses_processed": len(selected_groups),
        "hypothesis_cycle_complete": cycle_complete,
        "low_and_unrated_included": True,
        "hypothesis_combinations_truncated": not cycle_complete,
        "all_candidates_retained_for_component_revalidation": len(component_inventory) == len(candidates),
    }
