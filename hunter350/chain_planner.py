"""Bounded vulnerability-chain test planning from scoped validation tasks.

Plans are hypotheses for controlled validation, not network actions or proof.
Only endpoints already admitted by the scope-bound validation queue are considered.
"""
from __future__ import annotations

from itertools import combinations
from urllib.parse import urlsplit

ALLOWED_SEVERITIES = {"medium", "high", "critical"}
MAX_CHAIN_DEPTH = 3
MAX_CHAIN_PLANS = 20


def _same_origin(tasks: list[dict]) -> bool:
    origins = set()
    for task in tasks:
        parsed = urlsplit(str(task.get("endpoint") or ""))
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            return False
        origins.add((parsed.scheme.lower(), parsed.hostname.lower(), parsed.port or 443))
    return len(origins) == 1


def build_chain_validation_queue(tasks: list[dict], *, max_plans: int = MAX_CHAIN_PLANS) -> dict:
    """Create medium/high/critical combination plans; never issue requests.

    A plan is emitted only when each component is an existing scope-bound task,
    has an explicit severity label, belongs to one program and HTTPS origin, and
    has a distinct vulnerability class. Severity labels are hypotheses only.
    """
    if not isinstance(tasks, list):
        raise ValueError("tasks must be a list")
    candidates = []
    seen = set()
    for task in tasks:
        if not isinstance(task, dict):
            continue
        severity = str(task.get("severity") or "").strip().lower()
        kind = str(task.get("class") or "").strip().lower()
        endpoint = str(task.get("endpoint") or "")
        program = str(task.get("program") or "")
        scope_ref = str(task.get("scope_reference") or "")
        if severity not in ALLOWED_SEVERITIES or not kind or not endpoint or not program or not scope_ref:
            continue
        key = (program, scope_ref, endpoint, kind, severity)
        if key in seen:
            continue
        seen.add(key)
        candidates.append({**task, "severity": severity})

    plans = []
    limit = max(1, min(int(max_plans), MAX_CHAIN_PLANS))
    for depth in (2, 3):
        if depth > MAX_CHAIN_DEPTH:
            continue
        for group in combinations(candidates, depth):
            if len({item["program"] for item in group}) != 1:
                continue
            if len({item["class"] for item in group}) != depth:
                continue
            if not _same_origin(list(group)):
                continue
            severities = [item["severity"] for item in group]
            if not any(level in {"medium", "high", "critical"} for level in severities):
                continue
            plans.append({
                "id": "chain-" + str(len(plans) + 1),
                "program": group[0]["program"],
                "scope_references": sorted({item["scope_reference"] for item in group}),
                "component_task_ids": [str(item.get("id") or "") for item in group],
                "component_classes": [item["class"] for item in group],
                "component_severities": severities,
                "endpoints": [item["endpoint"] for item in group],
                "status": (
                    "CHAIN_EXECUTOR_REGISTERED_COMPONENTS_UNPROVEN"
                    if set(item["class"] for item in group) == {"ssrf", "open_redirect"}
                    else "AUTOMATIC_COMPONENT_VALIDATION_ONLY"
                ),
                "proof_status": "NOT_PROVEN",
                "execution_adapter": (
                    "ssrf_open_redirect_chain"
                    if set(item["class"] for item in group) == {"ssrf", "open_redirect"}
                    else None
                ),
                "severity_assessment": "UNRATED_PENDING_COMBINED_IMPACT_EVIDENCE",
                "test_objective": (
                    "Independently validate each component, then determine whether one "
                    "component materially enables or amplifies another using only "
                    "researcher-owned accounts, synthetic data, and program-approved fixtures."
                ),
                "required_evidence": [
                    "Current scope and policy authorization for every component",
                    "Independent reproducibility of every component",
                    "A reproducible dependency between components",
                    "A combined impact demonstrated without real-user data or destructive effects",
                    "Alternative explanations and duplicate/root-cause overlap checked",
                    "Program severity rubric applied to the demonstrated combined impact",
                ],
                "execution": (
                    "BOUNDED_SSRF_OPEN_REDIRECT_VALIDATOR_REGISTERED; component and dependency evidence remain unproven until captured"
                    if set(item["class"] for item in group) == {"ssrf", "open_redirect"}
                    else "AUTONOMOUS_COMPONENT_ADAPTERS_RUN_INDEPENDENTLY; no generic chain proof is claimed"
                ),
                "unsupported_chain_reason": (
                    "The chain validator is registered, but this plan is not proof. It must capture a reproducible dependency and combined impact before severity or reportability can be raised."
                    if set(item["class"] for item in group) == {"ssrf", "open_redirect"}
                    else "No safe class-specific end-to-end adapter exists for this combination yet; component checks continue automatically and combined impact remains unproven."
                ),
            })
            if len(plans) >= limit:
                return {"status": "READY" if plans else "EMPTY", "plans": plans}
    return {"status": "READY" if plans else "EMPTY", "plans": plans}
