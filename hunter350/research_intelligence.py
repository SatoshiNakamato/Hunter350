"""Deterministic research prioritization and evidence-state intelligence.

This module ranks work, not vulnerabilities. It never authorizes a request, executes
a probe, upgrades severity, or turns a hypothesis into a finding.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import urlsplit

CLASS_VALUE = {
    "authorization": 10, "authentication": 10, "idor": 10,
    "privilege_escalation": 10, "api_exposure": 9, "ssrf": 9,
    "oauth": 9, "jwt": 8, "business_logic": 9, "injection": 8,
    "sql_injection": 8, "nosql_injection": 8, "command_injection": 8,
    "xxe": 8, "file_handling": 8, "path_traversal": 8,
    "dom_xss": 7, "xss": 7, "csrf": 7, "race_condition": 8,
    "request_smuggling": 8, "cache_poisoning": 7, "cache_deception": 7,
    "graphql": 6, "websocket": 7, "template_injection": 7,
    "information_disclosure": 5, "open_redirect": 4, "cors": 4,
}
SEVERITY_VALUE = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unrated": 0}


def _url_ok(value: str) -> bool:
    parsed = urlsplit(str(value or ""))
    return bool(parsed.scheme == "https" and parsed.hostname and
                not parsed.username and not parsed.password and
                parsed.port in (None, 443))


def _class(value: str) -> str:
    return str(value or "").strip().lower().replace("-", "_").replace(" ", "_")


def _class_ucb_score(kind: str, class_stats: dict | None = None) -> float:
    """Upper-confidence score: exploit classes with validated signals, explore under-tested classes."""
    stats = class_stats if isinstance(class_stats, dict) else {}
    row = stats.get(_class(kind), {}) if isinstance(stats.get(_class(kind), {}), dict) else {}
    # Use the live channel only. Legacy aggregate rows without channel fields are
    # treated as unproven historical context rather than assumed-live evidence.
    # Direct legacy callers may pass raw stats; persistent memory normalizes old
    # rows with zero live counters so historical mixed-channel rewards are not reused.
    attempts = max(0, int(row.get("live_attempts", row.get("attempts", 0)) or 0))
    total = max(0, int(stats.get("_total_live_attempts", stats.get("_total_attempts", 0)) or 0))
    reward_sum = max(0.0, float(row.get("live_reward_sum", row.get("reward_sum", 0.0)) or 0.0))
    mean_reward = min(1.0, reward_sum / attempts) if attempts else 0.0
    exploration = math.sqrt(2.0 * math.log(total + 2.0) / (attempts + 1.0))
    exploration = min(1.0, exploration / 2.0)
    return round(100.0 * (0.65 * mean_reward + 0.35 * exploration), 3)


def prioritize_tasks(tasks: list[dict], retained_leads: list[dict] | None = None,
                     class_stats: dict | None = None,
                     contextual_stats: dict | None = None) -> list[dict]:
    """Rank by impact, evidence readiness, contextual confidence, and UCB exploration.

    The score orders research only. It cannot authorize probes, establish a bug,
    or increase report severity. A greedy diversity penalty avoids spending a
    whole cycle on near-identical classes/origins when other work is available.
    """
    lead_counts = Counter(
        (_class(row.get("class") or row.get("check")), str(row.get("target") or ""))
        for row in (retained_leads or []) if isinstance(row, dict)
    )
    from .contextual_learning import contextual_score
    candidates = []
    for index, task in enumerate(tasks or []):
        if not isinstance(task, dict) or not _url_ok(task.get("endpoint", "")):
            continue
        kind = _class(task.get("class"))
        severity = str(task.get("severity") or "unrated").lower()
        if severity not in SEVERITY_VALUE:
            severity = "unrated"
        confidence = {"high": 100, "medium": 65, "low": 35}.get(
            str(task.get("confidence") or "low").lower(), 35
        )
        impact = CLASS_VALUE.get(kind, 3) * 10
        severity_score = SEVERITY_VALUE[severity] * 25
        adapter_ready = 100 if task.get("adapter") else (
            45 if task.get("coverage_mode") in {"owned_fixture", "approved_fixture"} else 20
        )
        corroboration = min(100, lead_counts[(kind, str(task.get("endpoint") or ""))] * 25)
        parameter_count = len(task.get("query_parameter_names", [])) if isinstance(
            task.get("query_parameter_names", []), list
        ) else 0
        parameter_count += int(bool(task.get("parameter")))
        surface_richness = min(100, parameter_count * 20)
        exploration = _class_ucb_score(kind, class_stats)
        context_score = contextual_score(task, contextual_stats)
        base_score = round(
            0.22 * impact + 0.10 * severity_score + 0.13 * confidence
            + 0.13 * adapter_ready + 0.17 * exploration
            + 0.07 * corroboration + 0.04 * surface_richness
            + 0.14 * context_score, 3
        )
        parsed = urlsplit(str(task.get("endpoint") or ""))
        origin = (parsed.scheme + "://" + parsed.netloc).lower()
        candidates.append({
            "index": index, "kind": kind, "origin": origin,
            "base_score": base_score, "task": dict(task),
            "exploration_score": exploration, "contextual_score": context_score,
        })

    ranked = []
    class_counts, origin_counts = Counter(), Counter()
    remaining = list(candidates)
    while remaining:
        scored = []
        for row in remaining:
            diversity_penalty = min(18, class_counts[row["kind"]] * 7)
            diversity_penalty += min(10, origin_counts[row["origin"]] * 4)
            effective = row["base_score"] - diversity_penalty
            scored.append((effective, -row["index"], row))
        effective, _, chosen = max(scored, key=lambda item: (item[0], item[1]))
        task = chosen["task"]
        task.update({
            "research_priority_score": round(effective, 3),
            "research_priority_base_score": chosen["base_score"],
            "research_exploration_score": chosen["exploration_score"],
            "research_contextual_score": chosen["contextual_score"],
            "research_priority_reason": (
                "weighted impact prior + severity hypothesis + confidence + adapter readiness "
                "+ UCB exploration (live-only class history) + contextual Bayesian live-evidence score + corroboration "
                "+ endpoint parameter richness; "
                "diversity-adjusted; selection score only, not proof or authorization"
            ),
        })
        ranked.append(task)
        class_counts[chosen["kind"]] += 1
        origin_counts[chosen["origin"]] += 1
        remaining.remove(chosen)
    return ranked


def summarize_evidence_states(results: list[dict] | None) -> dict:
    """Count observations by proof state without interpreting signals as findings."""
    rows = [row for row in (results or []) if isinstance(row, dict)]
    checks = Counter(str(row.get("check") or "UNCLASSIFIED") for row in rows)
    proofs = Counter(str(row.get("proof_status") or "NOT_PROVEN") for row in rows)
    return {
        "observations": len(rows),
        "checks": dict(checks.most_common(40)),
        "proof_states": dict(proofs),
        "reportable_findings": 0,
        "note": "Observations are leads only. A separate evidence package must pass the impact gate before email.",
    }


def chain_edge_readiness(edge: dict) -> dict:
    """Require explicit dependency and combined-impact evidence for a chain edge."""
    required = ("dependency", "combined_impact", "evidence_artifact")
    missing = [key for key in required if not str((edge or {}).get(key) or "").strip()]
    if (edge or {}).get("dependency_proven") is not True:
        missing.append("dependency_proven")
    if (edge or {}).get("reproducible") is not True:
        missing.append("reproducible")
    return {"ready": not missing, "status": "EDGE_EVIDENCE_PRESENT" if not missing else "EDGE_NOT_PROVEN",
            "missing": missing}


def operational_snapshot(*, discovered: int, due: int, processed: int,
                         results: list[dict] | None = None) -> dict:
    """Compact machine-readable worker status suitable for logs and dashboards."""
    rows = [row for row in (results or []) if isinstance(row, dict)]
    return {
        "schema_version": 1,
        "programs_discovered": max(0, int(discovered)),
        "programs_due": max(0, int(due)),
        "programs_processed": max(0, int(processed)),
        "observations": summarize_evidence_states(rows),
        "report_submission_enabled": False,
    }


_VERSION_SEGMENT_RE = re.compile(r"^v\d+$")
_UUID_SEGMENT_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_BULK_SEGMENTS = frozenset({"export", "batch", "bulk", "invite", "import"})
_STATE_CHANGING_METHODS = frozenset({"PATCH", "PUT", "DELETE"})


def _object_id_path(path: str) -> bool:
    """Conservative object-identifier detection on a URL path."""
    for segment in path.split("/"):
        if not segment:
            continue
        if segment.startswith("{") and segment.endswith("}"):
            return True
        if segment.isdigit() or _UUID_SEGMENT_RE.fullmatch(segment):
            return True
    return False


def method_variant_summary(endpoints: list[dict] | None) -> dict:
    """Advisory API method/version/interface variant review counts.

    For in-scope inventory endpoints this counts where authorization
    consistency review is suggested: object-identifier endpoints whose
    declared methods evidence no state-changing variant (PATCH/PUT/
    DELETE), versioned paths (v1/v2-style), bulk operations (export,
    batch, invite, ...), and hosts exposing both a GraphQL route and
    REST-style routes (an ``api``/``rest`` path segment). Counts only -
    no URL or parameter values leave the inventory. Detection is
    heuristic and may over-count: any all-digit path segment (including
    a year such as ``/blog/2027/``) reads as an object identifier, and
    declared methods evidence only what static discovery declared.
    This is a manual/fixture review prompt for the
    operator: live state-changing probes remain blocked by the existing
    capability policy, no account is created or acted on here, and a
    hint is never evidence of inconsistent authorization.
    """
    considered = 0
    object_id_endpoints = 0
    variant_candidates = 0
    versioned_endpoints = 0
    bulk_endpoints = 0
    graphql_hosts: set[str] = set()
    rest_hosts: set[str] = set()
    for row in endpoints or []:
        if not isinstance(row, dict):
            continue
        parsed = urlsplit(str(row.get("url") or ""))
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            continue
        considered += 1
        path = parsed.path or "/"
        segments = [segment for segment in path.split("/") if segment]
        declared = {
            str(method).strip().upper()
            for method in (row.get("declared_methods") or [])
            if isinstance(method, str)
        }
        if _object_id_path(path):
            object_id_endpoints += 1
            if not declared.intersection(_STATE_CHANGING_METHODS):
                variant_candidates += 1
        if any(_VERSION_SEGMENT_RE.fullmatch(segment.lower()) for segment in segments):
            versioned_endpoints += 1
        lowered = {segment.lower() for segment in segments}
        if lowered.intersection(_BULK_SEGMENTS):
            bulk_endpoints += 1
        host = parsed.hostname.lower()
        if "graphql" in lowered or path.lower().rstrip("/").endswith("/gql"):
            graphql_hosts.add(host)
        elif lowered.intersection({"api", "rest"}):
            rest_hosts.add(host)
    return {
        "endpoints_considered": considered,
        "object_id_endpoints": object_id_endpoints,
        "method_variant_review_candidates": variant_candidates,
        "versioned_endpoints": versioned_endpoints,
        "bulk_endpoints": bulk_endpoints,
        "graphql_rest_overlap_hosts": len(graphql_hosts & rest_hosts),
        "advisory_only": True,
        "advisory": (
            "Counts only. Object/version/bulk/GraphQL-variant authorization "
            "consistency is a manual or approved-fixture review prompt; live "
            "state-changing probes remain policy-blocked and hints are not "
            "evidence of a flaw."
        ),
    }
