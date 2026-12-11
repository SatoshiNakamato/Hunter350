"""Deterministic research prioritization and evidence-state intelligence.

This module ranks work, not vulnerabilities. It never authorizes a request, executes
a probe, upgrades severity, or turns a hypothesis into a finding.
"""
from __future__ import annotations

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


def prioritize_tasks(tasks: list[dict], retained_leads: list[dict] | None = None) -> list[dict]:
    """Stable, explainable task order; low and unrated leads are not discarded."""
    lead_counts = Counter(
        (_class(row.get("class") or row.get("check")), str(row.get("target") or ""))
        for row in (retained_leads or []) if isinstance(row, dict)
    )
    ranked = []
    for index, task in enumerate(tasks or []):
        if not isinstance(task, dict) or not _url_ok(task.get("endpoint", "")):
            continue
        kind = _class(task.get("class"))
        severity = str(task.get("severity") or "unrated").lower()
        if severity not in SEVERITY_VALUE:
            severity = "unrated"
        score = CLASS_VALUE.get(kind, 3) * 10
        score += SEVERITY_VALUE[severity] * 3
        score += min(12, lead_counts[(kind, str(task.get("endpoint") or ""))] * 3)
        score += 4 if task.get("confidence") == "high" else 2 if task.get("confidence") == "medium" else 0
        ranked.append((score, index, {**task, "research_priority_score": score,
                                      "research_priority_reason": "class impact potential + supplied severity hypothesis + retained corroboration; not proof"}))
    ranked.sort(key=lambda row: (-row[0], row[1]))
    return [row[2] for row in ranked]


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
