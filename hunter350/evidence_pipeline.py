"""Impact-gated evidence ingestion, duplicate review, and chain reporting."""
from __future__ import annotations
import json
from pathlib import Path
from .alerts import send_detailed_report
from .research_memory import ResearchMemory
from .validators import validate_evidence_package
from .vulnerability_chaining import discover_chains

class EvidencePackageError(ValueError):
    pass

def load_package(path: str) -> dict:
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise EvidencePackageError("Evidence package could not be read.") from exc
    if not isinstance(value, dict) or not isinstance(value.get("packages"), list):
        raise EvidencePackageError("Package must contain a packages array.")
    if not value["packages"]:
        raise EvidencePackageError("At least one evidence package is required.")
    return value

def process_evidence_package(path: str) -> int:
    case = load_package(path)
    memory = ResearchMemory()
    validated, pending, duplicates = [], [], []
    for item in case["packages"]:
        result = validate_evidence_package(item)
        record = {
            "program": item.get("program"), "target": item.get("target"),
            "root_cause": item.get("root_cause") or item.get("validator"),
            "vulnerability_type": item.get("validator"),
            "impact_type": item.get("impact_type", "unknown"),
            "status": result.status,
        }
        duplicate = memory.record_finding(record)
        summary = {"package": item, "result": result, "duplicate": duplicate}
        if result.reportable:
            validated.append(summary)
            if duplicate["disposition"] == "POSSIBLE_DUPLICATE_REVIEW":
                duplicates.append(summary)
        else:
            pending.append(summary)

    chain_findings = []
    for row in validated:
        item, result = row["package"], row["result"]
        proof = item["evidence"]
        chain_findings.append({
            "id": str(item.get("id") or result.validator + "-" + row["duplicate"]["fingerprint"][:12]),
            "program": str(item.get("program") or ""),
            "target": str(item.get("target") or ""),
            "root_cause": str(item.get("root_cause") or result.validator),
            "impact_type": result.impact_type,
            "scope_confirmed": proof.get("scope_confirmed") is True,
            "policy_allows_test": proof.get("policy_allows_test") is True,
            "reproducible": proof.get("reproducible") is True,
            "actual_security_failure": proof.get("actual_security_failure") is True,
            "demonstrated_impact": proof.get("demonstrated_impact") is True,
            "researcher_controlled_data": proof.get("researcher_controlled_data") is True,
            "evidence_artifact": str(proof.get("evidence_artifact") or ""),
            "impact_statement": str(proof.get("impact_statement") or ""),
            "reproduction_steps": str(proof.get("reproduction_steps") or ""),
        })
    dependencies = case.get("dependencies", [])
    chains = discover_chains(chain_findings, dependencies) if chain_findings else []
    memory.record_run("EVIDENCE_INGESTED", {
        "validated": len(validated), "pending": len(pending),
        "possible_duplicates": len(duplicates), "chains": len(chains),
    })

    # Do not email weak leads. Validated packages get one consolidated PoC email.
    if validated:
        lines = [
            "HUNTER350 — IMPACT-VALIDATED EVIDENCE PACKAGE",
            "",
            "Manual review only. No HackerOne report was submitted.",
            f"Validated packages: {len(validated)}",
            f"Possible duplicate fingerprints: {len(duplicates)} (review, not automatic rejection)",
            f"Evidence-backed chains: {len(chains)}",
            "",
        ]
        for index, row in enumerate(validated, 1):
            item, result, dup = row["package"], row["result"], row["duplicate"]
            lines += [
                f"## {index}. {item.get('title') or result.validator}",
                f"Program: {item.get('program')}",
                f"Target: {item.get('target')}",
                f"Validator: {result.validator}",
                f"Impact class: {result.impact_type}",
                f"Internal impact priority: {result.priority}/100 (not a CVSS or bounty prediction)",
                f"Duplicate review: {dup['disposition']} ({dup['fingerprint']})",
                f"Impact: {item['evidence']['impact_statement']}",
                f"Evidence artifact: {item['evidence']['evidence_artifact']}",
                "Reproduction steps:",
                str(item["evidence"]["reproduction_steps"]),
                "",
            ]
        if chains:
            lines += ["## Demonstrated vulnerability chains"]
            for chain in chains:
                lines.append(
                    f"- {' → '.join(chain['finding_ids'])}: {chain['combined_impact']} "
                    f"(priority {chain['priority_score']}/100)"
                )
            lines.append("")
        lines += [
            "## Manual review",
            "Reconfirm current policy/scope, inspect raw evidence in your private working environment, compare possible duplicates, and submit manually if appropriate.",
            "The email intentionally contains only evidence references and sanitized summaries; do not place credentials or real-user data in evidence packages.",
        ]
        send_detailed_report("\n".join(lines))
    print(f"Evidence ingestion complete: {len(validated)} validated, {len(pending)} incomplete, {len(duplicates)} possible duplicates, {len(chains)} chains.")
    return 0
