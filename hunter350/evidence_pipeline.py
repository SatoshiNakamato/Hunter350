"""Impact-gated evidence ingestion, duplicate review, and chain reporting."""
from __future__ import annotations
import json
import re
from pathlib import Path
from .alerts import send_detailed_report
from .research_memory import ResearchMemory
from .validators import validate_evidence_package
from .vulnerability_chaining import discover_chains
from .reporting import redact

class EvidencePackageError(ValueError):
    pass

_URL = re.compile(r"https?://[^\s?#]+(?:\?[^\s#]*)?(?:#[^\s]*)?", re.I)

def _safe_text(value, limit: int = 2000) -> str:
    """Redact secrets and query values before any evidence reaches email."""
    text = redact(str(value or ""))
    text = _URL.sub(lambda match: match.group(0).split("?", 1)[0].split("#", 1)[0], text)
    return text[:limit]

def load_package(path: str) -> dict:
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise EvidencePackageError("Evidence package could not be read.") from exc
    if not isinstance(value, dict) or not isinstance(value.get("packages"), list):
        raise EvidencePackageError("Package must contain a packages array.")
    if not value["packages"]:
        raise EvidencePackageError("At least one evidence package is required.")
    if len(value["packages"]) > 50:
        raise EvidencePackageError("Evidence package exceeds the 50-finding processing limit.")
    return value

def process_evidence_package(path: str) -> int:
    case = load_package(path)
    memory = ResearchMemory()
    validated, pending, duplicates = [], [], []
    for item in case["packages"]:
        if not isinstance(item, dict):
            raise EvidencePackageError("Every package entry must be an object.")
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
            "evidence_artifact": _safe_text(proof.get("evidence_artifact")),
            "impact_statement": _safe_text(proof.get("impact_statement")),
            "reproduction_steps": _safe_text(proof.get("reproduction_steps")),
        })
    dependencies = case.get("dependencies", [])
    if not isinstance(dependencies, list):
        raise EvidencePackageError("dependencies must be an array.")
    chains = discover_chains(chain_findings, dependencies) if chain_findings else []
    memory.record_run("EVIDENCE_INGESTED", {
        "validated": len(validated), "pending": len(pending),
        "possible_duplicates": len(duplicates), "chains": len(chains),
    })

    # Do not email weak leads. Validated packages get one consolidated, redacted PoC email.
    if validated:
        lines = [
            "HUNTER350 — IMPACT-VALIDATED EVIDENCE PACKAGE", "",
            "Manual review only. No HackerOne report was submitted.",
            f"Validated packages: {len(validated)}",
            f"Possible duplicate fingerprints: {len(duplicates)} (review, not automatic rejection)",
            f"Evidence-backed chains: {len(chains)}", "",
        ]
        for index, row in enumerate(validated, 1):
            item, result, dup = row["package"], row["result"], row["duplicate"]
            proof = item["evidence"]
            lines += [
                f"## {index}. {_safe_text(item.get('title') or result.validator, 180)}",
                f"Program: {_safe_text(item.get('program'), 120)}",
                f"Target: {_safe_text(item.get('target'), 500)}",
                f"Validator: {result.validator}",
                f"Impact class: {result.impact_type}",
                f"Internal impact priority: {result.priority}/100 (not a CVSS or bounty prediction)",
                f"Duplicate review: {dup['disposition']} ({dup['fingerprint']})",
                f"Root cause: {_safe_text(item.get('root_cause_explanation') or item.get('root_cause'), 1800)}",
                f"Impact: {_safe_text(proof.get('impact_statement'))}",
                f"Evidence artifact: {_safe_text(proof.get('evidence_artifact'))}",
                "Reproduction steps:",
                _safe_text(proof.get("reproduction_steps")),
                "Remediation:",
                _safe_text(item.get("remediation") or item.get("recommended_fix") or "Not supplied; researcher review required.", 1800),
                "Regression tests:",
                *([f"- {_safe_text(step, 500)}" for step in item.get("regression_tests", [])[:8]]
                  if isinstance(item.get("regression_tests"), list) else ["- Not supplied; add a regression test before considering the issue fixed."]),
                "",
            ]
        if chains:
            lines += ["## Demonstrated vulnerability chains"]
            for chain in chains:
                lines.append(
                    f"- {' → '.join(chain['finding_ids'])}: {_safe_text(chain['combined_impact'])} "
                    f"(combined severity: {chain['combined_severity']}; {chain['severity_status']}; priority {chain['priority_score']}/100)"
                )
            lines.append("")
        lines += [
            "## Manual review",
            "Reconfirm current policy/scope, inspect raw evidence in your private working environment, compare possible duplicates, and submit manually if appropriate.",
            "Email content is redacted and excludes URL query values. Do not put credentials or real-user data in evidence packages.",
        ]
        send_detailed_report("\n".join(lines))
    print(f"Evidence ingestion complete: {len(validated)} validated, {len(pending)} incomplete, {len(duplicates)} possible duplicates, {len(chains)} chains.")
    return 0


def process_live_evidence_results(results: list[dict], program_handle: str) -> dict:
    """Promote only explicit adapter-produced evidence packages through the full report gate.

    Ordinary scanner observations, AI hypotheses, and chain components are ignored.
    Each package must be bound to the same program and endpoint as its originating
    result, then pass validate_evidence_package before any email is sent.
    """
    memory = ResearchMemory()
    validated, pending = [], 0
    seen = set()
    for row in results or []:
        if not isinstance(row, dict):
            continue
        package = row.get("evidence_package")
        if not isinstance(package, dict):
            continue
        if str(package.get("program") or "") != str(program_handle or ""):
            pending += 1
            continue
        source_url = str(row.get("url") or row.get("target_url") or "")
        package_url = str(package.get("target") or "")
        if not source_url or not package_url or _safe_text(source_url, 1000) != _safe_text(package_url, 1000):
            pending += 1
            continue
        try:
            result = validate_evidence_package(package)
        except (TypeError, ValueError, KeyError):
            pending += 1
            continue
        if not result.reportable:
            pending += 1
            continue
        duplicate = memory.record_finding({
            "program": program_handle,
            "target": package_url,
            "root_cause": package.get("root_cause") or package.get("validator"),
            "vulnerability_type": package.get("validator"),
            "impact_type": package.get("impact_type"),
            "status": result.status,
        })
        identity = (duplicate["fingerprint"], str(package.get("title") or ""))
        if identity in seen:
            continue
        seen.add(identity)
        validated.append((package, result, duplicate))

    if validated:
        memory.save()
        lines = [
            "HUNTER350 — AUTONOMOUS EVIDENCE GATE PASSED",
            "",
            "Manual review only. No HackerOne report was submitted.",
            f"Program: {_safe_text(program_handle, 120)}",
            f"Evidence packages passed: {len(validated)}",
            f"Incomplete or unbound packages withheld: {pending}",
            "",
        ]
        for index, (package, result, duplicate) in enumerate(validated, 1):
            proof = package.get("evidence") or {}
            lines.extend([
                f"## {index}. {_safe_text(package.get('title') or result.validator, 180)}",
                f"Target: {_safe_text(package.get('target'), 500)}",
                f"Parameter: {_safe_text(package.get('parameter_name') or 'not applicable', 120)}",
                f"Class: {result.validator}",
                f"Impact: {result.impact_type}",
                f"Internal evidence priority: {result.priority}/100 (not a severity prediction)",
                f"Duplicate review: {duplicate['disposition']} ({duplicate['fingerprint']})",
                f"Root cause: {_safe_text(package.get('root_cause_explanation') or package.get('root_cause'), 1600)}",
                f"Preconditions: {_safe_text(package.get('preconditions') or 'Program authorization and current scope confirmed; researcher-controlled canary data only.', 900)}",
                f"Security boundary: {_safe_text(package.get('security_boundary') or 'See impact statement and evidence artifact.', 900)}",
                f"Expected result: {_safe_text(package.get('expected_result') or 'Untrusted input is rendered inert and cannot execute script.', 900)}",
                f"Actual result: {_safe_text(package.get('actual_result') or proof.get('impact_statement'), 1200)}",
                f"Demonstrated impact: {_safe_text(proof.get('impact_statement'), 1600)}",
                f"Evidence artifact: {_safe_text(proof.get('evidence_artifact'), 1600)}",
                "Reproduction steps:",
                _safe_text(proof.get("reproduction_steps"), 2200),
                f"Safe PoC payload/template: {_safe_text(package.get('poc_payload') or 'Not supplied; inspect the private evidence artifact.', 900)}",
                "Remediation:",
                _safe_text(package.get("remediation") or package.get("recommended_fix"), 1800),
                "Regression tests:",
                *([f"- {_safe_text(step, 500)}" for step in package.get("regression_tests", [])[:10]]
                  if isinstance(package.get("regression_tests"), list) else ["- Add a regression test that proves the same security boundary is closed."]),
                "",
            ])
        lines.append("Reconfirm the current program policy and scope, inspect the original private evidence, and submit manually if appropriate.")
        send_detailed_report("\n".join(lines))
    return {"validated": len(validated), "pending": pending,
            "email_sent": bool(validated), "hackerone_submissions": 0}
