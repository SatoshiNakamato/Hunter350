"""Professional, evidence-grounded PoC report rendering.

The renderer never invents missing details or upgrades severity. It removes secrets,
URL query values, and untrusted response bodies unless a package explicitly supplies
short, sanitized excerpts captured by an adapter.
"""
from __future__ import annotations

import re
from datetime import UTC, datetime
from urllib.parse import urlsplit, urlunsplit

from .reporting import redact

_SECRET_VALUE = re.compile(
    r"(?i)(authorization|cookie|set-cookie|x-api-key|password|token|secret)"
    r"(\s*[:=]\s*)([^\s,;]+)"
)
_SECRET_QUOTED = re.compile(
    r"(?i)((?:\"|'|\b)(?:authorization|cookie|set-cookie|x-api-key|password|passwd|"
    r"token|secret|access[_-]?token|refresh[_-]?token|session[_-]?token|id[_-]?token|"
    r"api[_-]?key|client[_-]?secret)\b(?:\"|'|\s)*\s*[:=]\s*)"
    r"([\"'])((?:\\.|(?!\2)[^\\\r\n])+)\2"
)
_BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*")


def safe_text(value, limit: int = 2400) -> str:
    text = redact(str(value or ""))
    text = _BEARER.sub("Bearer [REDACTED]", text)
    text = _SECRET_QUOTED.sub(
        lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]{m.group(2)}", text
    )
    text = _SECRET_VALUE.sub(r"\1\2[REDACTED]", text)
    return text[:max(1, min(int(limit), 12000))]


def safe_url(value: str) -> str:
    parsed = urlsplit(str(value or ""))
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        return "[URL withheld: invalid or credential-bearing URL]"
    query_names = []
    for pair in parsed.query.split("&") if parsed.query else []:
        name = pair.split("=", 1)[0][:80]
        if name and name not in query_names:
            query_names.append(name)
    query = "&".join(name + "=[REDACTED]" for name in query_names[:30])
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", query, ""))


def _items(value, limit=12):
    if isinstance(value, str):
        value = [line.strip().lstrip("- ").strip()
                 for line in value.splitlines() if line.strip()]
    if not isinstance(value, list):
        return []
    return [safe_text(item, 1000) for item in value[:limit] if str(item or "").strip()]


def score_report_quality(package: dict) -> dict:
    """Score report completeness, not vulnerability severity or truth."""
    proof = package.get("evidence") if isinstance(package.get("evidence"), dict) else {}
    checks = [
        ("title", bool(str(package.get("title") or "").strip()), 5),
        ("scope_reference", bool(str(package.get("scope_reference") or "").strip()), 5),
        ("technical_description", bool(str(package.get("technical_details") or package.get("root_cause_explanation") or "").strip()), 10),
        ("preconditions", bool(_items(package.get("preconditions"), 15)), 5),
        ("reproduction_steps", bool(_items(proof.get("reproduction_steps") or package.get("reproduction_steps"), 20)), 15),
        ("request_templates", bool(_items(package.get("request_examples"), 12)), 10),
        ("expected_behavior", bool(str(proof.get("expected_behavior") or package.get("expected_behavior") or "").strip()), 5),
        ("observed_behavior", bool(str(proof.get("observed_behavior") or "").strip()), 5),
        ("demonstrated_impact", bool(str(proof.get("impact_statement") or "").strip()), 10),
        ("captured_artifacts", bool(package.get("artifacts")), 10),
        ("root_cause", bool(str(package.get("root_cause_explanation") or "").strip()), 5),
        ("remediation", bool(str(package.get("remediation") or package.get("recommended_fix") or "").strip()), 10),
        ("regression_tests", bool(_items(package.get("regression_tests"), 15)), 5),
        ("severity_rationale", bool(str(package.get("severity_rationale") or "").strip()), 5),
    ]
    score = sum(weight for _, present, weight in checks if present)
    missing = [name for name, present, _ in checks if not present]
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 65 else "D"
    return {"score": score, "grade": grade, "missing": missing,
            "note": "Completeness only; does not establish severity, exploitability, or truth."}


def render_poc_report(package: dict, result, duplicate: dict | None = None,
                      *, program_url: str = "", policy_snapshot_at: str = "") -> str:
    if not isinstance(package, dict) or not isinstance(package.get("evidence"), dict):
        raise TypeError("A validated evidence package is required.")
    proof = package["evidence"]
    now = datetime.now(UTC).isoformat()
    quality = score_report_quality(package)
    target = safe_url(package.get("target") or package.get("target_url") or "")
    lines = [
        "# Hunter350 — Security Finding / Proof of Concept",
        "",
        "> STATUS: EVIDENCE GATE PASSED — RESEARCHER REVIEW REQUIRED — NOT SUBMITTED",
        "",
        "## 1. Executive summary",
        f"**Title:** {safe_text(package.get('title') or result.validator, 220)}",
        f"**Program:** {safe_text(package.get('program'), 140)}",
        f"**Scope reference:** {safe_text(package.get('scope_reference') or 'Not recorded', 160)}",
        f"**Scope snapshot timestamp:** {safe_text(package.get('scope_snapshot_at') or proof.get('policy_checked_at') or 'Not recorded', 120)}",
        f"**Affected endpoint:** {target}",
        f"**Vulnerability class:** {safe_text(result.validator, 100)}",
        f"**Impact category:** {safe_text(result.impact_type, 100)}",
        f"**Internal evidence priority:** {result.priority}/100 (not CVSS, severity, or bounty prediction)",
        f"**Evidence status:** {safe_text(result.status, 100)}",
        f"**PoC completeness:** {quality['score']}/100 ({quality['grade']}) — completeness only, not severity",
        f"**Missing report details:** {', '.join(quality['missing']) if quality['missing'] else 'None identified by the completeness rubric'}",
        f"**Generated at (UTC):** {now}",
        f"**Current policy snapshot checked at:** {safe_text(policy_snapshot_at or proof.get('policy_checked_at') or 'Not recorded', 120)}",
        f"**Program policy URL:** {safe_url(package.get('program_policy_url') or program_url) if (package.get('program_policy_url') or program_url) else 'Not recorded'}",
        "",
        "## 2. Scope, authorization, and test boundaries",
        f"- Scope confirmed: {'Yes' if proof.get('scope_confirmed') is True else 'No'}",
        f"- Program policy allowed this test: {'Yes' if proof.get('policy_allows_test') is True else 'No'}",
        f"- Researcher-controlled test data: {'Yes' if proof.get('researcher_controlled_data') is True else 'No'}",
        f"- Non-destructive validation: {'Yes' if proof.get('non_destructive') is True else 'Not explicitly recorded'}",
        f"- Reproducible: {'Yes' if proof.get('reproducible') is True else 'No'}",
        f"- Alternative explanations checked: {'Yes' if proof.get('alternative_explanations_checked') is True else 'No'}",
        f"- Duplicate review: {safe_text((duplicate or {}).get('disposition') or 'Not checked', 100)}",
        "",
        "## 3. Preconditions and test setup",
    ]
    preconditions = _items(package.get("preconditions"), 15)
    if preconditions:
        lines.extend(f"- {item}" for item in preconditions)
    else:
        lines.append("- Preconditions were not supplied by the adapter; researcher must add account roles, fixture ownership, and setup details before submission.")
    lines += ["", "## 4. Technical description", safe_text(
        package.get("technical_details") or package.get("root_cause_explanation")
        or package.get("root_cause") or "Root-cause explanation not supplied.", 5000
    ), "", "## 5. Exact reproduction procedure"]
    steps = _items(proof.get("reproduction_steps") or package.get("reproduction_steps"), 20)
    if steps:
        lines.extend(f"{index}. {step}" for index, step in enumerate(steps, 1))
    else:
        lines.append("1. Reproduction steps were not supplied. Do not submit until exact steps are documented.")
    request_examples = _items(package.get("request_examples"), 12)
    lines += ["", "## 6. Sanitized request templates"]
    if request_examples:
        for example in request_examples:
            lines += ["REQUEST TEMPLATE START", example, "REQUEST TEMPLATE END", ""]
    else:
        lines.append("No request template was supplied; use the exact endpoint and reproduction steps above.")
    lines += [
        "",
        "## 7. Expected versus observed behavior",
        "**Expected secure behavior:**",
        safe_text(proof.get("expected_behavior") or package.get("expected_behavior")
                  or "Not supplied; describe the intended authorization/validation boundary.", 2000),
        "",
        "**Observed behavior:**",
        safe_text(proof.get("observed_behavior") or proof.get("impact_statement")
                  or "Not supplied.", 3000),
    ]
    lines += ["", "## 8. Demonstrated security impact",
              safe_text(proof.get("impact_statement"), 3000),
              "",
              "**Impact boundaries / what was not tested:**"]
    limits = _items(package.get("impact_boundaries") or proof.get("limitations"), 15)
    if limits:
        lines.extend(f"- {item}" for item in limits)
    else:
        lines.append("- Only the demonstrated researcher-controlled test case is claimed; broader impact is not inferred.")
    chain = package.get("chain_evidence") if isinstance(package.get("chain_evidence"), dict) else None
    if chain:
        lines += ["", "## 9. Chained impact and dependency proof",
                  f"**Edge status:** {safe_text(chain.get('proof_status') or 'NOT_PROVEN', 100)}",
                  f"**Dependency demonstrated:** {'Yes' if chain.get('dependency_proven') is True else 'No'}",
                  safe_text(chain.get("dependency"), 2500),
                  "**Components:**"]
        for component in chain.get("components", [])[:6]:
            if isinstance(component, dict):
                lines.append(
                    f"- {safe_text(component.get('class'), 80)} at {safe_url(component.get('target') or '')} "
                    f"(scope reference: {safe_text(component.get('scope_reference') or 'Not recorded', 120)})"
                )
        lines += [
            f"**Combined impact reproduced:** {'Yes' if chain.get('combined_impact_reproduced') is True else 'No'}",
            safe_text(chain.get("combined_impact"), 2500),
            f"**Edge evidence:** {safe_text(chain.get('evidence_artifact'), 2200)}",
        ]
    lines += ["", "## 10. Captured technical evidence"]
    artifacts = package.get("artifacts") if isinstance(package.get("artifacts"), list) else []
    if artifacts:
        for index, artifact in enumerate(artifacts[:12], 1):
            if not isinstance(artifact, dict):
                continue
            lines += [
                f"### Artifact {index}: {safe_text(artifact.get('label') or 'Captured artifact', 160)}",
                f"- Type: {safe_text(artifact.get('type') or 'unspecified', 80)}",
                f"- Timestamp: {safe_text(artifact.get('timestamp') or 'Not recorded', 100)}",
                f"- SHA-256: {safe_text(artifact.get('sha256') or 'Not recorded', 100)}",
                "EVIDENCE START",
                safe_text(artifact.get("content") or artifact.get("summary") or "No excerpt supplied.", 5000),
                "EVIDENCE END",
                "",
            ]
    else:
        lines += [
            f"- Evidence artifact summary: {safe_text(proof.get('evidence_artifact'), 2500)}",
            f"- Request count: {safe_text(proof.get('request_count') or 'Not recorded', 40)}",
            f"- Repetition count: {safe_text(proof.get('repetition_count') or 'Not recorded', 40)}",
            f"- Response bodies retained by Hunter350: {safe_text(proof.get('response_bodies_retained', False), 40)}",
        ]
    lines += ["", "## 11. Root cause and remediation"]
    lines += [
        "**Root cause:**",
        safe_text(package.get("root_cause_explanation") or package.get("root_cause") or "Not established.", 2500),
        "",
        "**Recommended fix:**",
        safe_text(package.get("remediation") or package.get("recommended_fix")
                  or "Root-cause-specific remediation was not supplied; request a code-level fix review.", 3500),
    ]
    patch = package.get("patch_example")
    if patch:
        lines += ["", "**Illustrative patch (review against the actual framework/version):**",
                  "PATCH START", safe_text(patch, 6000), "PATCH END"]
    regressions = _items(package.get("regression_tests"), 15)
    lines += ["", "## 12. Regression coverage"]
    if regressions:
        lines.extend(f"- {item}" for item in regressions)
    else:
        lines.append("- Add a regression test for the demonstrated boundary failure; no project-specific test was supplied.")
    lines += [
        "",
        "## 13. Severity assessment",
        f"**Program severity label supplied:** {safe_text(package.get('severity') or 'Not assigned', 80)}",
        f"**CVSS supplied:** {safe_text(package.get('cvss') or 'Not calculated', 80)}",
        f"**Severity rationale:** {safe_text(package.get('severity_rationale') or 'Not supplied; compare demonstrated impact with the current program rubric.', 2500)}",
        "",
        "## 14. Limitations and researcher review",
        "- Reconfirm the current program policy, safe-harbor terms, asset eligibility, and submission rules immediately before reporting.",
        "- Verify every reproduction step and inspect the original evidence in the private working environment.",
        "- Redacted URLs retain parameter names but never query values; credentials and session data must not be included.",
        "- Do not generalize from a synthetic resource to real-user exposure unless separately and safely demonstrated.",
        "- Possible duplicates require human comparison; they are not automatically discarded.",
        "",
        "**External report submission:** MANUAL ONLY. Hunter350 did not submit this report.",
    ]
    return "\n".join(lines)
