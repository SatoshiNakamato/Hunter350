"""Impact-first finding gate for Hunter350.

Signals generate hypotheses; only demonstrated security consequences can become
submission-ready reports. This module does not perform network testing.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

SIGNAL_HYPOTHESES = {
    "cors_posture": ("cross_origin_data_exposure", "Verify whether an untrusted origin can read sensitive authenticated data."),
    "banner_disclosure": ("known_component_vulnerability", "Verify the exact deployed component, affected version, vulnerable feature, and reachable impact."),
    "header_posture": ("defense_in_depth_gap", "Look for an independently demonstrated exploit; a missing header is not impact."),
    "cookie_posture": ("session_boundary_weakness", "Establish a real session compromise or security-boundary failure; missing flags alone are insufficient."),
    "homoglyph_input": ("identity_or_transaction_confusion", "Verify canonicalization, identity binding, signature/address interpretation, and a consequential controlled outcome."),
}


@dataclass(frozen=True)
class GateResult:
    status: str
    reasons: tuple[str, ...]
    reportable: bool


def hypotheses_for_signals(signal_types: list[str]) -> list[dict[str, str]]:
    """Return investigation leads, never vulnerability claims."""
    seen: set[str] = set()
    results = []
    for signal in signal_types:
        item = SIGNAL_HYPOTHESES.get(str(signal))
        if item and item[0] not in seen:
            seen.add(item[0])
            results.append({"hypothesis": item[0], "validation_question": item[1]})
    return results


def evaluate_finding(evidence: dict[str, Any]) -> GateResult:
    """Fail closed unless scope, reproducibility, and real impact are evidenced.

    Expected evidence keys:
      scope_confirmed, policy_allows_test, reproducible, actual_security_failure,
      demonstrated_impact, researcher_controlled_data, evidence_artifact,
      alternative_explanations_checked, impact_statement, reproduction_steps.

    Booleans must be literal True. Text fields must be non-empty. A claimed
    severity or a list of correlated signals never substitutes for impact.
    """
    required_true = (
        "scope_confirmed",
        "policy_allows_test",
        "reproducible",
        "actual_security_failure",
        "demonstrated_impact",
        "researcher_controlled_data",
        "alternative_explanations_checked",
    )
    missing = [key for key in required_true if evidence.get(key) is not True]
    for key in ("evidence_artifact", "impact_statement"):
        value = evidence.get(key)
        if not isinstance(value, str) or not value.strip():
            missing.append(key)
    steps = evidence.get("reproduction_steps")
    steps_valid = (
        (isinstance(steps, str) and bool(steps.strip()))
        or (
            isinstance(steps, (list, tuple))
            and bool(steps)
            and all(isinstance(step, str) and bool(step.strip()) for step in steps)
        )
    )
    if not steps_valid:
        missing.append("reproduction_steps")

    if evidence.get("scope_confirmed") is not True or evidence.get("policy_allows_test") is not True:
        return GateResult("BLOCKED", tuple(missing or ["Scope or program authorization not confirmed."]), False)
    if missing:
        return GateResult("INTERNAL_LEAD_ONLY", tuple(missing), False)
    return GateResult("EVIDENCE_BACKED_MANUAL_REVIEW", (), True)


def report_disposition(evidence: dict[str, Any]) -> str:
    """Only the explicit evidence gate may authorize a submission-ready email."""
    result = evaluate_finding(evidence)
    return "EMAIL_POC_FOR_MANUAL_REVIEW" if result.reportable else "DO_NOT_EMAIL_AS_VALIDATED_FINDING"
