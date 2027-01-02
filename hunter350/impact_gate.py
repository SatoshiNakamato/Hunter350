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
    required_text = ("evidence_artifact", "impact_statement", "reproduction_steps")
    missing.extend(key for key in required_text if not str(evidence.get(key) or "").strip())

    if not evidence.get("scope_confirmed") or not evidence.get("policy_allows_test"):
        return GateResult("BLOCKED", tuple(missing or ["Scope or program authorization not confirmed."]), False)
    if missing:
        return GateResult("INTERNAL_LEAD_ONLY", tuple(missing), False)
    return GateResult("EVIDENCE_BACKED_MANUAL_REVIEW", (), True)


def report_disposition(evidence: dict[str, Any]) -> str:
    """Only the explicit evidence gate may authorize a submission-ready email."""
    result = evaluate_finding(evidence)
    return "EMAIL_POC_FOR_MANUAL_REVIEW" if result.reportable else "DO_NOT_EMAIL_AS_VALIDATED_FINDING"


# --- 7-question finding gate -------------------------------------------------
# One unified pre-report classification on top of evaluate_finding(). The
# questions are answered from explicit evidence fields only; an unanswered
# question is "not established" (fail closed), never assumed. Outcomes:
#   PASS            - all 7 answered yes AND the evidence gate above passes
#   KILL            - an affirmative disqualifier (policy exclusion, known or
#                     intended behavior, unjustified privilege assumption,
#                     out-of-scope asset, or the layer-ordering trap)
#   DOWNGRADE       - real behavior may exist, but impact is only possible,
#                     not demonstrated, or the claimed severity outruns the
#                     proof (e.g. an access-control claim without the
#                     two-account demonstration)
#   CHAIN_REQUIRED  - a primitive that is not reportable alone; it must be
#                     demonstrated end-to-end as part of a chain first
# This gate never adds a severity score and never submits anything.

# Classes that are primitives on their own: reportable only with a
# demonstrated chain to a concrete impact (or never, without one).
CHAIN_REQUIRED_PRIMITIVE_CLASSES = frozenset({
    "open_redirect", "clickjacking", "cors", "banner_disclosure",
    "missing_security_headers",
})
# Broken-access-control claims at High/Critical need the two-account proof.
ACCESS_CONTROL_CLASSES = frozenset({"idor", "authorization"})
# Auth-boundary inferences are where the layer-ordering trap bites: a
# validation-shaped error from a malformed body proves nothing about auth.
AUTH_INFERENCE_CLASSES = frozenset({
    "authentication", "authorization", "api_exposure", "idor",
    "privilege_escalation", "oauth", "jwt",
})


@dataclass(frozen=True)
class FindingGateDecision:
    outcome: str
    questions: dict[str, bool]
    reasons: tuple[str, ...]

    @property
    def reportable(self) -> bool:
        return self.outcome == "PASS"


def _reproduction_present(value: Any) -> bool:
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, list):
        return any(str(item or "").strip() for item in value)
    return False


def classify_finding(evidence: dict[str, Any]) -> FindingGateDecision:
    """Classify one finding through the 7-question gate.

    Expected evidence keys (all optional inputs; absent means unanswered):
      http_reproduction, program_impact_recognized, in_scope_asset
      (or scope_confirmed), unjustified_privilege_assumption,
      known_or_intended, impact_demonstrated_beyond_status
      (or demonstrated_impact), excluded_by_program_policy,
      vulnerability_class (or class), claimed_severity (or severity),
      primitive_only, chain_demonstrated, two_account_demonstrated,
      unauthenticated_endpoint, auth_inference_from_validation_error,
      auth_probe_well_formed, plus every evaluate_finding() key for PASS.
    """
    ev = evidence if isinstance(evidence, dict) else {}
    kind = str(ev.get("vulnerability_class") or ev.get("class") or "").strip().lower()
    questions = {
        "Q1_reproducible_http_behavior": (
            ev.get("http_reproduction") is True
            and _reproduction_present(ev.get("reproduction_steps"))
        ),
        "Q2_impact_recognized_by_program": ev.get("program_impact_recognized") is True,
        "Q3_root_cause_in_scope": (
            ev.get("in_scope_asset") is True
            or (ev.get("in_scope_asset") is None and ev.get("scope_confirmed") is True)
        ),
        "Q4_no_unjustified_privilege_assumption": (
            ev.get("unjustified_privilege_assumption") is False
        ),
        "Q5_not_known_or_intended": ev.get("known_or_intended") is False,
        "Q6_impact_beyond_status_code": (
            ev.get("impact_demonstrated_beyond_status") is True
            or ev.get("demonstrated_impact") is True
        ),
        "Q7_not_excluded_by_program_policy": (
            ev.get("excluded_by_program_policy") is False
        ),
    }

    kills: list[str] = []
    if ev.get("excluded_by_program_policy") is True:
        kills.append("Q7: the program policy excludes this issue class.")
    if ev.get("known_or_intended") is True:
        kills.append("Q5: the behavior is already known, documented, or intended.")
    if ev.get("unjustified_privilege_assumption") is True:
        kills.append(
            "Q4: the claim assumes privileges an attacker cannot realistically obtain."
        )
    if ev.get("in_scope_asset") is False:
        kills.append("Q3: the affected asset is out of scope.")
    if (
        kind in AUTH_INFERENCE_CLASSES
        and ev.get("auth_inference_from_validation_error") is True
        and ev.get("auth_probe_well_formed") is not True
    ):
        kills.append(
            "layer-ordering: a validation error on a malformed body does not prove "
            "the request reached authentication; re-probe with a well-formed body."
        )
    if kills:
        return FindingGateDecision("KILL", questions, tuple(kills))

    if ev.get("primitive_only") is True or (
        kind in CHAIN_REQUIRED_PRIMITIVE_CLASSES
        and ev.get("chain_demonstrated") is not True
    ):
        return FindingGateDecision(
            "CHAIN_REQUIRED", questions,
            ("primitive without demonstrated impact; demonstrate the full chain "
             "end to end before any report."),
        )

    downgrades: list[str] = []
    if not questions["Q6_impact_beyond_status_code"]:
        downgrades.append(
            "Q6: impact beyond a status code or superficial response is not demonstrated."
        )
    claimed = str(ev.get("claimed_severity") or ev.get("severity") or "").strip().lower()
    if (
        kind in ACCESS_CONTROL_CLASSES
        and claimed in {"high", "critical"}
        and ev.get("two_account_demonstrated") is not True
        and ev.get("unauthenticated_endpoint") is not True
    ):
        downgrades.append(
            "two-account gate: a High/Critical access-control claim needs attacker "
            "account A reading or modifying account B's synthetic resource; a lone "
            "200 response is a primitive, not demonstrated impact."
        )
    for label, passed in questions.items():
        if not passed:
            downgrades.append(f"{label}: not established by the evidence supplied.")
    if downgrades:
        return FindingGateDecision("DOWNGRADE", questions, tuple(downgrades))

    gate = evaluate_finding(ev)
    if not gate.reportable:
        return FindingGateDecision(
            "DOWNGRADE", questions,
            tuple(f"evidence gate: {reason}" for reason in gate.reasons)
            or ("evidence gate: requirements not met.",),
        )
    return FindingGateDecision("PASS", questions, ())
