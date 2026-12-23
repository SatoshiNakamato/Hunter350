"""Evidence validators and class-specific validation plans.

These validators assess researcher-collected evidence. They do not send payloads,
make network requests, or turn a scanner observation into a vulnerability.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .class_proof_contracts import validate_class_proof
from .class_validators import CLASS_SPECS, qualify_class_evidence
from .impact_gate import evaluate_finding

VALIDATOR_TYPES = {
    "authorization": "Cross-account or cross-role access to a researcher-controlled synthetic resource.",
    "ssrf": "A verified callback from the target to a researcher-controlled interaction endpoint.",
    "injection": "A reproducible security boundary failure using a controlled test fixture and benign canary.",
    "xss": "Execution in the intended browser security context with a unique researcher-controlled canary.",
    "business_logic": "A demonstrated unauthorized state transition using test accounts and non-production value.",
    "authentication": "A reproducible authentication/session boundary failure using researcher-controlled accounts.",
    "api_exposure": "Unauthenticated access to a private researcher-owned synthetic API resource.",
    "file_handling": "A file access or processing boundary failure using a harmless researcher-created file in an approved test workflow.",
    **{name: "Class-specific proof contract: " + spec.mode for name, spec in CLASS_SPECS.items()},
}

@dataclass(frozen=True)
class ValidationResult:
    validator: str
    status: str
    reportable: bool
    reasons: tuple[str, ...]
    impact_type: str
    priority: int

def validation_checklist(kind: str) -> list[str]:
    if kind not in VALIDATOR_TYPES:
        raise ValueError("Unsupported validator type.")
    common = [
        "Reconfirm the exact current HackerOne scope asset and program policy.",
        "Record the test timestamp, endpoint, method, and account role without storing credentials.",
        "Use only researcher-controlled accounts, resources, and synthetic data.",
        "Capture sanitized request/response or controlled browser/callback evidence.",
        "Reproduce the result independently and check alternative explanations.",
        "Document the concrete security consequence and affected security boundary.",
    ]
    specific = {
        "authorization": ["Compare expected denial with actual cross-account/role access to the synthetic marker."],
        "ssrf": ["Verify a unique callback token at a researcher-controlled endpoint; record source, time, and correlation token."],
        "injection": ["Use a controlled fixture and benign canary; establish a baseline and a reproducible security-boundary change."],
        "xss": ["Verify the canary executes in the relevant browser origin; distinguish inert reflection from execution."],
        "business_logic": ["Demonstrate the prohibited state transition in a sandbox/test workflow; do not move real funds or affect real users."],
        "authentication": ["Demonstrate the authentication/session failure using accounts and sessions owned by the researcher."],
        "api_exposure": ["Compare anonymous access with owner access to a private synthetic resource; do not enumerate identifiers or read other users' data."],
        "file_handling": ["Use only a harmless file created by the researcher in an approved test workflow; do not read server files or other users' files."],
    }
    if kind in specific:
        return common + specific[kind]
    spec = CLASS_SPECS[kind]
    return common + ["Required class evidence: " + item for item in spec.evidence] + [
        "Evidence mode: " + spec.mode + "; missing adapters remain unproven and are not auto-reported."
    ]

def validate_evidence_package(package: dict[str, Any]) -> ValidationResult:
    if not isinstance(package, dict):
        raise TypeError("Evidence package must be an object.")
    kind = str(package.get("validator") or "")
    if kind not in VALIDATOR_TYPES:
        raise ValueError("Unknown validator type.")
    evidence = package.get("evidence")
    if not isinstance(evidence, dict):
        raise TypeError("Evidence object is required.")
    gate_evidence = dict(evidence)
    for key in ("scope_confirmed", "policy_allows_test", "reproducible",
                "actual_security_failure", "demonstrated_impact",
                "researcher_controlled_data", "alternative_explanations_checked",
                "evidence_artifact", "impact_statement", "reproduction_steps"):
        if key not in gate_evidence and key in package:
            gate_evidence[key] = package[key]
    gate = evaluate_finding(gate_evidence)
    class_proof = package.get("class_proof")
    if not isinstance(class_proof, dict):
        class_proof = {}
    required = {
        "authorization": ("distinct_researcher_owned_accounts", "synthetic_resource",
                          "account_a_marker_observed", "account_b_owner_marker_observed"),
        "idor": ("distinct_researcher_owned_accounts", "synthetic_resource",
                 "account_a_marker_observed", "account_b_owner_marker_observed"),
        "authentication": ("researcher_owned_accounts", "authenticated_control_passed",
                           "session_boundary_failure_reproduced"),
        "api_exposure": ("anonymous_marker_observed", "owner_marker_observed",
                         "synthetic_resource", "no_auth_header_sent"),
        "ssrf": ("callback_verified", "researcher_callback_endpoint", "unique_correlation_token"),
        "injection": ("baseline_recorded", "canary_result_reproduced", "controlled_fixture"),
        "xss": ("browser_execution_verified", "researcher_canary", "expected_origin_verified"),
        "business_logic": ("unauthorized_transition_reproduced", "test_environment", "synthetic_value_only"),
        "file_handling": ("file_access_boundary_failure", "researcher_created_file", "approved_test_workflow"),
    }.get(kind)
    merged_proof = dict(package)
    merged_proof.update(gate_evidence)
    merged_proof.update(class_proof)
    spec = CLASS_SPECS.get(kind)
    prohibited = [
        flag for flag in (spec.forbidden if spec else ())
        if merged_proof.get(flag) is True
    ]
    if prohibited:
        class_gate = {
            "qualified": False, "status": "PROHIBITED_METHOD_REJECTED",
            "missing": [], "prohibited": prohibited,
        }
        missing = []
    elif required is not None:
        missing = [key for key in required if class_proof.get(key) is not True]
        class_gate = {"qualified": not missing, "status": "LEGACY_CLASS_PROOF", "missing": missing}
    else:
        merged_proof.setdefault("scope_rechecked", evidence.get("scope_confirmed") is True)
        merged_proof.setdefault("program_authorized", evidence.get("policy_allows_test") is True)
        merged_proof.setdefault("researcher_owned_test_data", evidence.get("researcher_controlled_data") is True)
        for key in ("scope_rechecked", "program_authorized", "researcher_owned_test_data",
                    "reproducible", "evidence_artifact", "impact_statement"):
            if key in package:
                merged_proof[key] = package[key]
        class_gate = qualify_class_evidence(kind, merged_proof)
        missing = class_gate.get("missing", [])
    typed_gate = validate_class_proof(kind, class_proof)
    if gate.status == "BLOCKED":
        status, reportable = "BLOCKED", False
        reasons = gate.reasons
    elif (not gate.reportable or not class_gate.get("qualified")
          or not typed_gate.get("qualified")):
        status, reportable = "EVIDENCE_INCOMPLETE", False
        typed_missing = (typed_gate.get("missing", []) + typed_gate.get("invalid", [])
                         + typed_gate.get("prohibited", []))
        reasons = tuple(gate.reasons) + tuple(
            "class_proof:" + str(key)
            for key in (missing or [class_gate.get("status", "not_qualified")])
        ) + tuple("typed_class_proof:" + str(key) for key in typed_missing or [typed_gate.get("status", "not_required")])
    else:
        status, reportable, reasons = "VALIDATED_FOR_MANUAL_REVIEW", True, ()
    impact = str(package.get("impact_type") or "unknown")
    priorities = {
        "account_takeover": 100, "remote_code_execution": 100,
        "privilege_escalation": 95, "sensitive_data_exposure": 90,
        "payment_or_transaction_manipulation": 90, "authentication_bypass": 90,
        "authorization_bypass": 85, "ssrf": 75, "stored_xss": 70,
        "business_logic_abuse": 70, "information_disclosure": 25, "unknown": 0,
    }
    if impact not in priorities:
        raise ValueError("Unknown impact_type.")
    return ValidationResult(kind, status, reportable, tuple(reasons), impact,
                            priorities[impact] if reportable else 0)
