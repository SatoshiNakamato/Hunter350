"""Separate infrastructure readiness from actual vulnerability proof coverage.

This module reports four independent layers:
* infrastructure: worker/recon/fixture services exist and are healthy;
* hypothesis: a class can be nominated from observed metadata;
* validation: a class-specific validator can execute under its required controls;
* proof: the validator can produce independently reproducible, report-grade evidence.

A passing infrastructure or synthetic fixture contract MUST NOT increment vulnerability
proof coverage. This is a capability inventory, not a claim that targets were tested.
"""
from __future__ import annotations

from .class_validators import CLASS_SPECS

INFRASTRUCTURE_COMPONENTS = {
    "sequential_program_discovery": "AUTOMATED",
    "policy_and_scope_recheck": "AUTOMATED",
    "dns_and_tls_recon": "AUTOMATED",
    "passive_http_metadata": "AUTOMATED",
    "headless_browser_recon": "AUTOMATED_BOUNDED",
    "live_class_validation": "LIVE_TARGET_RESEARCH_PATH",
    "persistent_research_queue": "AUTOMATED",
    "email_delivery": "CONFIGURED_EXTERNAL_DEPENDENCY",
    "hackerone_submission": "DISABLED_MANUAL_ONLY",
}


def _class_layer(name: str, spec) -> dict:
    mode = spec.mode
    if mode == "signal_only":
        validation = "LIVE_SIGNAL_ONLY"
    elif mode == "bounded_live_signal":
        validation = "BOUNDED_LIVE_OBSERVATION"
    elif mode == "owned_callback":
        validation = "CONTROLLED_CALLBACK_ADAPTER"
    elif spec.adapter:
        validation = "RESEARCHER_OWNED_RESOURCE_REQUIRED"
    else:
        validation = "NO_LIVE_VALIDATOR"

    # An adapter or fixture contract is not sufficient for report-grade proof.
    # Proof capability is deliberately conservative and requires a dedicated
    # evidence-producing validator, not just a registered ClassSpec.
    proof = "NOT_AVAILABLE"
    if name == "ssrf":
        proof = "CALLBACK_EVIDENCE_PIPELINE_REQUIRES_PER_RUN_REVIEW"
    return {
        "class": name,
        "hypothesis_coverage": "CLASS_REGISTERED",
        "validation_coverage": validation,
        "live_vulnerability_proof": proof,
        "report_grade_proof_count": 0,
        "required_evidence": list(spec.evidence),
        "coverage_warning": (
            "Only independently reproducible live-target impact evidence qualifies as a finding."
        ),
    }


def build_coverage_assessment(*, browser_status: str = "NOT_RUN",
                              storage_ready: bool | None = None) -> dict:
    """Return auditable coverage layers without conflating self-tests and findings."""
    classes = {name: _class_layer(name, spec) for name, spec in CLASS_SPECS.items()}
    infra = dict(INFRASTRUCTURE_COMPONENTS)
    infra["headless_browser_recon"] = (
        "HEALTHY" if browser_status in {"COMPLETED", "OK", "SUCCESS"}
        else "CONFIGURED_OR_NOT_RUN"
    )
    infra["persistent_research_queue"] = (
        "HEALTHY" if storage_ready is True
        else "UNAVAILABLE" if storage_ready is False
        else "NOT_CHECKED"
    )
    return {
        "schema_version": 1,
        "assessment_type": "CAPABILITY_COVERAGE_NOT_TARGET_FINDINGS",
        "infrastructure_coverage": {
            "components": infra,
        },
        "vulnerability_coverage": {
            "registered_classes": len(classes),
            "classes_with_live_signal_or_validator": sum(
                row["validation_coverage"] != "FIXTURE_REQUIRED_NO_EXECUTOR"
                for row in classes.values()
            ),
            "classes_with_report_grade_proof_capability": sum(
                row["report_grade_proof_count"] > 0 for row in classes.values()
            ),
            "report_grade_proof_capability_count": 0,
            "target_findings_proven": 0,
            "classes": classes,
        },
        "interpretation": (
             "A green worker, browser, DNS/TLS check proves infrastructure readiness only. Live vulnerability coverage requires 
            "class-specific execution against an authorized target or researcher-owned lab, "
            "independent evidence capture, reproducibility, demonstrated impact, and current "
            "scope/policy checks. This assessment does not establish a vulnerability or prove any target findings."
        ),
    }
