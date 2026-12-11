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
    "loopback_fixture_service": "AUTOMATED_SYNTHETIC_ONLY",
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
        validation = "OWNED_FIXTURE_ADAPTER"
    else:
        validation = "FIXTURE_REQUIRED_NO_EXECUTOR"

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
        "synthetic_fixture_contract": "REGISTERED" if mode in {
            "owned_fixture", "owned_browser_fixture", "isolated_protocol_fixture",
            "owned_callback", "bounded_live_signal", "signal_only"
        } else "NOT_REGISTERED",
        "live_vulnerability_proof": proof,
        "report_grade_proof_count": 0,
        "required_evidence": list(spec.evidence),
        "coverage_warning": (
            "Infrastructure and fixture contract coverage do not establish a vulnerability "
            "on a bounty target."
        ),
    }


def build_coverage_assessment(*, fixture_status: str = "NOT_RUN",
                              fixture_tested: int = 0,
                              fixture_passed: int = 0,
                              browser_status: str = "NOT_RUN",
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
    contract_total = max(0, int(fixture_tested))
    contract_passed = max(0, min(int(fixture_passed), contract_total))
    return {
        "schema_version": 1,
        "assessment_type": "CAPABILITY_COVERAGE_NOT_TARGET_FINDINGS",
        "infrastructure_coverage": {
            "components": infra,
            "fixture_service": {
                "status": fixture_status,
                "contracts_tested": contract_total,
                "contracts_passed": contract_passed,
                "contract_pass_rate": (contract_passed / contract_total) if contract_total else None,
                "counts_as_vulnerability_coverage": False,
            },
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
            "A green worker, browser, DNS/TLS check, fixture service, or synthetic contract "
            "suite proves infrastructure readiness only. Vulnerability coverage requires "
            "class-specific execution against an authorized target or researcher-owned lab, "
            "independent evidence capture, reproducibility, demonstrated impact, and current "
            "scope/policy checks. This assessment does not establish a vulnerability or prove any target findings."
        ),
    }
