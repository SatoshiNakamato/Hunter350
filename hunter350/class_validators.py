"""A-Z vulnerability-class coverage and evidence qualification.

This registry is deliberately conservative: a detector, AI hypothesis, HTTP error,
or reflected marker is not proof. Classes without a safe, class-specific live adapter
are explicitly fixture-required or research-only until their evidence contract passes.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

from .class_proof_contracts import contract_catalog
from .live_proof_registry import trusted_live_adapter

LIVE_ADAPTER_IDS = {
    "owned_synthetic_authorization": "owned_synthetic_authorization.v1",
    "owned_callback_ssrf": "owned_callback_ssrf.v1",
    "ssrf_open_redirect_chain": "owned_callback_ssrf_redirect_chain.v1",
    "isolated_browser_dom_canary": "isolated_browser_dom_canary.v1",
}


@dataclass(frozen=True)
class ClassSpec:
    adapter: str | None
    mode: str
    evidence: tuple[str, ...]
    forbidden: tuple[str, ...] = ()


# Coverage describes what the worker can actually validate today, not every bug it
# can imagine. Owned live proofs require researcher-owned accounts and synthetic resources.
CLASS_SPECS: dict[str, ClassSpec] = {
    "authorization": ClassSpec("owned_synthetic_authorization", "owned_live_proof",
        ("distinct_researcher_owned_accounts", "synthetic_resource", "account_a_marker_observed", "account_b_owner_marker_observed"),
        ("third_party_data_accessed",)),
    "authentication": ClassSpec("approved_class_fixture", "approved_fixture",
        ("fixture_id", "researcher_owned_accounts", "authenticated_control_passed",
         "anonymous_or_expired_session_denied", "session_boundary_failure_reproduced"),
        ("session_tokens_collected",)),
    "api_exposure": ClassSpec("owned_synthetic_authorization", "owned_live_proof",
        ("anonymous_marker_observed", "owner_marker_observed", "synthetic_resource", "no_auth_header_sent"),
        ("third_party_data_accessed",)),
    "ssrf": ClassSpec("owned_callback_ssrf", "owned_callback",
        ("researcher_callback_owned",),
        ("private_network_probe", "metadata_probe")),
    "open_redirect": ClassSpec("open_redirect_canary", "bounded_live_signal",
        ("reserved_destination_used", "location_header_matched", "redirect_not_followed", "external_destination_allowlist_bypass")),
    "cors": ClassSpec("cors_preflight", "bounded_live_signal",
        ("reserved_origin_used", "isolated_browser_context", "cross_origin_read_verified", "synthetic_response_marker")),
    "graphql": ClassSpec("graphql_read_only", "bounded_live_signal",
        ("read_only_typename_query", "security_boundary_failure")),
    "injection": ClassSpec("approved_class_fixture", "approved_fixture",
        ("controlled_fixture_differential", "synthetic_records_only"),
        ("data_extracted",)),
    "sql_injection": ClassSpec("approved_class_fixture", "approved_fixture",
        ("deterministic_differential", "synthetic_records_only")),
    "nosql_injection": ClassSpec("approved_class_fixture", "approved_fixture",
        ("operator_semantics_reproduced", "synthetic_records_only")),
    "command_injection": ClassSpec("approved_class_fixture", "approved_fixture",
        ("fixed_non_sensitive_command_only", "out_of_band_fixture_confirmation"),
        ("shell_expansion_on_live_target", "command_output_exfiltration")),
    "template_injection": ClassSpec("approved_class_fixture", "approved_fixture",
        ("arithmetic_result_reproduced", "isolated_fixture"),
        ("sensitive_context_accessed",)),
    "xss": ClassSpec("isolated_browser_dom_canary", "bounded_live_proof",
        ("browser_execution_in_isolated_context", "unique_dom_canary_executed")),
    "dom_xss": ClassSpec("approved_class_fixture", "approved_fixture",
        ("unique_dom_canary_executed", "isolated_context")),
    "xxe": ClassSpec("approved_class_fixture", "approved_fixture",
        ("unique_callback_verified", "external_entity_resolution"),
        ("local_file_read", "internal_network_access")),
    "path_traversal": ClassSpec("approved_class_fixture", "approved_fixture",
        ("synthetic_boundary_crossing",)),
    "file_handling": ClassSpec("approved_class_fixture", "approved_fixture",
        ("boundary_failure_reproduced", "researcher_created_file")),
    "business_logic": ClassSpec("approved_class_fixture", "approved_fixture",
        ("invariant_violation", "reset_verified")),
    "race_condition": ClassSpec("approved_class_fixture", "approved_fixture",
        ("invariant_violation", "reset_verified")),
    "cache_poisoning": ClassSpec("approved_class_fixture", "approved_fixture",
        ("cross_request_cache_effect", "controlled_victim_context")),
    "cache_deception": ClassSpec("approved_class_fixture", "approved_fixture",
        ("private_resource_cached", "controlled_cache_retrieval")),
    "request_smuggling": ClassSpec("approved_class_fixture", "approved_fixture",
        ("parser_disagreement_reproduced", "isolated_fixture_only")),
    "jwt": ClassSpec("approved_class_fixture", "approved_fixture",
        ("verification_failure_reproduced", "researcher_owned_token"),
        ("live_account_access_attempted",)),
    "oauth": ClassSpec("approved_class_fixture", "approved_fixture",
        ("researcher_owned_client", "state_or_redirect_boundary_failure", "researcher_owned_accounts")),
    "http_host_header": ClassSpec("approved_class_fixture", "approved_fixture",
        ("host_input_reached_sink", "researcher_owned_mailbox_or_sink"),
        ("real_user_action_triggered",)),
    "websocket": ClassSpec("approved_class_fixture", "approved_fixture",
        ("researcher_owned_accounts", "message_authorization_boundary_failure"),
        ("third_party_message_sent",)),
    "idor": ClassSpec("owned_synthetic_authorization", "owned_live_proof",
        ("distinct_researcher_owned_accounts", "synthetic_resource", "account_a_marker_observed", "account_b_owner_marker_observed"),
        ("third_party_data_accessed",)),
    "privilege_escalation": ClassSpec("approved_class_fixture", "approved_fixture",
        ("two_owned_roles", "role_boundary_violation", "synthetic_resource_only"),
        ("real_privilege_changed",)),
    "information_disclosure": ClassSpec("approved_class_fixture", "approved_fixture",
        ("unauthorized_boundary",),
        ("real_secret_collected",)),
    "prototype_pollution": ClassSpec("approved_class_fixture", "approved_fixture",
        ("security_relevant_gadget_effect",),
        ("live_runtime_mutated",)),
    "deserialization": ClassSpec("approved_class_fixture", "approved_fixture",
        ("controlled_type_confusion_effect",),
        ("gadget_execution",)),
    "clickjacking": ClassSpec("approved_class_fixture", "approved_fixture",
        ("framing_policy_observed", "sensitive_action_context_verified"),
        ("real_action_triggered",)),
    "csrf": ClassSpec("approved_class_fixture", "approved_fixture",
        ("researcher_owned_session", "cross_origin_request_reproduced", "fixture_state_change_only"),
        ("real_account_state_changed",)),
    "captcha_enforcement": ClassSpec("approved_class_fixture", "approved_fixture",
        ("researcher_owned_fixture", "valid_token_control_passed",
         "action_completed_without_valid_token"),
        ("real_human_challenge_solved", "other_users_data_accessed")),
    "account_recovery": ClassSpec("approved_class_fixture", "approved_fixture",
        ("researcher_owned_accounts", "recovery_control_passed",
         "recovery_boundary_failure_reproduced"),
        ("third_party_account_accessed", "recovery_token_values_collected")),
    "rate_limiting": ClassSpec("approved_class_fixture", "approved_fixture",
        ("researcher_owned_fixture", "sensitive_endpoint_under_test",
         "unlimited_attempts_within_budget_reproduced"),
        ("real_account_targeted", "credential_stuffing_performed")),
    "ssrf_open_redirect_chain": ClassSpec("ssrf_open_redirect_chain", "owned_callback",
        ("redirector_dependency_verified", "combined_impact_reproduced", "researcher_callback_owned")),
}


def _adapter_runtime_status(adapter: str | None, mode: str,
                            program_handle: str = "", vulnerability_class: str = "") -> tuple[bool, str]:
    """Describe actual adapter/config availability without exposing secret values."""
    if not adapter:
        return False, "FIXTURE_OR_PROTOCOL_IMPLEMENTATION_REQUIRED"
    if mode == "signal_only":
        return True, "SIGNAL_ONLY_NOT_REPORT_PROOF"
    if mode == "bounded_live_proof":
        enabled = os.getenv("HUNTER350_BROWSER_ENABLED", "true").strip().lower() == "true"
        if not enabled:
            return False, "BROWSER_DISABLED"
        try:
            # Package presence alone is insufficient: the production image may
            # lack its revision-matched headless shell, or current cgroup
            # headroom may not admit a safe Chromium session.
            from .browser import _browser_memory_admission, browser_runtime_preflight
            preflight = browser_runtime_preflight()
            if str(preflight.get("status") or "").upper() != "READY":
                return False, str(preflight.get("status") or "BROWSER_PREFLIGHT_FAILED")
            admission = _browser_memory_admission()
            if admission.get("admitted") is not True:
                return False, "BROWSER_" + str(
                    admission.get("reason") or "RESOURCE_GUARD_DEFERRED"
                )[:120]
        except Exception:  # noqa: BLE001 - fail closed when runtime readiness cannot be verified
            return False, "BROWSER_RUNTIME_PREFLIGHT_ERROR"
        return True, "LIVE_PROOF_ADAPTER_READY"
    if mode in {"owned_fixture", "owned_live_proof"}:
        if not program_handle:
            return False, "PROGRAM_HANDLE_REQUIRED_FOR_CREDENTIAL_READINESS"
        try:
            from .account_access import TWO_ACCOUNT_CLASSES, account_credentials_status
            readiness = account_credentials_status(program_handle)
            if vulnerability_class in TWO_ACCOUNT_CLASSES:
                configured = readiness.get("program_scoped_two_account_ready") is True
            else:
                configured = (
                    readiness.get("program_scoped_two_account_ready") is True
                    or readiness.get("program_scoped_one_account_ready") is True
                )
            status = (
                "LIVE_TARGET_RESEARCHER_OWNED_ACCOUNT_AND_SYNTHETIC_RESOURCE_READY"
                if mode == "owned_live_proof" and configured else
                "PROGRAM_SCOPED_ENCRYPTED_OR_RUNTIME_CREDENTIALS_AND_RESOURCE_READY"
                if configured else "PROGRAM_SCOPED_CREDENTIALS_OR_SYNTHETIC_RESOURCE_MISSING"
            )
            return configured, status
        except Exception:  # noqa: BLE001 - fail-closed external boundary; caller records status
            return False, "PROGRAM_SCOPED_ACCOUNT_READINESS_ERROR"
    if mode == "owned_callback":
        configured = bool(
            os.getenv("H350_SSRF_CALLBACK_URL_TEMPLATE", "").strip()
            and os.getenv("H350_SSRF_VERIFIER_URL_TEMPLATE", "").strip()
        )
        return configured, "OWNED_CALLBACK_CONFIGURED" if configured else "OWNED_CALLBACK_CONFIGURATION_MISSING"
    if mode == "approved_fixture":
        try:
            from .approved_fixture_validators import fixture_readiness
            readiness = fixture_readiness()
            ready = adapter == "approved_class_fixture" and bool(readiness.get("ready_classes"))
            return ready, "APPROVED_CLASS_FIXTURE_CONFIGURED" if ready else "APPROVED_CLASS_FIXTURE_CONFIGURATION_MISSING"
        except Exception:  # noqa: BLE001 - fail-closed external boundary; caller records status
            return False, "APPROVED_CLASS_FIXTURE_READINESS_ERROR"
    return True, "BOUNDED_CHECK_NOT_REPORT_PROOF"


def coverage_catalog(program_handle: str = "") -> dict[str, dict[str, Any]]:
    """Return machine-readable implementation and runtime readiness separately."""
    catalog = {}
    typed_contracts = contract_catalog()
    for name, spec in CLASS_SPECS.items():
        ready, runtime_status = _adapter_runtime_status(
            spec.adapter, spec.mode, program_handle, name,
        )
        if spec.mode == "approved_fixture":
            try:
                from .approved_fixture_validators import fixture_readiness
                readiness = fixture_readiness()
                ready = name in readiness.get("ready_classes", [])
                runtime_status = (
                    "APPROVED_CLASS_FIXTURE_CONFIGURED"
                    if ready else readiness.get("blocked_classes", {}).get(name, "APPROVED_CLASS_FIXTURE_CONFIGURATION_MISSING")
                )
            except Exception:  # noqa: BLE001 - fail-closed external boundary; caller records status
                ready, runtime_status = False, "APPROVED_CLASS_FIXTURE_READINESS_ERROR"
        live_adapter_id = LIVE_ADAPTER_IDS.get(spec.adapter or "", "")
        report_proof_capable = bool(
            live_adapter_id and trusted_live_adapter(live_adapter_id, name)
        )
        report_proof_ready = report_proof_capable and ready
        capability_gap = (
            "" if report_proof_ready else
            "LIVE_PROOF_ADAPTER_NOT_RUNTIME_READY" if report_proof_capable else
            "FIXTURE_ONLY_NOT_REPORT_PROOF" if spec.mode == "approved_fixture" else
            "SIGNAL_ONLY_NOT_REPORT_PROOF" if spec.mode in {"bounded_live_signal", "signal_only"} else
            "NO_TRUSTED_LIVE_PROOF_ADAPTER"
        )
        catalog[name] = {
            "adapter": spec.adapter,
            "mode": spec.mode,
            "report_proof_capable": report_proof_capable,
            "report_proof_ready": report_proof_ready,
            "capability_gap": capability_gap,
            "status": (
                "AUTOMATED_SIGNAL_ONLY" if spec.mode == "signal_only"
                else "AUTOMATED_BOUNDED_PROOF" if spec.mode == "bounded_live_proof"
                else "AUTOMATED_OWNED_ACCOUNT_PROOF" if spec.mode == "owned_live_proof"
                else "AUTOMATED_BOUNDED_CHECK" if spec.mode == "bounded_live_signal"
                else "AUTOMATED_APPROVED_FIXTURE" if spec.mode == "approved_fixture" and spec.adapter
                else "AUTOMATED_OWNED_FIXTURE" if spec.adapter
                else "NOT_YET_AUTOMATED_FIXTURE_REQUIRED"
            ),
            "runtime_ready": ready,
            "runtime_status": runtime_status,
            "required_evidence": list(spec.evidence),
            "typed_proof_contract_fields": typed_contracts.get(name, []),
            "prohibited_evidence_methods": list(spec.forbidden),
        }
    return catalog


def qualify_class_evidence(vulnerability_class: str, evidence: dict) -> dict:
    """Fail-closed evidence gate; caller must supply independently captured artifacts."""
    kind = str(vulnerability_class or "").strip().lower()
    spec = CLASS_SPECS.get(kind)
    if not spec or not isinstance(evidence, dict):
        return {"qualified": False, "status": "UNKNOWN_CLASS_OR_INVALID_EVIDENCE"}
    if any(evidence.get(flag) is True for flag in spec.forbidden):
        return {"qualified": False, "status": "PROHIBITED_METHOD_REJECTED"}
    missing = [field for field in spec.evidence if evidence.get(field) is not True]
    if missing:
        return {"qualified": False, "status": "INSUFFICIENT_EVIDENCE", "missing": missing}
    # Evidence qualification never overrides current scope/policy checks.
    if evidence.get("scope_rechecked") is not True:
        return {"qualified": False, "status": "CURRENT_SCOPE_RECHECK_REQUIRED",
                "missing": ["scope_rechecked"]}
    if evidence.get("program_authorized") is not True:
        return {"qualified": False, "status": "PROGRAM_AUTHORIZATION_REQUIRED",
                "missing": ["program_authorized"]}
    if evidence.get("researcher_owned_test_data") is not True:
        return {"qualified": False, "status": "RESEARCHER_OWNED_DATA_REQUIRED",
                "missing": ["researcher_owned_test_data"]}
    if evidence.get("reproducible") is not True:
        return {"qualified": False, "status": "REPRODUCIBILITY_REQUIRED",
                "missing": ["reproducible"]}
    artifact = str(evidence.get("evidence_artifact") or "").strip()
    impact = str(evidence.get("impact_statement") or "").strip()
    if not artifact or not impact:
        return {"qualified": False, "status": "ARTIFACT_AND_IMPACT_REQUIRED",
                "missing": ["evidence_artifact", "impact_statement"]}
    return {"qualified": True, "status": "EVIDENCE_CONTRACT_PASSED",
            "class": kind, "evidence_artifact": artifact[:500],
            "impact_statement": impact[:1000]}
