"""A-Z vulnerability-class coverage and evidence qualification.

This registry is deliberately conservative: a detector, AI hypothesis, HTTP error,
or reflected marker is not proof. Classes without a safe, class-specific live adapter
are explicitly fixture-required or research-only until their evidence contract passes.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any
import os
from .class_proof_contracts import contract_catalog


@dataclass(frozen=True)
class ClassSpec:
    adapter: str | None
    mode: str
    evidence: tuple[str, ...]
    forbidden: tuple[str, ...] = ()


# Coverage describes what the worker can actually validate today, not every bug it
# can imagine. "fixture" means a researcher-owned isolated app/account is required.
CLASS_SPECS: dict[str, ClassSpec] = {
    "authorization": ClassSpec("approved_class_fixture", "approved_fixture",
        ("distinct_researcher_owned_accounts", "synthetic_resource", "account_a_marker_observed", "account_b_owner_marker_observed")),
    "authentication": ClassSpec("approved_class_fixture", "approved_fixture",
        ("researcher_owned_accounts", "authenticated_control_passed", "session_boundary_failure_reproduced"),
        ("session_tokens_collected",)),
    "api_exposure": ClassSpec("approved_class_fixture", "approved_fixture",
        ("anonymous_marker_observed", "owner_marker_observed", "synthetic_resource", "no_auth_header_sent"),
        ("third_party_data_accessed",)),
    "ssrf": ClassSpec("owned_callback_ssrf", "owned_callback",
        ("unique_callback_observed", "callback_token_match", "scope_rechecked"),
        ("private_network_probe", "metadata_probe")),
    "open_redirect": ClassSpec("open_redirect_canary", "bounded_live_signal",
        ("response_location_matches_reserved_destination", "redirect_not_followed")),
    "cors": ClassSpec("cors_preflight", "bounded_live_signal",
        ("origin_behavior_recorded", "credentials_behavior_recorded", "browser_read_proof")),
    "graphql": ClassSpec("graphql_read_only", "bounded_live_signal",
        ("read_only_typename_response",)),
    "injection": ClassSpec("approved_class_fixture", "approved_fixture",
        ("controlled_fixture_differential", "synthetic_records_only"),
        ("data_extracted",)),
    "sql_injection": ClassSpec("approved_class_fixture", "approved_fixture",
        ("controlled_fixture_differential", "reproducible_query_effect", "no_data_extraction")),
    "nosql_injection": ClassSpec("approved_class_fixture", "approved_fixture",
        ("controlled_fixture_differential", "reproducible_query_effect", "synthetic_records_only")),
    "command_injection": ClassSpec("approved_class_fixture", "approved_fixture",
        ("fixed_non_sensitive_command_marker", "out_of_band_fixture_confirmation"),
        ("shell_expansion_on_live_target", "command_output_exfiltration")),
    "template_injection": ClassSpec("approved_class_fixture", "approved_fixture",
        ("arithmetic_result_reproduced", "isolated_fixture"),
        ("sensitive_context_accessed",)),
    "xss": ClassSpec("isolated_browser_dom_canary", "bounded_live_proof",
        ("browser_execution_in_isolated_context", "unique_dom_canary_executed")),
    "dom_xss": ClassSpec("approved_class_fixture", "approved_fixture",
        ("source_to_sink_trace", "unique_dom_canary_executed", "isolated_context")),
    "xxe": ClassSpec("approved_class_fixture", "approved_fixture",
        ("synthetic_entity_resolution_proof", "controlled_callback_match"),
        ("local_file_read", "internal_network_access")),
    "path_traversal": ClassSpec("approved_class_fixture", "approved_fixture",
        ("synthetic_file_boundary_crossing", "expected_canary_match")),
    "file_handling": ClassSpec("approved_class_fixture", "approved_fixture",
        ("researcher_file_upload", "isolated_retrieval_or_processing", "content_boundary_verified")),
    "business_logic": ClassSpec("approved_class_fixture", "approved_fixture",
        ("precondition_snapshot", "invariant_violation", "postcondition_snapshot", "reproducible_reset")),
    "race_condition": ClassSpec("approved_class_fixture", "approved_fixture",
        ("controlled_concurrent_fixture", "invariant_violation", "repeatable_run")),
    "cache_poisoning": ClassSpec("approved_class_fixture", "approved_fixture",
        ("unique_cache_key", "cross_request_cache_effect", "controlled_victim_context")),
    "cache_deception": ClassSpec("approved_class_fixture", "approved_fixture",
        ("private_synthetic_resource", "cache_retrieval_proof", "controlled_cache")),
    "request_smuggling": ClassSpec("approved_class_fixture", "approved_fixture",
        ("front_back_parser_disagreement", "isolated_fixture_confirmation")),
    "http_host_header": ClassSpec(None, "owned_fixture",
        ("host_input_reaches_security_sensitive_url", "controlled_effect")),
    "jwt": ClassSpec("approved_class_fixture", "approved_fixture",
        ("verification_failure_reproduced", "researcher_owned_token"),
        ("live_account_access_attempted",)),
    "oauth": ClassSpec("approved_class_fixture", "approved_fixture",
        ("researcher_owned_client", "state_or_redirect_boundary_failure", "researcher_owned_accounts")),
    "websocket": ClassSpec("approved_class_fixture", "approved_fixture",
        ("researcher_owned_accounts", "message_authorization_boundary_failure"),
        ("third_party_message_sent",)),
    "csrf": ClassSpec("approved_class_fixture", "approved_fixture",
        ("researcher_owned_session", "cross_origin_request_reproduced", "fixture_state_change_only"),
        ("real_account_state_changed",)),
    "http_host_header": ClassSpec("approved_class_fixture", "approved_fixture",
        ("host_input_reached_sink", "researcher_owned_mailbox_or_sink"),
        ("real_user_action_triggered",)),
    "privilege_escalation": ClassSpec("approved_class_fixture", "approved_fixture",
        ("two_owned_roles", "role_boundary_violation", "synthetic_resource_only"),
        ("real_privilege_changed",)),
    "information_disclosure": ClassSpec("approved_class_fixture", "approved_fixture",
        ("synthetic_secret_canary", "unauthorized_boundary", "response_provenance"),
        ("real_secret_collected",)),
    "prototype_pollution": ClassSpec("approved_class_fixture", "approved_fixture",
        ("isolated_runtime_pollution_marker", "security_relevant_gadget_effect"),
        ("live_runtime_mutated",)),
    "deserialization": ClassSpec("approved_class_fixture", "approved_fixture",
        ("inert_serialization_marker", "controlled_type_confusion_effect"),
        ("gadget_execution",)),
    "websocket": ClassSpec(None, "owned_fixture",
        ("handshake_scope_verified", "message_authorization_boundary_reproduced")),
    "idor": ClassSpec("approved_class_fixture", "approved_fixture",
        ("distinct_researcher_owned_accounts", "synthetic_resource", "account_a_marker_observed", "account_b_owner_marker_observed")),
    "privilege_escalation": ClassSpec(None, "owned_fixture",
        ("two_owned_roles", "role_boundary_violation", "synthetic_resource_only")),
    "information_disclosure": ClassSpec(None, "owned_fixture",
        ("synthetic_secret_canary", "unauthorized_boundary", "response_provenance")),
    "prototype_pollution": ClassSpec(None, "owned_fixture",
        ("isolated_runtime_pollution_marker", "security_relevant_gadget_effect")),
    "deserialization": ClassSpec(None, "owned_fixture",
        ("inert_serialization_marker", "controlled_type_confusion_effect")),
    "clickjacking": ClassSpec(None, "bounded_live_signal",
        ("framing_policy_observed", "sensitive_action_context_verified")),
    "csrf": ClassSpec(None, "owned_browser_fixture",
        ("researcher_owned_session", "cross_origin_request_reproduced", "state_change_confined_to_fixture")),
    "ssrf_open_redirect_chain": ClassSpec("ssrf_open_redirect_chain", "owned_callback",
        ("redirect_dependency_proven", "unique_callback_observed", "combined_impact_reproduced")),
}


def _adapter_runtime_status(adapter: str | None, mode: str) -> tuple[bool, str]:
    """Describe actual adapter/config availability without exposing secret values."""
    if not adapter:
        return False, "FIXTURE_OR_PROTOCOL_IMPLEMENTATION_REQUIRED"
    if mode == "signal_only":
        return True, "SIGNAL_ONLY_NOT_REPORT_PROOF"
    if mode == "bounded_live_proof":
        enabled = os.getenv("HUNTER350_BROWSER_ENABLED", "true").strip().lower() == "true"
        try:
            from importlib.util import find_spec
            available = find_spec("playwright") is not None
        except (ImportError, ValueError):
            available = False
        ready = enabled and available
        return ready, "LIVE_PROOF_ADAPTER_READY" if ready else "BROWSER_DISABLED_OR_PLAYWRIGHT_MISSING"
    if mode == "owned_fixture":
        configured = bool(
            os.getenv("H350_SYNTHETIC_RESOURCE_ID", "").strip()
            and os.getenv("H350_SYNTHETIC_MARKER", "").strip()
            and os.getenv("H350_AUTH_TARGET_TEMPLATE", "").strip()
            and (
                (os.getenv("H350_ACCOUNT_A_TOKEN", "").strip()
                 and os.getenv("H350_ACCOUNT_B_TOKEN", "").strip())
                or os.getenv("H350_OWNER_TOKEN", "").strip()
            )
        )
        return configured, "OWNED_FIXTURE_CONFIGURED" if configured else "OWNED_FIXTURE_CONFIGURATION_MISSING"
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
        except Exception:
            return False, "APPROVED_CLASS_FIXTURE_READINESS_ERROR"
    return True, "BOUNDED_CHECK_NOT_REPORT_PROOF"


def coverage_catalog() -> dict[str, dict[str, Any]]:
    """Return machine-readable implementation and runtime readiness separately."""
    catalog = {}
    typed_contracts = contract_catalog()
    for name, spec in CLASS_SPECS.items():
        ready, runtime_status = _adapter_runtime_status(spec.adapter, spec.mode)
        if spec.mode == "approved_fixture":
            try:
                from .approved_fixture_validators import fixture_readiness
                readiness = fixture_readiness()
                ready = name in readiness.get("ready_classes", [])
                runtime_status = (
                    "APPROVED_CLASS_FIXTURE_CONFIGURED"
                    if ready else readiness.get("blocked_classes", {}).get(name, "APPROVED_CLASS_FIXTURE_CONFIGURATION_MISSING")
                )
            except Exception:
                ready, runtime_status = False, "APPROVED_CLASS_FIXTURE_READINESS_ERROR"
        catalog[name] = {
            "adapter": spec.adapter,
            "mode": spec.mode,
            "status": (
                "AUTOMATED_SIGNAL_ONLY" if spec.mode == "signal_only"
                else "AUTOMATED_BOUNDED_PROOF" if spec.mode == "bounded_live_proof"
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
