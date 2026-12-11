"""Typed, class-specific proof contracts for researcher-controlled fixtures.

This validates evidence structure; it does not perform network probes. A boolean
claim alone is insufficient for fixture-only vulnerability classes.
"""
from __future__ import annotations

from typing import Any

# Required typed observations are deliberately class-specific. These records must
# be emitted by an owned fixture adapter or supplied from a reproducible capture.
CONTRACTS: dict[str, dict[str, tuple[type, ...]]] = {
    "authorization": {
        "distinct_researcher_owned_accounts": (bool,), "synthetic_resource": (bool,),
        "account_a_statuses": (list,), "account_b_owner_statuses": (list,),
        "account_a_marker_observed": (bool,), "account_b_owner_marker_observed": (bool,),
        "third_party_data_accessed": (bool,),
    },
    "idor": {
        "distinct_researcher_owned_accounts": (bool,), "synthetic_resource": (bool,),
        "account_a_statuses": (list,), "account_b_owner_statuses": (list,),
        "account_a_marker_observed": (bool,), "account_b_owner_marker_observed": (bool,),
        "third_party_data_accessed": (bool,),
    },
    "api_exposure": {
        "anonymous_statuses": (list,), "owner_statuses": (list,),
        "anonymous_marker_observed": (bool,), "owner_marker_observed": (bool,),
        "synthetic_resource": (bool,), "no_auth_header_sent": (bool,),
        "third_party_data_accessed": (bool,),
    },
    "cors": {
        "reserved_origin_used": (bool,), "isolated_browser_context": (bool,),
        "cross_origin_read_verified": (bool,), "synthetic_response_marker": (bool,),
        "real_user_data_accessed": (bool,),
    },
    "open_redirect": {
        "reserved_destination_used": (bool,), "location_header_matched": (bool,),
        "redirect_not_followed": (bool,), "external_destination_allowlist_bypass": (bool,),
    },
    "graphql": {
        "read_only_typename_query": (bool,), "mutation_sent": (bool,),
        "introspection_sent": (bool,), "security_boundary_failure": (bool,),
    },
    "ssrf": {
        "callback_event_count": (int,), "callback_token_sha256": (str,),
        "callback_host": (str,), "target_request_count": (int,),
        "researcher_callback_owned": (bool,),
    },
    "ssrf_open_redirect_chain": {
        "callback_event_count": (int,), "callback_token_sha256": (str,),
        "redirector_scope_reference": (str,), "redirector_dependency_verified": (bool,),
        "combined_impact_reproduced": (bool,), "researcher_callback_owned": (bool,),
    },
    "injection": {
        "fixture_id": (str,), "baseline_sha256": (str,),
        "canary_sha256": (str,), "controlled_fixture_differential": (bool,),
        "synthetic_records_only": (bool,), "data_extracted": (bool,),
    },
    "template_injection": {
        "fixture_id": (str,), "expression_sha256": (str,),
        "arithmetic_result_reproduced": (bool,), "isolated_fixture": (bool,),
        "sensitive_context_accessed": (bool,),
    },
    "sql_injection": {
        "fixture_id": (str,), "baseline_sha256": (str,), "true_case_sha256": (str,),
        "false_case_sha256": (str,), "deterministic_differential": (bool,),
        "synthetic_records_only": (bool,), "data_extracted": (bool,),
    },
    "nosql_injection": {
        "fixture_id": (str,), "baseline_sha256": (str,), "true_case_sha256": (str,),
        "false_case_sha256": (str,), "operator_semantics_reproduced": (bool,),
        "synthetic_records_only": (bool,), "data_extracted": (bool,),
    },
    "command_injection": {
        "fixture_id": (str,), "fixed_marker_sha256": (str,),
        "out_of_band_fixture_confirmation": (bool,), "fixed_non_sensitive_command_only": (bool,),
        "command_output_collected": (bool,),
    },
    "xxe": {
        "fixture_id": (str,), "unique_callback_verified": (bool,),
        "callback_token_sha256": (str,), "external_entity_resolution": (bool,),
        "local_file_read": (bool,), "internal_network_access": (bool,),
    },
    "path_traversal": {
        "fixture_id": (str,), "synthetic_file_marker_sha256": (str,),
        "synthetic_boundary_crossing": (bool,), "host_files_read": (bool,),
    },
    "dom_xss": {
        "fixture_id": (str,), "source_to_sink_trace": (str,),
        "execution_origin": (str,), "unique_dom_canary_executed": (bool,),
        "isolated_context": (bool,), "cookies_or_storage_accessed": (bool,),
    },
    "xss": {
        "fixture_id": (str,), "execution_origin": (str,),
        "unique_dom_canary_executed": (bool,), "isolated_context": (bool,),
        "cookies_or_storage_accessed": (bool,),
    },
    "file_handling": {
        "fixture_id": (str,), "owned_file_sha256": (str,),
        "boundary_failure_reproduced": (bool,), "researcher_created_file": (bool,),
        "third_party_file_accessed": (bool,),
    },
    "business_logic": {
        "fixture_id": (str,), "precondition_state_sha256": (str,),
        "postcondition_state_sha256": (str,), "invariant_violation": (bool,),
        "reset_verified": (bool,), "real_value_moved": (bool,),
    },
    "race_condition": {
        "fixture_id": (str,), "concurrency_level": (int,), "repetitions": (int,),
        "invariant_violation": (bool,), "reset_verified": (bool,),
        "real_transaction": (bool,),
    },
    "cache_poisoning": {
        "fixture_id": (str,), "unique_cache_key": (str,),
        "cross_request_cache_effect": (bool,), "controlled_victim_context": (bool,),
        "shared_production_cache_modified": (bool,),
    },
    "cache_deception": {
        "fixture_id": (str,), "synthetic_resource_sha256": (str,),
        "private_resource_cached": (bool,), "controlled_cache_retrieval": (bool,),
        "third_party_data_accessed": (bool,),
    },
    "request_smuggling": {
        "fixture_id": (str,), "front_parser_observation": (str,),
        "back_parser_observation": (str,), "parser_disagreement_reproduced": (bool,),
        "isolated_fixture_only": (bool,),
    },
    "http_host_header": {
        "fixture_id": (str,), "controlled_url_sink": (str,),
        "host_input_reached_sink": (bool,), "researcher_owned_mailbox_or_sink": (bool,),
        "real_user_action_triggered": (bool,),
    },
    "jwt": {
        "fixture_id": (str,), "verification_failure_reproduced": (bool,),
        "researcher_owned_token": (bool,), "live_account_access_attempted": (bool,),
    },
    "oauth": {
        "fixture_id": (str,), "researcher_owned_client": (bool,),
        "state_or_redirect_boundary_failure": (bool,), "researcher_owned_accounts": (bool,),
    },
    "csrf": {
        "fixture_id": (str,), "researcher_owned_session": (bool,),
        "cross_origin_request_reproduced": (bool,), "fixture_state_change_only": (bool,),
        "real_account_state_changed": (bool,),
    },
    "websocket": {
        "fixture_id": (str,), "researcher_owned_accounts": (bool,),
        "message_authorization_boundary_failure": (bool,), "third_party_message_sent": (bool,),
    },
    "prototype_pollution": {
        "fixture_id": (str,), "isolated_runtime_marker": (str,),
        "security_relevant_gadget_effect": (bool,), "live_runtime_mutated": (bool,),
    },
    "deserialization": {
        "fixture_id": (str,), "inert_marker": (str,),
        "controlled_type_confusion_effect": (bool,), "gadget_execution": (bool,),
    },
    "privilege_escalation": {
        "fixture_id": (str,), "two_owned_roles": (bool,),
        "role_boundary_violation": (bool,), "synthetic_resource_only": (bool,),
        "real_privilege_changed": (bool,),
    },
    "information_disclosure": {
        "fixture_id": (str,), "synthetic_secret_sha256": (str,),
        "unauthorized_boundary": (bool,), "response_provenance": (str,),
        "real_secret_collected": (bool,),
    },
    "clickjacking": {
        "fixture_id": (str,), "framing_policy_observed": (bool,),
        "sensitive_action_context_verified": (bool,), "real_action_triggered": (bool,),
    },
}


def validate_class_proof(kind: str, proof: Any) -> dict:
    """Return missing/type/safety failures; never infer a fact from absent data."""
    contract = CONTRACTS.get(str(kind or "").strip().lower())
    if contract is None:
        return {"required": False, "qualified": True, "status": "NO_ADDITIONAL_TYPED_CONTRACT"}
    if not isinstance(proof, dict):
        return {"required": True, "qualified": False, "status": "CLASS_PROOF_OBJECT_REQUIRED",
                "missing": list(contract)}
    missing, invalid = [], []
    for field, types in contract.items():
        if field not in proof:
            missing.append(field)
            continue
        value = proof[field]
        if type(value) not in types:
            invalid.append(field)
        elif types == (str,) and not value.strip():
            missing.append(field)
    safety_false = []
    for field in (
        "data_extracted", "command_output_collected", "local_file_read",
        "internal_network_access", "host_files_read", "cookies_or_storage_accessed",
        "third_party_file_accessed", "real_value_moved", "real_transaction",
        "shared_production_cache_modified", "third_party_data_accessed",
        "real_user_action_triggered", "live_account_access_attempted",
        "real_account_state_changed", "third_party_message_sent",
        "live_runtime_mutated", "gadget_execution", "real_privilege_changed",
        "real_secret_collected", "sensitive_context_accessed",
        "third_party_data_accessed", "real_user_data_accessed",
    ):
        if proof.get(field) is True:
            safety_false.append(field)
    # False means the prohibited action was not performed.
    if safety_false:
        return {"required": True, "qualified": False, "status": "PROHIBITED_TEST_ACTION_RECORDED",
                "prohibited": safety_false, "missing": missing, "invalid": invalid}
    qualified = not missing and not invalid
    return {
        "required": True, "qualified": qualified,
        "status": "TYPED_CLASS_PROOF_PASSED" if qualified else "TYPED_CLASS_PROOF_INCOMPLETE",
        "missing": missing, "invalid": invalid,
    }


def contract_catalog() -> dict[str, list[str]]:
    return {name: list(fields) for name, fields in CONTRACTS.items()}
