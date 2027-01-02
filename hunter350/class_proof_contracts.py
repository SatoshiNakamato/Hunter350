"""Typed, class-specific proof contracts for researcher-controlled fixtures.

This validates evidence structure; it does not perform network probes. A boolean
claim alone is insufficient for fixture-only vulnerability classes.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

# Required typed observations are deliberately class-specific. These records must
# be emitted by an owned fixture adapter or supplied from a reproducible capture.
CONTRACTS: dict[str, dict[str, tuple[type, ...]]] = {
    "authentication": {
        "fixture_id": (str,), "researcher_owned_accounts": (bool,),
        "authenticated_control_passed": (bool,), "anonymous_or_expired_session_denied": (bool,),
        "session_boundary_failure_reproduced": (bool,), "session_tokens_collected": (bool,),
    },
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
        "callback_event_count": (int,), "independent_token_matches": (int,),
        "callback_token_sha256": (str,), "callback_host": (str,), "target_request_count": (int,),
        "researcher_callback_owned": (bool,), "local_file_read": (bool,),
        "internal_network_access": (bool,), "third_party_data_accessed": (bool,),
    },
    "ssrf_open_redirect_chain": {
        "callback_event_count": (int,), "independent_token_matches": (int,),
        "callback_token_sha256": (str,), "redirector_scope_reference": (str,),
        "redirector_dependency_verified": (bool,),
        "combined_impact_reproduced": (bool,), "researcher_callback_owned": (bool,),
        "local_file_read": (bool,), "internal_network_access": (bool,),
        "third_party_data_accessed": (bool,),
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
        "callback_event_count": (int,), "callback_token_sha256": (str,),
        "external_entity_resolution": (bool,),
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
        "browser_execution_in_isolated_context": (bool,),
        "unique_dom_canary_executed": (bool,), "isolated_context": (bool,),
        "controlled_template_context_proof": (bool,),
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
    # CAPTCHA *enforcement* on a researcher-owned fixture only: a legitimate
    # submission succeeds, then the protected action completes without a
    # valid token (omitted, empty, replayed, or issued for another action).
    # Solving or replaying real human challenges is forbidden evidence.
    "captcha_enforcement": {
        "fixture_id": (str,), "researcher_owned_fixture": (bool,),
        "valid_token_control_passed": (bool,),
        "action_completed_without_valid_token": (bool,),
        "token_single_use_enforced": (bool,),
        "token_bound_to_action_and_session": (bool,),
        "real_human_challenge_solved": (bool,), "other_users_data_accessed": (bool,),
    },
    "account_recovery": {
        "fixture_id": (str,), "researcher_owned_accounts": (bool,),
        "recovery_control_passed": (bool,),
        "recovery_boundary_failure_reproduced": (bool,),
        "token_single_use_enforced": (bool,), "token_bound_to_account": (bool,),
        "third_party_account_accessed": (bool,),
        "recovery_token_values_collected": (bool,),
    },
    "rate_limiting": {
        "fixture_id": (str,), "researcher_owned_fixture": (bool,),
        "sensitive_endpoint_under_test": (bool,), "attempts_sent": (int,),
        "throttle_or_lockout_observed": (bool,),
        "unlimited_attempts_within_budget_reproduced": (bool,),
        "real_account_targeted": (bool,), "credential_stuffing_performed": (bool,),
    },
}


MUST_TRUE = {
    "authentication": ("researcher_owned_accounts", "authenticated_control_passed", "session_boundary_failure_reproduced"),
    "authorization": ("distinct_researcher_owned_accounts", "synthetic_resource", "account_a_marker_observed", "account_b_owner_marker_observed"),
    "idor": ("distinct_researcher_owned_accounts", "synthetic_resource", "account_a_marker_observed", "account_b_owner_marker_observed"),
    "api_exposure": ("anonymous_marker_observed", "owner_marker_observed", "synthetic_resource", "no_auth_header_sent"),
    "cors": ("reserved_origin_used", "isolated_browser_context", "cross_origin_read_verified", "synthetic_response_marker"),
    "open_redirect": ("reserved_destination_used", "location_header_matched", "redirect_not_followed", "external_destination_allowlist_bypass"),
    "graphql": ("read_only_typename_query", "security_boundary_failure"),
    "ssrf": ("researcher_callback_owned",),
    "ssrf_open_redirect_chain": ("redirector_dependency_verified", "combined_impact_reproduced", "researcher_callback_owned"),
    "injection": ("controlled_fixture_differential", "synthetic_records_only"),
    "template_injection": ("arithmetic_result_reproduced", "isolated_fixture"),
    "sql_injection": ("deterministic_differential", "synthetic_records_only"),
    "nosql_injection": ("operator_semantics_reproduced", "synthetic_records_only"),
    "command_injection": ("out_of_band_fixture_confirmation", "fixed_non_sensitive_command_only"),
    "xxe": ("unique_callback_verified", "external_entity_resolution"),
    "path_traversal": ("synthetic_boundary_crossing",),
    "dom_xss": ("unique_dom_canary_executed", "isolated_context"),
    "xss": ("browser_execution_in_isolated_context", "unique_dom_canary_executed",
            "isolated_context", "controlled_template_context_proof"),
    "file_handling": ("boundary_failure_reproduced", "researcher_created_file"),
    "business_logic": ("invariant_violation", "reset_verified"),
    "race_condition": ("invariant_violation", "reset_verified"),
    "cache_poisoning": ("cross_request_cache_effect", "controlled_victim_context"),
    "cache_deception": ("private_resource_cached", "controlled_cache_retrieval"),
    "request_smuggling": ("parser_disagreement_reproduced", "isolated_fixture_only"),
    "http_host_header": ("host_input_reached_sink", "researcher_owned_mailbox_or_sink"),
    "jwt": ("verification_failure_reproduced", "researcher_owned_token"),
    "oauth": ("researcher_owned_client", "state_or_redirect_boundary_failure", "researcher_owned_accounts"),
    "csrf": ("researcher_owned_session", "cross_origin_request_reproduced", "fixture_state_change_only"),
    "websocket": ("researcher_owned_accounts", "message_authorization_boundary_failure"),
    "prototype_pollution": ("security_relevant_gadget_effect",),
    "deserialization": ("controlled_type_confusion_effect",),
    "privilege_escalation": ("two_owned_roles", "role_boundary_violation", "synthetic_resource_only"),
    "information_disclosure": ("unauthorized_boundary",),
    "clickjacking": ("framing_policy_observed", "sensitive_action_context_verified"),
    "captcha_enforcement": (
        "researcher_owned_fixture", "valid_token_control_passed",
        "action_completed_without_valid_token",
    ),
    "account_recovery": (
        "researcher_owned_accounts", "recovery_control_passed",
        "recovery_boundary_failure_reproduced",
    ),
    "rate_limiting": (
        "researcher_owned_fixture", "sensitive_endpoint_under_test",
        "unlimited_attempts_within_budget_reproduced",
    ),
}

MUST_FALSE = {
    "authentication": ("session_tokens_collected", "anonymous_or_expired_session_denied"),
    "authorization": ("third_party_data_accessed",),
    "idor": ("third_party_data_accessed",),
    "api_exposure": ("third_party_data_accessed",),
    "cors": ("real_user_data_accessed",),
    "graphql": ("mutation_sent", "introspection_sent"),
    "ssrf": ("local_file_read", "internal_network_access", "third_party_data_accessed"),
    "ssrf_open_redirect_chain": ("local_file_read", "internal_network_access", "third_party_data_accessed"),
    "injection": ("data_extracted",),
    "template_injection": ("sensitive_context_accessed",),
    "sql_injection": ("data_extracted",),
    "nosql_injection": ("data_extracted",),
    "command_injection": ("command_output_collected",),
    "xxe": ("local_file_read", "internal_network_access"),
    "path_traversal": ("host_files_read",),
    "dom_xss": ("cookies_or_storage_accessed",),
    "xss": ("cookies_or_storage_accessed",),
    "file_handling": ("third_party_file_accessed",),
    "business_logic": ("real_value_moved",),
    "race_condition": ("real_transaction",),
    "cache_poisoning": ("shared_production_cache_modified",),
    "cache_deception": ("third_party_data_accessed",),
    "http_host_header": ("real_user_action_triggered",),
    "jwt": ("live_account_access_attempted",),
    "csrf": ("real_account_state_changed",),
    "websocket": ("third_party_message_sent",),
    "prototype_pollution": ("live_runtime_mutated",),
    "deserialization": ("gadget_execution",),
    "privilege_escalation": ("real_privilege_changed",),
    "information_disclosure": ("real_secret_collected",),
    "clickjacking": ("real_action_triggered",),
    "captcha_enforcement": ("real_human_challenge_solved", "other_users_data_accessed"),
    "account_recovery": ("third_party_account_accessed", "recovery_token_values_collected"),
    "rate_limiting": (
        "throttle_or_lockout_observed", "real_account_targeted",
        "credential_stuffing_performed",
    ),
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
    required_true = [field for field in MUST_TRUE.get(str(kind).lower(), ())
                     if proof.get(field) is not True]
    required_false = [field for field in MUST_FALSE.get(str(kind).lower(), ())
                      if proof.get(field) is not False]
    if required_true or required_false:
        invalid.extend("must_be_true:" + field for field in required_true)
        invalid.extend("must_be_false:" + field for field in required_false)
    for field in ("callback_event_count", "independent_token_matches", "target_request_count", "concurrency_level", "repetitions", "attempts_sent"):
        if field in proof and (type(proof[field]) is not int or proof[field] < 1):
            invalid.append(field + ":must_be_positive_integer")
    for field in ("baseline_sha256", "true_case_sha256", "false_case_sha256",
                  "canary_sha256", "callback_token_sha256", "fixed_marker_sha256",
                  "synthetic_file_marker_sha256", "owned_file_sha256",
                  "synthetic_secret_sha256"):
        if field in proof and (not isinstance(proof[field], str)
                               or len(proof[field]) != 64
                               or any(ch not in "0123456789abcdef" for ch in proof[field].lower())):
            invalid.append(field + ":must_be_sha256")
    for field in ("account_a_statuses", "account_b_owner_statuses",
                  "anonymous_statuses", "owner_statuses"):
        if field in proof and (not isinstance(proof[field], list) or len(proof[field]) < 2
                               or any(type(code) is not int or code < 100 or code > 599
                                      for code in proof[field])):
            invalid.append(field + ":must_contain_two_http_statuses")
    kind_name = str(kind or "").strip().lower()
    if (
        kind_name in {"ssrf", "ssrf_open_redirect_chain"}
        and proof.get("independent_token_matches") != 2
    ):
        invalid.append("independent_token_matches:must_equal_two")
    if kind_name in {"authorization", "idor"}:
        for field in ("account_a_statuses", "account_b_owner_statuses"):
            statuses = proof.get(field)
            if isinstance(statuses, list) and any(not 200 <= code < 300 for code in statuses if type(code) is int):
                invalid.append(field + ":expected_successful_controlled_read")
    if kind_name == "api_exposure":
        for field in ("anonymous_statuses", "owner_statuses"):
            statuses = proof.get(field)
            if isinstance(statuses, list) and any(not 200 <= code < 300 for code in statuses if type(code) is int):
                invalid.append(field + ":expected_successful_marker_read")
    if kind_name in {"sql_injection", "nosql_injection"}:
        left, right = proof.get("true_case_sha256"), proof.get("false_case_sha256")
        if left and right and left == right:
            invalid.append("true_false_cases_must_differ")
    if kind_name == "injection":
        left, right = proof.get("baseline_sha256"), proof.get("canary_sha256")
        if left and right and left == right:
            invalid.append("baseline_canary_must_differ")
    if kind_name == "business_logic":
        left, right = proof.get("precondition_state_sha256"), proof.get("postcondition_state_sha256")
        if left and right and left == right:
            invalid.append("state_hashes_must_show_invariant_change")
    if kind_name == "xss":
        try:
            origin = urlsplit(str(proof.get("execution_origin") or ""))
            if origin.scheme != "https" or not origin.hostname or origin.path not in {"", "/"}:
                invalid.append("execution_origin_must_be_https_origin")
        except ValueError:
            invalid.append("execution_origin_must_be_https_origin")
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
        "real_user_data_accessed",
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
