import unittest
from hunter350.validators import validate_evidence_package, validation_checklist, VALIDATOR_TYPES

def package(kind):
    proof={
      "authorization":{"cross_account_boundary_failure":True,"owner_resource_marker_verified":True,"synthetic_resource":True},
      "ssrf":{"callback_verified":True,"researcher_callback_endpoint":True,"unique_correlation_token":True},
      "injection":{"baseline_recorded":True,"canary_result_reproduced":True,"controlled_fixture":True},
      "xss":{"browser_execution_verified":True,"researcher_canary":True,"expected_origin_verified":True},
      "business_logic":{"unauthorized_transition_reproduced":True,"test_environment":True,"synthetic_value_only":True},
      "authentication":{"session_boundary_failure_reproduced":True,"researcher_accounts":True,"session_evidence":True},
      "api_exposure":{"unauthenticated_resource_access":True,"owner_resource_marker_verified":True,"synthetic_resource":True},
      "file_handling":{"file_access_boundary_failure":True,"researcher_created_file":True,"approved_test_workflow":True},
    }[kind]
    return {"validator":kind,"impact_type":"sensitive_data_exposure","class_proof":proof,"evidence":{
      "scope_confirmed":True,"policy_allows_test":True,"reproducible":True,
      "actual_security_failure":True,"demonstrated_impact":True,
      "researcher_controlled_data":True,"alternative_explanations_checked":True,
      "evidence_artifact":"private://evidence-1","impact_statement":"Controlled accounts proved the access boundary failed.",
      "reproduction_steps":"Use two controlled accounts and synthetic resource.",
    }}

class ValidatorTests(unittest.TestCase):
    def test_each_registered_validator_accepts_complete_evidence(self):
        for kind in ("authorization","ssrf","injection","xss","business_logic","authentication","api_exposure","file_handling"):
            with self.subTest(kind=kind):
                self.assertTrue(validate_evidence_package(package(kind)).reportable)
    def test_incomplete_class_proof_does_not_validate(self):
        p=package("ssrf"); p["class_proof"]["callback_verified"]=False
        self.assertFalse(validate_evidence_package(p).reportable)
    def test_weak_impact_gate_does_not_validate(self):
        p=package("xss"); p["evidence"]["demonstrated_impact"]=False
        self.assertFalse(validate_evidence_package(p).reportable)
    def test_checklists_exist_for_all_types(self):
        for kind in ("authorization","ssrf","injection","xss","business_logic","authentication"):
            self.assertGreaterEqual(len(validation_checklist(kind)),6)
    def test_expanded_class_checklists_are_registered(self):
        for kind in ("sql_injection", "nosql_injection", "command_injection", "dom_xss", "xxe", "path_traversal", "csrf", "oauth", "jwt", "websocket", "race_condition", "cache_poisoning", "request_smuggling", "prototype_pollution", "deserialization", "clickjacking"):
            with self.subTest(kind=kind):
                self.assertIn(kind, VALIDATOR_TYPES)
                self.assertGreaterEqual(len(validation_checklist(kind)), 6)

    def test_expanded_class_cannot_report_without_its_own_proof_contract(self):
        evidence = {"scope_confirmed":True,"policy_allows_test":True,"reproducible":True,
          "actual_security_failure":True,"demonstrated_impact":True,"researcher_controlled_data":True,
          "alternative_explanations_checked":True,"evidence_artifact":"private://fixture",
          "impact_statement":"Synthetic fixture only.","reproduction_steps":"Fixture steps."}
        result = validate_evidence_package({"validator":"sql_injection","impact_type":"sensitive_data_exposure","evidence":evidence,"class_proof":{}})
        self.assertFalse(result.reportable)
        self.assertEqual(result.status, "EVIDENCE_INCOMPLETE")

    def test_advanced_class_proof_uses_policy_and_ownership_gate(self):
        from hunter350.validators import validate_evidence_package
        evidence = {
            "scope_confirmed": True, "policy_allows_test": True, "reproducible": True,
            "actual_security_failure": True, "demonstrated_impact": True,
            "researcher_controlled_data": True, "alternative_explanations_checked": True,
            "evidence_artifact": "fixture://sql-differential",
            "impact_statement": "Synthetic fixture query behavior differed across baseline and canary.",
            "reproduction_steps": "Run the controlled fixture test twice.",
        }
        proof = {
            "controlled_fixture_differential": True,
            "reproducible_query_effect": True,
            "no_data_extraction": True,
        }
        result = validate_evidence_package({
            "validator": "sql_injection", "impact_type": "sensitive_data_exposure",
            "evidence": evidence, "class_proof": proof,
        })
        self.assertTrue(result.reportable)
        self.assertEqual(result.status, "VALIDATED_FOR_MANUAL_REVIEW")

    def test_advanced_class_rejects_missing_class_specific_proof(self):
        from hunter350.validators import validate_evidence_package
        evidence = {
            "scope_confirmed": True, "policy_allows_test": True, "reproducible": True,
            "actual_security_failure": True, "demonstrated_impact": True,
            "researcher_controlled_data": True, "alternative_explanations_checked": True,
            "evidence_artifact": "fixture://missing-proof",
            "impact_statement": "Synthetic fixture only.",
            "reproduction_steps": "Fixture reproduction steps.",
        }
        result = validate_evidence_package({
            "validator": "sql_injection", "impact_type": "sensitive_data_exposure",
            "evidence": evidence, "class_proof": {"controlled_fixture_differential": True},
        })
        self.assertFalse(result.reportable)

    def test_unknown_validator_rejected(self):
        with self.assertRaises(ValueError): validate_evidence_package({"validator":"unknown","evidence":{}})

if __name__=="__main__": unittest.main()
