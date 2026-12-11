import unittest

from hunter350.class_validators import CLASS_SPECS, coverage_catalog, qualify_class_evidence


class ClassValidatorRegistryTests(unittest.TestCase):
    def test_catalog_covers_major_vulnerability_families(self):
        required = {
            "authorization", "authentication", "idor", "privilege_escalation",
            "sql_injection", "nosql_injection", "command_injection", "xss",
            "dom_xss", "ssrf", "xxe", "path_traversal", "file_handling",
            "business_logic", "race_condition", "cache_poisoning",
            "request_smuggling", "jwt", "oauth", "websocket", "csrf",
            "prototype_pollution", "deserialization", "clickjacking",
        }
        self.assertTrue(required.issubset(CLASS_SPECS))
        self.assertEqual(set(coverage_catalog()), set(CLASS_SPECS))

    def test_signal_is_not_proof(self):
        result = qualify_class_evidence("xss", {
            "browser_execution_in_isolated_context": True,
            "unique_dom_canary_executed": True,
        })
        self.assertFalse(result["qualified"])
        self.assertIn(result["status"], {"INSUFFICIENT_EVIDENCE", "CURRENT_SCOPE_RECHECK_REQUIRED"})

    def test_requires_scope_policy_ownership_and_reproducibility(self):
        evidence = {
            "owner_allowed": True,
            "second_owned_account_denied_or_proven_exposure": True,
            "synthetic_marker_match": True,
            "scope_rechecked": True,
            "program_authorized": True,
            "researcher_owned_test_data": True,
            "reproducible": True,
            "evidence_artifact": "sha256:fixture-evidence",
            "impact_statement": "Synthetic object boundary was reproducibly crossed.",
        }
        result = qualify_class_evidence("authorization", evidence)
        self.assertTrue(result["qualified"])
        self.assertEqual(result["status"], "EVIDENCE_CONTRACT_PASSED")

    def test_prohibited_methods_are_rejected(self):
        result = qualify_class_evidence("ssrf", {
            "private_network_probe": True,
        })
        self.assertFalse(result["qualified"])
        self.assertEqual(result["status"], "PROHIBITED_METHOD_REJECTED")

    def test_unknown_class_fails_closed(self):
        self.assertFalse(qualify_class_evidence("magic", {}).get("qualified"))


if __name__ == "__main__":
    unittest.main()
