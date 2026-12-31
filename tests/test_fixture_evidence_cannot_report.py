import unittest

from hunter350.validators import validate_evidence_package


class FixtureEvidenceCannotReportTests(unittest.TestCase):
    def test_fixture_only_package_is_blocked_before_impact_gate(self):
        package = {
            "validator": "ssrf",
            "fixture_only": True,
            "evidence": {
                "scope_confirmed": True,
                "policy_allows_test": True,
                "reproducible": True,
                "actual_security_failure": True,
                "demonstrated_impact": True,
                "researcher_controlled_data": True,
                "alternative_explanations_checked": True,
                "evidence_artifact": "fixture capture",
                "impact_statement": "fixture-only test",
                "reproduction_steps": "run fixture",
            },
            "class_proof": {
                "callback_verified": True,
                "researcher_callback_endpoint": True,
                "unique_correlation_token": True,
            },
            "impact_type": "ssrf",
        }
        result = validate_evidence_package(package)
        self.assertEqual(result.status, "BLOCKED")
        self.assertFalse(result.reportable)

    def test_fixture_proof_origin_is_blocked_case_insensitively(self):
        result = validate_evidence_package({
            "validator": "authorization",
            "proof_origin": "approved_fixture_only",
            "impact_type": "authorization_bypass",
        })
        self.assertEqual(result.status, "BLOCKED")
        self.assertFalse(result.reportable)


if __name__ == "__main__":
    unittest.main()
