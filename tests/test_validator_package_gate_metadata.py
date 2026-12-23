"""Top-level evidence metadata must be included in the impact gate."""
import unittest

from hunter350.validators import validate_evidence_package


class ValidatorPackageGateTests(unittest.TestCase):
    def test_top_level_reproduction_steps_complete_the_evidence_gate(self):
        package = {
            "validator": "open_redirect",
            "impact_type": "unknown",
            "scope_confirmed": True,
            "policy_allows_test": True,
            "reproducible": True,
            "actual_security_failure": True,
            "demonstrated_impact": True,
            "researcher_controlled_data": True,
            "alternative_explanations_checked": True,
            "evidence_artifact": "HTTP 302 Location matched a unique owned destination.",
            "impact_statement": "An in-scope redirect endpoint returned a controlled external Location.",
            "reproduction_steps": ["Send one bounded GET and inspect Location without following it."],
            "evidence": {
                "scope_confirmed": True,
                "policy_allows_test": True,
                "reproducible": True,
                "actual_security_failure": True,
                "demonstrated_impact": True,
                "researcher_controlled_data": True,
                "alternative_explanations_checked": True,
                "evidence_artifact": "HTTP 302 Location matched a unique owned destination.",
                "impact_statement": "An in-scope redirect endpoint returned a controlled external Location.",
            },
            "class_proof": {
                "reserved_destination_used": True,
                "location_header_matched": True,
                "redirect_not_followed": True,
                "external_destination_allowlist_bypass": True,
            },
        }
        result = validate_evidence_package(package)
        self.assertTrue(result.reportable, result.reasons)
        self.assertEqual(result.status, "VALIDATED_FOR_MANUAL_REVIEW")


if __name__ == "__main__":
    unittest.main()
