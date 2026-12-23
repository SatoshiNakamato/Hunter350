"""Top-level evidence metadata must be included in the impact gate."""
import unittest

from hunter350.validators import validate_evidence_package


class ValidatorPackageGateTests(unittest.TestCase):
    def test_legacy_ssrf_rejects_private_and_metadata_probes(self):
        package = {
            "validator": "ssrf",
            "impact_type": "ssrf",
            "evidence": {
                "scope_confirmed": True, "policy_allows_test": True,
                "reproducible": True, "actual_security_failure": True,
                "demonstrated_impact": True, "researcher_controlled_data": True,
                "alternative_explanations_checked": True,
                "evidence_artifact": "Owned callback correlation captured.",
                "impact_statement": "A unique callback reached the owned verifier.",
            },
            "class_proof": {
                "callback_verified": True, "researcher_callback_endpoint": True,
                "unique_correlation_token": True, "researcher_callback_owned": True,
                "private_network_probe": True, "metadata_probe": True,
            },
        }
        result = validate_evidence_package(package)
        self.assertFalse(result.reportable)
        self.assertTrue(any("PROHIBITED_METHOD_REJECTED" in reason for reason in result.reasons))

    def test_legacy_command_injection_rejects_live_shell_expansion(self):
        package = {
            "validator": "command_injection",
            "impact_type": "remote_code_execution",
            "evidence": {
                "scope_confirmed": True, "policy_allows_test": True,
                "reproducible": True, "actual_security_failure": True,
                "demonstrated_impact": True, "researcher_controlled_data": True,
                "alternative_explanations_checked": True,
                "evidence_artifact": "Controlled fixture canary result.",
                "impact_statement": "Fixture-only non-sensitive canary reproduced.",
            },
            "class_proof": {
                "fixed_non_sensitive_command_only": True,
                "out_of_band_fixture_confirmation": True,
                "shell_expansion_on_live_target": True,
                "command_output_exfiltration": True,
            },
        }
        result = validate_evidence_package(package)
        self.assertFalse(result.reportable)
        self.assertTrue(any("PROHIBITED_METHOD_REJECTED" in reason for reason in result.reasons))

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
