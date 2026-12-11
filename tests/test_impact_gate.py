import unittest

from hunter350.impact_gate import (
    evaluate_finding,
    hypotheses_for_signals,
    report_disposition,
)


class ImpactGateTests(unittest.TestCase):
    def valid_evidence(self):
        return {
            "scope_confirmed": True,
            "policy_allows_test": True,
            "reproducible": True,
            "actual_security_failure": True,
            "demonstrated_impact": True,
            "researcher_controlled_data": True,
            "evidence_artifact": "redacted request/response and controlled test result",
            "alternative_explanations_checked": True,
            "impact_statement": "A controlled account can read a private synthetic record without authorization.",
            "reproduction_steps": "1. Create synthetic record. 2. Repeat request from authorized test context. 3. Observe unauthorized disclosure.",
        }

    def test_headers_and_banners_alone_never_pass(self):
        evidence = {
            "signal_types": ["header_posture", "banner_disclosure", "cors_posture"],
            "scope_confirmed": True,
            "policy_allows_test": True,
        }
        result = evaluate_finding(evidence)
        self.assertFalse(result.reportable)
        self.assertEqual(result.status, "INTERNAL_LEAD_ONLY")
        self.assertEqual(report_disposition(evidence), "DO_NOT_EMAIL_AS_VALIDATED_FINDING")

    def test_real_impact_with_complete_evidence_passes_to_manual_review(self):
        result = evaluate_finding(self.valid_evidence())
        self.assertTrue(result.reportable)
        self.assertEqual(result.status, "EVIDENCE_BACKED_MANUAL_REVIEW")
        self.assertEqual(report_disposition(self.valid_evidence()), "EMAIL_POC_FOR_MANUAL_REVIEW")

    def test_out_of_scope_or_policy_prohibited_is_blocked(self):
        evidence = self.valid_evidence()
        evidence["policy_allows_test"] = False
        result = evaluate_finding(evidence)
        self.assertFalse(result.reportable)
        self.assertEqual(result.status, "BLOCKED")

    def test_signals_create_hypotheses_not_findings(self):
        items = hypotheses_for_signals(["cors_posture", "banner_disclosure", "header_posture", "cors_posture"])
        self.assertEqual(len(items), 3)
        self.assertTrue(all("validation_question" in item for item in items))
        self.assertNotIn("severity", items[0])


if __name__ == "__main__":
    unittest.main()
