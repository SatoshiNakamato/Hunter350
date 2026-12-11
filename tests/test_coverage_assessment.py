import unittest

from hunter350.coverage_assessment import build_coverage_assessment


class CoverageAssessmentTests(unittest.TestCase):
    def test_fixture_contract_success_does_not_increase_vulnerability_proof_coverage(self):
        result = build_coverage_assessment(
            fixture_status="COMPLETED", fixture_tested=33, fixture_passed=33,
            browser_status="COMPLETED", storage_ready=True,
        )
        infra = result["infrastructure_coverage"]
        vuln = result["vulnerability_coverage"]
        self.assertEqual(infra["fixture_service"]["contracts_passed"], 33)
        self.assertFalse(infra["fixture_service"]["counts_as_vulnerability_coverage"])
        self.assertEqual(vuln["target_findings_proven"], 0)
        self.assertEqual(vuln["report_grade_proof_capability_count"], 0)
        self.assertTrue(all(row["live_vulnerability_proof"] is not True
                            for row in vuln["classes"].values()))
        self.assertEqual(infra["components"]["persistent_research_queue"], "HEALTHY")

    def test_fixture_failure_and_missing_infrastructure_are_visible(self):
        result = build_coverage_assessment(
            fixture_status="FAILED", fixture_tested=10, fixture_passed=4,
            browser_status="BROWSER_ERROR", storage_ready=False,
        )
        self.assertEqual(result["infrastructure_coverage"]["fixture_service"]["contract_pass_rate"], 0.4)
        self.assertEqual(result["infrastructure_coverage"]["components"]["persistent_research_queue"], "UNAVAILABLE")
        self.assertEqual(result["vulnerability_coverage"]["target_findings_proven"], 0)

    def test_assessment_is_explicitly_not_a_target_finding(self):
        result = build_coverage_assessment()
        self.assertEqual(result["assessment_type"], "CAPABILITY_COVERAGE_NOT_TARGET_FINDINGS")
        self.assertIn("does not establish a vulnerability", result["interpretation"])


if __name__ == "__main__":
    unittest.main()
