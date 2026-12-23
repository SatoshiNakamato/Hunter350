"""Regression tests for restrictive policy wording and asset-level narrowing."""
import unittest

from hunter350.policy import (
    activity_policy_allows,
    asset_automation_policy_status,
    automation_policy_status,
)


class PolicyNegationTests(unittest.TestCase):
    def test_explicit_automation_prohibitions_win(self):
        for policy in (
            "Automation is prohibited.",
            "Automated scanners are not permitted.",
            "Automated scanning is forbidden.",
            "Don't use automated scanners.",
            "You mustn't run automated testing.",
        ):
            with self.subTest(policy=policy):
                self.assertEqual(
                    automation_policy_status(policy), "AUTOMATION_PROHIBITED"
                )

    def test_active_testing_restrictions_narrow_broad_program_permission(self):
        program = "Automated security testing is permitted."
        for instruction in (
            "Active testing is prohibited.",
            "No active testing.",
            "Prior approval required for active testing.",
            "Scanner-only.",
            "Passive testing only.",
        ):
            with self.subTest(instruction=instruction):
                status = asset_automation_policy_status(instruction, program)
                self.assertEqual(status, "AUTOMATED_SCANNING_ALLOWED")
                self.assertFalse(activity_policy_allows(
                    program, instruction, activity="active_validation"
                ))
                self.assertTrue(activity_policy_allows(
                    program, instruction, activity="scanner"
                ))

    def test_conditional_scanner_rate_limit_requires_prior_approval(self):
        for policy in (
            "Scanners are configured not send more than 10 requests per second unless prior approval is obtained for scanning.",
            "Scanners are configured not send more than 10 requests per second only if prior approval is obtained for scanning.",
        ):
            with self.subTest(policy=policy):
                self.assertEqual(
                    automation_policy_status(policy), "PRIOR_APPROVAL_REQUIRED"
                )

    def test_asset_instruction_cannot_override_program_prohibition(self):
        self.assertEqual(
            asset_automation_policy_status(
                "Automated testing is allowed.",
                "Automation is prohibited.",
            ),
            "AUTOMATION_PROHIBITED",
        )


if __name__ == "__main__":
    unittest.main()
