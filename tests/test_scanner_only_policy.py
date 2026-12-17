"""Policy permission qualifiers must never broaden scanner-only authorization."""
import unittest

from hunter350.policy import (
    activity_policy_allows,
    asset_automation_policy_status,
    automation_policy_status,
)


class ScannerOnlyPolicyTests(unittest.TestCase):
    def test_scanner_only_qualifiers_narrow_broad_permission(self):
        policies = (
            "Automated security testing is permitted. Automated scanning only.",
            "Automated security testing is permitted. Only automated scanning.",
            "Automated security testing is permitted. Scanner-only testing.",
            "Automated security testing is permitted. Only passive scanning.",
        )
        for policy in policies:
            with self.subTest(policy=policy):
                self.assertEqual(
                    automation_policy_status(policy),
                    "AUTOMATED_SCANNING_ALLOWED",
                )

    def test_asset_instruction_cannot_broaden_scanner_only_program(self):
        self.assertEqual(
            asset_automation_policy_status(
                "Automated security testing is permitted.",
                "Automated security testing is permitted. Automated scanning only.",
            ),
            "AUTOMATED_SCANNING_ALLOWED",
        )

    def test_generic_classifications_do_not_block_other_research_activities(self):
        self.assertTrue(activity_policy_allows("", activity="passive_recon"))
        self.assertTrue(activity_policy_allows(
            "automated scanning only", activity="passive_recon",
        ))
        self.assertTrue(activity_policy_allows(
            "manual testing only", activity="scope_inventory",
        ))
        self.assertTrue(activity_policy_allows("", activity="scanner"))
        self.assertTrue(activity_policy_allows(
            "automated scanning only", activity="scanner",
        ))
        self.assertFalse(activity_policy_allows(
            "automated scanning only", activity="active_validation",
        ))
        self.assertTrue(activity_policy_allows("", activity="active_validation"))
        self.assertFalse(activity_policy_allows(
            "manual testing only", activity="passive_recon",
        ))

    def test_only_exploitation_and_sensitive_data_download_are_hard_blocked(self):
        for activity in ("exploitation", "private_data_download", "sensitive_data_download"):
            with self.subTest(activity=activity):
                self.assertFalse(activity_policy_allows("", activity=activity))
        self.assertTrue(activity_policy_allows(
            "", activity="active_validation",
        ))

    def test_explicit_asset_restriction_still_applies_when_program_policy_is_unclear(self):
        self.assertFalse(activity_policy_allows(
            "", "manual testing only", activity="passive_recon",
        ))
        self.assertFalse(activity_policy_allows(
            "", "automated scanning only", activity="active_validation",
        ))

    def test_explicit_unqualified_permission_still_allows_automation(self):
        self.assertEqual(
            automation_policy_status("Automated security testing is permitted."),
            "AUTOMATION_ALLOWED",
        )


if __name__ == "__main__":
    unittest.main()
