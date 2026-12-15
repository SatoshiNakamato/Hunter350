"""Policy permission qualifiers must never broaden scanner-only authorization."""
import unittest

from hunter350.policy import asset_automation_policy_status, automation_policy_status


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

    def test_explicit_unqualified_permission_still_allows_automation(self):
        self.assertEqual(
            automation_policy_status("Automated security testing is permitted."),
            "AUTOMATION_ALLOWED",
        )


if __name__ == "__main__":
    unittest.main()
