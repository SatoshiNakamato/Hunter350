"""Policy permission qualifiers must never broaden scanner-only authorization."""
import unittest

from hunter350.policy import (
    activity_policy_allows,
    asset_automation_policy_status,
    automation_policy_status,
)


class ScannerOnlyPolicyTests(unittest.TestCase):
    def test_liquid_web_published_scanner_permission_is_recognized_as_scanner_only(self):
        policy = (
            "Automated scanning tools such as Burp, Zap, Nessus, OpenVAS etc. "
            "are allowed. However, we do not accept reports generated from "
            "scanning tools. Please also be mindful of denial of service."
        )
        self.assertEqual(
            automation_policy_status(policy), "AUTOMATED_SCANNING_ALLOWED",
        )
        from unittest.mock import patch
        with patch("hunter350.registration.operator_authorization", return_value=None):
            self.assertTrue(activity_policy_allows(policy, activity="scanner"))
            self.assertFalse(activity_policy_allows(policy, activity="browser_automation"))
            self.assertFalse(activity_policy_allows(policy, activity="active_validation"))

    def test_liquid_web_library_snapshot_is_scanner_only(self):
        # Load the actual committed entry (not inline wording): published
        # scanner permission is recognized, while browser automation,
        # automated active validation, and account creation stay blocked.
        from hunter350.program_library import load_program

        program = load_program("liquid-web")
        policy = program["policy"]
        self.assertEqual(
            automation_policy_status(policy), "AUTOMATED_SCANNING_ALLOWED",
        )
        from unittest.mock import patch
        instruction = program["_scope"][0]["attributes"]["instruction"]
        with patch("hunter350.registration.operator_authorization", return_value=None):
            self.assertTrue(activity_policy_allows(policy, activity="scanner"))
            self.assertFalse(activity_policy_allows(policy, activity="browser_automation"))
            self.assertFalse(activity_policy_allows(policy, activity="active_validation"))
            self.assertFalse(activity_policy_allows(policy, activity="account_creation"))
            self.assertFalse(activity_policy_allows(policy, activity="account_creation_single"))
            self.assertTrue(activity_policy_allows(
                policy, instruction, activity="scanner"))
            self.assertFalse(activity_policy_allows(
                policy, instruction, activity="browser_automation"))
            self.assertFalse(activity_policy_allows(
                policy, instruction, activity="active_validation"))

    def test_policy_parser_catches_common_prohibition_phrasings(self):
        for policy in (
            "No automated scanners.",
            "Manual testing only.",
            "Don't run automated scanners.",
            "Automation is prohibited.",
        ):
            with self.subTest(policy=policy):
                self.assertEqual(automation_policy_status(policy), "AUTOMATION_PROHIBITED")

    def test_account_creation_requires_explicit_signup_and_no_automation_prohibition(self):
        self.assertFalse(activity_policy_allows(
            "Only interact with accounts you own or accounts granted by the program team.",
            activity="account_creation",
        ))
        self.assertTrue(activity_policy_allows(
            "Researchers may create multiple test accounts.",
            activity="account_creation",
        ))
        self.assertFalse(activity_policy_allows(
            "Automated testing is prohibited. Researchers may create multiple test accounts.",
            activity="account_creation",
        ))
        self.assertFalse(activity_policy_allows(
            "Automated scanning only. Researchers may create multiple test accounts.",
            activity="account_creation",
        ))
    def test_asset_active_testing_restriction_overrides_broad_program_permission(self):
        for instruction in (
            "Active testing is not allowed on this asset.",
            "Prior written approval is required before intrusive testing.",
        ):
            with self.subTest(instruction=instruction):
                self.assertFalse(activity_policy_allows(
                    "Automated security testing is permitted.", instruction,
                    activity="active_validation",
                ))
    def test_policy_parser_does_not_misread_negated_prohibitions_or_approvals(self):
        self.assertEqual(automation_policy_status("Automated testing is not prohibited."), "POLICY_PERMISSION_UNCLEAR")
        self.assertEqual(automation_policy_status("No prior approval is required for automated testing."), "POLICY_PERMISSION_UNCLEAR")
        self.assertEqual(automation_policy_status("Prior approval is not required before active testing."), "POLICY_PERMISSION_UNCLEAR")
        self.assertEqual(automation_policy_status("Automated testing isn't prohibited."), "POLICY_PERMISSION_UNCLEAR")
        self.assertEqual(automation_policy_status("Active testing doesn't require prior approval."), "POLICY_PERMISSION_UNCLEAR")
        self.assertEqual(automation_policy_status("Automated testing requires prior approval."), "PRIOR_APPROVAL_REQUIRED")
        self.assertEqual(automation_policy_status("Approval required before automated testing."), "PRIOR_APPROVAL_REQUIRED")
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

    def test_published_numeric_scanner_cap_is_scanner_permission_only(self):
        policy = (
            "Scanners must not send more than five requests per second to any "
            "particular asset."
        )
        self.assertEqual(
            automation_policy_status(policy), "AUTOMATED_SCANNING_ALLOWED",
        )
        from unittest.mock import patch
        with patch("hunter350.registration.operator_authorization", return_value=None):
            self.assertTrue(activity_policy_allows(policy, activity="scanner"))
            self.assertFalse(activity_policy_allows(policy, activity="browser_automation"))
            self.assertFalse(activity_policy_allows(policy, activity="active_validation"))

    def test_published_numeric_scanner_cap_does_not_authorize_active_validation(self):
        # A rate cap grants scanner permission only; it is not broad automation
        # authorization and must not depend on a private policy document on disk.
        policy_text = (
            "Scanners must not send more than five requests per second to any "
            "particular asset."
        )
        from unittest.mock import patch
        with patch("hunter350.registration.operator_authorization", return_value=None):
            self.assertTrue(activity_policy_allows(policy_text, activity="scanner"))
            self.assertFalse(activity_policy_allows(policy_text, activity="active_validation"))
            self.assertFalse(activity_policy_allows(policy_text, activity="browser_automation"))

    def test_operator_autonomy_grant_allows_non_destructive_scoped_automation(self):
        from unittest.mock import patch

        policy = (
            "The program accepts technical security vulnerabilities. "
            "Scanners must not send more than five requests per second to any particular asset. "
            "Only interact with accounts you own or accounts granted by the program team."
        )
        grant = {
            "scope": "all_in_scope_targets",
            "grants": ["signup", "multiple_accounts", "autonomous_testing"],
        }
        with patch("hunter350.registration.operator_authorization", return_value=grant):
            self.assertTrue(activity_policy_allows(policy, activity="browser_automation"))
            self.assertTrue(activity_policy_allows(policy, activity="active_validation"))
            scanner_limited = policy + " Automated scanning only."
            self.assertTrue(activity_policy_allows(scanner_limited, activity="scanner"))
            self.assertFalse(activity_policy_allows(scanner_limited, activity="active_validation"))
            self.assertFalse(activity_policy_allows(
                policy + " Automated scanning only.",
                activity="active_validation",
            ))
            self.assertFalse(activity_policy_allows(
                policy + " Automated testing is prohibited.",
                activity="active_validation",
            ))
            self.assertFalse(activity_policy_allows(
                policy + " Prior written approval is required before automated security testing.",
                activity="browser_automation",
            ))

    def test_negated_prior_approval_does_not_trigger_scanner_only_gate(self):
        from unittest.mock import patch
        policy = "Active testing doesn't require prior approval."
        grant = {"scope": "all_in_scope_targets", "grants": ["autonomous_testing"]}
        with patch("hunter350.registration.operator_authorization", return_value=grant):
            self.assertTrue(activity_policy_allows(policy, activity="active_validation"))
    def test_rate_cap_without_broad_permission_is_not_promoted_by_operator_grant(self):
        from unittest.mock import patch
        policy = "Scanners must not send more than five requests per second to any particular asset."
        grant = {"scope": "all_in_scope_targets", "grants": ["autonomous_testing"]}
        with patch("hunter350.registration.operator_authorization", return_value=grant):
            self.assertTrue(activity_policy_allows(policy, activity="scanner"))
            self.assertFalse(activity_policy_allows(policy, activity="active_validation"))

    def test_asset_rate_cap_does_not_cancel_explicit_program_permission(self):
        policy = "Automated security testing is permitted."
        instruction = "Scanners must not send more than five requests per second to this asset."
        self.assertTrue(activity_policy_allows(policy, instruction, activity="active_validation"))
    def test_missing_operator_autonomy_grant_keeps_ambiguous_policy_blocked(self):
        from unittest.mock import patch

        policy = "The program accepts technical security vulnerabilities."
        with patch("hunter350.registration.operator_authorization", return_value=None):
            self.assertFalse(activity_policy_allows(policy, activity="browser_automation"))
            self.assertFalse(activity_policy_allows(policy, activity="active_validation"))

    def test_asset_instruction_cannot_broaden_scanner_only_program(self):
        self.assertEqual(
            asset_automation_policy_status(
                "Automated security testing is permitted.",
                "Automated security testing is permitted. Automated scanning only.",
            ),
            "AUTOMATED_SCANNING_ALLOWED",
        )

    def test_activity_matrix_is_fail_closed_and_distinguishes_all_permission_classes(self):
        activities = (
            "passive_recon", "scanner", "browser_automation", "active_validation",
        )
        matrix = {
            "Automated security testing is permitted.": (True, True, True, True),
            "Automated scanning only.": (True, True, False, False),
            "Welcome to our bug bounty program. Please act responsibly.": (
                True, False, False, False,
            ),
            "": (True, False, False, False),
            "Automated testing is prohibited.": (False, False, False, False),
            "Prior written approval is required before automated security testing.": (
                False, False, False, False,
            ),
        }
        from unittest.mock import patch
        with patch("hunter350.registration.operator_authorization", return_value=None):
            for policy, expected in matrix.items():
                with self.subTest(policy=policy):
                    actual = tuple(
                        activity_policy_allows(policy, activity=activity)
                        for activity in activities
                    )
                    self.assertEqual(actual, expected)

    def test_asset_instruction_can_narrow_but_never_broaden_program_permission(self):
        self.assertFalse(activity_policy_allows(
            "Automated security testing is permitted.",
            "Automated scanning only.",
            activity="browser_automation",
        ))
        self.assertFalse(activity_policy_allows(
            "Automated security testing is permitted.",
            "Manual testing only.",
            activity="active_validation",
        ))
        self.assertFalse(activity_policy_allows(
            "Automated scanning only.",
            "Automated security testing is permitted.",
            activity="active_validation",
        ))
        self.assertTrue(activity_policy_allows(
            "Automated security testing is permitted.",
            "Automated security testing is permitted.",
            activity="active_validation",
        ))

    def test_scope_inventory_is_not_active_target_authorization(self):
        self.assertTrue(activity_policy_allows(
            "Manual testing only.", activity="scope_inventory",
        ))
        self.assertFalse(activity_policy_allows(
            "Manual testing only.", activity="active_validation",
        ))

    def test_only_exploitation_and_sensitive_data_download_are_hard_blocked(self):
        for activity in ("exploitation", "private_data_download", "sensitive_data_download"):
            with self.subTest(activity=activity):
                self.assertFalse(activity_policy_allows("", activity=activity))
        self.assertFalse(activity_policy_allows(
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
