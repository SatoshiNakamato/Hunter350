"""Activity permissions stay separate: scanning, browser automation, AI
usage, and account registration are classified independently.

Registration permission is never inferred from scanning/automation
permission, and registration is not prohibited by restrictions scoped to
other activities (active/intrusive testing, AI-generated reports). Broad
automation bans and scanner-only/manual-only clauses still veto automated
registration, as do prior-approval requirements scoped to account creation.
"""
import unittest

from hunter350.policy import activity_policy_allows


class ActivitySeparationTests(unittest.TestCase):
    def test_active_testing_ban_does_not_prohibit_permitted_registration(self):
        policy = "Account registration is permitted for researchers. No active testing."
        self.assertTrue(activity_policy_allows(
            policy, activity="account_creation_single"))
        # The same clause still blocks active validation itself.
        self.assertFalse(activity_policy_allows(policy, activity="active_validation"))

    def test_active_testing_prior_approval_does_not_prohibit_registration(self):
        policy = ("Account registration is permitted for researchers. "
                  "Prior approval is required before active testing.")
        self.assertTrue(activity_policy_allows(
            policy, activity="account_creation_single"))
        self.assertFalse(activity_policy_allows(policy, activity="active_validation"))

    def test_multiple_registration_not_blocked_by_active_testing_ban(self):
        policy = ("Account registration is allowed. Multiple test accounts are allowed. "
                  "Active testing is not allowed on this asset.")
        self.assertTrue(activity_policy_allows(policy, activity="account_creation"))

    def test_ai_report_approval_does_not_prohibit_registration(self):
        policy = ("Account registration is permitted for researchers. "
                  "We do not accept AI-generated reports without prior approval.")
        self.assertTrue(activity_policy_allows(
            policy, activity="account_creation_single"))

    def test_broad_automation_ban_still_vetoes_registration(self):
        self.assertFalse(activity_policy_allows(
            "Automated testing is prohibited. Researchers may create multiple test accounts.",
            activity="account_creation"))
        self.assertFalse(activity_policy_allows(
            "Account registration is permitted for researchers. Manual testing only.",
            activity="account_creation_single"))

    def test_scanner_only_still_vetoes_registration(self):
        self.assertFalse(activity_policy_allows(
            "Account registration is permitted for researchers. Automated scanning only.",
            activity="account_creation_single"))

    def test_registration_scoped_prior_approval_vetoes_registration(self):
        self.assertFalse(activity_policy_allows(
            "Account registration is permitted for researchers. "
            "Prior approval is required before creating accounts.",
            activity="account_creation_single"))
        self.assertFalse(activity_policy_allows(
            "Account registration is permitted for researchers. "
            "Approval is required before account registration.",
            activity="account_creation_single"))

    def test_scanning_permission_alone_never_grants_registration(self):
        self.assertFalse(activity_policy_allows(
            "Automated scanning is permitted.",
            activity="account_creation_single"))
        self.assertFalse(activity_policy_allows(
            "Automated security testing is permitted.",
            activity="account_creation"))
        self.assertFalse(activity_policy_allows(
            "Automated security testing is permitted.",
            activity="account_creation_single"))


if __name__ == "__main__":
    unittest.main()
