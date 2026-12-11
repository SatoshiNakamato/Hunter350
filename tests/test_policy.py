import unittest
from hunter350.policy import automation_policy_status

class PolicyTests(unittest.TestCase):
    def test_missing_policy_blocks(self):
        self.assertEqual(automation_policy_status(""), "POLICY_MISSING")

    def test_prohibited_automation_blocks(self):
        self.assertEqual(automation_policy_status("No automated scanning or testing."), "AUTOMATION_PROHIBITED")

    def test_prior_approval_is_separate(self):
        self.assertEqual(automation_policy_status("Prior written approval is required for automated security testing."), "PRIOR_APPROVAL_REQUIRED")

    def test_generic_testing_permission_is_not_automation_permission(self):
        self.assertEqual(automation_policy_status("Testing within scope is permitted."), "POLICY_PERMISSION_UNCLEAR")

    def test_explicit_automation_permission(self):
        self.assertEqual(automation_policy_status("Automated security testing is permitted within scope."), "AUTOMATION_ALLOWED")

    def test_scanner_rate_limit_allows_recon_only(self):
        policy = "Scanners must be configured to not send more than **5 requests per second** to any particular asset."
        self.assertEqual(automation_policy_status(policy), "AUTOMATED_SCANNING_ALLOWED")

    def test_prohibition_overrides_permission(self):
        self.assertEqual(automation_policy_status("Automated testing is permitted, but automated scanning is prohibited."), "AUTOMATION_PROHIBITED")

if __name__ == "__main__":
    unittest.main()
