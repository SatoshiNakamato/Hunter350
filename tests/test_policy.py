import unittest
from hunter350.policy import automation_policy_status

class PolicyTests(unittest.TestCase):
    def test_missing_policy_blocks(self): self.assertEqual(automation_policy_status(""),"POLICY_MISSING")
    def test_prohibited_automation_blocks(self): self.assertEqual(automation_policy_status("No automated scanning or testing."),"AUTOMATION_PROHIBITED")
    def test_prior_approval_is_separate(self): self.assertEqual(automation_policy_status("Prior written approval is required for automated security testing."),"PRIOR_APPROVAL_REQUIRED")
    def test_no_explicit_prohibition_is_not_blanket_permission(self): self.assertEqual(automation_policy_status("Testing within scope is permitted."),"NO_EXPLICIT_PROHIBITION_FOUND")
if __name__=="__main__": unittest.main()
