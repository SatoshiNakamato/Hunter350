import unittest
from hunter350.autonomous import _policy_blocks

class AutonomousTests(unittest.TestCase):
    def test_missing_policy_blocks(self): self.assertTrue(_policy_blocks(""))
    def test_explicit_automation_prohibition_blocks(self): self.assertTrue(_policy_blocks("No automated scanning or testing."))
    def test_normal_policy_not_blocked_by_keyword_absence(self): self.assertFalse(_policy_blocks("Testing permitted within scope."))
if __name__=="__main__": unittest.main()
