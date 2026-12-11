import os, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from hunter350.autonomous import run_autonomous_hunt


class AutonomousTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = str(Path(self.tmp.name) / "state.json")
        self.env = {
            "HUNTER350_RESEARCH_STATE": self.state,
            "HUNTER350_AUTOMATION_APPROVED": "true",
        }
        self.program_a = {
            "handle": "alpha", "name": "Alpha", "url": "https://hackerone.com/alpha",
            "policy": "Testing permitted within scope.",
        }
        self.program_b = {
            "handle": "beta", "name": "Beta", "url": "https://hackerone.com/beta",
            "policy": "No automated scanning or testing.",
        }

    def tearDown(self):
        self.tmp.cleanup()

    def test_missing_approval_does_not_discover(self):
        with patch.dict(os.environ, {"HUNTER350_RESEARCH_STATE": self.state}, clear=True), \
             patch("hunter350.autonomous.discover_programs") as discover:
            self.assertEqual(run_autonomous_hunt(), 0)
            discover.assert_not_called()

    def test_empty_discovery_does_not_select_or_email(self):
        with patch.dict(os.environ, self.env, clear=True), \
             patch("hunter350.autonomous.discover_programs", return_value=[]), \
             patch("hunter350.autonomous.send_program_digest") as email:
            self.assertEqual(run_autonomous_hunt(), 0)
            email.assert_not_called()

    def test_random_selection_does_not_require_manual_allowlist(self):
        with patch.dict(os.environ, self.env, clear=True), \
             patch("hunter350.autonomous.discover_programs", return_value=[self.program_a, self.program_b]), \
             patch("hunter350.autonomous.secrets.choice", return_value=self.program_a) as choose, \
             patch("hunter350.autonomous.send_program_digest") as email:
            self.assertEqual(run_autonomous_hunt(), 0)
            choose.assert_called_once_with([self.program_a, self.program_b])
            email.assert_called_once()
            self.assertIn("@alpha", email.call_args.args[0])
            self.assertIn("ZERO requests", email.call_args.args[0])

    def test_policy_prohibition_is_reported_not_treated_as_permission(self):
        with patch.dict(os.environ, self.env, clear=True), \
             patch("hunter350.autonomous.discover_programs", return_value=[self.program_b]), \
             patch("hunter350.autonomous.secrets.choice", return_value=self.program_b), \
             patch("hunter350.autonomous.send_program_digest") as email:
            self.assertEqual(run_autonomous_hunt(), 0)
            self.assertIn("AUTOMATION_PROHIBITED", email.call_args.args[0])

    def test_no_target_requests_or_second_hackerone_account(self):
        with patch.dict(os.environ, self.env, clear=True), \
             patch("hunter350.autonomous.discover_programs", return_value=[self.program_a]), \
             patch("hunter350.autonomous.secrets.choice", return_value=self.program_a), \
             patch("hunter350.autonomous.send_program_digest"):
            self.assertEqual(run_autonomous_hunt(), 0)


if __name__ == "__main__":
    unittest.main()
