import os, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from hunter350.autonomous import run_autonomous_hunt


class AutonomousTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = str(Path(self.tmp.name) / "state.json")
        self.env = {"HUNTER350_RESEARCH_STATE": self.state, "HUNTER350_AUTOMATION_APPROVED": "true"}
        self.first = {"handle": "alpha", "name": "Alpha", "url": "https://hackerone.com/alpha",
                      "policy": "Testing within scope is permitted."}
        self.second = {"handle": "bravo", "name": "Bravo", "url": "https://hackerone.com/bravo",
                       "policy": "Automated security testing is permitted within scope."}

    def tearDown(self):
        self.tmp.cleanup()

    def test_missing_approval_does_not_discover(self):
        with patch.dict(os.environ, {"HUNTER350_RESEARCH_STATE": self.state}, clear=True), \
             patch("hunter350.autonomous.discover_programs") as discover:
            self.assertEqual(run_autonomous_hunt(), 0)
            discover.assert_not_called()

    def test_empty_discovery_does_not_email(self):
        with patch.dict(os.environ, self.env, clear=True), \
             patch("hunter350.autonomous.discover_programs", return_value=[]), \
             patch("hunter350.alerts.send_program_digest") as email:
            self.assertEqual(run_autonomous_hunt(), 0)
            email.assert_not_called()

    def test_first_unclear_program_is_skipped_without_email_then_second_is_selected(self):
        programs = [self.first, self.second]
        scan_result = {"status": "COMPLETED", "scanned": ["https://api.example.com/"], "observations": []}
        with (
            patch.dict(os.environ, self.env, clear=True),
            patch("hunter350.autonomous.discover_programs", return_value=programs),
            patch("hunter350.autonomous.scan_program", return_value=scan_result) as scan,
            patch("hunter350.autonomous.analyze_surface", return_value={"status": "ANALYZED", "recommendations": []}),
            patch("hunter350.alerts.send_program_digest") as email,
        ):
            self.assertEqual(run_autonomous_hunt(), 0)
            scan.assert_not_called()
            email.assert_not_called()
            self.assertEqual(run_autonomous_hunt(), 0)
            scan.assert_called_once()
            self.assertEqual(scan.call_args.args[0]["handle"], "bravo")
            email.assert_not_called()

    def test_prohibited_program_is_skipped_without_target_request_or_email(self):
        prohibited = dict(self.first, policy="No automated scanning or testing.")
        with (
            patch.dict(os.environ, self.env, clear=True),
            patch("hunter350.autonomous.discover_programs", return_value=[prohibited]),
            patch("hunter350.autonomous.scan_program") as scan,
            patch("hunter350.alerts.send_program_digest") as email,
        ):
            self.assertEqual(run_autonomous_hunt(), 0)
            scan.assert_not_called()
            email.assert_not_called()

    def test_permitted_program_scans_but_does_not_email_hypotheses_or_program_digest(self):
        scan_result = {"status": "COMPLETED", "scanned": ["https://api.example.com/"], "observations": []}
        recommendation = {"priority": "P1", "class": "authorization", "confidence": "medium",
                          "endpoint": "https://api.example.com/users", "rationale": "Potential object access boundary."}
        with (
            patch.dict(os.environ, self.env, clear=True),
            patch("hunter350.autonomous.discover_programs", return_value=[self.second]),
            patch("hunter350.autonomous.scan_program", return_value=scan_result) as scan,
            patch("hunter350.autonomous.analyze_surface", return_value={"status": "ANALYZED", "recommendations": [recommendation]}),
            patch("hunter350.alerts.send_program_digest") as email,
        ):
            self.assertEqual(run_autonomous_hunt(), 0)
            scan.assert_called_once()
            email.assert_not_called()

    def test_program_cooldown_prevents_repeated_selection_without_email(self):
        scan_result = {"status": "COMPLETED", "scanned": [], "observations": []}
        with (
            patch.dict(os.environ, self.env, clear=True),
            patch("hunter350.autonomous.discover_programs", return_value=[self.second]),
            patch("hunter350.autonomous.scan_program", return_value=scan_result) as scan,
            patch("hunter350.autonomous.analyze_surface", return_value={"status": "SKIPPED", "recommendations": []}),
            patch("hunter350.alerts.send_program_digest") as email,
        ):
            self.assertEqual(run_autonomous_hunt(), 0)
            self.assertEqual(run_autonomous_hunt(), 0)
            scan.assert_called_once()
            email.assert_not_called()


if __name__ == "__main__":
    unittest.main()
