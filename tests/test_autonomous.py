import os, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from hunter350.autonomous import run_autonomous_hunt


class AutonomousTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = str(Path(self.tmp.name) / "state.json")
        self.env = {"HUNTER350_RESEARCH_STATE": self.state, "HUNTER350_AUTOMATION_APPROVED": "true"}
        self.program = {"handle":"alpha","name":"Alpha","url":"https://hackerone.com/alpha",
                        "policy":"Automated security testing is permitted within scope."}

    def tearDown(self):
        self.tmp.cleanup()

    def test_missing_approval_does_not_discover(self):
        with patch.dict(os.environ, {"HUNTER350_RESEARCH_STATE":self.state}, clear=True), \
             patch("hunter350.autonomous.discover_programs") as discover:
            self.assertEqual(run_autonomous_hunt(), 0)
            discover.assert_not_called()

    def test_empty_discovery_does_not_email(self):
        with patch.dict(os.environ, self.env, clear=True), \
             patch("hunter350.autonomous.discover_programs", return_value=[]), \
             patch("hunter350.autonomous.send_program_digest") as email:
            self.assertEqual(run_autonomous_hunt(), 0)
            email.assert_not_called()

    def test_unclear_policy_does_not_contact_target(self):
        program = dict(self.program, policy="Testing within scope is permitted.")
        with patch.dict(os.environ, self.env, clear=True), \
             patch("hunter350.autonomous.discover_programs", return_value=[program]), \
             patch("hunter350.autonomous.secrets.choice", return_value=program), \
             patch("hunter350.autonomous.scan_program") as scan, \
             patch("hunter350.autonomous.send_program_digest") as email:
            self.assertEqual(run_autonomous_hunt(), 0)
            scan.assert_not_called()
            self.assertIn("POLICY_PERMISSION_UNCLEAR", email.call_args.args[0])

    def test_explicitly_permitted_program_invokes_bounded_scanner_and_gemini(self):
        result = {"status":"COMPLETED","scanned":["https://api.example.com/"],"observations":[]}
        recommendation = {
            "priority":"P1","class":"authorization","confidence":"medium",
            "endpoint":"https://api.example.com/users",
            "rationale":"Route may expose object authorization checks.",
            "manual_validation_plan":"Use two researcher-owned accounts and synthetic resources.",
        }
        with (
            patch.dict(os.environ, self.env, clear=True),
            patch("hunter350.autonomous.discover_programs", return_value=[self.program]),
            patch("hunter350.autonomous.secrets.choice", return_value=self.program),
            patch("hunter350.autonomous.scan_program", return_value=result) as scan,
            patch("hunter350.autonomous.analyze_surface", return_value={"status":"ANALYZED","recommendations":[recommendation]}),
            patch("hunter350.autonomous.send_program_digest") as email,
        ):
            self.assertEqual(run_autonomous_hunt(), 0)
            scan.assert_called_once()
            self.assertIn("AUTONOMOUS PROGRAM RESEARCH", email.call_args.args[0])
            self.assertIn("HYPOTHESIS_ONLY", email.call_args.args[0])

    def test_prohibited_program_never_scanned(self):
        program = dict(self.program, policy="No automated scanning or testing.")
        with patch.dict(os.environ, self.env, clear=True), \
             patch("hunter350.autonomous.discover_programs", return_value=[program]), \
             patch("hunter350.autonomous.secrets.choice", return_value=program), \
             patch("hunter350.autonomous.scan_program") as scan, \
             patch("hunter350.autonomous.send_program_digest"):
            self.assertEqual(run_autonomous_hunt(), 0)
            scan.assert_not_called()

    def test_validation_queue_is_included_for_observed_gemini_hypothesis(self):
        endpoint = "https://api.example.com/users"
        result = {"status": "COMPLETED", "scanned": ["https://api.example.com/"],
                  "observations": [{"scope_reference": "asset-1",
                    "surface_manifest": {"requests": 1, "endpoints": [
                      {"url": endpoint, "source": "javascript"}]}}]}
        recommendation = {"priority": "P1", "class": "authorization",
                          "confidence": "high", "endpoint": endpoint,
                          "rationale": "Object route may require authorization review."}
        with (
            patch.dict(os.environ, self.env, clear=True),
            patch("hunter350.autonomous.discover_programs", return_value=[self.program]),
            patch("hunter350.autonomous.scan_program", return_value=result),
            patch("hunter350.autonomous.analyze_surface", return_value={"status": "ANALYZED", "recommendations": [recommendation]}),
            patch("hunter350.autonomous.send_program_digest") as email,
        ):
            self.assertEqual(run_autonomous_hunt(), 0)
            body = email.call_args.args[0]
            self.assertIn("CONTROLLED VALIDATION WORK QUEUE", body)
            self.assertIn("MANUAL_CONTROLLED_VALIDATION_REQUIRED", body)

    def test_program_cooldown_prevents_repeated_selection(self):
        with (
            patch.dict(os.environ, self.env, clear=True),
            patch("hunter350.autonomous.discover_programs", return_value=[self.program]),
            patch("hunter350.autonomous.scan_program", return_value={"status": "COMPLETED", "scanned": [], "observations": []}) as scan,
            patch("hunter350.autonomous.analyze_surface", return_value={"status": "SKIPPED", "recommendations": []}),
            patch("hunter350.autonomous.send_program_digest"),
        ):
            self.assertEqual(run_autonomous_hunt(), 0)
            self.assertEqual(run_autonomous_hunt(), 0)
            scan.assert_called_once()


if __name__ == "__main__":
    unittest.main()
