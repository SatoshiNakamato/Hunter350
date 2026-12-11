import json, os, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from hunter350.autonomous import run_autonomous_hunt


class AutonomousTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = str(Path(self.tmp.name) / "state.json")
        self.env = {"HUNTER350_RESEARCH_STATE": self.state, "HUNTER350_AUTOMATION_APPROVED": "true", "HUNTER350_BROWSER_ENABLED": "false"}
        self.first = {"handle": "alpha", "name": "Alpha", "url": "https://hackerone.com/alpha",
                      "policy": "Testing within scope is permitted."}
        self.second = {"handle": "bravo", "name": "Bravo", "url": "https://hackerone.com/bravo",
                       "policy": "Automated security testing is permitted within scope."}

    def tearDown(self):
        self.tmp.cleanup()

    def test_missing_persistent_mount_pauses_before_discovery(self):
        with (
            patch.dict(os.environ, self.env, clear=True),
            patch("hunter350.autonomous.ResearchMemory.storage_status", return_value={
                "path": "/data/research.json", "writable": True,
                "requires_data_mount": True, "data_mount_active": False, "ready": False,
            }),
            patch("hunter350.autonomous.discover_programs") as discover,
        ):
            self.assertEqual(run_autonomous_hunt(), 0)
            discover.assert_not_called()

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

    def test_first_unclear_program_is_skipped_and_second_runs_in_same_cycle(self):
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
            scan.assert_called_once()
            self.assertEqual(scan.call_args.args[0]["handle"], "bravo")
            email.assert_not_called()
        state = json.loads(Path(self.state).read_text())
        self.assertEqual(state["programs"]["alpha"]["last_status"], "SKIPPED_POLICY_PERMISSION_UNCLEAR")
        self.assertEqual(state["programs"]["bravo"]["last_status"], "SEQUENTIALLY_SELECTED_COMPLETED")

    def test_processes_five_programs_in_discovery_order_per_cycle(self):
        programs = [
            {"handle": f"program-{i}", "name": f"Program {i}",
             "url": f"https://hackerone.com/program-{i}",
             "policy": "Automated security testing is permitted within scope."}
            for i in range(1, 7)
        ]
        scan_result = {"status": "COMPLETED", "scanned": [], "observations": []}
        with (
            patch.dict(os.environ, self.env, clear=True),
            patch("hunter350.autonomous.discover_programs", return_value=programs),
            patch("hunter350.autonomous.scan_program", return_value=scan_result) as scan,
            patch("hunter350.autonomous.analyze_surface", return_value={"status": "ANALYZED", "recommendations": []}),
            patch("hunter350.autonomous.run_autonomous_live_checks", return_value={
                "status": "NO_ELIGIBLE_ENDPOINTS", "checks_run": 0, "results": [], "adapters": [],
            }),
        ):
            self.assertEqual(run_autonomous_hunt(), 0)
        self.assertEqual([call.args[0]["handle"] for call in scan.call_args_list],
                         ["program-1", "program-2", "program-3", "program-4", "program-5"])
        state = json.loads(Path(self.state).read_text())
        self.assertEqual(state["runs"][-1]["status"], "SEQUENTIAL_PROGRAM_BATCH_COMPLETED")
        self.assertEqual(state["runs"][-1]["details"]["remaining_due"], 1)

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

    def test_permitted_program_runs_plan_free_live_checks_and_does_not_email_hypotheses(self):
        endpoint = "https://api.example.com/users"
        scan_result = {"status": "COMPLETED", "scanned": ["https://api.example.com/"], "observations": [{
            "scope_reference": "asset-1",
            "surface_manifest": {"endpoints": [{"url": endpoint, "source": "javascript"}]},
        }]}
        recommendation = {"priority": "P1", "class": "authorization", "confidence": "medium",
                          "endpoint": endpoint, "rationale": "Potential object access boundary.",
                          "root_cause_hypothesis": "Possible missing object ownership check.",
                          "impact_hypothesis": "A second researcher-owned account may access a synthetic record.",
                          "validation_steps": ["Compare two researcher-owned accounts."],
                          "evidence_needed": ["Owner and non-owner response comparison."],
                          "remediation": "Enforce server-side object-level authorization.",
                          "patch_example": "Framework context required for a precise patch.",
                          "regression_tests": ["Non-owner access is denied."]}
        live = {"status": "COMPLETED", "checks_run": 1,
                "results": [{"check": "CORS_PREFLIGHT", "proof_status": "NOT_PROVEN"}]}
        with (
            patch.dict(os.environ, self.env, clear=True),
            patch("hunter350.autonomous.discover_programs", return_value=[self.second]),
            patch("hunter350.autonomous.scan_program", return_value=scan_result) as scan,
            patch("hunter350.autonomous.analyze_surface", return_value={"status": "ANALYZED", "provider": "groq", "model": "openai/gpt-oss-120b", "recommendations": [recommendation]}),
            patch("hunter350.autonomous.run_autonomous_live_checks", return_value=live) as runner,
            patch("hunter350.alerts.send_program_digest") as email,
        ):
            self.assertEqual(run_autonomous_hunt(), 0)
            scan.assert_called_once()
            runner.assert_called_once()
            email.assert_not_called()
        state = json.loads(Path(self.state).read_text())
        details = next(row["details"] for row in state["runs"]
                       if row["status"] == "SEQUENTIAL_PROGRAM_RESEARCHED")
        self.assertEqual(details["ai_provider"], "groq")
        self.assertEqual(details["ai_recommendation_count"], 1)
        self.assertEqual(details["hypotheses"][0]["root_cause_hypothesis"], recommendation["root_cause_hypothesis"])
        self.assertEqual(details["validation_tasks"][0]["remediation"], recommendation["remediation"])
        self.assertEqual(details["validation_tasks"][0]["proof_status"], "NOT_PROVEN")
        self.assertEqual(details["live_validation_checks_run"], 1)

    def test_transient_scan_error_is_not_marked_as_completed_or_24h_cooldown(self):
        with (
            patch.dict(os.environ, self.env, clear=True),
            patch("hunter350.autonomous.discover_programs", return_value=[self.second]),
            patch("hunter350.autonomous.scan_program", side_effect=TimeoutError("temporary")),
        ):
            self.assertEqual(run_autonomous_hunt(), 0)
        state = json.loads(Path(self.state).read_text())
        program = state["programs"]["bravo"]
        self.assertEqual(program["last_status"], "RESEARCH_ERROR_TimeoutError")
        self.assertEqual(program["failure_attempts"], 1)
        self.assertIn("retry_at", program)
        self.assertTrue(any(row["status"] == "PROGRAM_RESEARCH_ERROR_RETRY_SCHEDULED"
                            for row in state["runs"]))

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
