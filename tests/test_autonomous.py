import json, os, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from hunter350.autonomous import run_autonomous_hunt

class AutonomousTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.state=str(Path(self.tmp.name)/"state.json")
        self.env={
            "HUNTER350_RESEARCH_STATE":self.state,
            "HUNTER350_AUTOMATION_APPROVED":"true",
            "HUNTER350_PROGRAM_ALLOWLIST":"demo",
            "HUNTER350_VALIDATION_PLAN_JSON":json.dumps({"program_handle":"demo"}),
        }
        self.program={"handle":"demo","name":"Demo","url":"https://hackerone.com/demo","policy":"Testing permitted within scope."}
    def tearDown(self): self.tmp.cleanup()
    def test_missing_approval_contacts_no_targets(self):
        with patch.dict(os.environ,{"HUNTER350_RESEARCH_STATE":self.state},clear=True), patch("hunter350.autonomous.discover_programs") as discover:
            self.assertEqual(run_autonomous_hunt(),0)
            discover.assert_not_called()
    def test_missing_private_plan_contacts_no_targets(self):
        env=dict(self.env); env.pop("HUNTER350_VALIDATION_PLAN_JSON")
        with patch.dict(os.environ,env,clear=True), patch("hunter350.autonomous.discover_programs") as discover:
            self.assertEqual(run_autonomous_hunt(),0)
            discover.assert_not_called()
    def test_program_must_be_allowlisted(self):
        env=dict(self.env); env["HUNTER350_PROGRAM_ALLOWLIST"]="other"
        with patch.dict(os.environ,env,clear=True), patch("hunter350.autonomous.discover_programs") as discover:
            self.assertEqual(run_autonomous_hunt(),0)
            discover.assert_not_called()
    def test_policy_prohibition_blocks_validation(self):
        blocked=dict(self.program,policy="No automated scanning or testing.")
        with patch.dict(os.environ,self.env,clear=True), patch("hunter350.autonomous.discover_programs",return_value=[blocked]), patch("hunter350.validation.run_validation_plan") as run:
            self.assertEqual(run_autonomous_hunt(),0)
            run.assert_not_called()
    def test_approved_allowlisted_plan_runs_validation(self):
        with patch.dict(os.environ,self.env,clear=True), patch("hunter350.autonomous.discover_programs",return_value=[self.program]), patch("hunter350.autonomous.run_validation_plan",return_value=0) as run:
            self.assertEqual(run_autonomous_hunt(),0)
            run.assert_called_once()
    def test_invalid_plan_json_fails_without_network(self):
        env=dict(self.env); env["HUNTER350_VALIDATION_PLAN_JSON"]="{"
        with patch.dict(os.environ,env,clear=True), patch("hunter350.autonomous.discover_programs") as discover:
            with self.assertRaises(RuntimeError): run_autonomous_hunt()
            discover.assert_not_called()

if __name__=="__main__": unittest.main()
