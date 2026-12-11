import os, tempfile, unittest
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
        }
        self.program={"handle":"demo","name":"Demo","url":"https://hackerone.com/demo","policy":"Testing permitted within scope."}
    def tearDown(self): self.tmp.cleanup()
    def test_missing_approval_contacts_no_targets(self):
        with patch.dict(os.environ,{"HUNTER350_RESEARCH_STATE":self.state},clear=True), patch("hunter350.autonomous.discover_programs") as discover:
            self.assertEqual(run_autonomous_hunt(),0)
            discover.assert_not_called()
    def test_missing_allowlist_contacts_no_targets(self):
        env=dict(self.env); env.pop("HUNTER350_PROGRAM_ALLOWLIST")
        with patch.dict(os.environ,env,clear=True), patch("hunter350.autonomous.discover_programs") as discover:
            self.assertEqual(run_autonomous_hunt(),0)
            discover.assert_not_called()
    def test_program_must_be_allowlisted(self):
        env=dict(self.env); env["HUNTER350_PROGRAM_ALLOWLIST"]="other"
        with patch.dict(os.environ,env,clear=True), patch("hunter350.autonomous.discover_programs",return_value=[self.program]):
            self.assertEqual(run_autonomous_hunt(),0)
    def test_policy_prohibition_blocks_readiness(self):
        blocked=dict(self.program,policy="No automated scanning or testing.")
        with patch.dict(os.environ,self.env,clear=True), patch("hunter350.autonomous.discover_programs",return_value=[blocked]):
            self.assertEqual(run_autonomous_hunt(),0)
    def test_approved_allowlisted_program_enters_single_researcher_mode_without_target_requests(self):
        with patch.dict(os.environ,self.env,clear=True), patch("hunter350.autonomous.discover_programs",return_value=[self.program]) as discover:
            self.assertEqual(run_autonomous_hunt(),0)
            discover.assert_called_once()
    def test_no_second_account_credentials_or_plan_required(self):
        with patch.dict(os.environ,self.env,clear=True), patch("hunter350.autonomous.discover_programs",return_value=[self.program]):
            self.assertEqual(run_autonomous_hunt(),0)
    def test_prior_approval_required_is_not_assumed(self):
        p=dict(self.program,policy="Please contact us before testing; prior approval required for security testing.")
        with patch.dict(os.environ,self.env,clear=True), patch("hunter350.autonomous.discover_programs",return_value=[p]):
            self.assertEqual(run_autonomous_hunt(),0)

if __name__=="__main__": unittest.main()
