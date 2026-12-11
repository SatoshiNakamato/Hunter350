import tempfile, unittest
from pathlib import Path
from hunter350.research_memory import ResearchMemory, fingerprint_finding, MemoryError

class ResearchMemoryTests(unittest.TestCase):
    def test_persists_program_and_finding_across_instances(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=str(Path(tmp)/"state.json")
            first=ResearchMemory(path)
            first.record_program({"handle":"demo","name":"Demo","url":"https://hackerone.com/demo"},"COMPLETED",2)
            result=first.record_finding({"program":"demo","target":"https://app.test/a","root_cause":"bola","impact_type":"sensitive_data_exposure"})
            first.record_run("OK")
            second=ResearchMemory(path)
            self.assertFalse(second.program_due("demo", 1))
            self.assertEqual(second.state["runs"][-1]["status"],"OK")
            self.assertEqual(result["disposition"],"NEW_FINGERPRINT")
    def test_repeat_root_cause_is_duplicate_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            m=ResearchMemory(str(Path(tmp)/"state.json"))
            f={"program":"demo","target":"https://app.test/a?token=secret","root_cause":"bola","impact_type":"sensitive_data_exposure"}
            self.assertEqual(m.record_finding(f)["disposition"],"NEW_FINGERPRINT")
            again=dict(f,target="https://app.test/a?other=1")
            self.assertEqual(m.record_finding(again)["disposition"],"POSSIBLE_DUPLICATE_REVIEW")
    def test_distinct_root_causes_do_not_collapse(self):
        a={"program":"demo","target":"https://app.test/a","root_cause":"bola","impact_type":"data"}
        b=dict(a,root_cause="auth-bypass")
        self.assertNotEqual(fingerprint_finding(a),fingerprint_finding(b))
    def test_storage_status_reports_writable_state_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "state.json")
            status = ResearchMemory(path).storage_status()
            self.assertTrue(status["parent_exists"])
            self.assertTrue(status["writable"])
            self.assertTrue(status["ready"])
            self.assertFalse(status["requires_data_mount"])

    def test_missing_non_data_parent_can_be_created_for_ci_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "cache" / "research.json")
            status = ResearchMemory(path).storage_status()
            self.assertFalse(status["parent_exists"])
            self.assertTrue(status["ready"])

    def test_transient_failure_uses_backoff_not_normal_cooldown(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "state.json")
            memory = ResearchMemory(path)
            program = {"handle": "retry-me", "name": "Retry Me", "url": "https://hackerone.com/retry-me"}
            first = memory.record_failure(program, "HackerOneError")
            self.assertEqual(first["failure_attempts"], 1)
            self.assertEqual(first["retry_after_minutes"], 5)
            self.assertFalse(memory.program_due("retry-me", 24))
            second = memory.record_failure(program, "TimeoutError")
            self.assertEqual(second["failure_attempts"], 2)
            self.assertEqual(second["retry_after_minutes"], 10)
            memory.state["programs"]["retry-me"]["retry_at"] = "2000-01-01T00:00:00+00:00"
            memory.save()
            self.assertTrue(ResearchMemory(path).program_due("retry-me", 24))

    def test_corrupt_state_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"state.json"; p.write_text("{bad")
            with self.assertRaises(MemoryError): ResearchMemory(str(p))

if __name__=="__main__": unittest.main()
