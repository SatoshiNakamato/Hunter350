"""Regression tests for continuous scheduling and deferred AI work."""
import tempfile
import unittest
from pathlib import Path

from hunter350.research_memory import ResearchMemory


class ContinuousResearchTests(unittest.TestCase):
    def test_recently_processed_program_remains_due(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            program = {"handle": "sample-program", "name": "Sample"}
            memory.record_program(program, "SCAN_COMPLETED", 1)
            self.assertTrue(memory.program_due("sample-program", 24))
            self.assertTrue(memory.program_due("sample-program", 168))

    def test_deferred_ai_task_survives_restart_and_clears_on_success(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path)
            memory.record_ai_pending("sample-program", "PRIMARY_ANALYSIS_PENDING",
                                     {"status": "ALL_PROVIDERS_COOLDOWN"})
            restarted = ResearchMemory(path)
            tasks = restarted.pending_ai_tasks()
            self.assertEqual(len(tasks), 1)
            self.assertEqual(tasks[0]["program"], "sample-program")
            self.assertEqual(tasks[0]["phase"], "PRIMARY_ANALYSIS_PENDING")
            restarted.complete_ai_pending("sample-program")
            self.assertEqual(ResearchMemory(path).pending_ai_tasks(), [])

    def test_primary_and_feedback_pending_phases_are_independent(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path)
            memory.record_ai_pending("sample-program", "PRIMARY_ANALYSIS_PENDING",
                                     {"status": "ALL_PROVIDERS_COOLDOWN"})
            memory.record_ai_pending("sample-program", "FEEDBACK_ANALYSIS_PENDING",
                                     {"status": "ALL_PROVIDERS_FAILED"})
            memory.complete_ai_pending("sample-program", "FEEDBACK_ANALYSIS_PENDING")
            restarted = ResearchMemory(path)
            tasks = restarted.pending_ai_tasks()
            self.assertEqual(len(tasks), 1)
            self.assertEqual(tasks[0]["program"], "sample-program")
            self.assertEqual(tasks[0]["phase"], "PRIMARY_ANALYSIS_PENDING")
            restarted.complete_ai_pending("sample-program", "PRIMARY_ANALYSIS_PENDING")
            self.assertEqual(ResearchMemory(path).pending_ai_tasks(), [])

    def test_legacy_pending_task_remains_readable_and_clearable(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "research.json"
            memory = ResearchMemory(str(path))
            memory.state["ai_pending"] = {
                "legacy-program": {"phase": "PRIMARY_ANALYSIS_PENDING", "attempts": 2}
            }
            memory.save()
            restarted = ResearchMemory(str(path))
            self.assertEqual(restarted.pending_ai_tasks()[0]["program"], "legacy-program")
            restarted.complete_ai_pending("legacy-program", "PRIMARY_ANALYSIS_PENDING")
            self.assertEqual(ResearchMemory(str(path)).pending_ai_tasks(), [])


if __name__ == "__main__":
    unittest.main()
