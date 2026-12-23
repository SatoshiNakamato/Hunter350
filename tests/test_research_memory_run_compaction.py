"""Run history is compact diagnostic metadata, not a second evidence ledger."""
import tempfile
import unittest
from pathlib import Path

from hunter350.research_memory import MAX_RUNS, ResearchMemory


class ResearchMemoryRunCompactionTests(unittest.TestCase):
    def test_run_history_drops_large_plans_and_bounds_nested_values(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            details = {
                "program": "wickr",
                "counts": {"tested": 4, "findings_count": 1},
                "chain_validation_plans": [{"plan": "x" * 10000}] * 500,
                "approved_fixture_validation": {"proofs": ["x"] * 1000},
                "task_hypotheses": [{"hypothesis": "x" * 1000}] * 100,
                "diagnostic": "y" * 1000,
            }
            memory.record_run("COMPLETED", details)
            saved = memory.state["runs"][-1]["details"]
            self.assertEqual(saved["program"], "wickr")
            self.assertEqual(saved["counts"]["tested"], 4)
            self.assertEqual(len(saved["diagnostic"]), 240)
            self.assertNotIn("chain_validation_plans", saved)
            self.assertNotIn("approved_fixture_validation", saved)
            self.assertNotIn("task_hypotheses", saved)

    def test_run_history_retention_is_bounded(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            for index in range(MAX_RUNS + 10):
                memory.record_run("CYCLE", {"cycle": index})
            self.assertEqual(len(memory.state["runs"]), MAX_RUNS)
            self.assertEqual(memory.state["runs"][-1]["details"]["cycle"], MAX_RUNS + 9)


if __name__ == "__main__":
    unittest.main()
