"""Persistent research state is compacted before every durable snapshot."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350 import research_memory
from hunter350.research_memory import MemoryError, ResearchMemory


class BoundedResearchMemoryTests(unittest.TestCase):
    def test_state_collections_are_bounded_and_keep_recent_entries(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "research.json"
            memory = ResearchMemory(str(path))
            memory.state["findings"] = {
                str(index): {"impact": index} for index in range(2100)
            }
            memory.state["runs"] = [{"at": str(index)} for index in range(100)]
            memory.state["application_context"] = {
                str(index): {"events": list(range(600))}
                for index in range(510)
            }
            memory.save()

            self.assertEqual(len(memory.state["findings"]), 2000)
            self.assertNotIn("0", memory.state["findings"])
            self.assertIn("2099", memory.state["findings"])
            self.assertEqual(len(memory.state["runs"]), 50)
            self.assertEqual(len(memory.state["application_context"]), 500)
            self.assertEqual(
                len(memory.state["application_context"]["509"]["events"]), 500
            )
            reloaded = ResearchMemory(str(path))
            self.assertEqual(len(reloaded.state["findings"]), 2000)

    def test_unicode_corrupt_primary_recovers_from_valid_backup(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "research.json"
            backup = path.with_suffix(".json.bak")
            path.write_bytes(b"\xff\xfe")
            backup.write_text(json.dumps({
                "schema_version": 1, "programs": {}, "findings": {},
                "leads": {}, "checkpoints": {}, "checkpoint_events": [],
                "scope_cursors": {}, "work_cursors": {}, "surface_cursors": {},
                "wildcard_cursors": {}, "wildcard_inventory": {},
                "ai_hypotheses": {}, "class_research_stats": {},
                "application_context": {}, "completed_programs": {},
                "program_queue_cursor": "", "runs": [],
            }), encoding="utf-8")
            memory = ResearchMemory(str(path))
            self.assertTrue(memory._recovered_from_backup)
            self.assertEqual(memory.state["findings"], {})

    def test_oversized_snapshot_never_replaces_last_valid_state(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "research.json"
            memory = ResearchMemory(str(path))
            memory.save()
            original = path.read_bytes()
            memory.state["oversized"] = "x" * 2048
            with patch.object(research_memory, "MAX_RESEARCH_STATE_BYTES", 1024):
                with self.assertRaises(MemoryError):
                    memory.save()
            self.assertEqual(path.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
