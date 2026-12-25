"""Persistent research state is bounded before it can grow without limit."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350 import research_memory
from hunter350.research_memory import MAX_RUNS, MemoryError, ResearchMemory


class BoundedResearchMemoryTests(unittest.TestCase):
    def test_save_compacts_large_collections_and_keeps_recent_entries(self):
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
            self.assertEqual(len(memory.state["runs"]), MAX_RUNS)
            self.assertEqual(len(memory.state["application_context"]), 500)
            self.assertEqual(
                len(memory.state["application_context"]["509"]["events"]), 500
            )
            self.assertEqual(len(ResearchMemory(str(path)).state["findings"]), 2000)

    def test_run_history_discards_large_evidence_payloads(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            memory.record_run("COMPLETED", {
                "program": "wickr",
                "counts": {"tested": 4},
                "chain_validation_plans": [{"payload": "x" * 10000}] * 100,
                "evidence": [{"body": "secret-like-large-content"}] * 100,
                "diagnostic": "y" * 1000,
            })
            details = memory.state["runs"][-1]["details"]
            self.assertEqual(details["program"], "wickr")
            self.assertEqual(details["counts"]["tested"], 4)
            self.assertEqual(len(details["diagnostic"]), 240)
            self.assertNotIn("chain_validation_plans", details)
            self.assertNotIn("evidence", details)

    def test_save_compacts_legacy_run_details_already_in_state(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            memory.state["runs"] = [{
                "at": "now",
                "status": "COMPLETED",
                "details": {
                    "program": "wickr",
                    "evidence": [{"body": "x" * 10000}] * 100,
                    "diagnostic": "z" * 1000,
                },
            }]
            memory.save()
            details = memory.state["runs"][0]["details"]
            self.assertEqual(details["program"], "wickr")
            self.assertNotIn("evidence", details)
            self.assertEqual(len(details["diagnostic"]), 240)

    def test_oversized_primary_recovers_from_bounded_backup(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "research.json"
            backup = path.with_suffix(".json.bak")
            backup.write_text(json.dumps({
                "schema_version": 1, "programs": {}, "findings": {},
                "leads": {}, "checkpoints": {}, "checkpoint_events": [],
                "scope_cursors": {}, "work_cursors": {}, "surface_cursors": {},
                "wildcard_cursors": {}, "wildcard_inventory": {},
                "ai_hypotheses": {}, "class_research_stats": {},
                "application_context": {}, "completed_programs": {},
                "program_queue_cursor": "", "runs": [],
            }), encoding="utf-8")
            path.write_bytes(b"x" * (research_memory.MAX_RESEARCH_STATE_BYTES + 1))
            restored = ResearchMemory(str(path))
            self.assertTrue(restored._recovered_from_backup)
            self.assertEqual(restored.state["findings"], {})

    def test_oversized_serialization_never_replaces_last_valid_snapshot(self):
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

    def test_streaming_reader_recovers_oversized_snapshot_and_keeps_newest_records(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "research.json"
            backup = path.with_suffix(".json.bak")
            with path.open("w", encoding="utf-8") as stream:
                stream.write('{"schema_version":1,"programs":{},"findings":{')
                for index in range(3000):
                    if index:
                        stream.write(",")
                    stream.write(json.dumps(str(index)))
                    stream.write(":")
                    stream.write(json.dumps({"summary": "x" * 3000}))
                stream.write('},"runs":[]}')
            original_size = path.stat().st_size
            self.assertGreater(original_size, research_memory.MAX_RESEARCH_STATE_BYTES)

            memory = ResearchMemory(str(path))

            self.assertEqual(len(memory.state["findings"]), 2000)
            self.assertNotIn("0", memory.state["findings"])
            self.assertIn("2999", memory.state["findings"])
            self.assertEqual(path.stat().st_size, original_size)
            self.assertFalse(backup.exists(), "loading must not rotate or overwrite snapshots")

    def test_streaming_reader_uses_oversized_backup_without_touching_either_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "research.json"
            backup = path.with_suffix(".json.bak")
            path.write_text("{broken", encoding="utf-8")
            with backup.open("w", encoding="utf-8") as stream:
                stream.write('{"schema_version":1,"programs":{},"findings":{')
                for index in range(3000):
                    if index:
                        stream.write(",")
                    stream.write(json.dumps(str(index)))
                    stream.write(":")
                    stream.write(json.dumps({"summary": "y" * 3000}))
                stream.write('},"runs":[]}')
            before_primary = path.read_bytes()
            backup_size = backup.stat().st_size

            memory = ResearchMemory(str(path))

            self.assertTrue(memory._recovered_from_backup)
            self.assertEqual(len(memory.state["findings"]), 2000)
            self.assertIn("2999", memory.state["findings"])
            self.assertEqual(path.read_bytes(), before_primary)
            self.assertEqual(backup.stat().st_size, backup_size)


    def test_streaming_reader_rejects_oversized_scalar_without_modifying_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "research.json"
            path.write_text(
                '{"schema_version":1,"programs":{},"findings":{},'
                '"runs":[],"oversized":"' + ("x" * (research_memory.MAX_RECOVERY_SCALAR_CHARS + 1)) + '"}',
                encoding="utf-8",
            )
            original = path.read_bytes()
            with self.assertRaisesRegex(research_memory.MemoryError, "oversized string"):
                ResearchMemory(str(path))
            self.assertEqual(path.read_bytes(), original)

    def test_streaming_reader_rejects_excessive_nesting(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "research.json"
            depth = research_memory.MAX_RECOVERY_JSON_DEPTH + 1
            path.write_text(
                '{"schema_version":1,"programs":{},"findings":{},"runs":[],"extra":'
                + ("[" * depth) + "0" + ("]" * depth) + "}",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(research_memory.MemoryError, "nesting depth"):
                ResearchMemory(str(path))

    def test_streaming_reader_rejects_excessive_event_count(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "research.json"
            values = ",".join("0" for _ in range(research_memory.MAX_RECOVERY_JSON_EVENTS + 10))
            path.write_text(
                '{"schema_version":1,"programs":{},"findings":{},"runs":[],"extra":['
                + values + "]}",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(research_memory.MemoryError, "event budget"):
                ResearchMemory(str(path))



if __name__ == "__main__":
    unittest.main()
