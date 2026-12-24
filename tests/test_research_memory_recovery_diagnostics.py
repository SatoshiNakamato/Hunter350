"""Recovery diagnostics preserve both snapshots and identify failure causes."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350 import research_memory
from hunter350.research_memory import MemoryError, ResearchMemory


class ResearchMemoryRecoveryDiagnosticsTests(unittest.TestCase):
    def test_both_bad_snapshots_report_reasons_and_preserve_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "research.json"
            backup = path.with_suffix(".json.bak")
            path.write_text("{invalid", encoding="utf-8")
            backup.write_bytes(b"x" * (research_memory.MAX_RESEARCH_STATE_BYTES + 1))
            before = (path.read_bytes(), backup.read_bytes())
            with self.assertRaises(MemoryError) as caught:
                ResearchMemory(str(path))
            message = str(caught.exception)
            self.assertIn("reason=JSONDecodeError", message)
            self.assertIn("reason=JSONDecodeError", message)
            self.assertEqual((path.read_bytes(), backup.read_bytes()), before)

    def test_primary_memory_error_releases_traceback_before_backup_retry(self):
        import builtins

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "research.json"
            backup = path.with_suffix(".json.bak")
            backup.write_text(json.dumps({
                "schema_version": 1, "programs": {}, "findings": {}, "runs": [],
            }), encoding="utf-8")

            def load_snapshot(candidate):
                if candidate == path:
                    raise builtins.MemoryError("simulated allocation pressure")
                self.assertTrue(collect.called, "backup read must follow traceback cleanup")
                return json.loads(backup.read_text(encoding="utf-8"))

            with patch.object(research_memory.gc, "collect") as collect:
                with patch.object(research_memory, "_read_bounded_state", side_effect=load_snapshot):
                    memory = ResearchMemory(str(path))

            self.assertTrue(memory._recovered_from_backup)
            self.assertEqual(memory.state["findings"], {})

    def test_invalid_schema_primary_uses_valid_backup(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "research.json"
            backup = path.with_suffix(".json.bak")
            path.write_text(json.dumps({"schema_version": 999}), encoding="utf-8")
            backup.write_text(json.dumps({
                "schema_version": 1, "programs": {}, "findings": {}, "runs": [],
            }), encoding="utf-8")
            memory = ResearchMemory(str(path))
            self.assertTrue(memory._recovered_from_backup)
            self.assertEqual(memory.state["findings"], {})
            self.assertEqual(json.loads(path.read_text())["schema_version"], 999)

    def test_valid_primary_loads_even_when_backup_is_corrupt(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "research.json"
            path.write_text(json.dumps({
                "schema_version": 1, "programs": {}, "findings": {}, "runs": [],
            }), encoding="utf-8")
            path.with_suffix(".json.bak").write_text("{broken", encoding="utf-8")
            memory = ResearchMemory(str(path))
            self.assertFalse(memory._recovered_from_backup)


if __name__ == "__main__":
    unittest.main()