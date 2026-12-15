"""Persistence tests for wildcard passive-discovery state."""
import json
import tempfile
import unittest
from datetime import UTC
from pathlib import Path

from hunter350.research_memory import MemoryError as ResearchMemoryError
from hunter350.research_memory import ResearchMemory


class WildcardMemoryTests(unittest.TestCase):
    def test_cursor_and_verified_inventory_survive_reload(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "research.json"
            memory = ResearchMemory(str(path))
            memory.set_wildcard_cursor("program-a", "scope-ref", {
                "after": "issuance-42",
                "page_complete": False,
                "status": "PAGE_FETCHED",
                "retry_after_seconds": 0,
            })
            added = memory.merge_wildcard_inventory(
                "program-a", "scope-ref", ["api.example.com", "api.example.com"]
            )
            self.assertEqual(added, 1)

            reloaded = ResearchMemory(str(path))
            cursor = reloaded.wildcard_cursors_for("program-a")["scope-ref"]
            inventory = reloaded.wildcard_inventory_for("program-a")["scope-ref"]
            self.assertEqual(cursor["after"], "issuance-42")
            self.assertFalse(cursor["page_complete"])
            self.assertEqual(inventory, ["api.example.com"])

    def test_inventory_merges_without_dropping_earlier_discoveries(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            memory.merge_wildcard_inventory("program-a", "scope-ref", ["one.example.com"])
            memory.merge_wildcard_inventory("program-a", "scope-ref", ["two.example.com"])
            self.assertEqual(
                memory.wildcard_inventory_for("program-a")["scope-ref"],
                ["one.example.com", "two.example.com"],
            )

    def test_retry_deadline_is_absolute_and_does_not_slide_on_worker_wake(self):
        from datetime import datetime, timedelta
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            deadline = (datetime.now(UTC) + timedelta(minutes=2)).isoformat()
            first = memory.set_wildcard_cursor("program-a", "scope-ref", {
                "after": "issuance-90", "status": "WAITING_RETRY",
                "retry_after_seconds": 119, "retry_after_until": deadline,
            })
            second = memory.set_wildcard_cursor("program-a", "scope-ref", {
                "after": "issuance-90", "status": "WAITING_RETRY",
                "retry_after_seconds": 60, "retry_after_until": first["retry_after_until"],
            })
            self.assertEqual(second["retry_after_until"], first["retry_after_until"])
            reloaded = ResearchMemory(str(Path(directory) / "research.json"))
            self.assertEqual(
                reloaded.wildcard_cursors_for("program-a")["scope-ref"]["retry_after_until"],
                deadline,
            )

    def test_inventory_preserves_existing_queue_order_when_new_hosts_arrive(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            memory.merge_wildcard_inventory("program-a", "scope-ref",
                                            ["z.example.com", "a.example.com"])
            memory.merge_wildcard_inventory("program-a", "scope-ref",
                                            ["b.example.com", "z.example.com"])
            self.assertEqual(memory.wildcard_inventory_for("program-a")["scope-ref"],
                             ["z.example.com", "a.example.com", "b.example.com"])

    def test_previous_valid_snapshot_recovers_corrupt_primary(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "research.json"
            memory = ResearchMemory(str(path))
            memory.set_wildcard_cursor("program-a", "scope-ref", {"after": "saved-page"})
            memory.record_run("second-write")
            backup = path.with_suffix(".json.bak")
            self.assertTrue(backup.exists())

            path.write_text("{corrupt", encoding="utf-8")
            recovered = ResearchMemory(str(path))
            self.assertEqual(recovered.wildcard_cursors_for("program-a")["scope-ref"]["after"], "saved-page")
            self.assertTrue(recovered._recovered_from_backup)

            recovered.record_run("recovered-write")
            self.assertFalse(recovered._recovered_from_backup)
            self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["runs"][-1]["status"], "recovered-write")
            backup_state = json.loads(backup.read_text(encoding="utf-8"))
            self.assertEqual(backup_state["wildcard_cursors"]["program-a"]["scope-ref"]["after"], "saved-page")

    def test_missing_primary_recovers_from_backup_instead_of_starting_empty(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "research.json"
            memory = ResearchMemory(str(path))
            memory.record_run("first")
            memory.record_run("second")
            path.unlink()
            recovered = ResearchMemory(str(path))
            self.assertEqual(recovered.state["runs"][-1]["status"], "first")

    def test_checkpoint_journal_is_bounded_but_latest_resume_checkpoint_survives(self):
        from hunter350.research_memory import MAX_CHECKPOINT_EVENTS

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "research.json"
            memory = ResearchMemory(str(path))
            for index in range(MAX_CHECKPOINT_EVENTS + 7):
                memory.record_checkpoint("program-a", f"PHASE_{index}")
            self.assertEqual(len(memory.state["checkpoint_events"]), MAX_CHECKPOINT_EVENTS)
            self.assertEqual(memory.checkpoint_for("program-a")["phase"], f"PHASE_{MAX_CHECKPOINT_EVENTS + 6}")
            reloaded = ResearchMemory(str(path))
            self.assertEqual(reloaded.checkpoint_for("program-a")["phase"], f"PHASE_{MAX_CHECKPOINT_EVENTS + 6}")

    def test_invalid_legacy_wildcard_state_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "research.json"
            path.write_text(json.dumps({
                "schema_version": 1, "programs": {}, "findings": {},
                "runs": [], "wildcard_cursors": [],
            }), encoding="utf-8")
            with self.assertRaises(ResearchMemoryError):
                ResearchMemory(str(path))


if __name__ == "__main__":
    unittest.main()
