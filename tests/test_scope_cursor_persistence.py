"""Regression tests for durable pagination through manually supplied scope assets."""
import unittest

from hunter350.autonomous import _persist_scope_cursor


class _Memory:
    def __init__(self):
        self.calls = []

    def set_scope_cursor(self, handle, digest, next_offset, total_assets, *, cycle_complete=False):
        row = (handle, digest, next_offset, total_assets, cycle_complete)
        self.calls.append(row)
        return {"scope_digest": digest, "next_offset": next_offset,
                "total_assets": total_assets, "cycle_complete": cycle_complete}


class ScopeCursorPersistenceTests(unittest.TestCase):
    def test_scope_page_frontier_is_persisted_for_the_next_worker_cycle(self):
        memory = _Memory()
        coverage = {
            "scope_digest": "fresh-scope-digest",
            "next_offset": 1,
            "total_eligible_targets": 4,
            "cycle_complete": False,
        }
        result = _persist_scope_cursor(memory, "wickr", coverage)
        self.assertEqual(memory.calls, [
            ("wickr", "fresh-scope-digest", 1, 4, False),
        ])
        self.assertEqual(result["next_offset"], 1)

    def test_completed_scope_cycle_wraps_through_memory_cursor_api(self):
        memory = _Memory()
        _persist_scope_cursor(memory, "wickr", {
            "scope_digest": "fresh-scope-digest",
            "next_offset": 0,
            "total_eligible_targets": 4,
            "cycle_complete": True,
        })
        self.assertEqual(memory.calls[0][-1], True)

    def test_missing_scope_digest_does_not_overwrite_existing_cursor(self):
        memory = _Memory()
        self.assertIsNone(_persist_scope_cursor(memory, "wickr", {
            "next_offset": 1, "total_eligible_targets": 4,
        }))
        self.assertEqual(memory.calls, [])


if __name__ == "__main__":
    unittest.main()
