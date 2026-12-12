import unittest

from hunter350.chain_planner import build_chain_validation_queue


class ChainFrontierResumeTests(unittest.TestCase):
    def test_chain_hypothesis_frontier_resumes_without_restarting_or_losing_paths(self):
        tasks = [
            {"id": "a", "program": "p", "endpoint": "https://app.example/a",
             "scope_reference": "scope-a", "class": "authorization", "severity": "low"},
            {"id": "b", "program": "p", "endpoint": "https://app.example/b",
             "scope_reference": "scope-a", "class": "idor", "severity": "medium"},
            {"id": "c", "program": "p", "endpoint": "https://app.example/c",
             "scope_reference": "scope-a", "class": "privilege_escalation", "severity": "high"},
        ]
        first = build_chain_validation_queue(tasks, max_plans=1)
        self.assertEqual(len(first["plans"]), 1)
        self.assertFalse(first["hypothesis_cycle_complete"])
        second = build_chain_validation_queue(
            tasks, max_plans=1,
            start_offset=first["next_hypothesis_offset"],
            cursor_digest=first["candidate_digest"],
            cursor_state=first["next_cursor_state"],
        )
        self.assertEqual(first["candidate_digest"], second["candidate_digest"])
        self.assertNotEqual(
            first["plans"][0]["component_task_ids"],
            second["plans"][0]["component_task_ids"],
        )

    def test_changed_inventory_resets_frontier_safely(self):
        tasks = [
            {"id": "a", "program": "p", "endpoint": "https://app.example/a",
             "scope_reference": "scope-a", "class": "authorization"},
            {"id": "b", "program": "p", "endpoint": "https://app.example/b",
             "scope_reference": "scope-a", "class": "idor"},
        ]
        first = build_chain_validation_queue(tasks, max_plans=1)
        changed = tasks + [
            {"id": "c", "program": "p", "endpoint": "https://app.example/c",
             "scope_reference": "scope-a", "class": "privilege_escalation"}
        ]
        resumed = build_chain_validation_queue(
            changed, max_plans=1,
            start_offset=first["next_hypothesis_offset"],
            cursor_digest=first["candidate_digest"],
            cursor_state=first["next_cursor_state"],
        )
        self.assertNotEqual(first["candidate_digest"], resumed["candidate_digest"])
        self.assertEqual(resumed["hypothesis_offset"], 0)


if __name__ == "__main__":
    unittest.main()
