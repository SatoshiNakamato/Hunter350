"""Regression tests for bounded adaptive feedback task selection."""
import unittest

from hunter350.adaptive_research import select_feedback_tasks


class AdaptiveFeedbackLimitTests(unittest.TestCase):
    def test_limit_is_enforced(self):
        tasks = [
            {
                "endpoint": f"https://example.com/{index}",
                "scope_reference": "scope-1",
                "class": "xss",
            }
            for index in range(5)
        ]
        known = {f"https://example.com/{index}" for index in range(5)}

        selected = select_feedback_tasks(tasks, known_endpoints=known, limit=2)

        self.assertEqual(len(selected), 2)
        self.assertEqual(selected[0]["endpoint"], "https://example.com/0")
        self.assertEqual(selected[1]["endpoint"], "https://example.com/1")

    def test_invalid_limit_uses_default(self):
        tasks = [
            {
                "endpoint": "https://example.com/a",
                "scope_reference": "scope-1",
                "class": "xss",
            }
        ]

        selected = select_feedback_tasks(
            tasks,
            known_endpoints={"https://example.com/a"},
            limit="not-a-number",
        )

        self.assertEqual(len(selected), 1)

    def test_deduplication_still_applies(self):
        task = {
            "endpoint": "https://example.com/a",
            "scope_reference": "scope-1",
            "class": "xss",
        }

        selected = select_feedback_tasks(
            [task, dict(task)],
            known_endpoints={"https://example.com/a"},
            limit=10,
        )

        self.assertEqual(len(selected), 1)


if __name__ == "__main__":
    unittest.main()
