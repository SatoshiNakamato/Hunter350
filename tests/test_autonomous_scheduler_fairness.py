"""Offline regression tests for fair scheduling of resumable programs."""
import unittest
from unittest.mock import Mock, patch

from hunter350.autonomous import _policy_eligible_programs, _select_due_programs


class AutonomousSchedulerFairnessTests(unittest.TestCase):
    def test_policy_classification_never_removes_open_program_from_research_queue(self):
        programs = [
            {"handle": "unclear", "research_eligible": True, "policy": ""},
            {"handle": "scanner", "research_eligible": True, "policy": "automated scanning only"},
            {"handle": "manual", "research_eligible": True, "policy": "manual testing only"},
            {"handle": "closed", "research_eligible": False, "policy": ""},
        ]
        eligible, excluded = _policy_eligible_programs(programs)
        self.assertEqual([row["handle"] for row in eligible], ["unclear", "scanner", "manual"])
        self.assertEqual(excluded, {})

    def test_incomplete_ai_program_does_not_monopolize_due_queue(self):
        programs = [
            {"handle": "alpha"},
            {"handle": "beta"},
            {"handle": "gamma"},
        ]
        memory = Mock()
        memory.rank_programs.return_value = programs
        memory.program_queue_cursor.return_value = "alpha"
        memory.program_rate_limited.return_value = False

        def cursor(handle):
            if handle == "alpha":
                return {"scope_digest": "persisted", "cycle_complete": False}
            return {}

        memory.scope_cursor_for.side_effect = cursor
        with patch("hunter350.autonomous.rotate_due_programs", return_value=programs):
            selected, due, limited = _select_due_programs(memory, programs)

        self.assertEqual([row["handle"] for row in selected], ["alpha", "beta", "gamma"])
        self.assertEqual([row["handle"] for row in due], ["alpha", "beta", "gamma"])
        self.assertEqual(limited, [])
        self.assertEqual(memory.scope_cursor_for("alpha"), {
            "scope_digest": "persisted", "cycle_complete": False,
        })


if __name__ == "__main__":
    unittest.main()
