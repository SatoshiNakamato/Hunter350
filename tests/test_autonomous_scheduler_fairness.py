"""Offline regression tests for fair scheduling of resumable programs."""
import unittest
from unittest.mock import Mock, patch

from hunter350.autonomous import _select_due_programs


class AutonomousSchedulerFairnessTests(unittest.TestCase):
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
