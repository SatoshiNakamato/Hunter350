"""Regression tests for deterministic alphabetical HackerOne program selection."""

import unittest

from hunter350.autonomous import _select_due_programs


class FakeMemory:
    def __init__(self, *, rate_limited=None, incomplete=None):
        self.rate_limited = set(rate_limited or ())
        self.incomplete = set(incomplete or ())

    def program_rate_limited(self, handle):
        return handle in self.rate_limited

    def scope_cursor_for(self, handle):
        if handle in self.incomplete:
            return {"scope_digest": "existing-scope", "cycle_complete": False}
        return {"scope_digest": "", "cycle_complete": True}


class AscendingProgramQueueTests(unittest.TestCase):
    def test_programs_are_selected_by_ascending_name_not_history_or_cursor(self):
        programs = [
            {"handle": "zeta", "name": "Zeta"},
            {"handle": "alpha", "name": "Alpha"},
            {"handle": "beta", "name": "Beta"},
        ]
        memory = FakeMemory()
        selected, due, rate_limited = _select_due_programs(memory, programs)
        self.assertEqual([row["handle"] for row in selected], ["alpha", "beta", "zeta"])
        self.assertEqual([row["handle"] for row in due], ["alpha", "beta", "zeta"])
        self.assertEqual(rate_limited, [])

    def test_incomplete_scope_resumes_before_next_alphabetical_program(self):
        programs = [
            {"handle": "charlie", "name": "Charlie"},
            {"handle": "alpha", "name": "Alpha"},
            {"handle": "bravo", "name": "Bravo"},
        ]
        memory = FakeMemory(incomplete={"charlie"})
        selected, due, _ = _select_due_programs(memory, programs)
        self.assertEqual([row["handle"] for row in selected], ["charlie"])
        self.assertEqual([row["handle"] for row in due], ["charlie", "alpha", "bravo"])

    def test_rate_limited_program_is_skipped_without_reordering_remaining(self):
        programs = [
            {"handle": "charlie", "name": "Charlie"},
            {"handle": "alpha", "name": "Alpha"},
            {"handle": "bravo", "name": "Bravo"},
        ]
        memory = FakeMemory(rate_limited={"bravo"})
        selected, due, rate_limited = _select_due_programs(memory, programs)
        self.assertEqual([row["handle"] for row in selected], ["alpha", "charlie"])
        self.assertEqual([row["handle"] for row in due], ["alpha", "charlie"])
        self.assertEqual(rate_limited, ["bravo"])


if __name__ == "__main__":
    unittest.main()
