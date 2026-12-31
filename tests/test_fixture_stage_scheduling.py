"""Fixture proof work uses bounded shared scheduling rather than heavy-stage gating."""
from __future__ import annotations

import unittest
from unittest.mock import Mock, patch

from hunter350 import autonomous


class FixtureStageSchedulingTests(unittest.TestCase):
    def test_fixture_validation_is_not_starved_by_browser_nuclei_memory_guard(self):
        memory = Mock()
        memory.work_cursor_for.return_value = {"next_offset": 0, "inventory_digest": ""}
        expected = {
            "status": "COMPLETED", "checks_run": 1, "results": [],
            "coverage_complete": True, "cycle_complete": True,
            "candidate_classes": 1, "next_offset": 0, "inventory_digest": "",
        }
        with (
            patch("hunter350.autonomous.heavy_stage_deferred",
                  side_effect=AssertionError("fixture requests are not heavy stages")),
            patch("hunter350.autonomous.run_approved_fixture_validators",
                  return_value=expected) as run_fixture,
        ):
            result = autonomous._run_resumable_fixture_validators(
                memory, {"handle": "synthetic-program"}, [], limit=1,
            )

        self.assertIs(result, expected)
        run_fixture.assert_called_once_with(
            {"handle": "synthetic-program"}, [], limit=1,
            start_offset=0, cursor_digest="",
        )
        memory.set_work_cursor.assert_not_called()

    def test_fixture_runner_is_registered_as_a_shared_memory_stage(self):
        runner = autonomous.run_approved_fixture_validators
        self.assertEqual(runner.__name__, "run_approved_fixture_validators")
        self.assertTrue(callable(getattr(runner, "__wrapped__", None)))
        self.assertEqual(
            runner.__wrapped__.__name__, "run_approved_fixture_validators",
        )


if __name__ == "__main__":
    unittest.main()
