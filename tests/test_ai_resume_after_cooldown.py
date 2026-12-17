"""Regression tests for resuming AI work after provider cooldowns."""

import unittest

from hunter350.autonomous import _ai_work_cycle_complete


class AIWorkCycleRecoveryTests(unittest.TestCase):
    def test_provider_cooldown_keeps_scope_page_pending(self):
        outcome = {
            "status": "ALL_PROVIDERS_COOLDOWN",
            "coverage_complete": False,
            "next_offset": 0,
        }
        self.assertFalse(_ai_work_cycle_complete(outcome))

    def test_all_provider_failures_keep_scope_page_pending(self):
        outcome = {
            "status": "ALL_PROVIDERS_FAILED",
            "coverage_complete": False,
            "next_offset": 0,
        }
        self.assertFalse(_ai_work_cycle_complete(outcome))

    def test_successful_provider_coverage_allows_scope_page_to_advance(self):
        outcome = {"status": "ANALYZED", "coverage_complete": True}
        self.assertTrue(_ai_work_cycle_complete(outcome))

    def test_missing_provider_configuration_is_terminal_but_not_complete_coverage(self):
        outcome = {"status": "SKIPPED_NO_API_KEY", "coverage_complete": False}
        self.assertTrue(_ai_work_cycle_complete(outcome))

    def test_both_primary_and_feedback_ai_phases_must_finish(self):
        primary = {"status": "ANALYZED", "coverage_complete": True}
        feedback = {"status": "ALL_PROVIDERS_COOLDOWN", "coverage_complete": False}
        self.assertFalse(_ai_work_cycle_complete(primary, feedback))


if __name__ == "__main__":
    unittest.main()
