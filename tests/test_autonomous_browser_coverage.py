"""Tests for non-retryable browser coverage gaps and queue progress."""

import unittest

from hunter350.autonomous import _browser_work_cycle_complete


class BrowserWorkCycleCoverageTests(unittest.TestCase):
    def test_policy_block_advances_work_cycle_without_claiming_coverage(self):
        result = {"status": "BLOCKED_POLICY", "coverage_complete": False}
        self.assertTrue(_browser_work_cycle_complete(result, {}, False))
        self.assertFalse(result["coverage_complete"])

    def test_stale_scope_recheck_advances_work_cycle_but_remains_incomplete(self):
        result = {"status": "SCOPE_RECHECK_INCOMPLETE", "coverage_complete": False}
        self.assertTrue(_browser_work_cycle_complete(result, {}, False))
        self.assertFalse(result["coverage_complete"])

    def test_adaptive_policy_block_does_not_pin_queue_after_primary_phase_completes(self):
        primary = {"status": "COMPLETED", "coverage_complete": True}
        adaptive = {"status": "BLOCKED_POLICY", "coverage_complete": False}
        self.assertTrue(_browser_work_cycle_complete(primary, adaptive, True))

    def test_adaptive_transient_failure_keeps_queue_retryable(self):
        primary = {"status": "BLOCKED_POLICY", "coverage_complete": False}
        adaptive = {"status": "SCOPE_REFRESH_FAILED", "coverage_complete": False}
        self.assertFalse(_browser_work_cycle_complete(primary, adaptive, True))

    def test_transient_scope_refresh_failure_remains_retryable(self):
        result = {"status": "SCOPE_REFRESH_FAILED", "coverage_complete": False}
        self.assertFalse(_browser_work_cycle_complete(result, {}, True))

    def test_rate_limited_policy_block_remains_retryable(self):
        result = {
            "status": "BLOCKED_POLICY", "coverage_complete": False,
            "rate_limited": True,
        }
        self.assertFalse(_browser_work_cycle_complete(result, {}, False))

    def test_truncated_browser_inventory_does_not_complete_work_cycle(self):
        result = {
            "status": "COMPLETED", "coverage_complete": True,
            "page_inventory_truncated": True,
        }
        self.assertFalse(_browser_work_cycle_complete(result, {}, False))

    def test_empty_page_inventory_can_complete(self):
        result = {
            "status": "NO_ELIGIBLE_PAGES", "coverage_complete": True,
            "page_inventory_truncated": False,
            "browser_endpoint_inventory_truncated": False,
        }
        self.assertTrue(_browser_work_cycle_complete(result, {}, False))


if __name__ == "__main__":
    unittest.main()
