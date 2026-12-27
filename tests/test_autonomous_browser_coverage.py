"""Tests for non-retryable browser coverage gaps and queue progress."""

import ast
import unittest
from pathlib import Path

from hunter350 import browser
from hunter350.autonomous import (
    _browser_work_cycle_complete,
    _safe_browser_error_detail,
)


class BrowserWorkCycleCoverageTests(unittest.TestCase):

    def test_browser_error_detail_is_actionable_without_target_urls(self):
        detail = _safe_browser_error_detail(
            "net::ERR_CERT_AUTHORITY_INVALID at https://example.test/private?token=secret"
        )
        self.assertIn("net::ERR_CERT_AUTHORITY_INVALID", detail)
        self.assertNotIn("example.test", detail)
        self.assertNotIn("token=secret", detail)

    def test_playwright_route_callbacks_accept_route_and_request_arguments(self):
        source = Path(browser.__file__).read_text(encoding="utf-8")
        module = ast.parse(source)
        handlers = {
            node.name: node
            for node in ast.walk(module)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name in {"route_request", "xss_route"}
        }
        self.assertEqual(set(handlers), {"route_request", "xss_route"})
        for name, handler in handlers.items():
            positional = [arg.arg for arg in handler.args.args]
            self.assertGreaterEqual(len(positional), 2, name)
            self.assertEqual(positional[:2], ["route", "request"], name)
            self.assertEqual(len(handler.args.defaults), 1, name)
            self.assertIsNone(handler.args.defaults[0].value, name)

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
