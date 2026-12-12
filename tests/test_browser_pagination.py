"""Regression tests for browser research coverage metadata."""
import unittest
from unittest.mock import patch

from hunter350.browser import run_browser_recon


class BrowserPaginationTests(unittest.TestCase):
    def test_empty_eligible_page_inventory_is_complete(self):
        program = {"handle": "sample-program", "policy": "allowed",
                   "research_eligible": True}
        with patch("hunter350.browser.automation_policy_status",
                   return_value="AUTOMATION_ALLOWED"), \
             patch("hunter350.browser.fetch_structured_scopes", return_value=[]):
            result = run_browser_recon(program, {"observations": []})
        self.assertEqual(result["status"], "NO_ELIGIBLE_PAGES")
        self.assertTrue(result["coverage_complete"])
        self.assertEqual(result["candidate_pages"], 0)

    def test_scope_refresh_failure_is_not_reported_as_complete(self):
        program = {"handle": "sample-program", "policy": "allowed",
                   "research_eligible": True}
        with patch("hunter350.browser.automation_policy_status",
                   return_value="AUTOMATION_ALLOWED"), \
             patch("hunter350.browser.fetch_structured_scopes",
                   side_effect=RuntimeError("scope unavailable")):
            result = run_browser_recon(program, {"observations": []})
        self.assertEqual(result["status"], "SCOPE_REFRESH_FAILED")
        self.assertIsNot(result.get("coverage_complete"), True)


if __name__ == "__main__":
    unittest.main()
