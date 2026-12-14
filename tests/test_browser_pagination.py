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

    def test_browser_child_environment_excludes_worker_secrets(self):
        import os
        import tempfile

        from hunter350.browser import _browser_process_env

        with patch.dict(os.environ, {
            "PATH": "/usr/bin", "LANG": "C.UTF-8",
            "HACKERONE_API_TOKEN": "private-hackerone-token",
            "HUNTER350_ACCOUNT_VAULT_KEY": "private-vault-key",
            "LEBREL_API_KEY": "private-ai-key",
            "SMTP_APP_PASSWORD": "private-smtp-password",
            "HOME": "/root",
        }, clear=True):
            child = _browser_process_env()
        self.assertEqual(child["PATH"], "/usr/bin")
        self.assertEqual(child["HOME"], tempfile.gettempdir())
        self.assertNotIn("HACKERONE_API_TOKEN", child)
        self.assertNotIn("HUNTER350_ACCOUNT_VAULT_KEY", child)
        self.assertNotIn("LEBREL_API_KEY", child)
        self.assertNotIn("SMTP_APP_PASSWORD", child)

    def test_scanner_only_policy_never_launches_browser_or_fetches_scope(self):
        program = {"handle": "sample-program", "policy": "scanner only",
                   "research_eligible": True}
        with patch("hunter350.browser.automation_policy_status",
                   return_value="AUTOMATED_SCANNING_ALLOWED"), \
             patch("hunter350.browser.fetch_structured_scopes") as fetch:
            result = run_browser_recon(program, {"observations": []})
        self.assertEqual(result["status"], "BLOCKED_POLICY")
        self.assertEqual(result["pages_rendered"], 0)
        fetch.assert_not_called()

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
