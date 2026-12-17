"""Regression tests for browser research coverage metadata."""
import tempfile
import unittest
from unittest.mock import patch

from hunter350.browser import run_browser_recon


class BrowserPaginationTests(unittest.TestCase):
    def test_empty_eligible_page_inventory_is_complete(self):
        program = {"handle": "sample-program", "policy": "automated testing is permitted",
                   "research_eligible": True}
        with patch("hunter350.browser.fetch_structured_scopes", return_value=[]):
            result = run_browser_recon(program, {"observations": []})
        self.assertEqual(result["status"], "NO_ELIGIBLE_PAGES")
        self.assertTrue(result["coverage_complete"])
        self.assertEqual(result["candidate_pages"], 0)

    def test_manual_only_asset_blocks_browser_before_dns_resolution(self):
        program = {"handle": "sample-program", "policy": "automated security testing is permitted",
                   "research_eligible": True}
        observation = {"url": "https://example.com/", "scope_reference": "scope-a"}
        restricted_asset = type("Asset", (), {
            "eligible_for_submission": True, "scope_reference": "scope-a",
            "instruction": "manual testing only",
        })()
        with patch("hunter350.browser.fetch_structured_scopes", return_value=[{"asset": "x"}]), \
             patch("hunter350.browser.scope_asset_from_api", return_value=restricted_asset), \
             patch("hunter350.browser.url_is_in_scope", return_value=True), \
             patch("hunter350.browser.ScopeAuthorizationGuard", return_value=lambda: False), \
             patch("hunter350.browser.socket.getaddrinfo") as resolve:
            result = run_browser_recon(program, {"observations": [observation]})
        self.assertEqual(result["status"], "BLOCKED_POLICY")
        self.assertEqual(result["policy_status"], "ASSET_AUTOMATION_RESTRICTED")
        self.assertEqual(result["pages_rendered"], 0)
        resolve.assert_not_called()

    def test_scanner_only_program_policy_reaches_current_scope_refresh(self):
        program = {"handle": "sample-program", "policy": "automated scanning is permitted",
                   "research_eligible": True}
        with patch("hunter350.browser.fetch_structured_scopes", return_value=[]) as fetch:
            result = run_browser_recon(program, {"observations": []})
        self.assertEqual(result["status"], "NO_ELIGIBLE_PAGES")
        self.assertEqual(result["pages_rendered"], 0)
        fetch.assert_called_once_with("sample-program")

    def test_unclear_program_policy_does_not_block_passive_browser_recon(self):
        program = {"handle": "sample-program", "policy": "",
                   "research_eligible": True}
        observation = {"url": "https://example.com/", "scope_reference": "scope-a"}
        asset = type("Asset", (), {
            "eligible_for_submission": True, "scope_reference": "scope-a",
            "instruction": "",
        })()
        with patch("hunter350.browser.fetch_structured_scopes", return_value=[{"asset": "x"}]), \
             patch("hunter350.browser.scope_asset_from_api", return_value=asset), \
             patch("hunter350.browser.url_is_in_scope", return_value=True), \
             patch("hunter350.browser.ScopeAuthorizationGuard", return_value=lambda: True), \
             patch("hunter350.browser.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]), \
             patch("hunter350.browser._render_page", return_value={"status": 200, "links": [], "forms": []}):
            result = run_browser_recon(program, {"observations": [observation]})
        self.assertNotEqual(result["status"], "BLOCKED_POLICY")

    def test_observed_page_without_current_scope_match_is_incomplete_not_policy_blocked(self):
        program = {"handle": "sample-program", "policy": "automated testing is permitted",
                   "research_eligible": True}
        observation = {"url": "https://example.com/out-of-scope",
                       "scope_reference": "old-scope"}
        current_asset = type("Asset", (), {
            "eligible_for_submission": True, "scope_reference": "new-scope",
            "instruction": "",
        })()
        with patch("hunter350.browser.fetch_structured_scopes", return_value=[{"asset": "x"}]), \
             patch("hunter350.browser.scope_asset_from_api", return_value=current_asset):
            result = run_browser_recon(program, {"observations": [observation]})
        self.assertEqual(result["status"], "SCOPE_RECHECK_INCOMPLETE")
        self.assertFalse(result["coverage_complete"])
        self.assertEqual(result["candidate_pages"], 1)

    def test_browser_child_environment_excludes_worker_secrets(self):
        import os
        from pathlib import Path

        from hunter350.browser import _browser_process_env

        with tempfile.TemporaryDirectory() as home:
            with (
                patch.dict(os.environ, {
                    "PATH": "/usr/bin", "LANG": "C.UTF-8",
                    "HACKERONE_API_TOKEN": "private-hackerone-token",
                    "HUNTER350_ACCOUNT_VAULT_KEY": "private-vault-key",
                    "LEBREL_API_KEY": "private-ai-key",
                    "SMTP_APP_PASSWORD": "private-smtp-password",
                    "HOME": home,
                }, clear=True),
                patch("tempfile.tempdir", home),
                patch("hunter350.browser._BROWSER_TEMP_DIR", None),
            ):
                child = _browser_process_env()
                self.assertEqual(child["PATH"], "/usr/bin")
                self.assertEqual(Path(child["HOME"]).parent, Path(home))
                self.assertEqual(os.stat(child["HOME"]).st_mode & 0o777, 0o700)
                self.assertEqual(child["TMPDIR"], child["HOME"])
                self.assertTrue(child["XDG_CACHE_HOME"].startswith(child["HOME"] + "/"))
                self.assertNotIn("HACKERONE_API_TOKEN", child)
                self.assertNotIn("HUNTER350_ACCOUNT_VAULT_KEY", child)
                self.assertNotIn("LEBREL_API_KEY", child)
                self.assertNotIn("SMTP_APP_PASSWORD", child)

    def test_scanner_only_policy_reaches_scope_refresh_for_read_only_browser_recon(self):
        program = {"handle": "sample-program", "policy": "automated scanning only",
                   "research_eligible": True}
        with patch("hunter350.browser.fetch_structured_scopes", return_value=[]) as fetch:
            result = run_browser_recon(program, {"observations": []})
        self.assertEqual(result["status"], "NO_ELIGIBLE_PAGES")
        self.assertEqual(result["pages_rendered"], 0)
        fetch.assert_called_once_with("sample-program")

    def test_scope_refresh_failure_is_not_reported_as_complete(self):
        program = {"handle": "sample-program", "policy": "automated testing is permitted",
                   "research_eligible": True}
        with patch("hunter350.browser.fetch_structured_scopes",
                   side_effect=RuntimeError("scope unavailable")):
            result = run_browser_recon(program, {"observations": []})
        self.assertEqual(result["status"], "SCOPE_REFRESH_FAILED")
        self.assertIsNot(result.get("coverage_complete"), True)


if __name__ == "__main__":
    unittest.main()
