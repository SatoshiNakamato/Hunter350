"""Regression tests for browser research coverage metadata."""
import tempfile
import unittest
from types import ModuleType
from unittest.mock import patch

from hunter350.browser import _run_browser_recon_locked, run_browser_recon
from hunter350.scope import ScopedAsset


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

        with (
            tempfile.TemporaryDirectory() as home, patch.dict(os.environ, {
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

    def test_rate_limit_state_is_initialized_for_normal_browser_responses(self):
        import inspect

        source = inspect.getsource(_run_browser_recon_locked)
        self.assertLess(source.index("rate_limited = False"),
                        source.index("observations = scan_result.get"))
        self.assertLess(source.index("retry_after_seconds = None"),
                        source.index("observations = scan_result.get"))
        self.assertLess(source.index("rate_limited = False"),
                        source.index('"rate_limited": rate_limited'))

    def test_xss_candidate_selection_boundaries(self):
        from hunter350.browser import _xss_candidates

        def row(path, param, methods):
            return {"url": f"https://example.com{path}",
                    "query_parameter_names": [param], "declared_methods": methods}

        selected = {r["url"] for r in _xss_candidates([
            row("/search?q=1", "q", ["GET"]),
            row("/search?s=1", "s", ["GET"]),
            row("/find?input=1", "input", ["GET"]),
            row("/profile?name=1", "name", ["GET"]),
            row("/login?email=1", "email", ["GET"]),
            row("/search?token=1", "token", ["GET"]),
            row("/go?next=1", "next", ["GET"]),
            row("/search?q=1", "q", ["POST"]),
            row("/reset?q=1", "q", ["GET"]),
            {"url": "http://example.com/search?q=1",
             "query_parameter_names": ["q"], "declared_methods": ["GET"]},
        ])}
        # Allowlisted free-text params on GET https endpoints are selected.
        for url in ("https://example.com/search?q=1", "https://example.com/search?s=1",
                    "https://example.com/find?input=1", "https://example.com/profile?name=1",
                    "https://example.com/login?email=1"):
            self.assertIn(url, selected)
        # Credential/redirect-style names, POST-only, http, and stateful
        # paths are never selected.
        for url in ("https://example.com/search?token=1", "https://example.com/go?next=1",
                    "https://example.com/reset?q=1", "http://example.com/search?q=1"):
            self.assertNotIn(url, selected)
        # The POST-only /search?q=1 row shares its URL with the GET row; the
        # URL set alone cannot distinguish them, so assert on row identity.
        post_rows = _xss_candidates([row("/only-post?q=1", "q", ["POST"])])
        self.assertEqual(post_rows, [])

    def test_xss_canary_sandbox_is_page_scoped_not_context_scoped(self):
        # The strict canary sandbox (storage/fetch/XHR disabled) must be
        # installed on the disposable per-seed page, never on the shared
        # browser context: context init scripts persist for the context
        # lifetime and would leak into later seeds' recon, disabling
        # fetch/XHR there and silently degrading discovery.
        import inspect

        source = inspect.getsource(_run_browser_recon_locked)
        self.assertIn("page.add_init_script(", source)
        self.assertLess(source.index("page.add_init_script("),
                        source.index("storage disabled"))
        self.assertEqual(source.count("storage disabled"), 1)
        self.assertNotIn("xss_context", source)
        # Still exactly one browser context (no second-context fanout).
        self.assertEqual(source.count(".new_context("), 1)

    def test_unresolved_dns_advances_browser_queue_without_claiming_coverage(self):
        program = {"handle": "sample-program", "policy": "automated testing is permitted",
                   "research_eligible": True}
        observation = {
            "url": "https://example.com/",
            "scope_reference": "scope-a",
            "surface_manifest": {"endpoints": []},
        }
        asset = ScopedAsset(
            identifier="example.com", asset_type="DOMAIN",
            eligible_for_submission=True, eligible_for_bounty=True,
            instruction="", max_severity="critical",
            scope_reference="scope-a", program_handle="sample-program",
        )
        playwright_package = ModuleType("playwright")
        playwright_api = ModuleType("playwright.sync_api")
        playwright_api.sync_playwright = lambda: None
        playwright_package.sync_api = playwright_api
        with (
            patch("hunter350.browser.fetch_structured_scopes", return_value=[{"asset": "x"}]),
            patch("hunter350.browser.scope_asset_from_api", return_value=asset),
            patch("hunter350.browser.url_is_in_scope", return_value=True),
            patch("hunter350.browser.ScopeAuthorizationGuard", return_value=lambda: True),
            patch("hunter350.browser._browser_memory_admission", return_value={"admitted": True}),
            patch("hunter350.browser._browser_pinned_hosts", return_value=({}, ["example.com"])),
            patch.dict("sys.modules", {
                "playwright": playwright_package,
                "playwright.sync_api": playwright_api,
            }),
        ):
            result = _run_browser_recon_locked(program, {
                "observations": [observation],
            })

        self.assertEqual(result["status"], "BROWSER_DNS_DEFERRED")
        self.assertEqual(result["next_offset"], 1)
        self.assertEqual(result["processed_pages"], 1)
        self.assertFalse(result["coverage_complete"])
        self.assertEqual(
            result["pages"][0]["status"],
            "BROWSER_DNS_UNRESOLVED_RETRY_NEXT_PASS",
        )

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
