"""Regression tests for browser research coverage metadata."""
import os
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

        import hunter350.browser as browser_module

        source = inspect.getsource(_run_browser_recon_locked)
        self.assertIn("page.add_init_script(_XSS_SANDBOX_INIT_SCRIPT)", source)
        self.assertNotIn("storage disabled", source)
        # The strict script lives in exactly one module constant, installed
        # only on the page; the shared-context recon script must not grow
        # storage/fetch/XHR disabling.
        module_source = inspect.getsource(browser_module)
        self.assertEqual(module_source.count("storage disabled"), 1)
        self.assertIn("_XSS_SANDBOX_INIT_SCRIPT", module_source)
        self.assertNotIn("xss_context", source)
        # Still exactly one browser context (no second-context fanout).
        self.assertEqual(source.count(".new_context("), 1)

    @unittest.skipUnless(os.getenv("HUNTER350_REAL_CHROMIUM_TEST") == "1",
                         "real-Chromium sandbox test runs only in the production-image CI smoke job")
    def test_xss_sandbox_page_scope_real_chromium(self):
        # Real-browser verification that the strict canary sandbox installed
        # on one page does not leak into a later page in the same context.
        # Locally and on the test runner this skips (no browser binary);
        # the production-image smoke job sets the opt-in env var.
        from playwright.sync_api import sync_playwright

        from hunter350.browser import _XSS_SANDBOX_INIT_SCRIPT, _launch_chromium

        # The opt-in env is set only by the production-image CI smoke job,
        # where the Chromium shell is installed: a launch failure there is
        # a real failure, never a silent skip. (Without the env var this
        # test is skipped by the decorator above.)
        playwright_cm = sync_playwright()
        playwright = playwright_cm.__enter__()
        browser = _launch_chromium(
            playwright, resolver_rules="MAP * ~NOTFOUND,EXCLUDE localhost")
        try:
            context = browser.new_context()
            page = context.new_page()
            page.add_init_script(_XSS_SANDBOX_INIT_SCRIPT)
            page.goto("data:text/html,<title>sandbox</title>", wait_until="domcontentloaded")
            disabled = page.evaluate("""async () => {
                const out = {};
                out.fetch = await fetch('data:,x')
                    .then(() => 'allowed', (e) => String(e && e.message || e));
                try { new WebSocket('wss://127.0.0.1:9'); out.ws = 'allowed'; }
                catch (e) { out.ws = String(e && e.message || e); }
                try { new XMLHttpRequest().open('GET', 'data:,x'); out.xhr = 'allowed'; }
                catch (e) { out.xhr = String(e && e.message || e); }
                try { out.storage = String(window.localStorage); }
                catch (e) { out.storage = String(e && e.message || e); }
                document.cookie = 'h350=1';
                out.cookie = document.cookie;
                return out;
            }""")
            self.assertIn("network disabled", disabled["fetch"])
            self.assertIn("network disabled", disabled["ws"])
            self.assertIn("network disabled", disabled["xhr"])
            self.assertIn("storage disabled", disabled["storage"])
            self.assertEqual(disabled["cookie"], "")
            page.close()
            # A fresh page in the SAME context must be unaffected.
            recon = context.new_page()
            recon.goto("data:text/html,<title>recon</title>", wait_until="domcontentloaded")
            allowed = recon.evaluate("""async () => {
                const out = {};
                out.fetch = await fetch('data:,hello')
                    .then((r) => r.text(), (e) => 'ERR:' + String(e && e.message || e));
                try { new WebSocket('wss://127.0.0.1:9'); out.ws = 'constructed'; }
                catch (e) { out.ws = 'ERR:' + String(e && e.message || e); }
                try { new XMLHttpRequest().open('GET', 'data:,hello'); out.xhr = 'opened'; }
                catch (e) { out.xhr = 'ERR:' + String(e && e.message || e); }
                return out;
            }""")
            self.assertEqual(allowed["fetch"], "hello")
            self.assertEqual(allowed["ws"], "constructed")
            self.assertEqual(allowed["xhr"], "opened")
            recon.close()
            context.close()
        finally:
            browser.close()
            playwright_cm.__exit__(None, None, None)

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

    def test_navigation_failure_advances_queue_without_claiming_coverage(self):
        # A seed whose navigation times out is recorded as
        # BROWSER_NAVIGATION_FAILED but must not pin the resumable queue at
        # that seed forever: the cursor advances past it for this pass (the
        # same precedent as DNS-deferred seeds) and it is retried when the
        # cycle wraps. Coverage stays incomplete because nothing rendered.
        program = {"handle": "sample-program", "policy": "automated testing is permitted",
                   "research_eligible": True}

        def observation(url):
            return {"url": url, "scope_reference": "scope-a",
                    "surface_manifest": {"endpoints": []}}

        asset = ScopedAsset(
            identifier="example.com", asset_type="DOMAIN",
            eligible_for_submission=True, eligible_for_bounty=True,
            instruction="", max_severity="critical",
            scope_reference="scope-a", program_handle="sample-program",
        )

        class FakePage:
            def set_default_timeout(self, timeout):
                pass

            def route(self, pattern, handler):
                pass

            def on(self, event, handler):
                pass

            def goto(self, url, wait_until=None, timeout=None):
                raise TimeoutError("page.goto: Timeout 15000ms exceeded")

            def close(self):
                pass

        class FakeContext:
            def add_init_script(self, script):
                pass

            def new_page(self):
                return FakePage()

            def close(self):
                pass

        class FakeBrowser:
            def new_context(self, **options):
                return FakeContext()

            def close(self):
                pass

        class FakePlaywrightCM:
            def __enter__(self):
                return object()

            def __exit__(self, *exc):
                return False

        playwright_package = ModuleType("playwright")
        playwright_api = ModuleType("playwright.sync_api")
        playwright_api.sync_playwright = FakePlaywrightCM
        playwright_package.sync_api = playwright_api
        with (
            patch("hunter350.browser.fetch_structured_scopes", return_value=[{"asset": "x"}]),
            patch("hunter350.browser.scope_asset_from_api", return_value=asset),
            patch("hunter350.browser.url_is_in_scope", return_value=True),
            patch("hunter350.browser.ScopeAuthorizationGuard", return_value=lambda: True),
            patch("hunter350.browser._browser_memory_admission", return_value={"admitted": True}),
            patch("hunter350.browser._browser_pinned_hosts",
                  return_value=({"example.com": "93.184.216.34"}, [])),
            patch("hunter350.browser._launch_chromium", return_value=FakeBrowser()),
            patch("hunter350.browser._start_browser_memory_watchdog", return_value=(None, None)),
            patch.dict("sys.modules", {
                "playwright": playwright_package,
                "playwright.sync_api": playwright_api,
            }),
        ):
            result = _run_browser_recon_locked(program, {
                "observations": [
                    observation("https://example.com/"),
                    observation("https://example.com/next"),
                ],
            }, start_offset=0)

        self.assertEqual(result["pages"][0]["status"], "BROWSER_NAVIGATION_FAILED")
        self.assertEqual(result["pages_rendered"], 0)
        self.assertEqual(result["processed_pages"], 1)
        self.assertEqual(result["next_offset"], 1)
        self.assertEqual(result["status"], "NO_PAGES_RENDERED")
        self.assertFalse(result["coverage_complete"])

    def _fake_playwright_modules(self, browser_obj):
        class FakePlaywrightCM:
            def __enter__(self):
                return object()

            def __exit__(self, *exc):
                return False

        playwright_package = ModuleType("playwright")
        playwright_api = ModuleType("playwright.sync_api")
        playwright_api.sync_playwright = FakePlaywrightCM
        playwright_package.sync_api = playwright_api
        return {"playwright": playwright_package,
                "playwright.sync_api": playwright_api}

    def test_admission_deferral_preserves_cursor_offset(self):
        # Unsafe-launch deferral must not consume the seed: the resumable
        # cursor stays at the unprocessed offset for the next cycle.
        program = {"handle": "sample-program", "policy": "automated testing is permitted",
                   "research_eligible": True}
        asset = ScopedAsset(
            identifier="example.com", asset_type="DOMAIN",
            eligible_for_submission=True, eligible_for_bounty=True,
            instruction="", max_severity="critical",
            scope_reference="scope-a", program_handle="sample-program",
        )
        observations = [
            {"url": "https://example.com/", "scope_reference": "scope-a",
             "surface_manifest": {"endpoints": []}},
            {"url": "https://example.com/next", "scope_reference": "scope-a",
             "surface_manifest": {"endpoints": []}},
        ]
        with patch("hunter350.browser.fetch_structured_scopes", return_value=[{"asset": "x"}]), \
             patch("hunter350.browser.scope_asset_from_api", return_value=asset), \
             patch("hunter350.browser.url_is_in_scope", return_value=True), \
             patch("hunter350.browser.ScopeAuthorizationGuard", return_value=lambda: True), \
             patch("hunter350.browser._browser_memory_admission",
                   return_value={"admitted": False, "reason": "HEADROOM_348MB_BELOW_384MB"}):
            result = _run_browser_recon_locked(
                program, {"observations": observations}, start_offset=1)
        self.assertEqual(result["status"], "RESOURCE_GUARD_DEFERRED")
        self.assertEqual(result["next_offset"], 1)
        self.assertEqual(result["processed_pages"], 0)
        self.assertFalse(result["coverage_complete"])

    def test_memory_abort_reaps_tree_when_graceful_close_fails(self):
        # Cycle 000009 production path: watchdog trips during launch and
        # Playwright close fails under the same pressure. The outcome must
        # keep the cursor at the unprocessed seed and record a completed
        # process-tree reap (no orphans left holding cgroup memory).
        program = {"handle": "sample-program", "policy": "automated testing is permitted",
                   "research_eligible": True}
        asset = ScopedAsset(
            identifier="example.com", asset_type="DOMAIN",
            eligible_for_submission=True, eligible_for_bounty=True,
            instruction="", max_severity="critical",
            scope_reference="scope-a", program_handle="sample-program",
        )

        class FakeBrowser:
            def new_context(self, **options):
                raise AssertionError("context must not open after memory abort")

            def close(self):
                raise RuntimeError("playwright driver stalled under memory pressure")

        def trip_watchdog(state):
            state["exceeded"] = True
            state["pressure_reason"] = "CGROUP_MEMORY_PRESSURE"
            return (None, None)

        observations = [
            {"url": "https://example.com/", "scope_reference": "scope-a",
             "surface_manifest": {"endpoints": []}},
            {"url": "https://example.com/next", "scope_reference": "scope-a",
             "surface_manifest": {"endpoints": []}},
        ]
        reap_result = {"orphans_before": 3, "terminated": 3,
                       "orphans_after": 0, "remaining_pids": []}
        with patch("hunter350.browser.fetch_structured_scopes", return_value=[{"asset": "x"}]), \
             patch("hunter350.browser.scope_asset_from_api", return_value=asset), \
             patch("hunter350.browser.url_is_in_scope", return_value=True), \
             patch("hunter350.browser.ScopeAuthorizationGuard", return_value=lambda: True), \
             patch("hunter350.browser._browser_memory_admission", return_value={"admitted": True}), \
             patch("hunter350.browser._browser_pinned_hosts",
                   return_value=({"example.com": "93.184.216.34"}, [])), \
             patch("hunter350.browser._launch_chromium", return_value=FakeBrowser()), \
             patch("hunter350.browser._start_browser_memory_watchdog",
                   side_effect=trip_watchdog), \
             patch("hunter350.browser._reap_browser_tree",
                   return_value=dict(reap_result)) as reap, \
             patch.dict("sys.modules", self._fake_playwright_modules(FakeBrowser())):
            result = _run_browser_recon_locked(
                program, {"observations": observations}, start_offset=1)
        self.assertEqual(result["status"], "BROWSER_MEMORY_PRESSURE_ABORTED")
        self.assertEqual(result["processed_pages"], 0)
        self.assertEqual(result["next_offset"], 1)
        self.assertFalse(result["coverage_complete"])
        reap.assert_called_once()
        self.assertEqual(result["browser_cleanup"]["orphans_before"], 3)
        self.assertEqual(result["browser_cleanup"]["orphans_after"], 0)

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
