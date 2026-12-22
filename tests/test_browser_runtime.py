"""Tests for the hardened Chromium launch path and failure diagnostics."""
import sys
import unittest
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from hunter350.browser import (
    _browser_runtime_healthcheck_local,
    _chromium_launch_options,
    _launch_chromium,
    browser_runtime_healthcheck,
)


class BrowserRuntimeTests(unittest.TestCase):
    def test_shared_launch_options_keep_sandbox_and_isolated_network_resolver(self):
        with patch("hunter350.browser._browser_process_env", return_value={"PATH": "/usr/bin"}):
            options = _chromium_launch_options(
                resolver_rules="MAP * ~NOTFOUND,EXCLUDE localhost"
            )
        self.assertTrue(options["chromium_sandbox"])
        self.assertTrue(options["headless"])
        self.assertEqual(options["env"], {"PATH": "/usr/bin"})
        self.assertIn(
            "--host-resolver-rules=MAP * ~NOTFOUND,EXCLUDE localhost",
            options["args"],
        )
        self.assertFalse(any("no-sandbox" in arg for arg in options["args"]))

    def test_research_launcher_uses_shared_hardened_options(self):
        playwright = SimpleNamespace(chromium=SimpleNamespace(launch=MagicMock(return_value="browser")))
        with patch("hunter350.browser._chromium_launch_options", return_value={"chromium_sandbox": True}) as options:
            result = _launch_chromium(playwright, resolver_rules="MAP example.com 203.0.113.10")
        self.assertEqual(result, "browser")
        options.assert_called_once_with(resolver_rules="MAP example.com 203.0.113.10")
        playwright.chromium.launch.assert_called_once_with(chromium_sandbox=True)

    def test_healthcheck_performs_local_navigation_probe_without_external_network(self):
        page = MagicMock()
        page.title.return_value = "Hunter350 local probe"
        page.locator.return_value.inner_text.return_value = "ready"
        browser = SimpleNamespace(
            version="141.0",
            new_page=MagicMock(return_value=page),
            close=MagicMock(),
        )
        playwright = SimpleNamespace(chromium=SimpleNamespace(
            launch=MagicMock(return_value=browser)
        ))
        sync_api = SimpleNamespace(sync_playwright=lambda: nullcontext(playwright))
        with (
            patch.dict(sys.modules, {
                "playwright": SimpleNamespace(sync_api=sync_api),
                "playwright.sync_api": sync_api,
            }),
            patch("hunter350.browser._browser_process_env", return_value={"PATH": "/usr/bin"}),
            patch("hunter350.browser._cleanup_browser_temp_dir"),
        ):
            result = _browser_runtime_healthcheck_local()
        self.assertEqual(result["status"], "READY")
        self.assertEqual(result["startup_navigation_probe"], "LOCAL_DATA_URL_OK")
        page.goto.assert_called_once()
        self.assertTrue(page.goto.call_args.args[0].startswith("data:text/html,"))
        browser.close.assert_called_once()

    def test_healthcheck_returns_actionable_bounded_launch_error(self):
        chromium = SimpleNamespace(
            executable_path="/ms-playwright/chromium/chrome-linux/chrome",
            launch=MagicMock(side_effect=RuntimeError(
                "TargetClosedError: browser closed\n- <launching> /ms-playwright/chromium_headless_shell-1194/chrome-linux/headless_shell\nexecutable missing dependency"
            )),
        )
        playwright = SimpleNamespace(chromium=chromium)
        sync_api = SimpleNamespace(sync_playwright=lambda: nullcontext(playwright))
        playwright_package = SimpleNamespace(sync_api=sync_api)
        with (
            patch.dict(sys.modules, {
                "playwright": playwright_package,
                "playwright.sync_api": sync_api,
            }),
            patch("hunter350.browser._browser_process_env", return_value={"PATH": "/usr/bin"}),
            patch("hunter350.browser.os.stat", side_effect=FileNotFoundError),
        ):
            result = _browser_runtime_healthcheck_local()
        self.assertEqual(result["status"], "BROWSER_LAUNCH_FAILED")
        self.assertEqual(result["error_type"], "RuntimeError")
        self.assertIn("TargetClosedError", result["error_detail"])
        self.assertTrue(result["sandbox_requested"])
        self.assertEqual(
            result["browser_executable"],
            "/ms-playwright/chromium_headless_shell-1194/chrome-linux/headless_shell",
        )
        self.assertFalse(result["browser_executable_exists"])
        self.assertFalse(result["browser_executable_executable"])
        self.assertLessEqual(len(result["error_detail"]), 1600)

    def test_public_healthcheck_uses_disposable_child_without_forwarding_secrets(self):
        import json
        completed = SimpleNamespace(
            returncode=0,
            stdout=json.dumps({"status": "READY", "version": "141.0", "sandbox_requested": True}),
            stderr="",
        )
        with patch.dict("os.environ", {
            "HUNTER350_BROWSER_ENABLED": "true",
            "HUNTER350_TEST_SECRET": "must-not-be-forwarded",
            "PATH": "/usr/bin",
        }, clear=True), patch("hunter350.browser.subprocess.run", return_value=completed) as run:
            result = browser_runtime_healthcheck()
        self.assertEqual(result["status"], "READY")
        kwargs = run.call_args.kwargs
        self.assertEqual(kwargs["timeout"], 45)
        self.assertNotIn("HUNTER350_TEST_SECRET", kwargs["env"])
        self.assertEqual(kwargs["env"]["PATH"], "/usr/bin")
        self.assertIn("_browser_runtime_healthcheck_local", run.call_args.args[0][2])

    def test_public_healthcheck_reports_timeout_without_crashing_worker(self):
        import subprocess
        with patch("hunter350.browser.subprocess.run",
                   side_effect=subprocess.TimeoutExpired("python", 45)):
            result = browser_runtime_healthcheck()
        self.assertEqual(result["status"], "BROWSER_HEALTHCHECK_TIMEOUT")

    def test_browser_temp_cleanup_removes_only_old_owned_browser_dirs(self):
        import os
        import tempfile
        from pathlib import Path

        from hunter350.browser import _prune_stale_browser_temp_dirs

        with tempfile.TemporaryDirectory() as root:
            old_dir = Path(root) / "hunter350-browser-old"
            recent_dir = Path(root) / "hunter350-browser-recent"
            unrelated_dir = Path(root) / "other-cache"
            for path in (old_dir, recent_dir, unrelated_dir):
                path.mkdir()
            old_time = 1
            os.utime(old_dir, (old_time, old_time))
            with patch("tempfile.gettempdir", return_value=root):
                removed = _prune_stale_browser_temp_dirs(older_than_seconds=3600)
            self.assertEqual(removed, 1)
            self.assertFalse(old_dir.exists())
            self.assertTrue(recent_dir.exists())
            self.assertTrue(unrelated_dir.exists())

    def test_browser_temp_cleanup_releases_only_its_own_profile(self):
        import tempfile
        from pathlib import Path

        from hunter350 import browser

        with tempfile.TemporaryDirectory() as root:
            profile = Path(root) / "hunter350-browser-current"
            profile.mkdir()
            (profile / "cache").mkdir()
            with (
                patch.object(browser, "_BROWSER_TEMP_DIR", str(profile)),
                patch("hunter350.resource_guard.release_process_memory") as reclaim,
            ):
                browser._cleanup_browser_temp_dir()
                reclaim.assert_called_once_with()
            self.assertFalse(profile.exists())

    def test_browser_default_page_budget_is_one_for_small_workers(self):
        from hunter350.browser import DEFAULT_PAGE_COUNT

        self.assertEqual(DEFAULT_PAGE_COUNT, 1)


if __name__ == "__main__":
    unittest.main()
