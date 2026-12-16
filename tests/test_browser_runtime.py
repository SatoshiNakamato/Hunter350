"""Tests for the hardened Chromium launch path and failure diagnostics."""
import sys
import unittest
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from hunter350.browser import (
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

    def test_healthcheck_returns_actionable_bounded_launch_error(self):
        chromium = SimpleNamespace(
            executable_path="/ms-playwright/chromium/chrome-linux/chrome",
            launch=MagicMock(side_effect=RuntimeError(
                "TargetClosedError: browser closed\\n- <launching> /ms-playwright/chromium_headless_shell-1194/chrome-linux/headless_shell\\nexecutable missing dependency"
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
            patch("hunter350.browser.os.statvfs", side_effect=OSError),
        ):
            result = browser_runtime_healthcheck()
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


if __name__ == "__main__":
    unittest.main()
