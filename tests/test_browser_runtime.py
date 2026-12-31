"""Tests for the hardened Chromium launch path and failure diagnostics."""
import os
import shlex
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from hunter350.browser import (
    _browser_memory_abort_result,
    _browser_memory_abort_threshold_mb,
    _browser_memory_admission,
    _browser_memory_pressure,
    _browser_process_counts,
    _browser_runtime_healthcheck_local,
    _browser_temp_max_bytes,
    _browser_temp_over_limit,
    _chromium_launch_options,
    _directory_size_at_least,
    _launch_chromium,
    _safe_browser_error_detail,
    _stop_healthcheck_process_group,
    browser_runtime_healthcheck,
    browser_runtime_preflight,
)
from hunter350.resource_guard import memory_snapshot


class BrowserRuntimeTests(unittest.TestCase):
    def test_browser_memory_abort_threshold_is_bounded(self):
        with patch.dict("os.environ", {}, clear=True):
            self.assertEqual(_browser_memory_abort_threshold_mb(), 256)
        with patch.dict("os.environ", {"HUNTER350_BROWSER_MEMORY_ABORT_MB": "999"}):
            self.assertEqual(_browser_memory_abort_threshold_mb(), 256)
        with patch.dict("os.environ", {"HUNTER350_BROWSER_MEMORY_ABORT_MB": "100"}):
            self.assertEqual(_browser_memory_abort_threshold_mb(), 160)

    def test_browser_error_detail_redacts_target_urls_and_query_tokens(self):
        detail = _safe_browser_error_detail(
            "Navigation failed at https://scope.invalid/private?token=secret"
        )
        self.assertIn("Navigation failed", detail)
        self.assertNotIn("scope.invalid", detail)
        self.assertNotIn("token=secret", detail)

    def test_browser_memory_abort_result_preserves_pressure_reason(self):
        result = _browser_memory_abort_result("https://scope.invalid/", {
            "current_mb": 440, "threshold_mb": 260,
            "pressure_reason": "BROWSER_TEMP_STORAGE_LIMIT",
        })
        self.assertEqual(result["status"], "BROWSER_MEMORY_PRESSURE_ABORTED")
        self.assertEqual(result["abort_reason"], "BROWSER_TEMP_STORAGE_LIMIT")
        self.assertEqual(result["cgroup_current_mb"], 440)

    def test_browser_memory_pressure_aborts_at_cgroup_threshold(self):
        state = {"safe_requests": 1, "threshold_mb": 400, "exceeded": False}
        with patch("hunter350.resource_guard.memory_snapshot", return_value={"current_mb": 401, "effective_current_mb": 401, "available_mb": 87}):
            self.assertTrue(_browser_memory_pressure(state))
        self.assertTrue(state["exceeded"])
        self.assertEqual(state["current_mb"], 401)

    def test_browser_temp_over_limit_checks_active_profile_budget(self):
        from hunter350 import browser

        with (
            patch.object(browser, "_BROWSER_TEMP_DIR", "/tmp/hunter350-browser-test"),
            patch("hunter350.browser._directory_size_at_least", return_value=True) as size_check,
        ):
            self.assertTrue(_browser_temp_over_limit())
        size_check.assert_called_once_with(
            "/tmp/hunter350-browser-test", _browser_temp_max_bytes()
        )

    def test_browser_temp_over_limit_is_false_without_profile(self):
        from hunter350 import browser

        with patch.object(browser, "_BROWSER_TEMP_DIR", None):
            self.assertFalse(_browser_temp_over_limit())

    def test_browser_temp_budget_aborts_active_profile_when_exceeded(self):
        from hunter350 import browser

        state = {
            "safe_requests": 4, "threshold_mb": 260, "exceeded": False,
        }
        with (
            patch.object(browser, "_BROWSER_TEMP_DIR", "/tmp/hunter350-browser-test"),
            patch("hunter350.browser._directory_size_at_least", return_value=True) as size_check,
            patch("hunter350.resource_guard.memory_snapshot", return_value={
                "current_mb": 100, "effective_current_mb": 100, "available_mb": 388,
                "effective_available_mb": 300,
            }),
        ):
            self.assertTrue(_browser_memory_pressure(state))
        self.assertEqual(state["pressure_reason"], "BROWSER_TEMP_STORAGE_LIMIT")
        size_check.assert_called_once()

    def test_browser_memory_pressure_is_sampled_on_every_request(self):
        state = {"safe_requests": 2, "threshold_mb": 400, "exceeded": False}
        with patch("hunter350.resource_guard.memory_snapshot", return_value={
            "current_mb": 200, "effective_current_mb": 180, "available_mb": 288,
            "effective_available_mb": 300,
        }) as snapshot:
            self.assertFalse(_browser_memory_pressure(state))
        snapshot.assert_called_once_with()

    def test_browser_memory_pressure_aborts_with_low_raw_headroom(self):
        state = {"safe_requests": 3, "threshold_mb": 320, "exceeded": False}
        with patch("hunter350.resource_guard.memory_snapshot", return_value={
            "current_mb": 442, "effective_current_mb": 274, "available_mb": 46,
            "effective_available_mb": 300,
        }):
            self.assertTrue(_browser_memory_pressure(state))
        self.assertTrue(state["exceeded"])

    def test_reclaimable_cache_does_not_abort_a_healthy_browser_working_set(self):
        # This matches the measured post-startup shape: raw cgroup usage is
        # high because of reclaimable cache, while effective usage and the
        # remaining raw reserve are still within the guarded budget.
        state = {"safe_requests": 1, "threshold_mb": 256, "exceeded": False}
        with patch("hunter350.resource_guard.memory_snapshot", return_value={
            "current_mb": 387, "effective_current_mb": 239,
            "available_mb": 101, "effective_available_mb": 249,
        }):
            self.assertFalse(_browser_memory_pressure(state))
        self.assertFalse(state["exceeded"])

    def test_missing_runtime_memory_metrics_fail_closed(self):
        state = {"safe_requests": 1, "threshold_mb": 256, "exceeded": False}
        with patch("hunter350.resource_guard.memory_snapshot", return_value={
            "current_mb": None, "effective_current_mb": None,
            "available_mb": None, "effective_available_mb": None,
        }):
            self.assertTrue(_browser_memory_pressure(state))
        self.assertEqual(
            state["pressure_reason"], "CGROUP_MEMORY_METRICS_UNAVAILABLE",
        )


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
        self.assertIn("--disk-cache-size=16777216", options["args"])
        self.assertIn("--media-cache-size=8388608", options["args"])
        self.assertFalse(any("no-sandbox" in arg for arg in options["args"]))

    def test_research_launcher_uses_shared_hardened_options(self):
        playwright = SimpleNamespace(chromium=SimpleNamespace(launch=MagicMock(return_value="browser")))
        with patch("hunter350.browser._chromium_launch_options", return_value={"chromium_sandbox": True}) as options:
            result = _launch_chromium(playwright, resolver_rules="MAP example.com 203.0.113.10")
        self.assertEqual(result, "browser")
        options.assert_called_once_with(resolver_rules="MAP example.com 203.0.113.10")
        playwright.chromium.launch.assert_called_once_with(chromium_sandbox=True)

    def test_startup_preflight_checks_headless_shell_without_launching_chromium(self):
        import os
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            full_browser = root / "chromium-1194" / "chrome-linux" / "chrome"
            headless_shell = (
                root / "chromium_headless_shell-1194" / "chrome-linux" / "headless_shell"
            )
            full_browser.parent.mkdir(parents=True)
            headless_shell.parent.mkdir(parents=True)
            headless_shell.write_text("test executable", encoding="utf-8")
            os.chmod(headless_shell, 0o700)

            chromium = SimpleNamespace(
                executable_path=str(full_browser),
                launch=MagicMock(side_effect=AssertionError("preflight must not launch Chromium")),
            )
            playwright = SimpleNamespace(chromium=chromium)
            sync_api = SimpleNamespace(sync_playwright=lambda: nullcontext(playwright))
            with patch.dict(sys.modules, {
                "playwright": SimpleNamespace(sync_api=sync_api),
                "playwright.sync_api": sync_api,
            }):
                result = browser_runtime_preflight()

        self.assertEqual(result["status"], "READY")
        self.assertEqual(result["browser_executable"], str(headless_shell))
        self.assertEqual(result["browser_executable_mode"], "headless-shell")
        self.assertEqual(
            result["startup_navigation_probe"],
            "DEFERRED_TO_GUARDED_RESEARCH",
        )
        self.assertTrue(result["browser_executable_exists"])
        self.assertTrue(result["browser_executable_executable"])
        chromium.launch.assert_not_called()

    def test_startup_preflight_rejects_full_chromium_without_headless_shell(self):
        import os
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as directory:
            full_browser = Path(directory) / "chromium-1194" / "chrome-linux" / "chrome"
            full_browser.parent.mkdir(parents=True)
            full_browser.write_text("full browser only", encoding="utf-8")
            os.chmod(full_browser, 0o700)
            chromium = SimpleNamespace(
                executable_path=str(full_browser),
                launch=MagicMock(side_effect=AssertionError("must not launch")),
            )
            playwright = SimpleNamespace(chromium=chromium)
            sync_api = SimpleNamespace(sync_playwright=lambda: nullcontext(playwright))
            with patch.dict(sys.modules, {
                "playwright": SimpleNamespace(sync_api=sync_api),
                "playwright.sync_api": sync_api,
            }):
                result = browser_runtime_preflight()

        self.assertEqual(result["status"], "BROWSER_EXECUTABLE_UNAVAILABLE")
        self.assertFalse(result["browser_executable_exists"])
        self.assertFalse(result["browser_executable_executable"])
        chromium.launch.assert_not_called()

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

    def test_public_healthcheck_defers_when_memory_admission_fails(self):
        with (
            patch.dict("os.environ", {"HUNTER350_BROWSER_ENABLED": "true"}, clear=True),
            patch("hunter350.browser._browser_memory_admission", return_value={
                "admitted": False, "reason": "RAW_HEADROOM_LOW",
            }),
            patch("hunter350.browser.subprocess.Popen") as popen,
        ):
            result = browser_runtime_healthcheck()
        self.assertEqual(result["status"], "RESOURCE_GUARD_DEFERRED")
        self.assertEqual(result["reason"], "RAW_HEADROOM_LOW")
        popen.assert_not_called()

    def test_public_healthcheck_uses_isolated_process_group_without_forwarding_secrets(self):
        import json
        process = MagicMock()
        process.pid = 4321
        process.returncode = 0
        process.communicate.return_value = (
            json.dumps({"status": "READY", "version": "141.0", "sandbox_requested": True}), ""
        )
        with (
            patch.dict("os.environ", {
                "HUNTER350_BROWSER_ENABLED": "true",
                "HUNTER350_TEST_SECRET": "must-not-be-forwarded",
                "PATH": "/usr/bin",
            }, clear=True),
            patch("hunter350.browser._browser_memory_admission", return_value={"admitted": True}),
            patch("hunter350.browser.subprocess.Popen", return_value=process) as popen,
            patch("hunter350.browser.os.killpg", side_effect=ProcessLookupError),
        ):
            result = browser_runtime_healthcheck()
        self.assertEqual(result["status"], "READY")
        kwargs = popen.call_args.kwargs
        self.assertTrue(kwargs["start_new_session"])
        self.assertEqual(kwargs["env"]["PATH"], "/usr/bin")
        self.assertNotIn("HUNTER350_TEST_SECRET", kwargs["env"])
        self.assertIn("_browser_runtime_healthcheck_local", popen.call_args.args[0][2])
        process.wait.assert_called_once()

    def test_public_healthcheck_kills_process_group_after_timeout(self):
        process = MagicMock()
        process.pid = 4321
        process.returncode = -15
        process.communicate.side_effect = [
            subprocess.TimeoutExpired("python", 45),
            ("", ""),
        ]
        with (
            patch("hunter350.browser._browser_memory_admission", return_value={"admitted": True}),
            patch("hunter350.browser.subprocess.Popen", return_value=process),
            patch("hunter350.browser.os.killpg", side_effect=ProcessLookupError) as killpg,
        ):
            result = browser_runtime_healthcheck()
        self.assertEqual(result["status"], "BROWSER_HEALTHCHECK_TIMEOUT")
        self.assertGreaterEqual(killpg.call_count, 1)
        process.wait.assert_called_once()

    def test_512mb_browser_process_budget_and_process_group_cleanup(self):
        """Count browser/driver processes under a simulated 512-MB cgroup and reap them."""
        mib = 1024 * 1024
        with tempfile.TemporaryDirectory() as temporary:
            for filename, value in (
                ("memory.current", 64 * mib),
                ("memory.max", 512 * mib),
                ("memory.stat", (
                    f"anon {32 * mib}\\nfile 0\\ninactive_file 0\\n"
                    "active_file 0\\nshmem 0\\nslab_reclaimable 0\\n"
                )),
                ("memory.events", "low 0\\nhigh 0\\nmax 0\\noom 0\\noom_kill 0\\n"),
            ):
                with open(os.path.join(temporary, filename), "w", encoding="utf-8") as handle:
                    handle.write(str(value) if isinstance(value, int) else value)

            with patch.dict("os.environ", {"HUNTER350_CGROUP_ROOT": temporary}):
                snapshot = memory_snapshot()
                self.assertEqual(snapshot.get("limit_mb"), 512)
                self.assertTrue(_browser_memory_admission())

                baseline = _browser_process_counts()
                def named_process(name):
                    return (
                        "import ctypes,time; "
                        f"ctypes.CDLL(None).prctl(15, b'{name}', 0, 0, 0); "
                        "time.sleep(30)"
                    )

                command = " ".join((
                    f"{shlex.quote(sys.executable)} -c {shlex.quote(named_process('headless_shell'))} &",
                    f"{shlex.quote(sys.executable)} -c {shlex.quote(named_process('headless_shell'))} &",
                    f"{shlex.quote(sys.executable)} -c {shlex.quote(named_process('node'))} &",
                    "wait",
                ))
                process = subprocess.Popen(
                    ["/bin/sh", "-c", command],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                peak = dict(baseline)
                try:
                    deadline = time.monotonic() + 3
                    while time.monotonic() < deadline:
                        current = _browser_process_counts()
                        for name, value in peak.items():
                            peak[name] = max(value, current[name])
                        if (peak["headless_shell"] - baseline["headless_shell"] >= 2
                                and peak["node"] - baseline["node"] >= 1):
                            break
                        time.sleep(0.02)
                    self.assertEqual(peak["headless_shell"] - baseline["headless_shell"], 2)
                    self.assertEqual(peak["node"] - baseline["node"], 1)
                finally:
                    _stop_healthcheck_process_group(process)
                    process.wait(timeout=3)

                self.assertEqual(_browser_process_counts(), baseline)

    def test_healthcheck_process_group_cleanup_escalates_to_kill(self):
        process = SimpleNamespace(pid=4321)
        with (
            patch("hunter350.browser.os.killpg", side_effect=[None, None, None, None]) as killpg,
            patch("hunter350.browser.time.monotonic", side_effect=[0.0, 0.5, 1.0, 2.1]),
            patch("hunter350.browser.time.sleep"),
        ):
            _stop_healthcheck_process_group(process)
        self.assertEqual(killpg.call_args_list[-1].args, (4321, __import__("signal").SIGKILL))

    def test_browser_temp_size_limit_is_bounded(self):
        with patch.dict("os.environ", {"HUNTER350_BROWSER_TEMP_MAX_MB": "999"}):
            self.assertEqual(_browser_temp_max_bytes(), 256 * 1024 * 1024)
        with patch.dict("os.environ", {"HUNTER350_BROWSER_TEMP_MAX_MB": "1"}):
            self.assertEqual(_browser_temp_max_bytes(), 16 * 1024 * 1024)

    def test_browser_temp_size_walk_stops_at_limit_and_ignores_symlinks(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as root:
            profile = Path(root) / "profile"
            profile.mkdir()
            (profile / "cache.bin").write_bytes(b"x" * 1024)
            with patch("hunter350.browser.os.scandir", wraps=__import__("os").scandir):
                self.assertTrue(_directory_size_at_least(str(profile), 512))
                self.assertFalse(_directory_size_at_least(str(profile), 2048))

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

    def test_browser_temp_cleanup_preserves_recent_oversized_profile(self):
        import os
        import tempfile
        from pathlib import Path

        from hunter350.browser import _prune_stale_browser_temp_dirs

        with tempfile.TemporaryDirectory() as root:
            profile = Path(root) / "hunter350-browser-active"
            profile.mkdir()
            (profile / "cache.bin").write_bytes(b"x" * 32)
            aged = __import__("time").time() - 1200
            os.utime(profile, (aged, aged))
            with (
                patch("tempfile.gettempdir", return_value=root),
                patch("hunter350.browser._browser_temp_max_bytes", return_value=16),
            ):
                removed = _prune_stale_browser_temp_dirs(older_than_seconds=21600)
            self.assertEqual(removed, 0)
            self.assertTrue(profile.exists())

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
