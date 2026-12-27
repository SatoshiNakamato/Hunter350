"""Hard 512-MiB browser resource budget and teardown regression tests."""
import ast
import inspect
import io
import os
import threading
import time
import unittest
from unittest.mock import Mock, patch

from hunter350 import browser, resource_guard


class BrowserResourceLimitTests(unittest.TestCase):
    def test_recon_creates_exactly_one_context_and_one_page(self):
        source = inspect.getsource(browser.run_browser_recon.__wrapped__)
        tree = ast.parse(source)
        calls = [
            node.func.attr for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        ]
        self.assertEqual(calls.count("new_context"), 1)
        self.assertEqual(calls.count("new_page"), 1)

    def test_chromium_renderer_process_limit_is_one(self):
        with patch("hunter350.browser._browser_process_env", return_value={}):
            options = browser._chromium_launch_options(resolver_rules="MAP * ~NOTFOUND")
        self.assertEqual(
            sum(arg == "--renderer-process-limit=1" for arg in options["args"]),
            1,
        )

    def test_process_snapshot_counts_live_browser_and_driver_pids(self):
        class FakeScandir:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def __iter__(self):
                return iter([type("Entry", (), {"name": value})()
                             for value in ("101", "102", "103", "self")])

        statuses = {
            "101": "Name:\theadless_shell\nState:\tS (sleeping)\n",
            "102": "Name:\tnode\nState:\tS (sleeping)\n",
            "103": "Name:\tchrome\nState:\tZ (zombie)\n",
        }

        def fake_open(path, encoding=None):
            pid = path.split("/")[2]
            return io.StringIO(statuses[pid])

        with (
            patch("hunter350.browser.os.scandir", return_value=FakeScandir()),
            patch("builtins.open", side_effect=fake_open),
        ):
            snapshot = browser._browser_process_snapshot()
        self.assertTrue(snapshot["available"])
        self.assertEqual(snapshot["count"], 2)
        self.assertEqual(snapshot["pids"], [101, 102])

    def test_page_limit_is_hard_capped_at_one(self):
        self.assertEqual(browser._browser_page_limit(3), 1)
        self.assertEqual(browser._browser_page_limit(1), 1)
        self.assertEqual(browser._browser_page_limit(0), 0)

    def test_512mb_admission_requires_384mb_of_raw_headroom(self):
        with (
            patch.dict(os.environ, {"HUNTER350_BROWSER_MIN_RAW_HEADROOM_MB": "384"}),
            patch("hunter350.resource_guard.memory_snapshot", return_value={
                "limit_mb": 512, "current_mb": 69, "available_mb": 443,
                "effective_current_mb": 69, "effective_available_mb": 443,
            }),
        ):
            admitted, reason, snapshot = browser._browser_memory_admission()
        self.assertTrue(admitted)
        self.assertEqual(reason, "ADMITTED")
        self.assertEqual(snapshot["available_mb"], 443)

        with patch("hunter350.resource_guard.memory_snapshot", return_value={
            "limit_mb": 512, "current_mb": 130, "available_mb": 382,
            "effective_current_mb": 80, "effective_available_mb": 432,
        }):
            admitted, reason, _snapshot = browser._browser_memory_admission()
        self.assertFalse(admitted)
        self.assertEqual(reason, "RAW_HEADROOM_382MB_BELOW_384MB")

    def test_512mb_runtime_abort_triggers_with_192mb_raw_headroom(self):
        state = {
            "safe_requests": 1, "exceeded": False, "threshold_mb": 220,
            "current_mb": None, "available_mb": None,
            "effective_current_mb": None, "limit_mb": None,
        }
        with patch("hunter350.resource_guard.memory_snapshot", return_value={
            "limit_mb": 512, "current_mb": 320, "available_mb": 192,
            "effective_current_mb": 200, "effective_available_mb": 312,
        }):
            self.assertTrue(browser._browser_memory_pressure(state))
        self.assertTrue(state["exceeded"])
        self.assertEqual(state["pressure_reason"], "CGROUP_MEMORY_PRESSURE")

    def test_missing_runtime_memory_metrics_abort_closed(self):
        state = {
            "safe_requests": 1, "exceeded": False, "threshold_mb": 220,
            "current_mb": None, "available_mb": None,
            "effective_current_mb": None, "limit_mb": None,
        }
        with patch("hunter350.resource_guard.memory_snapshot", return_value={
            "limit_mb": 512, "current_mb": None, "available_mb": None,
            "effective_current_mb": None, "effective_available_mb": None,
        }):
            self.assertTrue(browser._browser_memory_pressure(state))
        self.assertEqual(state["pressure_reason"], "CGROUP_MEMORY_METRICS_UNAVAILABLE")

    @unittest.skipUnless(
        os.getenv("HUNTER350_BROWSER_512MB_INTEGRATION") == "1",
        "requires an explicitly enabled 512 MiB Chromium integration runner",
    )
    def test_live_chromium_512mb_process_count_and_cleanup(self):
        snapshot = resource_guard.memory_snapshot()
        if snapshot.get("limit_mb") != 512:
            self.skipTest("test runner is not constrained by a 512 MiB cgroup")
        baseline = browser._browser_process_snapshot()
        if not baseline.get("available"):
            self.skipTest("procfs process accounting is unavailable")
        admitted, reason, _snapshot = browser._browser_memory_admission()
        if not admitted:
            self.skipTest(f"insufficient safe browser headroom: {reason}")

        from playwright.sync_api import sync_playwright

        with sync_playwright() as playwright:
            browser_instance = browser._launch_chromium(
                playwright, resolver_rules="MAP * ~NOTFOUND,EXCLUDE localhost"
            )
            context = browser_instance.new_context()
            page = context.new_page()
            page.goto(
                "data:text/html,<title>Hunter350%20512MiB%20regression</title>"
                "<main id='probe'>ready</main>",
                wait_until="domcontentloaded",
                timeout=5000,
            )
            self.assertEqual(page.locator("#probe").inner_text(), "ready")
            active = browser._browser_process_snapshot()
            self.assertLessEqual(active["count"] - baseline["count"], 4)
            session = browser._close_browser_session(page, context, browser_instance)
            self.assertTrue(session["clean"])

        cleanup = browser._reap_browser_processes(set(baseline["pids"]))
        after = browser._browser_process_snapshot()
        self.assertTrue(cleanup["clean"])
        self.assertEqual(set(after["pids"]) - set(baseline["pids"]), set())

    def test_512mb_abort_and_process_count_cleanup_regression(self):
        state = {
            "safe_requests": 1, "exceeded": False, "threshold_mb": 220,
            "current_mb": None, "available_mb": None,
            "effective_current_mb": None, "limit_mb": None,
        }
        with patch("hunter350.resource_guard.memory_snapshot", return_value={
            "limit_mb": 512, "current_mb": 320, "available_mb": 192,
            "effective_current_mb": 200, "effective_available_mb": 312,
        }):
            self.assertTrue(browser._browser_memory_pressure(state))
        self.assertTrue(state["exceeded"])

        # New browser PIDs must disappear after teardown or be terminated;
        # the baseline PID set is left untouched.
        with (
            patch("hunter350.browser._browser_process_details", side_effect=[
                {202: "headless_shell"}, {202: "headless_shell"}, {},
            ]),
            patch("hunter350.browser.os.kill") as kill,
            patch("time.monotonic", side_effect=[0.0, 0.01, 0.2, 0.2, 0.3, 1.3]),
        ):
            cleanup = browser._reap_browser_processes({101}, timeout=0.1)
        self.assertTrue(cleanup["clean"])
        self.assertEqual(cleanup["remaining"], 0)
        self.assertGreaterEqual(kill.call_count, 1)

    def test_session_teardown_closes_page_context_and_browser(self):
        page = Mock()
        page.is_closed.side_effect = [False, True]
        context = Mock()
        browser_instance = Mock()
        cleanup = browser._close_browser_session(page, context, browser_instance)
        page.close.assert_called_once_with()
        context.close.assert_called_once_with()
        browser_instance.close.assert_called_once_with()
        self.assertTrue(cleanup["clean"])

    def test_session_teardown_continues_when_page_close_raises(self):
        page = Mock()
        page.is_closed.return_value = False
        page.close.side_effect = RuntimeError("page close failed")
        context = Mock()
        browser_instance = Mock()
        cleanup = browser._close_browser_session(page, context, browser_instance)
        context.close.assert_called_once_with()
        browser_instance.close.assert_called_once_with()
        self.assertFalse(cleanup["page_closed"])
        self.assertTrue(cleanup["context_closed"])
        self.assertTrue(cleanup["browser_closed"])

    def test_browser_process_cleanup_reports_no_new_chromium_processes(self):
        with patch("hunter350.browser._browser_process_details", return_value={}):
            cleanup = browser._reap_browser_processes({101, 102}, timeout=0.1)
        self.assertEqual(cleanup, {"clean": True, "remaining": 0, "terminated": 0})

    def test_orphaned_browser_process_is_terminated_after_timeout(self):
        with (
            patch("hunter350.browser._browser_process_details", side_effect=[
                {999: "headless_shell"}, {999: "headless_shell"}, {},
            ]),
            patch("hunter350.browser.os.kill") as kill,
            patch("time.monotonic", side_effect=[0.0, 0.01, 0.2, 0.2, 0.3, 1.3]),
        ):
            cleanup = browser._reap_browser_processes(set(), timeout=0.1)
        self.assertTrue(cleanup["clean"])
        self.assertEqual(cleanup["remaining"], 0)
        self.assertGreaterEqual(kill.call_count, 1)

    def test_exclusive_browser_tasks_never_overlap_each_other(self):
        self.assertTrue(hasattr(browser.run_browser_recon, "__wrapped__"))
        self.assertTrue(hasattr(browser.browser_runtime_healthcheck, "__wrapped__"))
        coordinator = resource_guard._StageCoordinator()
        lock = threading.Lock()
        active = 0
        peak = 0

        def browser_task():
            nonlocal active, peak
            with coordinator.slot(exclusive=True):
                with lock:
                    active += 1
                    peak = max(peak, active)
                time.sleep(0.03)
                with lock:
                    active -= 1

        workers = [threading.Thread(target=browser_task) for _ in range(3)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=2)
        self.assertTrue(all(not worker.is_alive() for worker in workers))
        self.assertEqual(peak, 1)


if __name__ == "__main__":
    unittest.main()
