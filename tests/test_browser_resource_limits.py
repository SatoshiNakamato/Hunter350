"""Browser resource and lifecycle regression tests for 512-MB workers."""
from __future__ import annotations

import importlib.util
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350 import browser
from hunter350.resource_guard import memory_snapshot


class BrowserMemoryAdmissionTests(unittest.TestCase):
    def test_background_watchdog_detects_pressure_without_waiting_for_a_request(self):
        pressured = {
            "current_mb": 330,
            "available_mb": 150,
            "effective_current_mb": 330,
            "effective_available_mb": 150,
        }
        with patch("hunter350.resource_guard.memory_snapshot", return_value=pressured):
            state = {
                "safe_requests": 0, "exceeded": False, "threshold_mb": 192,
                "current_mb": None, "available_mb": None,
                "effective_current_mb": None, "effective_available_mb": None,
            }
            stop, thread = browser._start_browser_memory_watchdog(
                state, interval_seconds=0.02,
            )
            try:
                for _ in range(30):
                    if state["exceeded"]:
                        break
                    threading.Event().wait(0.01)
            finally:
                stop.set()
                thread.join(timeout=1)
        self.assertTrue(state["exceeded"])
        self.assertEqual(state["pressure_reason"], "CGROUP_MEMORY_PRESSURE")

    def test_watchdog_uses_working_set_instead_of_reclaimable_file_cache(self):
        # Production cgroup samples reached 488 MiB mostly through inactive
        # file cache; anon + active file remained around 200 MiB and PSI/OOM
        # counters showed no sustained memory-pressure event.
        cached = {
            "current_mb": 488, "limit_mb": 488, "available_mb": 0,
            "effective_current_mb": 242, "effective_available_mb": 246,
            "memory_stat_mb": {
                "anon": 105, "file": 375, "inactive_file": 328,
                "active_file": 93, "shmem": 0, "kernel": 3,
                "slab": 3, "pagetables": 0, "sock": 0,
            },
            "memory_pressure": {"some_avg10": 0.0, "full_avg10": 0.0},
        }
        state = {
            "safe_requests": 0, "exceeded": False, "threshold_mb": 192,
            "current_mb": None, "available_mb": None,
            "effective_current_mb": None, "effective_available_mb": None,
        }
        with patch("hunter350.resource_guard.memory_snapshot", return_value=cached):
            self.assertFalse(browser._browser_memory_pressure(state))
        self.assertFalse(state["exceeded"])
        self.assertEqual(state["working_set_mb"], 204)

    def test_watchdog_still_aborts_on_real_working_set_pressure(self):
        pressured = {
            "current_mb": 450, "limit_mb": 488, "available_mb": 38,
            "effective_current_mb": 450, "effective_available_mb": 38,
            "memory_stat_mb": {
                "anon": 330, "file": 80, "inactive_file": 10,
                "active_file": 60, "shmem": 0, "kernel": 4,
                "slab": 2, "pagetables": 0, "sock": 0,
            },
            "memory_pressure": {"some_avg10": 25.0, "full_avg10": 8.0},
        }
        state = {
            "safe_requests": 0, "exceeded": False, "threshold_mb": 192,
            "current_mb": None, "available_mb": None,
            "effective_current_mb": None, "effective_available_mb": None,
        }
        with patch("hunter350.resource_guard.memory_snapshot", return_value=pressured):
            self.assertTrue(browser._browser_memory_pressure(state))
        self.assertTrue(state["exceeded"])

    def test_chromium_launch_disables_nonessential_background_services(self):
        with patch("hunter350.browser._browser_process_env", return_value={"PATH": "/bin"}):
            args = browser._chromium_launch_options(resolver_rules="MAP example.test 203.0.113.10")["args"]
        self.assertIn("--disable-component-update", args)
        self.assertIn("--disable-breakpad", args)
        self.assertIn("--disable-crash-reporter", args)
        self.assertTrue(any(value.startswith("--disable-features=") for value in args))

    def test_512mb_admission_requires_raw_safety_reserve_and_effective_working_set(self):
        healthy = {
            "limit_mb": 512,
            "available_mb": 443,
            "effective_available_mb": 420,
        }
        with patch("hunter350.resource_guard.memory_snapshot", return_value=healthy):
            self.assertTrue(browser._browser_memory_admission()["admitted"])

        raw_low = {**healthy, "available_mb": 223}
        with patch("hunter350.resource_guard.memory_snapshot", return_value=raw_low):
            result = browser._browser_memory_admission()
        self.assertFalse(result["admitted"])
        self.assertIn("RAW_HEADROOM", result["reason"])

        effective_low = {**healthy, "effective_available_mb": 319}
        with patch("hunter350.resource_guard.memory_snapshot", return_value=effective_low):
            result = browser._browser_memory_admission()
        self.assertFalse(result["admitted"])
        self.assertIn("EFFECTIVE_HEADROOM", result["reason"])

    def test_reclaimable_cache_does_not_permanently_starve_browser(self):
        # Mirrors the production pattern: raw headroom is reduced by page
        # cache, while conservative effective headroom remains sufficient.
        cached = {
            "limit_mb": 488,
            "available_mb": 227,
            "effective_available_mb": 364,
        }
        with patch("hunter350.resource_guard.memory_snapshot", return_value=cached):
            result = browser._browser_memory_admission()
        self.assertTrue(result["admitted"], result)
        self.assertEqual(result["required_raw_headroom_mb"], 224)
        self.assertEqual(result["required_effective_headroom_mb"], 317)

    def test_unknown_cgroup_headroom_fails_closed(self):
        with patch("hunter350.resource_guard.memory_snapshot", return_value={
            "limit_mb": 512, "available_mb": None, "effective_available_mb": None,
        }):
            result = browser._browser_memory_admission()
        self.assertFalse(result["admitted"])
        self.assertEqual(result["reason"], "CGROUP_MEMORY_HEADROOM_UNKNOWN")


class BrowserConcurrencyTests(unittest.TestCase):
    def test_second_browser_task_waits_until_first_finishes(self):
        entered = threading.Event()
        release = threading.Event()
        active_lock = threading.Lock()
        active = 0
        peak_active = 0
        call_count = 0

        def held_browser(*args, **kwargs):
            nonlocal active, peak_active, call_count
            with active_lock:
                active += 1
                call_count += 1
                peak_active = max(peak_active, active)
                if call_count == 1:
                    entered.set()
            try:
                if call_count == 1:
                    self.assertTrue(release.wait(timeout=5))
                return {"status": "COMPLETED"}
            finally:
                with active_lock:
                    active -= 1

        with patch("hunter350.browser._run_browser_recon_locked", side_effect=held_browser):
            first_result = []
            first = threading.Thread(
                target=lambda: first_result.append(browser.run_browser_recon({}, {}))
            )
            first.start()
            self.assertTrue(entered.wait(timeout=2))
            second_result = []
            second = threading.Thread(
                target=lambda: second_result.append(browser.run_browser_recon({}, {}))
            )
            second.start()
            self.assertTrue(second.is_alive())
            self.assertEqual(entered.is_set(), True)
            release.set()
            first.join(timeout=5)
            second.join(timeout=5)

        self.assertFalse(first.is_alive())
        self.assertFalse(second.is_alive())
        self.assertEqual(first_result, [{"status": "COMPLETED"}])
        self.assertEqual(second_result, [{"status": "COMPLETED"}])
        self.assertEqual(peak_active, 1)

    def test_all_chromium_entrypoints_share_the_serial_queue(self):
        for service in (
            browser.run_browser_recon,
            browser.browser_runtime_healthcheck,
            browser.browser_runtime_preflight,
            browser._browser_runtime_healthcheck_local,
        ):
            self.assertTrue(
                hasattr(service, "__wrapped__"),
                f"{service.__name__} must use the shared Chromium queue",
            )


@unittest.skipUnless(importlib.util.find_spec("playwright"), "Playwright is not installed")
class Browser512MBProcessRegressionTests(unittest.TestCase):
    def test_chromium_process_fanout_is_bounded_and_all_children_are_reaped(self):
        mib = 1024 * 1024
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "memory.current").write_text(str(69 * mib), encoding="utf-8")
            (root / "memory.max").write_text(str(512 * mib), encoding="utf-8")
            (root / "memory.stat").write_text(
                "anon 50000000\nfile 10000000\ninactive_file 5000000\n"
                "active_file 5000000\nshmem 0\nslab_reclaimable 0\n",
                encoding="utf-8",
            )
            (root / "memory.events").write_text(
                "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n",
                encoding="utf-8",
            )
            with patch.dict(os.environ, {"HUNTER350_CGROUP_ROOT": str(root)}):
                snapshot = memory_snapshot()
                self.assertEqual(snapshot["limit_mb"], 512)
                self.assertTrue(browser._browser_memory_admission()["admitted"])
                preflight = browser.browser_runtime_preflight()
                if preflight.get("status") != "READY":
                    self.skipTest("The CI runner has no revision-matched Chromium executable.")

                baseline = browser._browser_process_counts()
                peak = dict(baseline)
                stop = threading.Event()

                def sample_processes():
                    while not stop.wait(0.02):
                        current = browser._browser_process_counts()
                        for name in peak:
                            peak[name] = max(peak[name], current[name])

                sampler = threading.Thread(target=sample_processes, daemon=True)
                sampler.start()
                try:
                    result = browser.browser_runtime_healthcheck()
                finally:
                    stop.set()
                    sampler.join(timeout=2)

                after = browser._browser_process_counts()
                self.assertEqual(after, baseline)
                if result.get("status") != "READY":
                    self.skipTest("Chromium could not launch in this CI sandbox; child cleanup was verified.")
                self.assertLessEqual(peak["headless_shell"] - baseline["headless_shell"], 3)
                self.assertLessEqual(peak["chrome"] - baseline["chrome"], 3)
                self.assertLessEqual(peak["node"] - baseline["node"], 1)
                self.assertEqual(
                    result.get("browser_process_counts_after"),
                    {"headless_shell": 0, "chrome": 0, "node": 0},
                )


if __name__ == "__main__":
    unittest.main()
