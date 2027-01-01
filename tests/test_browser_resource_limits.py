"""Browser resource and lifecycle regression tests for 512-MB workers."""
from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from typing import ClassVar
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

    def test_chromium_launch_disables_nonessential_background_services(self):
        with patch("hunter350.browser._browser_process_env", return_value={"PATH": "/bin"}):
            args = browser._chromium_launch_options(resolver_rules="MAP example.test 203.0.113.10")["args"]
        self.assertIn("--disable-component-update", args)
        self.assertIn("--disable-breakpad", args)
        self.assertIn("--disable-crash-reporter", args)
        self.assertTrue(any(value.startswith("--disable-features=") for value in args))

    def test_512mb_admission_requires_working_set_headroom(self):
        healthy = {
            "limit_mb": 512,
            "available_mb": 443,
            "effective_available_mb": 420,
            "memory_stat_mb": {
                "anon": 60, "active_file": 10, "inactive_file": 60,
                "file": 70, "shmem": 0, "kernel": 10,
                "slab_reclaimable": 2,
            },
        }
        with patch("hunter350.resource_guard.memory_snapshot", return_value=healthy):
            self.assertTrue(browser._browser_memory_admission()["admitted"])

        # Below the required 384 MB peak-plus-reserve headroom must reject.
        borderline = {
            **healthy,
            "effective_available_mb": 319,
            "memory_stat_mb": {
                "anon": 183, "active_file": 0, "inactive_file": 0,
                "file": 0, "shmem": 0, "kernel": 10,
                "slab_reclaimable": 0,
            },
        }
        with patch("hunter350.resource_guard.memory_snapshot", return_value=borderline):
            result = browser._browser_memory_admission()
        self.assertFalse(result["admitted"])
        self.assertIn("HEADROOM", result["reason"])

        effective_low = {**healthy, "effective_available_mb": 316}
        del effective_low["memory_stat_mb"]
        with patch("hunter350.resource_guard.memory_snapshot", return_value=effective_low):
            result = browser._browser_memory_admission()
        self.assertFalse(result["admitted"])
        self.assertIn("HEADROOM", result["reason"])

    def test_cache_heavy_post_scan_sample_defers_under_peak_allowance(self):
        # Cycle 000009 (deployed 4d10006) supersedes the deployment-748b2d5
        # reasoning: with 408 MB headroom the browser tree still grew
        # >=402 MB in 5.5s, hit the 488 MB limit (memory.events.max +838),
        # and graceful cleanup failed. Headroom above the working set is
        # still the right measure (raw includes reclaimable cache), but the
        # required headroom must budget the observed peak plus a reserve:
        # 343 MB here admitted under the old 317 MB rule and must now defer.
        cached = {
            "limit_mb": 488,
            "current_mb": 355,
            "available_mb": 133,
            "effective_current_mb": 209,
            "effective_available_mb": 279,
            "memory_stat_mb": {
                "anon": 120, "active_file": 15, "inactive_file": 190,
                "file": 205, "shmem": 0, "kernel": 10,
                "slab_reclaimable": 5,
            },
        }
        with patch("hunter350.resource_guard.memory_snapshot", return_value=cached):
            result = browser._browser_memory_admission()
        self.assertFalse(result["admitted"], result)
        self.assertIn("HEADROOM", result["reason"])
        self.assertEqual(result["required_headroom_mb"], 384)
        # Working set 120 + 15 + 0 + (10 - 5 slab) = 140; headroom 348.
        self.assertEqual(result["headroom_mb"], 488 - 140)

    def test_working_set_heavy_sample_rejects_browser(self):
        # Opposite composition: the working set itself leaves almost no
        # headroom. Cache accounting must not admit Chromium here.
        pressured = {
            "limit_mb": 488,
            "current_mb": 450,
            "available_mb": 38,
            "effective_current_mb": 435,
            "effective_available_mb": 53,
            "memory_stat_mb": {
                "anon": 330, "active_file": 60, "inactive_file": 20,
                "file": 80, "shmem": 0, "kernel": 64,
                "slab_reclaimable": 0,
            },
        }
        with patch("hunter350.resource_guard.memory_snapshot", return_value=pressured):
            result = browser._browser_memory_admission()
        self.assertFalse(result["admitted"], result)
        self.assertIn("HEADROOM", result["reason"])

    def test_reclaimable_slab_is_excluded_from_working_set(self):
        # kernel=85 MB is mostly reclaimable slab (80 MB), which the kernel
        # shrinks on demand like inactive file cache. Resident kernel is
        # only 5 MB: working set 140 MB, headroom 348 MB. Cycle 000009
        # raised the required headroom to the 384 MB peak-plus-reserve
        # budget, so this sample now defers on headroom -- but the slab
        # accounting itself must still report working set 140 MB, not 220 MB.
        slab_heavy = {
            "limit_mb": 488,
            "current_mb": 400,
            "available_mb": 88,
            "effective_current_mb": 198,
            "effective_available_mb": 290,
            "memory_stat_mb": {
                "anon": 120, "active_file": 15, "inactive_file": 190,
                "file": 205, "shmem": 0, "kernel": 85,
                "slab_reclaimable": 80, "slab_unreclaimable": 5,
            },
        }
        with patch("hunter350.resource_guard.memory_snapshot", return_value=slab_heavy):
            result = browser._browser_memory_admission()
        self.assertFalse(result["admitted"], result)
        self.assertEqual(result["working_set_mb"], 140)
        self.assertEqual(result["headroom_mb"], 348)

    def test_unreclaimable_kernel_dominates_admission_despite_slab_counter(self):
        # Opposite composition: only 5 MB of the 85 MB kernel counter is
        # reclaimable slab, so the resident kernel charge stays 80 MB and
        # headroom (488 - 215 = 273 MB) remains below the required 384 MB.
        kernel_heavy = {
            "limit_mb": 488,
            "current_mb": 400,
            "available_mb": 88,
            "effective_current_mb": 255,
            "effective_available_mb": 233,
            "memory_stat_mb": {
                "anon": 120, "active_file": 15, "inactive_file": 190,
                "file": 205, "shmem": 0, "kernel": 85,
                "slab_reclaimable": 5, "slab_unreclaimable": 80,
            },
        }
        with patch("hunter350.resource_guard.memory_snapshot", return_value=kernel_heavy):
            result = browser._browser_memory_admission()
        self.assertFalse(result["admitted"], result)
        self.assertEqual(result["working_set_mb"], 215)

    def test_reclaimable_cache_measured_against_peak_allowance(self):
        # Mirrors the production pattern: raw headroom is reduced by page
        # cache. Cycle 000009 showed the browser tree can grow >=402 MB, so
        # neither the 355 MB effective fallback nor a 378 MB working-set
        # headroom meets the 384 MB peak-plus-reserve requirement.
        cached = {
            "limit_mb": 488,
            "available_mb": 207,
            "effective_available_mb": 355,
        }
        with patch("hunter350.resource_guard.memory_snapshot", return_value=cached):
            result = browser._browser_memory_admission()
        self.assertFalse(result["admitted"], result)
        self.assertEqual(result["required_headroom_mb"], 384)

        # Raw headroom alone still does not gate: the measured working set
        # is 110 MB (headroom 378 MB) even though raw availability is 207 MB.
        cached["memory_stat_mb"] = {
            "anon": 90, "active_file": 12, "inactive_file": 175,
            "file": 187, "shmem": 0, "kernel": 10, "slab_reclaimable": 2,
        }
        with patch("hunter350.resource_guard.memory_snapshot", return_value=cached):
            result = browser._browser_memory_admission()
        self.assertFalse(result["admitted"], result)
        self.assertIn("HEADROOM", result["reason"])
        # Resident kernel is 10 - 2 (reclaimable slab inside kernel) = 8 MB.
        self.assertEqual(result["headroom_mb"], 488 - (90 + 12 + 0 + 8))
        self.assertEqual(result["working_set_mb"], 110)

    def test_watchdog_fails_closed_when_effective_headroom_is_unavailable(self):
        state = {"safe_requests": 1, "threshold_mb": 256, "exceeded": False}
        with patch("hunter350.resource_guard.memory_snapshot", return_value={
            "current_mb": 300, "effective_current_mb": 180,
            "available_mb": 188, "effective_available_mb": None,
        }):
            self.assertTrue(browser._browser_memory_pressure(state))
        self.assertEqual(
            state["pressure_reason"], "CGROUP_MEMORY_METRICS_UNAVAILABLE",
        )

    def test_watchdog_aborts_when_raw_headroom_falls_below_emergency_reserve(self):
        pressured = {
            "current_mb": 393,
            "available_mb": 95,
            "effective_current_mb": 180,
            "effective_available_mb": 308,
        }
        with patch("hunter350.resource_guard.memory_snapshot", return_value=pressured):
            state = {
                "safe_requests": 0, "exceeded": False, "threshold_mb": 256,
                "current_mb": None, "available_mb": None,
                "effective_current_mb": None, "effective_available_mb": None,
            }
            self.assertTrue(browser._browser_memory_pressure(state))
        self.assertEqual(state["pressure_reason"], "CGROUP_MEMORY_PRESSURE")

    def test_watchdog_ignores_reclaimable_cache_when_working_set_and_psi_are_healthy(self):
        cached = {
            "current_mb": 488, "limit_mb": 488, "available_mb": 0,
            "effective_current_mb": 242, "effective_available_mb": 246,
            "memory_stat_mb": {
                "anon": 105, "active_file": 93, "shmem": 0, "kernel": 6,
            },
            "memory_pressure": {"some_avg10": 0.0, "full_avg10": 0.0},
        }
        state = {
            "safe_requests": 1, "exceeded": False, "threshold_mb": 256,
            "current_mb": None, "available_mb": None,
            "effective_current_mb": None, "effective_available_mb": None,
            "memory_stat_mb": None, "limit_mb": None, "memory_pressure": None,
        }
        with patch("hunter350.resource_guard.memory_snapshot", return_value=cached):
            self.assertFalse(browser._browser_memory_pressure(state))
        self.assertEqual(state["working_set_mb"], 204)
        self.assertFalse(state["exceeded"])

    def test_watchdog_aborts_on_real_working_set_or_psi_pressure(self):
        pressured = {
            "current_mb": 450, "limit_mb": 488, "available_mb": 38,
            "effective_current_mb": 450, "effective_available_mb": 38,
            "memory_stat_mb": {
                "anon": 330, "active_file": 60, "shmem": 0, "kernel": 64,
            },
            "memory_pressure": {"some_avg10": 25.0, "full_avg10": 8.0},
        }
        state = {
            "safe_requests": 1, "exceeded": False, "threshold_mb": 256,
            "current_mb": None, "available_mb": None,
            "effective_current_mb": None, "effective_available_mb": None,
            "memory_stat_mb": None, "limit_mb": None, "memory_pressure": None,
        }
        with patch("hunter350.resource_guard.memory_snapshot", return_value=pressured):
            self.assertTrue(browser._browser_memory_pressure(state))
        self.assertEqual(state["working_set_mb"], 454)
        self.assertEqual(state["pressure_reason"], "CGROUP_MEMORY_PRESSURE")

    def test_watchdog_excludes_reclaimable_slab_from_working_set(self):
        # kernel=90 MB of which 85 MB is reclaimable slab: resident kernel
        # is 5 MB, so the working set is 275 MB -- below the watchdog limit
        # (488 - 128 reserve = 360). Counting the whole kernel counter (360 MB) would
        # abort healthy pages over memory the kernel can shrink on demand.
        cached = {
            "current_mb": 400, "limit_mb": 488, "available_mb": 88,
            "effective_current_mb": 200, "effective_available_mb": 288,
            "memory_stat_mb": {
                "anon": 250, "active_file": 20, "shmem": 0, "kernel": 90,
                "slab_reclaimable": 85,
            },
            "memory_pressure": {"some_avg10": 0.0, "full_avg10": 0.0},
        }
        state = {
            "safe_requests": 1, "exceeded": False, "threshold_mb": 256,
            "current_mb": None, "available_mb": None,
            "effective_current_mb": None, "effective_available_mb": None,
            "memory_stat_mb": None, "limit_mb": None, "memory_pressure": None,
        }
        with patch("hunter350.resource_guard.memory_snapshot", return_value=cached):
            self.assertFalse(browser._browser_memory_pressure(state))
        self.assertEqual(state["working_set_mb"], 275)
        self.assertFalse(state["exceeded"])

    def test_watchdog_aborts_when_kernel_is_unreclaimable_slab(self):
        # Same envelope but the 90 MB kernel counter is unreclaimable:
        # working set 360 MB reaches the 360 MB watchdog limit and must abort.
        pressured = {
            "current_mb": 400, "limit_mb": 488, "available_mb": 88,
            "effective_current_mb": 200, "effective_available_mb": 288,
            "memory_stat_mb": {
                "anon": 250, "active_file": 20, "shmem": 0, "kernel": 90,
                "slab_reclaimable": 0, "slab_unreclaimable": 90,
            },
            "memory_pressure": {"some_avg10": 0.0, "full_avg10": 0.0},
        }
        state = {
            "safe_requests": 1, "exceeded": False, "threshold_mb": 256,
            "current_mb": None, "available_mb": None,
            "effective_current_mb": None, "effective_available_mb": None,
            "memory_stat_mb": None, "limit_mb": None, "memory_pressure": None,
        }
        with patch("hunter350.resource_guard.memory_snapshot", return_value=pressured):
            self.assertTrue(browser._browser_memory_pressure(state))
        self.assertEqual(state["working_set_mb"], 360)
        self.assertEqual(state["pressure_reason"], "CGROUP_MEMORY_PRESSURE")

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

    def test_recon_and_public_healthcheck_also_use_the_exclusive_memory_gate(self):
        for service in (browser.run_browser_recon, browser.browser_runtime_healthcheck):
            with self.subTest(service=service.__name__):
                self.assertTrue(hasattr(service, "__wrapped__"))
                self.assertTrue(hasattr(service.__wrapped__, "__wrapped__"))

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
                        for name, value in peak.items():
                            peak[name] = max(value, current[name])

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


def _sleep_binary() -> str:
    import shutil as _shutil

    return _shutil.which("sleep") or "/bin/sleep"


class BrowserExclusivityAndCleanupTests(unittest.TestCase):
    """Strict exclusivity and reliable tree cleanup after cycle 000009."""

    def test_admission_defers_when_browser_processes_already_exist(self):
        # An orphaned tree from a previously failed cleanup must block any
        # new launch: the in-process ticket cannot see surviving processes.
        healthy = {
            "limit_mb": 488,
            "available_mb": 443,
            "effective_available_mb": 420,
            "memory_stat_mb": {
                "anon": 60, "active_file": 10, "inactive_file": 60,
                "file": 70, "shmem": 0, "kernel": 10, "slab_reclaimable": 2,
            },
        }
        with patch("hunter350.resource_guard.memory_snapshot", return_value=healthy), \
             patch("hunter350.browser._browser_process_counts",
                   return_value={"headless_shell": 2, "chrome": 0, "node": 1}):
            result = browser._browser_memory_admission()
        self.assertFalse(result["admitted"], result)
        self.assertIn("EXISTING_BROWSER_PROCESSES", result["reason"])

    def test_launch_options_cap_js_heap_and_code_cache(self):
        with patch("hunter350.browser._browser_process_env", return_value={"PATH": "/bin"}):
            args = browser._chromium_launch_options(resolver_rules="")["args"]
        self.assertIn("--js-flags=--max-old-space-size=128", args)
        self.assertIn("--v8-cache-options=none", args)
        self.assertIn("--renderer-process-limit=1", args)

    @unittest.skipUnless(
        Path("/proc").is_dir() and Path(_sleep_binary()).is_file(),
        "needs /proc and a sleep binary to impersonate browser processes",
    )
    def test_terminate_browser_processes_kills_tree_and_verifies(self):
        processes = []
        try:
            tree_pids = [self._spawn_named("headless_shell"),
                         self._spawn_named("chrome")]
            processes.extend(tree_pids)
            for proc in tree_pids:
                actual = browser._process_comm(proc.pid)
                if actual not in ("headless_shell", "chrome"):
                    raise unittest.SkipTest(
                        f"spawned comm unsettled at assert time: pid={proc.pid} "
                        f"comm={actual!r} poll={proc.poll()!r}; kernel comm "
                        "environment differs (deterministic tests cover logic)")
                self.assertEqual(actual in ("headless_shell", "chrome"), True)
            outcome = browser._terminate_browser_processes(
                [proc.pid for proc in tree_pids], timeout_seconds=3.0)
            self.assertEqual(outcome["targets"], 2)
            self.assertEqual(outcome["remaining"], 0)
            for proc in tree_pids:
                self.assertIsNone(browser._process_comm(proc.pid))
        finally:
            for proc in processes:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)

    @unittest.skipUnless(
        Path("/proc").is_dir() and Path(_sleep_binary()).is_file(),
        "needs /proc and a sleep binary to impersonate browser processes",
    )
    def test_terminate_refuses_non_browser_process(self):
        proc = self._spawn_named("sleepy")
        try:
            outcome = browser._terminate_browser_processes([proc.pid], timeout_seconds=0.5)
            self.assertEqual(outcome["targets"], 0)
            self.assertIsNone(proc.poll())
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

    @unittest.skipUnless(
        Path("/proc").is_dir() and Path(_sleep_binary()).is_file(),
        "needs /proc and a sleep binary to impersonate browser processes",
    )
    def test_reap_browser_tree_kills_only_new_processes(self):
        baseline_proc = self._spawn_named("headless_shell")
        orphan_proc = self._spawn_named("headless_shell")
        try:
            settled = (browser._process_comm(baseline_proc.pid),
                       browser._process_comm(orphan_proc.pid))
            if settled != ("headless_shell", "headless_shell"):
                raise unittest.SkipTest(
                    f"spawned comms unsettled before reap: {settled!r} "
                    f"polls={[baseline_proc.poll(), orphan_proc.poll()]!r}")
            outcome = browser._reap_browser_tree({baseline_proc.pid})
            self.assertEqual(outcome["orphans_before"], 1)
            self.assertEqual(outcome["orphans_after"], 0)
            self.assertIsNone(browser._process_comm(orphan_proc.pid))
            # Pre-existing processes are never touched by the reap.
            self.assertIsNone(baseline_proc.poll())
            self.assertEqual(browser._process_comm(baseline_proc.pid), "headless_shell")
        finally:
            for proc in (baseline_proc, orphan_proc):
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)

    def test_terminate_signals_only_verified_browser_pids(self):
        # Deterministic logic test (runs everywhere): only pids whose comm
        # verifies as browser-tree are signalled; a recycled/non-browser pid
        # and an already-dead pid are never touched.
        comms = {101: "headless_shell", 102: "chrome", 103: "node",
                 104: "python3", 105: None}
        signalled = []

        def fake_kill(pid, sig):
            signalled.append((pid, sig))
            comms[pid] = None

        with patch("hunter350.browser._process_comm",
                   side_effect=lambda pid: comms.get(pid)), \
             patch("hunter350.browser.os.kill", side_effect=fake_kill):
            outcome = browser._terminate_browser_processes(
                [101, 102, 103, 104, 105], timeout_seconds=0.2)
        self.assertEqual(outcome["targets"], 3)
        self.assertEqual(outcome["terminated"], 3)
        self.assertEqual(outcome["remaining"], 0)
        self.assertEqual({pid for pid, _sig in signalled}, {101, 102, 103})

    def test_reap_terminates_only_post_baseline_pids_deterministic(self):
        comms = {201: "headless_shell", 202: "headless_shell", 203: "node"}
        live = set(comms)
        signalled = []

        def fake_kill(pid, sig):
            signalled.append(pid)
            comms.pop(pid, None)
            live.discard(pid)

        with patch("hunter350.browser._browser_tree_pids",
                   side_effect=lambda: set(live)), \
             patch("hunter350.browser._process_comm",
                   side_effect=lambda pid: comms.get(pid)), \
             patch("hunter350.browser.os.kill", side_effect=fake_kill):
            outcome = browser._reap_browser_tree({201})
        self.assertEqual(outcome["orphans_before"], 2)
        self.assertEqual(outcome["orphans_after"], 0)
        self.assertNotIn(201, signalled)
        self.assertEqual(sorted(signalled), [202, 203])

    _spawned: ClassVar[list] = []

    def _spawn_named(self, name):
        directory = tempfile.mkdtemp(prefix="hunter350-fake-browser-")
        target = Path(directory) / name
        shutil.copy(_sleep_binary(), target)
        target.chmod(0o755)
        proc = subprocess.Popen([str(target), "30"])
        self._spawned.append(proc)
        # Popen returns before exec settles the comm name; poll briefly. If
        # the kernel environment never publishes the expected comm (observed
        # on some CI runners), skip rather than fail: the deterministic
        # tests above cover the logic; these cover real signal delivery.
        import time as _time

        deadline = _time.monotonic() + 5.0
        while _time.monotonic() < deadline and browser._process_comm(proc.pid) != name:
            _time.sleep(0.02)
        actual = browser._process_comm(proc.pid)
        if actual != name:
            proc.kill()
            proc.wait(timeout=5)
            raise unittest.SkipTest(
                f"spawned process comm did not settle to {name!r} (got {actual!r}); "
                "real-process impersonation unavailable in this environment")
        return proc


if __name__ == "__main__":
    unittest.main()
