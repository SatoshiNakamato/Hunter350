"""Regression tests for continuous worker lifecycle and startup resilience."""
from __future__ import annotations

import os
import stat
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350 import worker
from hunter350.program_library import ProgramLibraryError


class WorkerLifecycleTests(unittest.TestCase):
    def test_worker_lock_rejects_a_second_instance_and_releases_cleanly(self):
        with tempfile.TemporaryDirectory() as directory:
            lock_path = str(Path(directory) / "worker.lock")
            with patch.dict(os.environ, {"HUNTER350_WORKER_LOCK_PATH": lock_path}):
                first = worker._acquire_worker_lock()
                try:
                    with self.assertRaises(BlockingIOError):
                        worker._acquire_worker_lock()
                finally:
                    first.close()

                second = worker._acquire_worker_lock()
                second.close()

    def test_worker_exits_before_startup_when_another_instance_holds_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            lock_path = str(Path(directory) / "worker.lock")
            with patch.dict(os.environ, {"HUNTER350_WORKER_LOCK_PATH": lock_path}):
                held = worker._acquire_worker_lock()
                try:
                    with patch.object(worker, "_run_startup_checks") as startup:
                        result = worker.run_worker(
                            max_cycles=1,
                            hunt_fn=lambda: self.fail("concurrent research must not start"),
                        )
                    self.assertEqual(result, 1)
                    startup.assert_not_called()
                finally:
                    held.close()

    def test_startup_diagnostic_failure_does_not_skip_later_checks(self):
        calls = []

        def fail():
            calls.append("ai")
            raise RuntimeError("diagnostic failed")

        def record(name):
            def run():
                calls.append(name)
            return run

        with (
            patch.object(worker, "_startup_ai_healthcheck", side_effect=fail),
            patch.object(worker, "_startup_vault_healthcheck", side_effect=record("vault")),
            patch.object(worker, "_startup_browser_healthcheck", side_effect=record("browser")),
            patch.object(worker, "_startup_notification_healthcheck", side_effect=record("notifications")),
            patch.object(worker, "_startup_sso_enrollment"),
        ):
            worker._run_startup_checks()

        self.assertEqual(calls, ["ai", "vault", "browser", "notifications"])

    def test_startup_memory_log_labels_lifetime_peak_and_stage_increase(self):
        from contextlib import redirect_stdout
        from io import StringIO

        before = {
            "current_mb": 20,
            "memory_peak_mb": 40,
            "memory_stat_mb": {"file": 2, "anon": 16, "kernel": 1},
        }
        after = {
            "current_mb": 25,
            "memory_peak_mb": 55,
            "memory_stat_mb": {"file": 3, "anon": 19, "kernel": 2},
        }
        snapshots = [before, after] + [after, after] * 4
        output = StringIO()
        with (
            patch.object(worker, "memory_snapshot", side_effect=snapshots),
            patch.object(worker, "process_memory_top", return_value=[]),
            patch.object(worker, "_startup_ai_healthcheck"),
            patch.object(worker, "_startup_vault_healthcheck"),
            patch.object(worker, "_startup_browser_healthcheck", return_value=True),
            patch.object(worker, "_startup_notification_healthcheck"),
            patch.object(worker, "_startup_sso_enrollment"),
            redirect_stdout(output),
        ):
            worker._run_startup_checks()

        log = output.getvalue()
        self.assertIn("cgroup_peak_since_start=55MB", log)
        self.assertIn("new_high_water_delta=15MB", log)
        self.assertNotIn("peak=55MB", log)

    def test_vault_startup_log_distinguishes_key_rotation_mismatch(self):
        from contextlib import redirect_stdout
        from io import StringIO

        from cryptography.fernet import Fernet

        from hunter350.account_vault import AccountVaultError

        output = StringIO()
        key = Fernet.generate_key().decode()
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.dict("os.environ", {
                "HUNTER350_ACCOUNT_VAULT_KEY": key,
                "HUNTER350_ACCOUNT_VAULT_PATH": str(Path(directory) / "vault.bin"),
            }),
            patch.object(worker.AccountVault, "health_status",
                         side_effect=AccountVaultError(
                             "Account vault key does not match the stored vault.")),
            redirect_stdout(output),
        ):
            worker._startup_vault_healthcheck()

        log = output.getvalue()
        self.assertIn("key does not match the stored vault", log)
        self.assertIn("key_length=44", log)
        self.assertIn("fernet_valid=True", log)
        self.assertNotIn(key, log)

    def test_browser_startup_log_distinguishes_unprobed_navigation_from_disabled_navigation(self):
        from contextlib import redirect_stdout
        from io import StringIO

        output = StringIO()
        with patch.object(worker, "browser_runtime_preflight", return_value={
            "status": "READY",
            "browser_executable": "/usr/bin/chromium",
            "startup_navigation_probe": "DEFERRED_TO_GUARDED_RESEARCH",
            "sandbox_requested": True,
        }), redirect_stdout(output):
            worker._startup_browser_healthcheck()

        log = output.getvalue()
        self.assertIn("status=READY", log)
        self.assertIn("startup_launch_probe=DEFERRED_TO_GUARDED_RESEARCH", log)
        self.assertIn("scoped_navigation=POLICY_GATED", log)
        self.assertIn("requests=scope-and-authorization-checked", log)
        self.assertNotIn("network_navigation=none", log)

    def test_required_browser_failure_stops_worker_before_research_cycle(self):
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(worker, "_run_startup_checks", return_value=False),
            patch.object(worker, "_heartbeat_loop", side_effect=lambda stop: stop.wait()),
            patch.dict("os.environ", {
                "HUNTER350_WORKER_HEARTBEAT": str(Path(directory) / "heartbeat"),
                "HUNTER350_BROWSER_REQUIRED": "true",
            }),
        ):
            result = worker.run_worker(max_cycles=1, hunt_fn=lambda: self.fail("research must not start"))
        self.assertEqual(result, 1)

    def test_browser_startup_failure_logs_actionable_error_detail(self):
        from contextlib import redirect_stdout
        from io import StringIO

        output = StringIO()
        failure = {
            "status": "BROWSER_LAUNCH_FAILED",
            "error_type": "TargetClosedError",
            "error_detail": "Chromium exited during launch: missing shared library",
            "browser_executable_exists": True,
            "browser_executable_executable": True,
            "uid": 10001,
            "sandbox_requested": True,
        }
        with patch.object(worker, "browser_runtime_preflight", return_value=failure), redirect_stdout(output):
            ready = worker._startup_browser_healthcheck()
        log = output.getvalue()
        self.assertFalse(ready)
        self.assertIn("missing shared library", log)
        self.assertIn("executable_exists=True", log)
        self.assertIn("uid=10001", log)

    def test_nonzero_research_result_is_failed_and_logs_correlated_cycle(self):
        import json
        from contextlib import redirect_stdout
        from io import StringIO

        output = StringIO()
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(worker, "_run_startup_checks", return_value=True),
            patch.object(worker, "_heartbeat_loop", side_effect=lambda stop: stop.wait()),
            patch.dict("os.environ", {
                "HUNTER350_WORKER_HEARTBEAT": str(Path(directory) / "heartbeat"),
                "HUNTER350_BUILD_REPOSITORY": "SatoshiNakamato/Hunter350",
                "HUNTER350_BUILD_BRANCH": "main",
                "HUNTER350_BUILD_REVISION": "a" * 40,
            }, clear=True),
            redirect_stdout(output),
        ):
            result = worker.run_worker(max_cycles=1, hunt_fn=lambda: 1)
        self.assertEqual(result, 1)
        events = [json.loads(line) for line in output.getvalue().splitlines() if line.startswith("{")]
        cycle = next(row for row in events if row.get("event") == "research_cycle_finished")
        self.assertEqual(cycle["cycle_status"], "FAILED")
        self.assertEqual(cycle["deployment_revision"], "a" * 40)
        self.assertEqual(cycle["program_handle"], "none")
        self.assertTrue(cycle["boot_id"])
        self.assertIn(cycle["cycle_id"], output.getvalue())

    def test_deferred_research_result_is_not_success_or_failure_and_quiets_cycle(self):
        waits = []
        import json
        from contextlib import redirect_stdout
        from io import StringIO

        output = StringIO()
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(worker, "_run_startup_checks", return_value=True),
            patch.object(worker, "_heartbeat_loop", side_effect=lambda stop: stop.wait()),
            patch.dict("os.environ", {
                "HUNTER350_WORKER_HEARTBEAT": str(Path(directory) / "heartbeat"),
            }, clear=True),
            redirect_stdout(output),
        ):
            result = worker.run_worker(max_cycles=2, sleep_fn=waits.append, hunt_fn=lambda: 2)
        self.assertEqual(result, 0)
        self.assertEqual(waits, [300])
        events = [json.loads(line) for line in output.getvalue().splitlines() if line.startswith("{")]
        finished = [row for row in events if row.get("event") == "research_cycle_finished"]
        self.assertEqual([row["cycle_status"] for row in finished], ["DEFERRED", "DEFERRED"])

    def test_deferred_wakeup_aligns_to_retry_deadline(self):
        # A deferred cycle must wake at its actual retry deadline, not a
        # fixed 300s later: a deadline 45s out must not wait five minutes,
        # and a far deadline must be capped instead of sleeping unbounded.
        from contextlib import redirect_stdout
        from io import StringIO

        waits = []
        outcomes = iter([(2, 45.0), (2, 10000.0), (2, 0.0)])
        output = StringIO()
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(worker, "_run_startup_checks", return_value=True),
            patch.object(worker, "_heartbeat_loop", side_effect=lambda stop: stop.wait()),
            patch.dict("os.environ", {
                "HUNTER350_WORKER_HEARTBEAT": str(Path(directory) / "heartbeat"),
            }, clear=True),
            redirect_stdout(output),
        ):
            result = worker.run_worker(
                max_cycles=3, sleep_fn=waits.append,
                hunt_fn=lambda: next(outcomes))
        self.assertEqual(result, 0)
        # 45s -> aligned to the deadline; 10000s -> capped at one hour
        # (periodic recheck still bounds a corrupt far-future deadline);
        # the third cycle is the last, so only two waits are recorded.
        self.assertEqual(waits, [45, 3600])

    def test_expired_deadline_rechecks_promptly_without_busy_loop(self):
        # A reported zero-second wake-up (deadline already expired at
        # evaluation) rechecks after the 1s floor; the next cycle then
        # makes progress and exits the deferred state.
        from contextlib import redirect_stdout
        from io import StringIO

        waits = []
        outcomes = iter([(2, 0.0), (0, None)])
        output = StringIO()
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(worker, "_run_startup_checks", return_value=True),
            patch.object(worker, "_heartbeat_loop", side_effect=lambda stop: stop.wait()),
            patch.dict("os.environ", {
                "HUNTER350_WORKER_HEARTBEAT": str(Path(directory) / "heartbeat"),
            }, clear=True),
            redirect_stdout(output),
        ):
            result = worker.run_worker(
                max_cycles=2, sleep_fn=waits.append,
                hunt_fn=lambda: next(outcomes))
        self.assertEqual(result, 0)
        self.assertEqual(waits, [1])

    def test_deferred_wakeup_falls_back_without_deadline_information(self):
        # Hunters that return a bare exit code (no deadline) keep the
        # historical bounded recheck instead of hot-looping.
        self.assertEqual(worker._deferred_wait_seconds(None, 60), 300)
        self.assertEqual(worker._deferred_wait_seconds("soon", 60), 300)
        self.assertEqual(worker._deferred_wait_seconds(float("inf"), 60), 300)
        self.assertEqual(worker._deferred_wait_seconds(0, 60), 1)
        self.assertEqual(worker._deferred_wait_seconds(90, 60), 90)

    def test_program_library_backoff_is_exponential_and_bounded(self):
        with patch.dict(os.environ, {"HUNTER350_PROGRAM_LIBRARY_MAX_BACKOFF_SECONDS": "180"}):
            self.assertEqual(worker._program_library_backoff(0), 60)
            self.assertEqual(worker._program_library_backoff(60), 120)
            self.assertEqual(worker._program_library_backoff(120), 180)
            self.assertEqual(worker._program_library_backoff(180), 180)

    def test_worker_backs_off_repeated_manual_program_library_failures(self):
        waits = []
        calls = []

        def hunt():
            calls.append("cycle")
            if len(calls) <= 2:
                raise ProgramLibraryError(
                    "public program discovery unavailable",
                    diagnostic_code="all_programs_unavailable",
                    diagnostic_detail="wickr:http_503",
                )
            return 0

        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(worker, "_run_startup_checks"),
            patch.object(worker, "_heartbeat_loop", side_effect=lambda stop: stop.wait()),
            patch.dict(os.environ, {
                "HUNTER350_WORKER_HEARTBEAT": str(Path(directory) / "heartbeat"),
                "HUNTER350_PROGRAM_LIBRARY_MAX_BACKOFF_SECONDS": "900",
            }),
        ):
            result = worker.run_worker(
                max_cycles=3,
                sleep_fn=waits.append,
                hunt_fn=hunt,
            )

        self.assertEqual(result, 0)
        self.assertEqual(waits, [60, 120])
        self.assertEqual(len(calls), 3)

    def test_manual_program_library_429_uses_program_library_backoff_not_provider_quota_backoff(self):
        waits = []
        calls = []

        def hunt():
            calls.append("cycle")
            if len(calls) == 1:
                raise ProgramLibraryError(
                    "Unable to retrieve configured public programs (failed: wickr:http_429).",
                    diagnostic_code="all_programs_unavailable",
                    diagnostic_detail="wickr:http_429",
                )
            return 0

        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(worker, "_run_startup_checks"),
            patch.object(worker, "_heartbeat_loop", side_effect=lambda stop: stop.wait()),
            patch.dict(os.environ, {
                "HUNTER350_WORKER_HEARTBEAT": str(Path(directory) / "heartbeat"),
                "HUNTER350_PROGRAM_LIBRARY_MAX_BACKOFF_SECONDS": "900",
                "HUNTER350_QUOTA_MAX_BACKOFF_SECONDS": "86400",
            }),
        ):
            worker.run_worker(
                max_cycles=2,
                sleep_fn=waits.append,
                hunt_fn=hunt,
            )

        self.assertEqual(waits, [60])

    def test_program_library_exception_detail_contains_only_fixed_codes(self):
        error = ProgramLibraryError(
            "manual program-library failed",
            diagnostic_code="http_503",
            diagnostic_detail="wickr:http_503",
        )
        self.assertEqual(
            worker._safe_exception_detail(error),
            "diagnostic=http_503; failed_seeds=wickr:http_503",
        )

    def test_worker_continues_after_non_quota_cycle_exception(self):
        calls = []

        def hunt():
            calls.append("cycle")
            if len(calls) == 1:
                raise RuntimeError("temporary internal failure")
            return 0

        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(worker, "_run_startup_checks"),
            patch.object(worker, "_heartbeat_loop", side_effect=lambda stop: stop.wait()),
            patch.dict("os.environ", {"HUNTER350_WORKER_HEARTBEAT": str(Path(directory) / "heartbeat")}),
        ):
            result = worker.run_worker(
                max_cycles=2,
                sleep_fn=lambda _seconds: None,
                hunt_fn=hunt,
            )

        self.assertEqual(result, 0)
        self.assertEqual(len(calls), 2)

    def test_explicit_scheduler_interval_cannot_create_long_idle_gap(self):
        waits = []

        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(worker, "_run_startup_checks"),
            patch.object(worker, "_heartbeat_loop", side_effect=lambda stop: stop.wait()),
            patch.dict("os.environ", {"HUNTER350_WORKER_HEARTBEAT": str(Path(directory) / "heartbeat")}),
        ):
            worker.run_worker(
                interval_seconds=86400,
                max_cycles=2,
                sleep_fn=waits.append,
                hunt_fn=lambda: 0,
            )

        self.assertEqual(waits, [5])

    def test_peak_delta_attributes_new_high_water_per_cycle(self):
        from hunter350.worker import _peak_delta_mb

        self.assertEqual(_peak_delta_mb(None, 488), None)
        self.assertEqual(_peak_delta_mb(488, 488), 0)
        self.assertEqual(_peak_delta_mb(300, 488), 188)
        self.assertEqual(_peak_delta_mb(488, 300), 0)
        self.assertEqual(_peak_delta_mb("unknown", 488), None)
        self.assertEqual(_peak_delta_mb(300, None), None)

    def test_memory_event_deltas_cover_baseline_saturation_and_resets(self):
        from hunter350.worker import _memory_event_deltas, _peak_delta_mb

        zero = {"max": 0, "high": 0, "oom": 0, "oom_kill": 0, "oom_group_kill": 0}
        # First cycle: startup baseline (zeroes) brackets cycle 1.
        after_cycle1 = {"max": 12, "high": 3, "oom": 0, "oom_kill": 0,
                        "oom_group_kill": 0}
        self.assertEqual(
            _memory_event_deltas(zero, after_cycle1),
            {"max": 12, "high": 3, "oom": 0, "oom_kill": 0, "oom_group_kill": 0})
        # Lifetime peak already saturated at the limit: peak delta is 0
        # even though pressure recurs — events.max delta carries it.
        self.assertEqual(_peak_delta_mb(488, 488), 0)
        after_cycle2 = {"max": 40, "high": 9, "oom": 0, "oom_kill": 0,
                        "oom_group_kill": 0}
        self.assertEqual(_memory_event_deltas(after_cycle1, after_cycle2)["max"], 28)
        # No baseline at all: unknown, never silently zero.
        self.assertEqual(
            _memory_event_deltas(None, after_cycle1),
            {key: None for key in
             ("max", "high", "oom", "oom_kill", "oom_group_kill")})
        # Missing counters in the current sample stay unknown per-key.
        partial = _memory_event_deltas(zero, {"max": 5})
        self.assertEqual(partial["max"], 5)
        self.assertIsNone(partial["oom_kill"])
        # Counter reset/restart inside the window: counts since reset.
        restarted = {"max": 2, "high": 0, "oom": 0, "oom_kill": 0,
                     "oom_group_kill": 0}
        self.assertEqual(_memory_event_deltas(after_cycle2, restarted)["max"], 2)
        # Non-integer / bool samples are unknown, not coerced.
        weird = _memory_event_deltas({"max": True, "high": "3"}, after_cycle1)
        self.assertIsNone(weird["max"])
        self.assertIsNone(weird["high"])
        self.assertEqual(_memory_event_deltas("junk", after_cycle1)["max"], None)

    def test_worker_releases_unused_process_memory_after_each_cycle(self):
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(worker, "_run_startup_checks"),
            patch.object(worker, "_heartbeat_loop", side_effect=lambda stop: stop.wait()),
            patch.object(worker, "release_process_memory", return_value=True) as reclaim,
            patch.dict("os.environ", {
                "HUNTER350_WORKER_HEARTBEAT": str(Path(directory) / "heartbeat"),
            }),
        ):
            worker.run_worker(
                max_cycles=2,
                sleep_fn=lambda _seconds: None,
                hunt_fn=lambda: 0,
            )

        self.assertEqual(reclaim.call_count, 2)

    def test_worker_lock_refuses_symlink_without_modifying_target(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "target.txt"
            target.write_text("preserve", encoding="utf-8")
            link = Path(directory) / "worker.lock"
            link.symlink_to(target)
            with patch.dict("os.environ", {"HUNTER350_WORKER_LOCK_PATH": str(link)}), self.assertRaises(OSError):
                worker._acquire_worker_lock()
            self.assertEqual(target.read_text(encoding="utf-8"), "preserve")

    def test_stalled_main_thread_does_not_refresh_worker_heartbeat(self):
        class StopAfterWait:
            stopped = False
            def is_set(self):
                return self.stopped
            def wait(self, _seconds):
                self.stopped = True
                return True
        with tempfile.TemporaryDirectory() as directory:
            heartbeat = Path(directory) / "worker.heartbeat"
            stop = StopAfterWait()
            with patch.dict("os.environ", {"HUNTER350_WORKER_HEARTBEAT": str(heartbeat)}), \
                 patch.object(worker, "_MAIN_PROGRESS", time.monotonic() - 1000), \
                 patch.object(worker, "_heartbeat_max_stall_seconds", return_value=300), \
                 patch.object(worker, "_log_cgroup_memory_snapshot"):
                worker._heartbeat_loop(stop)
            self.assertFalse(heartbeat.exists())

    def test_healthy_main_thread_refreshes_worker_heartbeat(self):
        class StopAfterWait:
            stopped = False
            def is_set(self):
                return self.stopped
            def wait(self, _seconds):
                self.stopped = True
                return True
        with tempfile.TemporaryDirectory() as directory:
            heartbeat = Path(directory) / "worker.heartbeat"
            stop = StopAfterWait()
            with patch.dict("os.environ", {"HUNTER350_WORKER_HEARTBEAT": str(heartbeat)}), \
                 patch.object(worker, "_MAIN_PROGRESS", time.monotonic()), \
                 patch.object(worker, "_heartbeat_max_stall_seconds", return_value=300), \
                 patch.object(worker, "_log_cgroup_memory_snapshot"):
                worker._heartbeat_loop(stop)
            self.assertTrue(heartbeat.exists())
    def test_heartbeat_rejects_fifo_without_blocking(self):
        class StopAfterWait:
            stopped = False
            def is_set(self):
                return self.stopped
            def wait(self, _seconds):
                self.stopped = True
                return True
        with tempfile.TemporaryDirectory() as directory:
            heartbeat = Path(directory) / "worker.heartbeat"
            os.mkfifo(heartbeat)
            stop = StopAfterWait()
            with patch.dict("os.environ", {"HUNTER350_WORKER_HEARTBEAT": str(heartbeat)}), \
                 patch.object(worker, "_MAIN_PROGRESS", time.monotonic()), \
                 patch.object(worker, "_heartbeat_max_stall_seconds", return_value=300), \
                 patch.object(worker, "_log_cgroup_memory_snapshot"):
                worker._heartbeat_loop(stop)
            self.assertTrue(stat.S_ISFIFO(heartbeat.stat().st_mode))
    def test_runtime_identity_covers_security_critical_modules(self):
        seen = []
        original = Path.read_bytes

        def tracked_read(path):
            seen.append(path.name)
            return original(path)

        with patch.object(Path, "read_bytes", tracked_read):
            identity = worker._runtime_build_identity()

        self.assertEqual(len(identity["source_sha256"]), 64)
        self.assertTrue({
            "scope.py", "scope_guard.py", "nuclei_runner.py",
            "autonomous_validation.py", "browser.py", "upstream_tools.py",
            "rate_policy.py", "safe_http.py", "registration.py",
            "registration_discovery.py", "account_access.py", "ssrf_validation.py",
            "account_vault.py", "resource_guard.py", "capability_audit.py",
            "chain_executor.py", "class_proof_contracts.py", "reporting.py", "self_evolution.py",
            "research_knowledge.py", "email_outbox.py", "evidence_pipeline.py",
            "evidence_provenance.py",
        }.issubset(set(seen)))

    def test_nuclei_stage_requires_explicit_opt_in_and_executor(self):
        from hunter350.autonomous import _nuclei_stage_enabled

        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(_nuclei_stage_enabled())
        for value in ("false", "true", "1", "yes", "on"):
            with self.subTest(value=value), patch.dict(
                os.environ, {"HUNTER350_NUCLEI_REMOTE_ENABLED": value}, clear=True
            ):
                self.assertFalse(_nuclei_stage_enabled())
        with patch.dict(os.environ, {
            "HUNTER350_NUCLEI_ENABLED": "true",
            "HUNTER350_NUCLEI_REMOTE_ENABLED": "true",
            "HUNTER350_GITHUB_TOKEN": "test-token",
            "HUNTER350_HEAVY_RESULT_KEY": "test-result-key",
        }, clear=True):
            self.assertTrue(_nuclei_stage_enabled())

    def test_docker_image_enables_remote_nuclei_without_bundling_local_binary(self):
        dockerfile = Path(__file__).resolve().parents[1] / "Dockerfile"
        source = dockerfile.read_text(encoding="utf-8")

        self.assertIn("HUNTER350_NUCLEI_ENABLED=true", source)
        self.assertNotIn("projectdiscovery/nuclei/releases", source)
        self.assertNotIn("NUCLEI_TEMPLATES_DIR", source)
        self.assertNotIn("NUCLEI_VERSION", source)

    def test_entrypoint_preserves_shared_storage_without_creating_nuclei_directories(self):
        entrypoint = Path(__file__).resolve().parents[1] / "docker-entrypoint.sh"
        source = entrypoint.read_text(encoding="utf-8")

        self.assertIn("OWNERSHIP_MARKER=/data/.hunter350-ownership-v1", source)
        self.assertIn("RUNTIME_CONFIG_DIR=/data/.config", source)
        self.assertIn("RUNTIME_CACHE_DIR=/data/.cache", source)
        self.assertIn('export HOME=/data', source)
        self.assertIn('export XDG_CONFIG_HOME="$RUNTIME_CONFIG_DIR"', source)
        self.assertIn('export XDG_CACHE_HOME="$RUNTIME_CACHE_DIR"', source)
        self.assertIn('chown -h 10001:10001 /data', source)
        self.assertIn('chown -hR 10001:10001 /data', source)
        self.assertIn('for worker_file in /data/worker.heartbeat /data/worker.lock; do', source)
        self.assertIn('find /data -xdev \\( -type f -o -type l \\) -links +1 -print -quit', source)
        self.assertLess(source.index("HARDLINK_PATH="), source.index("chown -hR 10001:10001 /data"))
        self.assertLess(source.index("HARDLINK_PATH="), source.index("chown -h 10001:10001 /data/custom_payloads.json"))
        self.assertIn('worker runtime files must be regular files', source)
        self.assertIn('if [ -L \"$runtime_dir\" ]', source)
        self.assertIn('\"${VAULT_PATH}.recovery.lock\" \"${VAULT_PATH}.lock\"', source)
        self.assertIn('mktemp "$1/.hunter350-write-test.XXXXXX"', source)
        self.assertIn('"${HUNTER350_NUCLEI_ENABLED:-true}"', source)
        self.assertIn("nuclei_configured=$NUCLEI_CONFIGURED", source)
        self.assertIn("1|true|yes|on)", source)
        self.assertIn("0|false|no|off)", source)
        self.assertIn("*) NUCLEI_CONFIGURED=INVALID", source)
        self.assertNotIn("NUCLEI_STATE_DIR", source)
        self.assertNotIn("NUCLEI_VALIDATION_DIR", source)
        self.assertNotIn("/data/nuclei-templates", source)
        self.assertNotIn('chown -R ', source)
        self.assertLess(
            source.index('chown -hR 10001:10001 "$runtime_dir"'),
            source.index('exec gosu 10001:10001 "$@"'),
        )

    def test_procfile_starts_the_continuous_worker(self):
        procfile = Path(__file__).resolve().parents[1] / "Procfile"
        self.assertEqual(
            procfile.read_text(encoding="utf-8").strip(),
            "worker: python -m hunter350 --worker",
        )

    def test_default_scheduler_yield_is_sixty_seconds(self):
        with patch.dict("os.environ", {}, clear=True):
            self.assertEqual(worker._interval_seconds(), 60)

    def test_scheduler_interval_is_configurable_but_bounded(self):
        for raw, expected in (("1", 30), ("120", 120), ("9999", 300), ("invalid", 60)):
            with self.subTest(raw=raw), patch.dict("os.environ", {"HUNTER350_WORKER_INTERVAL_SECONDS": raw}):
                self.assertEqual(worker._interval_seconds(), expected)


if __name__ == "__main__":
    unittest.main()