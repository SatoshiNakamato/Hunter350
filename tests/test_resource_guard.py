"""Resource guard: defer heavy stages under container memory/CPU pressure."""
import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from hunter350 import resource_guard


class _FakeCgroup:
    def __init__(self, root: Path):
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)

    def set_memory(self, current_mb: int, limit_mb: int | None):
        (self.root / "memory.current").write_text(
            str(current_mb * 1024 * 1024), encoding="utf-8"
        )
        (self.root / "memory.max").write_text(
            "max" if limit_mb is None else str(limit_mb * 1024 * 1024),
            encoding="utf-8",
        )

    def set_cpu(self, usage_usec: int):
        (self.root / "cpu.stat").write_text(
            f"usage_usec {usage_usec}\nuser_usec 0\nsystem_usec 0\n",
            encoding="utf-8",
        )

    def set_reclaimable(self, *, inactive_file_mb: int = 0, slab_reclaimable_mb: int = 0):
        (self.root / "memory.stat").write_text(
            f"inactive_file {inactive_file_mb * 1024 * 1024}\n"
            f"slab_reclaimable {slab_reclaimable_mb * 1024 * 1024}\n",
            encoding="utf-8",
        )


class ResourceGuardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.cgroup = _FakeCgroup(Path(self.temp.name))
        resource_guard.reset_resource_guard_state()

    def tearDown(self):
        self.temp.cleanup()
        resource_guard.reset_resource_guard_state()

    def _env(self, **overrides):
        env = {
            "HUNTER350_CGROUP_ROOT": self.temp.name,
            "HUNTER350_RESOURCE_GUARD_MEMORY_CEILING_MB": "500",
            "HUNTER350_RESOURCE_GUARD_MEMORY_FLOOR_MB": "32",
            "HUNTER350_RESOURCE_GUARD_CPU_CEILING": "0.20",
            "HUNTER350_RESOURCE_GUARD_COOLDOWN_SECONDS": "30",
        }
        env.update({key: str(value) for key, value in overrides.items()})
        return env

    def test_memory_snapshot_reads_cgroup_v2(self):
        self.cgroup.set_memory(current_mb=480, limit_mb=512)
        with patch.dict(os.environ, self._env()):
            snapshot = resource_guard.memory_snapshot()
        self.assertEqual(snapshot["current_mb"], 480)
        self.assertEqual(snapshot["limit_mb"], 512)
        self.assertEqual(snapshot["available_mb"], 32)
        self.assertEqual(snapshot["effective_available_mb"], 32)

    def test_memory_snapshot_exposes_peak_and_oom_kill_counters(self):
        self.cgroup.set_memory(current_mb=420, limit_mb=512)
        (self.cgroup.root / "memory.peak").write_text(
            str(490 * 1024 * 1024), encoding="utf-8"
        )
        (self.cgroup.root / "memory.events").write_text(
            "low 0\nhigh 2\nmax 1\noom 1\noom_kill 1\noom_group_kill 0\n",
            encoding="utf-8",
        )
        with patch.dict(os.environ, self._env()):
            snapshot = resource_guard.memory_snapshot()
        self.assertEqual(snapshot["memory_peak_mb"], 490)
        self.assertEqual(snapshot["memory_events"]["oom_kill"], 1)
        self.assertEqual(snapshot["memory_events"]["oom"], 1)

    def test_reclaimable_cache_is_credited_conservatively_but_raw_usage_is_preserved(self):
        self.cgroup.set_memory(current_mb=423, limit_mb=488)
        self.cgroup.set_reclaimable(inactive_file_mb=120, slab_reclaimable_mb=8)
        with patch.dict(os.environ, self._env()):
            snapshot = resource_guard.memory_snapshot()
        self.assertEqual(snapshot["current_mb"], 423)
        self.assertEqual(snapshot["available_mb"], 65)
        self.assertEqual(snapshot["reclaimable_mb"], 128)
        self.assertEqual(snapshot["effective_current_mb"], 327)
        self.assertEqual(snapshot["effective_available_mb"], 161)

    def test_reclaimable_cache_does_not_hide_anonymous_memory_pressure(self):
        self.cgroup.set_memory(current_mb=480, limit_mb=512)
        self.cgroup.set_reclaimable(inactive_file_mb=20)
        with patch.dict(os.environ, self._env(
            HUNTER350_RESOURCE_GUARD_MEMORY_CEILING_MB=450,
        )):
            deferred, reason = resource_guard.heavy_stage_deferred("browser_recon")
        self.assertTrue(deferred)
        self.assertIn("memory=465MB(raw=480MB)", reason)

    def test_missing_cgroup_current_does_not_subtract_or_use_host_headroom(self):
        # A known container limit with an unreadable current value must remain
        # unknown; host MemAvailable is not a safe proxy for cgroup headroom.
        (self.cgroup.root / "memory.max").write_text(
            str(512 * 1024 * 1024), encoding="utf-8"
        )
        with patch.dict(os.environ, self._env()), \
             patch("hunter350.resource_guard._meminfo_available_mb", return_value=400):
            snapshot = resource_guard.memory_snapshot()
        self.assertIsNone(snapshot["current_mb"])
        self.assertEqual(snapshot["limit_mb"], 512)
        self.assertIsNone(snapshot["available_mb"])

    def test_high_memory_usage_defers_the_stage_with_a_cooldown(self):
        self.cgroup.set_memory(current_mb=505, limit_mb=512)
        with patch.dict(os.environ, self._env()):
            deferred, reason = resource_guard.heavy_stage_deferred("nuclei")
        self.assertTrue(deferred)
        self.assertIn("memory=505MB", reason)
        # The cooldown caches the decision without re-sampling.
        with patch.dict(os.environ, self._env()), \
             patch.object(resource_guard, "measure_pressure",
                          side_effect=AssertionError("must not re-sample")):
            deferred_again, cached_reason = resource_guard.heavy_stage_deferred("nuclei")
        self.assertTrue(deferred_again)
        self.assertEqual(cached_reason, reason)
        # A different stage is sampled independently.
        self.cgroup.set_memory(current_mb=100, limit_mb=512)
        with patch.dict(os.environ, self._env()):
            other_deferred, _other = resource_guard.heavy_stage_deferred("browser_recon")
        self.assertFalse(other_deferred)

    def test_raw_cgroup_headroom_defers_even_when_reclaimable_cache_looks_available(self):
        # Match the production failure shape: cgroup usage is at its 488 MB
        # limit, while cache discounting makes effective headroom look safe.
        self.cgroup.set_memory(current_mb=488, limit_mb=488)
        self.cgroup.set_reclaimable(inactive_file_mb=100, slab_reclaimable_mb=8)
        with patch.dict(os.environ, self._env(
            HUNTER350_RESOURCE_GUARD_MEMORY_CEILING_MB=0,
            HUNTER350_RESOURCE_GUARD_MEMORY_FLOOR_MB=128,
        )):
            deferred, reason = resource_guard.heavy_stage_deferred("browser_recon")
        self.assertTrue(deferred)
        self.assertIn("memory_available=0MB<floor=128MB", reason)

    def test_low_free_memory_defers_even_below_the_ceiling(self):
        self.cgroup.set_memory(current_mb=470, limit_mb=512)
        with patch.dict(os.environ, self._env(
            HUNTER350_RESOURCE_GUARD_MEMORY_CEILING_MB=0,
            HUNTER350_RESOURCE_GUARD_MEMORY_FLOOR_MB=60,
        )):
            deferred, reason = resource_guard.heavy_stage_deferred("nuclei")
        self.assertTrue(deferred)
        self.assertIn("memory_available=42MB", reason)

    def test_low_free_memory_defers_browser_under_small_worker_default(self):
        self.cgroup.set_memory(current_mb=472, limit_mb=512)
        env = self._env()
        env.pop("HUNTER350_RESOURCE_GUARD_MEMORY_CEILING_MB")
        env.pop("HUNTER350_RESOURCE_GUARD_MEMORY_FLOOR_MB")
        env.pop("HUNTER350_RESOURCE_GUARD_CPU_CEILING")
        with patch.dict(os.environ, env, clear=True):
            deferred, reason = resource_guard.heavy_stage_deferred("browser_recon")
        self.assertTrue(deferred)
        self.assertIn("memory_available=40MB<floor=64MB", reason)


    def test_production_headroom_reserve_uses_one_consistent_available_memory_floor(self):
        self.cgroup.set_memory(current_mb=417, limit_mb=512)
        with patch.dict(os.environ, self._env(
            HUNTER350_RESOURCE_GUARD_MEMORY_CEILING_MB=0,
            HUNTER350_RESOURCE_GUARD_MEMORY_FLOOR_MB=96,
            HUNTER350_RESOURCE_GUARD_CPU_CEILING=0,
        )):
            deferred, reason = resource_guard.heavy_stage_deferred("browser_recon")
        self.assertTrue(deferred)
        self.assertIn("memory_available=95MB<floor=96MB", reason)
        self.cgroup.set_memory(current_mb=416, limit_mb=512)
        resource_guard.reset_resource_guard_state()
        with patch.dict(os.environ, self._env(
            HUNTER350_RESOURCE_GUARD_MEMORY_CEILING_MB=0,
            HUNTER350_RESOURCE_GUARD_MEMORY_FLOOR_MB=96,
            HUNTER350_RESOURCE_GUARD_CPU_CEILING=0,
        )):
            deferred_at_floor, reason_at_floor = resource_guard.heavy_stage_deferred("browser_recon")
        self.assertFalse(deferred_at_floor, reason_at_floor)

    def test_cpu_spike_defers_and_zero_ceilings_disable_all_checks(self):
        self.cgroup.set_memory(current_mb=100, limit_mb=512)
        # Seed the sample so elapsed wall time is deterministic: 3s CPU over
        # a 10s window = 0.3 of one core, above the 0.20 ceiling.
        resource_guard._CPU_SAMPLE.update({"usage_usec": 1_000_000, "wall": 1000.0})
        self.cgroup.set_cpu(1_000_000 + 3_000_000)
        with patch.dict(os.environ, self._env()), \
             patch("hunter350.resource_guard.time.monotonic", return_value=1010.0):
            deferred, reason = resource_guard.heavy_stage_deferred("browser_recon")
        self.assertTrue(deferred)
        self.assertIn("cpu=", reason)
        resource_guard.reset_resource_guard_state()
        with patch.dict(os.environ, self._env(
            HUNTER350_RESOURCE_GUARD_MEMORY_CEILING_MB=0,
            HUNTER350_RESOURCE_GUARD_MEMORY_FLOOR_MB=0,
            HUNTER350_RESOURCE_GUARD_CPU_CEILING=0,
        )):
            self.cgroup.set_memory(current_mb=511, limit_mb=512)
            self.cgroup.set_cpu(9_000_000)
            deferred_disabled, _ = resource_guard.heavy_stage_deferred("nuclei")
        self.assertFalse(deferred_disabled)

    def test_near_quota_cpu_usage_does_not_starve_small_worker(self):
        self.cgroup.set_memory(current_mb=100, limit_mb=512)
        resource_guard._CPU_SAMPLE.update({"usage_usec": 1_000_000, "wall": 1000.0})
        self.cgroup.set_cpu(1_000_000 + 1_900_000)
        env = self._env()
        env.pop("HUNTER350_RESOURCE_GUARD_CPU_CEILING")
        with (
            patch.dict(os.environ, env, clear=True),
            patch("hunter350.resource_guard.time.monotonic", return_value=1010.0),
        ):
            deferred, reason = resource_guard.heavy_stage_deferred("nuclei")
        self.assertFalse(deferred, reason)

    def test_heavy_stage_reclaims_process_memory_before_sampling(self):
        self.cgroup.set_memory(current_mb=100, limit_mb=512)
        with patch.dict(os.environ, self._env()):
            with patch("hunter350.resource_guard.release_process_memory") as reclaim:
                deferred, reason = resource_guard.heavy_stage_deferred("browser_recon")
        reclaim.assert_called_once_with()
        self.assertFalse(deferred, reason)

    def test_default_guard_has_no_arbitrary_memory_or_cpu_ceiling(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(resource_guard.memory_ceiling_mb(), 0)
            self.assertEqual(resource_guard.cpu_ceiling(), 0.0)
            self.assertEqual(resource_guard.memory_floor_mb(), 64)

    def test_stage_resource_sample_records_wall_cpu_and_memory(self):
        snapshots = [
            {"current_mb": 100, "memory_peak_mb": 120, "memory_events": {}},
            {"current_mb": 110, "memory_peak_mb": 130, "memory_events": {"oom_kill": 0}},
        ]
        output = io.StringIO()
        with (
            patch.object(resource_guard, "_cpu_stat_now", side_effect=[1_000_000, 2_000_000]),
            patch.object(resource_guard, "memory_snapshot", side_effect=snapshots),
            patch.object(resource_guard.time, "monotonic", side_effect=[10.0, 11.0]),
            redirect_stdout(output),
        ):
            with resource_guard.stage_resource_sample("browser/recon"):
                pass
        rendered = output.getvalue()
        self.assertIn("stage=browser_recon", rendered)
        self.assertIn("elapsed_seconds=1.00", rendered)
        self.assertIn("cpu_cores=1.0", rendered)
        self.assertIn("cgroup_start_mb=100", rendered)
        self.assertIn("cgroup_end_mb=110", rendered)

    def test_healthy_worker_never_defers(self):
        self.cgroup.set_memory(current_mb=180, limit_mb=512)
        # 0.1s CPU over a 10s window = 0.01 of one core, far below the ceiling.
        resource_guard._CPU_SAMPLE.update({"usage_usec": 500_000, "wall": 2000.0})
        self.cgroup.set_cpu(500_000 + 100_000)
        with patch.dict(os.environ, self._env()), \
             patch("hunter350.resource_guard.time.monotonic", return_value=2010.0):
            deferred, _reason = resource_guard.heavy_stage_deferred("nuclei")
        self.assertFalse(deferred)

    def test_missing_cgroup_files_degrade_to_no_deferral(self):
        with patch.dict(os.environ, self._env()):
            deferred, reason = resource_guard.heavy_stage_deferred("nuclei")
        self.assertFalse(deferred)
        self.assertEqual(reason, "")
        snapshot = resource_guard.memory_snapshot()
        self.assertIsNone(snapshot["current_mb"])

    def test_cooldown_expires_and_the_stage_is_retried(self):
        self.cgroup.set_memory(current_mb=505, limit_mb=512)
        with patch.dict(os.environ, self._env()):
            resource_guard.heavy_stage_deferred("nuclei")
        self.cgroup.set_memory(current_mb=120, limit_mb=512)
        clock = [resource_guard.time.monotonic() + 31.0]
        with patch.dict(os.environ, self._env(
            HUNTER350_RESOURCE_GUARD_COOLDOWN_SECONDS=30,
        )), patch("hunter350.resource_guard.time.monotonic",
                  side_effect=lambda: clock[0]):
            deferred, _reason = resource_guard.heavy_stage_deferred("nuclei")
        self.assertFalse(deferred)


if __name__ == "__main__":
    unittest.main()
