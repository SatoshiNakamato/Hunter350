"""Resource guard: defer heavy stages under container memory/CPU pressure."""
import io
import os
import tempfile
import threading
import time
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

    def set_reclaimable(
        self, *, inactive_file_mb: int = 0, active_file_mb: int = 0,
        file_mb: int = 0, shmem_mb: int = 0, slab_reclaimable_mb: int = 0,
    ):
        (self.root / "memory.stat").write_text(
            f"file {file_mb * 1024 * 1024}\n"
            f"active_file {active_file_mb * 1024 * 1024}\n"
            f"inactive_file {inactive_file_mb * 1024 * 1024}\n"
            f"shmem {shmem_mb * 1024 * 1024}\n"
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

    def _set_full_stat(self, *, anon_mb=0, active_file_mb=0, inactive_file_mb=0,
                       file_mb=None, shmem_mb=0, kernel_mb=0, slab_reclaimable_mb=0):
        if file_mb is None:
            file_mb = active_file_mb + inactive_file_mb
        (self.cgroup.root / "memory.stat").write_text(
            f"anon {anon_mb * 1024 * 1024}\n"
            f"file {file_mb * 1024 * 1024}\n"
            f"active_file {active_file_mb * 1024 * 1024}\n"
            f"inactive_file {inactive_file_mb * 1024 * 1024}\n"
            f"shmem {shmem_mb * 1024 * 1024}\n"
            f"kernel {kernel_mb * 1024 * 1024}\n"
            f"slab_reclaimable {slab_reclaimable_mb * 1024 * 1024}\n",
            encoding="utf-8",
        )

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

    def test_memory_snapshot_reads_cgroup_pressure_stall_information(self):
        self.cgroup.set_memory(current_mb=420, limit_mb=512)
        (self.cgroup.root / "memory.pressure").write_text(
            "some avg10=21.50 avg60=3.20 avg300=1.10 total=12345\n"
            "full avg10=5.25 avg60=0.50 avg300=0.10 total=6789\n",
            encoding="utf-8",
        )
        with patch.dict(os.environ, self._env()):
            snapshot = resource_guard.memory_snapshot()
        self.assertEqual(snapshot["memory_pressure"]["some_avg10"], 21.5)
        self.assertEqual(snapshot["memory_pressure"]["full_avg10"], 5.25)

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

    def test_snapshot_reports_file_cache_and_shmem_without_crediting_active_cache(self):
        self.cgroup.set_memory(current_mb=480, limit_mb=488)
        self.cgroup.set_reclaimable(
            file_mb=397, active_file_mb=300, inactive_file_mb=90, shmem_mb=7,
        )
        with patch.dict(os.environ, self._env()):
            snapshot = resource_guard.memory_snapshot()
        self.assertEqual(snapshot["file_cache_mb"], 397)
        self.assertEqual(snapshot["active_file_mb"], 300)
        self.assertEqual(snapshot["inactive_file_mb"], 90)
        self.assertEqual(snapshot["shmem_mb"], 7)
        self.assertEqual(snapshot["slab_reclaimable_mb"], 0)
        self.assertEqual(snapshot["memory_stat_mb"]["active_file"], 300)
        self.assertEqual(snapshot["memory_stat_mb"]["slab_reclaimable"], 0)
        # Shared memory/tmpfs is excluded from ordinary reclaimable page cache.
        self.assertEqual(snapshot["reclaimable_mb"], 83)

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
            deferred, reason = resource_guard.heavy_stage_deferred("browser_recon")
        self.assertIsNone(snapshot["current_mb"])
        self.assertEqual(snapshot["limit_mb"], 512)
        self.assertIsNone(snapshot["available_mb"])
        self.assertTrue(deferred)
        self.assertIn("cgroup_current_unavailable", reason)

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

    def test_browser_pre_admission_accepts_the_observed_cache_heavy_headroom(self):
        # Production log: 227 MB raw and 364 MB effective headroom.
        self.cgroup.set_memory(current_mb=261, limit_mb=488)
        self.cgroup.set_reclaimable(inactive_file_mb=182)
        with patch.dict(os.environ, self._env(
            HUNTER350_RESOURCE_GUARD_MEMORY_CEILING_MB=220,
            HUNTER350_RESOURCE_GUARD_MEMORY_FLOOR_MB=256,
            HUNTER350_RESOURCE_GUARD_RAW_MEMORY_FLOOR_MB=256,
            HUNTER350_RESOURCE_GUARD_CPU_CEILING=0,
        )):
            deferred, reason = resource_guard.heavy_stage_deferred(
                "browser_recon", raw_floor_mb=224,
            )
        self.assertFalse(deferred, reason)

    def test_browser_pre_admission_still_rejects_headroom_below_hard_reserve(self):
        # Working-set heavy: the 224 MB reserve is measured above the
        # resident working set (~380 MB), leaving only ~108 MB.
        self.cgroup.set_memory(current_mb=420, limit_mb=488)
        self._set_full_stat(
            anon_mb=330, active_file_mb=30, inactive_file_mb=25,
            shmem_mb=0, kernel_mb=20, slab_reclaimable_mb=0,
        )
        with patch.dict(os.environ, self._env(
            HUNTER350_RESOURCE_GUARD_MEMORY_CEILING_MB=220,
            HUNTER350_RESOURCE_GUARD_MEMORY_FLOOR_MB=256,
            HUNTER350_RESOURCE_GUARD_RAW_MEMORY_FLOOR_MB=256,
            HUNTER350_RESOURCE_GUARD_CPU_CEILING=0,
        )):
            deferred, reason = resource_guard.heavy_stage_deferred(
                "browser_recon", raw_floor_mb=224,
            )
        self.assertTrue(deferred)
        self.assertIn("raw_floor=224MB", reason)

    def test_production_cache_heavy_sample_admits_browser_with_raw_safety_reserve(self):
        # Reproduce the worker sample: 244 MB raw usage, 168 MB inactive
        # file cache, and 244 MB raw headroom. The configured 220/256 soft
        # thresholds should use conservative cache-adjusted accounting, while
        # a separate 64 MB raw reserve remains mandatory.
        self.cgroup.set_memory(current_mb=244, limit_mb=488)
        self.cgroup.set_reclaimable(
            inactive_file_mb=168, active_file_mb=22, file_mb=185,
            slab_reclaimable_mb=2,
        )
        with patch.dict(os.environ, self._env(
            HUNTER350_RESOURCE_GUARD_MEMORY_CEILING_MB=220,
            HUNTER350_RESOURCE_GUARD_MEMORY_FLOOR_MB=256,
            HUNTER350_RESOURCE_GUARD_RAW_MEMORY_FLOOR_MB=64,
        )):
            deferred, reason = resource_guard.heavy_stage_deferred("browser_recon")
        self.assertFalse(deferred)
        self.assertEqual(reason, "")

    def test_working_set_headroom_below_emergency_reserve_defers(self):
        # Even with 100 MB of inactive file cache present, a ~383 MB
        # resident working set leaves only ~105 MB above it -- below the
        # emergency reserve a heavy stage must keep. Cache credit must
        # never hide a working set that already fills the container.
        self.cgroup.set_memory(current_mb=488, limit_mb=488)
        self._set_full_stat(
            anon_mb=360, active_file_mb=8, inactive_file_mb=100,
            shmem_mb=0, kernel_mb=15, slab_reclaimable_mb=8,
        )
        with patch.dict(os.environ, self._env(
            HUNTER350_RESOURCE_GUARD_MEMORY_CEILING_MB=0,
            HUNTER350_RESOURCE_GUARD_MEMORY_FLOOR_MB=64,
            HUNTER350_RESOURCE_GUARD_CPU_CEILING=0,
        )):
            deferred, reason = resource_guard.heavy_stage_deferred(
                "browser_recon", raw_floor_mb=192,
            )
        self.assertTrue(deferred)
        self.assertIn("raw_floor=192MB", reason)

    def test_northflank_observed_headroom_defers_heavy_work(self):
        # Reproduce the supplied production sample under the default
        # thresholds: 396 MB file cache (174 MB of it active) plus the
        # resident working set leaves the cache-adjusted headroom below
        # the 256 MB floor, so heavy work still defers before launch.
        self.cgroup.set_memory(current_mb=450, limit_mb=488)
        self._set_full_stat(
            anon_mb=34, active_file_mb=174, inactive_file_mb=222,
            file_mb=396, shmem_mb=0, kernel_mb=20, slab_reclaimable_mb=32,
        )
        with patch.dict(os.environ, self._env(
            HUNTER350_RESOURCE_GUARD_MEMORY_CEILING_MB=220,
            HUNTER350_RESOURCE_GUARD_MEMORY_FLOOR_MB=256,
            HUNTER350_RESOURCE_GUARD_RAW_MEMORY_FLOOR_MB=256,
            HUNTER350_RESOURCE_GUARD_CPU_CEILING=0,
        )):
            deferred, reason = resource_guard.heavy_stage_deferred("browser_recon")
        self.assertTrue(deferred)
        self.assertIn("floor=256MB", reason)

    def test_cache_heavy_post_scan_sample_admits_browser_recon_stage(self):
        # Production pattern after surface discovery: raw headroom is only
        # 133 MB because ~190 MB of inactive page cache is charged to
        # memory.current, while the working set (anon+active+kernel) is
        # ~145 MB and cache-adjusted headroom is ~279 MB. The kernel
        # reclaims inactive cache on demand, so the 192 MB emergency
        # reserve must be measured above the working set, not above raw
        # usage -- otherwise the browser is deferred every cycle after
        # any I/O-heavy stage and coverage can never complete.
        self.cgroup.set_memory(current_mb=355, limit_mb=488)
        self._set_full_stat(
            anon_mb=120, active_file_mb=15, inactive_file_mb=190,
            shmem_mb=0, kernel_mb=10, slab_reclaimable_mb=5,
        )
        with patch.dict(os.environ, self._env(
            HUNTER350_RESOURCE_GUARD_MEMORY_CEILING_MB=220,
            HUNTER350_RESOURCE_GUARD_MEMORY_FLOOR_MB=256,
            HUNTER350_RESOURCE_GUARD_RAW_MEMORY_FLOOR_MB=256,
            HUNTER350_RESOURCE_GUARD_CPU_CEILING=0,
        )):
            deferred, reason = resource_guard.heavy_stage_deferred(
                "browser_recon", raw_floor_mb=192,
            )
        self.assertFalse(deferred, reason)

    def test_working_set_heavy_sample_still_defers_heavy_stage(self):
        # Same envelope, opposite composition: anonymous working set alone
        # leaves almost no headroom. The reserve must still defer.
        self.cgroup.set_memory(current_mb=450, limit_mb=488)
        self._set_full_stat(
            anon_mb=330, active_file_mb=60, inactive_file_mb=20,
            shmem_mb=0, kernel_mb=64, slab_reclaimable_mb=0,
        )
        with patch.dict(os.environ, self._env(
            HUNTER350_RESOURCE_GUARD_MEMORY_CEILING_MB=220,
            HUNTER350_RESOURCE_GUARD_MEMORY_FLOOR_MB=256,
            HUNTER350_RESOURCE_GUARD_RAW_MEMORY_FLOOR_MB=256,
            HUNTER350_RESOURCE_GUARD_CPU_CEILING=0,
        )):
            deferred, reason = resource_guard.heavy_stage_deferred(
                "browser_recon", raw_floor_mb=192,
            )
        self.assertTrue(deferred, reason)
        self.assertIn("raw_floor=192MB", reason)

    def test_shared_slot_admission_credits_reclaimable_cache(self):
        # Raw headroom is 68 MB (< 96 MB shared floor) only because of
        # inactive page cache; working-set headroom is ~300 MB. A shared
        # stage must not stall waiting for memory that only the kernel
        # can reclaim from cache.
        self.cgroup.set_memory(current_mb=420, limit_mb=488)
        self._set_full_stat(
            anon_mb=150, active_file_mb=20, inactive_file_mb=200,
            shmem_mb=0, kernel_mb=15, slab_reclaimable_mb=4,
        )
        with patch.dict(os.environ, {"HUNTER350_CGROUP_ROOT": self.temp.name}):
            coordinator = resource_guard._StageCoordinator()
            self.assertTrue(coordinator._shared_memory_admitted())

    def test_working_set_excludes_reclaimable_slab_inside_kernel(self):
        # cgroup v2 reports slab_reclaimable as a component of the "kernel"
        # counter (kernel >= slab >= slab_reclaimable). Reclaimable slab is
        # shrinkable under pressure just like inactive file cache, so the
        # resident kernel component is kernel - slab_reclaimable; the
        # unreclaimable remainder stays charged.
        self.cgroup.set_memory(current_mb=355, limit_mb=488)
        self._set_full_stat(
            anon_mb=120, active_file_mb=15, inactive_file_mb=190,
            shmem_mb=0, kernel_mb=90, slab_reclaimable_mb=80,
        )
        with patch.dict(os.environ, self._env()):
            snapshot = resource_guard.memory_snapshot()
        # 120 anon + 15 active + 0 shmem + (90 - 80) resident kernel.
        self.assertEqual(snapshot["working_set_mb"], 145)
        self.assertEqual(resource_guard.memory_headroom_mb(snapshot), 488 - 145)
        # Derivation from memory_stat_mb alone must agree.
        derived = {"memory_stat_mb": snapshot["memory_stat_mb"]}
        self.assertEqual(resource_guard.working_set_mb(derived), 145)

    def test_working_set_clamps_reclaimable_slab_to_kernel_component(self):
        # Inconsistent counters (slab_reclaimable > kernel) must clamp the
        # kernel component at zero, never subtract from other components.
        snapshot = {
            "memory_stat_mb": {
                "anon": 100, "active_file": 10, "shmem": 5, "kernel": 20,
                "slab_reclaimable": 32,
            },
        }
        self.assertEqual(resource_guard.working_set_mb(snapshot), 115)

    def test_working_set_counts_full_kernel_without_slab_reclaimable(self):
        # Older kernels/fixtures may omit slab_reclaimable: stay conservative
        # and charge the whole kernel counter.
        snapshot = {
            "memory_stat_mb": {
                "anon": 100, "active_file": 10, "shmem": 5, "kernel": 20,
            },
        }
        self.assertEqual(resource_guard.working_set_mb(snapshot), 135)

    def test_shmem_is_not_credited_as_reclaimable_file_cache(self):
        self.cgroup.set_memory(current_mb=488, limit_mb=488)
        self.cgroup.set_reclaimable(inactive_file_mb=100, shmem_mb=100)
        with patch.dict(os.environ, self._env(
            HUNTER350_RESOURCE_GUARD_MEMORY_CEILING_MB=0,
            HUNTER350_RESOURCE_GUARD_MEMORY_FLOOR_MB=64,
        )):
            deferred, reason = resource_guard.heavy_stage_deferred("browser_recon")
        self.assertTrue(deferred)
        self.assertIn("memory_available=0MB<floor=64MB", reason)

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
        self.assertIn("memory_available=40MB<floor=256MB", reason)


    def test_production_headroom_reserve_defers_heavy_work_before_browser_launch(self):
        # On a 512 MB service, keep at least half the cgroup limit free before
        # launching Chromium or other memory-heavy subprocesses.
        self.cgroup.set_memory(current_mb=280, limit_mb=512)
        with patch.dict(os.environ, self._env(
            HUNTER350_RESOURCE_GUARD_MEMORY_CEILING_MB=220,
            HUNTER350_RESOURCE_GUARD_MEMORY_FLOOR_MB=256,
        )):
            deferred, reason = resource_guard.heavy_stage_deferred("browser_recon")
        self.assertTrue(deferred)
        self.assertIn("memory=280MB>=ceiling=220MB", reason)
        self.assertIn("memory_available=232MB<floor=256MB", reason)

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
            HUNTER350_RESOURCE_GUARD_RAW_MEMORY_FLOOR_MB=0,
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
        with patch.dict(os.environ, self._env()), patch("hunter350.resource_guard.release_process_memory") as reclaim:
            deferred, reason = resource_guard.heavy_stage_deferred("browser_recon")
        reclaim.assert_called_once_with()
        self.assertFalse(deferred, reason)

    def test_default_guard_reserves_memory_for_heavy_subprocesses(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(resource_guard.memory_ceiling_mb(), 220)
            self.assertEqual(resource_guard.cpu_ceiling(), 0.0)
            self.assertEqual(resource_guard.memory_floor_mb(), 256)
            self.assertEqual(resource_guard.raw_memory_floor_mb(), 256)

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
        # Use a dedicated nonexistent cgroup root. The Docker/CI host may expose
        # real cgroup files even when this fixture directory is empty.
        missing_root = str(Path(self.temp.name) / "missing-cgroup")
        with patch.dict(os.environ, self._env(HUNTER350_CGROUP_ROOT=missing_root)), \
             patch("hunter350.resource_guard._meminfo_available_mb", return_value=400):
            deferred, reason = resource_guard.heavy_stage_deferred("nuclei")
            snapshot = resource_guard.memory_snapshot()
        self.assertFalse(deferred)
        self.assertEqual(reason, "")
        self.assertIsNone(snapshot["current_mb"])

    def test_cooldown_expires_and_the_stage_is_retried(self):
        self.cgroup.set_memory(current_mb=505, limit_mb=512)
        with patch.dict(os.environ, self._env()):
            resource_guard.heavy_stage_deferred("nuclei")
        self.cgroup.set_memory(current_mb=120, limit_mb=512)
        real_time = resource_guard.time.monotonic
        with patch.dict(os.environ, self._env(
            HUNTER350_RESOURCE_GUARD_COOLDOWN_SECONDS=30,
        )), patch("hunter350.resource_guard.time.monotonic",
                  side_effect=lambda: real_time() + 31):
            deferred, _reason = resource_guard.heavy_stage_deferred("nuclei")
        self.assertFalse(deferred)

    def test_serialized_stage_logs_memory_delta_and_returns_result(self):
        samples = [
            {"current_mb": 90, "memory_peak_mb": 90, "limit_mb": 512, "available_mb": 422},
            {"current_mb": 120, "memory_peak_mb": 150, "limit_mb": 512, "available_mb": 392,
             "memory_events": {"oom": 1, "oom_kill": 0}},
            {"current_mb": 180, "memory_peak_mb": 190, "limit_mb": 512, "available_mb": 332,
             "memory_events": {"oom": 1, "oom_kill": 1}},
        ]
        calls = []

        @resource_guard.serialized_memory_stage("unit_test_service")
        def service(value):
            calls.append(value)
            return value * 2

        output = io.StringIO()
        with (
            patch("hunter350.resource_guard.memory_snapshot", side_effect=samples),
            patch("hunter350.resource_guard.release_process_memory") as reclaim,
            patch("hunter350.resource_guard.process_memory_top", return_value=[{"name": "python", "rss_mb": 90}]),
            redirect_stdout(output),
        ):
            result = service(21)
        self.assertEqual(result, 42)
        self.assertEqual(calls, [21])
        reclaim.assert_called_once_with()
        self.assertIn("Memory stage [unit_test_service]", output.getvalue())
        self.assertIn("delta=60MB", output.getvalue())
        self.assertIn("sampled_peak=120MB", output.getvalue())
        self.assertIn("peak_process_rss_top", output.getvalue())
        self.assertIn("peak_inactive_file=", output.getvalue())
        self.assertIn("peak_active_file=", output.getvalue())
        self.assertIn("peak_shmem=", output.getvalue())
        self.assertIn("memory_events_delta=", output.getvalue())

    def test_serialized_stage_propagates_errors_after_recording_memory(self):
        samples = [
            {"current_mb": 90, "memory_peak_mb": 90, "limit_mb": 512, "available_mb": 422},
            {"current_mb": 100, "memory_peak_mb": 100, "limit_mb": 512, "available_mb": 412},
            {"current_mb": 110, "memory_peak_mb": 110, "limit_mb": 512, "available_mb": 402},
        ]

        @resource_guard.serialized_memory_stage("failing_service")
        def service():
            raise ValueError("expected test failure")

        output = io.StringIO()
        with (
            patch("hunter350.resource_guard.memory_snapshot", side_effect=samples),
            patch("hunter350.resource_guard.release_process_memory"),
            patch("hunter350.resource_guard.process_memory_top", return_value=[]),
            redirect_stdout(output),self.assertRaisesRegex(ValueError, "expected test failure")
        ):
            service()
        self.assertIn("error=ValueError", output.getvalue())

    def test_unknown_memory_headroom_limits_shared_work_to_one_slot(self):
        coordinator = resource_guard._StageCoordinator()
        with patch("hunter350.resource_guard.memory_snapshot", return_value={
            "available_mb": None,
        }):
            self.assertTrue(coordinator._shared_memory_admitted())
            coordinator._active_shared = 1
            self.assertFalse(coordinator._shared_memory_admitted())

    def test_shared_stages_can_run_concurrently_with_a_bounded_slot_count(self):
        active = 0
        peak = 0
        state_lock = threading.Lock()
        barrier = threading.Barrier(2)

        @resource_guard.serialized_memory_stage("shared_test_service")
        def service():
            nonlocal active, peak
            with state_lock:
                active += 1
                peak = max(peak, active)
            barrier.wait(timeout=2)
            time.sleep(0.02)
            with state_lock:
                active -= 1

        with (
            patch.dict(os.environ, {"HUNTER350_RESOURCE_GUARD_CONCURRENT_SLOTS": "2"}),
            patch("hunter350.resource_guard.memory_snapshot", return_value={
                "current_mb": 100, "memory_peak_mb": 100, "limit_mb": 512,
                "available_mb": 412, "memory_events": {}, "memory_stat_mb": {},
            }),
            patch("hunter350.resource_guard.release_process_memory"),
            patch("hunter350.resource_guard.process_memory_top", return_value=[]),
        ):
            workers = [threading.Thread(target=service) for _ in range(2)]
            for worker in workers:
                worker.start()
            for worker in workers:
                worker.join(timeout=3)
        self.assertTrue(all(not worker.is_alive() for worker in workers))
        self.assertEqual(peak, 2)

    def test_exclusive_stage_waits_for_shared_work_and_blocks_new_shared_work(self):
        shared_started = threading.Event()
        release_shared = threading.Event()
        exclusive_started = threading.Event()
        late_shared_started = threading.Event()

        @resource_guard.serialized_memory_stage("shared_before_browser")
        def shared_service():
            shared_started.set()
            release_shared.wait(timeout=3)

        @resource_guard.exclusive_memory_stage("exclusive_browser")
        def browser_service():
            exclusive_started.set()
            time.sleep(0.02)

        @resource_guard.serialized_memory_stage("shared_after_browser")
        def late_shared_service():
            late_shared_started.set()

        with (
            patch("hunter350.resource_guard.memory_snapshot", return_value={
                "current_mb": 100, "memory_peak_mb": 100, "limit_mb": 512,
                "available_mb": 412, "memory_events": {}, "memory_stat_mb": {},
            }),
            patch("hunter350.resource_guard.release_process_memory"),
            patch("hunter350.resource_guard.process_memory_top", return_value=[]),
        ):
            first = threading.Thread(target=shared_service)
            first.start()
            self.assertTrue(shared_started.wait(timeout=1))
            exclusive = threading.Thread(target=browser_service)
            exclusive.start()
            time.sleep(0.05)
            self.assertFalse(exclusive_started.is_set())
            late = threading.Thread(target=late_shared_service)
            late.start()
            time.sleep(0.05)
            self.assertFalse(late_shared_started.is_set())
            release_shared.set()
            for worker in (first, exclusive, late):
                worker.join(timeout=3)

        self.assertTrue(all(not worker.is_alive() for worker in (first, exclusive, late)))
        self.assertTrue(exclusive_started.is_set())
        self.assertTrue(late_shared_started.is_set())

    def test_surface_discovery_batches_are_small_and_hard_capped(self):
        from hunter350.engine import _surface_batch_limits

        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(_surface_batch_limits(), (3, 25))
        with patch.dict(os.environ, {
            "HUNTER350_MAX_JS_SCRIPTS_PER_CYCLE": "999",
            "HUNTER350_MAX_SURFACE_ENDPOINTS_PER_CYCLE": "999",
        }):
            self.assertEqual(_surface_batch_limits(), (4, 50))
        with patch.dict(os.environ, {
            "HUNTER350_MAX_JS_SCRIPTS_PER_CYCLE": "invalid",
            "HUNTER350_MAX_SURFACE_ENDPOINTS_PER_CYCLE": "invalid",
        }):
            self.assertEqual(_surface_batch_limits(), (3, 25))

    def test_production_image_uses_one_bounded_headroom_reserve(self):
        dockerfile_path = Path(__file__).resolve().parents[1] / "Dockerfile"
        dockerfile = dockerfile_path.read_text(encoding="utf-8")
        for setting in (
            "HUNTER350_BROWSER_TEMP_MAX_MB=96",
            "HUNTER350_RESOURCE_GUARD_MEMORY_CEILING_MB=260",
            "HUNTER350_RESOURCE_GUARD_MEMORY_FLOOR_MB=192",
            "HUNTER350_RESOURCE_GUARD_RAW_MEMORY_FLOOR_MB=160",
            "HUNTER350_RESOURCE_GUARD_CPU_CEILING=0",
        ):
            self.assertIn(setting, dockerfile)

        # Cache-heavy discovery may proceed only while both the adjusted
        # reserve and the 160 MB emergency reserve above the resident
        # working set remain available (in production units the floor is
        # now measured above the working set, not above raw current).
        env = self._env(
            HUNTER350_RESOURCE_GUARD_MEMORY_CEILING_MB=260,
            HUNTER350_RESOURCE_GUARD_MEMORY_FLOOR_MB=192,
            HUNTER350_RESOURCE_GUARD_RAW_MEMORY_FLOOR_MB=160,
            HUNTER350_RESOURCE_GUARD_CPU_CEILING=0,
        )
        self.cgroup.set_memory(current_mb=244, limit_mb=488)
        self._set_full_stat(
            anon_mb=40, active_file_mb=22, inactive_file_mb=168,
            shmem_mb=0, kernel_mb=12, slab_reclaimable_mb=2,
        )
        with patch.dict(os.environ, env):
            admitted, admitted_reason = resource_guard.heavy_stage_deferred("browser_recon")
        self.assertFalse(admitted, admitted_reason)

        resource_guard.reset_resource_guard_state()
        self.cgroup.set_memory(current_mb=460, limit_mb=488)
        self._set_full_stat(
            anon_mb=310, active_file_mb=22, inactive_file_mb=260,
            shmem_mb=0, kernel_mb=12, slab_reclaimable_mb=2,
        )
        with patch.dict(os.environ, env):
            deferred, reason = resource_guard.heavy_stage_deferred("browser_recon")
        self.assertTrue(deferred)
        self.assertIn("raw_floor=160MB", reason)


if __name__ == "__main__":
    unittest.main()
