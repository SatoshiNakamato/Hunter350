"""Nuclei executor admission tests for the 512-MiB worker."""

import os
import unittest
from unittest.mock import patch

from hunter350.autonomous import _nuclei_executor_readiness, _nuclei_stage_enabled


class NucleiStageGateTests(unittest.TestCase):

    def test_missing_remote_secrets_are_reported_by_name(self):
        with patch.dict(os.environ, {
            "HUNTER350_NUCLEI_ENABLED": "true",
            "HUNTER350_NUCLEI_REMOTE_ENABLED": "true",
        }, clear=True), patch("hunter350.autonomous.shutil.which", return_value=None):
            ready, reason = _nuclei_executor_readiness()
        self.assertFalse(ready)
        self.assertEqual(
            reason,
            "BLOCKED_MISSING_REMOTE_CREDENTIALS:HUNTER350_GITHUB_TOKEN,HUNTER350_HEAVY_RESULT_KEY",
        )

    def test_remote_credentials_override_stale_legacy_master_disable(self):
        with patch.dict(os.environ, {
            "HUNTER350_NUCLEI_ENABLED": "false",
            "HUNTER350_GITHUB_TOKEN": "test-token",
            "HUNTER350_HEAVY_RESULT_KEY": "test-key",
        }, clear=True):
            self.assertTrue(_nuclei_stage_enabled())

    def test_explicit_remote_disable_is_the_remote_kill_switch(self):
        with patch.dict(os.environ, {
            "HUNTER350_NUCLEI_ENABLED": "true",
            "HUNTER350_NUCLEI_REMOTE_ENABLED": "false",
            "HUNTER350_GITHUB_TOKEN": "test-token",
            "HUNTER350_HEAVY_RESULT_KEY": "test-key",
        }, clear=True):
            self.assertFalse(_nuclei_stage_enabled())

    def test_master_enable_uses_remote_executor_when_credentials_are_present(self):
        with patch.dict(os.environ, {
            "HUNTER350_NUCLEI_ENABLED": "true",
            "HUNTER350_GITHUB_TOKEN": "test-token",
            "HUNTER350_HEAVY_RESULT_KEY": "test-key",
        }, clear=True), patch("hunter350.autonomous.shutil.which", return_value=None):
            self.assertTrue(_nuclei_stage_enabled())

    def test_remote_executor_requires_both_credentials(self):
        with patch.dict(os.environ, {
            "HUNTER350_NUCLEI_ENABLED": "true",
            "HUNTER350_GITHUB_TOKEN": "test-token",
        }, clear=True), patch("hunter350.autonomous.shutil.which", return_value=None):
            self.assertFalse(_nuclei_stage_enabled())

    def test_explicit_local_executor_requires_binary(self):
        with patch.dict(os.environ, {
            "HUNTER350_NUCLEI_ENABLED": "true",
            "HUNTER350_NUCLEI_REMOTE_ENABLED": "false",
            "HUNTER350_NUCLEI_LOCAL_ENABLED": "true",
        }, clear=True), patch("hunter350.autonomous.shutil.which", return_value="/usr/bin/nuclei"):
            self.assertTrue(_nuclei_stage_enabled())


if __name__ == "__main__":
    unittest.main()


class NucleiDispatchGateTests(unittest.TestCase):
    """Dispatch-path regression tests for the remote Nuclei kill switch.

    Remote GitHub Actions dispatch must occur only when executor readiness
    explicitly identifies REMOTE_GITHUB_ACTIONS_READY. Credential presence
    alone must never dispatch: a locally-ready stage takes the local batch
    path, and an explicit HUNTER350_NUCLEI_REMOTE_ENABLED=false prevents
    remote dispatch regardless of credentials.
    """

    def _memory(self):
        class Memory:
            def __init__(self):
                self.saved = None

            def work_cursor_for(self, handle, phase):
                return {}

            def set_work_cursor(self, *args, **kwargs):
                self.saved = (args, kwargs)

        return Memory()

    def _run_case(self, env, which):
        from hunter350.autonomous import _run_resumable_nuclei

        program = {
            "handle": "sample-program", "policy": "",
            "research_eligible": True, "url": "https://example.com",
        }
        scan = {"observations": [{
            "scope_reference": "scope-a",
            "surface_manifest": {"endpoints": [{"url": "https://example.com/api"}]},
        }]}
        local_outcome = {
            "status": "LOCAL_COMPLETED", "results": [], "checks_run": 1,
            "candidate_endpoints": 1, "processed_endpoints": 1,
            "next_offset": 0, "cycle_complete": True, "coverage_complete": True,
        }
        memory = self._memory()
        with patch.dict(os.environ, env, clear=True), \
             patch("hunter350.autonomous.shutil.which", return_value=which), \
             patch("hunter350.autonomous.nuclei_template_fingerprint",
                   return_value={"status": "READY", "digest": "tpl"}), \
             patch("hunter350.autonomous.nuclei_scope_fingerprint",
                   return_value={"digest": "scope", "eligible_assets": 1}), \
             patch("hunter350.nuclei_runner.owned_interactsh_url",
                   return_value=""), \
             patch("hunter350.autonomous.run_nuclei_batch",
                   return_value=local_outcome) as run_batch, \
             patch("hunter350.heavy_executor.dispatch_nuclei_job",
                   return_value="request-1") as dispatch:
            outcome = _run_resumable_nuclei(memory, program, scan, max_targets=1)
        return outcome, run_batch, dispatch

    def test_local_readiness_never_dispatches_remote(self):
        env = {
            "HUNTER350_NUCLEI_ENABLED": "true",
            "HUNTER350_NUCLEI_REMOTE_ENABLED": "false",
            "HUNTER350_NUCLEI_LOCAL_ENABLED": "true",
            "HUNTER350_GITHUB_TOKEN": "test-token",
            "HUNTER350_HEAVY_RESULT_KEY": "test-key",
        }
        with patch.dict(os.environ, env, clear=True), \
             patch("hunter350.autonomous.shutil.which",
                   return_value="/usr/bin/nuclei"):
            self.assertEqual(
                _nuclei_executor_readiness(), (True, "LOCAL_NUCLEI_READY"))
        outcome, run_batch, dispatch = self._run_case(env, "/usr/bin/nuclei")
        dispatch.assert_not_called()
        run_batch.assert_called_once()
        self.assertEqual(outcome["status"], "LOCAL_COMPLETED")

    def test_remote_ready_dispatches_remote(self):
        env = {
            "HUNTER350_NUCLEI_ENABLED": "true",
            "HUNTER350_GITHUB_TOKEN": "test-token",
            "HUNTER350_HEAVY_RESULT_KEY": "test-key",
        }
        with patch.dict(os.environ, env, clear=True), \
             patch("hunter350.autonomous.shutil.which", return_value=None):
            self.assertEqual(
                _nuclei_executor_readiness(),
                (True, "REMOTE_GITHUB_ACTIONS_READY"))
        outcome, run_batch, dispatch = self._run_case(env, None)
        dispatch.assert_called_once()
        run_batch.assert_not_called()
        self.assertEqual(outcome["status"], "GITHUB_JOB_DISPATCHED")

    def _run_case_real_runner(self, env, which):
        """Run _run_resumable_nuclei with the real local runner gate.

        Only dispatch, inventory fingerprints, scope-asset resolution, and
        scanner-activity authorization are stubbed; run_nuclei_batch itself
        (including _nuclei_enabled) is real, so a disabled local
        configuration must surface as DISABLED_BY_CONFIGURATION with
        checks_run=0 and no local process may start.
        """
        from types import SimpleNamespace

        from hunter350.autonomous import _run_resumable_nuclei

        program = {
            "handle": "sample-program", "policy": "",
            "research_eligible": True, "url": "https://example.com",
        }
        scan = {"observations": [{
            "scope_reference": "scope-a",
            "surface_manifest": {"endpoints": [{"url": "https://example.com/api"}]},
        }]}
        rows = [{"url": "https://example.com/api", "scope_reference": "scope-a"}]
        assets = [SimpleNamespace(scope_reference="scope-a", instruction="")]
        memory = self._memory()
        with patch.dict(os.environ, env, clear=True), \
             patch("hunter350.autonomous.shutil.which", return_value=which), \
             patch("hunter350.autonomous.nuclei_template_fingerprint",
                   return_value={"status": "READY", "digest": "tpl"}), \
             patch("hunter350.autonomous.nuclei_scope_fingerprint",
                   return_value={"digest": "scope", "eligible_assets": 1}), \
             patch("hunter350.nuclei_runner.owned_interactsh_url",
                   return_value=""), \
             patch("hunter350.nuclei_runner._safe_targets",
                   return_value=(rows, assets)), \
             patch("hunter350.nuclei_runner.activity_policy_allows",
                   return_value=True), \
             patch("hunter350.nuclei_runner.subprocess.Popen",
                   side_effect=AssertionError("local Nuclei process started")), \
             patch("hunter350.heavy_executor.dispatch_nuclei_job",
                   return_value="request-1") as dispatch:
            outcome = _run_resumable_nuclei(memory, program, scan, max_targets=1)
        return outcome, dispatch

    def test_explicit_remote_disable_prevents_dispatch_despite_credentials(self):
        from hunter350.nuclei_runner import _nuclei_enabled

        env = {
            "HUNTER350_NUCLEI_ENABLED": "true",
            "HUNTER350_NUCLEI_REMOTE_ENABLED": "false",
            "HUNTER350_NUCLEI_LOCAL_ENABLED": "false",
            "HUNTER350_GITHUB_TOKEN": "test-token",
            "HUNTER350_HEAVY_RESULT_KEY": "test-key",
        }
        with patch.dict(os.environ, env, clear=True), \
             patch("hunter350.autonomous.shutil.which",
                   return_value="/usr/bin/nuclei"):
            self.assertEqual(
                _nuclei_executor_readiness(),
                (False, "BLOCKED_REMOTE_EXECUTOR_EXPLICITLY_DISABLED"))
            # The real local runner gate is closed too: neither executor
            # switch is enabled, so local execution cannot succeed either.
            self.assertFalse(_nuclei_enabled())
        outcome, dispatch = self._run_case_real_runner(env, "/usr/bin/nuclei")
        dispatch.assert_not_called()
        self.assertEqual(outcome["status"], "DISABLED_BY_CONFIGURATION")
        self.assertEqual(outcome["checks_run"], 0)

    def test_stage_gate_closed_when_both_executors_disabled(self):
        # Outer gate, tested separately: _research_program starts the Nuclei
        # stage only when _nuclei_stage_enabled() is true. With both
        # executor switches disabled the stage must not start at all, even
        # with remote credentials present and a local binary available.
        env = {
            "HUNTER350_NUCLEI_ENABLED": "true",
            "HUNTER350_NUCLEI_REMOTE_ENABLED": "false",
            "HUNTER350_NUCLEI_LOCAL_ENABLED": "false",
            "HUNTER350_GITHUB_TOKEN": "test-token",
            "HUNTER350_HEAVY_RESULT_KEY": "test-key",
        }
        with patch.dict(os.environ, env, clear=True), \
             patch("hunter350.autonomous.shutil.which",
                   return_value="/usr/bin/nuclei"):
            self.assertFalse(_nuclei_stage_enabled())
            self.assertEqual(
                _nuclei_executor_readiness(),
                (False, "BLOCKED_REMOTE_EXECUTOR_EXPLICITLY_DISABLED"))

    def test_stale_master_disable_still_allows_ready_remote_dispatch(self):
        # Adjacent boundary: the documented legacy behavior is preserved —
        # with the remote switch unset and both credentials present,
        # readiness identifies the remote executor and dispatch proceeds
        # even when the legacy master switch is false.
        env = {
            "HUNTER350_NUCLEI_ENABLED": "false",
            "HUNTER350_GITHUB_TOKEN": "test-token",
            "HUNTER350_HEAVY_RESULT_KEY": "test-key",
        }
        outcome, run_batch, dispatch = self._run_case(env, None)
        dispatch.assert_called_once()
        run_batch.assert_not_called()
        self.assertEqual(outcome["status"], "GITHUB_JOB_DISPATCHED")
