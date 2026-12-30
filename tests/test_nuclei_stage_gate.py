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

    def test_master_switch_defaults_enabled_but_explicit_false_disables(self):
        with patch.dict(os.environ, {
            "HUNTER350_GITHUB_TOKEN": "test-token",
            "HUNTER350_HEAVY_RESULT_KEY": "test-key",
        }, clear=True):
            self.assertTrue(_nuclei_stage_enabled())
        with patch.dict(os.environ, {
            "HUNTER350_NUCLEI_ENABLED": "false",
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

    def test_master_disable_wins_over_remote_credentials(self):
        with patch.dict(os.environ, {
            "HUNTER350_NUCLEI_ENABLED": "false",
            "HUNTER350_GITHUB_TOKEN": "test-token",
            "HUNTER350_HEAVY_RESULT_KEY": "test-key",
        }, clear=True), patch("hunter350.autonomous.shutil.which", return_value=None):
            self.assertFalse(_nuclei_stage_enabled())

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
