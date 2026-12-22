"""Fast liveness checks must not parse research state or decrypt the vault."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350 import runtime_health


class RuntimeHealthTests(unittest.TestCase):
    def test_health_probe_checks_heartbeat_and_mount_without_loading_state_or_vault(self):
        with tempfile.TemporaryDirectory() as directory:
            heartbeat = Path(directory) / "worker.heartbeat"
            heartbeat.touch()
            env = {
                "HUNTER350_WORKER_HEARTBEAT": str(heartbeat),
                "HUNTER350_RESEARCH_STATE": "/data/research.json",
                "HUNTER350_ACCOUNT_VAULT_KEY": "configured-but-not-read-by-liveness",
            }
            with (
                patch.dict(os.environ, env, clear=False),
                patch.object(runtime_health, "HEARTBEAT", heartbeat),
                patch.object(Path, "is_mount", return_value=True),
                patch.object(Path, "exists", return_value=True),
                patch("hunter350.runtime_health.os.access", return_value=True),
                patch("hunter350.research_memory.ResearchMemory",
                      side_effect=AssertionError("health probe must not parse research state")),
                patch("hunter350.account_vault.AccountVault",
                      side_effect=AssertionError("health probe must not decrypt vault")),
            ):
                status = runtime_health.health_status()

        self.assertEqual(status["status"], "HEALTHY")
        self.assertTrue(status["heartbeat_fresh"])
        self.assertTrue(status["persistent_storage_ready"])
        self.assertTrue(status["storage_mount_active"])
        self.assertNotIn("account_vault_status", status)

    def test_missing_heartbeat_keeps_probe_unhealthy(self):
        with tempfile.TemporaryDirectory() as directory:
            heartbeat = Path(directory) / "missing.heartbeat"
            with (
                patch.object(runtime_health, "HEARTBEAT", heartbeat),
                patch.object(runtime_health, "os.access", return_value=True),
                patch.object(Path, "exists", return_value=True),
                patch.object(Path, "is_mount", return_value=True),
            ):
                status = runtime_health.health_status()
        self.assertEqual(status["status"], "UNHEALTHY")
        self.assertFalse(status["heartbeat_fresh"])

    def test_data_volume_must_be_a_mount_for_persistent_state(self):
        with (
            patch.dict(os.environ, {"HUNTER350_RESEARCH_STATE": "/data/research.json"}),
            patch.object(Path, "is_mount", return_value=False),
            patch.object(Path, "exists", return_value=True),
        ):
            status = runtime_health.health_status()
        self.assertFalse(status["persistent_storage_ready"])
        self.assertFalse(status["storage_mount_active"])

    def test_non_volume_state_path_uses_writable_existing_ancestor(self):
        with tempfile.TemporaryDirectory() as directory:
            state_path = str(Path(directory) / "nested" / "research.json")
            with (
                patch.dict(os.environ, {"HUNTER350_RESEARCH_STATE": state_path}),
                patch("hunter350.runtime_health.os.access", return_value=True),
            ):
                status = runtime_health._persistent_storage_status() if hasattr(
                    runtime_health, "_persistent_storage_status"
                ) else runtime_health.health_status()
        self.assertTrue(status["persistent_storage_ready"])


if __name__ == "__main__":
    unittest.main()
