"""Regression tests for pausing HackerOne without stopping Hotd0g."""
import unittest
from unittest.mock import Mock, patch

from hunter350 import autonomous


class HackerOnePauseTests(unittest.TestCase):
    def test_pause_switch_defaults_to_paused(self):
        with patch.dict("os.environ", {}, clear=True):
            self.assertTrue(autonomous._hackerone_paused())

    def test_pause_switch_accepts_false_values(self):
        for value in ("0", "false", "no", "off"):
            with self.subTest(value=value), patch.dict(
                "os.environ", {"HUNTER350_HACKERONE_ENABLED": value}, clear=True
            ):
                self.assertTrue(autonomous._hackerone_paused())

    def test_pause_switch_accepts_true_values(self):
        for value in ("1", "true", "yes", "on"):
            with self.subTest(value=value), patch.dict(
                "os.environ", {"HUNTER350_HACKERONE_ENABLED": value}, clear=True
            ):
                self.assertFalse(autonomous._hackerone_paused())

    def test_paused_hackerone_skips_manual_cli_discovery(self):
        from hunter350 import __main__ as cli

        with (
            patch.dict("os.environ", {"HUNTER350_HACKERONE_ENABLED": "false"}),
            patch("hunter350.hackerone.discover_programs") as discover,
        ):
            self.assertEqual(cli.run_discovery(), 0)
        discover.assert_not_called()

    def test_paused_hackerone_skips_program_discovery_but_returns_normally(self):
        memory = Mock()
        memory.storage_status.return_value = {
            "ready": True, "path": "/tmp/research.json",
            "writable": True, "data_mount_active": False,
            "requires_data_mount": False,
        }
        with (
            patch.dict("os.environ", {"HUNTER350_HACKERONE_ENABLED": "false"}),
            patch("hunter350.autonomous.research_memory.ResearchMemory", return_value=memory),
            patch("hunter350.autonomous._queue_completed_program_notifications"),
            patch("hunter350.email_outbox.deliver_pending", return_value={}),
            patch("hunter350.autonomous.refresh_public_poc_intelligence", return_value={"status": "SKIPPED"}),
            patch("hunter350.research_tips.refresh_public_research_tips", return_value={"status": "SKIPPED"}),
            patch("hunter350.autonomous._discover_program_inventory") as discover,
        ):
            result = autonomous.run_autonomous_hunt()

        self.assertEqual(result, 0)
        discover.assert_not_called()
        memory.record_run.assert_called_once_with(
            "HACKERONE_PAUSED",
            {"discovered_programs": 0, "target_requests": 0, "hackerone_submissions": 0},
        )


if __name__ == "__main__":
    unittest.main()
