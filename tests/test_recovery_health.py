"""Regression tests for checkpoint recovery, provider health, and AI prompt privacy."""
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350 import ai_analysis
from hunter350.research_memory import ResearchMemory


class RecoveryAndHealthTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.state_path = str(Path(self.temp.name) / "ai-state.json")
        self.env = patch.dict(os.environ, {
            "HUNTER350_AI_STATE_PATH": self.state_path,
            "HUNTER350_AI_PROVIDER": "auto",
            "GEMINI_API_KEY": "test-gemini",
            "GROQ_API_KEY": "test-groq",
            "LEBREL_API_KEY": "test-lebrel",
            "HUNTER350_AI_SHARE_CODE_SNIPPETS": "false",
        }, clear=True)
        self.env.start()
        ai_analysis._AI_STATE_CACHE["providers"] = {}
        ai_analysis._AI_STATE_CACHE["daily_usage"] = {}

    def tearDown(self):
        self.env.stop()
        self.temp.cleanup()
        ai_analysis._AI_STATE_CACHE["providers"] = {}
        ai_analysis._AI_STATE_CACHE["daily_usage"] = {}

    def test_checkpoint_journal_survives_restart_and_marks_interrupted_work(self):
        path = str(Path(self.temp.name) / "research.json")
        memory = ResearchMemory(path)
        memory.record_checkpoint("program-a", "SURFACE_DISCOVERED", {
            "endpoint_count": 4,
            "private_body": "must not be stored",
        })
        restarted = ResearchMemory(path)
        self.assertEqual(len(restarted.state["checkpoint_events"]), 1)
        event = restarted.state["checkpoint_events"][0]
        self.assertEqual(event["phase"], "SURFACE_DISCOVERED")
        self.assertNotIn("private_body", event["details"])
        pending = restarted.incomplete_checkpoints()
        self.assertEqual([row["program"] for row in pending], ["program-a"])

    def test_completed_checkpoint_is_not_reported_as_incomplete(self):
        path = str(Path(self.temp.name) / "research.json")
        memory = ResearchMemory(path)
        memory.record_checkpoint("program-a", "PROGRAM_STARTED")
        memory.record_checkpoint("program-a", "PROGRAM_COMPLETED", {"target_requests": 8})
        self.assertEqual(memory.incomplete_checkpoints(), [])

    def test_provider_health_is_read_only_and_reports_quota_without_keys(self):
        status = ai_analysis.provider_runtime_status(now=1_800_000_000)
        self.assertEqual(status["configured"], ["lebrel", "gemini", "groq"])
        self.assertEqual(status["healthcheck_network_requests"], 0)
        self.assertEqual(status["lebrel_text_budget"]["limit"], 20)
        self.assertNotIn("api_key", json.dumps(status).lower())
        self.assertNotIn("test-gemini", json.dumps(status))

    def test_ai_inventory_withholds_source_snippets_by_default(self):
        scan = {"observations": [{
            "scope_reference": "approved-program",
            "surface_manifest": {
                "endpoints": [{"url": "https://example.test/api", "source": "fixture"}],
                "code_signals": [{
                    "type": "dangerous_sink", "line": 10, "key_name": "sink",
                    "value_sha256": "abc123", "status": "candidate",
                    "snippet": "SECRET_INTERNAL_SOURCE_EXCERPT",
                }],
            },
        }]}
        rows = ai_analysis._endpoint_rows(scan)
        self.assertEqual(len(rows), 1)
        self.assertNotIn("snippet", rows[0]["static_code_signals"][0])
        self.assertNotIn("SECRET_INTERNAL_SOURCE_EXCERPT", json.dumps(rows))

    def test_source_snippet_sharing_requires_explicit_opt_in(self):
        with patch.dict(os.environ, {"HUNTER350_AI_SHARE_CODE_SNIPPETS": "true"}):
            scan = {"observations": [{
                "scope_reference": "approved-program",
                "surface_manifest": {
                    "endpoints": [{"url": "https://example.test/api", "source": "fixture"}],
                    "code_signals": [{"type": "sink", "snippet": "sample excerpt"}],
                },
            }]}
            rows = ai_analysis._endpoint_rows(scan)
        self.assertEqual(rows[0]["static_code_signals"][0]["snippet"], "sample excerpt")

    def test_browser_runtime_healthcheck_can_be_disabled_without_launch(self):
        from hunter350.browser import browser_runtime_healthcheck
        with patch.dict(os.environ, {"HUNTER350_BROWSER_ENABLED": "false"}):
            result = browser_runtime_healthcheck()
        self.assertEqual(result["status"], "DISABLED")
        self.assertTrue(result["sandbox_requested"])

    def test_browser_runtime_healthcheck_requests_chromium_sandbox(self):
        import sys
        from types import SimpleNamespace
        from unittest.mock import MagicMock
        from hunter350.browser import browser_runtime_healthcheck

        browser = MagicMock()
        browser.version = "test-chromium"
        chromium = MagicMock()
        chromium.launch.return_value = browser
        manager = MagicMock()
        manager.__enter__.return_value.chromium = chromium
        manager.__exit__.return_value = False
        fake_playwright = SimpleNamespace(sync_playwright=lambda: manager)
        with patch.dict(sys.modules, {
            "playwright": SimpleNamespace(sync_api=fake_playwright),
            "playwright.sync_api": fake_playwright,
        }), patch.dict(os.environ, {"HUNTER350_BROWSER_ENABLED": "true"}):
            result = browser_runtime_healthcheck()
        self.assertEqual(result["status"], "READY")
        self.assertEqual(result["version"], "test-chromium")
        self.assertTrue(chromium.launch.call_args.kwargs["chromium_sandbox"])
        browser.close.assert_called_once()

    def test_worker_health_reports_autonomous_research_gate(self):
        from hunter350 import runtime_health
        heartbeat = Path(self.temp.name) / "worker.heartbeat"
        heartbeat.touch()
        progress = heartbeat.with_name("worker-cycle.json")
        progress.write_text(json.dumps({"phase": "IDLE", "cycle": 1, "updated_at": time.time()}))
        with patch.object(runtime_health, "HEARTBEAT", heartbeat), \
             patch("hunter350.research_memory.ResearchMemory.storage_status",
                   return_value={"ready": True, "data_mount_active": True}), \
             patch("hunter350.account_vault.AccountVault") as vault, \
             patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "true",
                                     "HUNTER350_ACCOUNT_VAULT_KEY": "configured"}):
            vault.return_value.health_status.return_value = {"status": "READY"}
            status = runtime_health.health_status()
        self.assertEqual(status["status"], "HEALTHY")
        self.assertTrue(status["autonomous_research_enabled"])
        self.assertEqual(status["autonomous_research_state"], "ENABLED")
        self.assertEqual(status["worker_mode"], "CONTINUOUS")
        self.assertEqual(status["cycle_yield_seconds"], 1)
        self.assertEqual(status["account_vault_status"], "READY")

    def test_startup_email_healthcheck_reports_config_without_sending(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from hunter350.worker import _startup_notification_healthcheck
        env = {
            "SMTP_HOST": "smtp.example.test",
            "SMTP_USER": "researcher@example.test",
            "SMTP_APP_PASSWORD": "test-only-secret",
            "SMTP_PORT": "587",
            "ALERT_TO": "alerts@example.test",
        }
        output = StringIO()
        with patch.dict(os.environ, env, clear=True), redirect_stdout(output):
            _startup_notification_healthcheck()
        self.assertIn("configured=True", output.getvalue())
        self.assertIn("delivery=NOT_TESTED", output.getvalue())
        self.assertNotIn("test-only-secret", output.getvalue())


if __name__ == "__main__":
    unittest.main()
