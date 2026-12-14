"""Security regression tests for the constrained repository-maintenance agent."""
import os
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from hunter350 import self_maintenance


class SelfMaintenanceSafetyTests(unittest.TestCase):
    def test_agent_can_propose_new_versioned_knowledge_but_not_edit_curated_or_payload_files(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(self_maintenance, "ROOT", root):
                knowledge = self_maintenance.allowed_change(
                    "resources/knowledge/xss_followup.json", "create"
                )
                self.assertEqual(knowledge, root / "resources/knowledge/xss_followup.json")
                poc = self_maintenance.allowed_change(
                    "resources/poc_intelligence/new_reference.json", "create"
                )
                self.assertEqual(poc, root / "resources/poc_intelligence/new_reference.json")
                with self.assertRaises(self_maintenance.MaintenanceError):
                    self_maintenance.allowed_change(
                        "resources/knowledge/xss_followup.json", "update"
                    )
                with self.assertRaises(self_maintenance.MaintenanceError):
                    self_maintenance.allowed_change(
                        "resources/payloads/reference_xss_payloads.json", "create"
                    )

    def test_sensitive_modules_are_not_model_editable(self):
        protected = {
            "safe_http.py", "research_knowledge.py", "wildcard_discovery.py", "registration.py", "browser.py",
            "account_vault.py", "account_access.py", "approved_fixture_validators.py",
            "chain_fixture_adapter.py", "ssrf_validation.py", "terminal.py",
            "autonomous_validation.py", "class_proof_contracts.py", "class_validators.py",
            "chain_executor.py", "chain_planner.py", "chain_edge_evidence.py",
            "poc_report.py", "impact_gate.py",
        }
        self.assertTrue(protected.issubset(self_maintenance.PROTECTED))

    def test_validation_subprocesses_receive_no_runtime_credentials(self):
        secrets = {
            "LEBREL_API_KEY": "secret-lebrel",
            "GEMINI_API_KEY": "secret-gemini",
            "HUNTER350_CERTSPOTTER_API_KEY": "secret-ct",
            "HUNTER350_VAULT_KEY": "secret-vault",
            "SMTP_APP_PASSWORD": "secret-smtp",
            "GH_TOKEN": "secret-github",
            "SAFE_TEST_SETTING": "visible",
        }
        with patch.dict(os.environ, secrets, clear=False), \
             patch("hunter350.self_maintenance.subprocess.run",
                   return_value=SimpleNamespace(returncode=0, stdout="ok", stderr="")) as run:
            self_maintenance._run(["python", "-c", "pass"])
        child_env = run.call_args.kwargs["env"]
        for name in secrets:
            if name == "SAFE_TEST_SETTING":
                self.assertEqual(child_env.get(name), "visible")
            else:
                self.assertNotIn(name, child_env)

    def test_github_token_is_added_only_for_explicit_publish_command(self):
        with patch.dict(os.environ, {"GH_TOKEN": "publish-token"}, clear=False), \
             patch("hunter350.self_maintenance.subprocess.run",
                   return_value=SimpleNamespace(returncode=0, stdout="ok", stderr="")) as run:
            self_maintenance._run(["gh", "pr", "create"], use_github_token=True)
        self.assertEqual(run.call_args.kwargs["env"].get("GH_TOKEN"), "publish-token")

    def test_validation_snapshot_rejects_post_test_source_mutation(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "hunter350" / "candidate.py"
            target.parent.mkdir()
            target.write_text("SAFE = True\n", encoding="utf-8")
            with patch.object(self_maintenance, "ROOT", root):
                snapshot = self_maintenance._snapshot_changed_files(["hunter350/candidate.py"])
                target.write_text("UNVALIDATED = True\n", encoding="utf-8")
                with self.assertRaises(self_maintenance.MaintenanceError):
                    self_maintenance._assert_snapshot_unchanged(snapshot)

    def test_validation_snapshot_rejects_file_mode_and_symlink_changes(self):
        import tempfile
        from pathlib import Path
        import stat

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "hunter350" / "candidate.py"
            target.parent.mkdir()
            target.write_text("SAFE = True\n", encoding="utf-8")
            with patch.object(self_maintenance, "ROOT", root):
                snapshot = self_maintenance._snapshot_changed_files(["hunter350/candidate.py"])
                target.chmod(0o755)
                with self.assertRaises(self_maintenance.MaintenanceError):
                    self_maintenance._assert_snapshot_unchanged(snapshot)
                target.chmod(0o644)
                target.unlink()
                target.symlink_to(root / "alternate.py")
                (root / "alternate.py").write_text("SAFE = True\n", encoding="utf-8")
                with self.assertRaises(self_maintenance.MaintenanceError):
                    self_maintenance._assert_snapshot_unchanged(snapshot)

    def test_validation_snapshot_accepts_unchanged_files(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "tests" / "test_candidate.py"
            target.parent.mkdir()
            target.write_text("def test_ok(): pass\n", encoding="utf-8")
            with patch.object(self_maintenance, "ROOT", root):
                snapshot = self_maintenance._snapshot_changed_files(["tests/test_candidate.py"])
                self_maintenance._assert_snapshot_unchanged(snapshot)

    def test_lebrel_provider_key_is_header_only_and_redirects_are_blocked(self):
        from email.message import Message
        import json
        from hunter350 import ai_analysis

        class Response:
            status = 200
            headers = Message()
            def __enter__(self):
                return self
            def __exit__(self, *_args):
                return False
            def read(self, _size=-1):
                return json.dumps({
                    "choices": [{"message": {"content": "provider response"}}],
                    "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
                }).encode()

        opener = Mock()
        opener.open.return_value = Response()
        with patch("hunter350.ai_analysis._reserve_lebrel_text_request"), \
             patch("hunter350.ai_analysis.safe_https_opener", return_value=opener) as safe_opener:
            content, usage = ai_analysis._call_lebrel(
                [{"role": "user", "content": "safe context"}],
                "private-api-key", "test-model",
            )
        request = opener.open.call_args.args[0]
        self.assertNotIn("private-api-key", request.full_url)
        self.assertEqual(request.get_header("Authorization"), "Bearer private-api-key")
        self.assertEqual(type(safe_opener.call_args.args[1]).__name__, "_NoRedirect")
        self.assertEqual(content, "provider response")
        self.assertEqual(usage["total_tokens"], 2)

if __name__ == "__main__":
    unittest.main()
