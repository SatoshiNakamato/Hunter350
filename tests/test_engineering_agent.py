import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350 import engineering_agent as agent
from hunter350 import self_maintenance


class EngineeringAgentTests(unittest.TestCase):
    def test_json_response_accepts_plain_json_and_fenced_json(self):
        self.assertEqual(agent._json_response('{"files": []}'), {"files": []})
        self.assertEqual(agent._json_response('```json\n{"files": []}\n```'), {"files": []})

    def test_json_response_rejects_non_object(self):
        with self.assertRaises(agent.EngineeringError):
            agent._json_response('["not", "an object"]')

    def test_allowed_path_accepts_ai_writable_source_and_docs(self):
        from hunter350.protected_modules import AI_WRITABLE_MODULES

        for name in sorted(AI_WRITABLE_MODULES):
            with self.subTest(name=name):
                self.assertEqual(agent._allowed_path("hunter350/" + name).name, name)
        self.assertEqual(agent._allowed_path("docs/new-note.md").name, "new-note.md")
        self.assertEqual(agent._allowed_path("research/new-note.json").name, "new-note.json")
        self.assertEqual(agent._allowed_path("research/payloads/xss.txt").name, "xss.txt")

    def test_allowed_path_rejects_unclassified_modules(self):
        # Modules in neither set (including not-yet-created ones) fail closed
        # in the engineering route even though they are not on the denylist.
        for name in ("hunter350/unclassified_new_module.py", "hunter350/future_adapter.py"):
            with self.subTest(name=name), self.assertRaises(agent.EngineeringError):
                agent._allowed_path(name)

    def test_allowed_path_rejects_protected_and_outside_paths(self):
        for path in (
            "hunter350/scope.py",
            "hunter350/ai_analysis.py",
            "hunter350/public_research.py",
            "hunter350/engineering_agent.py",
            "hunter350/worker.py",
            "hunter350/resource_guard.py",
            "hunter350/rate_policy.py",
            "../outside.py",
            ".github/workflows/unsafe.yml",
            "requirements.txt",
            "tests/unsafe.py",
        ):
            with self.subTest(path=path), self.assertRaises(agent.EngineeringError):
                agent._allowed_path(path)

    def test_ai_agents_cannot_create_or_modify_tests(self):
        with self.assertRaises(agent.EngineeringError):
            agent._allowed_path("tests/test_generated.py")
        with self.assertRaises(self_maintenance.MaintenanceError):
            self_maintenance.allowed_change("tests/test_generated.py", "create")

    def test_ai_agents_cannot_modify_live_execution_or_authorization_adapters(self):
        protected = (
            "heavy_executor.py", "upstream_tools.py", "registration_discovery.py",
            "hackerone.py", "research_tips.py", "external_skills.py",
            "poc_intelligence.py", "payload_catalog.py",
            "__init__.py", "__main__.py", "surface.py", "validation.py",
            "validation_engine.py", "validators.py", "vulnerability_chaining.py",
            "poc_report.py", "secret_impact.py", "operations.py",
            "adaptive_research.py", "research_intelligence.py", "correlation.py",
        )
        for name in protected:
            with self.subTest(name=name):
                with self.assertRaises(agent.EngineeringError):
                    agent._allowed_path("hunter350/" + name)
                with self.assertRaises(self_maintenance.MaintenanceError):
                    self_maintenance.allowed_change("hunter350/" + name, "update")

    def test_self_modification_paths_share_the_canonical_protected_module_set(self):
        from hunter350.protected_modules import AI_WRITABLE_MODULES, PROTECTED_MODULES

        self.assertEqual(agent.PROTECTED_NAMES, PROTECTED_MODULES)
        self.assertEqual(self_maintenance.PROTECTED, PROTECTED_MODULES)
        self.assertEqual(agent.AI_WRITABLE_NAMES, AI_WRITABLE_MODULES)
        self.assertEqual(self_maintenance.AI_WRITABLE, AI_WRITABLE_MODULES)
        for name in ("self_evolution.py", "protected_modules.py", "scope.py",
                     "research_memory.py", "state_repository.py", "skill_execution.py"):
            with self.subTest(name=name):
                with self.assertRaises(agent.EngineeringError):
                    agent._allowed_path("hunter350/" + name)
                with self.assertRaises(self_maintenance.MaintenanceError):
                    self_maintenance.allowed_change("hunter350/" + name, "update")

    def test_provenance_and_log_correlation_boundaries_are_protected(self):
        for name in ("deployment_provenance.py", "log_context.py"):
            with self.subTest(name=name):
                with self.assertRaises(agent.EngineeringError):
                    agent._allowed_path("hunter350/" + name)
                with self.assertRaises(self_maintenance.MaintenanceError):
                    self_maintenance.allowed_change("hunter350/" + name, "update")

    def test_every_runtime_module_is_explicitly_classified(self):
        from hunter350.protected_modules import AI_WRITABLE_MODULES, PROTECTED_MODULES

        runtime = {path.name for path in Path("hunter350").glob("*.py")}
        self.assertEqual(runtime & PROTECTED_MODULES & AI_WRITABLE_MODULES, set())
        # Adding a module under hunter350/ must fail this integrity check until
        # a maintainer explicitly classifies it as protected or AI-writable.
        self.assertEqual(runtime - PROTECTED_MODULES, AI_WRITABLE_MODULES)

    def test_both_self_modification_routes_enforce_the_same_classification(self):
        from hunter350.protected_modules import AI_WRITABLE_MODULES, PROTECTED_MODULES

        # Writable: accepted by both routes (update of an existing module).
        for name in sorted(AI_WRITABLE_MODULES):
            with self.subTest(name=name):
                self.assertEqual(agent._allowed_path("hunter350/" + name).name, name)
                self.assertEqual(
                    self_maintenance.allowed_change("hunter350/" + name, "update").name,
                    name,
                )
        # Protected: rejected by both routes.
        for name in ("scope.py", "worker.py", "deployment_provenance.py"):
            self.assertIn(name, PROTECTED_MODULES)
            with self.subTest(name=name):
                with self.assertRaises(agent.EngineeringError):
                    agent._allowed_path("hunter350/" + name)
                with self.assertRaises(self_maintenance.MaintenanceError):
                    self_maintenance.allowed_change("hunter350/" + name, "update")
        # Unclassified: rejected by both routes for update and create alike.
        for name in ("unclassified_new_module.py", "future_adapter.py"):
            self.assertNotIn(name, PROTECTED_MODULES)
            self.assertNotIn(name, AI_WRITABLE_MODULES)
            with self.subTest(name=name):
                with self.assertRaises(agent.EngineeringError):
                    agent._allowed_path("hunter350/" + name)
                with self.assertRaises(self_maintenance.MaintenanceError):
                    self_maintenance.allowed_change("hunter350/" + name, "update")
                with self.assertRaises(self_maintenance.MaintenanceError):
                    self_maintenance.allowed_change("hunter350/" + name, "create")

    def test_self_modification_create_paths_enforce_allowlist_in_isolated_root(self):
        # In an empty tree, creating an explicitly writable module is allowed
        # while creating an unclassified or protected module is rejected.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "hunter350").mkdir()
            with patch.object(agent, "ROOT", root), patch.object(self_maintenance, "ROOT", root):
                self.assertEqual(
                    agent._allowed_path("hunter350/lead_research.py").name,
                    "lead_research.py",
                )
                self.assertEqual(
                    self_maintenance.allowed_change("hunter350/lead_research.py", "create").name,
                    "lead_research.py",
                )
                for name in ("unclassified_new_module.py", "scope.py"):
                    with self.subTest(name=name):
                        with self.assertRaises(agent.EngineeringError):
                            agent._allowed_path("hunter350/" + name)
                        with self.assertRaises(self_maintenance.MaintenanceError):
                            self_maintenance.allowed_change("hunter350/" + name, "create")

    def test_self_maintenance_cannot_modify_engineering_or_resource_controls(self):
        for name in ("engineering_agent.py", "resource_guard.py", "rate_policy.py",
                     "github_state_store.py", "remote_job_coordinator.py"):
            with self.subTest(name=name), self.assertRaises(self_maintenance.MaintenanceError):
                self_maintenance.allowed_change("hunter350/" + name, "update")

    def test_generated_tests_reject_network_and_process_execution(self):
        agent._validate_generated_test("import unittest\nclass T(unittest.TestCase):\n    pass\n")
        for source in ("import socket", "import subprocess", "import urllib.request", "eval(1 + 1)", "import os\nos.system('id')"):
            with self.subTest(source=source), self.assertRaises(agent.EngineeringError):
                agent._validate_generated_test(source)

    def test_task_combines_owner_issue_title_and_body(self):
        with patch.dict(os.environ, {
            "HUNTER350_ENGINEERING_TASK": "Fix the queue",
            "HUNTER350_ENGINEERING_ISSUE_BODY": "It currently stalls.",
        }):
            task = agent._task()
        self.assertIn("Fix the queue", task)
        self.assertIn("It currently stalls.", task)

    def test_provider_defaults_to_freepi_deepseek_model(self):
        with patch.dict(os.environ, {"FREEPI_MODEL": "deepseek-v4.1-flash"}, clear=True), patch("hunter350.ai_analysis._configured_ai_providers",
                   return_value=([("freepi", "test-key", "deepseek-v4.1-flash")], "freepi")) as configured, \
                 patch("hunter350.ai_analysis._provider_available", return_value=True), \
                 patch("hunter350.ai_analysis._call_provider_with_retry",
                   return_value=("proposal", 1, {})), \
                 patch("hunter350.ai_analysis._clear_provider_failure"):
            response, provider = agent._provider_call("test prompt")
        self.assertEqual(response, "proposal")
        self.assertEqual(provider, "freepi")
        configured.assert_called_once_with(None, "deepseek-v4.1-flash", None, None)

    def test_provider_failure_records_key_and_redacts_error(self):
        secret = "provider-secret-value-123"
        with patch("hunter350.ai_analysis._configured_ai_providers",
                   return_value=([("freepi", secret, "test-model")], "freepi")), \
                 patch("hunter350.ai_analysis._provider_available", return_value=True), \
                 patch("hunter350.ai_analysis._call_provider_with_retry",
                       side_effect=RuntimeError("failed with " + secret)), \
                 patch("hunter350.ai_analysis._record_provider_failure") as record, \
                 self.assertRaises(agent.EngineeringError) as caught:
            agent._provider_call("test prompt")
        self.assertEqual(record.call_args.args[0], "freepi")
        self.assertEqual(record.call_args.kwargs["key"], secret)
        self.assertEqual(record.call_args.kwargs["model"], "test-model")
        self.assertNotIn(secret, str(caught.exception))
        self.assertIn("[REDACTED]", str(caught.exception))

    def test_provider_context_redacts_common_credentials(self):
        source = "GEMINI_API_KEY=example-secret-value\nAuthorization: Bearer abc.def.ghi\nsk-abcdefghijklmnopqrstuvwxyz123456"
        redacted = agent._redact_context(source)
        self.assertNotIn("example-secret-value", redacted)
        self.assertNotIn("abc.def.ghi", redacted)
        self.assertNotIn("sk-abcdefghijklmnopqrstuvwxyz123456", redacted)
        self.assertIn("[REDACTED]", redacted)

    def test_git_diff_export_includes_new_untracked_proposal_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "Hunter350 Test"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.email", "hunter350-test@example.invalid"], cwd=root, check=True)
            (root / "tracked.md").write_text("baseline\\n", encoding="utf-8")
            subprocess.run(["git", "add", "tracked.md"], cwd=root, check=True)
            subprocess.run(["git", "commit", "-qm", "baseline"], cwd=root, check=True)

            (root / "new-proposal.md").write_text("new proposal\\n", encoding="utf-8")
            status = subprocess.run(
                ["git", "status", "--porcelain", "--untracked-files=all"],
                cwd=root, check=True, text=True, capture_output=True,
            ).stdout
            self.assertIn("new-proposal.md", status)
            subprocess.run(["git", "add", "-N", "--", "."], cwd=root, check=True)
            patch = subprocess.run(
                ["git", "diff", "--binary", "HEAD"],
                cwd=root, check=True, text=True, capture_output=True,
            ).stdout
            self.assertIn("new-proposal.md", patch)
            self.assertIn("new proposal", patch)

    def test_engineering_workflow_has_read_only_token_and_no_automatic_publication(self):
        from pathlib import Path
        workflow = (
            Path(__file__).resolve().parents[1]
            / ".github" / "workflows" / "autonomous-engineering.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("permissions:\n  contents: read", workflow)
        self.assertNotIn("contents: write", workflow)
        self.assertNotIn("pull-requests: write", workflow)
        self.assertNotIn("GH_TOKEN:", workflow)
        self.assertNotIn("engineering_agent publish", workflow)
        self.assertIn("actions/upload-artifact@", workflow)
        self.assertIn("steps.export.outputs.has_proposal == 'true'", workflow)
        self.assertIn("No proposal changes were produced", workflow)
        self.assertIn("git status --porcelain --untracked-files=all", workflow)
        self.assertIn("git add -N -- .", workflow)

    def test_provider_smoke_workflow_uses_only_freepi_and_python_312(self):
        from pathlib import Path
        workflow = (
            Path(__file__).resolve().parents[1]
            / ".github" / "workflows" / "ai-provider-smoke-test.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("FREEPI_API_KEY", workflow)
        self.assertNotIn("FREEAI", workflow)
        self.assertIn('python-version: "3.12"', workflow)

    def test_self_maintenance_command_environment_never_receives_github_tokens(self):
        with patch.dict(os.environ, {
            "GH_TOKEN": "github-secret",
            "GITHUB_TOKEN": "github-secret-2",
            "FREEPI_API_KEY": "provider-secret",
            "SMTP_USER": "smtp-user",
            "SMTP_HOST": "smtp.example.invalid",
            "HTTP_PROXY": "http://proxy.example.invalid",
        }, clear=False), patch("hunter350.self_maintenance.subprocess.run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = ""
            run.return_value.stderr = ""
            self_maintenance._run(["python", "--version"])
        child_env = run.call_args.kwargs["env"]
        self.assertNotIn("GH_TOKEN", child_env)
        self.assertNotIn("GITHUB_TOKEN", child_env)
        self.assertNotIn("FREEPI_API_KEY", child_env)
        self.assertNotIn("SMTP_USER", child_env)
        self.assertNotIn("SMTP_HOST", child_env)
        self.assertNotIn("HTTP_PROXY", child_env)

    def test_command_environment_strips_provider_and_github_secrets(self):
        with patch.dict(os.environ, {
            "GROQ_API_KEY": "do-not-leak",
            "GH_TOKEN": "github-secret",
            "GITHUB_TOKEN": "github-secret-2",
            "SMTP_USER": "smtp-user",
            "SMTP_HOST": "smtp.example.invalid",
            "HTTP_PROXY": "http://proxy.example.invalid",
        }, clear=False), patch("hunter350.engineering_agent.subprocess.run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = ""
            run.return_value.stderr = ""
            agent._run(["python", "--version"])
        child_env = run.call_args.kwargs["env"]
        self.assertNotIn("GROQ_API_KEY", child_env)
        self.assertNotIn("GH_TOKEN", child_env)
        self.assertNotIn("GITHUB_TOKEN", child_env)


if __name__ == "__main__":
    unittest.main()


class PublicationDisabledTests(unittest.TestCase):
    def test_engineering_agent_cannot_push_or_open_pull_requests(self):
        with self.assertRaisesRegex(agent.EngineeringError, "publication is disabled"):
            agent.publish()

    def test_self_maintenance_cannot_push_or_open_pull_requests(self):
        with self.assertRaisesRegex(self_maintenance.MaintenanceError, "publication is disabled"):
            self_maintenance.publish()

    def test_cli_does_not_offer_publish_mode(self):
        with patch("sys.argv", ["engineering_agent.py", "publish"]), self.assertRaisesRegex(agent.EngineeringError, "Unknown command"):
            agent.main()

