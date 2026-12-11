import os
import unittest
from unittest.mock import patch

from hunter350.self_maintenance import MaintenanceError, _run, allowed_change


class SelfMaintenanceGuardTests(unittest.TestCase):
    def test_allows_new_package_module(self):
        path = allowed_change("hunter350/new_safe_module.py", "create")
        self.assertTrue(str(path).endswith("hunter350/new_safe_module.py"))

    def test_rejects_protected_security_modules(self):
        for name in ("scope.py", "impact_gate.py", "validation.py",
                     "hackerone.py", "reporting.py", "alerts.py",
                     "findings.py", "correlation.py", "self_maintenance.py"):
            with self.subTest(name=name):
                with self.assertRaises(MaintenanceError):
                    allowed_change(f"hunter350/{name}", "update")

    def test_rejects_path_traversal_and_non_python_files(self):
        for name in ("../README.md", "hunter350/../../outside.py",
                     ".github/workflows/unsafe.yml", "hunter350/secret.txt"):
            with self.subTest(name=name):
                with self.assertRaises(MaintenanceError):
                    allowed_change(name, "create")

    def test_existing_tests_cannot_be_overwritten(self):
        with self.assertRaises(MaintenanceError):
            allowed_change("tests/test_impact_gate.py", "update")


    def test_subprocesses_do_not_inherit_model_or_github_secrets(self):
        with patch.dict(os.environ, {
            "GEMINI_API_KEY": "must-not-leak",
            "GH_TOKEN": "must-not-leak",
            "GITHUB_TOKEN": "must-not-leak",
        }, clear=False):
            with patch("hunter350.self_maintenance.subprocess.run") as run:
                run.return_value.returncode = 0
                run.return_value.stdout = "ok"
                run.return_value.stderr = ""
                _run(["python", "-c", "pass"])
                child_env = run.call_args.kwargs["env"]
                self.assertNotIn("GEMINI_API_KEY", child_env)
                self.assertNotIn("GH_TOKEN", child_env)
                self.assertNotIn("GITHUB_TOKEN", child_env)

    def test_new_tests_must_follow_test_prefix(self):
        with self.assertRaises(MaintenanceError):
            allowed_change("tests/unsafe.py", "create")


if __name__ == "__main__":
    unittest.main()
