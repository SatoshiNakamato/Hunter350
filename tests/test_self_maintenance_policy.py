"""Regression tests for the self-maintenance write boundary."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350 import self_maintenance as maintenance


class SelfMaintenancePolicyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "hunter350").mkdir()
        (self.root / "tests").mkdir()
        (self.root / "hunter350" / "status_dashboard.py").write_text("# dashboard\n")
        (self.root / "hunter350" / "validation.py").write_text("# protected\n")
        self.patch_root = patch.object(maintenance, "ROOT", self.root)
        self.patch_root.start()

    def tearDown(self):
        self.patch_root.stop()
        self.temp.cleanup()

    def test_security_critical_existing_modules_cannot_be_updated(self):
        protected = (
            "scope.py", "policy.py", "autonomous.py", "autonomous_validation.py",
            "account_access.py", "account_vault.py", "registration.py",
            "class_validators.py", "class_proof_contracts.py",
            "approved_fixture_validators.py", "chain_planner.py", "chain_executor.py",
            "chain_edge_evidence.py", "chain_fixture_adapter.py",
            "ssrf_validation.py", "browser.py", "worker.py", "reporting.py",
        )
        for name in protected:
            with self.subTest(name=name):
                with self.assertRaises(maintenance.MaintenanceError):
                    maintenance.allowed_change("hunter350/" + name, "update")

    def test_only_explicitly_allowlisted_presentation_module_can_be_updated(self):
        result = maintenance.allowed_change("hunter350/status_dashboard.py", "update")
        self.assertEqual(result, self.root / "hunter350" / "status_dashboard.py")
        with self.assertRaises(maintenance.MaintenanceError):
            maintenance.allowed_change("hunter350/contextual_learning.py", "update")

    def test_new_top_level_module_and_new_test_are_allowed(self):
        module = maintenance.allowed_change("hunter350/new_helper.py", "create")
        test = maintenance.allowed_change("tests/test_new_helper.py", "create")
        self.assertEqual(module, self.root / "hunter350" / "new_helper.py")
        self.assertEqual(test, self.root / "tests" / "test_new_helper.py")

    def test_existing_tests_cannot_be_overwritten(self):
        (self.root / "tests" / "test_existing.py").write_text("# existing\n")
        with self.assertRaises(maintenance.MaintenanceError):
            maintenance.allowed_change("tests/test_existing.py", "create")

    def test_symlink_to_protected_module_is_rejected(self):
        alias = self.root / "hunter350" / "status_dashboard.py"
        alias.unlink()
        alias.symlink_to(self.root / "hunter350" / "validation.py")
        with self.assertRaises(maintenance.MaintenanceError):
            maintenance.allowed_change("hunter350/status_dashboard.py", "update")

    def test_symlink_escape_is_rejected(self):
        outside = self.root.parent / (self.root.name + "-outside.py")
        outside.write_text("# outside\n")
        try:
            (self.root / "tests" / "test_escape.py").symlink_to(outside)
            with self.assertRaises(maintenance.MaintenanceError):
                maintenance.allowed_change("tests/test_escape.py", "create")
        finally:
            outside.unlink(missing_ok=True)

    def test_nested_and_traversal_paths_are_rejected(self):
        for path in ("hunter350/sub/module.py", "../tests/test_escape.py",
                     "tests/../hunter350/validation.py", "/tmp/test_escape.py"):
            with self.subTest(path=path):
                with self.assertRaises(maintenance.MaintenanceError):
                    maintenance.allowed_change(path, "create")


if __name__ == "__main__":
    unittest.main()
