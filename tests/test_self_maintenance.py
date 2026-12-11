import unittest

from hunter350.self_maintenance import MaintenanceError, allowed_change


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

    def test_new_tests_must_follow_test_prefix(self):
        with self.assertRaises(MaintenanceError):
            allowed_change("tests/unsafe.py", "create")


if __name__ == "__main__":
    unittest.main()
