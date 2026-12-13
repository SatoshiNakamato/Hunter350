import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350 import self_maintenance as maintenance


class SelfMaintenancePermissionsTests(unittest.TestCase):
    def test_create_new_package_module_is_allowed(self):
        with tempfile.TemporaryDirectory() as temp:
            with patch.object(maintenance, "ROOT", Path(temp)):
                self.assertEqual(
                    maintenance.allowed_change("hunter350/new_adapter.py", "create"),
                    Path(temp) / "hunter350/new_adapter.py",
                )

    def test_create_docs_and_learning_json_is_allowed(self):
        with tempfile.TemporaryDirectory() as temp:
            with patch.object(maintenance, "ROOT", Path(temp)):
                self.assertEqual(
                    maintenance.allowed_change("docs/research.md", "create"),
                    Path(temp) / "docs/research.md",
                )
                self.assertEqual(
                    maintenance.allowed_change("resources/poc_intelligence/extra.json", "create"),
                    Path(temp) / "resources/poc_intelligence/extra.json",
                )

    def test_delete_action_is_always_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            with patch.object(maintenance, "ROOT", Path(temp)):
                with self.assertRaises(maintenance.MaintenanceError):
                    maintenance.allowed_change("hunter350/new_adapter.py", "delete")

    def test_existing_file_cannot_be_overwritten_by_create(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target = root / "hunter350" / "new_adapter.py"
            target.parent.mkdir()
            target.write_text("existing", encoding="utf-8")
            with patch.object(maintenance, "ROOT", root):
                with self.assertRaises(maintenance.MaintenanceError):
                    maintenance.allowed_change("hunter350/new_adapter.py", "create")

    def test_protected_modules_and_existing_tests_cannot_be_modified(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "hunter350").mkdir()
            (root / "tests").mkdir()
            (root / "tests" / "test_existing.py").write_text("", encoding="utf-8")
            with patch.object(maintenance, "ROOT", root):
                with self.assertRaises(maintenance.MaintenanceError):
                    maintenance.allowed_change("hunter350/scope.py", "create")
                with self.assertRaises(maintenance.MaintenanceError):
                    maintenance.allowed_change("hunter350/upstream_tools.py", "update")
                with self.assertRaises(maintenance.MaintenanceError):
                    maintenance.allowed_change("hunter350/poc_intelligence.py", "update")
                with self.assertRaises(maintenance.MaintenanceError):
                    maintenance.allowed_change("tests/test_existing.py", "update")

    def test_path_traversal_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            with patch.object(maintenance, "ROOT", Path(temp)):
                with self.assertRaises(maintenance.MaintenanceError):
                    maintenance.allowed_change("docs/../scope.py", "create")


if __name__ == "__main__":
    unittest.main()
