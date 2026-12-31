import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350 import self_maintenance as maintenance


class SelfMaintenancePermissionsTests(unittest.TestCase):
    def test_create_unclassified_package_module_is_rejected(self):
        # Runtime allowlist enforcement: a new module is classified by
        # neither set, so the self-maintenance route must reject creating it
        # (and updating it) even though it is absent from the denylist.
        with tempfile.TemporaryDirectory() as temp, patch.object(maintenance, "ROOT", Path(temp)):
            for action in ("create", "update"):
                with self.subTest(action=action), self.assertRaises(maintenance.MaintenanceError):
                    maintenance.allowed_change("hunter350/new_adapter.py", action)

    def test_create_explicitly_writable_package_module_is_allowed(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(maintenance, "ROOT", Path(temp)):
            self.assertEqual(
                maintenance.allowed_change("hunter350/lead_research.py", "create"),
                Path(temp) / "hunter350/lead_research.py",
            )

    def test_update_explicitly_writable_package_module_is_allowed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target = root / "hunter350" / "lead_research.py"
            target.parent.mkdir()
            target.write_text("existing", encoding="utf-8")
            with patch.object(maintenance, "ROOT", root):
                self.assertEqual(
                    maintenance.allowed_change("hunter350/lead_research.py", "update"),
                    target,
                )

    def test_create_docs_and_learning_json_is_allowed(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(maintenance, "ROOT", Path(temp)):
            self.assertEqual(
                maintenance.allowed_change("docs/research.md", "create"),
                Path(temp) / "docs/research.md",
            )
            self.assertEqual(
                maintenance.allowed_change("resources/poc_intelligence/extra.json", "create"),
                Path(temp) / "resources/poc_intelligence/extra.json",
            )

    def test_delete_action_is_always_rejected(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(maintenance, "ROOT", Path(temp)), self.assertRaises(maintenance.MaintenanceError):
            maintenance.allowed_change("hunter350/lead_research.py", "delete")

    def test_existing_file_cannot_be_overwritten_by_create(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target = root / "hunter350" / "lead_research.py"
            target.parent.mkdir()
            target.write_text("existing", encoding="utf-8")
            with patch.object(maintenance, "ROOT", root), self.assertRaises(maintenance.MaintenanceError):
                maintenance.allowed_change("hunter350/lead_research.py", "create")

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
        with tempfile.TemporaryDirectory() as temp, patch.object(maintenance, "ROOT", Path(temp)), self.assertRaises(maintenance.MaintenanceError):
            maintenance.allowed_change("docs/../scope.py", "create")


if __name__ == "__main__":
    unittest.main()
