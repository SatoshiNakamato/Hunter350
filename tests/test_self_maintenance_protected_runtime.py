"""Autonomous maintenance must reject aliases to protected repository files."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350.self_maintenance import MaintenanceError, allowed_change


class SelfMaintenanceProtectedRuntimeTests(unittest.TestCase):
    def test_worker_and_runtime_health_are_protected(self):
        for path in ("hunter350/worker.py", "hunter350/runtime_health.py", "hunter350/scope_guard.py",
         "hunter350/nuclei_runner.py", "hunter350/live_proof_registry.py",
         "hunter350/status_dashboard.py", "hunter350/capability_audit.py",
         "hunter350/research_resources.py", "hunter350/email_outbox.py", "hunter350/evidence_provenance.py"):
            with self.subTest(path=path):
                with self.assertRaises(MaintenanceError):
                    allowed_change(path, "update")

    def test_symlink_alias_cannot_overwrite_a_protected_module(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            package = root / "hunter350"
            package.mkdir()
            protected = package / "worker.py"
            protected.write_text("PROTECTED = True\n", encoding="utf-8")
            (package / "alias.py").symlink_to(protected)
            with patch("hunter350.self_maintenance.ROOT", root):
                with self.assertRaises(MaintenanceError):
                    allowed_change("hunter350/alias.py", "update")


if __name__ == "__main__":
    unittest.main()
