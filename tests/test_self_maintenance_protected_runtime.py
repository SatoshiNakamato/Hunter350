"""Critical runtime modules must never be editable by autonomous maintenance."""
import unittest

from hunter350.self_maintenance import MaintenanceError, allowed_change


class SelfMaintenanceProtectedRuntimeTests(unittest.TestCase):
    def test_worker_and_runtime_health_are_protected(self):
        for path in ("hunter350/worker.py", "hunter350/runtime_health.py"):
            with self.subTest(path=path):
                with self.assertRaises(MaintenanceError):
                    allowed_change(path, "update")


if __name__ == "__main__":
    unittest.main()
