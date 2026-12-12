"""Deployment entrypoint and process command safety checks."""
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class DeploymentConfigTests(unittest.TestCase):
    def test_procfile_starts_continuous_worker_not_one_shot_discovery(self):
        procfile = (ROOT / "Procfile").read_text(encoding="utf-8")
        self.assertIn("python -m hunter350 --worker", procfile)

    def test_worker_container_drops_root_and_restricts_persistent_state(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        entrypoint = (ROOT / "docker-entrypoint.sh").read_text(encoding="utf-8")
        self.assertIn("gosu", dockerfile)
        self.assertIn("ENTRYPOINT", dockerfile)
        self.assertIn("chmod 0700 /data", dockerfile)
        self.assertNotIn("chmod 0777 /data", dockerfile)
        self.assertIn("chown -R hunter350:hunter350 /data", entrypoint)
        self.assertIn("chmod 0700 /data", entrypoint)
        self.assertIn('exec gosu hunter350 "$@"', entrypoint)
        self.assertIn('--worker', dockerfile)


if __name__ == "__main__":
    unittest.main()
