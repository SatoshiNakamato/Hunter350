"""Periodic liveness must not decrypt or validate the account vault."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

from hunter350 import runtime_health
from hunter350.account_vault import AccountVault
from hunter350.runtime_health import health_status


class RuntimeHealthVaultTests(unittest.TestCase):
    def test_vault_integrity_is_not_part_of_periodic_liveness(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "vault.bin")
            heartbeat = Path(directory) / "worker.heartbeat"
            heartbeat.touch()
            old_key = Fernet.generate_key().decode()
            new_key = Fernet.generate_key().decode()
            AccountVault(path=path, key=old_key).put(
                "wickr", "A", {"status": "CREATED", "access_token": "old-token"}
            )
            env = {
                "HUNTER350_ACCOUNT_VAULT_KEY": new_key,
                "HUNTER350_ACCOUNT_VAULT_PATH": path,
                "HUNTER350_RESEARCH_STATE": str(Path(directory) / "research.json"),
            }
            with (
                patch.dict(os.environ, env, clear=False),
                patch.object(runtime_health, "HEARTBEAT", heartbeat),
                patch.object(AccountVault, "health_status",
                             side_effect=AssertionError("liveness must not decrypt the vault")),
            ):
                result = health_status()
            self.assertEqual(result["status"], "HEALTHY")
            self.assertNotIn("account_vault_status", result)


if __name__ == "__main__":
    unittest.main()
