"""Runtime health exposes account-vault key rotation errors clearly."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

from hunter350.account_vault import AccountVault
from hunter350.runtime_health import health_status


class RuntimeHealthVaultTests(unittest.TestCase):
    def test_key_mismatch_has_specific_health_status(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "vault.bin")
            old_key = Fernet.generate_key().decode()
            new_key = Fernet.generate_key().decode()
            AccountVault(path=path, key=old_key).put(
                "wickr", "A", {"status": "CREATED", "access_token": "old-token"}
            )
            env = {
                "HUNTER350_ACCOUNT_VAULT_KEY": new_key,
                "HUNTER350_ACCOUNT_VAULT_PATH": path,
            }
            with patch.dict(os.environ, env, clear=False):
                with patch(
                    "hunter350.research_memory.ResearchMemory.storage_status",
                    return_value={"ready": False},
                ):
                    result = health_status()
            self.assertEqual(result["account_vault_status"], "VAULT_KEY_MISMATCH")


if __name__ == "__main__":
    unittest.main()
