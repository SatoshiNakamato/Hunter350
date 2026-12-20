"""Explicit, one-shot recovery tests for encrypted account vaults."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

from hunter350.account_vault import AccountVault, AccountVaultError


class AccountVaultRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.path = Path(self.tempdir.name) / "account_vault.bin"
        self.old_key = Fernet.generate_key().decode()
        self.new_key = Fernet.generate_key().decode()

    def test_wrong_key_never_resets_vault_without_explicit_confirmation(self):
        original = AccountVault(path=str(self.path), key=self.old_key)
        original.put("wickr", "A", {"status": "CREATED", "access_token": "old-secret"})
        ciphertext = self.path.read_bytes()

        with patch.dict(os.environ, {}, clear=True):
            wrong_key_vault = AccountVault(path=str(self.path), key=self.new_key)
            with self.assertRaisesRegex(AccountVaultError, "key does not match"):
                wrong_key_vault.health_status()
        self.assertEqual(self.path.read_bytes(), ciphertext)
        self.assertFalse(list(self.path.parent.glob("account_vault.bin.recovery-backup-*")))

    def test_explicit_recovery_archives_ciphertext_and_initializes_new_vault_once(self):
        original = AccountVault(path=str(self.path), key=self.old_key)
        original.put("wickr", "A", {"status": "CREATED", "access_token": "old-secret"})
        ciphertext = self.path.read_bytes()

        with patch.dict(os.environ, {"HUNTER350_ACCOUNT_VAULT_RECOVERY": "ARCHIVE_AND_INITIALIZE"}):
            recovered = AccountVault(path=str(self.path), key=self.new_key)
            status = recovered.health_status()
            backups = list(self.path.parent.glob("account_vault.bin.recovery-backup-*"))
            self.assertEqual(status["status"], "READY")
            self.assertEqual(status["recovery"]["status"], "ARCHIVED_AND_INITIALIZED")
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_bytes(), ciphertext)
            self.assertEqual(backups[0].stat().st_mode & 0o777, 0o600)
            self.assertEqual(recovered._read(), {"version": 1, "programs": {}})

            recovered.put("wickr", "A", {"status": "CREATED", "access_token": "new-secret"})
            restarted = AccountVault(path=str(self.path), key=self.new_key)
            self.assertEqual(restarted.get("wickr", "A")["access_token"], "new-secret")
            self.assertEqual(len(list(self.path.parent.glob("account_vault.bin.recovery-backup-*"))), 1)

    def test_explicit_recovery_does_not_replace_a_vault_already_openable_by_new_key(self):
        vault = AccountVault(path=str(self.path), key=self.new_key)
        vault.put("wickr", "A", {"status": "CREATED", "access_token": "preserve-me"})
        ciphertext = self.path.read_bytes()

        with patch.dict(os.environ, {"HUNTER350_ACCOUNT_VAULT_RECOVERY": "ARCHIVE_AND_INITIALIZE"}):
            checked = AccountVault(path=str(self.path), key=self.new_key)
            self.assertEqual(checked.get("wickr", "A")["access_token"], "preserve-me")
            self.assertEqual(checked.recovery_info["status"], "SKIPPED_ALREADY_DECRYPTABLE")
        self.assertEqual(self.path.read_bytes(), ciphertext)
        self.assertFalse(list(self.path.parent.glob("account_vault.bin.recovery-backup-*")))

    def test_corrupt_vault_is_not_archived_or_replaced(self):
        self.path.write_bytes(b"not-a-fernet-vault")
        corrupted = self.path.read_bytes()

        with patch.dict(os.environ, {"HUNTER350_ACCOUNT_VAULT_RECOVERY": "ARCHIVE_AND_INITIALIZE"}):
            corrupt_vault = AccountVault(path=str(self.path), key=self.new_key)
            with self.assertRaisesRegex(AccountVaultError, "unreadable"):
                corrupt_vault.health_status()
        self.assertEqual(self.path.read_bytes(), corrupted)
        self.assertFalse(list(self.path.parent.glob("account_vault.bin.recovery-backup-*")))


if __name__ == "__main__":
    unittest.main()
