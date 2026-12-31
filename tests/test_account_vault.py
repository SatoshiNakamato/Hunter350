"""Encrypted account vault and one-shot registration lifecycle tests."""
import json
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.fernet import Fernet

from hunter350 import account_access, autonomous_validation
from hunter350.account_vault import AccountVault, AccountVaultError
from hunter350.registration import (
    RegistrationResult,
    _program_env_handle,
    provision_configured_program_accounts,
)

SAMPLE_REG_PREFIX = _program_env_handle("sample-program")


class AccountVaultTests(unittest.TestCase):
    def test_credentials_are_encrypted_and_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "vault.bin")
            key = Fernet.generate_key().decode()
            vault = AccountVault(path=path, key=key)
            vault.put("sample-program", "A", {"status": "CREATED", "access_token": "secret-token-a"})
            vault.put("sample-program", "B", {"status": "CREATED", "access_token": "secret-token-b"})
            encrypted = Path(path).read_bytes()
            self.assertNotIn(b"secret-token-a", encrypted)
            self.assertEqual(vault.tokens("sample-program"), ("secret-token-a", "secret-token-b"))
            self.assertEqual(Path(path).stat().st_mode & 0o777, 0o600)

    def test_concurrent_puts_do_not_lose_updates(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "vault.bin")
            key = Fernet.generate_key().decode()
            first = AccountVault(path=path, key=key)
            second = AccountVault(path=path, key=key)
            first.put("seed", "A", {"status": "CREATED", "access_token": "seed-token"})
            first_read = threading.Event()
            original_read = first._read

            def slow_read():
                value = original_read()
                first_read.set()
                time.sleep(0.5)
                return value

            first._read = slow_read
            errors = []

            def write_first():
                try:
                    first.put("prog-a", "A", {"status": "CREATED", "access_token": "token-a"})
                except Exception as exc:  # noqa: BLE001 - re-asserted in the main thread
                    errors.append(exc)

            thread = threading.Thread(target=write_first, daemon=True)
            thread.start()
            self.assertTrue(first_read.wait(5))
            second.put("prog-b", "A", {"status": "CREATED", "access_token": "token-b"})
            thread.join(10)
            self.assertFalse(thread.is_alive())
            self.assertEqual(errors, [])
            check = AccountVault(path=path, key=key)
            self.assertEqual(check.get("prog-a", "A")["access_token"], "token-a")
            self.assertEqual(check.get("prog-b", "A")["access_token"], "token-b")

    def test_concurrent_manual_imports_do_not_lose_updates(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "vault.bin")
            key = Fernet.generate_key().decode()
            first = AccountVault(path=path, key=key)
            second = AccountVault(path=path, key=key)
            first_read = threading.Event()
            original_read = first._read

            def slow_read():
                value = original_read()
                first_read.set()
                time.sleep(0.5)
                return value

            first._read = slow_read
            errors = []
            results = {}

            def import_first():
                try:
                    results["prog-a"] = first.import_manual_pair("prog-a", "a-token-1", "a-token-2")
                except Exception as exc:  # noqa: BLE001 - re-asserted in the main thread
                    errors.append(exc)

            thread = threading.Thread(target=import_first, daemon=True)
            thread.start()
            self.assertTrue(first_read.wait(5))
            results["prog-b"] = second.import_manual_pair("prog-b", "b-token-1", "b-token-2")
            thread.join(10)
            self.assertFalse(thread.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(results, {"prog-a": True, "prog-b": True})
            check = AccountVault(path=path, key=key)
            self.assertEqual(check.tokens("prog-a"), ("a-token-1", "a-token-2"))
            self.assertEqual(check.tokens("prog-b"), ("b-token-1", "b-token-2"))

    def test_symlinked_vault_lock_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "vault.bin")
            key = Fernet.generate_key().decode()
            vault = AccountVault(path=path, key=key)
            vault.put("sample-program", "A", {"status": "CREATED", "access_token": "token-a"})
            lock_path = Path(path + ".lock")
            lock_path.unlink()
            target = Path(directory) / "lock-target"
            target.write_text("x", encoding="utf-8")
            lock_path.symlink_to(target)
            with self.assertRaisesRegex(AccountVaultError, "lock"):
                vault.put("sample-program", "B", {"status": "CREATED", "access_token": "token-b"})
            # Reads do not need the lock and still return the intact state.
            self.assertEqual(vault.get("sample-program", "A")["access_token"], "token-a")
            self.assertEqual(vault.get("sample-program", "B"), {})

    def test_vault_lock_is_released_when_an_update_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "vault.bin")
            key = Fernet.generate_key().decode()
            vault = AccountVault(path=path, key=key)
            vault.put("sample-program", "A", {"status": "CREATED", "access_token": "token-a"})
            with self.assertRaisesRegex(AccountVaultError, "size limit"):
                vault.put("sample-program", "A", {
                    "status": "CREATED", "access_token": "replacement",
                    "metadata": "x" * (700 * 1024),
                })
            errors = []

            def write_b():
                try:
                    vault.put("sample-program", "B", {"status": "CREATED", "access_token": "token-b"})
                except Exception as exc:  # noqa: BLE001 - re-asserted in the main thread
                    errors.append(exc)

            thread = threading.Thread(target=write_b, daemon=True)
            thread.start()
            thread.join(10)
            self.assertFalse(thread.is_alive(), "vault lock was not released after a failed update")
            self.assertEqual(errors, [])
            self.assertEqual(vault.tokens("sample-program"), ("token-a", "token-b"))

    def test_oversized_vault_update_does_not_replace_existing_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "vault.bin")
            vault = AccountVault(path=path, key=Fernet.generate_key().decode())
            vault.put("sample-program", "A", {"status": "CREATED", "access_token": "token-a"})
            with self.assertRaisesRegex(AccountVaultError, "size limit"):
                vault.put("sample-program", "A", {
                    "status": "CREATED", "access_token": "replacement",
                    "metadata": "x" * (700 * 1024),
                })
            self.assertEqual(vault.get("sample-program", "A")["access_token"], "token-a")
    def test_vault_enforces_hard_cap_of_two_accounts_per_program(self):
        with tempfile.TemporaryDirectory() as directory:
            vault = AccountVault(path=str(Path(directory) / "vault.bin"),
                                 key=Fernet.generate_key().decode())
            vault.put("sample-program", "A", {"status": "CREATED", "access_token": "token-a"})
            vault.put("sample-program", "B", {"status": "CREATED", "access_token": "token-b"})
            with self.assertRaises(AccountVaultError):
                vault.put("sample-program", "C", {"status": "CREATED", "access_token": "token-c"})
            self.assertEqual(vault.tokens("sample-program"), ("token-a", "token-b"))

    def test_health_status_reports_empty_and_initialized_vault_without_secret_data(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "vault.bin")
            key = Fernet.generate_key().decode()
            vault = AccountVault(path=path, key=key)
            empty = vault.health_status()
            self.assertEqual(empty["status"], "READY_FOR_FIRST_IMPORT")
            self.assertTrue(empty["key_valid"])
            self.assertFalse(empty["vault_file_exists"])
            self.assertIsNone(empty["decryptable"])
            vault.put("sample-program", "A", {"status": "CREATED", "access_token": "private-token"})
            ready = vault.health_status()
            self.assertEqual(ready["status"], "READY")
            self.assertTrue(ready["decryptable"])
            self.assertEqual(ready["file_mode"], 0o600)
            self.assertNotIn("private-token", str(ready))

    def test_health_status_repairs_group_read_write_vault_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "vault.bin")
            key = Fernet.generate_key().decode()
            vault = AccountVault(path=path, key=key)
            vault.put("sample-program", "A", {"status": "CREATED", "access_token": "private-token"})
            os.chmod(path, 0o660)
            status = vault.health_status()
            self.assertEqual(status["status"], "READY")
            self.assertEqual(status["file_mode"], 0o600)
            self.assertEqual(AccountVault(path=path, key=key).get("sample-program", "A")["access_token"],
                             "private-token")

    def test_vault_refuses_to_follow_symlinked_vault_path(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            real = root / "real.bin"
            link = root / "vault.bin"
            key = Fernet.generate_key().decode()
            AccountVault(path=str(real), key=key).put(
                "sample-program", "A", {"status": "CREATED", "access_token": "private-token"})
            link.symlink_to(real)
            vault = AccountVault(path=str(link), key=key)
            with self.assertRaisesRegex(AccountVaultError, "regular file"):
                vault.get("sample-program", "A")

    def test_parent_symlink_is_resolved_before_vault_file_access(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            real_parent = root / "real-parent"
            real_parent.mkdir()
            linked_parent = root / "linked-parent"
            linked_parent.symlink_to(real_parent, target_is_directory=True)
            path = linked_parent / "vault.bin"
            vault = AccountVault(path=str(path), key=Fernet.generate_key().decode())
            self.assertEqual(vault.path, real_parent / "vault.bin")
            vault.put("sample-program", "A", {"status": "CREATED", "access_token": "token-a"})
            self.assertEqual(vault.get("sample-program", "A")["access_token"], "token-a")

    def test_recovery_lock_symlink_is_not_followed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "vault.bin"
            lock = root / "vault.bin.recovery.lock"
            victim = root / "victim.txt"
            victim.write_text("preserve", encoding="utf-8")
            lock.symlink_to(victim)
            with patch.dict(os.environ, {
                "HUNTER350_ACCOUNT_VAULT_RECOVERY": "ARCHIVE_AND_INITIALIZE",
            }), self.assertRaises(OSError):
                AccountVault(path=str(path), key=Fernet.generate_key().decode())
            self.assertEqual(victim.read_text(encoding="utf-8"), "preserve")

    def test_recovery_marker_symlink_is_not_read(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "vault.bin"
            marker = root / "vault.bin.recovery-complete"
            victim = root / "victim.json"
            victim.write_text('{"status":"FAKE"}', encoding="utf-8")
            marker.symlink_to(victim)
            vault = AccountVault(path=str(path), key=Fernet.generate_key().decode())
            self.assertEqual(vault.recovery_info["status"], "RECOVERY_MARKER_UNREADABLE")

    def test_hardlinked_vault_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "vault.bin"
            vault = AccountVault(path=str(path), key=Fernet.generate_key().decode())
            vault.put("sample-program", "A", {"status": "CREATED", "access_token": "token-a"})
            os.link(path, root / "vault-copy.bin")
            with self.assertRaisesRegex(AccountVaultError, "regular file"):
                vault.get("sample-program", "A")
    def test_health_status_rejects_wrong_key_for_existing_vault(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "vault.bin")
            AccountVault(path=path, key=Fernet.generate_key().decode()).put(
                "sample-program", "A", {"status": "CREATED", "access_token": "private-token"})
            wrong = AccountVault(path=path, key=Fernet.generate_key().decode())
            with self.assertRaises(AccountVaultError):
                wrong.health_status()
    def test_wrong_key_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "vault.bin")
            first = AccountVault(path=path, key=Fernet.generate_key().decode())
            first.put("sample-program", "A", {"status": "CREATED", "access_token": "secret"})
            second = AccountVault(path=path, key=Fernet.generate_key().decode())
            with self.assertRaises(AccountVaultError):
                second.get("sample-program", "A")

    def test_encrypted_vault_tokens_reach_live_validator_without_env_copy(self):
        with tempfile.TemporaryDirectory() as directory:
            key = Fernet.generate_key().decode()
            path = str(Path(directory) / "vault.bin")
            vault = AccountVault(path=path, key=key)
            vault.put("sample-program", "A", {"status": "CREATED", "access_token": "vault-token-a"})
            vault.put("sample-program", "B", {"status": "CREATED", "access_token": "vault-token-b"})
            names = account_access.credential_env_names("sample-program")
            env = {
                "HUNTER350_ACCOUNT_VAULT_KEY": key,
                "HUNTER350_ACCOUNT_VAULT_PATH": path,
                names["resource_id"]: "synthetic-object-1",
                names["marker"]: "marker-123456",
                names["target_template"]: "https://app.example/api/items/{{resource_id_b}}",
            }
            endpoint = {"url": "https://app.example/api/items/{id}", "scope_reference": "scope-1"}
            program = {"handle": "sample-program", "url": "https://manual_program_library.com/sample-program"}
            with patch.dict(os.environ, env, clear=False), patch("hunter350.validation.run_validation_plan_data") as run_plan:
                result = autonomous_validation._run_owned_auth_fixture(program, endpoint)
            self.assertEqual(result["status"], "CROSS_ACCOUNT_FIXTURE_PROCESSED")
            self.assertEqual(run_plan.call_args.kwargs["token_a_override"], "vault-token-a")
            self.assertEqual(run_plan.call_args.kwargs["token_b_override"], "vault-token-b")
            self.assertNotIn("vault-token-a", str(run_plan.call_args.args[0]))

    def test_vault_credentials_are_detected_without_requesting_tokens_again(self):
        with tempfile.TemporaryDirectory() as directory:
            key = Fernet.generate_key().decode()
            path = str(Path(directory) / "vault.bin")
            vault = AccountVault(path=path, key=key)
            vault.put("sample-program", "A", {"status": "CREATED", "access_token": "token-a"})
            vault.put("sample-program", "B", {"status": "CREATED", "access_token": "token-b"})
            with patch.dict(os.environ, {
                "HUNTER350_ACCOUNT_VAULT_KEY": key,
                "HUNTER350_ACCOUNT_VAULT_PATH": path,
            }, clear=False):
                status = account_access.account_credentials_status("sample-program")
                request = account_access.account_request_summary(
                    {"handle": "sample-program", "policy": "Account registration is allowed. Multiple test accounts are allowed."},
                    [{"class": "idor", "endpoint": "https://app.example/api/object"}])
        self.assertTrue(status["program_scoped_two_account_credentials_ready"])
        self.assertFalse(status["owned_synthetic_resource_ready"])
        self.assertTrue(request["needed"])
        self.assertTrue(request["credentials_ready"])
        self.assertEqual(request["reason"], "RESEARCHER_SYNTHETIC_RESOURCE_REQUIRED")

    def test_manual_runtime_pair_is_imported_once_and_removed_from_environment(self):
        with tempfile.TemporaryDirectory() as directory:
            key = Fernet.generate_key().decode()
            path = str(Path(directory) / "vault.bin")
            names = account_access.credential_env_names("sample-program")
            env = {
                "HUNTER350_ACCOUNT_VAULT_KEY": key,
                "HUNTER350_ACCOUNT_VAULT_PATH": path,
                names["account_a"]: "manual-token-a",
                names["account_b"]: "manual-token-b",
            }
            with patch.dict(os.environ, env, clear=False):
                self.assertEqual(account_access.load_program_bearer_tokens("sample-program"),
                                 ("manual-token-a", "manual-token-b"))
                self.assertNotIn(names["account_a"], os.environ)
                self.assertNotIn(names["account_b"], os.environ)
                encrypted = Path(path).read_bytes()
                self.assertNotIn(b"manual-token-a", encrypted)
                self.assertNotIn(b"manual-token-b", encrypted)
                self.assertEqual(account_access.load_program_bearer_tokens("sample-program"),
                                 ("manual-token-a", "manual-token-b"))
            vault = AccountVault(path=path, key=key)
            self.assertEqual(vault.get("sample-program", "A")["source"], "RESEARCHER_MANUAL_IMPORT")
            self.assertEqual(vault.get("sample-program", "B")["source"], "RESEARCHER_MANUAL_IMPORT")

    def test_pending_or_single_account_never_returns_two_tokens(self):
        with tempfile.TemporaryDirectory() as directory:
            vault = AccountVault(path=str(Path(directory) / "vault.bin"),
                                 key=Fernet.generate_key().decode())
            vault.put("sample-program", "A", {"status": "CREATED", "access_token": "token-a"})
            self.assertEqual(vault.tokens("sample-program"), ("", ""))
            vault.put("sample-program", "B", {"status": "PENDING"})
            self.assertEqual(vault.tokens("sample-program"), ("", ""))


class AutomaticProvisioningTests(unittest.TestCase):
    def setUp(self):
        self.approval_patcher = patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "true"})
        self.approval_patcher.start()
        self.addCleanup(self.approval_patcher.stop)
        self.program_patcher = patch("hunter350.program_library.fetch_program_details", return_value={
            "handle": "sample-program", "research_eligible": True,
            "policy": "Automated testing is allowed. Account registration is allowed. Multiple test accounts are allowed.",
        })
        self.program_patcher.start()
        self.addCleanup(self.program_patcher.stop)

    def test_disabled_registration_does_not_fetch_scope_or_contact_target(self):
        with patch("hunter350.registration._OPERATOR_AUTH_PATH",
                   Path(tempfile.gettempdir()) / "absent-operator-auth.json"), \
             patch.dict(os.environ, {}, clear=False):
            os.environ.pop(f"H350_REG_{SAMPLE_REG_PREFIX}_ENABLED", None)
            with patch("hunter350.program_library.fetch_structured_scopes") as scopes:
                result = provision_configured_program_accounts({
                    "handle": "sample-program", "research_eligible": True,
                    "policy": "Automated testing is allowed. Account registration is allowed. Multiple test accounts are allowed.",
                })
        self.assertEqual(result["status"], "REGISTRATION_NOT_ENABLED")
        scopes.assert_not_called()

    def test_ineligible_program_is_blocked_before_scope_fetch(self):
        env = {f"H350_REG_{SAMPLE_REG_PREFIX}_ENABLED": "true"}
        with patch.dict(os.environ, env, clear=False), patch("hunter350.program_library.fetch_structured_scopes") as scopes:
            result = provision_configured_program_accounts({"handle": "sample-program",
                                                             "research_eligible": False})
        self.assertEqual(result["status"], "BLOCKED_PROGRAM_NOT_RESEARCH_ELIGIBLE")
        scopes.assert_not_called()

    def test_pending_registration_is_not_retried_automatically(self):
        with tempfile.TemporaryDirectory() as directory:
            key = Fernet.generate_key().decode()
            path = str(Path(directory) / "vault.bin")
            AccountVault(path=path, key=key).put("sample-program", "A", {
                "status": "PENDING", "idempotency_key": "prior-request-key"})
            env = {
                "HUNTER350_ACCOUNT_VAULT_KEY": key,
                "HUNTER350_ACCOUNT_VAULT_PATH": path,
                f"H350_REG_{SAMPLE_REG_PREFIX}_ENABLED": "true",
                f"H350_REG_{SAMPLE_REG_PREFIX}_CONSENT": "true",
                f"H350_REG_{SAMPLE_REG_PREFIX}_ENDPOINT": "https://app.example/api/register",
            }
            program = {"handle": "sample-program", "research_eligible": True,
                       "policy": "Automated testing is allowed. Account registration is allowed. Multiple test accounts are allowed."}
            asset = SimpleNamespace(identifier="app.example", eligible_for_submission=True, eligible_for_bounty=True, instruction="")
            with patch.dict(os.environ, env, clear=False), patch("hunter350.program_library.fetch_structured_scopes", return_value=[{}]), patch("hunter350.scope.scope_asset_from_api", return_value=asset), patch("hunter350.scope.url_is_in_scope", return_value=True), patch("hunter350.policy.automation_policy_status", return_value="AUTOMATION_ALLOWED"), patch("hunter350.policy.asset_automation_policy_status", return_value="AUTOMATION_ALLOWED"), patch("hunter350.registration.ExplicitRestJsonAdapter.provision") as provision:
                result = provision_configured_program_accounts(program)
            self.assertEqual(result["status"], "MANUAL_RECONCILIATION_REQUIRED")
            provision.assert_not_called()


    def test_unclear_signup_permission_blocks_before_scope_fetch(self):
        env = {f"H350_REG_{SAMPLE_REG_PREFIX}_ENABLED": "true"}
        program = {"handle": "sample-program", "research_eligible": True,
                   "policy": "Automated testing is allowed."}
        with patch("hunter350.registration._OPERATOR_AUTH_PATH",
                   Path(tempfile.gettempdir()) / "absent-operator-auth.json"), \
             patch.dict(os.environ, env, clear=False), patch("hunter350.program_library.fetch_structured_scopes") as scopes:
            result = provision_configured_program_accounts(program)
        self.assertEqual(result["status"], "BLOCKED_SIGNUP_PERMISSION_UNCLEAR_OR_PROHIBITED")
        scopes.assert_not_called()

    def test_out_of_scope_registration_endpoint_never_submits(self):
        with tempfile.TemporaryDirectory() as directory:
            env = {
                "HUNTER350_ACCOUNT_VAULT_KEY": Fernet.generate_key().decode(),
                "HUNTER350_ACCOUNT_VAULT_PATH": str(Path(directory) / "vault.bin"),
                f"H350_REG_{SAMPLE_REG_PREFIX}_ENABLED": "true",
                f"H350_REG_{SAMPLE_REG_PREFIX}_CONSENT": "true",
                f"H350_REG_{SAMPLE_REG_PREFIX}_ENDPOINT": "https://outside.example/register",
            }
            program = {"handle": "sample-program", "research_eligible": True,
                       "policy": "Automated testing is allowed. Account registration is allowed. Multiple test accounts are allowed."}
            asset = SimpleNamespace(identifier="app.example", eligible_for_submission=True, eligible_for_bounty=True, instruction="")
            with patch.dict(os.environ, env, clear=False), patch("hunter350.program_library.fetch_structured_scopes", return_value=[{}]), patch("hunter350.scope.scope_asset_from_api", return_value=asset), patch("hunter350.scope.url_is_in_scope", return_value=False), patch("hunter350.policy.automation_policy_status", return_value="AUTOMATION_ALLOWED"), patch("hunter350.policy.asset_automation_policy_status", return_value="AUTOMATION_ALLOWED"), patch("hunter350.registration.ExplicitRestJsonAdapter.provision") as provision:
                result = provision_configured_program_accounts(program)
            self.assertEqual(result["status"], "BLOCKED_ENDPOINT_NOT_IN_CURRENT_ELIGIBLE_SCOPE")
            provision.assert_not_called()

    def test_two_accounts_created_once_and_tokens_stored_encrypted(self):
        with tempfile.TemporaryDirectory() as directory:
            key = Fernet.generate_key().decode()
            env = {
                "HUNTER350_ACCOUNT_VAULT_KEY": key,
                "HUNTER350_ACCOUNT_VAULT_PATH": str(Path(directory) / "vault.bin"),
                f"H350_REG_{SAMPLE_REG_PREFIX}_ENABLED": "true",
                f"H350_REG_{SAMPLE_REG_PREFIX}_CONSENT": "true",
                f"H350_REG_{SAMPLE_REG_PREFIX}_ENDPOINT": "https://app.example/api/register",
                f"H350_REG_{SAMPLE_REG_PREFIX}_A_CONFIRMED": "true",
                f"H350_REG_{SAMPLE_REG_PREFIX}_B_CONFIRMED": "true",
                f"H350_REG_{SAMPLE_REG_PREFIX}_A_FIELDS_JSON": json.dumps({"email": f"$ENV:H350_REG_{SAMPLE_REG_PREFIX}_A_EMAIL",
                                                                       "password": f"$ENV:H350_REG_{SAMPLE_REG_PREFIX}_A_PASSWORD"}),
                f"H350_REG_{SAMPLE_REG_PREFIX}_B_FIELDS_JSON": json.dumps({"email": f"$ENV:H350_REG_{SAMPLE_REG_PREFIX}_B_EMAIL",
                                                                       "password": f"$ENV:H350_REG_{SAMPLE_REG_PREFIX}_B_PASSWORD"}),
                f"H350_REG_{SAMPLE_REG_PREFIX}_A_EMAIL": "researcher+a@example.com",
                f"H350_REG_{SAMPLE_REG_PREFIX}_B_EMAIL": "researcher+b@example.com",
                f"H350_REG_{SAMPLE_REG_PREFIX}_A_PASSWORD": "test-password-a",
                f"H350_REG_{SAMPLE_REG_PREFIX}_B_PASSWORD": "test-password-b",
            }
            program = {"handle": "sample-program", "research_eligible": True,
                       "policy": "Automated testing is allowed. Account registration is allowed. Multiple test accounts are allowed."}
            asset = SimpleNamespace(identifier="app.example", eligible_for_submission=True, eligible_for_bounty=True, instruction="")
            with patch.dict(os.environ, env, clear=False), \
                 patch("hunter350.program_library.fetch_structured_scopes", return_value=[{}]), \
                 patch("hunter350.scope.scope_asset_from_api", return_value=asset), \
                 patch("hunter350.scope.url_is_in_scope", return_value=True), \
                 patch("hunter350.policy.automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
                 patch("hunter350.policy.asset_automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
                 patch("hunter350.registration.ExplicitRestJsonAdapter.provision",
                       side_effect=[
                           RegistrationResult("CREATED_EPHEMERAL", "rest", "A", token="token-a", account_id="id-a"),
                           RegistrationResult("CREATED_EPHEMERAL", "rest", "B", token="token-b", account_id="id-b"),
                       ]) as provision:
                first = provision_configured_program_accounts(program)
                second = provision_configured_program_accounts(program)
            self.assertEqual(first["status"], "ACCOUNTS_READY")
            self.assertEqual(first["created"], 2)
            self.assertEqual(second["status"], "ACCOUNTS_ALREADY_CONFIGURED")
            self.assertEqual(provision.call_count, 2)
            vault_bytes = Path(env["HUNTER350_ACCOUNT_VAULT_PATH"]).read_bytes()
            self.assertNotIn(b"token-a", vault_bytes)
            self.assertNotIn(b"token-b", vault_bytes)
            vault = AccountVault(path=env["HUNTER350_ACCOUNT_VAULT_PATH"], key=key)
            self.assertEqual(vault.tokens("sample-program"), ("token-a", "token-b"))


if __name__ == "__main__":
    unittest.main()
