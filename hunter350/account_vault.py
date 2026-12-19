"""Encrypted persistent vault for target-application test-account credentials."""

from __future__ import annotations

# isort: off
import datetime
import json
import os
import pathlib
import stat
import tempfile
# isort: on


MAX_RESEARCHER_TEST_ACCOUNTS = 2
ACCOUNT_LABELS = ("A", "B")


class AccountVaultError(RuntimeError):
    pass


class AccountVault:
    """Fernet-encrypted account state; plaintext secrets never reach research.json."""
    def __init__(self, path: str | None = None, key: str | None = None):
        key = key if key is not None else os.getenv("HUNTER350_ACCOUNT_VAULT_KEY", "")
        if not key:
            raise AccountVaultError("HUNTER350_ACCOUNT_VAULT_KEY is not configured.")
        try:
            from cryptography.fernet import Fernet, InvalidToken
            self._fernet = Fernet(key.encode("ascii"))
            self._invalid_token = InvalidToken
        except Exception as exc:
            raise AccountVaultError("Account vault encryption is unavailable or the key is invalid.") from exc
        self.path = pathlib.Path(path or os.getenv("HUNTER350_ACCOUNT_VAULT_PATH", "/data/account_vault.bin"))
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def health_status(self) -> dict:
        """Check key, persistent mount, permissions and existing ciphertext without writing."""
        data_root = pathlib.Path("/data")
        requires_mount = self.path == data_root or data_root in self.path.parents
        mount_active = data_root.is_mount() if requires_mount else None
        parent_exists = self.path.parent.exists()
        writable = parent_exists and os.access(self.path.parent, os.W_OK)
        file_exists = self.path.is_file()
        base = {
            "path": str(self.path), "key_valid": True,
            "requires_data_mount": requires_mount, "data_mount_active": mount_active,
            "parent_exists": parent_exists, "writable": writable,
            "vault_file_exists": file_exists,
        }
        if requires_mount and not mount_active:
            return {**base, "decryptable": None, "file_mode": None, "status": "PERSISTENT_VOLUME_NOT_MOUNTED"}
        if not parent_exists or not writable:
            return {**base, "decryptable": None, "file_mode": None, "status": "VAULT_PATH_NOT_WRITABLE"}
        # _read decrypts and validates existing ciphertext; a missing file is not created.
        self._read()
        mode = stat.S_IMODE(self.path.stat().st_mode) if file_exists else None
        return {**base, "decryptable": True if file_exists else None, "file_mode": mode,
                "status": ("INSECURE_FILE_PERMISSIONS" if file_exists and mode != 0o600
                           else "READY" if file_exists else "READY_FOR_FIRST_IMPORT")}

    def _read(self) -> dict:
        if not self.path.exists():
            return {"version": 1, "programs": {}}
        try:
            encrypted = self.path.read_bytes()
            plaintext = self._fernet.decrypt(encrypted)
            value = json.loads(plaintext.decode("utf-8"))
        except self._invalid_token as exc:
            raise AccountVaultError("Account vault key does not match the stored vault.") from exc
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AccountVaultError("Account vault is unreadable; no credentials were loaded.") from exc
        if not isinstance(value, dict) or value.get("version") != 1 or not isinstance(value.get("programs"), dict):
            raise AccountVaultError("Account vault format is invalid.")
        return value

    def _write(self, value: dict) -> None:
        encrypted = self._fernet.encrypt(json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        fd, temporary = tempfile.mkstemp(prefix=".account-vault-", dir=str(self.path.parent))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(encrypted)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
            os.chmod(self.path, 0o600)
        finally:
            try:
                if os.path.exists(temporary):
                    os.unlink(temporary)
            except OSError:
                pass

    def get(self, program_handle: str, account_label: str) -> dict:
        if account_label not in ACCOUNT_LABELS:
            raise AccountVaultError("Account label must be A or B.")
        value = self._read()
        row = value["programs"].get(str(program_handle), {}).get(account_label, {})
        return dict(row) if isinstance(row, dict) else {}

    def put(self, program_handle: str, account_label: str, row: dict) -> None:
        if account_label not in ACCOUNT_LABELS or not isinstance(row, dict):
            raise AccountVaultError("Invalid account vault entry; only Account A and Account B are permitted.")
        value = self._read()
        program = value["programs"].setdefault(str(program_handle), {})
        existing_labels = {label for label in ACCOUNT_LABELS if program.get(label)}
        if account_label not in existing_labels and len(existing_labels) >= MAX_RESEARCHER_TEST_ACCOUNTS:
            raise AccountVaultError("Per-program researcher test-account cap reached (maximum 2: A and B).")
        program[account_label] = dict(row)
        self._write(value)

    def import_manual_pair(self, program_handle: str, token_a: str, token_b: str) -> bool:
        """Atomically import two researcher-supplied bearer tokens once; never overwrite existing state."""
        if (not isinstance(token_a, str) or not isinstance(token_b, str)
                or not token_a.strip() or not token_b.strip() or token_a.strip() == token_b.strip()):
            raise AccountVaultError("Two non-empty, distinct account tokens are required.")
        value = self._read()
        program = value["programs"].setdefault(str(program_handle), {})
        if program.get("A") or program.get("B"):
            return False
        imported_at = datetime.datetime.now(datetime.UTC).isoformat()
        program["A"] = {"status": "CREATED", "access_token": token_a.strip(),
                        "source": "RESEARCHER_MANUAL_IMPORT", "imported_at": imported_at}
        program["B"] = {"status": "CREATED", "access_token": token_b.strip(),
                        "source": "RESEARCHER_MANUAL_IMPORT", "imported_at": imported_at}
        self._write(value)
        return True

    def tokens(self, program_handle: str) -> tuple[str, str]:
        a, b = self.get(program_handle, "A"), self.get(program_handle, "B")
        token_a = a.get("access_token", "") if a.get("status") == "CREATED" else ""
        token_b = b.get("access_token", "") if b.get("status") == "CREATED" else ""
        if not isinstance(token_a, str) or not isinstance(token_b, str) or not token_a or not token_b or token_a == token_b:
            return "", ""
        return token_a, token_b


def load_vault_tokens(program_handle: str) -> tuple[str, str]:
    try:
        return AccountVault().tokens(program_handle)
    except AccountVaultError:
        return "", ""
