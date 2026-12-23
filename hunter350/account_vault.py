"""Encrypted persistent vault for target-application test-account credentials."""

from __future__ import annotations

# isort: off
import base64
import binascii
import datetime
import fcntl
import json
import os
import pathlib
import re
import stat
import tempfile
from contextlib import contextmanager
# isort: on


MAX_RESEARCHER_TEST_ACCOUNTS = 2
ACCOUNT_LABELS = ("A", "B")
RECOVERY_ENV = "HUNTER350_ACCOUNT_VAULT_RECOVERY"
RECOVERY_CONFIRMATION = "ARCHIVE_AND_INITIALIZE"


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
        self._recovery_marker = self.path.with_name(self.path.name + ".recovery-complete")
        self.recovery_info: dict | None = None
        self._recover_if_explicitly_requested()
        self._load_recovery_info()

    def _ensure_storage_ready(self) -> None:
        data_root = pathlib.Path("/data")
        requires_mount = self.path == data_root or data_root in self.path.parents
        if requires_mount and not data_root.is_mount():
            raise AccountVaultError("Persistent account vault volume is not mounted.")
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        except OSError as exc:
            raise AccountVaultError("Account vault directory is unavailable.") from exc

    @staticmethod
    def _program_key(program_handle: str) -> str:
        handle = str(program_handle or "").strip().lower()
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,127}", handle):
            raise AccountVaultError("Program handle is invalid.")
        return handle

    @staticmethod
    def _account_key(account_label: str) -> str:
        label = str(account_label or "").strip().upper()
        if label not in ACCOUNT_LABELS:
            raise AccountVaultError("Account label must be A or B.")
        return label

    @contextmanager
    def _locked(self):
        self._ensure_storage_ready()
        lock_path = self.path.with_name(self.path.name + ".lock")
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        lock_fd = None
        locked = False
        try:
            lock_fd = os.open(lock_path, flags, 0o600)
            info = os.fstat(lock_fd)
            if not stat.S_ISREG(info.st_mode):
                raise AccountVaultError("Account vault lock must be a regular file.")
            os.fchmod(lock_fd, 0o600)
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            locked = True
        except AccountVaultError:
            if lock_fd is not None:
                os.close(lock_fd)
            raise
        except OSError as exc:
            if lock_fd is not None:
                os.close(lock_fd)
            raise AccountVaultError("Account vault lock could not be acquired safely.") from exc
        try:
            yield
        finally:
            if locked:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            if lock_fd is not None:
                os.close(lock_fd)


    def _load_recovery_info(self) -> None:
        if not self._recovery_marker.exists():
            return
        try:
            value = json.loads(self._recovery_marker.read_text(encoding="utf-8"))
            self.recovery_info = value if isinstance(value, dict) else {"status": "RECOVERY_MARKER_INVALID"}
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            self.recovery_info = {"status": "RECOVERY_MARKER_UNREADABLE"}

    def _sync_parent_directory(self) -> None:
        try:
            fd = os.open(self.path.parent, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError as exc:
            raise AccountVaultError("Account vault directory durability could not be confirmed.") from exc

    def _write_recovery_marker(self, value: dict) -> None:
        self._ensure_storage_ready()
        fd, temporary = tempfile.mkstemp(prefix=".account-vault-recovery-", dir=str(self.path.parent))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(value, stream, sort_keys=True)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self._recovery_marker)
            os.chmod(self._recovery_marker, 0o600)
            self._sync_parent_directory()
        finally:
            try:
                if os.path.exists(temporary):
                    os.unlink(temporary)
            except OSError:
                pass

    def _recover_if_explicitly_requested(self) -> None:
        """Archive a key-mismatched vault once, but only after explicit operator opt-in."""
        if os.getenv(RECOVERY_ENV, "").strip() != RECOVERY_CONFIRMATION:
            return

        self._ensure_storage_ready()
        lock_path = self.path.with_name(self.path.name + ".recovery.lock")
        try:
            lock_fd = os.open(
                lock_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600
            )
        except OSError as exc:
            raise AccountVaultError("Account vault recovery lock could not be opened safely.") from exc
        try:
            if not stat.S_ISREG(os.fstat(lock_fd).st_mode):
                raise AccountVaultError("Account vault recovery lock must be a regular file.")
            os.fchmod(lock_fd, 0o600)
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            # The persistent marker makes the operation one-shot even if the
            # deployment variable is accidentally left configured on restarts.
            if self._recovery_marker.exists():
                return

            backup_path = None
            if self.path.exists():
                try:
                    self._read()
                    result = {
                        "status": "SKIPPED_ALREADY_DECRYPTABLE",
                        "completed_at": datetime.datetime.now(datetime.UTC).isoformat(),
                        "backup_path": None,
                    }
                    self._write_recovery_marker(result)
                    return
                except AccountVaultError as exc:
                    if "key does not match the stored vault" not in str(exc):
                        raise

                stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%S%fZ")
                backup_path = self.path.with_name(self.path.name + ".recovery-backup-" + stamp)
                suffix = 1
                while backup_path.exists():
                    backup_path = self.path.with_name(
                        self.path.name + ".recovery-backup-" + stamp + "-" + str(suffix)
                    )
                    suffix += 1
                self._write_recovery_marker({
                    "status": "RECOVERY_IN_PROGRESS",
                    "started_at": datetime.datetime.now(datetime.UTC).isoformat(),
                    "backup_path": str(backup_path),
                })
                os.replace(self.path, backup_path)
                os.chmod(backup_path, 0o600, follow_symlinks=False)
                self._sync_parent_directory()

            try:
                self._write({"version": 1, "programs": {}})
                verified = self._read()
                if verified != {"version": 1, "programs": {}}:
                    raise AccountVaultError("Fresh account vault verification failed.")
            except Exception:
                # Restore the original ciphertext if fresh-vault creation fails.
                if backup_path is not None and backup_path.exists():
                    try:
                        if self.path.exists():
                            self.path.unlink()
                        os.replace(backup_path, self.path)
                        self._sync_parent_directory()
                    except OSError:
                        pass
                raise

            result = {
                "status": "ARCHIVED_AND_INITIALIZED" if backup_path else "INITIALIZED_EMPTY_VAULT",
                "completed_at": datetime.datetime.now(datetime.UTC).isoformat(),
                "backup_path": str(backup_path) if backup_path else None,
            }
            self._write_recovery_marker(result)
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)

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
        if self.recovery_info:
            base["recovery"] = self.recovery_info
        if requires_mount and not mount_active:
            return {**base, "decryptable": None, "file_mode": None, "status": "PERSISTENT_VOLUME_NOT_MOUNTED"}
        if not parent_exists or not writable:
            return {**base, "decryptable": None, "file_mode": None, "status": "VAULT_PATH_NOT_WRITABLE"}
        # Health diagnostics report insecure/corrupt files without mutating them.
        try:
            self._read()
        except AccountVaultError as exc:
            mode = stat.S_IMODE(self.path.stat().st_mode) if file_exists else None
            status = (
                "INSECURE_FILE_PERMISSIONS"
                if "permissions" in str(exc).lower()
                else "VAULT_READ_FAILED"
            )
            return {
                **base, "decryptable": False, "file_mode": mode,
                "status": status, "error_type": type(exc).__name__,
            }
        mode = stat.S_IMODE(self.path.stat().st_mode) if file_exists else None
        return {**base, "decryptable": True if file_exists else None, "file_mode": mode,
                "status": ("INSECURE_FILE_PERMISSIONS" if file_exists and mode != 0o600
                           else "READY" if file_exists else "READY_FOR_FIRST_IMPORT")}

    def _secure_existing_vault_file(self) -> None:
        """Repair vault confidentiality before any read, including after volume remounts."""
        try:
            info = self.path.lstat()
        except FileNotFoundError:
            return
        except OSError as exc:
            raise AccountVaultError("Account vault permissions could not be verified.") from exc
        if not stat.S_ISREG(info.st_mode):
            raise AccountVaultError("Account vault path must be a regular file; refusing to follow links.")
        if stat.S_IMODE(info.st_mode) != 0o600:
            raise AccountVaultError(
                "Account vault permissions are not 0600; refusing to mutate permissions or load credentials."
            )

    def _read(self) -> dict:
        self._secure_existing_vault_file()
        try:
            try:
                fd = os.open(
                    self.path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                )
            except FileNotFoundError:
                return {"version": 1, "programs": {}}
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode):
                    raise AccountVaultError("Account vault path must be a regular file.")
                encrypted = stream.read(1_048_577)
            if len(encrypted) > 1_048_576:
                raise AccountVaultError("Account vault exceeds the maximum encrypted size.")
            try:
                token = base64.b64decode(encrypted, altchars=b"-_", validate=True)
            except (binascii.Error, ValueError) as exc:
                raise AccountVaultError(
                    "Account vault is unreadable: ciphertext envelope is malformed; no credentials were loaded."
                ) from exc
            # Fernet: version + timestamp + IV + one or more AES blocks + HMAC.
            # This catches plainly truncated/non-Fernet files before the recovery
            # path considers a key mismatch. A valid-looking token with a bad MAC
            # remains cryptographically indistinguishable from a wrong key.
            if len(token) < 73 or token[0] != 0x80 or (len(token) - 57) % 16:
                raise AccountVaultError(
                    "Account vault is unreadable: ciphertext envelope is malformed; no credentials were loaded."
                )
            plaintext = self._fernet.decrypt(encrypted)
            value = json.loads(plaintext.decode("utf-8"))
        except self._invalid_token as exc:
            raise AccountVaultError("Account vault key does not match the stored vault.") from exc
        except AccountVaultError:
            raise
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AccountVaultError("Account vault is unreadable; no credentials were loaded.") from exc
        if not isinstance(value, dict) or value.get("version") != 1 or not isinstance(value.get("programs"), dict):
            raise AccountVaultError("Account vault format is invalid.")
        return value

    def _write(self, value: dict) -> None:
        self._ensure_storage_ready()
        encrypted = self._fernet.encrypt(
            json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        temporary = None
        try:
            fd, temporary = tempfile.mkstemp(
                prefix=".account-vault-", dir=str(self.path.parent)
            )
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(encrypted)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
            os.chmod(self.path, 0o600, follow_symlinks=False)
            self._sync_parent_directory()
        except AccountVaultError:
            raise
        except OSError as exc:
            raise AccountVaultError(
                "Account vault write failed; credentials were not confirmed persisted."
            ) from exc
        finally:
            try:
                if temporary and os.path.exists(temporary):
                    os.unlink(temporary)
            except OSError:
                pass

    def get(self, program_handle: str, account_label: str) -> dict:
        handle = self._program_key(program_handle)
        label = self._account_key(account_label)
        with self._locked():
            value = self._read()
            row = value["programs"].get(handle, {}).get(label, {})
            return dict(row) if isinstance(row, dict) else {}

    def put(self, program_handle: str, account_label: str, row: dict) -> None:
        handle = self._program_key(program_handle)
        label = self._account_key(account_label)
        if not isinstance(row, dict):
            raise AccountVaultError("Invalid account vault entry; only Account A and Account B are permitted.")
        with self._locked():
            value = self._read()
            program = value["programs"].setdefault(handle, {})
            existing_labels = {key for key in ACCOUNT_LABELS if program.get(key)}
            if label not in existing_labels and len(existing_labels) >= MAX_RESEARCHER_TEST_ACCOUNTS:
                raise AccountVaultError("Per-program researcher test-account cap reached (maximum 2: A and B).")
            program[label] = dict(row)
            self._write(value)

    def import_manual_pair(self, program_handle: str, token_a: str, token_b: str) -> bool:
        """Atomically import two researcher-supplied bearer tokens once; never overwrite existing state."""
        handle = self._program_key(program_handle)
        if (not isinstance(token_a, str) or not isinstance(token_b, str)
                or not token_a.strip() or not token_b.strip() or token_a.strip() == token_b.strip()):
            raise AccountVaultError("Two non-empty, distinct account tokens are required.")
        with self._locked():
            value = self._read()
            program = value["programs"].setdefault(handle, {})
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
        handle = self._program_key(program_handle)
        with self._locked():
            value = self._read()
            program = value["programs"].get(handle, {})
            a = program.get("A", {})
            b = program.get("B", {})
            token_a = a.get("access_token", "") if a.get("status") == "CREATED" else ""
            token_b = b.get("access_token", "") if b.get("status") == "CREATED" else ""
            if (not isinstance(token_a, str) or not isinstance(token_b, str)
                    or not token_a or not token_b or token_a == token_b):
                return "", ""
            return token_a, token_b


def load_vault_tokens(program_handle: str) -> tuple[str, str]:
    try:
        return AccountVault().tokens(program_handle)
    except AccountVaultError:
        return "", ""
