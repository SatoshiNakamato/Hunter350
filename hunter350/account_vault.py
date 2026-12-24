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
import stat
import tempfile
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
        raw_key = key if key is not None else os.getenv("HUNTER350_ACCOUNT_VAULT_KEY", "")
        key = str(raw_key).strip()
        if not key:
            raise AccountVaultError("HUNTER350_ACCOUNT_VAULT_KEY is not configured.")
        try:
            from cryptography.fernet import Fernet, InvalidToken
            self._fernet = Fernet(key.encode("ascii"))
            self._invalid_token = InvalidToken
        except Exception as exc:
            raise AccountVaultError("Account vault encryption is unavailable or the key is invalid.") from exc
        raw_path = path or os.getenv("HUNTER350_ACCOUNT_VAULT_PATH", "/data/account_vault.bin")
        expanded = pathlib.Path(raw_path).expanduser()
        self.path = expanded.parent.resolve(strict=False) / expanded.name
        self._recovery_marker = self.path.with_name(self.path.name + ".recovery-complete")
        self._recovery_in_progress = self.path.with_name(self.path.name + ".recovery-in-progress")
        self._lock_path = self.path.with_name(self.path.name + ".recovery.lock")
        self.recovery_info: dict | None = None
        data_root = pathlib.Path("/data").resolve(strict=False)
        resolved_target = self.path.resolve(strict=False)
        requires_mount = (
            self.path == data_root or data_root in self.path.parents
            or resolved_target == data_root or data_root in resolved_target.parents
        )
        if not requires_mount or data_root.is_mount():
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            except OSError as exc:
                raise AccountVaultError("Account vault directory could not be created.") from exc
            self._recover_if_explicitly_requested()
        self._load_recovery_info()

    def _vault_lock(self):
        from contextlib import contextmanager

        @contextmanager
        def _ctx():
            flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                lock_fd = os.open(self._lock_path, flags, 0o600)
            except OSError as exc:
                raise AccountVaultError("Account vault lock could not be opened safely.") from exc
            try:
                info = os.fstat(lock_fd)
                if not stat.S_ISREG(info.st_mode):
                    raise AccountVaultError("Account vault lock path must be a regular file.")
                os.fchmod(lock_fd, 0o600)
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
                yield
            except OSError as exc:
                raise AccountVaultError("Account vault locking failed.") from exc
            finally:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                except OSError:
                    pass
                os.close(lock_fd)

        return _ctx()

    def _load_recovery_info(self) -> None:
        if not self._recovery_marker.exists():
            return
        try:
            value = json.loads(self._recovery_marker.read_text(encoding="utf-8"))
            self.recovery_info = value if isinstance(value, dict) else {"status": "RECOVERY_MARKER_INVALID"}
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            self.recovery_info = {"status": "RECOVERY_MARKER_UNREADABLE"}

    def _sync_parent_directory(self) -> None:
        fd = os.open(self.path.parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _write_json_marker(self, marker_path: pathlib.Path, value: dict) -> None:
        fd, temporary = tempfile.mkstemp(prefix=".account-vault-recovery-", dir=str(self.path.parent))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(value, stream, sort_keys=True)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, marker_path)
            os.chmod(marker_path, 0o600)
            self._sync_parent_directory()
        finally:
            try:
                if os.path.exists(temporary):
                    os.unlink(temporary)
            except OSError:
                pass

    def _write_recovery_marker(self, value: dict) -> None:
        self._write_json_marker(self._recovery_marker, value)

    def _recover_if_explicitly_requested(self) -> None:
        """Archive a key-mismatched vault once, but only after explicit operator opt-in."""
        if os.getenv(RECOVERY_ENV, "").strip() != RECOVERY_CONFIRMATION:
            return
        with self._vault_lock():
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
                try:
                    self._write_json_marker(self._recovery_in_progress, {
                        "status": "IN_PROGRESS",
                        "backup_path": str(backup_path),
                        "started_at": datetime.datetime.now(datetime.UTC).isoformat(),
                    })
                    os.replace(self.path, backup_path)
                    os.chmod(backup_path, 0o600)
                    self._sync_parent_directory()
                except OSError as exc:
                    raise AccountVaultError("Account vault recovery backup failed.") from exc

            try:
                self._write({"version": 1, "programs": {}})
                verified = self._read()
                if verified != {"version": 1, "programs": {}}:
                    raise AccountVaultError("Fresh account vault verification failed.")
            except Exception:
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
            try:
                self._recovery_in_progress.unlink(missing_ok=True)
            except OSError:
                pass

    def health_status(self) -> dict:
        """Check key, persistent mount, permissions and existing ciphertext without writing."""
        data_root = pathlib.Path("/data").resolve(strict=False)
        requires_mount = self.path == data_root or data_root in self.path.parents
        mount_active = data_root.is_mount() if requires_mount else None
        parent_exists = self.path.parent.exists()
        writable = parent_exists and os.access(self.path.parent, os.W_OK)
        try:
            info = self.path.lstat()
            file_exists = stat.S_ISREG(info.st_mode)
            mode = stat.S_IMODE(info.st_mode) if file_exists else None
        except FileNotFoundError:
            file_exists = False
            mode = None
        except OSError as exc:
            raise AccountVaultError("Account vault path could not be inspected.") from exc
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
        if file_exists and mode != 0o600:
            return {**base, "decryptable": None, "file_mode": mode, "status": "INSECURE_FILE_PERMISSIONS"}
        if file_exists:
            self._read(repair_permissions=False)
        return {**base, "decryptable": True if file_exists else None, "file_mode": mode,
                "status": "READY" if file_exists else "READY_FOR_FIRST_IMPORT"}

    def _open_vault_bytes(self, *, repair_permissions: bool = True) -> bytes | None:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(self.path, flags)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise AccountVaultError("Account vault path must be a readable regular file; refusing symlinks.") from exc
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise AccountVaultError("Account vault path must be a regular file; refusing to follow links.")
            if stat.S_IMODE(info.st_mode) != 0o600:
                if not repair_permissions:
                    raise AccountVaultError("Account vault permissions remain insecure; credentials were not loaded.")
                os.fchmod(fd, 0o600)
                verified = os.fstat(fd)
                if stat.S_IMODE(verified.st_mode) != 0o600:
                    raise AccountVaultError("Account vault permissions remain insecure; credentials were not loaded.")
            with os.fdopen(os.dup(fd), "rb") as stream:
                return stream.read()
        except AccountVaultError:
            raise
        except OSError as exc:
            raise AccountVaultError("Account vault permissions or contents could not be verified.") from exc
        finally:
            os.close(fd)

    def _read(self, *, repair_permissions: bool = True) -> dict:
        encrypted = self._open_vault_bytes(repair_permissions=repair_permissions)
        if encrypted is None:
            return {"version": 1, "programs": {}}
        try:
            try:
                token = base64.b64decode(encrypted, altchars=b"-_", validate=True)
            except (binascii.Error, ValueError) as exc:
                raise AccountVaultError(
                    "Account vault is unreadable: ciphertext envelope is malformed; no credentials were loaded."
                ) from exc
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
        encrypted = self._fernet.encrypt(json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        try:
            fd, temporary = tempfile.mkstemp(prefix=".account-vault-", dir=str(self.path.parent))
        except OSError as exc:
            raise AccountVaultError("Account vault temporary file could not be created.") from exc
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(encrypted)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
            os.chmod(self.path, 0o600)
            self._sync_parent_directory()
        except OSError as exc:
            raise AccountVaultError("Account vault could not be written atomically.") from exc
        finally:
            try:
                if os.path.exists(temporary):
                    os.unlink(temporary)
            except OSError:
                pass

    @staticmethod
    def _normalize_handle(program_handle: str) -> str:
        return str(program_handle or "").strip().lower()

    @staticmethod
    def _lookup_program(programs: dict, program_handle: str) -> dict:
        key = str(program_handle or "").strip().lower()
        row = programs.get(key)
        if isinstance(row, dict):
            return row
        legacy = programs.get(str(program_handle))
        return legacy if isinstance(legacy, dict) else {}

    def get(self, program_handle: str, account_label: str) -> dict:
        if account_label not in ACCOUNT_LABELS:
            raise AccountVaultError("Account label must be A or B.")
        with self._vault_lock():
            value = self._read()
            row = self._lookup_program(value["programs"], program_handle).get(account_label, {})
            return dict(row) if isinstance(row, dict) else {}

    def put(self, program_handle: str, account_label: str, row: dict) -> None:
        if account_label not in ACCOUNT_LABELS or not isinstance(row, dict):
            raise AccountVaultError("Invalid account vault entry; only Account A and Account B are permitted.")
        handle_key = self._normalize_handle(program_handle)
        if not handle_key:
            raise AccountVaultError("A non-empty program handle is required.")
        with self._vault_lock():
            value = self._read()
            program = value["programs"].setdefault(handle_key, {})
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
        handle_key = self._normalize_handle(program_handle)
        if not handle_key:
            raise AccountVaultError("A non-empty program handle is required.")
        with self._vault_lock():
            value = self._read()
            program = value["programs"].setdefault(handle_key, {})
            existing_legacy = self._lookup_program(value["programs"], program_handle)
            if program.get("A") or program.get("B") or existing_legacy.get("A") or existing_legacy.get("B"):
                return False
            imported_at = datetime.datetime.now(datetime.UTC).isoformat()
            program["A"] = {"status": "CREATED", "access_token": token_a.strip(),
                            "source": "RESEARCHER_MANUAL_IMPORT", "imported_at": imported_at}
            program["B"] = {"status": "CREATED", "access_token": token_b.strip(),
                            "source": "RESEARCHER_MANUAL_IMPORT", "imported_at": imported_at}
            self._write(value)
            return True

    def tokens(self, program_handle: str) -> tuple[str, str]:
        with self._vault_lock():
            value = self._read()
            program = self._lookup_program(value["programs"], program_handle)
        a = program.get("A") if isinstance(program.get("A"), dict) else {}
        b = program.get("B") if isinstance(program.get("B"), dict) else {}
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
