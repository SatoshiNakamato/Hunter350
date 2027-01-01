"""Encrypted persistent vault for target-application test-account credentials."""

from __future__ import annotations

# isort: off
import base64
import binascii
import contextlib
import datetime
import fcntl
import json
import os
import pathlib
import stat
import tempfile
# isort: on


MAX_RESEARCHER_TEST_ACCOUNTS = 2
_MAX_VAULT_PLAINTEXT_BYTES = 700 * 1024
_MAX_VAULT_CIPHERTEXT_BYTES = 1024 * 1024
ACCOUNT_LABELS = ("A", "B")
RECOVERY_ENV = "HUNTER350_ACCOUNT_VAULT_RECOVERY"
RECOVERY_CONFIRMATION = "ARCHIVE_AND_INITIALIZE"


class AccountVaultError(RuntimeError):
    pass


def storage_state_expired(storage_state, now=None) -> bool:
    """True when no retained cookie is live.

    A cookie is live when it carries no expiry (``expires=-1`` or an
    unparsable expiry, matching outbound header selection) or its expiry
    is in the future. A session therefore expires only when every cookie
    carries a past dated expiry — one live session cookie alongside an
    expired persistent cookie is still a live session. Empty or malformed
    collections are expired (nothing usable). This predicate decides only
    the no-network EXPIRED shortcut; server-side identity verification
    remains mandatory for readiness regardless of this result.
    """
    import time as _time

    cookies = storage_state.get("cookies") if isinstance(storage_state, dict) else None
    if not isinstance(cookies, list) or not cookies:
        return True
    current = _time.time() if now is None else float(now)
    for cookie in cookies:
        if not isinstance(cookie, dict):
            continue
        try:
            expires = float(cookie.get("expires", -1))
        except (TypeError, ValueError):
            return False
        if expires <= 0 or expires > current:
            return False
    return True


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
        configured_path = pathlib.Path(path or os.getenv("HUNTER350_ACCOUNT_VAULT_PATH", "/data/account_vault.bin"))
        if not configured_path.name or configured_path.name in {".", ".."}:
            raise AccountVaultError("Account vault path must identify a file.")
        self.path = configured_path.parent.resolve() / configured_path.name
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._recovery_marker = self.path.with_name(self.path.name + ".recovery-complete")
        self._lock_path = self.path.with_name(self.path.name + ".lock")
        self.recovery_info: dict | None = None
        self._recover_if_explicitly_requested()
        self._load_recovery_info()

    @staticmethod
    def _read_regular_file(path: pathlib.Path, label: str, max_bytes: int) -> bytes | None:
        try:
            descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise AccountVaultError(f"{label} could not be opened safely.") from exc
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise AccountVaultError(f"{label} must be a single-link regular file.")
            if metadata.st_size > max_bytes:
                raise AccountVaultError(f"{label} exceeds its configured size limit.")
            with os.fdopen(descriptor, "rb") as stream:
                descriptor = -1
                payload = stream.read(max_bytes + 1)
            if len(payload) > max_bytes:
                raise AccountVaultError(f"{label} exceeds its configured size limit.")
            return payload
        finally:
            if descriptor >= 0:
                os.close(descriptor)

    def _load_recovery_info(self) -> None:
        try:
            payload = self._read_regular_file(self._recovery_marker, "Account vault recovery marker", 64 * 1024)
            if payload is None:
                return
            value = json.loads(payload.decode("utf-8"))
            self.recovery_info = value if isinstance(value, dict) else {"status": "RECOVERY_MARKER_INVALID"}
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, AccountVaultError):
            self.recovery_info = {"status": "RECOVERY_MARKER_UNREADABLE"}

    def _acquire_file_lock(self) -> int:
        try:
            descriptor = os.open(
                self._lock_path,
                os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
                0o600,
            )
        except OSError as exc:
            raise AccountVaultError("Account vault lock could not be opened safely.") from exc
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise AccountVaultError("Account vault lock must be a single-link regular file.")
            os.fchmod(descriptor, 0o600)
            fcntl.flock(descriptor, fcntl.LOCK_EX)
        except AccountVaultError:
            os.close(descriptor)
            raise
        except OSError as exc:
            os.close(descriptor)
            raise AccountVaultError("Account vault lock could not be acquired.") from exc
        return descriptor

    @staticmethod
    def _release_file_lock(descriptor: int) -> None:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)

    @contextlib.contextmanager
    def _locked(self):
        descriptor = self._acquire_file_lock()
        try:
            yield
        finally:
            self._release_file_lock(descriptor)

    def _sync_parent_directory(self) -> None:
        fd = os.open(self.path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _write_recovery_marker(self, value: dict) -> None:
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

        lock_path = self.path.with_name(self.path.name + ".recovery.lock")
        lock_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        lock_fd = os.open(lock_path, lock_flags, 0o600)
        vault_lock_fd: int | None = None
        try:
            lock_info = os.fstat(lock_fd)
            if not stat.S_ISREG(lock_info.st_mode) or lock_info.st_nlink != 1:
                raise AccountVaultError("Account vault recovery lock must be a single-link regular file.")
            os.fchmod(lock_fd, 0o600)
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            # Hold the vault lock for the whole archive/replace sequence so a
            # concurrent writer cannot resurrect or lose state mid-recovery.
            # Lock order is always recovery lock -> vault lock.
            vault_lock_fd = self._acquire_file_lock()
            # The persistent marker makes the operation one-shot even if the
            # deployment variable is accidentally left configured on restarts.
            if self._read_regular_file(self._recovery_marker, "Account vault recovery marker", 64 * 1024) is not None:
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
                os.replace(self.path, backup_path)
                os.chmod(backup_path, 0o600)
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
            if vault_lock_fd is not None:
                self._release_file_lock(vault_lock_fd)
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
        # _read decrypts and validates existing ciphertext; a missing file is not created.
        self._read()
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
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise AccountVaultError("Account vault path must be a regular file; refusing to follow links.")
        try:
            if stat.S_IMODE(info.st_mode) != 0o600:
                os.chmod(self.path, 0o600, follow_symlinks=False)
            verified = self.path.lstat()
        except OSError as exc:
            raise AccountVaultError("Account vault permissions could not be secured.") from exc
        if not stat.S_ISREG(verified.st_mode) or stat.S_IMODE(verified.st_mode) != 0o600:
            raise AccountVaultError("Account vault permissions remain insecure; credentials were not loaded.")

    def _read(self) -> dict:
        self._secure_existing_vault_file()
        if not self.path.exists():
            return {"version": 1, "programs": {}}
        try:
            encrypted = self._read_regular_file(self.path, "Account vault", 1024 * 1024)
            if encrypted is None:
                return {"version": 1, "programs": {}}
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
            if len(plaintext) > _MAX_VAULT_PLAINTEXT_BYTES:
                raise AccountVaultError("Account vault plaintext exceeds its configured size limit.")
            value = json.loads(plaintext.decode("utf-8"))
        except self._invalid_token as exc:
            raise AccountVaultError("Account vault key does not match the stored vault.") from exc
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AccountVaultError("Account vault is unreadable; no credentials were loaded.") from exc
        if not isinstance(value, dict) or value.get("version") != 1 or not isinstance(value.get("programs"), dict):
            raise AccountVaultError("Account vault format is invalid.")
        return value

    def _write(self, value: dict) -> None:
        plaintext = json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")
        if len(plaintext) > _MAX_VAULT_PLAINTEXT_BYTES:
            raise AccountVaultError("Account vault plaintext exceeds its configured size limit.")
        encrypted = self._fernet.encrypt(plaintext)
        if len(encrypted) > _MAX_VAULT_CIPHERTEXT_BYTES:
            raise AccountVaultError("Account vault ciphertext exceeds its configured size limit.")
        fd, temporary = tempfile.mkstemp(prefix=".account-vault-", dir=str(self.path.parent))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(encrypted)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
            os.chmod(self.path, 0o600)
            self._sync_parent_directory()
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
        # Serialize the whole read-modify-write: without the lock, two writers
        # can read the same snapshot and the later write silently drops the
        # earlier writer's update (for example a freshly CREATED token).
        with self._locked():
            value = self._read()
            program = value["programs"].setdefault(str(program_handle), {})
            existing_labels = {label for label in ACCOUNT_LABELS if program.get(label)}
            if account_label not in existing_labels and len(existing_labels) >= MAX_RESEARCHER_TEST_ACCOUNTS:
                raise AccountVaultError("Per-program researcher test-account cap reached (maximum 2: A and B).")
            program[account_label] = dict(row)
            self._write(value)

    def put_if_absent(self, program_handle: str, account_label: str, row: dict) -> bool:
        """Atomically claim a fresh slot; False when any row already exists.

        Used before a registration submission so two racing workers cannot
        both pass the empty-slot check and create duplicate accounts: the
        loser observes the winner's pending row and reconciles instead.
        """
        if account_label not in ACCOUNT_LABELS or not isinstance(row, dict):
            raise AccountVaultError("Invalid account vault entry; only Account A and Account B are permitted.")
        with self._locked():
            value = self._read()
            program = value["programs"].get(str(program_handle), {})
            if program.get(account_label):
                return False
            existing_labels = {label for label in ACCOUNT_LABELS if program.get(label)}
            if len(existing_labels) >= MAX_RESEARCHER_TEST_ACCOUNTS:
                raise AccountVaultError("Per-program researcher test-account cap reached (maximum 2: A and B).")
            value["programs"].setdefault(str(program_handle), {})[account_label] = dict(row)
            self._write(value)
            return True

    def mutate(self, program_handle: str, account_label: str, changes: dict) -> dict:
        """Merge ``changes`` into one account row under the vault lock.

        Lifecycle transitions (verification pending -> verified -> created)
        update individual fields without dropping credentials or metadata
        recorded earlier. Returns the resulting row.
        """
        if account_label not in ACCOUNT_LABELS or not isinstance(changes, dict):
            raise AccountVaultError("Invalid account vault update; only Account A and Account B are permitted.")
        with self._locked():
            value = self._read()
            program = value["programs"].setdefault(str(program_handle), {})
            row = program.get(account_label)
            if not isinstance(row, dict):
                row = {}
            row.update(changes)
            program[account_label] = row
            self._write(value)
            return dict(row)

    def import_manual_pair(self, program_handle: str, token_a: str, token_b: str) -> bool:
        """Atomically import two researcher-supplied bearer tokens once; never overwrite existing state."""
        if (not isinstance(token_a, str) or not isinstance(token_b, str)
                or not token_a.strip() or not token_b.strip() or token_a.strip() == token_b.strip()):
            raise AccountVaultError("Two non-empty, distinct account tokens are required.")
        with self._locked():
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

    @staticmethod
    def _validate_storage_state(storage_state) -> dict:
        if not isinstance(storage_state, dict):
            raise AccountVaultError("SSO storage state must be a browser storage-state object.")
        cookies = storage_state.get("cookies")
        if not isinstance(cookies, list) or not cookies or len(cookies) > 100:
            raise AccountVaultError("SSO storage state must contain 1-100 cookies.")
        total = 0
        for cookie in cookies:
            if not isinstance(cookie, dict):
                raise AccountVaultError("SSO storage state contains a malformed cookie.")
            name = cookie.get("name")
            value = cookie.get("value")
            if not isinstance(name, str) or not name.strip() or len(name) > 512:
                raise AccountVaultError("SSO storage state contains an invalid cookie name.")
            if not isinstance(value, str) or not value or len(value) > 8192:
                raise AccountVaultError("SSO storage state contains an invalid cookie value.")
            total += len(name) + len(value)
        if total > 128 * 1024:
            raise AccountVaultError("SSO storage state exceeds the vault size bound.")
        origins = storage_state.get("origins", [])
        if origins is None:
            origins = []
        if not isinstance(origins, list) or len(origins) > 50:
            raise AccountVaultError("SSO storage state contains invalid origin state.")
        return {"cookies": [dict(cookie) for cookie in cookies],
                "origins": [dict(item) for item in origins if isinstance(item, dict)]}

    @staticmethod
    def _session_fingerprint(storage_state) -> str:
        import hashlib
        material = json.dumps(storage_state, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(material.encode("utf-8")).hexdigest()

    _SSO_VALIDITIES = frozenset(
        {"VERIFIED", "UNVERIFIED", "INVALID", "EXPIRED", "IDENTITY_MISMATCH"}
    )

    def put_session(self, program_handle: str, account_label: str,
                    storage_state, identity: str = "",
                    identity_fingerprint: str = "", validity: str = "UNVERIFIED",
                    verified_epoch: float = 0.0) -> dict:
        """Store one operator-enrolled SSO session alongside the bearer row.

        The session fingerprint prevents the identical session in both slots;
        the server-verified identity fingerprint prevents the same account
        identity occupying both slots. ``identity`` is an untrusted operator
        label only — slot binding uses the verified fingerprint.
        """
        if account_label not in ACCOUNT_LABELS or not isinstance(identity, str):
            raise AccountVaultError("Invalid SSO session enrollment.")
        if identity_fingerprint and (
            not isinstance(identity_fingerprint, str)
            or len(identity_fingerprint) != 64
            or any(ch not in "0123456789abcdef" for ch in identity_fingerprint.lower())
        ):
            raise AccountVaultError("Invalid SSO identity fingerprint.")
        validity = validity if validity in self._SSO_VALIDITIES else "UNVERIFIED"
        validated = self._validate_storage_state(storage_state)
        fingerprint = self._session_fingerprint(validated)
        with self._locked():
            value = self._read()
            program = value["programs"].setdefault(str(program_handle), {})
            other_label = "B" if account_label == "A" else "A"
            other = program.get(other_label)
            if isinstance(other, dict) and other.get("sso_fingerprint") == fingerprint:
                raise AccountVaultError(
                    "The identical SSO session cannot be enrolled for both accounts."
                )
            if (
                identity_fingerprint and isinstance(other, dict)
                and other.get("sso_identity_fingerprint") == identity_fingerprint.lower()
            ):
                raise AccountVaultError(
                    "The same verified account identity cannot occupy both slots."
                )
            existing_labels = {label for label in ACCOUNT_LABELS if program.get(label)}
            if account_label not in existing_labels and len(existing_labels) >= MAX_RESEARCHER_TEST_ACCOUNTS:
                raise AccountVaultError("Per-program researcher test-account cap reached (maximum 2: A and B).")
            row = program.get(account_label)
            if not isinstance(row, dict):
                row = {}
            enrolled_at = datetime.datetime.now(datetime.UTC).isoformat()
            row.update({
                "sso_storage_state": validated,
                "sso_fingerprint": fingerprint,
                "sso_operator_label": identity.strip()[:200],
                "sso_identity_fingerprint": identity_fingerprint.lower(),
                "sso_validity": validity,
                "sso_verified_epoch": float(verified_epoch or 0.0),
                "sso_enrolled_at": enrolled_at,
            })
            if row.get("status") != "CREATED":
                row["status"] = "SSO_ENROLLED"
                row.setdefault("source", "OPERATOR_SSO_ENROLLMENT")
            program[account_label] = row
            self._write(value)
            return dict(row)

    def get_session(self, program_handle: str, account_label: str) -> dict:
        if account_label not in ACCOUNT_LABELS:
            raise AccountVaultError("Account label must be A or B.")
        row = self.get(program_handle, account_label)
        state = row.get("sso_storage_state")
        if not isinstance(state, dict):
            return {}
        return {
            "storage_state": state,
            "identity": row.get("sso_operator_label", row.get("sso_identity", "")),
            "identity_fingerprint": row.get("sso_identity_fingerprint", ""),
            "validity": row.get("sso_validity", "UNVERIFIED"),
            "verified_epoch": row.get("sso_verified_epoch", 0.0),
            "enrolled_at": row.get("sso_enrolled_at", ""),
            "fingerprint": row.get("sso_fingerprint", ""),
        }

    def record_session_verification(self, program_handle: str, account_label: str,
                                      validity: str, identity_fingerprint: str = "",
                                      verified_epoch: float = 0.0) -> dict:
        """Persist the outcome of one server-side session verification."""
        if account_label not in ACCOUNT_LABELS:
            raise AccountVaultError("Account label must be A or B.")
        if validity not in self._SSO_VALIDITIES:
            raise AccountVaultError("Invalid SSO session validity.")
        with self._locked():
            value = self._read()
            program = value["programs"].get(str(program_handle), {})
            row = program.get(account_label)
            if not isinstance(row, dict) or not row.get("sso_storage_state"):
                raise AccountVaultError("No SSO session is enrolled for this slot.")
            row["sso_validity"] = validity
            if identity_fingerprint:
                row["sso_identity_fingerprint"] = identity_fingerprint.lower()
            if validity == "VERIFIED":
                row["sso_verified_epoch"] = float(verified_epoch or 0.0)
            program[account_label] = row
            self._write(value)
            return dict(row)

    def clear_session(self, program_handle: str, account_label: str) -> None:
        if account_label not in ACCOUNT_LABELS:
            raise AccountVaultError("Account label must be A or B.")
        with self._locked():
            value = self._read()
            program = value["programs"].get(str(program_handle), {})
            row = program.get(account_label)
            if isinstance(row, dict):
                for key in ("sso_storage_state", "sso_fingerprint",
                            "sso_identity", "sso_operator_label",
                            "sso_identity_fingerprint", "sso_validity",
                            "sso_verified_epoch", "sso_enrolled_at"):
                    row.pop(key, None)
                if not any(value for value in row.values()):
                    program.pop(account_label, None)
                self._write(value)

    def session_status(self, program_handle: str) -> dict:
        """Value-free session readiness for one program (identity hidden)."""
        import time as _time

        status = {}
        fingerprints = {}
        identity_fingerprints = {}
        for label in ACCOUNT_LABELS:
            row = self.get(program_handle, label)
            state = row.get("sso_storage_state")
            present = isinstance(state, dict) and bool(state.get("cookies"))
            expired = False
            cookie_count = 0
            validity = row.get("sso_validity", "UNVERIFIED")
            identity_fp = str(row.get("sso_identity_fingerprint", "") or "")
            verified_epoch = row.get("sso_verified_epoch", 0.0)
            if present:
                cookie_count = len(state.get("cookies") or [])
                expired = storage_state_expired(state)
                fingerprints[label] = row.get("sso_fingerprint", "")
                if identity_fp:
                    identity_fingerprints[label] = identity_fp
            epoch_value = float(verified_epoch) if isinstance(
                verified_epoch, (int, float)) and not isinstance(verified_epoch, bool) else 0.0
            status[label] = {
                "present": present,
                "expired": expired,
                "cookie_count": cookie_count,
                "validity": validity if present else "ABSENT",
                "identity_verified": bool(present and identity_fp and validity == "VERIFIED"),
                "verified_epoch": epoch_value,
                "age_seconds": max(0, int(_time.time() - epoch_value)) if epoch_value > 0 else None,
            }
        status["distinct"] = bool(
            fingerprints.get("A") and fingerprints.get("B")
            and fingerprints["A"] != fingerprints["B"]
        )
        status["identity_distinct"] = bool(
            identity_fingerprints.get("A") and identity_fingerprints.get("B")
            and identity_fingerprints["A"] != identity_fingerprints["B"]
        )
        return status


def load_vault_tokens(program_handle: str) -> tuple[str, str]:
    try:
        return AccountVault().tokens(program_handle)
    except AccountVaultError:
        return "", ""
