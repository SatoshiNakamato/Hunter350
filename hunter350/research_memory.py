"""Persistent, privacy-minimal research memory for cross-run deduplication.

State is local to the runner unless the workflow restores/saves its cache.
Do not store credentials, response bodies, personal data, or private PoCs here.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import shutil
import stat
import tempfile
import time
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

from .state_store import ResearchStateStore

DEFAULT_PATH = ".hunter350-state/research.json"
MAX_CHECKPOINT_EVENTS = 1000
MAX_SPOOL_FILE_LINES = 5000
MAX_SPOOL_FILE_BYTES = 2 * 1024 * 1024
MAX_SPOOL_FILES = 1000
MAX_SOURCE_FAILURES = 200
MAX_WILDCARD_HOSTS_PER_SCOPE = 5000
MAX_AI_HYPOTHESES_PER_PROGRAM = 500
MAX_CHAIN_CANDIDATES_PER_PROGRAM = 2000
MAX_COMPONENT_PROOFS_PER_PROGRAM = 500
MAX_CONTEXTUAL_DEPS_PER_PROGRAM = 500
MAX_LEADS_TOTAL = 5000
MAX_FINDINGS_TOTAL = 2000
MAX_APP_CONTEXT_TOTAL = 5000
MAX_APP_CONTEXT_PER_PROGRAM = 1000
MAX_RUNS = 200


class MemoryError(RuntimeError):
    pass


def _now():
    return datetime.now(UTC).isoformat()


def _safe_urlsplit(value: str):
    try:
        parsed = urlsplit(str(value or ""))
        _ = parsed.port
        return parsed
    except ValueError:
        return None


def _parse_iso_utc(value: str) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _target_key(value: str) -> str:
    parsed = _safe_urlsplit(value)
    if parsed is None:
        return "invalid/path-sha256:" + hashlib.sha256(str(value or "").encode("utf-8")).hexdigest()[:24]
    host = (parsed.hostname or "").lower()
    path = parsed.path or "/"
    path_hash = hashlib.sha256(path.encode("utf-8")).hexdigest()[:24]
    return host + "/path-sha256:" + path_hash


def fingerprint_finding(item: dict) -> str:
    # Include root cause/type, not just target URL: distinct bugs on one endpoint
    # must not be collapsed into one duplicate. Store no raw paths or query data.
    parts = [
        str(item.get("program") or "").strip().lower(),
        _target_key(str(item.get("target") or "")),
        str(item.get("root_cause") or item.get("vulnerability_type") or "").strip().lower(),
        str(item.get("impact_type") or "").strip().lower(),
    ]
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()


class ResearchMemory:
    def __init__(self, path: str | None = None):
        self.path = Path(path or os.getenv("HUNTER350_RESEARCH_STATE", DEFAULT_PATH))
        self._lock_path = self.path.with_name(self.path.name + ".lock")
        self._recovered_from_backup = False
        self._knowledge_spool = self.path.with_name(self.path.name + ".knowledge-pending")
        self._state_store = ResearchStateStore(self.path)
        self._last_saved_digest: str | None = None
        self._pending_count_cache: int | None = None
        with self._file_lock(exclusive=False):
            self.state = self._load()
        self._migrate_high_cardinality_to_sqlite()
        # Move legacy in-memory backlog to an independently durable, bounded-read
        # spool before any further research can append to the state snapshot.
        legacy_pending = self.state.get("knowledge_sync_pending", [])
        if legacy_pending:
            self._queue_knowledge_events(legacy_pending)
            self.state["knowledge_sync_pending"] = []
            self.save()

    @contextmanager
    def _file_lock(self, *, exclusive: bool = True):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(self._lock_path), flags, 0o600)
        except OSError as exc:
            raise MemoryError("Research memory lock file could not be opened.") from exc
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise MemoryError("Research memory lock file must be a regular file.")
            fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def _migrate_high_cardinality_to_sqlite(self) -> None:
        """One-time idempotent mirror/bound of high-cardinality legacy JSON maps into SQLite."""
        try:
            if self.state.get("_sqlite_migrated_v1"):
                return
            changed = False
            for prog, rows in (self.state.get("wildcard_inventory") or {}).items():
                if isinstance(rows, dict):
                    for scope_ref, hosts in rows.items():
                        if isinstance(hosts, list) and len(hosts) > MAX_WILDCARD_HOSTS_PER_SCOPE:
                            self._state_store.put_item(
                                "wildcard_inventory", prog, scope_ref, hosts,
                                max_per_program=500,
                            )
                            rows[scope_ref] = hosts[-MAX_WILDCARD_HOSTS_PER_SCOPE:]
                            changed = True
            for fp, row in list((self.state.get("leads") or {}).items()):
                if isinstance(row, dict):
                    self._state_store.put_item(
                        "leads", str(row.get("program") or ""), fp, row,
                        max_per_program=MAX_LEADS_TOTAL,
                    )
            if changed:
                self.state["_sqlite_migrated_v1"] = True
                self.save()
            else:
                self.state["_sqlite_migrated_v1"] = True
        except Exception:  # noqa: BLE001 - SQLite sidecar migration must not break startup
            return

    def _ensure_spool_dir(self) -> None:
        if self._knowledge_spool.is_symlink():
            raise MemoryError("Knowledge spool path must not be a symlink.")
        self._knowledge_spool.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            info = self._knowledge_spool.lstat()
            if not stat.S_ISDIR(info.st_mode):
                raise MemoryError("Knowledge spool path must be a directory.")
            os.chmod(self._knowledge_spool, 0o700)
        except PermissionError:
            pass
        except OSError as exc:
            raise MemoryError("Knowledge spool directory is unavailable.") from exc

    def _sweep_orphan_spool_tmp(self, max_age_seconds: float = 300.0) -> None:
        now = time.time()
        try:
            with os.scandir(self._knowledge_spool) as entries:
                for entry in entries:
                    if not (entry.name.startswith("batch-") and entry.name.endswith(".tmp")):
                        continue
                    try:
                        if not entry.is_file(follow_symlinks=False):
                            continue
                        if now - entry.stat(follow_symlinks=False).st_mtime > max_age_seconds:
                            os.unlink(entry.path)
                    except OSError:
                        continue
        except OSError:
            pass

    def _quarantine_spool_file(self, path: Path) -> None:
        quarantine_dir = self._knowledge_spool / "quarantine"
        try:
            if quarantine_dir.is_symlink():
                return
            quarantine_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            target = quarantine_dir / path.name
            if target.exists():
                target = quarantine_dir / f"{path.stem}-{int(time.time())}{path.suffix}"
            os.replace(path, target)
            self._pending_count_cache = None
        except OSError:
            pass

    def _queue_knowledge_events(self, events: list[dict]) -> int:
        """Atomically persist one validation batch outside the growing JSON state.

        A batch is written to a private temporary file, fsynced, and hard-linked
        into the spool so existing batches can never be silently overwritten.
        """
        rows = list(events or [])
        if not rows:
            return 0
        if any(not isinstance(row, dict)
               or not str(row.get("event_id") or "").strip() for row in rows):
            raise MemoryError("Validation event batch is malformed; refusing to discard evidence.")
        self._ensure_spool_dir()
        self._sweep_orphan_spool_tmp()
        existing_files = 0
        try:
            with os.scandir(self._knowledge_spool) as entries:
                for entry in entries:
                    if entry.name.startswith("batch-") and entry.name.endswith(".json"):
                        existing_files += 1
                        if existing_files >= MAX_SPOOL_FILES:
                            raise MemoryError("Knowledge spool file limit reached; refusing unbounded growth.")
        except MemoryError:
            raise
        except OSError as exc:
            raise MemoryError("Knowledge spool could not be inspected.") from exc
        written = 0
        for start in range(0, len(rows), MAX_SPOOL_FILE_LINES):
            chunk = rows[start:start + MAX_SPOOL_FILE_LINES]
            fd, temporary = tempfile.mkstemp(
                prefix="batch-", suffix=".tmp", dir=str(self._knowledge_spool)
            )
            final = str(Path(temporary).with_suffix(".json"))
            chunk_bytes = 0
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as stream:
                    for row in chunk:
                        line = json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n"
                        chunk_bytes += len(line.encode("utf-8"))
                        if chunk_bytes > MAX_SPOOL_FILE_BYTES:
                            raise MemoryError("Validation event batch exceeds maximum spool file size.")
                        stream.write(line)
                    stream.flush()
                    os.fsync(stream.fileno())
                try:
                    os.link(temporary, final)
                except OSError:
                    if os.path.exists(final):
                        final_fd, alt_final = tempfile.mkstemp(
                            prefix="batch-", suffix=".json", dir=str(self._knowledge_spool)
                        )
                        os.close(final_fd)
                        os.replace(temporary, alt_final)
                    else:
                        os.replace(temporary, final)
                else:
                    try:
                        os.unlink(temporary)
                    except OSError:
                        pass
                directory_fd = os.open(
                    self._knowledge_spool, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                )
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
                written += len(chunk)
            finally:
                if os.path.exists(temporary):
                    try:
                        os.unlink(temporary)
                    except OSError:
                        pass
        self._pending_count_cache = None
        return written

    def _pending_knowledge_files(self):
        """Iterate spool entries without materializing/sorting an unbounded filename list."""
        if self._knowledge_spool.is_symlink() or not self._knowledge_spool.is_dir():
            return iter(())

        def _files():
            try:
                with os.scandir(self._knowledge_spool) as entries:
                    for entry in entries:
                        if (entry.name.startswith("batch-") and entry.name.endswith(".json")
                                and entry.is_file(follow_symlinks=False)):
                            yield Path(entry.path)
            except OSError:
                return

        return _files()

    def _pending_knowledge_count(self) -> int:
        """Count queued rows using a cached counter to avoid O(total lines) rescans."""
        if self._pending_count_cache is not None:
            return self._pending_count_cache
        count = 0
        for path in self._pending_knowledge_files():
            try:
                with path.open("r", encoding="utf-8") as stream:
                    for line in stream:
                        if line.strip():
                            count += 1
            except (OSError, UnicodeDecodeError):
                self._quarantine_spool_file(path)
        self._pending_count_cache = count
        return count

    def _sync_knowledge_spool(self, *, batch_size: int = 250) -> tuple[bool, int]:
        """Replay durable batches in bounded chunks; quarantine corrupt files instead of wedging."""
        from .research_knowledge import KnowledgeStore, KnowledgeStoreError

        store = KnowledgeStore()
        quarantined = 0
        for path in self._pending_knowledge_files():
            try:
                with path.open("r", encoding="utf-8") as stream:
                    while True:
                        batch = []
                        for _ in range(max(1, min(int(batch_size), 1000))):
                            line = stream.readline()
                            if not line:
                                break
                            if not line.strip():
                                continue
                            row = json.loads(line)
                            if not isinstance(row, dict) or not row.get("event_id"):
                                raise ValueError("Invalid event row.")
                            batch.append(row)
                        if not batch:
                            break
                        store.record_events(batch)
            except KnowledgeStoreError:
                return False, self._pending_knowledge_count()
            except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
                self._quarantine_spool_file(path)
                quarantined += 1
                continue
            try:
                path.unlink()
                self._pending_count_cache = None
                directory_fd = os.open(
                    self._knowledge_spool, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                )
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
            except OSError:
                return False, self._pending_knowledge_count()
        if quarantined:
            self._pending_count_cache = None
        else:
            self._pending_count_cache = 0
        return quarantined == 0, self._pending_knowledge_count()

    def _load(self):
        backup = self.path.with_suffix(self.path.suffix + ".bak")
        if not self.path.exists() and not backup.exists():
            return {"schema_version": 1, "programs": {}, "findings": {}, "leads": {}, "checkpoints": {}, "checkpoint_events": [], "scope_cursors": {}, "work_cursors": {}, "surface_cursors": {}, "wildcard_cursors": {}, "wildcard_inventory": {}, "ai_hypotheses": {}, "class_research_stats": {}, "application_context": {}, "completed_programs": {}, "program_queue_cursor": "", "runs": []}
        try:
            state = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            try:
                state = json.loads(backup.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as backup_error:
                raise MemoryError("Research memory and its recovery backup are unreadable; refusing to overwrite either.") from backup_error
            self._recovered_from_backup = True
        if (not isinstance(state, dict) or state.get("schema_version") != 1
                or not isinstance(state.get("programs"), dict)
                or not isinstance(state.get("findings"), dict)
                or not isinstance(state.get("runs"), list)):
            raise MemoryError("Research memory schema is invalid; refusing to overwrite it.")
        state.setdefault("leads", {})
        if not isinstance(state["leads"], dict):
            raise MemoryError("Research lead ledger is invalid; refusing to overwrite it.")
        state.setdefault("checkpoints", {})
        if not isinstance(state["checkpoints"], dict):
            raise MemoryError("Research checkpoint ledger is invalid; refusing to overwrite it.")
        state.setdefault("checkpoint_events", [])
        if not isinstance(state["checkpoint_events"], list):
            raise MemoryError("Research checkpoint event journal is invalid; refusing to overwrite it.")
        state.setdefault("scope_cursors", {})
        if not isinstance(state["scope_cursors"], dict):
            raise MemoryError("Research scope cursor ledger is invalid; refusing to overwrite it.")
        state.setdefault("work_rate_limits", {})
        if not isinstance(state["work_rate_limits"], dict):
            raise MemoryError("Research work rate-limit ledger is invalid; refusing to overwrite it.")
        state.setdefault("work_cursors", {})
        if not isinstance(state["work_cursors"], dict):
            raise MemoryError("Research work cursor ledger is invalid; refusing to overwrite it.")
        state.setdefault("surface_cursors", {})
        if not isinstance(state["surface_cursors"], dict):
            raise MemoryError("Research surface cursor ledger is invalid; refusing to overwrite it.")
        state.setdefault("wildcard_cursors", {})
        if not isinstance(state["wildcard_cursors"], dict):
            raise MemoryError("Wildcard discovery cursor ledger is invalid; refusing to overwrite it.")
        state.setdefault("wildcard_inventory", {})
        if not isinstance(state["wildcard_inventory"], dict):
            raise MemoryError("Wildcard host inventory is invalid; refusing to overwrite it.")
        state.setdefault("ai_hypotheses", {})
        if not isinstance(state["ai_hypotheses"], dict):
            raise MemoryError("AI hypothesis ledger is invalid; refusing to overwrite it.")
        state.setdefault("class_research_stats", {})
        if not isinstance(state["class_research_stats"], dict):
            raise MemoryError("Research class research statistics are invalid; refusing to overwrite them.")
        state.setdefault("application_context", {})
        if not isinstance(state["application_context"], dict):
            raise MemoryError("Research application context is invalid; refusing to overwrite it.")
        state.setdefault("program_queue_cursor", "")
        if not isinstance(state["program_queue_cursor"], str):
            raise MemoryError("Research program queue cursor is invalid; refusing to overwrite it.")
        state.setdefault("account_requests", {})
        if not isinstance(state["account_requests"], dict):
            raise MemoryError("Account request ledger is invalid; refusing to overwrite it.")
        state.setdefault("completed_programs", {})
        if not isinstance(state["completed_programs"], dict):
            raise MemoryError("Completed-program ledger is invalid; refusing to overwrite it.")
        state.setdefault("knowledge_sync_pending", [])
        if not isinstance(state["knowledge_sync_pending"], list):
            raise MemoryError("Research knowledge sync queue is invalid; refusing to overwrite it.")
        return state

    def storage_status(self) -> dict:
        """Report whether the configured state location is backed by writable storage."""
        parent = self.path.parent
        data_root = Path("/data")
        requires_mount = self.path == data_root or data_root in self.path.parents
        mount_active = data_root.is_mount() if requires_mount else None
        parent_exists = parent.exists()
        writable = parent_exists and os.access(parent, os.W_OK)
        if requires_mount:
            ready = bool(parent_exists and writable and mount_active)
        else:
            # GitHub Actions may restore an empty cache; save() creates missing parents.
            ancestor = parent
            while not ancestor.exists() and ancestor != ancestor.parent:
                ancestor = ancestor.parent
            ready = bool(ancestor.exists() and os.access(ancestor, os.W_OK))
        return {
            "path": str(self.path),
            "parent_exists": parent_exists,
            "writable": writable,
            "requires_data_mount": requires_mount,
            "data_mount_active": mount_active,
            "ready": ready,
        }

    def save(self):
        """Durably replace state under flock while retaining the previous valid snapshot."""
        payload = json.dumps(self.state, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hashlib.sha256(payload).hexdigest()
        if (digest == self._last_saved_digest and not self._recovered_from_backup
                and self.path.exists()):
            return
        with self._file_lock(exclusive=True):
            self.path.parent.mkdir(parents=True, exist_ok=True)
            backup = self.path.with_suffix(self.path.suffix + ".bak")
            fd, tmp = tempfile.mkstemp(prefix="research-", suffix=".tmp", dir=str(self.path.parent))
            backup_tmp = None
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(payload)
                    stream.flush()
                    os.fsync(stream.fileno())

                # Never rotate a corrupt primary over the known-good backup during recovery.
                if self.path.exists() and not self._recovered_from_backup:
                    backup_fd, backup_tmp = tempfile.mkstemp(
                        prefix="research-backup-", suffix=".tmp", dir=str(self.path.parent)
                    )
                    with os.fdopen(backup_fd, "wb") as backup_stream, self.path.open("rb") as current:
                        shutil.copyfileobj(current, backup_stream)
                        backup_stream.flush()
                        os.fsync(backup_stream.fileno())
                    os.replace(backup_tmp, backup)
                    backup_tmp = None
                    dir_fd = os.open(self.path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                    try:
                        os.fsync(dir_fd)
                    finally:
                        os.close(dir_fd)

                os.replace(tmp, self.path)
                self._recovered_from_backup = False
                self._last_saved_digest = digest
                directory_fd = os.open(self.path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
            finally:
                for temporary in (tmp, backup_tmp):
                    if temporary and os.path.exists(temporary):
                        try:
                            os.unlink(temporary)
                        except OSError:
                            pass

    def program_due(self, handle: str, interval_hours: int = 24) -> bool:
        """Programs are continuously eligible; deduplication belongs to task/endpoint state.

        Keep the argument for backwards compatibility with existing callers, but
        deliberately do not impose a time-based program cooldown or failure retry gate.
        """
        return True

    def record_ai_pending(self, handle: str, phase: str, details: dict | None = None):
        """Persist each AI phase independently so success cannot erase another phase."""
        handle = str(handle or "").strip()
        phase = str(phase or "AI_ANALYSIS_PENDING")[:80]
        if not handle:
            raise MemoryError("AI pending program handle is required.")
        task_id = handle + "::" + phase
        pending = self.state.setdefault("ai_pending", {})
        row = pending.get(task_id, {})
        # Migrate the original one-task-per-program entry without losing its attempt count.
        legacy = pending.get(handle, {})
        if not row and isinstance(legacy, dict) and legacy.get("phase") == phase:
            row = legacy
            pending.pop(handle, None)
        safe = {}
        for key, value in (details or {}).items():
            if isinstance(value, (str, int, float, bool)) or value is None:
                safe[str(key)[:80]] = value if not isinstance(value, str) else value[:300]
        pending[task_id] = {
            "program": handle, "phase": phase, "updated_at": _now(),
            "updated_epoch": datetime.now(UTC).timestamp(),
            "attempts": int(row.get("attempts", 0)) + 1, "details": safe,
        }
        self.save()

    def complete_ai_pending(self, handle: str, phase: str | None = None):
        """Clear only the successfully completed AI phase; preserve other queued phases."""
        handle = str(handle or "").strip()
        pending = self.state.setdefault("ai_pending", {})
        if not handle:
            return
        if phase is None:
            keys = [key for key, row in pending.items()
                    if key == handle or (isinstance(row, dict) and row.get("program") == handle)]
        else:
            phase = str(phase)[:80]
            keys = [key for key, row in pending.items()
                    if (key == handle and isinstance(row, dict) and row.get("phase") == phase)
                    or key == handle + "::" + phase]
        for key in keys:
            pending.pop(key, None)
        if keys:
            self.save()

    PENDING_AI_MAX_AGE_SECONDS = 3 * 86_400

    def pending_ai_tasks(self, *, now: float | None = None) -> list[dict]:
        """Deferred AI tasks; entries untouched for 3 days drain automatically.

        Deferred work is re-recorded (with a fresh timestamp) on every new
        deferral, so expiry only removes genuinely stale reminders - for
        example tasks deferred before a fix landed, whose status the live
        cycle now answers directly.
        """
        import time as _time
        current = _time.time() if now is None else float(now)
        pending = self.state.setdefault("ai_pending", {})
        tasks = []
        expired = []
        for task_id, row in pending.items():
            if not isinstance(row, dict):
                expired.append(task_id)
                continue
            updated = 0.0
            try:
                updated = float(row.get("updated_epoch") or row.get("deferred_epoch") or 0)
            except (TypeError, ValueError):
                updated = 0.0
            if not updated:
                parsed_ts = _parse_iso_utc(str(row.get("updated_at") or ""))
                updated = parsed_ts.timestamp() if parsed_ts is not None else 0.0
            # Only timestamped entries can expire; entries with no timestamp
            # information at all predate instrumentation and stay readable.
            if updated and current - updated > self.PENDING_AI_MAX_AGE_SECONDS:
                expired.append(task_id)
                continue
            program = str(row.get("program") or task_id.split("::", 1)[0])
            tasks.append({"task_id": task_id, "program": program, **dict(row)})
        if expired:
            for task_id in expired:
                pending.pop(task_id, None)
            self.save()
        return tasks

    def record_failure(self, program: dict, error_type: str, *, base_delay_minutes: int = 5,
                       max_delay_minutes: int = 360) -> dict:
        """Schedule a transient research retry without applying the normal program cooldown."""
        handle = str(program.get("handle") or "")
        if not handle:
            raise MemoryError("Program handle is required.")
        previous = self.state["programs"].get(handle, {})
        attempts = max(0, int(previous.get("failure_attempts", 0))) + 1
        delay = min(max_delay_minutes, base_delay_minutes * (2 ** min(attempts - 1, 10)))
        retry_at = (datetime.now(UTC).timestamp() + delay * 60)
        retry_iso = datetime.fromtimestamp(retry_at, UTC).isoformat()
        self.state["programs"][handle] = {
            "name": str(program.get("name") or handle)[:160],
            "url": str(program.get("url") or "")[:500],
            "last_checked": _now(),
            "last_attempted": str(previous.get("last_attempted") or ""),
            "rate_limit_until": str(previous.get("rate_limit_until") or ""),
            "rate_limit_reason": str(previous.get("rate_limit_reason") or ""),
            "last_status": f"RESEARCH_ERROR_{str(error_type)[:60]}",
            "scope_count": max(0, int(previous.get("scope_count", 0))),
            "failure_attempts": attempts,
            "retry_at": retry_iso,
        }
        return {"failure_attempts": attempts, "retry_after_minutes": delay, "retry_at": retry_iso}

    def record_program(self, program: dict, status: str, scope_count: int = 0):
        handle = str(program.get("handle") or "")
        if not handle:
            raise MemoryError("Program handle is required.")
        previous = self.state["programs"].get(handle, {})
        self.state["programs"][handle] = {
            "name": str(program.get("name") or handle)[:160],
            "url": str(program.get("url") or "")[:500],
            "last_checked": _now(),
            "last_attempted": str(previous.get("last_attempted") or ""),
            "rate_limit_until": str(previous.get("rate_limit_until") or ""),
            "rate_limit_reason": str(previous.get("rate_limit_reason") or ""),
            "last_status": str(status)[:80],
            "scope_count": max(0, int(scope_count)),
        }

    def set_program_rate_limit(self, program: str, retry_after_seconds: int,
                               reason: str = "HTTP_RATE_LIMIT") -> dict:
        handle = str(program or "").strip()
        if not handle:
            raise MemoryError("Rate-limit program handle is required.")
        seconds = max(1, min(int(retry_after_seconds), 86400))
        row = self.state.setdefault("programs", {}).setdefault(handle, {"name": handle})
        candidate_until = datetime.now(UTC) + timedelta(seconds=seconds)
        existing_until = _parse_iso_utc(str(row.get("rate_limit_until") or ""))
        effective_until = max(existing_until, candidate_until) if existing_until else candidate_until
        row["rate_limit_until"] = effective_until.isoformat()
        row["rate_limit_reason"] = str(reason or "HTTP_RATE_LIMIT")[:80]
        self.save()
        return {"rate_limited": True,
                "retry_after_seconds": max(1, int((effective_until - datetime.now(UTC)).total_seconds())),
                "until": effective_until.isoformat()}

    def program_rate_limit_info(self, program: str) -> dict:
        row = self.state.setdefault("programs", {}).get(str(program or ""), {})
        value = str(row.get("rate_limit_until") or "") if isinstance(row, dict) else ""
        reason = str(row.get("rate_limit_reason") or "") if isinstance(row, dict) else ""
        until = _parse_iso_utc(value)
        if until is None:
            return {"rate_limited": False, "retry_after_seconds": 0, "reason": ""}
        remaining = int((until - datetime.now(UTC)).total_seconds())
        return {
            "rate_limited": remaining > 0,
            "retry_after_seconds": max(0, remaining),
            "reason": reason,
        }

    def program_rate_limited(self, program: str) -> bool:
        return self.program_rate_limit_info(program).get("rate_limited") is True

    @staticmethod
    def _work_rate_limit_keys(phase: str, asset: str = "", scope_reference: str = "") -> list[str]:
        """Return origin-wide and exact scope-asset keys for one phase."""
        phase_key = str(phase or "").strip()[:100]
        if not asset:
            return [phase_key] if phase_key else []
        parsed = _safe_urlsplit(str(asset))
        if parsed is None or parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            origin = str(asset).strip().lower()[:300]
        else:
            scheme = parsed.scheme.lower()
            host = parsed.hostname.lower()
            formatted_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
            port = parsed.port
            default_port = 443 if scheme == "https" else 80
            port_part = f":{port}" if port is not None and port != default_port else ""
            origin = f"{scheme}://{formatted_host}{port_part}"
        origin_digest = hashlib.sha256(origin.encode("utf-8")).hexdigest()[:32]
        asset_digest = hashlib.sha256((origin + "\n" + str(scope_reference or "").strip()[:200]).encode("utf-8")).hexdigest()[:32]
        return [phase_key + "::origin::" + origin_digest, phase_key + "::asset::" + asset_digest]

    def _prune_expired_work_rate_limits(self, handle: str, *, now: datetime | None = None) -> bool:
        root = self.state.get("work_rate_limits", {}).get(handle)
        if not isinstance(root, dict):
            return False
        current = now or datetime.now(UTC)
        expired = []
        for key, row in root.items():
            until = _parse_iso_utc(str(row.get("until") or "")) if isinstance(row, dict) else None
            if until is None or until <= current:
                expired.append(key)
        for key in expired:
            root.pop(key, None)
        if not root and expired:
            self.state["work_rate_limits"].pop(handle, None)
        return bool(expired)

    def set_work_rate_limit(self, program: str, phase: str, retry_after_seconds: int,
                            reason: str = "HTTP_RATE_LIMIT", *, asset: str = "",
                            scope_reference: str = "") -> dict:
        """Persist origin-wide and asset-specific server backoffs without shrinking longer ones."""
        handle = str(program or "").strip()
        keys = self._work_rate_limit_keys(phase, asset, scope_reference)
        if not handle or not keys:
            raise MemoryError("Program and phase are required for a work rate limit.")
        seconds = max(1, min(int(retry_after_seconds), 86400))
        now = datetime.now(UTC)
        self._prune_expired_work_rate_limits(handle, now=now)
        root = self.state.setdefault("work_rate_limits", {}).setdefault(handle, {})
        candidate_until = now + timedelta(seconds=seconds)
        effective_until = candidate_until
        for key in keys:
            prev_row = root.get(key)
            prev_until = _parse_iso_utc(str(prev_row.get("until") or "")) if isinstance(prev_row, dict) else None
            chosen = max(prev_until, candidate_until) if prev_until else candidate_until
            if chosen > effective_until:
                effective_until = chosen
            root[key] = {"until": chosen.isoformat(), "reason": str(reason or "HTTP_RATE_LIMIT")[:80]}
        self.save()
        return {"rate_limited": True, "phase": str(phase)[:100], "origin_scoped": bool(asset),
                "asset_scoped": bool(asset),
                "retry_after_seconds": max(1, int((effective_until - now).total_seconds())),
                "until": effective_until.isoformat()}

    def work_rate_limit_info(self, program: str, phase: str, *, asset: str = "",
                             scope_reference: str = "") -> dict:
        handle = str(program or "")
        root = self.state.setdefault("work_rate_limits", {}).get(handle, {})
        keys = self._work_rate_limit_keys(phase, asset, scope_reference)
        rows = [root.get(key, {}) for key in keys] if isinstance(root, dict) else []
        now = datetime.now(UTC)
        active = []
        for row in rows:
            until = _parse_iso_utc(str(row.get("until") or "")) if isinstance(row, dict) else None
            if until is None:
                continue
            remaining = int((until - now).total_seconds())
            if remaining > 0:
                active.append((remaining, str(row.get("reason") or "")))
        if not active:
            return {"rate_limited": False, "retry_after_seconds": 0, "reason": ""}
        remaining, reason = max(active, key=lambda item: item[0])
        return {"rate_limited": True, "retry_after_seconds": remaining, "reason": reason}

    def work_rate_limited(self, program: str, phase: str, *, asset: str = "",
                          scope_reference: str = "") -> bool:
        return self.work_rate_limit_info(program, phase, asset=asset,
                                         scope_reference=scope_reference).get("rate_limited") is True

    def clear_work_rate_limit(self, program: str, phase: str) -> None:
        """Clear a phase-wide legacy or obsolete backoff without touching other work."""
        handle = str(program or "").strip()
        keys = self._work_rate_limit_keys(phase)
        if not handle or not keys:
            return
        root = self.state.setdefault("work_rate_limits", {}).get(handle, {})
        if isinstance(root, dict):
            for key in keys:
                root.pop(key, None)
            if not root:
                self.state["work_rate_limits"].pop(handle, None)
            self.save()

    def record_checkpoint(self, program: str, phase: str, details: dict | None = None):
        """Persist a phase boundary immediately so a worker restart retains progress."""
        handle = str(program or "").strip()
        if not handle:
            raise MemoryError("Checkpoint program handle is required.")
        safe = {}
        for key, value in (details or {}).items():
            name = str(key)[:80]
            lowered = name.lower()
            sensitive_key = any(term in lowered for term in (
                "body", "content", "token", "secret", "password", "cookie",
                "authorization", "payload", "snippet", "poc", "raw",
            ))
            if not sensitive_key and (isinstance(value, (str, int, float, bool)) or value is None):
                safe[name] = value if not isinstance(value, str) else value[:300]
        event = {
            "program": handle,
            "phase": str(phase or "UNKNOWN")[:80],
            "at": _now(),
            "details": safe,
        }
        self.state["checkpoints"][handle] = event
        journal = self.state.setdefault("checkpoint_events", [])
        journal.append(dict(event))
        # The per-program checkpoint map is the authoritative resume state.
        # Bound diagnostic history so a long-running worker cannot grow it forever.
        if len(journal) > MAX_CHECKPOINT_EVENTS:
            del journal[:-MAX_CHECKPOINT_EVENTS]
        self.save()

    def checkpoint_for(self, program: str) -> dict:
        row = self.state.get("checkpoints", {}).get(str(program or ""), {})
        return dict(row) if isinstance(row, dict) else {}

    def incomplete_checkpoints(self) -> list[dict]:
        """Return programs whose last durable phase is not a terminal completion."""
        terminal = {"PROGRAM_COMPLETED", "PROGRAM_SKIPPED_POLICY"}
        rows = []
        for program, row in self.state.get("checkpoints", {}).items():
            if not isinstance(row, dict):
                continue
            phase = str(row.get("phase") or "UNKNOWN")
            if phase not in terminal:
                rows.append({"program": str(program), **dict(row)})
        rows.sort(key=lambda item: str(item.get("at") or ""))
        return rows

    def class_research_stats(self, handle: str) -> dict:
        """Return per-program class trial/reward counts for adaptive task selection."""
        rows = self.state.setdefault("class_research_stats", {}).get(str(handle or ""), {})
        result = {str(kind): dict(row) for kind, row in rows.items() if isinstance(row, dict)}
        for row in result.values():
            row.setdefault("live_attempts", 0)
            row.setdefault("live_reward_sum", 0.0)
        result["_total_attempts"] = sum(
            max(0, int(row.get("attempts", 0) or 0)) for row in result.values()
        )
        result["_total_live_attempts"] = sum(
            max(0, int(row.get("live_attempts", 0) or 0)) for row in result.values() if isinstance(row, dict)
        )
        return result

    def record_validation_outcomes(self, handle: str, results: list[dict]) -> dict:
        """Persist validator outcomes; signals are weak rewards, proof packages are strong rewards."""
        handle = str(handle or "").strip()
        if not handle:
            raise MemoryError("Program handle is required for class research statistics.")
        aliases = {
            "cors_preflight": "cors",
            "reflected_input_canary": "xss",
            "sql_syntax_error_canary": "sql_injection",
            "template_expression_canary": "template_injection",
            "open_redirect_canary": "open_redirect",
            "graphql_read_only": "graphql",
            "graphql_typename_read_only": "graphql",
            "owned_synthetic_authorization": "authorization",
            "owned_callback_ssrf": "ssrf",
            "owned_ssrf_open_redirect_chain": "ssrf",
            "isolated_browser_xss_canary": "xss",
        }
        known = {
            "authorization", "authentication", "idor", "privilege_escalation",
            "api_exposure", "ssrf", "oauth", "jwt", "business_logic",
            "injection", "sql_injection", "nosql_injection", "command_injection",
            "xxe", "file_handling", "path_traversal", "dom_xss", "xss", "csrf",
            "race_condition", "request_smuggling", "cache_poisoning",
            "cache_deception", "graphql", "websocket", "template_injection",
            "information_disclosure", "open_redirect", "cors", "clickjacking",
            "http_host_header", "prototype_pollution", "deserialization",
        }
        program_rows = self.state.setdefault("class_research_stats", {}).setdefault(handle, {})
        recorded = 0
        for result in results or []:
            if not isinstance(result, dict):
                continue
            raw_kind = str(result.get("class") or result.get("check") or "").strip().lower()
            kind = aliases.get(raw_kind, raw_kind)
            if kind.startswith("approved_class_fixture_"):
                kind = kind.removeprefix("approved_class_fixture_")
            if kind not in known:
                continue
            status = str(result.get("status") or "").upper()
            if status.startswith("SKIPPED") or status in {
                "BLOCKED_SCOPE_RECHECK", "OPENAPI_PATH_TEMPLATE", "NO_RETAINED_ENDPOINTS",
            }:
                continue
            is_fixture = (
                "fixture" in str(result.get("proof_adapter") or "").lower()
                or status.startswith("FIXTURE_")
            )
            signals = result.get("signals")
            signal_seen = bool(isinstance(signals, list) and signals)
            signal_seen = signal_seen or any(result.get(field) is True for field in (
                "marker_reflected", "database_error_signal", "arithmetic_result_observed",
                "external_location", "typename_returned", "callback_observed",
            ))
            proof_seen = str(result.get("proof_status") or "").upper() == "EVIDENCE_CAPTURED"
            if proof_seen:
                reward = 1.0
            elif signal_seen:
                reward = 0.5
            else:
                reward = 0.0
            row = program_rows.setdefault(kind, {
                "attempts": 0, "signal_count": 0, "proof_count": 0, "reward_sum": 0.0,
                "live_attempts": 0, "live_reward_sum": 0.0, "live_proof_count": 0,
                "fixture_attempts": 0, "fixture_reward_sum": 0.0, "fixture_proof_count": 0,
            })
            row["attempts"] = max(0, int(row.get("attempts", 0) or 0)) + 1
            row["signal_count"] = max(0, int(row.get("signal_count", 0) or 0)) + int(signal_seen)
            row["proof_count"] = max(0, int(row.get("proof_count", 0) or 0)) + int(proof_seen)
            row["reward_sum"] = round(float(row.get("reward_sum", 0.0) or 0.0) + reward, 4)
            channel = "fixture" if is_fixture else "live"
            row[channel + "_attempts"] = max(0, int(row.get(channel + "_attempts", 0) or 0)) + 1
            row[channel + "_proof_count"] = max(0, int(row.get(channel + "_proof_count", 0) or 0)) + int(proof_seen)
            row[channel + "_reward_sum"] = round(float(row.get(channel + "_reward_sum", 0.0) or 0.0) + reward, 4)
            row["updated_at"] = _now()
            recorded += 1
        # Preserve every returned outcome (including blocked/skipped/no-signal rows)
        # in an atomic disk spool, not in the full research.json snapshot. Replay
        # in bounded batches so a prolonged SQLite outage cannot inflate worker RSS.
        from .research_knowledge import prepare_validation_events
        queued = self._queue_knowledge_events(
            prepare_validation_events(handle, results)
        )
        if recorded or queued:
            self.save()
        knowledge_sync_status = "NOT_NEEDED"
        if any(self._pending_knowledge_files()):
            synced, pending_count = self._sync_knowledge_spool()
            knowledge_sync_status = "SYNCED" if synced else "DEFERRED"
        else:
            pending_count = 0
        stats = self.class_research_stats(handle)
        return {"recorded_attempts": recorded, "total_attempts": stats["_total_attempts"],
                "classes_observed": len([key for key in stats if not key.startswith("_")]),
                "knowledge_sync_status": knowledge_sync_status,
                "knowledge_sync_pending": pending_count}

    def record_contextual_outcomes(self, handle: str, results: list[dict]) -> dict:
        """Persist contextual Bayesian outcomes; fixture rewards remain separate from live."""
        from .contextual_learning import record_contextual_outcomes
        if not str(handle or "").strip():
            raise MemoryError("Program handle is required for contextual research statistics.")
        result = record_contextual_outcomes(self.state, handle, results)
        if result.get("recorded"):
            self.save()
        return result

    def contextual_research_stats(self, handle: str) -> dict:
        rows = self.state.setdefault("contextual_research_stats", {}).get(str(handle or ""), {})
        return {str(key): dict(value) for key, value in rows.items() if isinstance(value, dict)}

    def record_application_context(self, handle: str, results: list[dict]) -> dict:
        """Persist only normalized technology/auth/surface labels keyed by endpoint hash."""
        from .application_intelligence import endpoint_key
        handle = str(handle or "").strip()
        if not handle:
            raise MemoryError("Program handle is required for application context.")
        root = self.state.setdefault("application_context", {}).setdefault(handle, {})
        recorded = 0
        for row in results or []:
            if not isinstance(row, dict):
                continue
            key = endpoint_key(str(row.get("url") or row.get("target_url") or ""))
            if not key:
                continue
            context = {}
            for field in ("technology", "auth_state", "surface_kind", "fingerprint_confidence"):
                value = str(row.get(field) or "").strip().lower()[:80]
                if value:
                    context[field] = value
            if not context:
                continue
            root[key] = context
            recorded += 1
        if len(root) > MAX_APP_CONTEXT_PER_PROGRAM:
            for key in list(root)[:-MAX_APP_CONTEXT_PER_PROGRAM]:
                root.pop(key, None)
        app_root = self.state.setdefault("application_context", {})
        total_cached = sum(len(v) for v in app_root.values() if isinstance(v, dict))
        if total_cached > MAX_APP_CONTEXT_TOTAL:
            excess = total_cached - MAX_APP_CONTEXT_TOTAL
            for prog_key in list(app_root):
                if excess <= 0:
                    break
                bucket = app_root.get(prog_key)
                if not isinstance(bucket, dict):
                    continue
                drop = min(len(bucket), excess)
                for key in list(bucket)[:drop]:
                    bucket.pop(key, None)
                excess -= drop
        if recorded:
            self.save()
        return {"recorded": recorded, "cached_endpoints": len(root)}

    def enrich_tasks_with_application_context(self, handle: str, tasks: list[dict]) -> list[dict]:
        """Attach previously observed passive context to task candidates without requests."""
        from .application_intelligence import endpoint_key
        root = self.state.setdefault("application_context", {}).get(str(handle or ""), {})
        output = []
        for original in tasks or []:
            if not isinstance(original, dict):
                continue
            row = dict(original)
            context = root.get(endpoint_key(str(row.get("endpoint") or "")), {})
            if isinstance(context, dict):
                for field in ("technology", "auth_state", "surface_kind"):
                    if context.get(field):
                        row.setdefault(field, context[field])
            output.append(row)
        return output

    def scope_cursor_for(self, handle: str) -> dict:
        """Return the durable asset-page cursor for a program, if present."""
        row = self.state.setdefault("scope_cursors", {}).get(str(handle or ""), {})
        return dict(row) if isinstance(row, dict) else {}

    def set_scope_cursor(self, handle: str, scope_digest: str, next_offset: int,
                         total_assets: int, *, cycle_complete: bool = False):
        """Persist fair pagination through every eligible scope target across cycles."""
        handle = str(handle or "").strip()
        digest = str(scope_digest or "").strip()
        if not handle or not digest:
            raise MemoryError("Program handle and scope digest are required for asset cursor state.")
        total = max(0, int(total_assets))
        offset = max(0, int(next_offset))
        if total == 0 or cycle_complete or offset >= total:
            offset = 0
        row = {
            "scope_digest": digest[:64],
            "next_offset": offset,
            "total_assets": total,
            "cycle_complete": bool(cycle_complete or total == 0),
            "updated_at": _now(),
        }
        cursors = self.state.setdefault("scope_cursors", {})
        cursors[handle] = row
        self.save()
        return dict(row)

    def wildcard_cursors_for(self, handle: str) -> dict:
        prefix = str(handle or "").strip() + "::"
        return {
            key[len(prefix):]: dict(row)
            for key, row in self.state.setdefault("wildcard_cursors", {}).items()
            if key.startswith(prefix) and isinstance(row, dict)
        }

    def set_wildcard_cursor(self, handle: str, scope_reference: str, cursor: dict) -> dict:
        program = str(handle or "").strip()
        scope_ref = str(scope_reference or "").strip()[:160]
        if not program or not scope_ref:
            raise MemoryError("Program and scope reference are required for wildcard cursors.")
        raw = cursor if isinstance(cursor, dict) else {}
        after = str(raw.get("after") or "").strip()
        if len(after) > 128 or any(ord(char) < 33 or ord(char) > 126 for char in after):
            after = ""
        try:
            retry_after = max(0, min(int(raw.get("retry_after_seconds", 0) or 0), 86400))
        except (TypeError, ValueError):
            retry_after = 0
        now = datetime.now(UTC)
        retry_until = ""
        supplied_deadline = str(raw.get("retry_after_until") or "").strip()
        if supplied_deadline:
            try:
                parsed_deadline = datetime.fromisoformat(supplied_deadline.replace("Z", "+00:00"))
                if parsed_deadline.tzinfo is None:
                    parsed_deadline = parsed_deadline.replace(tzinfo=UTC)
                remaining = (parsed_deadline - now).total_seconds()
                if remaining > 0:
                    # Preserve the original absolute deadline. Recomputing it from
                    # the remaining delay on every worker wake would slide forever.
                    retry_until = min(
                        parsed_deadline.astimezone(UTC),
                        now + timedelta(seconds=86400),
                    ).isoformat()
                    retry_after = min(86400, max(1, int(remaining)))
            except (TypeError, ValueError, OverflowError):
                retry_until = ""
        if not retry_until and retry_after > 0:
            retry_until = (now + timedelta(seconds=retry_after)).isoformat()
        row = {
            "after": after,
            "page_complete": raw.get("page_complete") is True,
            "status": str(raw.get("status") or "UNKNOWN")[:60],
            "retry_after_seconds": retry_after,
            "retry_after_until": retry_until,
            "source": "SSLMATE_CERTSPOTTER_CT",
            "updated_at": now.isoformat(),
        }
        key = program + "::" + scope_ref
        self.state.setdefault("wildcard_cursors", {})[key] = row
        self.save()
        return dict(row)

    def wildcard_inventory_for(self, handle: str) -> dict:
        root = self.state.setdefault("wildcard_inventory", {}).get(str(handle or "").strip(), {})
        if not isinstance(root, dict):
            return {}
        result = {}
        for scope_ref, hosts in root.items():
            if not isinstance(hosts, list):
                continue
            ordered = []
            seen = set()
            for raw_host in hosts:
                if not isinstance(raw_host, str):
                    continue
                host = raw_host.strip().lower().rstrip(".")
                if host and host not in seen:
                    seen.add(host)
                    ordered.append(host)
            result[str(scope_ref)] = ordered
        return result

    def merge_wildcard_inventory(self, handle: str, scope_reference: str,
                                 hostnames: list[str] | None) -> int:
        program = str(handle or "").strip()
        scope_ref = str(scope_reference or "").strip()[:160]
        if not program or not scope_ref:
            raise MemoryError("Program and scope reference are required for wildcard inventory.")
        inventory = self.state.setdefault("wildcard_inventory", {}).setdefault(program, {})
        if not isinstance(inventory, dict):
            raise MemoryError("Wildcard host inventory is invalid.")
        existing = inventory.get(scope_ref, [])
        if not isinstance(existing, list):
            existing = []
        # Preserve existing queue positions as new passive discoveries arrive.
        merged = []
        seen = set()
        for raw_host in (existing if isinstance(existing, list) else []):
            if not isinstance(raw_host, str):
                continue
            host = raw_host.strip().lower().rstrip(".")
            if host and host not in seen:
                seen.add(host)
                merged.append(host)
        before = len(merged)
        for raw_host in (hostnames or []):
            if not isinstance(raw_host, str):
                continue
            host = raw_host.strip().lower().rstrip(".")
            if host and host not in seen:
                seen.add(host)
                merged.append(host)
        added = len(merged) - before
        if len(merged) > MAX_WILDCARD_HOSTS_PER_SCOPE:
            try:
                self._state_store.put_item(
                    "wildcard_inventory", program, scope_ref, merged, max_per_program=500,
                )
            except Exception:  # noqa: BLE001
                pass
            inventory[scope_ref] = merged[-MAX_WILDCARD_HOSTS_PER_SCOPE:]
        else:
            inventory[scope_ref] = merged
        if added:
            self.save()
        return added

    def work_cursor_for(self, handle: str, phase: str, inventory_digest: str = "") -> dict:
        """Read a resumable phase cursor; changed inventories safely restart that phase."""
        key = str(handle or "").strip() + "::" + str(phase or "").strip()[:120]
        row = self.state.setdefault("work_cursors", {}).get(key, {})
        if not isinstance(row, dict):
            return {}
        if inventory_digest and str(row.get("inventory_digest") or "") != str(inventory_digest):
            return {}
        return dict(row)

    def set_work_cursor(self, handle: str, phase: str, inventory_digest: str,
                        next_offset: int, total_items: int, *, cycle_complete: bool = False,
                        total_items_known: bool = True,
                        cursor_state: dict | None = None) -> dict:
        """Persist restart-safe pagination, including unknown-size streaming frontiers."""
        program = str(handle or "").strip()
        phase_name = str(phase or "").strip()[:120]
        digest = str(inventory_digest or "").strip()
        if not program or not phase_name or not digest:
            raise MemoryError("Program, phase, and inventory digest are required for work cursors.")
        total = max(0, int(total_items))
        offset = max(0, int(next_offset))
        complete = bool(
            cycle_complete or (total_items_known and (total == 0 or offset >= total))
        )
        if complete:
            offset = 0
        key = program + "::" + phase_name
        row = {
            "inventory_digest": digest[:64],
            "next_offset": offset,
            "total_items": total,
            "total_items_known": bool(total_items_known),
            "cycle_complete": complete,
            "updated_at": _now(),
        }
        if cursor_state is not None:
            try:
                row["cursor_state"] = json.loads(json.dumps(cursor_state))
            except (TypeError, ValueError) as exc:
                raise MemoryError("Work cursor state must be JSON serializable.") from exc
        cursors = self.state.setdefault("work_cursors", {})
        cursors[key] = row
        self.save()
        return dict(row)

    def surface_cursor_for(self, handle: str, asset_key: str, inventory_digest: str = "") -> dict:
        key = str(handle or "").strip() + "::" + str(asset_key or "").strip()[:64]
        row = self.state.setdefault("surface_cursors", {}).get(key, {})
        if not isinstance(row, dict):
            return {}
        if inventory_digest and str(row.get("inventory_digest") or "") != str(inventory_digest):
            return {}
        return dict(row)

    def surface_cursors_for(self, handle: str) -> dict:
        prefix = str(handle or "").strip() + "::"
        return {
            key[len(prefix):]: dict(row)
            for key, row in self.state.setdefault("surface_cursors", {}).items()
            if key.startswith(prefix) and isinstance(row, dict)
        }

    def set_surface_cursor(self, handle: str, asset_key: str, inventory_digest: str,
                           cursor: dict, *, complete: bool = False) -> dict:
        program = str(handle or "").strip()
        asset = str(asset_key or "").strip()[:64]
        digest = str(inventory_digest or "").strip()
        if not program or not asset or not digest:
            raise MemoryError("Program, asset key, and inventory digest are required for surface cursors.")
        raw = cursor if isinstance(cursor, dict) else {}
        safe_cursor = {}
        for name in ("script_offset", "openapi_offset", "endpoint_offset", "wordlist_offset"):
            try:
                safe_cursor[name] = max(0, int(raw.get(name, 0) or 0))
            except (TypeError, ValueError):
                safe_cursor[name] = 0
        wordlist_digest = str(raw.get("wordlist_digest") or "").strip().lower()
        if len(wordlist_digest) == 64 and all(char in "0123456789abcdef" for char in wordlist_digest):
            safe_cursor["wordlist_digest"] = wordlist_digest
        raw_failures = raw.get("source_failures", {})
        safe_failures = {}
        if isinstance(raw_failures, dict):
            for failure_key, failure in raw_failures.items():
                key_text = str(failure_key)
                if (len(key_text) != 64 or not isinstance(failure, dict)
                        or not all(char in "0123456789abcdef" for char in key_text.lower())):
                    continue
                try:
                    attempts = max(1, int(failure.get("attempts", 1) or 1))
                except (TypeError, ValueError):
                    attempts = 1
                safe_failures[key_text.lower()] = {
                    "kind": str(failure.get("kind") or "unknown")[:40],
                    "attempts": attempts,
                }
        if len(safe_failures) > MAX_SOURCE_FAILURES:
            for old_key in list(safe_failures)[:-MAX_SOURCE_FAILURES]:
                safe_failures.pop(old_key, None)
        if safe_failures:
            safe_cursor["source_failures"] = safe_failures
        if complete:
            safe_cursor.update({
                "script_offset": 0, "openapi_offset": 0, "endpoint_offset": 0,
                "wordlist_offset": 0,
            })
        key = program + "::" + asset
        row = {
            "inventory_digest": digest[:64],
            "cursor": safe_cursor,
            "complete": bool(complete),
            "updated_at": _now(),
        }
        cursors = self.state.setdefault("surface_cursors", {})
        cursors[key] = row
        self.save()
        return dict(row)

    def record_chain_candidates(self, handle: str, tasks: list[dict]) -> dict:
        """Persist minimal in-scope chain components across every scope page."""
        program = str(handle or "").strip()[:120]
        if not program:
            raise MemoryError("Program handle is required for chain candidates.")
        root = self.state.setdefault("chain_candidates", {}).setdefault(program, {})
        severity_rank = {"unrated": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        recorded = 0
        allowed_methods = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
        for task in tasks or []:
            if not isinstance(task, dict):
                continue
            endpoint = str(task.get("endpoint") or "")
            scope_ref = str(task.get("scope_reference") or "").strip()
            kind = str(task.get("class") or "").strip().lower()[:80]
            try:
                parsed = urlsplit(endpoint)
                parsed_port = parsed.port
            except ValueError:
                continue
            if (not kind or not scope_ref or parsed.scheme != "https" or not parsed.hostname
                    or parsed.username or parsed.password or parsed_port not in (None, 443)):
                continue
            safe_endpoint = parsed._replace(query="", fragment="").geturl()[:1000]
            if not safe_endpoint:
                continue
            material = "\n".join((program.lower(), scope_ref, safe_endpoint, kind))
            key = hashlib.sha256(material.encode("utf-8")).hexdigest()
            raw_methods = task.get("declared_methods")
            methods = sorted({
                str(value).upper() for value in raw_methods
                if str(value).upper() in allowed_methods
            }) if isinstance(raw_methods, list) else ["GET"]
            raw_parameters = task.get("query_parameter_names")
            parameters = sorted({
                str(value).strip()[:80] for value in raw_parameters
                if str(value).strip()
            })[:20] if isinstance(raw_parameters, list) else []
            parameter = str(task.get("parameter") or "").strip()[:80]
            if parameter and parameter not in parameters and len(parameters) < 20:
                parameters.append(parameter)
                parameters.sort()
            severity = str(task.get("severity") or "unrated").strip().lower()
            if severity not in severity_rank:
                severity = "unrated"
            row = root.get(key)
            if not isinstance(row, dict):
                row = {
                    "id": "chain-component-" + key[:32],
                    "program": program, "endpoint": safe_endpoint,
                    "scope_reference": scope_ref, "class": kind,
                    "severity": severity, "declared_methods": methods or ["GET"],
                    "query_parameter_names": parameters,
                    "source": str(task.get("source") or "research_inventory")[:80],
                    "first_seen": _now(), "last_seen": _now(),
                }
                root[key] = row
                recorded += 1
            else:
                old_severity = str(row.get("severity") or "unrated")
                if severity_rank[severity] > severity_rank.get(old_severity, 0):
                    row["severity"] = severity
                row["declared_methods"] = sorted(
                    set(row.get("declared_methods", [])) | set(methods)
                ) or ["GET"]
                row["query_parameter_names"] = sorted(
                    set(row.get("query_parameter_names", [])) | set(parameters)
                )[:20]
                row["last_seen"] = _now()
                if task.get("source"):
                    row["source"] = str(task.get("source"))[:80]
        if len(root) > MAX_CHAIN_CANDIDATES_PER_PROGRAM:
            for old_key in list(root)[:-MAX_CHAIN_CANDIDATES_PER_PROGRAM]:
                root.pop(old_key, None)
        if recorded or tasks:
            self.save()
        return {"recorded": recorded, "candidate_components": len(root)}

    def chain_candidates(self, handle: str) -> list[dict]:
        """Return all retained in-scope components for cross-page chain planning."""
        root = self.state.setdefault("chain_candidates", {}).get(str(handle or ""), {})
        if not isinstance(root, dict):
            return []
        return sorted(
            (dict(row) for row in root.values() if isinstance(row, dict)),
            key=lambda row: (
                str(row.get("class") or ""),
                str(row.get("endpoint") or ""),
                str(row.get("scope_reference") or ""),
            ),
        )

    def record_component_proofs(self, handle: str, results: list[dict]) -> dict:
        """Retain only current, minimal hashes for independent production component proofs."""
        program = str(handle or "").strip()[:120]
        if not program:
            raise MemoryError("Program handle is required for component proofs.")
        root = self.state.setdefault("component_proofs", {}).setdefault(program, {})
        aliases = {
            "cors_preflight": "cors",
            "reflected_input_canary": "xss",
            "sql_syntax_error_canary": "sql_injection",
            "template_expression_canary": "template_injection",
            "open_redirect_canary": "open_redirect",
            "graphql_read_only": "graphql",
            "graphql_typename_read_only": "graphql",
            "owned_synthetic_authorization": "authorization",
            "owned_callback_ssrf": "ssrf",
            "isolated_browser_xss_canary": "xss",
        }
        recorded, removed = 0, 0

        def _store(target: str, scope_ref: str, kind: str, proof_row: dict) -> bool:
            package = proof_row.get("evidence_package")
            if (not isinstance(package, dict)
                    or str(proof_row.get("proof_status") or "").upper() != "EVIDENCE_CAPTURED"
                    or proof_row.get("fixture_only") is True
                    or package.get("fixture_only") is True
                    or str(proof_row.get("proof_origin") or "").upper() == "APPROVED_FIXTURE_ONLY"
                    or str(package.get("proof_origin") or "").upper() == "APPROVED_FIXTURE_ONLY"):
                return False
            parsed = _safe_urlsplit(target)
            if parsed is None:
                return False
            artifact = str(package.get("evidence_artifact_sha256") or package.get("evidence_artifact") or "")
            if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
                    or parsed.port not in (None, 443) or not scope_ref or not kind or not artifact):
                return False
            safe_target = parsed._replace(query="", fragment="").geturl()[:1000]
            artifact_value = artifact.removeprefix("sha256:")
            artifact_digest = (
                artifact_value.lower()
                if len(artifact_value) == 64
                and all(char in "0123456789abcdef" for char in artifact_value.lower())
                else hashlib.sha256(artifact.encode("utf-8")).hexdigest()
            )
            key = hashlib.sha256(
                "\n".join((program.lower(), scope_ref, safe_target, kind)).encode("utf-8")
            ).hexdigest()
            root[key] = {
                "program": program, "target_url": safe_target,
                "scope_reference": scope_ref, "class": kind,
                "proof_status": "EVIDENCE_CAPTURED",
                "proof_origin": str(proof_row.get("proof_origin") or "LIVE_VALIDATOR")[:80],
                "fixture_only": False,
                "evidence_package": {
                    "target": safe_target, "validator": kind,
                    "scope_reference": scope_ref,
                    "evidence_artifact_sha256": artifact_digest,
                },
                "updated_at": _now(),
            }
            return True

        for result in results or []:
            if not isinstance(result, dict):
                continue
            # Chain executor wrapper rows identify a component that was actually
            # revalidated in this pass. Remove stale proof metadata when that
            # component no longer produces independent evidence.
            is_component_row = (
                isinstance(result.get("results"), list)
                and bool(result.get("endpoint"))
                and bool(result.get("scope_reference"))
                and bool(result.get("class"))
            )
            if is_component_row:
                target = str(result.get("endpoint") or "")
                scope_ref = str(result.get("scope_reference") or "").strip()
                raw_kind = str(result.get("class") or "").strip().lower()[:80]
                kind = aliases.get(raw_kind, raw_kind)
                parsed = _safe_urlsplit(target)
                safe_target = (
                    parsed._replace(query="", fragment="").geturl()[:1000]
                    if parsed is not None and parsed.scheme == "https" else ""
                )
                key = hashlib.sha256(
                    "\n".join((program.lower(), scope_ref, safe_target, kind)).encode("utf-8")
                ).hexdigest()
                stored = False
                for proof_row in result.get("results", []):
                    if not isinstance(proof_row, dict):
                        continue
                    package = proof_row.get("evidence_package")
                    package_kind = (
                        aliases.get(str(package.get("validator") or "").strip().lower(),
                                    str(package.get("validator") or "").strip().lower())
                        if isinstance(package, dict) else ""
                    )
                    if package_kind and package_kind != kind:
                        continue
                    proof_target = str(
                        proof_row.get("target_url")
                        or (package.get("target") if isinstance(package, dict) else "")
                        or target
                    )
                    if _store(proof_target, scope_ref, kind, proof_row):
                        stored = True
                        recorded += 1
                        break
                if not stored and key in root:
                    root.pop(key, None)
                    removed += 1
                continue

            # Also accept a direct validator row for callers outside the chain executor.
            if str(result.get("proof_status") or "").upper() != "EVIDENCE_CAPTURED":
                continue
            package = result.get("evidence_package")
            if not isinstance(package, dict):
                continue
            target = str(result.get("target_url") or package.get("target") or result.get("url") or "")
            scope_ref = str(package.get("scope_reference") or result.get("scope_reference") or "").strip()
            raw_kind = str(package.get("validator") or result.get("class") or "").strip().lower()[:80]
            kind = aliases.get(raw_kind, raw_kind)
            if _store(target, scope_ref, kind, result):
                recorded += 1

        if len(root) > MAX_COMPONENT_PROOFS_PER_PROGRAM:
            for old_key in list(root)[:-MAX_COMPONENT_PROOFS_PER_PROGRAM]:
                root.pop(old_key, None)
        if recorded or removed:
            self.save()
        return {"recorded": recorded, "removed_stale": removed,
                "component_proofs": len(root)}

    def component_proofs_for(self, handle: str) -> list[dict]:
        """Return sanitized proof metadata for cross-page chain-edge correlation."""
        root = self.state.setdefault("component_proofs", {}).get(str(handle or ""), {})
        if not isinstance(root, dict):
            return []
        return sorted(
            (dict(row) for row in root.values() if isinstance(row, dict)
             and row.get("proof_status") == "EVIDENCE_CAPTURED"
             and row.get("fixture_only") is False),
            key=lambda row: (
                str(row.get("target_url") or ""),
                str(row.get("class") or ""),
                str(row.get("scope_reference") or ""),
            ),
        )

    def record_contextual_dependencies(self, handle: str, nodes: list[dict]) -> dict:
        """Persist passive-only dependency metadata; never promote it to an active asset."""
        program = str(handle or "").strip()[:120]
        if not program:
            raise MemoryError("Program handle is required for contextual dependencies.")
        root = self.state.setdefault("contextual_dependencies", {}).setdefault(program, {})
        recorded = 0
        for node in nodes or []:
            if (not isinstance(node, dict) or node.get("context_only") is not True
                    or node.get("interaction_allowed") is not False):
                continue
            host = str(node.get("host") or "").strip().lower().rstrip(".")
            scope_ref = str(node.get("source_scope_reference") or "").strip()[:160]
            status = str(node.get("scope_status") or "")
            if not host or not scope_ref or status not in {"OUT_OF_SCOPE", "IN_SCOPE_OTHER_ASSET"}:
                continue
            parsed = _safe_urlsplit("https://" + (f"[{host}]" if ":" in host and not host.startswith("[") else host))
            if (parsed is None or not parsed.hostname or parsed.username or parsed.password
                    or parsed.port is not None or parsed.path or parsed.query or parsed.fragment):
                continue
            source = str(node.get("source") or "reference")[:40]
            key = hashlib.sha256(
                "\n".join((program.lower(), scope_ref, parsed.hostname.lower(), source)).encode("utf-8")
            ).hexdigest()
            root[key] = {
                "program": program, "host": parsed.hostname.lower(),
                "source_scope_reference": scope_ref, "source": source,
                "scope_status": status, "context_only": True,
                "interaction_allowed": False,
                "relationship": "PASSIVE_REFERENCE_ONLY",
                "last_seen": _now(),
            }
            recorded += 1
        if len(root) > MAX_CONTEXTUAL_DEPS_PER_PROGRAM:
            for old_key in list(root)[:-MAX_CONTEXTUAL_DEPS_PER_PROGRAM]:
                root.pop(old_key, None)
        if recorded:
            self.save()
        return {"recorded": recorded, "contextual_dependencies": len(root)}

    def contextual_dependencies_for(self, handle: str) -> list[dict]:
        """Return passive-only dependency context for chain reasoning."""
        root = self.state.setdefault("contextual_dependencies", {}).get(str(handle or ""), {})
        if not isinstance(root, dict):
            return []
        return sorted(
            (dict(row) for row in root.values() if isinstance(row, dict)
             and row.get("context_only") is True
             and row.get("interaction_allowed") is False),
            key=lambda row: (
                str(row.get("source_scope_reference") or ""),
                str(row.get("host") or ""),
                str(row.get("source") or ""),
            ),
        )

    def account_setup_request_due(self, program: str, *, cooldown_hours: int = 24) -> bool:
        """Rate-limit account setup alerts; the ledger stores metadata only."""
        row = self.state.setdefault("account_requests", {}).get(str(program or ""), {})
        if not isinstance(row, dict):
            return True
        try:
            last = float(row.get("last_notified_epoch", 0))
        except (TypeError, ValueError):
            return True
        return (datetime.now(UTC).timestamp() - last) >= max(1, cooldown_hours) * 3600

    def complete_account_setup_request(self, program: str) -> None:
        """Clear a pending manual request after program-scoped credentials are ready."""
        handle = str(program or "").strip()
        requests = self.state.setdefault("account_requests", {})
        if handle in requests:
            requests.pop(handle, None)
            self.save()

    def record_account_setup_request(self, request: dict) -> None:
        """Persist non-secret request metadata; credential values are never accepted."""
        handle = str(request.get("program") or "").strip()
        if not handle:
            raise MemoryError("Account setup request requires a program handle.")
        names = request.get("secret_names") if isinstance(request.get("secret_names"), dict) else {}
        safe = {
            "program": handle[:120],
            "origins": [str(x).lower()[:180] for x in request.get("origins", [])[:10]],
            "classes": [str(x).lower()[:80] for x in request.get("classes", [])[:20]],
            "secret_names": [str(x)[:100] for x in names.values()],
            "signup_permission": str(request.get("signup_permission") or "ACCOUNT_CREATION_PERMISSION_UNCLEAR")[:80],
            "last_notified_epoch": datetime.now(UTC).timestamp(),
            "updated_at": _now(),
        }
        self.state.setdefault("account_requests", {})[handle] = safe
        self.save()

    def registration_discovery_cache(self, program: str) -> dict:
        """Return previously discovered registration configuration (metadata only)."""
        row = self.state.get("registration_discovery", {}).get(str(program or ""), {})
        return dict(row) if isinstance(row, dict) else {}

    def record_registration_candidates(self, program: str, rows: list[dict]) -> dict:
        """Persist sanitized browser-observed signup-form candidates (metadata only).

        Only https action URLs and form field NAMES are stored — no form values,
        no submissions. These seed signup-endpoint discovery so observed form
        structure survives cycles where browser recon is resource-deferred.
        """
        handle = str(program or "").strip()[:120]
        if not handle:
            raise MemoryError("Program handle is required for registration candidates.")
        root = self.state.setdefault("registration_candidates", {}).setdefault(handle, {})
        if not isinstance(root, dict):
            root = {}
            self.state["registration_candidates"][handle] = root
        recorded = 0
        updated = False
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            parsed = _safe_urlsplit(str(row.get("endpoint") or ""))
            if parsed is None:
                continue
            endpoint = parsed._replace(query="", fragment="").geturl()[:500]
            if (parsed.scheme != "https" or not parsed.hostname or parsed.username
                    or parsed.password or not endpoint):
                continue
            fields = sorted({str(f).strip()[:80] for f in (row.get("fields") or [])
                             if str(f).strip()})[:10]
            key = hashlib.sha256(
                (parsed.netloc.lower() + parsed.path).encode("utf-8")).hexdigest()[:32]
            existing = root.get(key)
            if isinstance(existing, dict):
                merged_fields = sorted(
                    set(existing.get("fields") or []) | set(fields))[:10]
                if merged_fields != existing.get("fields"):
                    existing["fields"] = merged_fields
                existing["last_seen"] = _now()
                updated = True
            elif len(root) >= 12:
                continue
            else:
                root[key] = {"endpoint": endpoint, "fields": fields,
                             "source": str(row.get("source") or "browser_form")[:40],
                             "first_seen": _now(), "last_seen": _now()}
                recorded += 1
        if recorded or updated:
            self.save()
        return {"recorded": recorded, "candidates": len(root)}

    def registration_candidates(self, program: str) -> list[dict]:
        """Return persisted browser-observed registration candidates for discovery seeding.

        Sorted most-recently-seen first so fresh browser observations win
        the limited seed-verification budget over stale forms.
        """
        root = self.state.get("registration_candidates", {}).get(str(program or ""), {})
        if not isinstance(root, dict):
            return []
        rows = [dict(row) for row in root.values() if isinstance(row, dict)]
        rows.sort(key=lambda row: str(row.get("last_seen") or ""), reverse=True)
        return rows

    def record_registration_discovery(self, program: str, data: dict) -> None:
        """Persist non-secret discovery metadata (endpoint, field hints, evidence).

        Discovery never handles credentials; only endpoint/configuration
        metadata is stored. Re-discovery overwrites the previous record.
        """
        handle = str(program or "").strip()
        if not handle:
            raise MemoryError("Registration discovery requires a program handle.")
        store = self.state.setdefault("registration_discovery", {})
        store[handle[:120]] = {
            "status": str(data.get("status") or "")[:60],
            "endpoint": str(data.get("endpoint") or "")[:300],
            "alternatives": [str(x)[:300] for x in (data.get("alternatives") or [])[:4]],
            "source": str(data.get("source") or "")[:60],
            "fields": [str(x)[:60] for x in (data.get("fields") or [])[:20]],
            "login_candidates": [str(x)[:300] for x in (data.get("login_candidates") or [])[:4]],
            "evidence": [str(x)[:300] for x in (data.get("evidence") or [])[:12]],
            "verification_enforcement": str(data.get("verification_enforcement") or "")[:60],
            "updated_at": _now(),
        }
        self.save()

    def rank_programs(self, programs: list[dict]) -> list[dict]:
        """Fair scheduling independent of bounty size; resume oldest/new programs first."""
        from .adaptive_research import rank_due_programs
        return rank_due_programs(programs, self.state)

    def program_queue_cursor(self) -> str:
        """Return the last attempted program so skipped entries cannot starve the queue."""
        return str(self.state.get("program_queue_cursor") or "")

    def set_program_queue_cursor(self, handle: str) -> None:
        handle = str(handle or "").strip()[:120]
        if not handle:
            raise MemoryError("Program queue cursor handle is required.")
        self.state["program_queue_cursor"] = handle
        self.save()

    def mark_program_attempted(self, handle: str) -> None:
        """Persist every attempt, including policy skips, for fair cross-cycle ranking."""
        handle = str(handle or "").strip()[:120]
        if not handle:
            raise MemoryError("Program attempt handle is required.")
        row = self.state["programs"].setdefault(handle, {})
        row["last_attempted"] = _now()
        self.save()


    def program_completion(self, handle: str) -> dict:
        """Return a copy of the durable terminal-coverage record for one program."""
        row = self.state.setdefault("completed_programs", {}).get(str(handle or ""), {})
        return dict(row) if isinstance(row, dict) else {}

    def completed_program_records(self) -> dict:
        """Return copies of every terminal program record."""
        return {
            str(handle): dict(row)
            for handle, row in self.state.setdefault("completed_programs", {}).items()
            if isinstance(row, dict)
        }

    def mark_program_completed(self, handle: str, details: dict) -> dict:
        """Persist a terminal full-coverage record; never infer completion from a partial cycle."""
        key = str(handle or "").strip()[:120]
        if not key:
            raise MemoryError("Completed program handle is required.")
        safe = {}
        for name, value in (details or {}).items():
            field = str(name)[:80]
            if field in {
                "policy_digest", "scope_digest", "disposition", "coverage_status",
                "completed_at", "scope_checked_epoch", "notification_key",
                "program_name", "program_url", "eligible_targets", "validated_reports",
                "no_findings",
            } and isinstance(value, (str, int, float, bool)):
                safe[field] = value if not isinstance(value, str) else value[:300]
        if not safe.get("policy_digest") or not safe.get("scope_digest"):
            raise MemoryError("A completed program requires current policy and scope fingerprints.")
        safe.setdefault("completed_at", _now())
        safe.setdefault("scope_checked_epoch", datetime.now(UTC).timestamp())
        self.state.setdefault("completed_programs", {})[key] = safe
        self.save()
        return dict(safe)

    def update_program_completion(self, handle: str, details: dict) -> dict:
        """Update bounded completion metadata, such as a queued notification key."""
        key = str(handle or "").strip()[:120]
        row = self.state.setdefault("completed_programs", {}).get(key)
        if not key or not isinstance(row, dict):
            raise MemoryError("Completed program record does not exist.")
        for name, value in (details or {}).items():
            field = str(name)[:80]
            if field in {"scope_checked_epoch", "notification_key"} and isinstance(value, (str, int, float)):
                row[field] = value if not isinstance(value, str) else value[:300]
        self.save()
        return dict(row)

    def clear_program_completion(self, handle: str) -> None:
        """Reopen research when the public policy or structured scope has changed."""
        key = str(handle or "").strip()[:120]
        if key and self.state.setdefault("completed_programs", {}).pop(key, None) is not None:
            self.save()

    def record_finding(self, finding: dict) -> dict:
        key = fingerprint_finding(finding)
        existing = self.state["findings"].get(key)
        now = _now()
        if existing:
            existing["last_seen"] = now
            existing["seen_count"] = int(existing.get("seen_count", 1)) + 1
            # A repeat fingerprint is a duplicate candidate, not automatic rejection:
            # preserve changed impact/evidence and require researcher comparison.
            result = {"disposition": "POSSIBLE_DUPLICATE_REVIEW", "fingerprint": key,
                      "seen_count": existing["seen_count"], "previous": existing}
        else:
            record = {
                "fingerprint": key, "program": str(finding.get("program") or "")[:120],
                "target_key": _target_key(str(finding.get("target") or "")),
                "root_cause": str(finding.get("root_cause") or finding.get("vulnerability_type") or "")[:160],
                "impact_type": str(finding.get("impact_type") or "unknown")[:80],
                "first_seen": now, "last_seen": now, "seen_count": 1,
                "status": str(finding.get("status") or "LEAD")[:80],
            }
            self.state["findings"][key] = record
            if len(self.state["findings"]) > MAX_FINDINGS_TOTAL:
                for old_key in list(self.state["findings"])[:-MAX_FINDINGS_TOTAL]:
                    self.state["findings"].pop(old_key, None)
            result = {"disposition": "NEW_FINGERPRINT", "fingerprint": key, "seen_count": 1}
        return result


    def record_ai_hypotheses(self, program: str, recommendations: list[dict] | None) -> int:
        """Retain every AI hypothesis as unproven metadata for later scope rechecks and chaining."""
        handle = str(program or "").strip()
        if not handle:
            return 0
        ledger = self.state.setdefault("ai_hypotheses", {})
        stored = 0
        now = _now()
        for item in recommendations or []:
            if not isinstance(item, dict):
                continue
            endpoint = str(item.get("endpoint") or "").strip()
            scope_ref = str(item.get("scope_reference") or "").strip()
            kind = str(item.get("class") or "").strip().lower()
            parsed = _safe_urlsplit(endpoint)
            if (parsed is None or parsed.scheme != "https" or not parsed.hostname
                    or parsed.username or parsed.password or parsed.port not in (None, 443)
                    or not scope_ref or not kind):
                continue
            safe_endpoint = parsed._replace(query="", fragment="").geturl()[:1000]
            material = "\n".join((handle.lower(), scope_ref, safe_endpoint, kind))
            fingerprint = hashlib.sha256(material.encode("utf-8")).hexdigest()
            previous = ledger.get(fingerprint, {})
            severity = str(item.get("severity") or "unrated").lower()
            if severity not in {"low", "medium", "high", "critical", "unrated"}:
                severity = "unrated"
            priority = str(item.get("priority") or "P2").upper()
            if priority not in {"P1", "P2", "IGNORE"}:
                priority = "P2"
            raw_parameters = item.get("query_parameter_names", [])
            raw_evidence = item.get("evidence_needed", [])
            row = {
                "fingerprint": fingerprint,
                "program": handle[:120],
                "endpoint": safe_endpoint,
                "scope_reference": scope_ref[:160],
                "class": kind[:80],
                "severity": severity,
                "priority": priority,
                "confidence": str(item.get("confidence") or "low")[:20],
                "parameter": str(item.get("parameter") or "")[:80],
                "query_parameter_names": [
                    str(value)[:80] for value in raw_parameters
                    if str(value).strip()
                ][:20] if isinstance(raw_parameters, list) else [],
                "rationale": str(item.get("rationale") or "")[:700],
                "root_cause_hypothesis": str(item.get("root_cause_hypothesis") or "")[:1200],
                "impact_hypothesis": str(item.get("impact_hypothesis") or "")[:1200],
                "evidence_needed": [
                    str(value)[:500] for value in raw_evidence
                    if str(value).strip()
                ][:12] if isinstance(raw_evidence, list) else [],
                "first_seen": str(previous.get("first_seen") or now),
                "last_seen": now,
                "seen_count": int(previous.get("seen_count", 0) or 0) + 1,
                "proof_status": "NOT_PROVEN",
                "source": "AI_HYPOTHESIS_ONLY",
            }
            ledger[fingerprint] = row
            try:
                self._state_store.put_item(
                    "ai_hypotheses", handle, fingerprint, row,
                    max_per_program=MAX_AI_HYPOTHESES_PER_PROGRAM,
                )
            except Exception:  # noqa: BLE001
                pass
            stored += 1
        # Enforce bounded in-JSON cache per program.
        prog_keys = [k for k, v in ledger.items() if isinstance(v, dict) and str(v.get("program") or "") == handle]
        if len(prog_keys) > MAX_AI_HYPOTHESES_PER_PROGRAM:
            for old_key in prog_keys[:-MAX_AI_HYPOTHESES_PER_PROGRAM]:
                ledger.pop(old_key, None)
        if stored:
            self.save()
        return stored

    def ai_hypotheses_for(self, program: str) -> list[dict]:
        handle = str(program or "").strip()
        rows = [
            dict(row) for row in self.state.setdefault("ai_hypotheses", {}).values()
            if isinstance(row, dict) and str(row.get("program") or "") == handle
        ]
        rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unrated": 0}
        rows.sort(key=lambda row: (
            -rank.get(str(row.get("severity") or "unrated"), 0),
            -int(row.get("seen_count", 1) or 1),
            str(row.get("endpoint") or ""),
            str(row.get("class") or ""),
        ))
        return rows

    def ai_hypothesis_tasks(self, program: str) -> list[dict]:
        """Return unproven hypotheses in chain-planner input form; scope is rechecked before use."""
        rows = []
        for item in self.ai_hypotheses_for(program):
            rows.append({
                "id": "ai-hypothesis:" + str(item.get("fingerprint") or "")[:20],
                "program": str(item.get("program") or ""),
                "endpoint": str(item.get("endpoint") or ""),
                "scope_reference": str(item.get("scope_reference") or ""),
                "class": str(item.get("class") or ""),
                "severity": str(item.get("severity") or "unrated"),
                "parameter": str(item.get("parameter") or ""),
                "query_parameter_names": list(item.get("query_parameter_names") or []),
                "priority": str(item.get("priority") or "P2"),
                "confidence": str(item.get("confidence") or "low"),
                "source": "AI_HYPOTHESIS_ONLY",
                "proof_status": "NOT_PROVEN",
            })
        return rows

    def record_lead(self, lead: dict) -> dict:
        """Retain a credible, unproven signal for cross-run investigation and chaining.

        Only metadata is persisted: no response bodies, credentials, secrets, or PoCs.
        A lead is never promoted to a reportable finding by this ledger.
        """
        program = str(lead.get("program") or "").strip()
        target = str(lead.get("target") or "").strip()
        kind = str(lead.get("class") or lead.get("check") or "unknown").strip().lower()
        if not program or not target or not kind:
            raise MemoryError("Lead program, target, and class are required.")
        target_key = _target_key(target)
        material = "\n".join((program.lower(), target_key, kind,
                                 str(lead.get("parameter") or "").lower()))
        key = hashlib.sha256(material.encode("utf-8")).hexdigest()
        now = _now()
        row = self.state["leads"].get(key)
        parsed_target = _safe_urlsplit(target)
        safe_target = ""
        if (parsed_target is not None and parsed_target.scheme == "https"
                and parsed_target.hostname and not parsed_target.username
                and not parsed_target.password and parsed_target.port in (None, 443)):
            safe_target = parsed_target._replace(query="", fragment="").geturl()[:1000]
        if row:
            row["last_seen"] = now
            row["seen_count"] = int(row.get("seen_count", 1)) + 1
            if safe_target:
                row["target_url"] = safe_target
            row["scope_reference"] = str(lead.get("scope_reference") or row.get("scope_reference") or "")[:160]
            row["parameter"] = str(lead.get("parameter") or row.get("parameter") or "")[:80]
            row["latest_status"] = str(lead.get("status") or "OBSERVED")[:80]
            row["proof_status"] = str(lead.get("proof_status") or "NOT_PROVEN")[:40]
            disposition = "LEAD_UPDATED"
        else:
            row = {
                "fingerprint": key, "program": program[:120], "target_key": target_key,
                "target_url": safe_target,
                "scope_reference": str(lead.get("scope_reference") or "")[:160],
                "class": kind[:80], "check": str(lead.get("check") or kind)[:80],
                "parameter": str(lead.get("parameter") or "")[:80],
                "latest_status": str(lead.get("status") or "OBSERVED")[:80],
                "proof_status": str(lead.get("proof_status") or "NOT_PROVEN")[:40],
                "signal_summary": str(lead.get("signal_summary") or "")[:500],
                "first_seen": now, "last_seen": now, "seen_count": 1,
                "investigation_status": "RETAINED_FOR_FOLLOW_UP",
            }
            self.state["leads"][key] = row
            if len(self.state["leads"]) > MAX_LEADS_TOTAL:
                for old_key in list(self.state["leads"])[:-MAX_LEADS_TOTAL]:
                    self.state["leads"].pop(old_key, None)
            disposition = "LEAD_RETAINED"
        try:
            self._state_store.put_item(
                "leads", program, key, row, max_per_program=MAX_LEADS_TOTAL,
            )
        except Exception:  # noqa: BLE001
            pass
        self.save()
        return {"disposition": disposition, "fingerprint": key,
                "seen_count": row["seen_count"]}

    def open_leads(self, program: str | None = None) -> list[dict]:
        """Return retained leads for correlation; never treats them as confirmed bugs."""
        rows = list(self.state["leads"].values())
        if program:
            rows = [row for row in rows if row.get("program") == program]
        return [dict(row) for row in rows
                if row.get("investigation_status") != "CLOSED_FALSE_POSITIVE"]

    def record_run(self, status: str, details: dict | None = None):
        compact_details: dict = {}
        for key, value in (details or {}).items():
            if key == "chain_validation_plans" and isinstance(value, list) and len(value) > 5:
                compact_details["chain_validation_plans_count"] = len(value)
                compact_details["chain_validation_plans"] = value[:5]
                continue
            compact_details[key] = value
        row = {"at": _now(), "status": str(status)[:80], "details": compact_details}
        self.state["runs"].append(row)
        self.state["runs"] = self.state["runs"][-MAX_RUNS:]
        try:
            self._state_store.append_run(str(compact_details.get("selected_program") or ""), row)
        except Exception:  # noqa: BLE001
            pass
        self.save()
