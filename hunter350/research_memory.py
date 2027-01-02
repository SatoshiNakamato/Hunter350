"""Persistent, privacy-minimal research memory for cross-run deduplication.

State is local to the runner unless the workflow restores/saves its cache.
Do not store credentials, response bodies, personal data, or private PoCs here.
"""
from __future__ import annotations

import builtins
import contextlib
import functools
import gc
import hashlib
import json
import os
import re
import shutil
import tempfile
import threading
import time
import types
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback: journal lock disabled
    fcntl = None  # type: ignore[assignment]

from .safe_http import redact_failure_secrets

DEFAULT_PATH = ".hunter350-state/research.json"
MAX_CHECKPOINT_EVENTS = 1000
MAX_RESEARCH_STATE_BYTES = 8 * 1024 * 1024
MAX_RECOVERABLE_RESEARCH_STATE_BYTES = 256 * 1024 * 1024
def _state_locked(fn):
    """Serialize state mutation + save so concurrent recorders cannot lose
    updates or interleave whole-state snapshots (RLock: record -> save)."""
    @functools.wraps(fn)
    def wrapper(self, *args, **kwargs):
        with self._state_lock:
            return fn(self, *args, **kwargs)
    return wrapper


MAX_NESTED_COLLECTION_ITEMS = 500
STATE_COLLECTION_LIMITS = {
    "programs": 100, "findings": 2000, "leads": 2000, "checkpoints": 1000,
    "checkpoint_events": MAX_CHECKPOINT_EVENTS, "scope_cursors": 1000,
    "work_rate_limits": 2000, "work_cursors": 1000, "surface_cursors": 1000,
    "wildcard_cursors": 1000, "wildcard_inventory": 2000, "ai_hypotheses": 1000,
    "class_research_stats": 1000, "application_context": 500,
    "account_requests": 200, "completed_programs": 500, "runs": 50,
    "chain_candidates": 1000, "component_proofs": 1000,
    "chain_findings": 1000, "chain_edges": 500, "chain_deliveries": 200,
    "contextual_dependencies": 1000, "contextual_research_stats": 1000,
    "coverage_endpoint_fingerprints": 5000, "self_evolution": 5000,
    "knowledge_sync_pending": 1000, "registration_candidates": 200,
    "ai_pending": 500, "stage_deferrals": 500,
    "browser_seeds": 500,
}
MAX_RUNS = 50
_FAILURE_DIAGNOSTIC_STRING_KEYS = {
    "stage", "error_class", "exception_type", "cause_type", "os_error",
    "os_error_detail", "tls_reason", "detail", "error_at",
}
_FAILURE_DIAGNOSTIC_INT_KEYS = {"errno", "http_status", "returncode"}
_FAILURE_URL_RE = re.compile(r"https?://[^\s\"'<>]+")
MAX_FAILURE_JOURNAL_LINES = 512
FAILURE_JOURNAL_TAIL_BYTES = 1024 * 1024


def _persisted_nonnegative_int(value) -> int:
    """Lenient counter read for persisted rows: malformed values count as 0.

    Persisted subfields are not type-checked at load, so a corrupted or
    legacy row must degrade to a fresh counter rather than raising out of
    failure-recording paths. Well-formed values (including digit strings)
    keep their previous meaning.
    """
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError, OverflowError):
        return 0


def _sanitize_failure_diagnostic(value: object) -> dict:
    """Keep only bounded, whitelisted failure fields; strip URLs and secrets."""
    if not isinstance(value, dict):
        return {}
    sanitized: dict = {}
    for key in sorted(_FAILURE_DIAGNOSTIC_STRING_KEYS):
        raw = value.get(key)
        if not isinstance(raw, str):
            continue
        text = _FAILURE_URL_RE.sub("<url>", raw)
        # Last gate before state/journal persistence: exact configured
        # credentials (any format) and credential shapes never survive,
        # even if an upstream sanitizer missed one of the layers.
        text = redact_failure_secrets(text)
        text = " ".join(text.replace("\r", " ").replace("\n", " ").split())
        if not text:
            continue
        sanitized[key] = text[:200] if key == "detail" else text[:80]
    for key in sorted(_FAILURE_DIAGNOSTIC_INT_KEYS):
        raw = value.get(key)
        if isinstance(raw, int) and not isinstance(raw, bool):
            sanitized[key] = raw
    return sanitized
_REMOTE_SYNC_LAST_MONOTONIC = 0.0
_REMOTE_SYNC_LAST_DIGEST = ""
_KNOWLEDGE_SYNC_LAST_MONOTONIC = 0.0
_RUN_DETAIL_DROP_KEYS = {
    "chain_validation_plans", "approved_fixture_validation", "tasks", "task_hypotheses",
    "hypotheses", "ai_hypotheses", "recommendations", "chain_candidates",
    "component_proofs", "findings", "leads", "endpoints", "evidence",
    "evidence_artifact", "response_body", "raw_response", "payload",
    "request_body", "body", "steps", "validation_steps",
}


_CHAIN_SEVERITY_RANK = {
    "informational": 0, "unrated": 0, "low": 1, "medium": 2, "high": 3, "critical": 4,
}


def _chain_eviction_priority(row) -> tuple:
    """Lower tuple = evict first. Severity dominates, then revalidation count,
    then recency — a repeatedly confirmed critical finding must never be
    silently dropped in favour of newer low-value rows."""
    if not isinstance(row, dict):
        return (0, 0, "")
    severity = str(row.get("severity") or row.get("combined_severity") or "unrated").lower()
    try:
        seen_count = int(row.get("seen_count") or 0)
    except (TypeError, ValueError):
        seen_count = 0
    return (
        _CHAIN_SEVERITY_RANK.get(severity, 0),
        seen_count,
        str(row.get("last_seen") or row.get("first_seen") or ""),
    )


def _trim_chain_collection(state: dict, key: str, per_program_limit: int) -> None:
    """Priority-aware bound for validated chain data (never silent FIFO drops)."""
    collection = state.get(key)
    if not isinstance(collection, dict):
        return
    for rows in collection.values():
        if not isinstance(rows, dict) or len(rows) <= per_program_limit:
            continue
        ranked = sorted(rows.items(), key=lambda item: _chain_eviction_priority(item[1]))
        for evict_key, _row in ranked[: len(rows) - per_program_limit]:
            rows.pop(evict_key, None)


def _compact_state_collections(state: dict) -> None:
    """Bound persisted collections in place, retaining newest insertion-ordered entries."""
    _trim_chain_collection(state, "chain_findings", 500)
    _trim_chain_collection(state, "chain_edges", 500)
    def trim(value, limit: int, depth: int = 0) -> None:
        if depth > 6:
            return
        if isinstance(value, dict):
            while len(value) > max(1, limit):
                value.pop(next(iter(value)))
            for key, child in value.items():
                trim(child, STATE_COLLECTION_LIMITS.get(str(key), MAX_NESTED_COLLECTION_ITEMS), depth + 1)
        elif isinstance(value, list):
            if len(value) > max(1, limit):
                del value[:-max(1, limit)]
            for child in value:
                trim(child, MAX_NESTED_COLLECTION_ITEMS, depth + 1)

    for key, value in state.items():
        trim(value, STATE_COLLECTION_LIMITS.get(str(key), MAX_NESTED_COLLECTION_ITEMS))
    for row in state.get("runs", []):
        if isinstance(row, dict):
            details = _compact_run_value(row.get("details") or {})
            row["details"] = details if isinstance(details, dict) else {}


def _compact_run_value(value, *, key: str = "", depth: int = 0):
    """Keep run history diagnostic-only; bulky evidence remains in its dedicated ledger."""
    if key.lower() in _RUN_DETAIL_DROP_KEYS or depth > 5:
        return None
    if isinstance(value, dict):
        result = {}
        for index, (child_key, child_value) in enumerate(value.items()):
            if index >= 40:
                break
            compact = _compact_run_value(child_value, key=str(child_key), depth=depth + 1)
            if compact is not None:
                result[str(child_key)[:80]] = compact
        return result
    if isinstance(value, (list, tuple)):
        items = []
        for item in value[:12]:
            compact = _compact_run_value(item, depth=depth + 1)
            if compact is not None:
                items.append(compact)
        return items
    if isinstance(value, str):
        return value[:240]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:240]


def _read_bounded_state(path: Path):
    """Stream and compact a snapshot without materializing its full JSON document.

    The 8 MiB limit remains the maximum *written* snapshot size. Recovery accepts
    larger legacy snapshots up to a separate disk-input ceiling, retaining only
    the newest configured entries while parsing each collection.
    """
    size = path.stat().st_size
    if size > MAX_RECOVERABLE_RESEARCH_STATE_BYTES:
        raise MemoryError(
            f"recovery_input_exceeds_limit; observed={size} bytes; "
            f"limit={MAX_RECOVERABLE_RESEARCH_STATE_BYTES} bytes"
        )

    try:
        import ijson
    except ImportError as exc:
        raise MemoryError("Streaming research-state recovery dependency is unavailable.") from exc

    stack = []
    root = None

    def attach(value):
        nonlocal root
        if not stack:
            root = value
            return
        container, pending_key, limit = stack[-1]
        if isinstance(container, dict):
            if pending_key is None:
                raise MemoryError("Research snapshot contains an unexpected object value.")
            container[pending_key] = value
            stack[-1][1] = None
            if len(container) > limit:
                container.pop(next(iter(container)))
        else:
            container.append(value)
            if len(container) > limit:
                del container[:len(container) - limit]

    def child_limit():
        if not stack:
            return 256
        parent, pending_key, _ = stack[-1]
        if isinstance(parent, dict):
            return STATE_COLLECTION_LIMITS.get(
                str(pending_key), MAX_NESTED_COLLECTION_ITEMS
            )
        return MAX_NESTED_COLLECTION_ITEMS

    try:
        with path.open("rb") as stream:
            for _, event, value in ijson.parse(stream, use_float=True):
                if event == "start_map":
                    value = {}
                    limit = child_limit()
                    attach(value)
                    stack.append([value, None, limit])
                elif event == "start_array":
                    value = []
                    limit = child_limit()
                    attach(value)
                    stack.append([value, None, limit])
                elif event == "map_key":
                    if not stack or not isinstance(stack[-1][0], dict):
                        raise MemoryError("Research snapshot object structure is invalid.")
                    stack[-1][1] = value
                elif event in {"string", "number", "boolean", "null"}:
                    attach(value)
                elif event in {"end_map", "end_array"}:
                    if not stack:
                        raise MemoryError("Research snapshot nesting is invalid.")
                    stack.pop()
    except MemoryError:
        raise
    except Exception as exc:
        raise json.JSONDecodeError(
            f"Unable to stream research snapshot: {type(exc).__name__}", "", 0
        ) from exc

    if stack or not isinstance(root, dict):
        raise MemoryError("Research snapshot root must be a complete JSON object.")
    for row in root.get("runs", []):
        if isinstance(row, dict):
            details = _compact_run_value(row.get("details") or {})
            row["details"] = details if isinstance(details, dict) else {}
    return root

def _state_file_diagnostic(path: Path, exc: Exception) -> str:
    """Describe a failed snapshot without exposing any persisted contents."""
    try:
        size = path.stat().st_size
    except OSError as stat_error:
        size = f"unavailable:{type(stat_error).__name__}"
    reason = "size_limit" if "size_exceeds_limit" in str(exc) else type(exc).__name__
    detail = str(exc).replace("\n", " ")[:120]
    return f"{path.name}[size={size}; reason={reason}; detail={detail}]"



class MemoryError(RuntimeError):
    pass

def _now():
    return datetime.now(UTC).isoformat()

def _target_key(value: str) -> str:
    parsed = urlsplit(str(value))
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

def _prune_stale_research_temp_files(
    state_path: Path, knowledge_spool: Path, *, older_than_seconds: int = 86400,
) -> int:
    """Remove only old, owned, incomplete atomic-write temp files; keep durable batches."""
    cutoff = time.time() - max(3600, int(older_than_seconds))
    targets = (
        (state_path.parent, (
            "research-", "research-backup-", "research-restore-", "failure-journal-",
        )),
        (knowledge_spool, ("batch-",)),
    )
    removed = 0
    owner = os.geteuid() if hasattr(os, "geteuid") else None
    for directory, prefixes in targets:
        try:
            entries = os.scandir(directory)
        except OSError:
            continue
        with entries:
            for entry in entries:
                if (not entry.name.endswith(".tmp")
                        or not entry.name.startswith(prefixes)
                        or entry.is_symlink()):
                    continue
                try:
                    info = entry.stat(follow_symlinks=False)
                    if (not entry.is_file(follow_symlinks=False)
                            or (owner is not None and info.st_uid != owner)
                            or info.st_mtime > cutoff):
                        continue
                    os.unlink(entry.path)
                    removed += 1
                except OSError:
                    continue
    return removed


def _state_sync_interval_seconds() -> int:
    try:
        interval = int(os.getenv("HUNTER350_STATE_SYNC_INTERVAL_SECONDS", "900"))
    except (TypeError, ValueError):
        interval = 900
    return max(60, min(3600, interval))


class ResearchMemory:
    def __init__(self, path: str | None = None):
        self._state_lock = threading.RLock()
        # Serialize every public read/update path (including compaction and
        # persistence via save) so simultaneous writers can neither lose
        # updates nor interleave whole-state snapshots. Plain instance
        # methods only; statics/classmethods/properties are untouched.
        for _name in dir(type(self)):
            if _name.startswith("_"):
                continue
            _attr = getattr(type(self), _name, None)
            if _attr is not None and type(_attr) is types.FunctionType:
                setattr(self, _name, _state_locked(_attr).__get__(self, type(self)))
        self.path = Path(path or os.getenv("HUNTER350_RESEARCH_STATE", DEFAULT_PATH))
        self._recovered_from_backup = False
        self._knowledge_spool = self.path.with_name(self.path.name + ".knowledge-pending")
        self._failure_journal_path = Path(str(self.path) + ".failure-journal.jsonl")
        self._failure_journal_lock_path = Path(str(self._failure_journal_path) + ".lock")
        self._remote_state_store = None
        # Remove only abandoned atomic-write .tmp files older than one day.
        # Durable .json knowledge batches and primary/backup snapshots are never pruned.
        _prune_stale_research_temp_files(self.path, self._knowledge_spool)
        self._restore_remote_if_local_missing()
        self.state = self._load()
        # Replay durable failure markers journaled by record_failure. The
        # journal survives cycles and restarts even when a full state save
        # was deferred or failed under memory pressure.
        self._replay_failure_journal()
        # A brand-new volume still needs a durable initial snapshot before the
        # required remote backup can be published. save() writes it atomically
        # to Northflank first, then performs the verified remote read-back.
        if not self.path.exists():
            if self._recovered_from_backup:
                # Preserve the known-good recovery source; do not rotate it over
                # the damaged/missing primary until a later normal state save.
                self._sync_remote_snapshot(strict=True)
            else:
                # Establish local durability first, then require the initial
                # encrypted backup before research begins.
                self.save(sync_remote=False)
                self._sync_remote_snapshot(strict=True)
        else:
            # Startup verifies the encrypted backup before research begins.
            # Later transient remote failures cannot interrupt durable local work.
            self._sync_remote_snapshot(strict=True)
        # Move legacy in-memory backlog to an independently durable, bounded-read
        # spool before any further research can append to the state snapshot.
        legacy_pending = self.state.get("knowledge_sync_pending", [])
        if legacy_pending:
            self._queue_knowledge_events(legacy_pending)
            self.state["knowledge_sync_pending"] = []
            self.save()

    @staticmethod
    def _remote_sync_required() -> bool:
        return os.getenv("HUNTER350_STATE_SYNC_REQUIRED", "false").strip().lower() in {
            "1", "true", "yes", "on"
        }

    def _remote_store(self):
        """Build the encrypted private-repository adapter once per worker."""
        if self._remote_state_store is not None:
            return self._remote_state_store
        required = self._remote_sync_required()
        enabled = os.getenv("HUNTER350_STATE_SYNC_ENABLED", "true").strip().lower()
        if enabled in {"0", "false", "no", "off"}:
            if required:
                raise MemoryError(
                    "Encrypted research-memory backup is required but explicitly disabled."
                )
            return None
        names = (
            "HUNTER350_STATE_REPOSITORY",
            "HUNTER350_STATE_GITHUB_TOKEN",
            "HUNTER350_STATE_ENCRYPTION_KEY",
        )
        configured = [bool(os.getenv(name, "").strip()) for name in names]
        if not any(configured):
            if required:
                raise MemoryError(
                    "Required encrypted research-memory backup is missing repository credentials."
                )
            return None
        if not all(configured):
            raise MemoryError(
                "Encrypted research-memory sync is partially configured; refusing an ambiguous state setup."
            )
        from .state_repository import GitHubEncryptedStateStore
        self._remote_state_store = GitHubEncryptedStateStore()
        return self._remote_state_store

    def _restore_remote_if_local_missing(self) -> None:
        """Restore only into an absent local path; never overwrite an existing volume."""
        backup = self.path.with_suffix(self.path.suffix + ".bak")
        if self.path.exists() or backup.exists():
            return
        store = self._remote_store()
        if store is None:
            return
        try:
            from .research_state_sync import decode_remote_snapshot
            loaded = store.load()
            if loaded is None:
                return
            compressed, _ = loaded
            raw = decode_remote_snapshot(store, compressed)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, temporary = tempfile.mkstemp(
                prefix="research-restore-", suffix=".tmp", dir=str(self.path.parent)
            )
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(raw)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.link(temporary, self.path)
                directory_fd = os.open(self.path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
                print(
                    f"Encrypted research-memory restore verified; source=private repository; bytes={len(raw)}; local Northflank state created only because no local snapshot existed.",
                    flush=True,
                )
            except FileExistsError:
                pass
            finally:
                if os.path.exists(temporary):
                    os.unlink(temporary)
        except Exception as exc:  # noqa: BLE001 - remote restore must fail closed
            raise MemoryError(
                "Local research memory is absent and encrypted remote restore failed; "
                f"worker startup stopped ({type(exc).__name__})."
            ) from None

    def _sync_remote_snapshot(self, *, strict: bool = False) -> None:
        """Back up durable local memory at a bounded cadence."""
        global _REMOTE_SYNC_LAST_MONOTONIC, _REMOTE_SYNC_LAST_DIGEST
        import time

        now = time.monotonic()
        interval = _state_sync_interval_seconds()
        try:
            store = self._remote_store()
        except Exception as exc:  # noqa: BLE001 - policy decides whether backup failure is fatal
            if strict and self._remote_sync_required():
                raise MemoryError(
                    "Required encrypted research-memory backup could not initialize; "
                    f"worker startup/save stopped ({type(exc).__name__})."
                ) from None
            _REMOTE_SYNC_LAST_MONOTONIC = now
            print(
                "Encrypted research-memory backup unavailable; local Northflank state remains safe "
                f"({type(exc).__name__}).",
                flush=True,
            )
            return
        if store is None:
            return
        try:
            from .research_state_sync import (
                save_remote_snapshot,
                snapshot_failure_class,
            )
            backup_path = self.path.with_suffix(self.path.suffix + ".bak")
            if self._recovered_from_backup and backup_path.is_file():
                source_path = backup_path
                source_label = "backup"
            elif self.path.is_file():
                source_path = self.path
                source_label = "primary"
            elif backup_path.is_file():
                source_path = backup_path
                source_label = "backup"
            else:
                source_path = self.path
                source_label = "primary"
            raw = source_path.read_bytes()
            digest = hashlib.sha256(raw).hexdigest()
            # Coalesce rapidly changing worker snapshots. The Northflank
            # volume is authoritative and fsynced on every save; publishing each
            # tiny mutation to GitHub created needless commits and API pressure.
            # The latest complete local snapshot is published at the next interval.
            if (_REMOTE_SYNC_LAST_MONOTONIC
                    and now - _REMOTE_SYNC_LAST_MONOTONIC < interval):
                return
            info = save_remote_snapshot(store, raw)
            _REMOTE_SYNC_LAST_MONOTONIC = now
            _REMOTE_SYNC_LAST_DIGEST = digest
            print(
                "Encrypted research-memory backup VERIFIED by remote read-back; "
                f"source=Northflank/{source_label}; bytes={len(raw)}; "
                f"manifest_generation={getattr(info, 'generation', 'unknown')}; "
                "ciphertext authenticated and restored bytes match; local state remains authoritative.",
                flush=True,
            )
        except Exception as exc:  # noqa: BLE001 - policy decides whether backup failure is fatal
            failure_class = snapshot_failure_class(exc)
            if failure_class.startswith("gate_expired_"):
                detail = (
                    f"publication gate held by expired {failure_class.rsplit('_', 1)[-1]} gate; "
                    "operator recovery required before the backup can publish "
                    "(run recover_expired_publication_gate only after confirming "
                    "the previous holder is inactive)"
                )
            elif failure_class.startswith("gate_held_"):
                detail = (
                    f"publication gate held by {failure_class.rsplit('_', 1)[-1]}; "
                    "another publication is in progress"
                )
            elif failure_class == "gate_acquire":
                detail = "publication gate could not be acquired"
            elif failure_class == "publish_conflict":
                detail = "manifest publication conflicted with a concurrent advance"
            elif failure_class == "publish":
                detail = "encrypted upload or manifest publication failed"
            elif failure_class == "readback_verify":
                detail = "remote read-back verification failed"
            else:
                detail = "remote backup publication failed"
            if failure_class.startswith("gate_"):
                # Read-only gate metadata so the operator can tell an
                # expired unrecovered gate from an active publisher
                # without a terminal. Booleans/kind/generation only:
                # never the owner id or any document content, and a
                # diagnostic failure here must never mask the backup
                # failure itself.
                diagnostic_fn = getattr(
                    store, "publication_gate_diagnostic", None)
                if callable(diagnostic_fn):
                    try:
                        gate_diag = diagnostic_fn()
                    except Exception:  # noqa: BLE001 - diagnostics must never mask the real failure
                        gate_diag = None
                    if isinstance(gate_diag, dict):
                        def _diag_field(name):
                            value = gate_diag.get(name)
                            return "unknown" if value is None else str(value)

                        coordinator_enabled = os.getenv(
                            "HUNTER350_REMOTE_COORDINATOR_ENABLED", ""
                        ).strip().lower() in {"1", "true", "yes", "on"}
                        print(
                            "Publication gate diagnostic: "
                            f"gate_document_present={_diag_field('gate_document_present')}; "
                            f"gate_readable={_diag_field('gate_readable')}; "
                            f"gate_owner_present={_diag_field('gate_owner_present')}; "
                            f"gate_kind={_diag_field('gate_kind')}; "
                            f"gate_operation={_diag_field('gate_operation')}; "
                            f"gate_expired={_diag_field('gate_expired')}; "
                            f"gate_expiry_valid={_diag_field('gate_expiry_valid')}; "
                            f"manifest_document_present={_diag_field('manifest_document_present')}; "
                            f"manifest_readable={_diag_field('manifest_readable')}; "
                            f"manifest_generation={_diag_field('manifest_generation')}; "
                            f"coordinator_enabled={coordinator_enabled}; "
                            f"diagnostic_timestamp={int(time.time())}",
                            flush=True,
                        )
            if strict and self._remote_sync_required():
                raise MemoryError(
                    f"Required encrypted research-memory backup failed ({detail}); "
                    f"worker startup/save stopped ({type(exc).__name__})."
                ) from None
            # Back off after transient remote failure; leave the digest stale so
            # the latest local snapshot is retried after the interval expires.
            _REMOTE_SYNC_LAST_MONOTONIC = now
            print(
                "Encrypted research-memory backup deferred; local Northflank state remains safe "
                f"({type(exc).__name__}); failure_class={failure_class}.",
                flush=True,
            )

    def _sync_knowledge_snapshot(self) -> None:
        """Publish a parity-verified encrypted snapshot of the knowledge DB.

        Best-effort periodic encrypted snapshot backup (not
        per-mutation row-level replication: direct KnowledgeStore
        writes outside this save path do not trigger it), coalesced
        to the same cadence as the research snapshot: staging streams a consistent SQLite backup
        (backup API) as encrypted chunks and verifies integrity plus
        per-table row counts by read-back before success is reported.
        The local SQLite index remains authoritative; any failure
        defers to the next cadence without interrupting local saves.
        Knowledge sync never gates startup (unlike the required
        research backup).
        """
        global _KNOWLEDGE_SYNC_LAST_MONOTONIC
        import time

        now = time.monotonic()
        try:
            store = self._remote_store()
        except Exception as exc:  # noqa: BLE001 - knowledge sync is best-effort
            _KNOWLEDGE_SYNC_LAST_MONOTONIC = now
            print(
                "Encrypted knowledge snapshot unavailable; local state remains safe "
                f"({type(exc).__name__}).",
                flush=True,
            )
            return
        if store is None:
            return
        if (_KNOWLEDGE_SYNC_LAST_MONOTONIC
                and now - _KNOWLEDGE_SYNC_LAST_MONOTONIC
                < _state_sync_interval_seconds()):
            return
        _KNOWLEDGE_SYNC_LAST_MONOTONIC = now
        try:
            from .research_knowledge import default_database_path
            from .research_state_migration import (
                KNOWLEDGE_MANIFEST_DOCUMENT,
                stage_local_state_snapshot,
            )

            knowledge_path = default_database_path()
            if not knowledge_path.is_file():
                return
            # Ordering guarantee: a published snapshot must never appear
            # current while a durable spool backlog is unpublished. The
            # primary recording path queues events, saves, and only then
            # drains the spool — so drain first (bounded, idempotent
            # replay), and skip publication entirely if any backlog
            # remains. Spool files are preserved for the next cadence.
            synced, pending = self._sync_knowledge_spool()
            if not synced or pending:
                print(
                    "Encrypted knowledge snapshot deferred: validation spool "
                    f"backlog unpublished (pending={pending}); local state "
                    "remains safe.",
                    flush=True,
                )
                return
            stage_local_state_snapshot(
                None, knowledge_path, store=store,
                manifest_document=KNOWLEDGE_MANIFEST_DOCUMENT)
            print(
                "Encrypted knowledge snapshot VERIFIED by remote read-back; "
                "local SQLite remains authoritative.",
                flush=True,
            )
        except Exception as exc:  # noqa: BLE001 - defer; local persistence already succeeded
            print(
                "Encrypted knowledge snapshot deferred; local state remains safe "
                f"({type(exc).__name__}).",
                flush=True,
            )

    def _queue_knowledge_events(self, events: list[dict]) -> int:
        """Atomically persist one validation batch outside the growing JSON state.

        A batch is written to a private temporary file, fsynced, and renamed into
        the spool. A crash before rename leaves no visible partial batch; a crash
        after SQLite commit but before spool deletion is safe because event IDs
        are idempotent in the knowledge ledger.
        """
        rows = list(events or [])
        if not rows:
            return 0
        # Never silently filter malformed rows: callers may be migrating the only
        # durable copy of historical validation evidence.
        if any(not isinstance(row, dict)
               or not str(row.get("event_id") or "").strip() for row in rows):
            raise MemoryError("Validation event batch is malformed; refusing to discard evidence.")
        self._knowledge_spool.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self._knowledge_spool, 0o700)
        except OSError:
            pass
        fd, temporary = tempfile.mkstemp(
            prefix="batch-", suffix=".tmp", dir=str(self._knowledge_spool)
        )
        final = str(Path(temporary).with_suffix(".json"))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                for row in rows:
                    stream.write(json.dumps(row, sort_keys=True, separators=(",", ":")))
                    stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, final)
            directory_fd = os.open(
                self._knowledge_spool, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            )
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
        return len(rows)

    def _pending_knowledge_files(self):
        """Iterate spool entries without materializing/sorting an unbounded filename list."""
        if not self._knowledge_spool.is_dir():
            return iter(())

        def _files():
            with os.scandir(self._knowledge_spool) as entries:
                for entry in entries:
                    if (entry.name.startswith("batch-") and entry.name.endswith(".json")
                            and entry.is_file(follow_symlinks=False)):
                        yield Path(entry.path)

        return _files()

    def _pending_knowledge_count(self) -> int:
        """Count queued rows without retaining the backlog in process memory."""
        count = 0
        for path in self._pending_knowledge_files():
            try:
                with path.open("r", encoding="utf-8") as stream:
                    for line in stream:
                        if line.strip():
                            count += 1
            except OSError as exc:
                raise MemoryError("Durable research knowledge queue could not be read.") from exc
        return count

    def _sync_knowledge_spool(self, *, batch_size: int = 250) -> tuple[bool, int]:
        """Replay durable batches in bounded chunks; retain a file until all rows commit."""
        from .research_knowledge import KnowledgeStore, KnowledgeStoreError

        store = KnowledgeStore()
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
                                raise MemoryError("Durable research knowledge queue contains an invalid event.")
                            batch.append(row)
                        if not batch:
                            break
                        store.record_events(batch)
            except KnowledgeStoreError:
                return False, self._pending_knowledge_count()
            except (OSError, UnicodeError, json.JSONDecodeError) as exc:
                raise MemoryError("Durable research knowledge queue is unreadable; refusing to discard it.") from exc
            try:
                path.unlink()
                directory_fd = os.open(
                    self._knowledge_spool, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                )
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
            except OSError:
                # The SQLite rows are committed; retaining the batch is safe and
                # the primary-key event IDs make the next replay idempotent.
                return False, self._pending_knowledge_count()
        return True, 0

    def _load(self):
        backup = self.path.with_suffix(self.path.suffix + ".bak")
        if not self.path.exists() and not backup.exists():
            return {"schema_version": 1, "programs": {}, "findings": {}, "leads": {}, "checkpoints": {}, "checkpoint_events": [], "scope_cursors": {}, "work_cursors": {}, "surface_cursors": {}, "wildcard_cursors": {}, "wildcard_inventory": {}, "ai_hypotheses": {}, "class_research_stats": {}, "application_context": {}, "completed_programs": {}, "program_queue_cursor": "", "runs": []}
        try:
            state = _read_bounded_state(self.path)
        except (OSError, UnicodeError, json.JSONDecodeError, MemoryError, builtins.MemoryError) as exc:
            # Do not keep the failed parser's traceback alive while loading the
            # backup: its frames can retain the bounded byte buffer and partially
            # decoded objects, starving the recovery read under a tight cgroup.
            primary_detail = _state_file_diagnostic(self.path, exc)
            exc.__traceback__ = None
            del exc
            gc.collect()
            try:
                state = _read_bounded_state(backup)
            except (OSError, UnicodeError, json.JSONDecodeError, MemoryError, builtins.MemoryError) as backup_error:
                backup_detail = _state_file_diagnostic(backup, backup_error)
                backup_error.__traceback__ = None
                raise MemoryError(
                    "Research memory recovery failed; both snapshots were preserved. "
                    f"primary={primary_detail}; backup={backup_detail}"
                ) from None
            self._recovered_from_backup = True

        def validate(candidate):
            state = candidate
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
            state.setdefault("stage_deferrals", {})
            if not isinstance(state["stage_deferrals"], dict):
                raise MemoryError("Research stage deferral ledger is invalid; refusing to overwrite it.")
            state.setdefault("browser_seeds", {})
            if not isinstance(state["browser_seeds"], dict):
                raise MemoryError("Research browser seed ledger is invalid; refusing to overwrite it.")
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
            _compact_state_collections(state)

            return state

        try:
            return validate(state)
        except MemoryError as primary_schema_error:
            if self._recovered_from_backup:
                raise
            try:
                backup_state = _read_bounded_state(backup)
                state = validate(backup_state)
            except (OSError, UnicodeError, json.JSONDecodeError, MemoryError, builtins.MemoryError) as backup_error:
                primary_detail = _state_file_diagnostic(self.path, primary_schema_error)
                backup_detail = _state_file_diagnostic(backup, backup_error)
                raise MemoryError(
                    "Research memory recovery failed validation; both snapshots were preserved. "
                    f"primary={primary_detail}; backup={backup_detail}"
                ) from backup_error
            self._recovered_from_backup = True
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

    @_state_locked
    def save(self, *, sync_remote: bool = True):
        """Durably replace bounded state while retaining the previous valid snapshot."""
        _compact_state_collections(self.state)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        backup = self.path.with_suffix(self.path.suffix + ".bak")
        fd, tmp = tempfile.mkstemp(prefix="research-", suffix=".tmp", dir=str(self.path.parent))
        backup_tmp = None
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(self.state, stream, sort_keys=False, separators=(",", ":"))
                stream.flush()
                os.fsync(stream.fileno())
            if os.path.getsize(tmp) > MAX_RESEARCH_STATE_BYTES:
                raise MemoryError("Compacted research state exceeds the 8 MiB safety ceiling; refusing to replace the last valid snapshot.")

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

            os.replace(tmp, self.path)
            self._recovered_from_backup = False
            directory_fd = os.open(self.path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
            # Northflank remains authoritative. Remote replication is coalesced
            # and best-effort after startup; a transient GitHub outage cannot undo
            # or interrupt an already durable local save.
            if sync_remote:
                self._sync_remote_snapshot(strict=False)
                self._sync_knowledge_snapshot()
        finally:
            for temporary in (tmp, backup_tmp):
                if temporary and os.path.exists(temporary):
                    os.unlink(temporary)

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
                try:
                    from datetime import UTC, datetime
                    updated = datetime.fromisoformat(
                        str(row.get("updated_at") or "")).replace(tzinfo=UTC).timestamp()
                except (TypeError, ValueError):
                    updated = 0.0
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

    @contextlib.contextmanager
    def _failure_journal_lock(self):
        """Exclusive advisory lock serializing journal appends and pruning.

        Uses ``flock`` on a sidecar lock file when available. The lock is
        held only for one short operation at a time (never nested), so it
        cannot deadlock between cooperating callers; the kernel releases
        it if a holder dies. On platforms without ``fcntl`` (or if the
        lock file cannot be opened) operations proceed unlocked rather
        than losing the failure marker.
        """
        lock_path = getattr(
            self, "_failure_journal_lock_path", None
        ) or Path(str(self._failure_journal_path) + ".lock")
        try:
            stream = lock_path.open("a+b")
        except OSError:
            yield
            return
        try:
            if fcntl is not None:
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
            yield
        finally:
            try:
                if fcntl is not None:
                    fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            stream.close()

    @staticmethod
    def _fsync_parent_directory(path: Path) -> None:
        """Best-effort directory fsync so a create/rename itself is durable."""
        try:
            directory_fd = os.open(str(path), os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(directory_fd)
        except OSError:
            pass
        finally:
            os.close(directory_fd)

    def append_cycle_event(self, event_type: str, **fields: object) -> bool:
        """Best-effort durable research-cycle trail append; never raises."""
        try:
            from . import cycle_events

            return cycle_events.append_cycle_event(self.path, event_type, **fields)
        except Exception:  # noqa: BLE001 - diagnostics must never interrupt research
            return False

    def _append_failure_journal(self, entry: dict) -> None:
        """Append one bounded failure marker and fsync it (best-effort).

        A single small append remains durable when a full snapshot save is
        deferred under memory pressure or fails outright, so the retry
        marker survives the next cycle and worker restart. The append runs
        under the journal lock so a concurrent prune can never replace the
        file between the open and the write.
        """
        try:
            line = json.dumps(entry, separators=(",", ":"), sort_keys=True)
            existed = self._failure_journal_path.exists()
            with self._failure_journal_lock():
                with self._failure_journal_path.open("a", encoding="utf-8") as stream:
                    stream.write(line + "\n")
                    stream.flush()
                    os.fsync(stream.fileno())
            if not existed:
                self._fsync_parent_directory(self._failure_journal_path.parent)
        except (OSError, TypeError, ValueError):
            pass

    def _replay_failure_journal(self) -> None:
        """Apply journaled failure markers over loaded state, latest per handle wins."""
        path = getattr(self, "_failure_journal_path", None)
        if path is None or not path.is_file():
            return
        try:
            size = path.stat().st_size
            with path.open("rb") as stream:
                if size > FAILURE_JOURNAL_TAIL_BYTES:
                    stream.seek(size - FAILURE_JOURNAL_TAIL_BYTES)
                raw = stream.read(FAILURE_JOURNAL_TAIL_BYTES)
            lines = raw.decode("utf-8", errors="replace").splitlines()
        except OSError:
            return
        programs = self.state.setdefault("programs", {})
        if not isinstance(programs, dict):
            return
        latest: dict[str, dict] = {}
        for line in lines:
            try:
                entry = json.loads(line)
            except (TypeError, ValueError):
                continue
            if not isinstance(entry, dict):
                continue
            handle = str(entry.get("handle") or "").strip()[:120]
            if not handle:
                continue
            latest[handle] = entry
            row = programs.setdefault(handle, {})
            if not isinstance(row, dict):
                row = programs[handle] = {}
            if entry.get("cleared") is True:
                row["retry_at"] = ""
                row["failure_attempts"] = 0
                row.pop("last_failure", None)
                continue
            attempts = entry.get("failure_attempts")
            if isinstance(attempts, int) and not isinstance(attempts, bool):
                row["failure_attempts"] = max(0, attempts)
            retry_at = entry.get("retry_at")
            if isinstance(retry_at, str):
                row["retry_at"] = retry_at[:80]
            if entry.get("resumed") is True:
                # Resumed-after-processing marker: keep historical attempts,
                # expire the deadline so restart replay cannot resurrect a
                # stale RETRY_WAITING for a program that made progress.
                row["retry_at"] = ""
            last_status = entry.get("last_status")
            if isinstance(last_status, str) and last_status:
                row["last_status"] = last_status[:80]
            if "last_failure" in entry:
                diagnostic = _sanitize_failure_diagnostic(entry.get("last_failure"))
                if diagnostic:
                    row["last_failure"] = diagnostic
                else:
                    row.pop("last_failure", None)
        if len(lines) > MAX_FAILURE_JOURNAL_LINES and latest:
            self._prune_failure_journal(latest)

    def _write_failure_journal_temp(self, entries: list[dict]) -> str | None:
        """Write entries to a fresh fsynced temp journal; return its path or None."""
        temporary = None
        try:
            fd, temporary = tempfile.mkstemp(
                prefix="failure-journal-", suffix=".tmp",
                dir=str(self._failure_journal_path.parent),
            )
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                for entry in entries:
                    stream.write(json.dumps(entry, separators=(",", ":"), sort_keys=True) + "\n")
                stream.flush()
                os.fsync(stream.fileno())
            return temporary
        except (OSError, TypeError, ValueError):
            if temporary and os.path.exists(temporary):
                try:
                    os.unlink(temporary)
                except OSError:
                    pass
            return None

    def _latest_failure_journal_entries(self) -> dict[str, dict]:
        """Parse the live journal and return the newest entry per handle."""
        latest: dict[str, dict] = {}
        try:
            size = self._failure_journal_path.stat().st_size
            with self._failure_journal_path.open("rb") as stream:
                if size > FAILURE_JOURNAL_TAIL_BYTES:
                    stream.seek(size - FAILURE_JOURNAL_TAIL_BYTES)
                raw = stream.read(FAILURE_JOURNAL_TAIL_BYTES)
            lines = raw.decode("utf-8", errors="replace").splitlines()
        except OSError:
            return latest
        for line in lines:
            try:
                entry = json.loads(line)
            except (TypeError, ValueError):
                continue
            if not isinstance(entry, dict):
                continue
            handle = str(entry.get("handle") or "").strip()[:120]
            if handle:
                latest[handle] = entry
        return latest

    def _prune_failure_journal(self, latest_by_handle: dict[str, dict]) -> None:
        """Rewrite the journal with only the newest entry per handle (best-effort).

        The snapshot temp is written first, unlocked. The replace then runs
        under the journal lock and re-reads the live journal, merging any
        appends that landed after the snapshot was taken instead of
        overwriting them; appends arriving during the locked section wait
        and land in the replaced file afterwards. No concurrent append is
        lost, and an unreadable live journal aborts the prune untouched.
        """
        temporary = self._write_failure_journal_temp(list(latest_by_handle.values()))
        if temporary is None:
            return
        replaced = False
        try:
            with self._failure_journal_lock():
                current_latest = self._latest_failure_journal_entries()
                if not current_latest and latest_by_handle:
                    return
                if current_latest != latest_by_handle:
                    rewritten = self._write_failure_journal_temp(
                        list(current_latest.values())
                    )
                    if rewritten is None:
                        return
                    try:
                        os.unlink(temporary)
                    except OSError:
                        pass
                    temporary = rewritten
                os.replace(temporary, self._failure_journal_path)
                replaced = True
                self._fsync_parent_directory(self._failure_journal_path.parent)
        except (OSError, TypeError, ValueError):
            pass
        finally:
            if not replaced and temporary and os.path.exists(temporary):
                try:
                    os.unlink(temporary)
                except OSError:
                    pass

    def record_failure(self, program: dict, error_type: str, *, base_delay_minutes: int = 5,
                       max_delay_minutes: int = 360, diagnostic: dict | None = None) -> dict:
        """Schedule a transient research retry without applying the normal program cooldown."""
        handle = str(program.get("handle") or "")
        if not handle:
            raise MemoryError("Program handle is required.")
        previous = self.state["programs"].get(handle, {})
        attempts = _persisted_nonnegative_int(previous.get("failure_attempts", 0)) + 1
        delay = min(max_delay_minutes, base_delay_minutes * (2 ** min(attempts - 1, 10)))
        retry_at = (datetime.now(UTC).timestamp() + delay * 60)
        retry_iso = datetime.fromtimestamp(retry_at, UTC).isoformat()
        sanitized = _sanitize_failure_diagnostic(diagnostic)
        last_status = f"RESEARCH_ERROR_{str(error_type)[:60]}"
        row = {
            "name": str(program.get("name") or handle)[:160],
            "url": str(program.get("url") or "")[:500],
            "last_checked": _now(),
            "last_attempted": str(previous.get("last_attempted") or ""),
            "rate_limit_until": str(previous.get("rate_limit_until") or ""),
            "rate_limit_reason": str(previous.get("rate_limit_reason") or ""),
            "last_status": last_status,
            "scope_count": _persisted_nonnegative_int(previous.get("scope_count", 0)),
            "failure_attempts": attempts,
            "retry_at": retry_iso,
        }
        if sanitized:
            row["last_failure"] = sanitized
        self.state["programs"][handle] = row
        # Journal the marker durably (small fsynced append) so the retry
        # survives even if the following full snapshot save is deferred or
        # fails; selection replays it on every load.
        self._append_failure_journal({
            "handle": handle,
            "failure_attempts": attempts,
            "retry_at": retry_iso,
            "last_status": last_status,
            "last_failure": sanitized,
        })
        # Durable cycle trail: every scheduled retry is reconstructable
        # with its actual reason, deadline, and attempt count.
        self.append_cycle_event(
            "retry_scheduled", handle=handle, failure_attempts=attempts,
            retry_after_minutes=delay, retry_at=retry_iso,
            last_status=last_status,
            failure_stage=str(sanitized.get("stage") or ""),
            failure_error_class=str(sanitized.get("error_class") or ""),
            failure_exception_type=str(sanitized.get("exception_type") or ""),
            # Honest timestamps: when the sanitizer stripped error_at
            # (unknown), record the journaling time instead of "" (surfaced
            # upstream as failure_error_at=unknown) so operators can tell
            # when this failure generation started.
            failure_error_at=str(sanitized.get("error_at") or _now()),
            failure_http_status=sanitized.get("http_status"),
        )
        # Structured-log mirror of the same sanitized facts (best-effort):
        # actual handle, deadline, attempts, and failure category greppable
        # in live logs alongside the durable trail record above.
        try:
            from .cycle_events import sanitize_cycle_fields as _sanitize_mirror
            from .log_context import emit as _emit_retry_scheduled

            _emit_retry_scheduled("retry_scheduled", **_sanitize_mirror({
                "program_handle": handle,
                "failure_attempts": attempts,
                "retry_after_minutes": delay,
                "retry_at": retry_iso,
                "last_status": last_status,
                "failure_stage": str(sanitized.get("stage") or ""),
                "failure_error_class": str(sanitized.get("error_class") or ""),
                "failure_exception_type": str(
                    sanitized.get("exception_type") or ""),
                "failure_error_at": str(sanitized.get("error_at") or _now()),
                "failure_http_status": sanitized.get("http_status"),
            }))
        except Exception:  # noqa: BLE001 - diagnostics must never interrupt research
            pass
        return {"failure_attempts": attempts, "retry_after_minutes": delay, "retry_at": retry_iso}

    def record_program(
        self, program: dict, status: str, scope_count: int = 0, *,
        preserve_failure_backoff: bool = False,
        resume_failure_backoff: bool = False,
    ):
        handle = str(program.get("handle") or "")
        if not handle:
            raise MemoryError("Program handle is required.")
        previous = self.state["programs"].get(handle, {})
        row = {
            "name": str(program.get("name") or handle)[:160],
            "url": str(program.get("url") or "")[:500],
            "last_checked": _now(),
            "last_attempted": str(previous.get("last_attempted") or ""),
            "rate_limit_until": str(previous.get("rate_limit_until") or ""),
            "rate_limit_reason": str(previous.get("rate_limit_reason") or ""),
            "last_status": str(status)[:80],
            "scope_count": max(0, int(scope_count)),
        }
        if preserve_failure_backoff or resume_failure_backoff:
            row["failure_attempts"] = _persisted_nonnegative_int(previous.get("failure_attempts", 0))
            diagnostic = _sanitize_failure_diagnostic(previous.get("last_failure"))
            if diagnostic:
                row["last_failure"] = diagnostic
            if preserve_failure_backoff:
                row["retry_at"] = str(previous.get("retry_at") or "")
            # resume_failure_backoff keeps the attempts/last_failure history
            # but expires retry_at: a genuinely PROCESSED, resumable cycle is
            # progress, not a fresh failure, so it must not re-arm backoff.
            # The historical attempts counter is retained (not hidden or
            # rewritten to zero); it only resets on a fully complete cycle.
            # Journal the expiry (NOT a cleared marker, which would zero the
            # attempts) so restart replay cannot resurrect the stale retry.
            if resume_failure_backoff and not preserve_failure_backoff:
                self._append_failure_journal({
                    "handle": handle,
                    "failure_attempts": row["failure_attempts"],
                    "retry_at": "",
                    "last_status": row["last_status"],
                    "last_failure": row.get("last_failure"),
                    "resumed": True,
                })
        else:
            # Clearing the backoff in state must also clear the journal, or
            # replay on the next load would resurrect the stale retry.
            self._append_failure_journal({"handle": handle, "cleared": True})
        self.state["programs"][handle] = row

    def set_program_rate_limit(self, program: str, retry_after_seconds: int,
                               reason: str = "HTTP_RATE_LIMIT") -> dict:
        handle = str(program or "").strip()
        if not handle:
            raise MemoryError("Rate-limit program handle is required.")
        seconds = max(1, min(int(retry_after_seconds), 86400))
        row = self.state.setdefault("programs", {}).setdefault(handle, {"name": handle})
        until = (datetime.now(UTC) + timedelta(seconds=seconds)).isoformat()
        row["rate_limit_until"] = until
        row["rate_limit_reason"] = str(reason or "HTTP_RATE_LIMIT")[:80]
        self.save()
        return {"rate_limited": True, "retry_after_seconds": seconds, "until": until}

    def program_rate_limit_info(self, program: str) -> dict:
        row = self.state.setdefault("programs", {}).get(str(program or ""), {})
        value = str(row.get("rate_limit_until") or "") if isinstance(row, dict) else ""
        reason = str(row.get("rate_limit_reason") or "") if isinstance(row, dict) else ""
        if not value:
            return {"rate_limited": False, "retry_after_seconds": 0, "reason": ""}
        try:
            until = datetime.fromisoformat(value)
            if until.tzinfo is None:
                until = until.replace(tzinfo=UTC)
            remaining = int((until - datetime.now(UTC)).total_seconds())
            return {
                "rate_limited": remaining > 0,
                "retry_after_seconds": max(0, remaining),
                "reason": reason,
            }
        except (TypeError, ValueError):
            return {"rate_limited": False, "retry_after_seconds": 0, "reason": ""}

    def program_rate_limited(self, program: str) -> bool:
        return self.program_rate_limit_info(program).get("rate_limited") is True

    def program_retry_info(self, program: str, *, now: float | None = None) -> dict:
        """Report the bounded exponential research-failure cooldown, if active."""
        row = self.state.setdefault("programs", {}).get(str(program or ""), {})
        value = str(row.get("retry_at") or "") if isinstance(row, dict) else ""
        if not value:
            return {"retry_pending": False, "retry_after_seconds": 0}
        try:
            deadline = datetime.fromisoformat(value)
            if deadline.tzinfo is None:
                deadline = deadline.replace(tzinfo=UTC)
            remaining = max(0, int(deadline.timestamp() - (time.time() if now is None else now)))
            return {"retry_pending": remaining > 0, "retry_after_seconds": remaining}
        except (TypeError, ValueError, OverflowError):
            return {"retry_pending": False, "retry_after_seconds": 0}

    @staticmethod
    def _work_rate_limit_keys(phase: str, asset: str = "", scope_reference: str = "") -> list[str]:
        """Return origin-wide and exact scope-asset keys for one phase."""
        phase_key = str(phase or "").strip()[:100]
        if not asset:
            return [phase_key] if phase_key else []
        parsed = urlsplit(str(asset))
        try:
            port = parsed.port
        except ValueError:
            port = None
        origin = (parsed.scheme.lower() + "://" + (parsed.hostname or "").lower()
                  + ((":" + str(port)) if port else ""))
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            origin = str(asset).strip().lower()[:300]
        origin_digest = hashlib.sha256(origin.encode("utf-8")).hexdigest()[:32]
        asset_digest = hashlib.sha256((origin + "\n" + str(scope_reference or "").strip()[:200]).encode("utf-8")).hexdigest()[:32]
        return [phase_key + "::origin::" + origin_digest, phase_key + "::asset::" + asset_digest]

    def set_work_rate_limit(self, program: str, phase: str, retry_after_seconds: int,
                            reason: str = "HTTP_RATE_LIMIT", *, asset: str = "",
                            scope_reference: str = "") -> dict:
        """Persist origin-wide and asset-specific server backoffs independently."""
        handle = str(program or "").strip()
        keys = self._work_rate_limit_keys(phase, asset, scope_reference)
        if not handle or not keys:
            raise MemoryError("Program and phase are required for a work rate limit.")
        seconds = max(1, min(int(retry_after_seconds), 86400))
        root = self.state.setdefault("work_rate_limits", {}).setdefault(handle, {})
        until = (datetime.now(UTC) + timedelta(seconds=seconds)).isoformat()
        for key in keys:
            root[key] = {"until": until, "reason": str(reason or "HTTP_RATE_LIMIT")[:80]}
        self.save()
        return {"rate_limited": True, "phase": str(phase)[:100], "origin_scoped": bool(asset),
                "asset_scoped": bool(asset), "retry_after_seconds": seconds, "until": until}

    def work_rate_limit_info(self, program: str, phase: str, *, asset: str = "",
                             scope_reference: str = "") -> dict:
        root = self.state.setdefault("work_rate_limits", {}).get(str(program or ""), {})
        keys = self._work_rate_limit_keys(phase, asset, scope_reference)
        rows = [root.get(key, {}) for key in keys] if isinstance(root, dict) else []
        active = []
        for row in rows:
            value = str(row.get("until") or "") if isinstance(row, dict) else ""
            if not value:
                continue
            try:
                until = datetime.fromisoformat(value)
                if until.tzinfo is None:
                    until = until.replace(tzinfo=UTC)
                remaining = int((until - datetime.now(UTC)).total_seconds())
            except (TypeError, ValueError):
                continue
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

    def record_stage_deferral(self, handle: str, phase: str, reason: str = "") -> dict:
        """Persist a consecutive resource/scheduling deferral for one phase.

        Deferred heavyweight stages (browser reconnaissance, chain-component
        revalidation) otherwise re-decide from scratch every cycle at the
        same memory-polluted point and can starve indefinitely. The durable
        count lets the scheduler grant a starved stage an early, low-memory
        attempt window; the last reason makes the outcome actionable.
        """
        handle = str(handle or "").strip()
        phase_name = str(phase or "").strip()[:120]
        if not handle or not phase_name:
            raise MemoryError("Program and phase are required for a stage deferral.")
        root = self.state.setdefault("stage_deferrals", {}).setdefault(handle, {})
        previous = root.get(phase_name)
        previous = previous if isinstance(previous, dict) else {}
        try:
            previous_count = int(previous.get("count", 0) or 0)
        except (TypeError, ValueError):
            previous_count = 0
        try:
            previous_total = int(previous.get("total_count", 0) or 0)
        except (TypeError, ValueError):
            previous_total = 0
        row = {
            "count": min(10000, previous_count + 1),
            "total_count": min(1000000, previous_total + 1),
            "reason": str(reason or "RESOURCE_GUARD_DEFERRED")[:200],
            "updated_at": _now(),
        }
        root[phase_name] = row
        self.save()
        return dict(row)

    def stage_deferral(self, handle: str, phase: str) -> dict:
        """Read the persisted consecutive-deferral row for one phase."""
        root = self.state.setdefault("stage_deferrals", {}).get(str(handle or ""), {})
        row = root.get(str(phase or "").strip()[:120]) if isinstance(root, dict) else None
        return dict(row) if isinstance(row, dict) else {}

    def clear_stage_deferral(self, handle: str, phase: str) -> None:
        """Zero a phase's consecutive deferral count once it actually executes.

        The lifetime total and last reason are retained for auditability; only
        the consecutive count that drives starvation scheduling resets.
        """
        handle = str(handle or "").strip()
        phase_name = str(phase or "").strip()[:120]
        if not handle or not phase_name:
            return
        root = self.state.setdefault("stage_deferrals", {}).get(handle, {})
        row = root.get(phase_name) if isinstance(root, dict) else None
        try:
            pending = int(row.get("count", 0) or 0) if isinstance(row, dict) else 0
        except (TypeError, ValueError):
            pending = 0
        if isinstance(row, dict) and pending:
            row["count"] = 0
            self.save()

    def record_browser_seeds(self, handle: str, observations) -> int:
        """Persist bounded browser seed observations for a first-look window.

        Only (url, scope_reference) pairs are retained: browser page
        eligibility derives from those (assets are re-fetched and scope is
        re-verified inside browser recon on every run), so a starved browser
        stage can attempt its next page at cycle start -- before surface
        discovery inflates the working set -- without trusting stale scope.
        """
        handle = str(handle or "").strip()
        if not handle:
            raise MemoryError("Program handle is required for browser seeds.")
        seeds = []
        seen = set()
        if isinstance(observations, list):
            for row in observations:
                if not isinstance(row, dict):
                    continue
                url = str(row.get("url") or "").strip()[:500]
                scope_reference = str(row.get("scope_reference") or "").strip()[:200]
                if not url or not scope_reference or (url, scope_reference) in seen:
                    continue
                if any(ch.isspace() or ord(ch) < 32 for ch in url):
                    continue
                seen.add((url, scope_reference))
                seeds.append({"url": url, "scope_reference": scope_reference})
                if len(seeds) >= 200:
                    break
        self.state.setdefault("browser_seeds", {})[handle] = {
            "seeds": seeds, "updated_at": _now(),
        }
        self.save()
        return len(seeds)

    def browser_seeds(self, handle: str) -> list[dict]:
        """Read persisted browser seed observations (copies)."""
        row = self.state.setdefault("browser_seeds", {}).get(str(handle or ""), {})
        seeds = row.get("seeds") if isinstance(row, dict) else None
        if not isinstance(seeds, list):
            return []
        return [dict(seed) for seed in seeds if isinstance(seed, dict)]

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
        if len(root) > 10000:
            # Deterministic cap prevents unbounded metadata growth; asset discovery
            # remains fully paginated and this cache can be repopulated on later cycles.
            for key in list(root)[:-10000]:
                root.pop(key, None)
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
                parsed_deadline = datetime.fromisoformat(supplied_deadline)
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
        inventory[scope_ref] = merged
        self.save()
        return len(merged) - before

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
            material = f"{program.lower()}\n{scope_ref}\n{safe_endpoint}\n{kind}"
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
                    or str(proof_row.get("proof_origin") or "").upper() == "APPROVED_FIXTURE_ONLY"):
                return False
            try:
                parsed = urlsplit(target)
                parsed_port = parsed.port
            except ValueError:
                return False
            artifact = str(package.get("evidence_artifact_sha256") or package.get("evidence_artifact") or "")
            if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
                    or parsed_port not in (None, 443) or not scope_ref or not kind or not artifact):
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
                f"{program.lower()}\n{scope_ref}\n{safe_target}\n{kind}".encode()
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
                parsed = urlsplit(target)
                safe_target = parsed._replace(query="", fragment="").geturl() if parsed.scheme == "https" else ""
                key = hashlib.sha256(
                    f"{program.lower()}\n{scope_ref}\n{safe_target}\n{kind}".encode()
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

    @_state_locked
    def record_validated_chain_findings(self, handle: str, findings: list[dict]) -> int:
        """Persist gate-validated findings as cross-cycle chain components.

        Only findings carrying the full evidence shape (every required
        boolean literally True and every required text non-empty) are
        stored; anything less is a lead, not a chain component. Severity
        is preserved verbatim (including informational/low) so low
        findings remain available as chain components in later cycles.
        """
        program = str(handle or "").strip()[:120]
        if not program:
            raise MemoryError("Program handle is required for chain findings.")
        root = self.state.setdefault("chain_findings", {}).setdefault(program, {})
        required_true = (
            "scope_confirmed", "policy_allows_test", "reproducible",
            "actual_security_failure", "demonstrated_impact",
            "researcher_controlled_data",
        )
        required_text = ("evidence_artifact", "impact_statement", "reproduction_steps")
        severities = {"critical", "high", "medium", "low", "informational", "unrated"}
        recorded = 0
        now = _now()
        for finding in findings or []:
            if not isinstance(finding, dict):
                continue
            finding_id = str(finding.get("id") or "").strip()[:200]
            target = str(finding.get("target") or "").strip()
            if (not finding_id or not target
                    or str(finding.get("program") or "") != program
                    or any(finding.get(key) is not True for key in required_true)
                    or any(not str(finding.get(key) or "").strip() for key in required_text)):
                continue
            severity = str(finding.get("severity") or "unrated").strip().lower()
            if severity not in severities:
                severity = "unrated"
            existing = root.get(finding_id)
            row = {
                "id": finding_id, "program": program, "target": target[:1000],
                "root_cause": str(finding.get("root_cause") or "")[:160].lower(),
                "impact_type": str(finding.get("impact_type") or "unknown")[:80].lower(),
                "severity": severity,
                **{key: True for key in required_true},
                **{key: str(finding.get(key) or "")[:4000] for key in required_text},
                "first_seen": existing.get("first_seen", now) if isinstance(existing, dict) else now,
                "last_seen": now,
                "seen_count": (int(existing.get("seen_count", 0)) + 1) if isinstance(existing, dict) else 1,
            }
            # Re-validation refreshes insertion position so recency-aware
            # bounding never treats a just-confirmed finding as stale.
            root.pop(finding_id, None)
            root[finding_id] = row
            recorded += 1
        if recorded:
            self.save()
        return recorded

    @_state_locked
    def validated_chain_findings(self, handle: str) -> list[dict]:
        """Return persisted gate-validated chain components for one program."""
        root = self.state.setdefault("chain_findings", {}).get(str(handle or ""), {})
        if not isinstance(root, dict):
            return []
        return sorted(
            (dict(row) for row in root.values() if isinstance(row, dict)),
            key=lambda row: str(row.get("id") or ""),
        )

    @_state_locked
    def record_chain_edges(self, handle: str, edges: list[dict]) -> int:
        """Persist assessor-proven dependency edges for cross-cycle chaining.

        Only rows the edge assessor already proved (proof_status
        EVIDENCE_CAPTURED with explicit dependency/combined-impact
        evidence) are stored. Hypothesis-level plans and co-occurrence
        never qualify here.
        """
        program = str(handle or "").strip()[:120]
        if not program:
            raise MemoryError("Program handle is required for chain edges.")
        root = self.state.setdefault("chain_edges", {}).setdefault(program, {})
        recorded = 0
        now = _now()
        for edge in edges or []:
            if not isinstance(edge, dict) or edge.get("proof_status") != "EVIDENCE_CAPTURED":
                continue
            from_endpoint = str(edge.get("from_endpoint") or "").strip()
            to_endpoint = str(edge.get("to_endpoint") or "").strip()
            from_class = str(edge.get("from_class") or "").strip().lower()
            to_class = str(edge.get("to_class") or "").strip().lower()
            if (not from_endpoint or not to_endpoint or not from_class or not to_class
                    or not str(edge.get("dependency") or "").strip()
                    or not str(edge.get("combined_impact") or "").strip()
                    or not str(edge.get("evidence_sha256") or "").strip()):
                continue
            key = hashlib.sha256(
                f"{program.lower()}\n{from_endpoint}\n{from_class}\n{to_endpoint}\n{to_class}".encode()
            ).hexdigest()
            existing = root.get(key)
            row = {
                "from_endpoint": from_endpoint[:1000], "from_class": from_class[:80],
                "to_endpoint": to_endpoint[:1000], "to_class": to_class[:80],
                "dependency": str(edge.get("dependency") or "")[:1200],
                "combined_impact": str(edge.get("combined_impact") or "")[:1200],
                "evidence_sha256": str(edge.get("evidence_sha256") or "")[:64],
                "proof_origin": str(edge.get("proof_origin") or "")[:80],
                "first_seen": existing.get("first_seen", now) if isinstance(existing, dict) else now,
                "last_seen": now,
            }
            root.pop(key, None)  # refresh recency position on re-proof
            root[key] = row
            recorded += 1
        if recorded:
            self.save()
        return recorded

    @_state_locked
    def chain_edges_for(self, handle: str) -> list[dict]:
        """Return persisted proven dependency edges for one program."""
        root = self.state.setdefault("chain_edges", {}).get(str(handle or ""), {})
        if not isinstance(root, dict):
            return []
        return sorted(
            (dict(row) for row in root.values() if isinstance(row, dict)),
            key=lambda row: (
                str(row.get("from_endpoint") or ""), str(row.get("from_class") or ""),
                str(row.get("to_endpoint") or ""), str(row.get("to_class") or ""),
            ),
        )

    @_state_locked
    def delivered_chain_signatures(self, handle: str) -> set[str]:
        """Chain signatures already included in a delivered operator email."""
        root = self.state.setdefault("chain_deliveries", {}).get(str(handle or ""), {})
        if not isinstance(root, dict):
            return set()
        return {str(key) for key in root}

    @_state_locked
    def record_delivered_chain_signatures(self, handle: str, signatures: list[str]) -> int:
        """Remember delivered chain signatures so cycles cannot re-report them."""
        program = str(handle or "").strip()[:120]
        if not program:
            raise MemoryError("Program handle is required for chain deliveries.")
        root = self.state.setdefault("chain_deliveries", {}).setdefault(program, {})
        recorded = 0
        now = _now()
        for signature in signatures or []:
            key = str(signature or "").strip()
            if not key or key in root:
                continue
            root[key] = now
            recorded += 1
        if recorded:
            self.save()
        return recorded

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
            try:
                parsed = urlsplit("https://" + (f"[{host}]" if ":" in host and not host.startswith("[") else host))
                parsed_port = parsed.port
            except ValueError:
                continue
            if (not parsed.hostname or parsed.username or parsed.password
                    or parsed_port is not None or parsed.path or parsed.query or parsed.fragment):
                continue
            source = str(node.get("source") or "reference")[:40]
            key = hashlib.sha256(
                f"{program.lower()}\n{scope_ref}\n{parsed.hostname.lower()}\n{source}".encode()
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
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            try:
                parsed = urlsplit(str(row.get("endpoint") or ""))
                _ = parsed.port  # ValueError on invalid port -> row rejected
            except ValueError:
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
                existing["fields"] = sorted(
                    set(existing.get("fields") or []) | set(fields))[:10]
                existing["last_seen"] = _now()
            elif len(root) >= 12:
                continue
            else:
                root[key] = {"endpoint": endpoint, "fields": fields,
                             "source": str(row.get("source") or "browser_form")[:40],
                             "first_seen": _now(), "last_seen": _now()}
                recorded += 1
        if recorded:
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
            parsed = urlsplit(endpoint)
            if (parsed.scheme != "https" or not parsed.hostname
                    or parsed.username or parsed.password or parsed.port not in (None, 443)
                    or not scope_ref or not kind):
                continue
            safe_endpoint = parsed._replace(query="", fragment="").geturl()[:1000]
            material = f"{handle.lower()}\\n{scope_ref}\\n{safe_endpoint}\\n{kind}"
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
                "seen_count": _persisted_nonnegative_int(previous.get("seen_count", 0)) + 1,
                "proof_status": "NOT_PROVEN",
                "source": "AI_HYPOTHESIS_ONLY",
            }
            ledger[fingerprint] = row
            stored += 1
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
        if row:
            row["last_seen"] = now
            row["seen_count"] = int(row.get("seen_count", 1)) + 1
            parsed_target = urlsplit(target)
            if (parsed_target.scheme == "https" and parsed_target.hostname
                    and not parsed_target.username and not parsed_target.password
                    and parsed_target.port in (None, 443)):
                row["target_url"] = parsed_target._replace(query="", fragment="").geturl()[:1000]
            row["scope_reference"] = str(lead.get("scope_reference") or row.get("scope_reference") or "")[:160]
            row["parameter"] = str(lead.get("parameter") or row.get("parameter") or "")[:80]
            row["latest_status"] = str(lead.get("status") or "OBSERVED")[:80]
            row["proof_status"] = str(lead.get("proof_status") or "NOT_PROVEN")[:40]
            disposition = "LEAD_UPDATED"
        else:
            parsed_target = urlsplit(target)
            safe_target = ""
            if (parsed_target.scheme == "https" and parsed_target.hostname
                    and not parsed_target.username and not parsed_target.password
                    and parsed_target.port in (None, 443)):
                safe_target = parsed_target._replace(query="", fragment="").geturl()[:1000]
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
            disposition = "LEAD_RETAINED"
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
        compact = _compact_run_value(details or {})
        self.state["runs"].append({
            "at": _now(), "status": str(status)[:80],
            "details": compact if isinstance(compact, dict) else {},
        })
        self.state["runs"] = self.state["runs"][-MAX_RUNS:]
        self.save()