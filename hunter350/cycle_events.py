"""Durable append-only research-cycle event trail.

A lightweight diagnostic sibling of the research failure journal: one
small JSON record per cycle transition (started, selection evaluated,
selected, deferred, research started/finished, retry scheduled, cycle
finished), appended under an advisory lock and fsynced so an operator can
reconstruct why a program was or was not researched even when stdout logs
have rotated away.

Design constraints (512 MB worker, fail-safe observability):

- Writes are best-effort and never raise: a diagnostic failure must not
  crash or block research.
- Storage is bounded: the trail rotates to a bounded tail once it passes
  ``MAX_CYCLE_EVENT_BYTES``.
- Only whitelisted scalar fields are stored, with URLs, email addresses,
  and credential-shaped values redacted before writing. The trail lives
  beside the research state file (``<state>.cycle-events.jsonl``) so local
  ``/data`` state stays authoritative and existing encrypted-backup rules
  are untouched.
"""

from __future__ import annotations

import json
import os
import re
import threading
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

MAX_CYCLE_EVENT_BYTES = 1024 * 1024
ROTATED_KEEP_BYTES = 512 * 1024
_MAX_RECORD_BYTES = 4096
_MAX_TEXT_LENGTH = 200

_URL_RE = re.compile(r"https?://[^\s\"'<>]+")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_SECRET_RE = re.compile(
    r"(?i)\b(bearer\s+\S+|api[_-]?key\s*[:=]\s*\S+|access[_-]?token\s*[:=]\s*\S+"
    r"|token\s*[:=]\s*\S+|password\s*[:=]\s*\S+|secret\s*[:=]\s*\S+)"
)

_WRITE_LOCK = threading.Lock()


def cycle_events_path(state_path: str | os.PathLike[str]) -> Path:
    """Return the trail path beside a research state file."""
    return Path(str(state_path) + ".cycle-events.jsonl")


@contextmanager
def _trail_lock(path: Path):
    """Exclusive advisory lock on a sidecar file (mirrors failure journal)."""
    lock_path = Path(str(path) + ".lock")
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


def _fsync_parent_directory(path: Path) -> None:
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


def _sanitize_text(value: str) -> str:
    text = _URL_RE.sub("<url>", str(value))
    text = _EMAIL_RE.sub("<redacted>", text)
    text = _SECRET_RE.sub("<redacted>", text)
    text = " ".join(text.replace("\r", " ").replace("\n", " ").split())
    return text[:_MAX_TEXT_LENGTH]


def _sanitize_fields(fields: dict) -> dict:
    sanitized: dict[str, object] = {}
    for key, value in fields.items():
        if value is None or value == "":
            continue
        if isinstance(value, bool):
            sanitized[str(key)[:64]] = value
        elif isinstance(value, int) and not isinstance(value, bool):
            sanitized[str(key)[:64]] = value
        elif isinstance(value, float):
            sanitized[str(key)[:64]] = round(value, 3)
        elif isinstance(value, str):
            sanitized[str(key)[:64]] = _sanitize_text(value)
        # All other types (objects, containers, bytes) are dropped.
    return sanitized


def _rotate_locked(path: Path) -> None:
    """Trim the trail to its bounded tail; caller holds the trail lock."""
    try:
        raw = path.read_bytes()
    except OSError:
        return
    lines = raw.splitlines(keepends=True)
    kept: list[bytes] = []
    size = 0
    for line in reversed(lines):
        if size + len(line) > ROTATED_KEEP_BYTES:
            break
        kept.append(line)
        size += len(line)
    kept.reverse()
    temporary = Path(str(path) + ".rotate-tmp")
    try:
        with temporary.open("wb") as stream:
            stream.writelines(kept)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        _fsync_parent_directory(path.parent)
    except OSError:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass


def sanitize_cycle_fields(fields: dict) -> dict:
    """Apply the trail's field sanitization for reuse by stdout mirrors.

    Stdout mirrors of trail events must expose exactly the same safe
    summary as the durable record: whitelisted scalars only, URLs and
    email/credential-shaped values redacted, whitespace collapsed,
    oversized values truncated.
    """
    return _sanitize_fields(fields)


def append_cycle_event(
    state_path: str | os.PathLike[str], event_type: str, **fields: object
) -> bool:
    """Append one sanitized event record; return False instead of raising."""
    try:
        from .log_context import current_fields

        cycle_id = str(fields.pop("cycle_id", "") or current_fields().get("cycle_id", ""))
        record: dict[str, object] = {
            "ts": datetime.now(UTC).isoformat(),
            "event": _sanitize_text(str(event_type))[:64],
            "cycle_id": _sanitize_text(cycle_id),
        }
        record.update(_sanitize_fields(fields))
        line = json.dumps(record, separators=(",", ":"), sort_keys=True)
        if len(line.encode("utf-8")) > _MAX_RECORD_BYTES:
            return False
        path = cycle_events_path(state_path)
        existed = path.exists()
        with _WRITE_LOCK, _trail_lock(path):
            with path.open("a", encoding="utf-8") as stream:
                stream.write(line + "\n")
                stream.flush()
                os.fsync(stream.fileno())
            if not existed:
                _fsync_parent_directory(path.parent)
            try:
                if path.stat().st_size > MAX_CYCLE_EVENT_BYTES:
                    _rotate_locked(path)
            except OSError:
                pass
        return True
    except Exception:  # noqa: BLE001 - diagnostics must never interrupt research
        return False


def read_cycle_events(
    state_path: str | os.PathLike[str], *, limit: int = 512
) -> list[dict]:
    """Read recent trail records, skipping corrupt or partial lines."""
    path = cycle_events_path(state_path)
    if not path.is_file():
        return []
    try:
        size = path.stat().st_size
        with path.open("rb") as stream:
            if size > MAX_CYCLE_EVENT_BYTES * 4:
                stream.seek(size - MAX_CYCLE_EVENT_BYTES * 4)
            raw = stream.read(MAX_CYCLE_EVENT_BYTES * 4)
    except OSError:
        return []
    events: list[dict] = []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except (TypeError, ValueError):
            continue
        if isinstance(entry, dict):
            events.append(entry)
    limit = max(1, int(limit))
    return events[-limit:]
