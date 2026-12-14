"""Tamper-evident evidence-file hashing and research chronology.

The JSONL ledger detects accidental changes and edits to earlier ledger records.
It is not an immutable timestamp authority: retain an independent copy (and the
GitHub/HackerOne timestamps) outside the worker volume for stronger provenance.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import math
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

class ProvenanceError(ValueError):
    """Invalid or unstable evidence/manifest input."""

_SENSITIVE_KEY = re.compile(r"(?i)(authorization|cookie|password|passwd|token|secret|credential|api.?key)")
_SENSITIVE_VALUE = re.compile(r"(?i)(bearer\s+\S+|https?://[^\s?#]+[^\s]*[?#]|(?:authorization|cookie|set-cookie)\s*[:=])")

def _ledger_tip(lines: list[bytes]) -> str:
    """Validate every existing event before extending the append-only chain."""
    previous = ""
    for number, raw in enumerate(lines, 1):
        try:
            event = json.loads(raw)
            claimed = event.pop("event_hash")
            expected = hashlib.sha256(_canonical(event)).hexdigest()
            if (claimed != expected or event.get("sequence") != number
                    or event.get("previous_event_hash", "") != previous):
                raise ProvenanceError("Existing provenance ledger failed integrity checks.")
            previous = claimed
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            if isinstance(exc, ProvenanceError):
                raise
            raise ProvenanceError("Existing provenance ledger is malformed.") from exc
    return previous

def _canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def _digest_file(path: Path) -> tuple[str, int, os.stat_result]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ProvenanceError("Evidence file could not be opened safely.") from exc
    digest = hashlib.sha256()
    size = 0
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise ProvenanceError("Evidence path must be a regular file.")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
                size += len(chunk)
        after = os.fstat(fd)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns
        ) or size != after.st_size:
            raise ProvenanceError("Evidence file changed while it was being hashed.")
        return digest.hexdigest(), size, after
    finally:
        os.close(fd)

def _safe_artifact(root: Path, value: str | Path) -> tuple[Path, str]:
    """Resolve an evidence file without traversing any symlink component."""
    raw = Path(value)
    if not str(value):
        raise ProvenanceError("Evidence path must not be empty.")
    if any(part == ".." for part in raw.parts):
        raise ProvenanceError("Evidence paths may not contain parent traversal.")
    candidate = raw if raw.is_absolute() else root / raw
    candidate = Path(os.path.abspath(candidate))
    try:
        relative = candidate.relative_to(root)
    except ValueError as exc:
        raise ProvenanceError("Evidence file must be inside the evidence root.") from exc
    if not relative.parts:
        raise ProvenanceError("Evidence path must identify a file.")
    current = root
    for part in relative.parts:
        current = current / part
        try:
            metadata = current.lstat()
        except OSError as exc:
            raise ProvenanceError("Evidence path could not be inspected safely.") from exc
        if stat.S_ISLNK(metadata.st_mode):
            raise ProvenanceError("Symbolic-link evidence paths are not accepted.")
    resolved = current.resolve(strict=True)
    if resolved != current or not stat.S_ISREG(current.stat().st_mode):
        raise ProvenanceError("Evidence path must identify a regular file without symlinks.")
    return current, relative.as_posix()

def record_evidence_event(
    evidence_root: str | Path,
    files: Iterable[str | Path],
    manifest_path: str | Path,
    *,
    event_type: str,
    details: dict | None = None,
) -> dict:
    """Append one hash-linked event with hashes for every supplied original file."""
    supplied_root = Path(evidence_root)
    if supplied_root.is_symlink():
        raise ProvenanceError("Evidence root must not be a symbolic link.")
    root = supplied_root.resolve(strict=True)
    supplied_manifest = Path(manifest_path)
    if supplied_manifest.is_symlink():
        raise ProvenanceError("Provenance ledger must not be a symbolic link.")
    manifest = supplied_manifest.resolve()
    if manifest == root or root in manifest.parents:
        raise ProvenanceError("Keep the provenance ledger outside the evidence root.")
    kind = str(event_type or "").strip().upper()
    if not re.fullmatch(r"[A-Z][A-Z0-9_]{0,47}", kind):
        raise ProvenanceError("Event type must be a short uppercase identifier.")
    if not isinstance(details or {}, dict):
        raise ProvenanceError("Event details must be an object.")
    if isinstance(files, (str, bytes, bytearray)):
        raise ProvenanceError("Evidence files must be an iterable of paths, not a string.")
    artifacts = []
    for value in files:
        path, relative = _safe_artifact(root, value)
        digest, size, metadata = _digest_file(path)
        artifacts.append({
            "path": relative,
            "sha256": digest,
            "size_bytes": size,
            "source_mtime_ns": metadata.st_mtime_ns,
        })
    if len({item["path"] for item in artifacts}) != len(artifacts):
        raise ProvenanceError("Duplicate evidence paths are not accepted.")
    safe_details = {}
    for key, value in (details or {}).items():
        key_text = str(key)
        if not key_text or len(key_text) > 80 or _SENSITIVE_KEY.search(key_text):
            raise ProvenanceError("Chronology keys must be short and must not identify credentials.")
        if key_text in safe_details:
            raise ProvenanceError("Chronology keys must be unique after string conversion.")
        if not isinstance(value, (str, int, float, bool)) and value is not None:
            raise ProvenanceError("Chronology details must contain scalar values only.")
        if isinstance(value, float) and not math.isfinite(value):
            raise ProvenanceError("Chronology numeric values must be finite.")
        if isinstance(value, str) and _SENSITIVE_VALUE.search(value):
            raise ProvenanceError("Credential-bearing or query-string chronology values are not accepted.")
        safe_details[key_text] = value if not isinstance(value, str) else value[:500]
    manifest.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(manifest, os.O_CREAT | os.O_APPEND | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ProvenanceError("Provenance ledger must be a regular file.")
        fcntl.flock(fd, fcntl.LOCK_EX)
        with os.fdopen(os.dup(fd), "rb") as reader:
            existing = reader.read().splitlines()
        previous = _ledger_tip(existing)
        event = {
            "sequence": len(existing) + 1,
            "recorded_at_utc": datetime.now(timezone.utc).isoformat(),
            "event_type": kind,
            "details": safe_details,
            "artifacts": artifacts,
            "previous_event_hash": previous,
        }
        event["event_hash"] = hashlib.sha256(_canonical(event)).hexdigest()
        payload = _canonical(event) + b"\n"
        remaining = memoryview(payload)
        while remaining:
            written = os.write(fd, remaining)
            if written <= 0:
                raise ProvenanceError("Could not append the complete provenance event.")
            remaining = remaining[written:]
        os.fsync(fd)
        return event
    finally:
        os.close(fd)

def verify_provenance(evidence_root: str | Path, manifest_path: str | Path) -> dict:
    """Verify ledger structure, hash chain, and each referenced file's SHA-256."""
    supplied_root = Path(evidence_root)
    if supplied_root.is_symlink():
        raise ProvenanceError("Evidence root must not be a symbolic link.")
    root = supplied_root.resolve(strict=True)
    supplied_manifest = Path(manifest_path)
    if supplied_manifest.is_symlink():
        raise ProvenanceError("Provenance ledger must not be a symbolic link.")
    manifest = supplied_manifest.resolve()
    if manifest == root or root in manifest.parents:
        raise ProvenanceError("Keep the provenance ledger outside the evidence root.")
    try:
        fd = os.open(manifest, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ProvenanceError("Provenance ledger must be a regular file.")
            with os.fdopen(fd, "r", encoding="utf-8", closefd=False) as stream:
                lines = stream.read().splitlines()
        finally:
            os.close(fd)
    except OSError as exc:
        raise ProvenanceError("Provenance ledger could not be read safely.") from exc

    issues = []
    if not lines:
        issues.append({"line": 0, "status": "EMPTY_LEDGER"})
    previous = ""
    verified_events = 0
    verified_artifacts = 0
    for number, line in enumerate(lines, 1):
        try:
            event = json.loads(line)
            if not isinstance(event, dict):
                raise ValueError("event must be an object")
            claimed = event.pop("event_hash", None)
            if not isinstance(claimed, str) or not re.fullmatch(r"[0-9a-f]{64}", claimed):
                raise ValueError("event hash is malformed")
            expected = hashlib.sha256(_canonical(event)).hexdigest()
            if claimed != expected:
                issues.append({"line": number, "status": "LEDGER_HASH_MISMATCH"})
            sequence = event.get("sequence")
            if type(sequence) is not int or sequence != number:
                issues.append({"line": number, "status": "LEDGER_SEQUENCE_MISMATCH"})
            if event.get("previous_event_hash", "") != previous:
                issues.append({"line": number, "status": "LEDGER_CHAIN_MISMATCH"})
            artifacts = event.get("artifacts")
            if not isinstance(artifacts, list):
                raise ValueError("artifacts must be a list")
            previous = claimed
            verified_events += 1
            for artifact in artifacts:
                if not isinstance(artifact, dict):
                    issues.append({"line": number, "status": "MALFORMED_ARTIFACT"})
                    continue
                artifact_path = artifact.get("path")
                artifact_hash = artifact.get("sha256")
                artifact_size = artifact.get("size_bytes")
                if (not isinstance(artifact_path, str) or not artifact_path
                        or not isinstance(artifact_hash, str)
                        or not re.fullmatch(r"[0-9a-f]{64}", artifact_hash)
                        or type(artifact_size) is not int or artifact_size < 0):
                    issues.append({"line": number, "path": str(artifact_path)[:500],
                                   "status": "MALFORMED_ARTIFACT"})
                    continue
                try:
                    path, relative = _safe_artifact(root, artifact_path)
                    digest, size, _ = _digest_file(path)
                    if relative != artifact_path or digest != artifact_hash or size != artifact_size:
                        issues.append({"line": number, "path": artifact_path,
                                       "status": "ARTIFACT_MISMATCH"})
                    else:
                        verified_artifacts += 1
                except (OSError, ValueError, KeyError, TypeError, ProvenanceError):
                    issues.append({"line": number, "path": artifact_path,
                                   "status": "ARTIFACT_UNAVAILABLE_OR_UNSAFE"})
        except (ValueError, KeyError, TypeError, AttributeError):
            issues.append({"line": number, "status": "MALFORMED_EVENT"})
    return {
        "status": "VERIFIED" if not issues else "INTEGRITY_FAILURE",
        "events_checked": verified_events,
        "artifacts_verified": verified_artifacts,
        "issues": issues,
    }
