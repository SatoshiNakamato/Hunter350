"""Tamper-evident evidence-file hashing and research chronology.

The JSONL ledger detects accidental changes and edits to earlier ledger records.
It is not an immutable timestamp authority: retain an independent copy (and the
source-policy and local event timestamps) outside the worker volume for stronger provenance.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path


class ProvenanceError(ValueError):
    """Invalid or unstable evidence/manifest input."""

_MAX_LEDGER_BYTES = 16 * 1024 * 1024
_MAX_LEDGER_EVENTS = 10000
_MAX_ARTIFACTS_PER_EVENT = 100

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
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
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

def _read_ledger(path: Path) -> list[bytes]:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError as exc:
        raise ProvenanceError("Provenance ledger could not be opened safely.") from exc
    try:
        fcntl.flock(fd, fcntl.LOCK_SH)
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ProvenanceError("Provenance ledger must be a single-link regular file.")
        if before.st_size > _MAX_LEDGER_BYTES:
            raise ProvenanceError("Provenance ledger exceeds its configured size limit.")
        with os.fdopen(os.dup(fd), "rb") as reader:
            payload = reader.read(_MAX_LEDGER_BYTES + 1)
        after = os.fstat(fd)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns
        ):
            raise ProvenanceError("Provenance ledger changed while it was being read.")
        if len(payload) > _MAX_LEDGER_BYTES:
            raise ProvenanceError("Provenance ledger exceeds its configured size limit.")
        return payload.splitlines()
    finally:
        os.close(fd)

def _safe_artifact(root: Path, value: str | Path) -> tuple[Path, str]:
    raw = Path(value)
    candidate = raw if raw.is_absolute() else root / raw
    if candidate.is_symlink():
        raise ProvenanceError("Symbolic-link evidence paths are not accepted.")
    resolved = candidate.resolve(strict=True)
    try:
        relative = resolved.relative_to(root)
    except ValueError as exc:
        raise ProvenanceError("Evidence file must be inside the evidence root.") from exc
    if resolved == root:
        raise ProvenanceError("Evidence path must identify a file.")
    return resolved, relative.as_posix()

_JS_MAX_SAFE_INTEGER_DIGITS = "9007199254740991"  # 2**53 - 1
_JSON_NUMBER_RE = re.compile(r"^(-?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?)(\d+))?$")
_MAX_RAW_PRESERVE_BYTES = 4 * 1024 * 1024
_MAX_NUMERIC_EXCURSIONS = 100
_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40,64}$")


def capture_source_version(path: str | Path) -> dict:
    """Record the exact tested source state of an open-source target tree.

    Runs ``git rev-parse HEAD`` and ``git status --porcelain`` (argv form,
    no shell) inside ``path`` and returns a bounded, secret-free record:
    the full commit SHA, the dirty-entry count, and a tested-version label
    derived from that SHA. A moving branch is never described as simply
    the "latest version". This helper never raises: any failure returns
    ``{"available": False, ...}`` with a bounded reason category, so
    evidence collection can degrade explicitly instead of silently.
    """
    record = {
        "available": False,
        "commit_sha": None,
        "dirty_entry_count": None,
        "worktree_clean": None,
        "tested_version_label": "unavailable",
        "reason": "",
    }
    try:
        root = Path(path)
        if not root.is_dir():
            record["reason"] = "not_a_directory"
            return record
        rev = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=root,
            capture_output=True, text=True, timeout=10, check=False,
        )
        sha = (rev.stdout or "").strip().lower()
        if rev.returncode != 0 or not _COMMIT_SHA_RE.fullmatch(sha):
            # Distinguish a real repository with no commit yet (empty
            # repository) from a directory that is not a repository.
            probe = subprocess.run(
                ["git", "rev-parse", "--git-dir"], cwd=root,
                capture_output=True, text=True, timeout=10, check=False,
            )
            record["reason"] = (
                "empty_repository" if probe.returncode == 0
                else "not_a_repository")
            return record
        status = subprocess.run(
            ["git", "status", "--porcelain"], cwd=root,
            capture_output=True, text=True, timeout=10, check=False,
        )
        if status.returncode != 0:
            record["reason"] = "status_unavailable"
            return record
        dirty = sum(1 for line in (status.stdout or "").splitlines() if line.strip())
        record.update({
            "available": True,
            "commit_sha": sha,
            "dirty_entry_count": dirty,
            "worktree_clean": dirty == 0,
            "tested_version_label": sha[:12] + ("+dirty" if dirty else ""),
            "reason": "",
        })
        return record
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        record["reason"] = type(exc).__name__[:60]
        return record


def _assess_numeric_token(value: str) -> str | None:
    """Flagged >JS-safe-range tokens: return the float64-rounded form.

    Returns ``None`` when the token is non-numeric, non-integral, or
    within the JavaScript safe-integer range. Classification is done
    with bounded string arithmetic on the token digits only - never by
    converting arbitrarily large tokens to unbounded Python integers
    or through float (which would silently discard exponent-form
    tokens such as ``1e400`` as infinity). Tokens whose magnitude
    exceeds float64 range return the explicit ``"overflow"``.
    """
    match = _JSON_NUMBER_RE.fullmatch(value)
    if not match:
        return None
    _sign, int_part, frac_part, exp_sign, exp_digits = match.groups()
    frac_part = frac_part or ""
    significant = (int_part + frac_part).lstrip("0")
    if not significant:
        return None  # exact zero in any notation
    if exp_digits is None:
        exponent = 0
    elif len(exp_digits) <= 6:
        exponent = int(exp_digits)
    else:
        # Magnitude beyond any possible digit count in this token:
        # exact classification (integral / digits / overflow) is
        # unchanged by capping here, and no huge int is constructed.
        exponent = len(value) + 400
    if exp_sign == "-":
        exponent = -exponent
    shift = exponent - len(frac_part)  # value = int(significant) * 10**shift
    trailing_zeros = len(significant) - len(significant.rstrip("0"))
    if shift < 0 and trailing_zeros < -shift:
        return None  # non-integral value
    result_digits = len(significant) + shift
    if result_digits < 16:
        return None  # below 10**15, inside the safe range
    if result_digits == 16:
        if shift >= 0:
            result = significant + "0" * shift
        else:
            result = significant[:result_digits]
        if result <= _JS_MAX_SAFE_INTEGER_DIGITS:
            return None  # within 2**53 - 1
    # Outside the safe range. The float64-rounded form is only
    # meaningful while the value is representable; beyond that,
    # report overflow explicitly instead of discarding the token.
    if result_digits > 309:
        return "overflow"
    try:
        return str(int(float(value)))
    except (OverflowError, ValueError):
        return "overflow"


def _collect_large_numeric_ids(value, found: list, depth: int = 0) -> None:
    if depth > 50 or len(found) >= _MAX_NUMERIC_EXCURSIONS:
        return
    if isinstance(value, dict):
        for item in value.values():
            _collect_large_numeric_ids(item, found, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _collect_large_numeric_ids(item, found, depth + 1)
    elif isinstance(value, str):
        # parse_int=str / parse_float=str keep the exact source token.
        # What a float64 consumer (JavaScript Number) would show is
        # returned by the classifier; the original identifier is NOT
        # recoverable from that rounded form, only from ``raw``.
        rounded = _assess_numeric_token(value)
        if rounded is None:
            return
        entry = {"raw": value[:4096], "js_rounded": rounded}
        if len(value) > 4096:
            entry["raw_truncated"] = True
        found.append(entry)


def preserve_raw_response(raw: bytes | str) -> dict:
    """Bind evidence to the exact response bytes before any parsing.

    Returns the SHA-256 and byte length of the original payload exactly as
    received, plus any JSON numeric identifiers whose magnitude exceeds
    the JavaScript safe-integer range (2**53 - 1) preserved as their exact
    source tokens. JavaScript ``Number`` parsing rounds such identifiers
    (9007199254740993 becomes 9007199254740992), so a rounded display value
    must never be treated as proof of the original server-side identifier;
    the ``raw`` token here is the exact representation. Non-JSON payloads
    still get an exact-bytes digest with an empty identifier list. Input
    larger than the bound fails closed with ``ProvenanceError``.
    """
    payload = raw if isinstance(raw, bytes) else str(raw or "").encode("utf-8")
    if len(payload) > _MAX_RAW_PRESERVE_BYTES:
        raise ProvenanceError("Raw response exceeds the preservation bound.")
    found: list = []
    try:
        parsed = json.loads(
            payload.decode("utf-8", errors="strict"),
            parse_int=str, parse_float=str,
        )
    except (UnicodeDecodeError, ValueError):
        parsed = None
    if parsed is not None:
        _collect_large_numeric_ids(parsed, found)
    return {
        "sha256": hashlib.sha256(payload).hexdigest(),
        "byte_length": len(payload),
        "exact_numeric_ids": found,
        "note": (
            "Digest covers the exact bytes as received, before parsing or "
            "transformation; exact_numeric_ids preserves source tokens that "
            "float64/JavaScript Number parsing would round."
        ),
    }


def record_evidence_event(
    evidence_root: str | Path,
    files: Iterable[str | Path],
    manifest_path: str | Path,
    *,
    event_type: str,
    details: dict | None = None,
) -> dict:
    """Append one hash-linked event with hashes for every supplied original file."""
    root_input = Path(evidence_root)
    if root_input.is_symlink():
        raise ProvenanceError("Evidence root must not be a symbolic link.")
    root = root_input.resolve(strict=True)
    if not root.is_dir():
        raise ProvenanceError("Evidence root must be a directory.")
    manifest_input = Path(manifest_path)
    if manifest_input.is_symlink() or not manifest_input.name or manifest_input.name in {".", ".."}:
        raise ProvenanceError("Symbolic-link or invalid provenance ledger paths are not accepted.")
    manifest_parent = manifest_input.parent.resolve()
    manifest_parent.mkdir(parents=True, exist_ok=True)
    manifest = manifest_parent / manifest_input.name
    if manifest == root or root in manifest.parents:
        raise ProvenanceError("Keep the provenance ledger outside the evidence root.")
    kind = str(event_type or "").strip().upper()
    if not kind or len(kind) > 48:
        raise ProvenanceError("A short event type is required.")
    if not isinstance(details or {}, dict):
        raise ProvenanceError("Event details must be an object.")
    artifacts = []
    for value in files:
        if len(artifacts) >= _MAX_ARTIFACTS_PER_EVENT:
            raise ProvenanceError("Evidence event exceeds its artifact count limit.")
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
        key_text = str(key)[:80]
        if _SENSITIVE_KEY.search(key_text):
            raise ProvenanceError("Sensitive credential-like chronology fields are not accepted.")
        if not isinstance(value, (str, int, float, bool)) and value is not None:
            raise ProvenanceError("Chronology details must contain scalar values only.")
        if isinstance(value, str) and _SENSITIVE_VALUE.search(value):
            raise ProvenanceError("Credential-bearing or query-string chronology values are not accepted.")
        safe_details[key_text] = value if not isinstance(value, str) else value[:500]
    flags = (os.O_CREAT | os.O_APPEND | os.O_RDWR
             | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    fd = os.open(manifest, flags, 0o600)
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise ProvenanceError("Provenance ledger must be a single-link regular file.")
        if metadata.st_size > _MAX_LEDGER_BYTES:
            raise ProvenanceError("Provenance ledger exceeds its configured size limit.")
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise ProvenanceError("Provenance ledger must be a single-link regular file.")
        if metadata.st_size > _MAX_LEDGER_BYTES:
            raise ProvenanceError("Provenance ledger exceeds its configured size limit.")
        with os.fdopen(os.dup(fd), "rb") as reader:
            existing_bytes = reader.read(_MAX_LEDGER_BYTES + 1)
        if len(existing_bytes) > _MAX_LEDGER_BYTES:
            raise ProvenanceError("Provenance ledger exceeds its configured size limit.")
        existing = existing_bytes.splitlines()
        if len(existing) >= _MAX_LEDGER_EVENTS:
            raise ProvenanceError("Provenance ledger reached its event count limit.")
        previous = _ledger_tip(existing)
        for raw in existing:
            prior_event = json.loads(raw)
            if (prior_event.get("event_type") == kind
                    and prior_event.get("details") == safe_details
                    and prior_event.get("artifacts") == artifacts):
                return prior_event
        event = {
            "sequence": len(existing) + 1,
            "recorded_at_utc": datetime.now(UTC).isoformat(),
            "event_type": kind,
            "details": safe_details,
            "artifacts": artifacts,
            "previous_event_hash": previous,
        }
        event["event_hash"] = hashlib.sha256(_canonical(event)).hexdigest()
        payload = _canonical(event) + b"\n"
        if len(payload) > 256 * 1024 or metadata.st_size + len(payload) > _MAX_LEDGER_BYTES:
            raise ProvenanceError("Provenance ledger append exceeds its configured size limit.")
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
    """Verify ledger hash chain and each referenced file's current SHA-256."""
    root_input = Path(evidence_root)
    if root_input.is_symlink():
        raise ProvenanceError("Evidence root must not be a symbolic link.")
    root = root_input.resolve(strict=True)
    if not root.is_dir():
        raise ProvenanceError("Evidence root must be a directory.")
    manifest_input = Path(manifest_path)
    if manifest_input.is_symlink() or not manifest_input.name or manifest_input.name in {".", ".."}:
        raise ProvenanceError("Symbolic-link or invalid provenance ledger paths are not accepted.")
    manifest = manifest_input.parent.resolve(strict=True) / manifest_input.name
    if manifest == root or root in manifest.parents:
        raise ProvenanceError("Provenance ledger must be outside the evidence root.")
    try:
        lines = [line.decode("utf-8") for line in _read_ledger(manifest)]
    except UnicodeDecodeError as exc:
        raise ProvenanceError("Provenance ledger is not valid UTF-8.") from exc
    previous = ""
    issues = []
    verified_events = 0
    verified_artifacts = 0
    for number, line in enumerate(lines, 1):
        try:
            event = json.loads(line)
            claimed = event.pop("event_hash")
            expected = hashlib.sha256(_canonical(event)).hexdigest()
            if claimed != expected or event.get("sequence") != number:
                issues.append({"line": number, "status": "LEDGER_HASH_MISMATCH"})
            if event.get("previous_event_hash", "") != previous:
                issues.append({"line": number, "status": "LEDGER_CHAIN_MISMATCH"})
            previous = claimed
            verified_events += 1
            for artifact in event.get("artifacts", []):
                try:
                    path, relative = _safe_artifact(root, artifact["path"])
                    digest, size, _ = _digest_file(path)
                    if relative != artifact["path"] or digest != artifact["sha256"] or size != artifact["size_bytes"]:
                        issues.append({"line": number, "path": artifact.get("path"), "status": "ARTIFACT_MISMATCH"})
                    else:
                        verified_artifacts += 1
                except (OSError, KeyError, TypeError, ProvenanceError):
                    issues.append({"line": number, "path": artifact.get("path"), "status": "ARTIFACT_UNAVAILABLE_OR_UNSAFE"})
        except (ValueError, KeyError, TypeError, AttributeError):
            issues.append({"line": number, "status": "MALFORMED_EVENT"})
    return {
        "status": "VERIFIED" if not issues else "INTEGRITY_FAILURE",
        "events_checked": verified_events,
        "artifacts_verified": verified_artifacts,
        "issues": issues,
    }
