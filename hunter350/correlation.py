"""Privacy-minimal persistence and correlation for scoped reconnaissance leads.

This module deduplicates observations across scheduled GitHub Actions runs.
It deliberately never upgrades posture observations into vulnerabilities or chains.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from .redaction import redact

DEFAULT_STATE = ".hunter350-state/observations.json"
MAX_RECORDS = 2000


def _safe_url(value: str) -> str:
    try:
        parts = urlsplit(str(value or ""))
        port = parts.port
    except ValueError:
        return "invalid-target"
    if (
        parts.scheme != "https"
        or not parts.hostname
        or "@" in parts.netloc
        or parts.username
        or parts.password
    ):
        return "invalid-target"
    host = parts.hostname.lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    if port and port != 443:
        host += f":{port}"
    # Query strings and fragments may contain secrets or personal data.
    return urlunsplit(("https", host, parts.path or "/", "", ""))


def _fingerprint(program: str, scope_ref: str, url: str, kind: str, detail: str) -> str:
    raw = "\n".join((program, scope_ref, _safe_url(url), kind, redact(detail)))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _load(path: Path) -> dict:
    if not path.exists():
        return {"schema_version": 1, "observations": {}}
    if path.is_symlink():
        raise RuntimeError("Correlation state must not be a symbolic link.")
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError("Correlation state is unreadable; refusing to overwrite it.") from exc
    if not isinstance(state, dict) or state.get("schema_version") != 1 or not isinstance(state.get("observations"), dict):
        raise RuntimeError("Correlation state schema is invalid; refusing to overwrite it.")
    return state


def record_observations(scan_result: dict, path: str | None = None) -> dict:
    state_path = Path(path or os.getenv("HUNTER350_STATE_PATH", DEFAULT_STATE))
    state_path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    lock_path = state_path.with_suffix(state_path.suffix + ".lock")
    lock_fd = os.open(
        lock_path,
        os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        state = _load(state_path)
        now = datetime.now(UTC).isoformat()
        program = str((scan_result.get("program") or {}).get("handle") or "unknown")
        new_items, recurring_items = [], []
        observations = state["observations"]

        for target_result in scan_result.get("observations", []):
            url = _safe_url(target_result.get("url", ""))
            scope_ref = str(target_result.get("scope_reference") or "")
            for item in target_result.get("observations", []):
                kind = str(item.get("type") or "unknown")[:80]
                detail = redact(str(item.get("detail") or ""))[:500]
                key = _fingerprint(program, scope_ref, url, kind, detail)
                existing = observations.get(key)
                if existing:
                    existing["last_seen"] = now
                    existing["seen_count"] = int(existing.get("seen_count", 1)) + 1
                    recurring_items.append(existing)
                else:
                    record = {
                        "fingerprint": key, "program": program,
                        "scope_reference": scope_ref, "target": url,
                        "type": kind, "detail": detail,
                        "first_seen": now, "last_seen": now, "seen_count": 1,
                    }
                    observations[key] = record
                    new_items.append(record)

        # Deterministic bounded state; retain most recently seen observations only.
        if len(observations) > MAX_RECORDS:
            ordered = sorted(observations.items(), key=lambda pair: pair[1].get("last_seen", ""), reverse=True)
            state["observations"] = dict(ordered[:MAX_RECORDS])

        fd, temp_name = tempfile.mkstemp(prefix="observations-", suffix=".tmp", dir=str(state_path.parent))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(state, handle, sort_keys=True, indent=2)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_name, state_path)
        finally:
            if os.path.exists(temp_name):
                os.unlink(temp_name)
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)

    return {
        "new_count": len(new_items),
        "recurring_count": len(recurring_items),
        "total_tracked": len(state["observations"]),
        "new_items": new_items,
        "recurring_items": recurring_items,
    }


def format_correlation_summary(result: dict) -> str:
    lines = [
        "CROSS-RUN CORRELATION SUMMARY",
        f"New observations: {result['new_count']}",
        f"Previously seen observations: {result['recurring_count']}",
        f"Fingerprints retained: {result['total_tracked']}",
        "",
        "Repeated observations are deduplication signals, not proof of a vulnerability.",
        "Co-occurring posture observations are not treated as exploit chains.",
        "A chain can be called validated only when each component and the combined impact have independent, reproducible evidence.",
    ]
    for item in result["new_items"][:20]:
        lines += ["", f"NEW — {item['program']} — {item['target']}",
                  f"{item['type']}: {item['detail']}",
                  f"Scope reference: {item['scope_reference']}"]
    for item in result["recurring_items"][:10]:
        lines += ["", f"REPEATED ({item['seen_count']} runs) — {item['program']} — {item['target']}",
                  f"{item['type']}: {item['detail']}"]
    return "\n".join(lines)
