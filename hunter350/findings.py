"""Legacy lead persistence; only the evidence pipeline may send report alerts."""
from __future__ import annotations

import json
import os
import re
from datetime import UTC, datetime

from .scope import ScopedAsset, url_is_in_scope

SECRET_PATTERNS = [
    (re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s,;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(api[_-]?key\s*[:=]\s*)[^\s,;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(password\s*[:=]\s*)[^\s,;]+"), r"\1[REDACTED]"),
]

def redact(value: str) -> str:
    result = value
    for pattern, replacement in SECRET_PATTERNS:
        result = pattern.sub(replacement, result)
    return result

_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40,64}$")


def _safe_source_version(value) -> dict | None:
    """Keep only a well-formed tested-source record (SHA, dirty count)."""
    if not isinstance(value, dict):
        return None
    sha = str(value.get("commit_sha") or "").strip().lower()
    if not _COMMIT_SHA_RE.fullmatch(sha):
        return None
    try:
        dirty = max(0, min(int(value.get("dirty_entry_count") or 0), 100_000))
    except (TypeError, ValueError):
        dirty = 0
    return {
        "commit_sha": sha,
        "dirty_entry_count": dirty,
        "worktree_clean": dirty == 0,
        "tested_version_label": sha[:12] + ("+dirty" if dirty else ""),
    }


def report_candidate(*, title: str, target: str, description: str,
                     evidence: str, scope_asset: ScopedAsset,
                     confidence: str = "medium",
                     poc_steps: str = "Manual reproduction steps are not yet established.",
                     source_version: dict | None = None) -> dict:
    """Persist a scope-bound lead without pausing research or sending an unproven alert."""
    if not scope_asset.eligible_for_submission:
        raise ValueError("Candidate asset is not eligible for submission.")
    if not url_is_in_scope(target, scope_asset):
        raise ValueError("Candidate URL is not inside the supplied structured scope asset.")
    os.makedirs("data", exist_ok=True)
    item = {
        "title": redact(title), "target": target,
        "description": redact(description), "evidence": redact(evidence),
        "poc_steps": redact(poc_steps), "confidence": confidence,
        "status": "LEAD_NOT_PROVEN — EVIDENCE_PIPELINE_REQUIRED",
        "proof_status": "NOT_PROVEN", "alert_sent": False,
        "program": scope_asset.program_handle,
        "scope_reference": scope_asset.scope_reference,
        "observed_at": datetime.now(UTC).isoformat(),
    }
    tested_source = _safe_source_version(source_version)
    if tested_source is not None:
        item["tested_source_version"] = tested_source
    with open("data/findings.jsonl", "a", encoding="utf-8") as handle:
        handle.write(json.dumps(item, sort_keys=True) + "\n")
    return item


_RETEST_TERMINAL_MARKERS = (
    "RETRACTED", "WITHDRAWN", "RESOLVED", "CLOSED", "REJECTED",
    "DUPLICATE", "NOT_A_BUG", "WONTFIX", "FIXED",
)
RETEST_REVALIDATION_REQUIRED = ("scope", "policy", "rate_limit", "authorization")


def due_retests(items, *, now=None, interval_days: int = 14) -> list[dict]:
    """Open leads/findings whose suggested retest interval has elapsed.

    Advisory scheduling only: a due entry is a reminder to re-examine,
    never permission to retest. Every entry carries
    ``revalidate_before_retest`` because a retest must remain within the
    current scope, policy, rate limits, and authorization (the live
    validator already rechecks those before any probe). Timestamps that
    are missing, unparseable, naive, or in the future fail closed: the
    item is surfaced as due with ``timestamp_unverified`` instead of
    being silently dropped. Terminal statuses (retracted, resolved,
    duplicate, ...) are excluded; weak or informational leads stay
    tracked here without displacing stronger work elsewhere.
    """
    current = now if isinstance(now, datetime) else datetime.now(UTC)
    if current.tzinfo is None:
        current = current.replace(tzinfo=UTC)
    interval = max(1, int(interval_days))
    due = []
    for item in items or []:
        if not isinstance(item, dict):
            continue
        status = str(item.get("status") or "").upper()
        if any(marker in status for marker in _RETEST_TERMINAL_MARKERS):
            continue
        observed_raw = str(item.get("observed_at") or "")[:60]
        observed = None
        unverified = False
        try:
            parsed = datetime.fromisoformat(observed_raw.replace("Z", "+00:00"))
        except ValueError:
            parsed = None
        if parsed is None or parsed.tzinfo is None:
            unverified = True
        else:
            observed = parsed.astimezone(UTC)
            if observed > current:
                unverified = True
                observed = None
        age_days = None if observed is None else (current - observed).days
        if not unverified and (age_days is None or age_days < interval):
            continue
        due.append({
            "title": str(item.get("title") or "")[:200],
            "target": str(item.get("target") or "")[:500],
            "program": str(item.get("program") or "")[:160],
            "status": str(item.get("status") or "")[:120],
            "observed_at": observed_raw,
            "age_days": age_days,
            "timestamp_unverified": unverified,
            "retest_interval_days": interval,
            "revalidate_before_retest": list(RETEST_REVALIDATION_REQUIRED),
            "advisory_only": True,
        })
    due.sort(key=lambda row: (
        0 if row["timestamp_unverified"] else 1,
        -(row["age_days"] or 0),
        row["target"],
    ))
    return due[:500]
