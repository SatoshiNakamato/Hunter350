"""Legacy lead persistence; only the evidence pipeline may send report alerts."""
from __future__ import annotations

import fcntl
import json
import os
from datetime import UTC, datetime

from .redaction import redact, redact_url
from .scope import ScopedAsset, url_is_in_scope


def report_candidate(*, title: str, target: str, description: str,
                     evidence: str, scope_asset: ScopedAsset,
                     confidence: str = "medium",
                     poc_steps: str = "Manual reproduction steps are not yet established.") -> dict:
    """Persist a scope-bound lead without pausing research or sending an unproven alert."""
    if not scope_asset.eligible_for_submission:
        raise ValueError("Candidate asset is not eligible for submission.")
    if not url_is_in_scope(target, scope_asset):
        raise ValueError("Candidate URL is not inside the supplied structured scope asset.")
    os.makedirs("data", mode=0o700, exist_ok=True)
    item = {
        "title": redact(title), "target": redact_url(target),
        "description": redact(description), "evidence": redact(evidence),
        "poc_steps": redact(poc_steps), "confidence": confidence,
        "status": "LEAD_NOT_PROVEN — EVIDENCE_PIPELINE_REQUIRED",
        "proof_status": "NOT_PROVEN", "alert_sent": False,
        "program": scope_asset.program_handle,
        "scope_reference": scope_asset.scope_reference,
        "observed_at": datetime.now(UTC).isoformat(),
    }
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open("data/findings.jsonl", flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8", closefd=False) as handle:
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                handle.write(json.dumps(item, sort_keys=True) + "\n")
                handle.flush()
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)
    return item
