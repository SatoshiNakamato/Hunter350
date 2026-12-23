"""Legacy lead persistence; only the evidence pipeline may send report alerts."""
from __future__ import annotations

import json
import os
from datetime import UTC, datetime

from .redaction import redact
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
    with open("data/findings.jsonl", "a", encoding="utf-8") as handle:
        handle.write(json.dumps(item, sort_keys=True) + "\n")
    return item
