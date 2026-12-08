"""Finding pipeline: persist sanitized evidence, pause, then email researcher."""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from threading import Event

from .alerts import send_alert
from .scope import validate_target

STOP_EVENT = Event()
HALT_FILE = "data/HALT"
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


def report_candidate(*, title: str, target: str, description: str,
                     evidence: str, confidence: str = "medium",
                     poc_steps: str = "Manual reproduction steps are not yet established.") -> dict:
    """Call immediately when a detector sees a credible signal on an approved host."""
    host = validate_target(target)
    STOP_EVENT.set()
    os.makedirs("data", exist_ok=True)
    with open(HALT_FILE, "w", encoding="utf-8") as handle:
        handle.write("Paused after potential finding. Manual review required.\n")
    item = {
        "title": redact(title),
        "target": host,
        "description": redact(description),
        "evidence": redact(evidence),
        "poc_steps": redact(poc_steps),
        "confidence": confidence,
        "status": "POTENTIAL — MANUAL VERIFICATION REQUIRED",
        "observed_at": datetime.now(timezone.utc).isoformat(),
    }
    with open("data/findings.jsonl", "a", encoding="utf-8") as handle:
        handle.write(json.dumps(item, sort_keys=True) + "\n")
    send_alert(item)
    return item
