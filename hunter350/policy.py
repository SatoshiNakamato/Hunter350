"""Conservative interpretation of published program automation terms."""
from __future__ import annotations
import re

PROHIBITED = (
    r"no automated (?:scanning|testing|tools)",
    r"automated (?:scanning|testing|tools).{0,100}(?:prohibited|not allowed|not permitted|forbidden)",
    r"(?:prohibited|not allowed|not permitted|forbidden).{0,100}automated (?:scanning|testing|tools)",
    r"do not use automated (?:scanners|tools)",
)
PRIOR_APPROVAL = (
    r"prior (?:written )?approval.{0,100}(?:automated|security testing|scanning)",
    r"(?:automated|security) testing.{0,100}(?:prior approval|permission required)",
    r"must (?:request|obtain|receive).{0,80}(?:permission|approval).{0,80}(?:testing|scanning)",
    r"contact.{0,80}(?:before|prior to).{0,80}(?:testing|scanning)",
)

def automation_policy_status(policy: str) -> str:
    text = re.sub(r"\s+", " ", str(policy or "")).lower()
    if not text.strip():
        return "POLICY_MISSING"
    if any(re.search(p, text) for p in PROHIBITED):
        return "AUTOMATION_PROHIBITED"
    if any(re.search(p, text) for p in PRIOR_APPROVAL):
        return "PRIOR_APPROVAL_REQUIRED"
    return "NO_EXPLICIT_PROHIBITION_FOUND"
