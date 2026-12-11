"""Fail-closed interpretation of program automation permissions."""
from __future__ import annotations
import re

PROHIBITED = (
    r"no automated (?:scanning|testing|tools)",
    r"automated (?:scanning|testing|tools).{0,120}(?:prohibited|not allowed|not permitted|forbidden)",
    r"(?:prohibited|not allowed|not permitted|forbidden).{0,120}automated (?:scanning|testing|tools)",
    r"do not use automated (?:scanners|tools)",
)
PRIOR_APPROVAL = (
    r"prior (?:written )?approval.{0,120}(?:automated|security testing|scanning)",
    r"(?:automated|security) testing.{0,120}(?:prior approval|permission required)",
    r"must (?:request|obtain|receive).{0,80}(?:permission|approval).{0,80}(?:testing|scanning)",
    r"contact.{0,80}(?:before|prior to).{0,80}(?:testing|scanning)",
)
EXPLICIT_PERMISSION = (
    r"automated (?:security )?testing (?:is )?(?:permitted|allowed)",
    r"automated scanning (?:is )?(?:permitted|allowed)",
    r"(?:permitted|allowed) to use automated (?:testing|scanning|tools)",
    r"automation (?:is )?(?:permitted|allowed) within (?:the )?(?:defined )?scope",
)

def automation_policy_status(policy: str) -> str:
    text = re.sub(r"\s+", " ", str(policy or "")).lower()
    if not text.strip():
        return "POLICY_MISSING"
    if any(re.search(p, text) for p in PROHIBITED):
        return "AUTOMATION_PROHIBITED"
    if any(re.search(p, text) for p in PRIOR_APPROVAL):
        return "PRIOR_APPROVAL_REQUIRED"
    if any(re.search(p, text) for p in EXPLICIT_PERMISSION):
        return "AUTOMATION_ALLOWED"
    return "POLICY_PERMISSION_UNCLEAR"
