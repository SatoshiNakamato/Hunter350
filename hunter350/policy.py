"""Fail-closed interpretation of program automation permissions."""
from __future__ import annotations
import re

PROHIBITED = (
    r"no automated (?:scanning|testing|tools)",
    r"automated (?:scanning|testing|tools).{0,120}(?:prohibited|not allowed|not permitted|forbidden)",
    r"(?:prohibited|not allowed|not permitted|forbidden).{0,120}automated (?:scanning|testing|tools)",
    r"do not use automated (?:scanners|tools)",
    r"\\bmanual(?:ly)?\\s+(?:security )?testing\\s+only\\b",
    r"\\bmanual\\s+validation\\s+only\\b",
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
# A numeric scanner rate limit is permission for rate-limited reconnaissance only.
# It must never be promoted to permission for active exploit validation.
SCANNER_LIMIT_PERMISSION = (
    r"\bscanners?\b.{0,180}\bconfigured\b.{0,100}\bnot send more than\s+\d+(?:\.\d+)?\s+requests?\s+per\s+second\b",
    r"\bscanners?\b.{0,180}\bconfigured\b.{0,100}\b(?:send no more than|not exceed|at most)\s+\d+(?:\.\d+)?\s+requests?\s+per\s+second\b",
)


def automation_policy_status(policy: str) -> str:
    # Strip common Markdown emphasis so policy wording can be evaluated consistently.
    text = re.sub(r"[*_`#]", "", str(policy or "").lower())
    text = re.sub(r"\s+", " ", text)
    if not text.strip():
        return "POLICY_MISSING"
    if any(re.search(p, text) for p in PROHIBITED):
        return "AUTOMATION_PROHIBITED"
    if any(re.search(p, text) for p in PRIOR_APPROVAL):
        return "PRIOR_APPROVAL_REQUIRED"
    if any(re.search(p, text) for p in EXPLICIT_PERMISSION):
        return "AUTOMATION_ALLOWED"
    if any(re.search(p, text) for p in SCANNER_LIMIT_PERMISSION):
        return "AUTOMATED_SCANNING_ALLOWED"
    return "POLICY_PERMISSION_UNCLEAR"


def asset_automation_policy_status(instruction: str, program_policy: str) -> str:
    """Apply explicit asset restrictions while inheriting the program permission otherwise.

    Asset notes often describe unrelated limits (for example, callback ownership)
    rather than restating the whole automation policy. Explicit bans, approval
    requirements, and scanner-only limits still narrow the program permission.
    """
    text = str(instruction or "").strip()
    program_status = automation_policy_status(program_policy)
    if not text:
        return program_status
    asset_status = automation_policy_status(text)
    if asset_status in {
        "AUTOMATION_PROHIBITED", "PRIOR_APPROVAL_REQUIRED",
        "AUTOMATED_SCANNING_ALLOWED", "AUTOMATION_ALLOWED",
    }:
        return asset_status
    return program_status
