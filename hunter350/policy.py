"""Fail-closed interpretation of program automation permissions."""
from __future__ import annotations

import re

PROHIBITED = (
    r"no automated (?:scanning|testing|tools)",
    r"automated (?:scanning|testing|tools).{0,120}(?:prohibited|not allowed|not permitted|forbidden)",
    r"(?:prohibited|not allowed|not permitted|forbidden).{0,120}automated (?:scanning|testing|tools)",
    r"do not use automated (?:scanners|tools)",
    r"\bmanual(?:ly)?\s+(?:security )?testing\s+only\b",
    r"\bmanual\s+validation\s+only\b",
)
PRIOR_APPROVAL = (
    r"prior (?:written )?approval.{0,120}(?:automated|security testing|scanning)",
    r"(?:automated|security) testing.{0,120}(?:prior approval|permission required)",
    r"must (?:request|obtain|receive).{0,80}(?:permission|approval).{0,80}(?:testing|scanning)",
    r"contact.{0,80}(?:before|prior to).{0,80}(?:testing|scanning)",
)
# Broad permission is deliberately limited to explicit automated security
# testing. A statement that permits scanners is a narrower authorization.
EXPLICIT_PERMISSION = (
    r"automated (?:security )?testing (?:is )?(?:permitted|allowed)",
    r"(?:permitted|allowed) to use automated testing",
    r"automation (?:is )?(?:permitted|allowed) within (?:the )?(?:defined )?scope",
)
SCANNING_PERMISSION = (
    r"\bautomated scanning only\b",
    r"automated scanning (?:is )?(?:permitted|allowed)",
    r"(?:permitted|allowed) to use automated scanning",
    r"automated scanners? (?:are )?(?:permitted|allowed)",
)
# A broad permission sentence can be narrowed by a later qualifier. These
# clauses reduce automation to passive/scanner-only work; they never authorize
# exploit validation merely because a broad phrase appeared elsewhere.
SCANNER_ONLY_RESTRICTIONS = (
    r"\b(?:automated )?scanning only\b",
    r"\bonly automated scanning\b",
    r"\bscanner[- ]only\b",
    r"\bonly (?:passive|non[- ]intrusive|reconnaissance) (?:checks|testing|scanning)\b",
    r"\b(?:passive|non[- ]intrusive|reconnaissance) (?:checks|testing|scanning) only\b",
    r"\b(?:passive|non[- ]intrusive|reconnaissance) only\b",
    r"\bno (?:automated )?(?:active|intrusive|exploit(?:ation)?)(?: security)? testing\b",
    r"\b(?:active|intrusive|exploit(?:ation)?) testing (?:is )?(?:prohibited|not allowed|not permitted|forbidden)\b",
    r"\bno automated exploitation\b",
    r"\bautomated exploitation (?:is )?(?:prohibited|not allowed|not permitted|forbidden)\b",
    r"\bdo not (?:perform|conduct|run) (?:automated )?(?:active|intrusive|exploit(?:ation)?) testing\b",
    r"(?:prior approval|permission required).{0,120}(?:active|exploit|intrusive) testing",
)
# A numeric scanner rate limit is permission for rate-limited reconnaissance only.
# It must never be promoted to permission for active exploit validation.
SCANNER_LIMIT_PERMISSION = (
    r"\bscanners?\b.{0,180}\bconfigured\b.{0,100}\bnot send more than\s+\d+(?:\.\d+)?\s+requests?\s+per\s+second\b",
    r"\bscanners?\b.{0,180}\bconfigured\b.{0,100}\b(?:send no more than|not exceed|at most)\s+\d+(?:\.\d+)?\s+requests?\s+per\s+second\b",
    r"\bscanners?\b.{0,100}\blimited to\s+\d+(?:\.\d+)?\s+requests?\s+per\s+second\b",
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
        if any(re.search(p, text) for p in SCANNER_ONLY_RESTRICTIONS):
            return "AUTOMATED_SCANNING_ALLOWED"
        return "AUTOMATION_ALLOWED"
    if (any(re.search(p, text) for p in SCANNING_PERMISSION)
            or any(re.search(p, text) for p in SCANNER_LIMIT_PERMISSION)):
        return "AUTOMATED_SCANNING_ALLOWED"
    return "POLICY_PERMISSION_UNCLEAR"



def activity_policy_allows(
    program_policy: str, asset_instruction: str = "", *, activity: str,
) -> bool:
    """Evaluate one operation without turning policy labels into research-wide gates.

    Passive scope-bound recon continues unless automation is explicitly prohibited
    or prior approval is required. Scanner and active-validation lanes require
    their respective explicit permissions. Scope inventory and researcher-owned
    fixtures do not send requests to program assets.
    """
    selected = str(activity or "").strip().lower()
    if selected in {"scope_inventory", "owned_fixture"}:
        return True
    if selected == "account_creation":
        from .account_access import signup_permission_status
        return signup_permission_status(
            program_policy, asset_instruction,
        ) == "ACCOUNT_CREATION_EXPLICITLY_ALLOWED"
    status = asset_automation_policy_status(asset_instruction, program_policy)
    if selected == "passive_recon":
        return status not in {"AUTOMATION_PROHIBITED", "PRIOR_APPROVAL_REQUIRED"}
    if selected == "scanner":
        return status in {"AUTOMATION_ALLOWED", "AUTOMATED_SCANNING_ALLOWED"}
    if selected == "active_validation":
        return status == "AUTOMATION_ALLOWED"
    raise ValueError(f"Unsupported policy activity: {selected}")


def asset_automation_policy_status(instruction: str, program_policy: str) -> str:
    """Apply asset restrictions without ever broadening the program permission."""
    program_status = automation_policy_status(program_policy)
    text = str(instruction or "").strip()
    if not text:
        return program_status
    asset_status = automation_policy_status(text)

    # An explicit asset-level prohibition always narrows the activity,
    # including when the program-level policy text is missing or ambiguous.
    if asset_status in {"AUTOMATION_PROHIBITED", "PRIOR_APPROVAL_REQUIRED"}:
        return asset_status

    # An asset note that sounds permissive cannot broaden an unclear program.
    if program_status in {
        "AUTOMATION_PROHIBITED", "PRIOR_APPROVAL_REQUIRED",
        "POLICY_PERMISSION_UNCLEAR", "POLICY_MISSING",
    }:
        return program_status

    # Scanner-only program permission remains recon-only even if an asset note
    # contains a broader automated-testing phrase.
    if program_status == "AUTOMATED_SCANNING_ALLOWED":
        if asset_status in {"AUTOMATION_PROHIBITED", "PRIOR_APPROVAL_REQUIRED"}:
            return asset_status
        return "AUTOMATED_SCANNING_ALLOWED"

    # Only an explicitly automation-permitted program can authorize active
    # checks. Asset instructions may narrow it to scanner-only or prohibit it.
    if asset_status in {
        "AUTOMATION_PROHIBITED", "PRIOR_APPROVAL_REQUIRED",
        "AUTOMATED_SCANNING_ALLOWED",
    }:
        return asset_status
    return "AUTOMATION_ALLOWED"
