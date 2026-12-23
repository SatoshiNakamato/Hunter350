"""Interpret explicit activity restrictions without requiring positive permission."""
from __future__ import annotations

import re

PROHIBITED = (
    r"\bno (?:automated )?(?:scanners?|scanning|automation|testing|tools)\b",
    r"\bautomation (?:is )?(?:prohibited|forbidden|not allowed|not permitted)\b",
    r"\bautomated scanners? (?:are )?(?:prohibited|forbidden|not allowed|not permitted)\b",
    r"\bautomated scanning (?:is )?(?:prohibited|forbidden|not allowed|not permitted)\b",
    r"\b(?:do|does|did|must|should|will) not use automated (?:scanners?|scanning|tools)\b",
    r"\b(?:can not|will not|do not|must not|should not) (?:allow|use|perform|conduct|run) (?:automated )?(?:scanners?|scanning|testing|automation)\b",
    r"\bdo not allow (?:automated )?(?:scanners?|scanning|testing|automation)\b",
    r"\b(?:must|should|will) not (?:perform|conduct|run) automated (?:scanning|testing)\b",
    r"no automated (?:scanning|testing|tools)",
    r"\b(?:scanning|testing) is disallowed\b",
    r"\bdisallowed\b.{0,60}\b(?:scanning|testing|automation)\b",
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
    r"\b(?:active|intrusive) testing\b.{0,100}\b(?:requires|subject to|needs)\b.{0,40}\bprior approval\b",
    r"\bprior approval\b.{0,100}\b(?:active|intrusive) testing\b",
    r"\bscanning\b.{0,100}\b(?:requires|subject to)\b.{0,40}\bprior approval\b",
    r"\b(?:unless|only if|except with|except after)\b.{0,120}\b(?:prior )?(?:written )?(?:approval|permission)\b.{0,80}\b(?:active|intrusive|automated|security )?(?:testing|scanning|automation)\b",
    r"\b(?:active|intrusive|automated) (?:testing|scanning)\b.{0,100}\b(?:unless|only if)\b.{0,80}\b(?:approval|permission)\b",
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
# clauses narrow active validation only when the program explicitly says
# active or intrusive testing is restricted.
SCANNER_ONLY_RESTRICTIONS = (
    r"\b(?:automated )?scanning only\b",
    r"\bonly automated scanning\b",
    r"\bscanner[- ]only\b",
    r"\bonly (?:passive|non[- ]intrusive|reconnaissance) (?:checks|testing|scanning)\b",
    r"\b(?:passive|non[- ]intrusive|reconnaissance) (?:checks|testing|scanning) only\b",
    r"\b(?:passive|non[- ]intrusive|reconnaissance) only\b",
    r"\bno (?:automated )?(?:active|intrusive)(?: security)? testing\b",
    r"\b(?:active|intrusive) testing (?:is )?(?:prohibited|not allowed|not permitted|forbidden)\b",
    r"\bdo not (?:perform|conduct|run) (?:automated )?(?:active|intrusive) testing\b",
    r"(?:prior approval|permission required).{0,120}(?:active|intrusive) testing",
)
# A numeric scanner rate limit is permission for rate-limited reconnaissance only.
# It must never be promoted to permission for active exploit validation.
SCANNER_LIMIT_PERMISSION = (
    r"\bscanners?\b.{0,180}\bconfigured\b.{0,100}\bnot send more than\s+\d+(?:\.\d+)?\s+requests?\s+per\s+second\b",
    r"\bscanners?\b.{0,180}\bconfigured\b.{0,100}\b(?:send no more than|not exceed|at most)\s+\d+(?:\.\d+)?\s+requests?\s+per\s+second\b",
    r"\bscanners?\b.{0,100}\blimited to\s+\d+(?:\.\d+)?\s+requests?\s+per\s+second\b",
)


def _normalize_policy_text(policy: str) -> str:
    """Normalize Markdown, whitespace, and common English contractions."""
    text = re.sub(r"[*_`#]", "", str(policy or "").lower())
    text = text.replace("’", "'")
    for contraction, expanded in (
        (r"\bdon't\b", "do not"),
        (r"\bdoesn't\b", "does not"),
        (r"\bdidn't\b", "did not"),
        (r"\bcan't\b", "can not"),
        (r"\bcannot\b", "can not"),
        (r"\bwon't\b", "will not"),
        (r"\bwouldn't\b", "would not"),
        (r"\bshouldn't\b", "should not"),
        (r"\bmustn't\b", "must not"),
        (r"\bisn't\b", "is not"),
        (r"\baren't\b", "are not"),
    ):
        text = re.sub(contraction, expanded, text)
    return re.sub(r"\s+", " ", text).strip()


def automation_policy_status(policy: str) -> str:
    # Strip common Markdown emphasis and normalize negations before evaluation.
    text = _normalize_policy_text(policy)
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
    """Apply one explicit, activity-specific authorization contract.

    Passive reconnaissance does not perform automated target interaction.
    Scanners require scanner permission; browser automation and active proof
    validation require explicit broad automation permission. Missing or unclear
    policy never authorizes active target interaction or reportable proof.
    """
    selected = str(activity or "").strip().lower()
    if selected in {"exploitation", "private_data_download", "sensitive_data_download"}:
        return False
    if selected == "scope_inventory":
        return True
    if selected == "owned_fixture":
        return True
    if selected == "account_creation":
        from .account_access import signup_permission_resolved
        return signup_permission_resolved(
            program_policy, asset_instruction,
        ) == "ACCOUNT_CREATION_EXPLICITLY_ALLOWED"

    status = asset_automation_policy_status(asset_instruction, program_policy)
    if selected == "passive_recon":
        return status not in {"AUTOMATION_PROHIBITED", "PRIOR_APPROVAL_REQUIRED"}
    if selected == "scanner":
        return status in {"AUTOMATION_ALLOWED", "AUTOMATED_SCANNING_ALLOWED"}
    if selected in {"browser_automation", "active_validation"}:
        return status == "AUTOMATION_ALLOWED"
    raise ValueError(f"Unsupported policy activity: {selected}")

def asset_automation_policy_status(instruction: str, program_policy: str) -> str:
    """Apply explicit asset restrictions without requiring positive permission."""
    program_status = automation_policy_status(program_policy)
    text = str(instruction or "").strip()
    if not text:
        return program_status
    asset_status = automation_policy_status(text)
    normalized_asset = _normalize_policy_text(text)
    asset_scanner_only = any(re.search(pattern, normalized_asset) for pattern in SCANNER_ONLY_RESTRICTIONS)

    # A prior-approval clause limited to active/intrusive testing still
    # permits scanner-only reconnaissance; broader approval gates do not.
    if asset_status == "PRIOR_APPROVAL_REQUIRED" and asset_scanner_only:
        return "AUTOMATED_SCANNING_ALLOWED"

    # Explicit prohibitions at either level always win.
    if asset_status in {"AUTOMATION_PROHIBITED", "PRIOR_APPROVAL_REQUIRED"}:
        return asset_status
    if program_status in {"AUTOMATION_PROHIBITED", "PRIOR_APPROVAL_REQUIRED"}:
        return program_status

    # Scanner-only asset instructions narrow active validation even when the
    # broader program policy is missing or ambiguous.
    if asset_status == "AUTOMATED_SCANNING_ALLOWED" or asset_scanner_only:
        return "AUTOMATED_SCANNING_ALLOWED"

    # An asset note cannot grant broader permission than the program policy.
    if program_status in {"POLICY_PERMISSION_UNCLEAR", "POLICY_MISSING",
                          "AUTOMATED_SCANNING_ALLOWED"}:
        return program_status
    return "AUTOMATION_ALLOWED"
