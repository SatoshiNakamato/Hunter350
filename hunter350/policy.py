"""Interpret explicit activity restrictions without requiring positive permission."""
from __future__ import annotations

import re

PROHIBITED = (
    r"no automated (?:scanning|testing|tools?|scanners?)",
    r"automated (?:scanning|testing|tools?|scanners?).{0,120}(?:prohibited|not allowed|not permitted|forbidden)",
    r"automation.{0,60}(?:is )?(?:prohibited|not allowed|not permitted|forbidden)",
    r"(?:prohibited|not allowed|not permitted|forbidden).{0,120}(?:automated (?:scanning|testing|tools?|scanners?)|automation)",
    r"(?:do|must|may|should) not (?:use|run|perform|conduct|employ) automated (?:scanners?|tools?|scanning|testing)",
    r"\bmanual(?:ly)?\s+(?:security )?testing\s+only\b",
    r"\bmanual\s+validation\s+only\b",
)
PRIOR_APPROVAL = (
    r"prior (?:written )?approval.{0,120}(?:automated|security testing|scanning|active|intrusive)",
    r"(?:automated|security|active|intrusive) testing.{0,120}(?:prior approval|permission required)",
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
    text = re.sub(r"[*_`#]", "", str(policy or "").lower())
    text = text.replace("\u2019", "'")
    for pattern, repl in (
        (r"\bdon't\b", "do not"),
        (r"\bcan't\b", "cannot"),
        (r"\bwon't\b", "will not"),
        (r"\bmustn't\b", "must not"),
        (r"\bshouldn't\b", "should not"),
        (r"\bdisallowed\b", "not allowed"),
        (r"\bimpermissible\b", "not permitted"),
    ):
        text = re.sub(pattern, repl, text)
    return re.sub(r"\s+", " ", text)


def _has_scanner_only_restriction(text: str) -> bool:
    return any(re.search(p, text) for p in SCANNER_ONLY_RESTRICTIONS)


def automation_policy_status(policy: str) -> str:
    text = _normalize_policy_text(policy)
    if not text.strip():
        return "POLICY_MISSING"
    if any(re.search(p, text) for p in PROHIBITED):
        return "AUTOMATION_PROHIBITED"
    if any(re.search(p, text) for p in PRIOR_APPROVAL):
        return "PRIOR_APPROVAL_REQUIRED"
    if _has_scanner_only_restriction(text):
        return "AUTOMATED_SCANNING_ALLOWED"
    if any(re.search(p, text) for p in EXPLICIT_PERMISSION):
        return "AUTOMATION_ALLOWED"
    has_conditional_gate = bool(re.search(r"\b(?:unless|only if|except with)\b", text))
    if any(re.search(p, text) for p in SCANNING_PERMISSION) and not has_conditional_gate:
        return "AUTOMATED_SCANNING_ALLOWED"
    if any(re.search(p, text) for p in SCANNER_LIMIT_PERMISSION) and not has_conditional_gate:
        return "AUTOMATED_SCANNING_ALLOWED"
    return "POLICY_PERMISSION_UNCLEAR"


def activity_policy_allows(
    program_policy: str, asset_instruction: str = "", *, activity: str,
) -> bool:
    """Apply one explicit, activity-specific authorization contract."""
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
    """Apply explicit asset restrictions without ever widening program policy."""
    program_status = automation_policy_status(program_policy)
    text = str(instruction or "").strip()
    if not text:
        return program_status
    norm_asset = _normalize_policy_text(text)
    asset_status = automation_policy_status(text)

    # Explicit prohibitions and prior-approval clauses at either level always win.
    if asset_status in {"AUTOMATION_PROHIBITED", "PRIOR_APPROVAL_REQUIRED"}:
        return asset_status
    if program_status in {"AUTOMATION_PROHIBITED", "PRIOR_APPROVAL_REQUIRED"}:
        return program_status

    # Independent restriction check: asset wording like "Active testing is prohibited.",
    # "Passive only.", "Prior approval required for active testing.", or "Scanner-only."
    # must ALWAYS narrow a broader program permission.
    if _has_scanner_only_restriction(norm_asset) or asset_status == "AUTOMATED_SCANNING_ALLOWED":
        return "AUTOMATED_SCANNING_ALLOWED"

    # An asset note cannot grant broader permission than the program policy.
    if program_status in {"POLICY_PERMISSION_UNCLEAR", "POLICY_MISSING",
                          "AUTOMATED_SCANNING_ALLOWED"}:
        return program_status
    return "AUTOMATION_ALLOWED"
