"""Interpret explicit activity restrictions without requiring positive permission."""
from __future__ import annotations

import re

PROHIBITED = (
    r"no automated (?:scanning|testing|tools?|scanners?)",
    r"\bno automation (?:is )?(?:permitted|allowed|authorized)\b",
    r"automated (?:scanning|testing|tools?|scanners?).{0,120}(?:disallowed|not authorized)",
    r"automated (?:scanners?|tools?|scanning|testing).{0,80}(?:must|should|may) not be (?:used|run|performed|conducted)",
    r"(?:not allowed|not permitted|forbidden|prohibited).{0,80}(?:to use|to run|to perform|to conduct).{0,80}automated (?:scanners?|tools?|scanning|testing)",
    r"(?:mustn't|shouldn't|can't|won't) (?:use|run|perform|conduct) automated (?:scanners?|tools?|scanning|testing)",
    r"(?:must|should|may) not be (?:used|run|performed|conducted).{0,80}automated (?:scanners?|tools?|scanning|testing)",
    r"automated (?:scanning|testing|tools?|scanners?).{0,120}(?:prohibited|not allowed|not permitted|forbidden)",
    r"(?:prohibited|not allowed|not permitted|forbidden).{0,120}(?:automated (?:scanning|testing|tools?|scanners?)|automation)",
    r"automation.{0,60}(?:is )?(?:prohibited|not allowed|not permitted|forbidden)",
    r"(?:(?:do|must|may|should|will) not|cannot) (?:use|run|perform|conduct|employ) automated (?:scanners?|tools?|scanning|testing)",
    r"(?:don't|do not) (?:use|run|perform|conduct) automated (?:scanners?|tools?|scanning|testing)",
    r"\bmanual(?:ly)?\s+(?:security )?testing\s+only\b",
    r"\bmanual\s+validation\s+only\b",
)
PRIOR_APPROVAL = (
    r"prior (?:written )?approval.{0,120}(?:automated|security testing|scanning|active|intrusive)",
    r"(?:automated|security|active|intrusive) testing.{0,120}(?:prior approval|permission required)",
    r"must (?:request|obtain|receive).{0,80}(?:permission|approval).{0,80}(?:testing|scanning)",
    r"contact.{0,80}(?:before|prior to).{0,80}(?:testing|scanning)",
    r"(?:approval|permission) required.{0,120}(?:testing|scanning)",
    r"(?:testing|scanning).{0,80}(?:requires|requires prior).{0,80}(?:approval|permission)",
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
    r"automated scanning tools? .{0,120}\b(?:are )?(?:permitted|allowed)",
    r"(?:permitted|allowed) to use automated scanning",
    r"automated scanners? (?:are )?(?:permitted|allowed)",
)
# A broad permission sentence can be narrowed by a later qualifier. These
# clauses narrow active validation only when the program explicitly says
# active or intrusive testing is restricted.
# Active/intrusive-testing restrictions narrow active validation and
# browser automation, but they do not by themselves prohibit account
# registration the program explicitly permits. The account-creation
# branches therefore veto only on the base restrictions below.
SCANNER_ONLY_BASE_RESTRICTIONS = (
    r"\b(?:automated )?scanning only\b",
    r"\bonly automated scanning\b",
    r"\bscanner[- ]only\b",
    r"\bonly (?:passive|non[- ]intrusive|reconnaissance) (?:checks|testing|scanning)\b",
    r"\b(?:passive|non[- ]intrusive|reconnaissance) (?:checks|testing|scanning) only\b",
    r"\b(?:passive|non[- ]intrusive|reconnaissance) only\b",
)
ACTIVE_TESTING_RESTRICTIONS = (
    r"\bno (?:automated )?(?:active|intrusive)(?: security)? testing\b",
    r"\b(?:active|intrusive) testing (?:is )?(?:prohibited|not allowed|not permitted|forbidden)\b",
    r"\bdo not (?:perform|conduct|run) (?:automated )?(?:active|intrusive) testing\b",
    r"(?:prior approval|permission required).{0,120}(?:active|intrusive) testing",
)
SCANNER_ONLY_RESTRICTIONS = SCANNER_ONLY_BASE_RESTRICTIONS + ACTIVE_TESTING_RESTRICTIONS
# A numeric scanner rate limit is permission for rate-limited reconnaissance only.
# It must never be promoted to permission for active exploit validation.
SCANNER_LIMIT_PERMISSION = (
    r"\bscanners?\b.{0,180}\bconfigured\b.{0,100}\bnot send more than\s+\d+(?:\.\d+)?\s+requests?\s+per\s+(?:second|minute|hour)\b",
    r"\bscanners?\b.{0,180}\bconfigured\b.{0,100}\b(?:send no more than|not exceed|at most)\s+\d+(?:\.\d+)?\s+requests?\s+per\s+(?:second|minute|hour)\b",
    r"\bscanners?\b.{0,100}\blimited to\s+\d+(?:\.\d+)?\s+requests?\s+per\s+(?:second|minute|hour)\b",
    r"\bscanners?\b.{0,100}\bmust not send more than\s+(?:\d+(?:\.\d+)?|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|fifteen|sixteen|seventeen|eighteen|nineteen|twenty)\s+requests?\s+per\s+(?:second|minute|hour)\b",
)


def _strip_negated_prohibition_phrases(text: str) -> str:
    text = re.sub(r"\b(?:automated (?:scanning|testing|tools?|scanners?)|automation)\s+(?:is|are)\s+not\s+(?:explicitly\s+)?(?:prohibited|forbidden|disallowed)\b", " ", text)
    text = re.sub(r"\bno prohibition\s+(?:on|against)\s+(?:automated (?:scanning|testing|tools?|scanners?)|automation)\b", " ", text)
    return text


def _strip_negated_approval_phrases(text: str) -> str:
    negative = re.sub(r"\bno\s+(?:prior\s+)?(?:written\s+)?(?:approval|permission)\s+(?:is\s+)?(?:required|needed|necessary)\b", " ", text)
    negative = re.sub(r"\b(?:prior\s+)?(?:written\s+)?(?:approval|permission)\s+(?:is\s+)?not\s+(?:required|needed|necessary)\b", " ", negative)
    negative = re.sub(r"\b(?:does|do|did)\s+not\s+require\s+(?:prior\s+)?(?:written\s+)?(?:approval|permission)\b", " ", negative)
    negative = re.sub(r"\bno\s+need\s+for\s+(?:prior\s+)?(?:approval|permission)\b", " ", negative)
    return negative


def _prior_approval_required(text: str) -> bool:
    return any(re.search(pattern, _strip_negated_approval_phrases(text)) for pattern in PRIOR_APPROVAL)


def _has_scanner_only_restriction(text: str, *, include_active_testing: bool = True) -> bool:
    normalized = str(text or "").lower()
    for contraction, expanded in (("isn't", "is not"), ("aren't", "are not"),
                                  ("doesn't", "does not"), ("don't", "do not"),
                                  ("mustn't", "must not"), ("shouldn't", "should not"),
                                  ("can't", "cannot"), ("won't", "will not")):
        normalized = normalized.replace(contraction, expanded)
    normalized = _strip_negated_prohibition_phrases(normalized)
    normalized = _strip_negated_approval_phrases(normalized)
    patterns = (SCANNER_ONLY_RESTRICTIONS if include_active_testing
                else SCANNER_ONLY_BASE_RESTRICTIONS)
    return any(re.search(pattern, normalized) for pattern in patterns)

def automation_policy_status(policy: str) -> str:
    # Strip common Markdown emphasis so policy wording can be evaluated consistently.
    text = re.sub(r"[*_`#]", "", str(policy or "").lower())
    for contraction, expanded in (("isn't", "is not"), ("aren't", "are not"),
                                  ("doesn't", "does not"), ("don't", "do not"),
                                  ("mustn't", "must not"), ("shouldn't", "should not"),
                                  ("can't", "cannot"), ("won't", "will not")):
        text = text.replace(contraction, expanded)
    text = re.sub(r"\s+", " ", text)
    if not text.strip():
        return "POLICY_MISSING"
    prohibition_text = _strip_negated_prohibition_phrases(text)
    if any(re.search(p, prohibition_text) for p in PROHIBITED):
        return "AUTOMATION_PROHIBITED"
    if _prior_approval_required(text):
        return "PRIOR_APPROVAL_REQUIRED"
    if any(re.search(p, text) for p in EXPLICIT_PERMISSION):
        if _has_scanner_only_restriction(text):
            return "AUTOMATED_SCANNING_ALLOWED"
        return "AUTOMATION_ALLOWED"
    if (any(re.search(p, text) for p in SCANNING_PERMISSION)
            or any(re.search(p, text) for p in SCANNER_LIMIT_PERMISSION)):
        return "AUTOMATED_SCANNING_ALLOWED"
    return "POLICY_PERMISSION_UNCLEAR"



def _operator_autonomous_testing_granted() -> bool:
    """Read the operator's standing in-scope autonomy grant without weakening program bans."""
    try:
        from .registration import operator_authorization
        authorization = operator_authorization()
    except Exception:  # noqa: BLE001 - absent or unreadable authorization stays closed
        return False
    grants = {
        str(value).strip().lower()
        for value in (authorization or {}).get("grants", [])
        if isinstance(value, str)
    }
    return (
        isinstance(authorization, dict)
        and authorization.get("scope") == "all_in_scope_targets"
        and "autonomous_testing" in grants
    )



_ACCOUNT_ACTIVITY_RE = re.compile(
    r"\b(?:account|registration|sign.?up|creation|creating|registering)\b")
_ACTIVE_TESTING_MARKER_RE = re.compile(r"\b(?:active|intrusive)\b")
_MULTIPLE_MARKER_RE = re.compile(r"\b(?:multiple|more than one|two|2|several)\b")
# Prior approval scoped to account creation itself. Sentences scoped to
# multiple accounts are excluded: their written-authorization handling
# lives in the signup classifier (account_creation_limit), which already
# conditions the second account without prohibiting the first.
_ACCOUNT_PRIOR_APPROVAL_RES = (
    r"(?:prior|written)\s+(?:approval|permission|authorization|authorisation|consent)\b[^.]{0,80}?\b(?:account|registration|sign.?up|creating|registering)\b",
    r"(?:approval|permission|authorization|authorisation|consent)\s+(?:is\s+)?(?:required|needed|necessary|must be obtained)\b[^.]{0,80}?\b(?:account|registration|sign.?up|creating|registering)\b",
    r"(?:creating|registering|account creation|account registration|sign.?up)[^.]{0,60}?\b(?:requires?|needs?)\b[^.]{0,40}?\b(?:approval|permission|authorization|authorisation|consent)\b",
    r"(?:must|shall|need to|required to)\s+(?:obtain|have|receive|get|request)\b[^.]{0,40}?\b(?:approval|permission|authorization|authorisation|consent)\b[^.]{0,60}?\b(?:account|registration|sign.?up|creating|registering)\b",
)
_CONTRACTIONS = (
    ("isn't", "is not"), ("aren't", "are not"), ("doesn't", "does not"),
    ("don't", "do not"), ("mustn't", "must not"), ("shouldn't", "should not"),
    ("can't", "cannot"), ("won't", "will not"),
)


def _registration_prior_approval_required(text: str) -> bool:
    """Prior-approval clauses that actually condition account creation.

    Generic clauses scoped only to active/intrusive testing (and unrelated
    approval rules, such as AI-report acceptance) do not prohibit
    registration the program explicitly permits; clauses scoped to
    automated testing generally, or to account creation itself, do.
    """
    normalized = str(text or "").lower()
    for contraction, expanded in _CONTRACTIONS:
        normalized = normalized.replace(contraction, expanded)
    normalized = re.sub(r"\s+", " ", normalized)
    stripped = _strip_negated_approval_phrases(normalized)
    sentences = stripped.split(".")

    def _sentence_at(position: int) -> str:
        offset = 0
        for sentence in sentences:
            if offset <= position < offset + len(sentence) + 1:
                return sentence
            offset += len(sentence) + 1
        return ""

    for pattern in PRIOR_APPROVAL:
        for match in re.finditer(pattern, stripped):
            sentence = _sentence_at(match.start())
            if (_ACTIVE_TESTING_MARKER_RE.search(sentence)
                    and not _ACCOUNT_ACTIVITY_RE.search(sentence)):
                continue
            return True
    for pattern in _ACCOUNT_PRIOR_APPROVAL_RES:
        for match in re.finditer(pattern, stripped):
            if _MULTIPLE_MARKER_RE.search(_sentence_at(match.start())):
                continue
            return True
    return False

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
        status = asset_automation_policy_status(asset_instruction, program_policy)
        normalized = (
            re.sub(r"[*_`#]", "", str(program_policy or "").lower()) + " "
            + re.sub(r"[*_`#]", "", str(asset_instruction or "").lower())
        )
        return (
            signup_permission_resolved(program_policy, asset_instruction)
            == "ACCOUNT_CREATION_EXPLICITLY_ALLOWED"
            and status != "AUTOMATION_PROHIBITED"
            and not _has_scanner_only_restriction(
                normalized, include_active_testing=False)
            and not _registration_prior_approval_required(normalized)
        )
    if selected == "account_creation_single":
        # One explicitly permitted account: the published policy allows
        # signup but caps or conditions multiple accounts. Broad automation
        # bans, scanner-only/manual-only clauses, and prior approval scoped
        # to account creation still win; unclear wording permits nothing.
        # Restrictions scoped to other activities (active/intrusive testing,
        # AI-report acceptance) do not prohibit permitted registration.
        from .account_access import account_creation_limit
        status = asset_automation_policy_status(asset_instruction, program_policy)
        normalized = (
            re.sub(r"[*_`#]", "", str(program_policy or "").lower()) + " "
            + re.sub(r"[*_`#]", "", str(asset_instruction or "").lower())
        )
        return (
            account_creation_limit(program_policy, asset_instruction) >= 1
            and status != "AUTOMATION_PROHIBITED"
            and not _has_scanner_only_restriction(
                normalized, include_active_testing=False)
            and not _registration_prior_approval_required(normalized)
        )

    status = asset_automation_policy_status(asset_instruction, program_policy)
    if selected == "passive_recon":
        return status not in {"AUTOMATION_PROHIBITED", "PRIOR_APPROVAL_REQUIRED"}
    if selected == "scanner":
        return status in {"AUTOMATION_ALLOWED", "AUTOMATED_SCANNING_ALLOWED"}
    if selected in {"browser_automation", "active_validation"}:
        if status == "AUTOMATION_ALLOWED":
            return True
        # The operator's standing grant removes unnecessary per-action approval
        # gates only on exact in-scope assets. Explicit program/asset bans,
        # prior-approval requirements, and scanner-only clauses always win.
        normalized_policy = re.sub(r"[*_`#]", "", str(program_policy or "").lower())
        normalized_instruction = re.sub(r"[*_`#]", "", str(asset_instruction or "").lower())
        scanner_only = _has_scanner_only_restriction(normalized_policy + " " + normalized_instruction)
        policy_context_supports_research = bool(re.search(
            r"accepts? technical security vulnerabilities|"
            r"only interact with accounts? you own",
            normalized_policy + " " + normalized_instruction,
        ))
        if status == "POLICY_PERMISSION_UNCLEAR":
            return not scanner_only and _operator_autonomous_testing_granted()
        return (
            status == "AUTOMATED_SCANNING_ALLOWED"
            and not scanner_only
            and policy_context_supports_research
            and _operator_autonomous_testing_granted()
        )
    raise ValueError(f"Unsupported policy activity: {selected}")

def asset_automation_policy_status(instruction: str, program_policy: str) -> str:
    """Apply explicit asset restrictions without requiring positive permission."""
    program_status = automation_policy_status(program_policy)
    text = str(instruction or "").strip()
    if not text:
        return program_status
    normalized_asset = re.sub(r"[*_`#]", "", text.lower())
    asset_status = automation_policy_status(normalized_asset)

    # Explicit prohibitions at either level always win.
    if asset_status in {"AUTOMATION_PROHIBITED", "PRIOR_APPROVAL_REQUIRED"}:
        return asset_status
    if program_status in {"AUTOMATION_PROHIBITED", "PRIOR_APPROVAL_REQUIRED"}:
        return program_status

    # Explicit scanner-only wording narrows a broader program grant. A numeric
    # rate ceiling alone is a pacing rule, not an active-testing prohibition.
    if (_has_scanner_only_restriction(normalized_asset)
            or any(re.search(pattern, normalized_asset) for pattern in SCANNING_PERMISSION)):
        return "AUTOMATED_SCANNING_ALLOWED"
    if asset_status == "AUTOMATED_SCANNING_ALLOWED" and program_status != "AUTOMATION_ALLOWED":
        return asset_status

    # An asset note cannot grant broader permission than the program policy.
    if program_status in {"POLICY_PERMISSION_UNCLEAR", "POLICY_MISSING",
                          "AUTOMATED_SCANNING_ALLOWED"}:
        return program_status
    return "AUTOMATION_ALLOWED"
