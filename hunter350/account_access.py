"""Program-scoped researcher test-account readiness and safe provisioning policy.

Credentials are program-scoped runtime secrets and, when a vault key is configured,
are imported once into the encrypted persistent vault. This module never logs values.
Generic signup automation is intentionally not attempted: applications require
site-specific adapters and may require human verification or prohibit duplicates.
"""
from __future__ import annotations

import hashlib
import os
import re
from urllib.parse import urlsplit

AUTH_CLASSES = {"authorization", "authentication", "api_exposure", "idor",
                "privilege_escalation", "oauth", "websocket", "csrf"}
TWO_ACCOUNT_CLASSES = {"authorization", "authentication", "idor", "privilege_escalation", "oauth", "websocket"}

_AUTH_CLASS_ALIASES = {
    "auth_bypass": "authentication",
    "authn": "authentication",
    "broken_authentication": "authentication",
    "account_takeover": "authentication",
    "authz": "authorization",
    "access_control": "authorization",
    "broken_access_control": "authorization",
    "object_level_authorization": "authorization",
    "bola": "idor",
    "privesc": "privilege_escalation",
    "priv_esc": "privilege_escalation",
}


def canonical_auth_class(name: str, classes: set[str] | frozenset[str] = AUTH_CLASSES) -> str:
    """Map a check label or compound hint onto the canonical class it exercises.

    Retained leads carry check labels (for example CSRF_TOKEN_REFLECTION) and
    surface hints can be compound (for example csrf-token-reflection); both must
    map onto a canonical entry of ``classes`` for readiness and triage gates to
    recognize them. Returns "" when nothing in the vocabulary is recognized.
    """
    value = str(name or "").strip().lower().replace("-", "_").replace(" ", "_")
    if not value:
        return ""
    if value in classes:
        return value
    alias = _AUTH_CLASS_ALIASES.get(value)
    if alias and alias in classes:
        return alias
    for alias_key, alias_class in sorted(_AUTH_CLASS_ALIASES.items(), key=lambda i: len(i[0]), reverse=True):
        if alias_key in value and alias_class in classes:
            return alias_class
    for canonical in sorted(classes, key=len, reverse=True):
        if canonical in value:
            return canonical
    return ""


def retained_auth_request_tasks(chain_rows=(), lead_rows=(), hint_pairs=()) -> list[dict]:
    """Build canonical authorization task rows from retained research state.

    Chain components, leads, and surface class hints survive upstream task-list
    degradation (for example when selective-AI defers triage); each label is
    canonicalized so account_request_summary recognizes the authorization
    surface. Rows are deduplicated and restricted to https endpoints.
    """
    request_tasks: list[dict] = []
    seen: set[tuple[str, str]] = set()
    candidate: list[tuple[str, str]] = []
    for row in chain_rows or ():
        if isinstance(row, dict):
            candidate.append((str(row.get("class") or ""), str(row.get("endpoint") or "")))
    for row in lead_rows or ():
        if isinstance(row, dict):
            candidate.append((str(row.get("class") or row.get("check") or ""),
                              str(row.get("target") or row.get("endpoint")
                                  or row.get("target_url") or "")))
    for hint, endpoint in hint_pairs or ():
        candidate.append((str(hint), str(endpoint)))
    for raw_class, endpoint in candidate:
        parsed = urlsplit(endpoint)
        if parsed.scheme != "https" or not parsed.netloc:
            continue
        auth_class = canonical_auth_class(raw_class)
        key = (auth_class, endpoint)
        if auth_class and key not in seen:
            seen.add(key)
            request_tasks.append({"class": auth_class, "endpoint": endpoint})
    return request_tasks

def credential_env_names(program_handle: str) -> dict[str, str]:
    raw_handle = str(program_handle or "").strip()
    handle = re.sub(r"[^A-Z0-9]+", "_", raw_handle.upper()).strip("_")[:36].strip("_")
    if not handle:
        raise ValueError("A program handle is required.")
    # Normalization alone collides (for example, "foo-bar" and "foo_bar").
    # Bind every runtime secret namespace to the exact original program handle.
    suffix = hashlib.sha256(raw_handle.lower().encode("utf-8")).hexdigest()[:10].upper()
    prefix = "H350_ACCT_" + handle + "_" + suffix
    return {"account_a": prefix + "_A_TOKEN", "account_b": prefix + "_B_TOKEN",
            "owner": prefix + "_OWNER_TOKEN", "resource_id": prefix + "_RESOURCE_ID",
            "marker": prefix + "_MARKER", "target_template": prefix + "_TARGET_TEMPLATE"}

def account_credentials_status(program_handle: str) -> dict:
    names = credential_env_names(program_handle)
    # Loading may migrate a complete runtime pair and remove its process-env copies.
    vault_a, vault_b = load_program_bearer_tokens(program_handle)
    values = {key: os.getenv(name, "").strip() for key, name in names.items()}
    resource_ready = all(values[key] for key in ("resource_id", "marker", "target_template"))
    vault_ready = bool(vault_a and vault_b and vault_a != vault_b)
    env_ready = bool(not os.getenv("HUNTER350_ACCOUNT_VAULT_KEY", "").strip()
                     and values["account_a"] and values["account_b"]
                     and values["account_a"] != values["account_b"])
    # Present-but-stale sessions are re-verified (and operator secret files
    # imported) so a valid OAuth session never reads as "credentials missing"
    # merely because its last verification aged out of the TTL.
    sso_ready = ensure_sso_sessions_verified(program_handle)
    two_credentials_ready = env_ready or vault_ready or sso_ready
    owner_credentials_ready = bool(values["owner"])
    two_ready = bool(two_credentials_ready and resource_ready)
    owner_ready = bool(owner_credentials_ready and resource_ready)
    return {"program_scoped_two_account_ready": two_ready,
            "program_scoped_one_account_ready": owner_ready,
            "program_scoped_two_account_credentials_ready": two_credentials_ready,
            "program_scoped_one_account_credentials_ready": owner_credentials_ready,
            "sso_sessions_ready": sso_ready,
            "sso_sessions_present": sso_sessions_present(program_handle),
            "distinct_accounts": env_ready or vault_ready or sso_ready,
            "encrypted_vault_ready": vault_ready,
            "owned_synthetic_resource_ready": resource_ready,
            "configured_secret_names": [names[key] for key, value in values.items() if value],
            "required_secret_names": names}

def load_program_bearer_tokens(program_handle: str) -> tuple[str, str]:
    names = credential_env_names(program_handle)
    a = os.getenv(names["account_a"], "").strip()
    b = os.getenv(names["account_b"], "").strip()
    vault_key = os.getenv("HUNTER350_ACCOUNT_VAULT_KEY", "").strip()

    # With a vault key configured, migrate a complete manual token pair into the
    # persistent encrypted vault exactly once. Never mix partial env/vault pairs.
    if vault_key:
        try:
            from .account_vault import AccountVault
            vault = AccountVault()
            existing_a, existing_b = vault.tokens(program_handle)
            if existing_a and existing_b:
                os.environ.pop(names["account_a"], None)
                os.environ.pop(names["account_b"], None)
                return existing_a, existing_b
            if a and b and a != b:
                vault.import_manual_pair(program_handle, a, b)
                imported_a, imported_b = vault.tokens(program_handle)
                if imported_a and imported_b:
                    os.environ.pop(names["account_a"], None)
                    os.environ.pop(names["account_b"], None)
                    return imported_a, imported_b
            # A malformed key, partial vault record, or incomplete pair fails closed.
            return "", ""
        except Exception:  # noqa: BLE001 - fail-closed external boundary; caller records status
            return "", ""

    # Backward-compatible runtime-secret fallback when encrypted vault setup is
    # not enabled. Never mix one environment token with one vault token.
    if a and b and a != b:
        return a, b
    if not a and not b:
        try:
            from .account_vault import load_vault_tokens
            return load_vault_tokens(program_handle)
        except Exception:  # noqa: BLE001 - fail-closed external boundary; caller records status
            return "", ""
    return "", ""


def sso_verification_ttl_seconds() -> int:
    """How long a server-side SSO verification stays usable (default 1h)."""
    try:
        ttl = int(os.getenv("H350_SSO_VERIFY_TTL_SECONDS", "3600"))
    except ValueError:
        ttl = 3600
    return max(60, min(ttl, 86400))


def _vault_session_status(program_handle: str) -> dict | None:
    if not os.getenv("HUNTER350_ACCOUNT_VAULT_KEY", "").strip():
        return None
    try:
        from .account_vault import AccountVault

        return AccountVault().session_status(program_handle)
    except Exception:  # noqa: BLE001 - fail-closed external boundary
        return None


def sso_sessions_present(program_handle: str) -> bool:
    """True when both slots hold some session material (verified or not)."""
    status = _vault_session_status(program_handle)
    return bool(status and status["A"]["present"] and status["B"]["present"])


def sso_sessions_ready(program_handle: str) -> bool:
    """True only for server-verified, fresh, distinct-identity sessions.

    Locally unexpired cookies alone never suffice: each slot must carry a
    VERIFIED validity with a verified identity fingerprint inside the TTL,
    and the two verified identities must differ.
    """
    status = _vault_session_status(program_handle)
    if not status or not status.get("identity_distinct"):
        return False
    import time as _time

    ttl = sso_verification_ttl_seconds()
    now = _time.time()
    for label in ("A", "B"):
        slot = status[label]
        if not slot["present"] or slot["expired"]:
            return False
        if slot["validity"] != "VERIFIED" or not slot["identity_verified"]:
            return False
        verified_epoch = slot.get("verified_epoch", 0.0)
        if not verified_epoch or now - verified_epoch > ttl or verified_epoch > now:
            return False
    return True


# Process-local throttle for failed re-verification attempts: readiness is
# consulted from several production paths per cycle, and an unreachable or
# unconfigured identity endpoint must not turn every consultation into a
# fresh pair of timed-out identity requests.
_SSO_VERIFY_ATTEMPTS: dict[str, float] = {}
_SSO_REVERIFY_MIN_INTERVAL_SECONDS = 30.0


def ensure_sso_sessions_verified(program_handle: str) -> bool:
    """Return readiness, importing and server-verifying sessions if needed.

    Operator secret files (``H350_SSO_ENROLL_FILE_A`` / ``_B``) are imported
    first — the no-terminal Northflank enrollment path — then stored
    sessions are server-verified once when stale. Unchanged files and
    fresh verifications cost no network call. Invalid or unverifiable
    sessions fail closed and are marked in the vault.
    """
    if sso_sessions_ready(program_handle):
        return True
    try:
        from .sso_enrollment import import_configured_sso_files

        import_configured_sso_files(program_handle)
    except Exception:  # noqa: BLE001 - fail-closed external boundary; verify below still runs
        pass
    if sso_sessions_ready(program_handle):
        return True
    if not sso_sessions_present(program_handle):
        return False
    import time as _time

    handle_key = str(program_handle or "")
    now = _time.time()
    last_attempt = _SSO_VERIFY_ATTEMPTS.get(handle_key, 0.0)
    if last_attempt and now - last_attempt < _SSO_REVERIFY_MIN_INTERVAL_SECONDS:
        return False
    _SSO_VERIFY_ATTEMPTS[handle_key] = now
    try:
        from .sso_enrollment import verify_stored_sessions

        verify_stored_sessions(program_handle)
    except Exception:  # noqa: BLE001 - fail-closed external boundary
        return False
    return sso_sessions_ready(program_handle)


def load_program_session_cookies(program_handle: str, url: str = "") -> tuple[str, str]:
    """Return (A, B) Cookie headers scoped to ``url``, failing closed.

    Requires server-verified sessions (see ``sso_sessions_ready``) and a
    destination URL; cookies are selected per destination domain/path/
    expiry/secure rules and never sent outside their scope.
    """
    if not url or not sso_sessions_ready(program_handle):
        return "", ""
    try:
        from .account_vault import AccountVault
        from .sso_enrollment import select_cookie_header

        vault = AccountVault()
        headers = []
        for label in ("A", "B"):
            session = vault.get_session(program_handle, label)
            headers.append(select_cookie_header(session.get("storage_state") or {}, url))
    except Exception:  # noqa: BLE001 - fail-closed external boundary
        return "", ""
    if not headers[0] or not headers[1] or headers[0] == headers[1]:
        return "", ""
    return headers[0], headers[1]


_PROHIBITED_RES = (
    r"(?:account )?(?:registration|sign.?up) (?:is )?(?:not allowed|prohibited|forbidden)",
    r"no account (?:creation|registration|sign.?up)",
    r"(?:account )?(?:creation|registration|sign.?up) (?:is )?(?:not allowed|not permitted|prohibited|forbidden|disabled)",
    r"not (?:a )?permission to (?:create|register|sign.?up for) (?:an? |multiple |test |dummy )*accounts?",
    r"does not (?:authorize|permit|allow) (?:the )?(?:creation|registration|sign.?up for) (?:multiple |test |dummy )*accounts?",
    r"(?:account )?(?:creation|registration|sign.?up) is not authorized",
)
_MULTIPLE_PROHIBITION_RES = (
    r"(?:multiple|multiple test|duplicate) accounts? (?:are )?(?:not allowed|prohibited|forbidden|not permitted)",
    r"one account per (?:person|researcher|user)",
    r"(?:no|do not|must not|cannot|may not|shall not|should not|never) (?:create|register|have|use) (?:multiple |two |2 |several |more than one |test |dummy |duplicate |separate |distinct )*accounts?",
    r"(?:multiple|two|2) accounts? (?:are )?(?:not permitted|not allowed|prohibited|forbidden)",
    r"(?:forbidden|prohibited|disallowed) to (?:create|register) (?:multiple |test |dummy )*accounts?",
    r"(?:only|limited to) (?:one|1|a single) (?:test |dummy )?account",
    r"(?:maximum|max)(?:imum)?(?: of)?\s*(?:one|1)\s+(?:researcher-owned |test |dummy )?accounts?",
    r"(?:up to|no more than|limited to)\s+(?:one|1)\s+(?:researcher-owned |test |dummy )?accounts?",
)
# A permission conditioned on written program authorization is not an
# unconditional allowance: no evidence of that authorization is checked
# here, so fail closed as UNCLEAR for every equivalent phrasing, not only
# the exact hCaptcha wording ("allowed only with written authorization",
# "may create ... only after obtaining written approval", "permitted with
# prior written consent", "if the program approves in writing"). The
# negative lookbehinds keep explicit "does not require written
# authorization" allowances open.
_WRITTEN_AUTHORIZATION_CONDITIONAL_RES = (
    r"(?:only|provided that|subject to|conditionally on|if|after|upon|once|when)[^.]{0,80}?\bwritten (?:authorization|authorisation|approval|consent|permission)\b",
    r"(?:only|provided that|subject to|if|after|upon|once|when)[^.]{0,80}?\bapproves? in writing\b",
    r"(?:permitted|allowed|may|can)[^.]{0,60}?\bwith [^.]{0,30}?written (?:authorization|authorisation|approval|consent|permission)\b",
    # Requirement statements in their own sentence ("Written authorization
    # is required before ...", "must obtain written authorization first",
    # "must be obtained before creating them") condition any allowance
    # elsewhere in the policy just as much.
    r"\bwritten (?:authorization|authorisation|approval|consent|permission) (?:is )?(?:required|necessary|needed|mandatory|must be obtained)\b",
    r"(?:must|shall|need to|required to) (?:obtain|have|receive|get) (?:prior )?written (?:authorization|authorisation|approval|consent|permission)\b",
    r"(?<!not )(?<!never )(?<!no )\brequires? (?:prior )?written (?:authorization|authorisation|approval|consent|permission)\b",
    r"(?<!not )(?<!never )(?<!no )\brequiring (?:prior )?written (?:authorization|authorisation|approval|consent|permission)\b",
    r"register for more than one account[^.]{0,80}?without written authorization",
)
_SIGNUP_PERMITTED_RE = (
    r"(?:account )?(?:registration|sign.?up|creation) (?:is |are |)(?:explicitly |)(?:permitted|allowed|enabled)"
)
_MULTIPLE_PERMITTED_RE = (
    r"(?:multiple|two|2|several|more than one) (?:test |dummy |separate |distinct )*accounts? (?:are |is |)(?:permitted|allowed|supported)"
)
_COMBINED_MULTIPLE_RES = (
    r"(?:may|can|are allowed to|are permitted to|feel free to) (?:create|register|sign.?up(?: for)?) (?:an? |the |)(?:test |dummy |separate |distinct |multiple |two |2 |several )+accounts?",
    r"(?:multiple|two|2|several|more than one) (?:test |dummy |separate |distinct )*accounts? (?:may|can) be (?:created|registered|used)",
    r"(?:creating|registering) (?:multiple|two|2|several|test|dummy|separate|distinct) accounts? (?:is |are |)(?:permitted|allowed|fine|ok|okay|supported|encouraged)",
    r"(?:you|researchers?|testers?) (?:may|can) (?:create|register|use|have) (?:multiple|two|2|several|separate|distinct|test|dummy) accounts?",
)
# Conservative explicit single-account permission phrasings. The trailing
# word boundary keeps plural "accounts" (a multiple-account statement)
# from matching, and every pattern requires an explicit permission verb.
_SINGLE_PERMITTED_RES = (
    r"(?:you|researchers?|testers?) (?:may|can) (?:create|register|sign ?up for) (?:up to |at most )?(?:one|1|an|a) (?:test |dummy |researcher-owned |separate |distinct )*account\b",
    r"(?:creating|registering|signing ?up for) (?:a|an|one) (?:test |dummy )*account (?:is )?(?:permitted|allowed|fine|ok|okay|supported|encouraged)\b",
    r"(?:a|an|one) (?:test |dummy )?account (?:may|can) be (?:created|registered)\b",
)
_MULTIPLE_MARKER_RE = r"\b(?:multiple|more than one|two|2|several|duplicate)\b"


def _normalized_policy_text(program_policy: str, asset_instruction: str = "") -> str:
    text = re.sub(r"[*_#]", "", (str(program_policy or "") + " " + str(asset_instruction or "")).lower())
    return re.sub(r"\s+", " ", text)


def _explicit_multiple_permission(text: str) -> bool:
    signup = re.search(_SIGNUP_PERMITTED_RE, text)
    multiple = re.search(_MULTIPLE_PERMITTED_RE, text)
    combined = any(re.search(pattern, text) for pattern in _COMBINED_MULTIPLE_RES)
    return bool((signup and multiple) or combined)


def _explicit_single_permission(text: str) -> bool:
    if re.search(_SIGNUP_PERMITTED_RE, text):
        return True
    return any(re.search(pattern, text) for pattern in _SINGLE_PERMITTED_RES)


def _written_authorization_scope(text: str) -> tuple[bool, bool]:
    """Return (conditions_single_signup, conditions_multiple_accounts).

    A written-authorization clause scoped to multiple accounts (the
    hCaptcha pattern) must not misclassify an explicitly permitted single
    account, while a clause conditioning signup itself permits nothing.
    """
    conditions_single = False
    conditions_multiple = False
    sentences = text.split(".")
    for pattern in _WRITTEN_AUTHORIZATION_CONDITIONAL_RES:
        for match in re.finditer(pattern, text):
            sentence = ""
            position = 0
            for candidate in sentences:
                if position <= match.start() < position + len(candidate) + 1:
                    sentence = candidate
                    break
                position += len(candidate) + 1
            if re.search(_MULTIPLE_MARKER_RE, sentence):
                conditions_multiple = True
            else:
                conditions_single = True
    return conditions_single, conditions_multiple


def operator_account_cap() -> int:
    """Operator-controlled per-program account ceiling, hard-capped at 2.

    The cap may only lower the number of accounts (explicit operator
    setting); it can never raise it above two, and program permission
    remains the binding constraint regardless of this setting.
    """
    raw = os.getenv("HUNTER350_MAX_ACCOUNTS_PER_PROGRAM", "").strip()
    if not raw:
        return 2
    try:
        value = int(raw)
    except ValueError:
        return 1  # malformed operator input fails to the conservative bound
    return max(0, min(2, value))


def account_creation_limit(program_policy: str, asset_instruction: str = "") -> int:
    """How many researcher accounts the published policy permits creating.

    2 when multiple accounts are explicitly allowed, 1 when signup is
    explicitly permitted but multiple accounts are capped or conditioned
    on written authorization, 0 when signup is prohibited, conditioned on
    written authorization, or not explicitly permitted at all. The result
    is additionally bounded by the operator cap (hard maximum 2).
    Prohibitions always win; unclear wording permits nothing.
    """
    text = _normalized_policy_text(program_policy, asset_instruction)
    if any(re.search(pattern, text) for pattern in _PROHIBITED_RES):
        return 0
    conditions_single, conditions_multiple = _written_authorization_scope(text)
    if conditions_single:
        return 0
    if _explicit_multiple_permission(text) and not conditions_multiple:
        program_limit = 2
    elif _explicit_single_permission(text):
        program_limit = 1
    else:
        return 0
    return min(program_limit, operator_account_cap())


def written_authorization_required(program_policy: str, asset_instruction: str = "") -> bool:
    """True when any written-authorization condition appears in the policy."""
    conditions_single, conditions_multiple = _written_authorization_scope(
        _normalized_policy_text(program_policy, asset_instruction))
    return conditions_single or conditions_multiple


def signup_permission_status(
    program_policy: str,
    asset_instruction: str = "",
    *,
    requires_multiple_accounts: bool = False,
) -> str:
    """Fail closed, distinguishing single-account signup from multi-account permission."""
    text = _normalized_policy_text(program_policy, asset_instruction)
    if any(re.search(p, text) for p in _PROHIBITED_RES):
        return "ACCOUNT_CREATION_PROHIBITED"
    # These general multi-account limits apply whenever the policy text contains
    # them. The hCaptcha written-authorization clause is narrower: it blocks a
    # workflow that needs multiple accounts, without misclassifying a single
    # account as prohibited.
    if any(re.search(p, text) for p in _MULTIPLE_PROHIBITION_RES):
        return "ACCOUNT_CREATION_PROHIBITED"
    if requires_multiple_accounts and re.search(
        r"register for more than one account.{0,80}without written authorization",
        text,
    ):
        return "ACCOUNT_CREATION_PROHIBITED"

    if any(re.search(pattern, text) for pattern in _WRITTEN_AUTHORIZATION_CONDITIONAL_RES):
        return "ACCOUNT_CREATION_PERMISSION_UNCLEAR"

    if _explicit_multiple_permission(text):
        return "ACCOUNT_CREATION_EXPLICITLY_ALLOWED"
    return "ACCOUNT_CREATION_PERMISSION_UNCLEAR"

def signup_permission_resolved(
    program_policy: str,
    asset_instruction: str = "",
    *,
    requires_multiple_accounts: bool = False,
) -> str:
    """Return only permission established by the current program/asset policy.

    Operator authorization controls whether Hunter350 may attempt provisioning;
    it cannot grant permission on behalf of a manually supplied program. Unclear policy
    therefore remains unclear and published prohibitions always remain binding.
    """
    return signup_permission_status(
        program_policy,
        asset_instruction,
        requires_multiple_accounts=requires_multiple_accounts,
    )

def account_request_summary(program: dict, tasks: list[dict]) -> dict:
    handle = str(program.get("handle") or "").strip()
    if not handle:
        return {"needed": False, "reason": "PROGRAM_HANDLE_MISSING"}
    relevant = [row for row in (tasks or []) if isinstance(row, dict)
                and str(row.get("class") or "").lower() in AUTH_CLASSES]
    if not relevant:
        return {"needed": False, "reason": "NO_AUTHORIZATION_TASKS"}
    origins = sorted({urlsplit(str(row.get("endpoint") or "")).netloc.lower()
                      for row in relevant if urlsplit(str(row.get("endpoint") or "")).scheme == "https"
                      and urlsplit(str(row.get("endpoint") or "")).netloc})[:10]
    status = account_credentials_status(handle)
    classes = sorted({str(row.get("class") or "").lower() for row in relevant})[:20]
    needs_two = bool(TWO_ACCOUNT_CLASSES.intersection(classes))
    credentials_ready = status["program_scoped_two_account_credentials_ready"] if needs_two else (
        status["program_scoped_two_account_credentials_ready"]
        or status["program_scoped_one_account_credentials_ready"]
    )
    resource_ready = status["owned_synthetic_resource_ready"]
    if credentials_ready and resource_ready:
        return {"needed": False, "reason": "PROGRAM_CREDENTIALS_AND_RESOURCE_CONFIGURED",
                "credentials": status, "origins": origins}
    permission = signup_permission_status(
        str(program.get("policy") or ""), requires_multiple_accounts=needs_two
    )
    from .registration import operator_authorization
    operator_authorized = operator_authorization() is not None
    return {"needed": True, "program": handle, "program_url": str(program.get("url") or "")[:500],
            "origins": origins, "classes": classes, "requires_two_accounts": needs_two,
            "credentials_ready": credentials_ready, "resource_ready": resource_ready,
            "signup_permission": permission, "operator_authorized": operator_authorized,
            "secret_names": status["required_secret_names"], "credentials": status,
            "reason": ("RESEARCHER_SYNTHETIC_RESOURCE_REQUIRED" if credentials_ready
                       else "RESEARCHER_TEST_ACCOUNT_CREDENTIALS_REQUIRED")}
