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
    two_credentials_ready = env_ready or vault_ready
    owner_credentials_ready = bool(values["owner"])
    two_ready = bool(two_credentials_ready and resource_ready)
    owner_ready = bool(owner_credentials_ready and resource_ready)
    return {"program_scoped_two_account_ready": two_ready,
            "program_scoped_one_account_ready": owner_ready,
            "program_scoped_two_account_credentials_ready": two_credentials_ready,
            "program_scoped_one_account_credentials_ready": owner_credentials_ready,
            "distinct_accounts": env_ready or vault_ready,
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

def signup_permission_status(program_policy: str, asset_instruction: str = "") -> str:
    """Only explicit permission for signup AND multiple accounts enables provisioning."""
    text = re.sub(r"[*_#]", "", (str(program_policy or "") + " " + str(asset_instruction or "")).lower())
    text = re.sub(r"\s+", " ", text)
    prohibited = (
        r"(?:multiple|multiple test|duplicate) accounts? (?:are )?(?:not allowed|prohibited|forbidden)",
        r"(?:account )?(?:registration|sign.?up) (?:is )?(?:not allowed|prohibited|forbidden)",
        r"one account per (?:person|researcher|user)",
        r"(?:no|do not|must not|cannot|may not|shall not|should not|never) (?:create|register|have|use) (?:multiple |two |2 |several |more than one |test |dummy |duplicate |separate |distinct )*accounts?",
        r"no account (?:creation|registration|sign.?up)",
        r"(?:account )?(?:creation|registration|sign.?up) (?:is )?(?:not allowed|not permitted|prohibited|forbidden|disabled)",
        r"(?:multiple|two|2) accounts? (?:are )?(?:not permitted|not allowed|prohibited|forbidden)",
        r"(?:forbidden|prohibited|disallowed) to (?:create|register) (?:multiple |test |dummy )*accounts?",
        r"(?:only|limited to) (?:one|1|a single) (?:test |dummy )?account",
        r"(?:maximum|max)(?:imum)?(?: of)?\s*(?:one|1)\s+(?:researcher-owned |test |dummy )?accounts?",
        r"(?:up to|no more than|limited to)\s+(?:one|1)\s+(?:researcher-owned |test |dummy )?accounts?",
        r"not (?:a )?permission to (?:create|register|sign.?up for) (?:multiple |test |dummy )*accounts?",
        r"does not (?:authorize|permit|allow) (?:the )?(?:creation|registration|sign.?up for) (?:multiple |test |dummy )*accounts?",
        r"(?:account )?(?:creation|registration|sign.?up) is not authorized",
    )
    if any(re.search(p, text) for p in prohibited):
        return "ACCOUNT_CREATION_PROHIBITED"
    signup = re.search(
        r"(?:account )?(?:registration|sign.?up|creation) (?:is |are |)(?:explicitly |)(?:permitted|allowed|enabled)",
        text,
    )
    multiple = re.search(
        r"(?:multiple|two|2|several|more than one) (?:test |dummy |separate |distinct )*accounts?"
        r" (?:are |is |)(?:permitted|allowed|supported)",
        text,
    )
    # Single explicit grants covering both signup and multiple accounts at once.
    combined = (
        re.search(
            r"(?:may|can|are allowed to|are permitted to|feel free to)"
            r" (?:create|register|sign.?up(?: for)?) (?:an? |the |)"
            r"(?:test |dummy |separate |distinct |multiple |two |2 |several )+accounts?",
            text,
        )
        or re.search(
            r"(?:multiple|two|2|several|more than one) (?:test |dummy |separate |distinct )*accounts?"
            r" (?:may|can) be (?:created|registered|used)",
            text,
        )
        or re.search(
            r"(?:creating|registering) (?:multiple|two|2|several|test|dummy|separate|distinct) accounts?"
            r" (?:is |are |)(?:permitted|allowed|fine|ok|okay|supported|encouraged)",
            text,
        )
        or re.search(
            r"(?:you|researchers?|testers?) (?:may|can) (?:create|register|use|have)"
            r" (?:multiple|two|2|several|separate|distinct|test|dummy) accounts?",
            text,
        )
    )
    # Some programs authorize testing with researcher-owned accounts without
    # spelling out "registration" or "multiple accounts". When the policy
    # explicitly limits interaction to accounts the researcher owns (or the
    # program grants), the operator's separate standing authorization supplies
    # the bounded creation opt-in. The provisioning path still caps this at two
    # accounts, requires consent, current in-scope REST endpoint validation,
    # and never bypasses verification. Explicit prohibitions above always win.
    # Permission to use researcher-owned/program-granted accounts is not permission to create new accounts.
    # Require explicit signup + multiple-account permission or an unambiguous combined grant.
    if (signup and multiple) or combined:
        return "ACCOUNT_CREATION_EXPLICITLY_ALLOWED"
    return "ACCOUNT_CREATION_PERMISSION_UNCLEAR"

def signup_permission_resolved(program_policy: str, asset_instruction: str = "") -> str:
    """Return only permission established by the current program/asset policy.

    Operator authorization controls whether Hunter350 may attempt provisioning;
    it cannot grant permission on behalf of a manually supplied program. Unclear policy
    therefore remains unclear and published prohibitions always remain binding.
    """
    return signup_permission_status(program_policy, asset_instruction)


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
    permission = signup_permission_status(str(program.get("policy") or ""))
    from .registration import operator_authorization
    operator_authorized = operator_authorization() is not None
    return {"needed": True, "program": handle, "program_url": str(program.get("url") or "")[:500],
            "origins": origins, "classes": classes, "requires_two_accounts": needs_two,
            "credentials_ready": credentials_ready, "resource_ready": resource_ready,
            "signup_permission": permission, "operator_authorized": operator_authorized,
            "secret_names": status["required_secret_names"], "credentials": status,
            "reason": ("RESEARCHER_SYNTHETIC_RESOURCE_REQUIRED" if credentials_ready
                       else "RESEARCHER_TEST_ACCOUNT_CREDENTIALS_REQUIRED")}
