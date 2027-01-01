"""Operator-assisted SSO session enrollment for authorized test accounts.

The operator authenticates manually through the identity provider (for
example Google SSO) in a real browser. Hunter350 never automates that
authentication, never asks for provider passwords, and never touches MFA or
verification challenges. After the operator confirms they are signed in, the
browser storage state is captured, restricted to the target program's
domains, and stored in the existing encrypted account vault.
"""
from __future__ import annotations

import time
from urllib.parse import urlparse

_MAX_COOKIES = 100
_MAX_COOKIE_VALUE = 8192
_MAX_STORAGE_STATE_BYTES = 700 * 1024


def _domain_allowed(domain: str, allowed_domains) -> bool:
    host = str(domain or "").strip().lower().lstrip(".")
    if not host:
        return False
    for allowed in allowed_domains:
        root = str(allowed or "").strip().lower().lstrip(".")
        if root and (host == root or host.endswith("." + root)):
            return True
    return False


def filter_storage_state(state, allowed_domains):
    """Keep only cookies/localStorage for the target program's domains."""
    if not isinstance(state, dict):
        return {"cookies": [], "origins": []}
    cookies = []
    for cookie in state.get("cookies") or []:
        if not isinstance(cookie, dict):
            continue
        name = str(cookie.get("name") or "").strip()
        value = str(cookie.get("value") or "")
        if not name or not value:
            continue
        if len(value) > _MAX_COOKIE_VALUE:
            continue
        if not _domain_allowed(str(cookie.get("domain") or ""), allowed_domains):
            continue
        cookies.append({
            "name": name,
            "value": value,
            "domain": str(cookie.get("domain") or ""),
            "path": str(cookie.get("path") or "/"),
            "expires": cookie.get("expires", -1),
            "httpOnly": bool(cookie.get("httpOnly", False)),
            "secure": bool(cookie.get("secure", False)),
            "sameSite": str(cookie.get("sameSite") or "Lax"),
        })
        if len(cookies) >= _MAX_COOKIES:
            break
    origins = []
    for item in state.get("origins") or []:
        if not isinstance(item, dict):
            continue
        origin = str(item.get("origin") or "")
        host = urlparse(origin).hostname or ""
        if not _domain_allowed(host, allowed_domains):
            continue
        local_storage = []
        for entry in item.get("localStorage") or []:
            if isinstance(entry, dict) and entry.get("name") is not None:
                local_storage.append({
                    "name": str(entry.get("name"))[:200],
                    "value": str(entry.get("value") or "")[:4096],
                })
        origins.append({"origin": origin, "localStorage": local_storage})
    return {"cookies": cookies, "origins": origins}


def session_expired(storage_state, now=None) -> bool:
    """True when every retained cookie carries a past expiry (sessions only)."""
    cookies = (storage_state or {}).get("cookies") or []
    if not cookies:
        return True
    current = time.time() if now is None else float(now)
    dated = []
    for cookie in cookies:
        try:
            expires = float(cookie.get("expires", -1))
        except (TypeError, ValueError):
            continue
        if expires > 0:
            dated.append(expires)
    if not dated:
        return False
    return max(dated) <= current


def _default_confirm(prompt: str) -> str:
    return input(prompt)


def _default_capture(start_url, confirm):
    """Open a headed browser for manual operator authentication.

    Only used by the interactive enrollment command. The browser is never
    asked to type credentials: the operator signs in personally, then
    Hunter350 captures the resulting storage state.
    """
    from .browser import open_enrollment_session

    return open_enrollment_session(start_url, confirm)


def enroll_sso_session(program_handle, account_label, start_url, allowed_domains, *,
                       identity="", vault=None, capture_session=None,
                       confirm=None) -> dict:
    """Capture, filter, and vault-store one operator-authenticated session."""
    confirm = confirm or _default_confirm
    capture_session = capture_session or _default_capture
    try:
        raw_state = capture_session(start_url, confirm)
    except Exception:  # noqa: BLE001 - enrollment boundary; caller sees status only
        return {"status": "ENROLLMENT_FAILED", "account_label": account_label}
    filtered = filter_storage_state(raw_state, allowed_domains)
    if not filtered["cookies"]:
        return {"status": "NO_SESSION_COOKIES", "account_label": account_label,
                "domains": list(allowed_domains)}
    if vault is None:
        from .account_vault import AccountVault

        vault = AccountVault()
    try:
        vault.put_session(program_handle, account_label, filtered, identity=identity)
    except Exception:  # noqa: BLE001 - duplicate/crossover or vault failure
        return {"status": "ENROLLMENT_REJECTED", "account_label": account_label}
    return {
        "status": "ENROLLED",
        "account_label": account_label,
        "cookie_count": len(filtered["cookies"]),
        "cookie_names": sorted({cookie["name"] for cookie in filtered["cookies"]}),
        "domains": list(allowed_domains),
        "session_expired": session_expired(filtered),
    }


def _program_start_context(program_handle):
    """Resolve (start_url, allowed_domains) for the interactive enrollment."""
    import os

    start_url = os.getenv("H350_SSO_START_URL", "").strip()
    domains = [d.strip() for d in os.getenv("H350_SSO_DOMAINS", "").split(",") if d.strip()]
    try:
        from .program_library import load_programs

        for program in load_programs():
            if str(program.get("handle")) == str(program_handle):
                program_url = str(program.get("url") or "")
                if program_url:
                    start_url = start_url or program_url
                    host = urlparse(program_url).hostname or ""
                    parts = host.split(".")
                    if len(parts) >= 2:
                        domains.append(".".join(parts[-2:]))
                break
    except Exception:  # noqa: BLE001 - env overrides remain available
        pass
    return start_url, sorted(set(domains))


def run_enrollment_cli(program_handle: str, account_label: str) -> int:
    """Interactive `--enroll-sso HANDLE A|B`: operator signs in manually."""
    import os

    label = str(account_label or "").strip().upper()
    if label not in ("A", "B"):
        print("Account slot must be A or B.")
        return 2
    start_url, domains = _program_start_context(program_handle)
    if not start_url or not domains:
        print("No start URL/domains resolved; set H350_SSO_START_URL and H350_SSO_DOMAINS.")
        return 2
    identity = os.getenv("H350_SSO_IDENTITY", "").strip()
    result = enroll_sso_session(
        program_handle, label, start_url, domains, identity=identity,
    )
    print({
        "program": program_handle,
        "account": label,
        "status": result["status"],
        "cookie_names": result.get("cookie_names", []),
        "session_expired": result.get("session_expired"),
    })
    return 0 if result["status"] == "ENROLLED" else 1


def print_sso_status(program_handle: str) -> int:
    """Interactive `--sso-status HANDLE`: value-free readiness printout."""
    from .account_access import account_credentials_status

    status = account_credentials_status(program_handle)
    print({
        "program": program_handle,
        "sso_sessions_ready": status["sso_sessions_ready"],
        "two_account_credentials_ready": status["program_scoped_two_account_credentials_ready"],
        "distinct_accounts": status["distinct_accounts"],
    })
    return 0
