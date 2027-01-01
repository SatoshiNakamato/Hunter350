"""Operator-assisted SSO session enrollment for authorized test accounts.

The operator authenticates manually through the identity provider (for
example Google SSO). Hunter350 never automates that authentication, never
asks for provider passwords, and never touches MFA or verification
challenges. Two enrollment modes exist:

1. Headed-browser capture (``--enroll-sso``): a local browser window opens
   on the operator's machine; after the operator signs in and confirms,
   the storage state is captured.
2. Storage-state file import (``--enroll-sso-file``): the operator exports
   the storage state of their own already-authenticated browser session
   to a JSON file and Hunter350 imports it. This mode needs no display
   and can run anywhere the encrypted vault file is reachable.
3. Production secret-file enrollment (Northflank, no terminal): the
   operator mounts the exported JSON for account A and account B as
   deployment secret files and sets ``H350_SSO_ENROLL_FILE_A`` /
   ``H350_SSO_ENROLL_FILE_B`` to their in-container paths. The worker
   imports and server-verifies them at startup (and at the SSO readiness
   gate) via ``import_configured_sso_files`` and stores sessions only in
   the encrypted vault. ``sso_enrollment_report`` names the exact missing
   operator step whenever enrollment or verification is incomplete. See
   AUTONOMOUS_RESEARCH.md ("Required configuration") for the step-by-step
   Northflank UI workflow.

In both modes the state is restricted to the target program's domains
and stored in the existing encrypted account vault bound to slot A or B
by a verified identity fingerprint. Identity is established only from
(a) the authenticated browser context (identities rendered by the
signed-in dashboard during headed capture), or (b) an identity endpoint
the operator has configured via ``H350_SSO_IDENTITY_URL`` after
discovering it with ``--probe-sso-identity`` — there is no publicly
documented dashboard identity endpoint, so no default/guessed path is
ever trusted. Operator-entered identity strings are labels only and
never trusted for binding.

Operator environment: enrollment must write the SAME vault file the
production worker reads (``HUNTER350_ACCOUNT_VAULT_PATH``, default
``/data/account_vault.bin`` on the Northflank persistent volume). The
headed browser cannot run in the Northflank container (no display);
run headed capture on a workstation that mounts the volume, in a one-off
container with the volume mounted under ``xvfb-run``, or use file import
anywhere the volume is mounted. Session cookie values never reach logs,
reports, or status output.
"""
from __future__ import annotations

import hashlib
import json
import time
from urllib.parse import urlparse

_MAX_COOKIES = 100
_MAX_COOKIE_VALUE = 8192
_MAX_STORAGE_STATE_BYTES = 700 * 1024
_MAX_IMPORT_FILE_BYTES = 2 * 1024 * 1024
_MAX_COOKIE_HEADER_BYTES = 16384
# Discovery candidates for `--probe-sso-identity` ONLY. There is no publicly
# documented dashboard identity endpoint, so these paths are unconfirmed
# guesses used to help the operator discover the supported interface on
# their own authenticated session. They are never treated as verified:
# identity is accepted only when a server response actually returns an
# authenticated identity, and production verification uses solely the
# operator-configured H350_SSO_IDENTITY_URL (comma-separated).
_PROBE_CANDIDATE_URLS = (
    "https://dashboard.hcaptcha.com/api/me",
    "https://dashboard.hcaptcha.com/api/account",
    "https://dashboard.hcaptcha.com/api/user",
    "https://dashboard.hcaptcha.com/api/v1/me",
    "https://dashboard.hcaptcha.com/api/v1/account",
)
_IDENTITY_EMAIL_KEYS = ("email", "user_email", "account_email", "mail")
_IDENTITY_ID_KEYS = ("user_id", "account_id", "uid", "id", "sub", "uuid")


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


def _cookie_path_matches(cookie_path: str, request_path: str) -> bool:
    """RFC 6265 path-match."""
    if not cookie_path:
        cookie_path = "/"
    if request_path == cookie_path:
        return True
    if request_path.startswith(cookie_path):
        if cookie_path.endswith("/"):
            return True
        return len(request_path) > len(cookie_path) and request_path[len(cookie_path)] == "/"
    return False


def select_cookie_header(storage_state, url, now=None) -> str:
    """Build the Cookie header for one destination URL.

    A cookie is selected only when its domain matches the destination
    host (leading-dot cookies match subdomains; host-only cookies match
    exactly), its path path-matches the request path, it is unexpired,
    and the destination uses HTTPS (secure transport is mandatory —
    cookies are never sent over plaintext). Values are returned for the
    single in-memory request only; callers must never log the result.
    """
    parsed = urlparse(str(url or ""))
    if parsed.scheme != "https" or not parsed.hostname:
        return ""
    host = parsed.hostname.lower()
    request_path = parsed.path or "/"
    current = time.time() if now is None else float(now)
    selected = []
    for cookie in (storage_state or {}).get("cookies") or []:
        if not isinstance(cookie, dict):
            continue
        name = str(cookie.get("name") or "").strip()
        value = str(cookie.get("value") or "")
        if not name or not value or len(value) > _MAX_COOKIE_VALUE:
            continue
        raw_domain = str(cookie.get("domain") or "").strip().lower()
        domain_cookie = raw_domain.startswith(".")
        domain = raw_domain.lstrip(".")
        if not domain:
            continue
        if domain_cookie:
            if host != domain and not host.endswith("." + domain):
                continue
        elif host != domain:
            continue
        cookie_path = str(cookie.get("path") or "/")
        if not _cookie_path_matches(cookie_path, request_path):
            continue
        try:
            expires = float(cookie.get("expires", -1))
        except (TypeError, ValueError):
            expires = -1
        if expires > 0 and expires <= current:
            continue
        selected.append((cookie_path, name, value))
    selected.sort(key=lambda item: (-len(item[0]), item[1]))
    header = "; ".join(f"{name}={value}" for _, name, value in selected)
    if len(header.encode("utf-8")) > _MAX_COOKIE_HEADER_BYTES:
        return ""
    return header


def normalize_identity(value) -> str:
    text = str(value or "").strip()
    if "@" in text:
        text = text.lower()
    return text[:512]


def identity_fingerprint(identity) -> str:
    normalized = normalize_identity(identity)
    if not normalized:
        return ""
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


_IDENTITY_CONTAINER_KEYS = frozenset({"user", "account", "data", "profile", "me"})


def _find_email_identity(payload, depth: int = 0) -> str:
    """Email-shaped identities are self-identifying at any nesting depth."""
    if depth > 6:
        return ""
    if isinstance(payload, dict):
        for key in _IDENTITY_EMAIL_KEYS:
            value = payload.get(key)
            if isinstance(value, str) and "@" in value and normalize_identity(value):
                return normalize_identity(value)
        for value in payload.values():
            found = _find_email_identity(value, depth + 1)
            if found:
                return found
    elif isinstance(payload, list):
        for item in payload:
            found = _find_email_identity(item, depth + 1)
            if found:
                return found
    return ""


def _find_id_identity(payload, depth: int = 0, parent_key: str = "") -> str:
    """Bare id fields count only at account level — never inside arbitrary
    payloads (an error response's ``id`` must not verify a session)."""
    if isinstance(payload, dict):
        if depth == 0 or parent_key in _IDENTITY_CONTAINER_KEYS:
            for key in _IDENTITY_ID_KEYS:
                value = payload.get(key)
                if isinstance(value, str) and normalize_identity(value):
                    return normalize_identity(value)
        if depth < 2:
            for key, value in payload.items():
                found = _find_id_identity(value, depth + 1, str(key).lower())
                if found:
                    return found
    elif isinstance(payload, list) and depth == 0:
        for item in payload:
            found = _find_id_identity(item, depth, parent_key)
            if found:
                return found
    return ""


def extract_identity(payload) -> str:
    """Find the account identity in an authenticated JSON payload.

    Emails are accepted at any depth (they are self-identifying); bare id
    fields are accepted only at the top level or directly inside an
    account container (``user``/``account``/``data``/``profile``/``me``).
    A bare HTTP 200 — or an error payload — is never identity proof.
    """
    return _find_email_identity(payload) or _find_id_identity(payload)


_CONTEXT_EMAIL_RE = None


def extract_context_identities(texts) -> list[str]:
    """Harvest email-shaped identities from authenticated browser-context texts.

    Used on headed-enrollment page text and storage values. Returns a
    de-duplicated, order-preserved list (bounded); callers must still
    resolve ambiguity via ``resolve_context_identity``.
    """
    global _CONTEXT_EMAIL_RE
    if _CONTEXT_EMAIL_RE is None:
        import re

        _CONTEXT_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
    found: list[str] = []
    for text in texts or []:
        if not isinstance(text, str):
            continue
        for match in _CONTEXT_EMAIL_RE.findall(text[:200000]):
            normalized = normalize_identity(match)
            if normalized and normalized not in found:
                found.append(normalized)
                if len(found) >= 10:
                    return found
    return found


def identity_urls() -> list[str]:
    """Operator-configured identity endpoints only (no guessed defaults).

    Until the operator confirms the supported endpoint (see
    ``--probe-sso-identity``) this returns an empty list and verification
    fails closed as ``endpoint_not_configured``.
    """
    import os

    configured = [u.strip() for u in os.getenv("H350_SSO_IDENTITY_URL", "").split(",") if u.strip()]
    return [u for u in configured if urlparse(u).scheme == "https" and urlparse(u).hostname]


def vault_path_display() -> str:
    """The vault file path the worker consumes (diagnostics only)."""
    import os

    return os.getenv("HUNTER350_ACCOUNT_VAULT_PATH", "").strip() or "/data/account_vault.bin"


def resolve_context_identity(candidates, account_label: str) -> str:
    """Resolve one identity from authenticated-browser-context candidates.

    Unambiguous single candidate wins; with several visible addresses the
    operator-configured expected identity for the slot must match one.
    Anything else returns "" (fail closed, never guessed).
    """
    unique = []
    for candidate in candidates or []:
        normalized = normalize_identity(candidate)
        if normalized and normalized not in unique:
            unique.append(normalized)
    if not unique:
        return ""
    expected = expected_identity_fingerprint(account_label)
    if expected:
        for candidate in unique:
            if identity_fingerprint(candidate) == expected:
                return candidate
        return ""
    return unique[0] if len(unique) == 1 else ""


def expected_identity_fingerprint(account_label: str) -> str:
    import os

    expected = os.getenv(f"H350_SSO_EXPECTED_IDENTITY_{str(account_label).upper()}", "").strip()
    return identity_fingerprint(expected) if expected else ""


def _identity_http_get(url: str, cookie_header: str) -> tuple[int, dict, str]:
    """One bounded authenticated GET; returns (status, headers, body)."""
    from http.client import HTTPException
    from urllib.error import HTTPError, URLError

    from .safe_http import safe_https_opener, user_agent_for_url
    from .validation import _NoRedirect

    headers = {
        "User-Agent": user_agent_for_url(url, "Hunter-350/2.1 (authorized SSO session verification)"),
        "Accept": "application/json",
        "Cookie": cookie_header,
    }
    from urllib.request import Request

    request = Request(url, method="GET", headers=headers)
    try:
        opener = safe_https_opener(url, _NoRedirect())
        with opener.open(request, timeout=10) as response:
            status = response.status
            resp_headers = {k.lower(): str(v)[:300] for k, v in response.headers.items()
                            if k.lower() in ("location", "content-type")}
            body = response.read(65537)
    except HTTPError as exc:
        try:
            with exc:
                status = exc.code
                resp_headers = {k.lower(): str(v)[:300] for k, v in exc.headers.items()
                                if k.lower() in ("location", "content-type")}
                body = exc.read(65537)
        except (URLError, TimeoutError, HTTPException, OSError):
            return 0, {}, ""
    except (URLError, TimeoutError, HTTPException, OSError):
        return 0, {}, ""
    if len(body) > 65536:
        return status, resp_headers, ""
    return status, resp_headers, body.decode("utf-8", errors="replace")


def fetch_identity(storage_state, urls=None, fetcher=None) -> dict:
    """Verify a session server-side and extract its account identity.

    Returns a dict with ``status`` in {VERIFIED, INVALID, UNKNOWN} plus
    the identity/fingerprint (in-memory only; callers persist the hash).
    401/403 and login redirects prove invalidity; unreachable or
    unrecognized endpoints stay UNKNOWN — never treated as verified.
    """
    urls = list(urls) if urls is not None else identity_urls()
    if fetcher is not None:
        try:
            result = fetcher(storage_state, urls)
        except Exception:  # noqa: BLE001 - verification boundary
            return {"status": "UNKNOWN", "identity": "", "identity_fingerprint": "",
                    "http_status": 0, "reason": "fetcher_error"}
        if isinstance(result, dict) and result.get("status") in {"VERIFIED", "INVALID", "UNKNOWN"}:
            identity = normalize_identity(result.get("identity", ""))
            return {
                "status": result["status"] if identity or result["status"] != "VERIFIED" else "UNKNOWN",
                "identity": identity,
                "identity_fingerprint": identity_fingerprint(identity),
                "http_status": int(result.get("http_status", 0) or 0),
                "reason": str(result.get("reason", "")),
            }
        return {"status": "UNKNOWN", "identity": "", "identity_fingerprint": "",
                "http_status": 0, "reason": "fetcher_error"}
    if not urls:
        return {"status": "UNKNOWN", "identity": "", "identity_fingerprint": "",
                "http_status": 0, "reason": "endpoint_not_configured"}
    saw_applicable_cookie = False
    for url in urls:
        header = select_cookie_header(storage_state, url)
        if not header:
            continue
        saw_applicable_cookie = True
        status, headers, body = _identity_http_get(url, header)
        if status in {401, 403}:
            return {"status": "INVALID", "identity": "", "identity_fingerprint": "",
                    "http_status": status, "reason": "unauthenticated_response"}
        if status in {301, 302, 303, 307, 308}:
            location = headers.get("location", "").lower()
            if any(marker in location for marker in ("login", "signin", "sign-in", "auth", "sso")):
                return {"status": "INVALID", "identity": "", "identity_fingerprint": "",
                        "http_status": status, "reason": "login_redirect"}
            continue
        if status == 200:
            try:
                payload = json.loads(body)
            except (TypeError, ValueError):
                continue
            identity = extract_identity(payload)
            if identity:
                return {"status": "VERIFIED", "identity": identity,
                        "identity_fingerprint": identity_fingerprint(identity),
                        "http_status": 200, "reason": ""}
            continue
    return {"status": "UNKNOWN", "identity": "", "identity_fingerprint": "", "http_status": 0,
            "reason": "no_applicable_cookies" if not saw_applicable_cookie else "endpoint_unrecognized"}


def verify_stored_sessions(program_handle, vault=None, fetcher=None) -> dict:
    """Server-verify each enrolled slot; persist validity outcomes.

    Returns a value-free ``{label: validity}`` summary. Expired-cookie
    sessions are marked EXPIRED without any network call.
    """
    if vault is None:
        from .account_vault import AccountVault

        vault = AccountVault()
    summary = {}
    for label in ("A", "B"):
        session = vault.get_session(program_handle, label)
        state = session.get("storage_state") or {}
        if not state.get("cookies"):
            summary[label] = "ABSENT"
            continue
        if session_expired(state):
            vault.record_session_verification(program_handle, label, "EXPIRED")
            summary[label] = "EXPIRED"
            continue
        result = fetch_identity(state, fetcher=fetcher)
        if result["status"] == "VERIFIED":
            expected = expected_identity_fingerprint(label)
            if expected and expected != result["identity_fingerprint"]:
                vault.record_session_verification(program_handle, label, "IDENTITY_MISMATCH")
                summary[label] = "IDENTITY_MISMATCH"
            else:
                vault.record_session_verification(
                    program_handle, label, "VERIFIED",
                    identity_fingerprint=result["identity_fingerprint"],
                    verified_epoch=time.time())
                summary[label] = "VERIFIED"
        elif result["status"] == "INVALID":
            vault.record_session_verification(program_handle, label, "INVALID")
            summary[label] = "INVALID"
        else:
            vault.record_session_verification(program_handle, label, "UNVERIFIED")
            summary[label] = "UNVERIFIED"
    return summary


def enroll_sso_session_from_state(program_handle, account_label, raw_state,
                                  allowed_domains, *, operator_label="",
                                  vault=None, fetcher=None, context_identity="") -> dict:
    """Filter, verify identity, and vault-store one SSO session.

    Identity sources, in order: an injected fetcher (tests), the
    authenticated-browser-context identity from headed capture, or the
    operator-configured identity endpoint. Enrollment fails closed:
    unverified, invalid, or identity-mismatched sessions are never
    stored. The verified identity fingerprint binds the session to its
    slot; the operator label is informational only.
    """
    label = str(account_label or "").strip().upper()
    if label not in ("A", "B"):
        return {"status": "INVALID_ACCOUNT_LABEL", "account_label": account_label}
    filtered = filter_storage_state(raw_state, allowed_domains)
    if not filtered["cookies"]:
        return {"status": "NO_SESSION_COOKIES", "account_label": label,
                "domains": list(allowed_domains)}
    context_identity = normalize_identity(context_identity)
    if fetcher is None and context_identity:
        result = {"status": "VERIFIED", "identity": context_identity,
                  "identity_fingerprint": identity_fingerprint(context_identity),
                  "http_status": 200, "reason": ""}
        identity_source = "authenticated_browser_context"
    else:
        result = fetch_identity(filtered, fetcher=fetcher)
        identity_source = "server_endpoint"
    if result["status"] == "INVALID":
        return {"status": "SESSION_INVALID_NOT_STORED", "account_label": label,
                "reason": result.get("reason", "")}
    if result["status"] != "VERIFIED":
        return {"status": "IDENTITY_UNVERIFIED_NOT_STORED", "account_label": label,
                "reason": result.get("reason", "")}
    expected = expected_identity_fingerprint(label)
    if expected and expected != result["identity_fingerprint"]:
        return {"status": "IDENTITY_MISMATCH_NOT_STORED", "account_label": label}
    if vault is None:
        from .account_vault import AccountVault

        vault = AccountVault()
    try:
        vault.put_session(
            program_handle, label, filtered, identity=str(operator_label or ""),
            identity_fingerprint=result["identity_fingerprint"],
            validity="VERIFIED", verified_epoch=time.time())
    except Exception:  # noqa: BLE001 - duplicate/crossover or vault failure
        return {"status": "ENROLLMENT_REJECTED", "account_label": label}
    return {
        "status": "ENROLLED",
        "account_label": label,
        "identity_verified": True,
        "identity_source": identity_source,
        "cookie_count": len(filtered["cookies"]),
        "cookie_names": sorted({cookie["name"] for cookie in filtered["cookies"]}),
        "domains": list(allowed_domains),
    }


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
                       confirm=None, fetcher=None) -> dict:
    """Capture, filter, verify, and vault-store one SSO session."""
    confirm = confirm or _default_confirm
    capture_session = capture_session or _default_capture
    label = str(account_label or "").strip().upper()
    try:
        captured = capture_session(start_url, confirm)
    except Exception:  # noqa: BLE001 - enrollment boundary; caller sees status only
        return {"status": "ENROLLMENT_FAILED", "account_label": label}
    context_identity = ""
    raw_state = captured
    if isinstance(captured, dict) and isinstance(captured.get("storage_state"), dict):
        raw_state = captured["storage_state"]
        context_identity = resolve_context_identity(
            captured.get("context_identities") or [], label)
    return enroll_sso_session_from_state(
        program_handle, label, raw_state, allowed_domains,
        operator_label=identity, vault=vault, fetcher=fetcher,
        context_identity=context_identity)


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
        "identity_verified": result.get("identity_verified", False),
        "identity_source": result.get("identity_source", ""),
        "reason": result.get("reason", ""),
        "cookie_names": result.get("cookie_names", []),
        "vault_path": vault_path_display(),
        "hint": _enrollment_hint(result["status"], result.get("reason", "")),
    })
    return 0 if result["status"] == "ENROLLED" else 1


def _read_storage_state_file(path) -> tuple[dict | None, str]:
    """Bounded storage-state file read; returns (state-or-None, error-status)."""
    import pathlib

    try:
        raw = pathlib.Path(path).read_bytes()
    except OSError:
        return None, "IMPORT_FILE_UNREADABLE"
    if len(raw) > _MAX_IMPORT_FILE_BYTES:
        return None, "IMPORT_FILE_TOO_LARGE"
    try:
        state = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None, "IMPORT_FILE_INVALID_JSON"
    if not isinstance(state, dict):
        return None, "IMPORT_FILE_INVALID_JSON"
    return state, ""


def sso_enroll_file_paths() -> dict[str, str]:
    """Operator-mounted storage-state secret files per slot (deployment UI)."""
    import os

    return {label: os.getenv(f"H350_SSO_ENROLL_FILE_{label}", "").strip()
            for label in ("A", "B")}


def import_configured_sso_files(program_handle: str, *, vault=None, fetcher=None) -> dict:
    """Import operator secret-file storage states into the encrypted vault.

    Production enrollment with no terminal: the operator signs in through
    the OAuth provider in their own browser, exports the storage state,
    and mounts it as a secret file (``H350_SSO_ENROLL_FILE_A`` / ``_B``).
    Import is idempotent — an unchanged file whose filtered fingerprint
    matches the enrolled session is skipped with no network call — and
    fail-closed: identity is server-verified via the configured endpoint
    before anything is stored, and sessions persist only in the encrypted
    vault. Returns value-free per-slot statuses for configured slots.
    """
    paths = {label: path for label, path in sso_enroll_file_paths().items() if path}
    if not paths:
        return {}
    if vault is None:
        from .account_vault import AccountVault

        try:
            vault = AccountVault()
        except Exception:  # noqa: BLE001 - enrollment boundary; caller sees status only
            return {label: "VAULT_UNAVAILABLE" for label in paths}
    _start_url, domains = _program_start_context(program_handle)
    summary = {}
    for label, path in sorted(paths.items()):
        try:
            state, error = _read_storage_state_file(path)
            if state is None:
                summary[label] = error
                continue
            if not domains:
                summary[label] = "NO_DOMAINS_CONFIGURED"
                continue
            filtered = filter_storage_state(state, domains)
            if not filtered["cookies"]:
                summary[label] = "NO_SESSION_COOKIES"
                continue
            existing = vault.get_session(program_handle, label)
            if existing.get("fingerprint") and existing["fingerprint"] == (
                    type(vault)._session_fingerprint(filtered)):
                summary[label] = "ALREADY_ENROLLED"
                continue
            result = enroll_sso_session_from_state(
                program_handle, label, state, domains, vault=vault, fetcher=fetcher)
            summary[label] = str(result.get("status") or "ENROLLMENT_FAILED")
        except Exception:  # noqa: BLE001 - enrollment boundary; value-free status only
            summary[label] = "IMPORT_FAILED"
    return summary


def discover_identity_endpoint_candidates(program_handle: str) -> dict[str, list[str]]:
    """Probe configured secret files against candidate identity endpoints.

    Discovery aid for deployments without a terminal: per slot, the
    candidate URLs that returned an authenticated identity for the
    in-memory file state. Nothing is stored or trusted from probing; the
    operator pins a working candidate via ``H350_SSO_IDENTITY_URL`` and
    enrollment then server-verifies through that endpoint.
    """
    found: dict[str, list[str]] = {}
    for label, path in sorted(sso_enroll_file_paths().items()):
        if not path:
            continue
        state, _error = _read_storage_state_file(path)
        if state is None:
            continue
        outcomes = probe_identity_endpoints(state)
        urls = [url for url, outcome in outcomes.items() if outcome == "IDENTITY_FOUND"]
        if urls:
            found[label] = urls
    return found


def sso_enrollment_report(program_handle: str, *, vault=None) -> dict:
    """Value-free enrollment readiness with exact operator next steps.

    ``missing_steps`` names the precise deployment/UI action required for
    each gap (missing secret file, expired/invalid session, unconfigured
    identity endpoint, non-distinct identities, missing vault key), so an
    operator without a terminal can finish enrollment from logs alone.
    """
    import os

    paths = sso_enroll_file_paths()
    endpoint_configured = bool(identity_urls())
    steps: list[str] = []
    slots: dict[str, dict] = {}
    if not os.getenv("HUNTER350_ACCOUNT_VAULT_KEY", "").strip():
        steps.append(
            "Set HUNTER350_ACCOUNT_VAULT_KEY in the deployment secrets; "
            "SSO sessions are stored only in the encrypted vault.")
    status = None
    if vault is None and os.getenv("HUNTER350_ACCOUNT_VAULT_KEY", "").strip():
        try:
            from .account_vault import AccountVault

            vault = AccountVault()
        except Exception:  # noqa: BLE001 - report stays value-free without vault access
            vault = None
    if vault is not None:
        try:
            status = vault.session_status(program_handle)
        except Exception:  # noqa: BLE001 - report stays value-free without vault access
            status = None
    for label in ("A", "B"):
        slot_status = (status or {}).get(label) if isinstance(status, dict) else None
        slot_status = slot_status if isinstance(slot_status, dict) else {}
        present = bool(slot_status.get("present"))
        validity = str(slot_status.get("validity") or "ABSENT")
        slots[label] = {
            "present": present,
            "validity": validity,
            "expired": bool(slot_status.get("expired")),
            "enroll_file_configured": bool(paths.get(label)),
        }
        if not present:
            if paths.get(label):
                steps.append(
                    f"Account {label}: secret file configured via H350_SSO_ENROLL_FILE_{label} "
                    "but no verified session is enrolled yet; check the worker startup SSO "
                    "import status for this slot and fix that outcome, then restart.")
            else:
                steps.append(
                    f"Account {label}: mount the OAuth-signed-in browser storage-state JSON "
                    f"for this account as a deployment secret file and set "
                    f"H350_SSO_ENROLL_FILE_{label} to its in-container path.")
        elif slots[label]["expired"] or validity == "EXPIRED":
            steps.append(
                f"Account {label}: session expired; sign in again via the OAuth provider in "
                f"your own browser, re-export the storage state, replace the {label} secret "
                "file, and restart the worker.")
        elif validity == "INVALID":
            steps.append(
                f"Account {label}: the server rejected this session; sign in again via the "
                f"OAuth provider, re-export the storage state, replace the {label} secret "
                "file, and restart the worker.")
        elif validity == "IDENTITY_MISMATCH":
            steps.append(
                f"Account {label}: server identity does not match "
                f"H350_SSO_EXPECTED_IDENTITY_{label}; check the account/file pairing for this slot.")
        elif validity != "VERIFIED":
            if endpoint_configured:
                steps.append(
                    f"Account {label}: session enrolled but not server-verified; the worker "
                    "re-verifies automatically — if it stays unverified, confirm "
                    "H350_SSO_IDENTITY_URL reaches an endpoint that returns this account's identity.")
            else:
                steps.append(
                    f"Account {label}: session enrolled but no identity endpoint is configured; "
                    "set H350_SSO_IDENTITY_URL (the worker startup probe prints a candidate "
                    "that returned an authenticated identity for the secret file).")
    distinct = bool(isinstance(status, dict) and status.get("identity_distinct"))
    verified_both = all(
        slots[label]["present"] and slots[label]["validity"] == "VERIFIED"
        and not slots[label]["expired"]
        for label in ("A", "B"))
    if verified_both and not distinct:
        steps.append(
            "Both slots verified to the same identity; accounts A and B must be two "
            "distinct accounts — re-enroll one slot with the other account.")
    return {
        "program": str(program_handle),
        "slots": slots,
        "identity_endpoint_configured": endpoint_configured,
        "identity_distinct": distinct,
        "sessions_verified_distinct": bool(verified_both and distinct),
        "missing_steps": steps,
    }


def run_enrollment_file_cli(program_handle: str, account_label: str, state_path: str) -> int:
    """`--enroll-sso-file HANDLE A|B PATH`: import an exported storage state.

    The operator exports the storage state of their own manually
    authenticated browser session to JSON; Hunter350 filters it to the
    program domains, verifies the identity server-side, and vaults it.
    No display is required in this mode.
    """
    label = str(account_label or "").strip().upper()
    if label not in ("A", "B"):
        print("Account slot must be A or B.")
        return 2
    state, error = _read_storage_state_file(state_path)
    if state is None:
        print({"program": program_handle, "account": label, "status": error})
        return 1
    _start_url, domains = _program_start_context(program_handle)
    if not domains:
        print("No domains resolved; set H350_SSO_DOMAINS for this program.")
        return 2
    result = enroll_sso_session_from_state(program_handle, label, state, domains)
    print({
        "program": program_handle,
        "account": label,
        "status": result["status"],
        "identity_verified": result.get("identity_verified", False),
        "identity_source": result.get("identity_source", ""),
        "reason": result.get("reason", ""),
        "cookie_names": result.get("cookie_names", []),
        "vault_path": vault_path_display(),
        "hint": _enrollment_hint(result["status"], result.get("reason", "")),
    })
    return 0 if result["status"] == "ENROLLED" else 1


def run_verify_cli(program_handle: str) -> int:
    """`--verify-sso HANDLE`: server-verify stored sessions and print summary."""
    try:
        summary = verify_stored_sessions(program_handle)
    except Exception as exc:  # noqa: BLE001 - CLI boundary; value-free output
        print({"program": program_handle, "status": "VERIFICATION_UNAVAILABLE",
               "error_type": type(exc).__name__})
        return 1
    hint = ""
    if not identity_urls() and not all(v == "VERIFIED" for v in summary.values()):
        hint = ("No identity endpoint configured (H350_SSO_IDENTITY_URL): server-side "
                "re-verification is unavailable until one is pinned via "
                "--probe-sso-identity; browser-context verifications remain usable "
                "only within their TTL and then require re-enrollment.")
    print({"program": program_handle, "vault_path": vault_path_display(),
           "validity": summary, "hint": hint})
    return 0 if all(v == "VERIFIED" for v in summary.values()) else 1


def probe_identity_endpoints(storage_state, urls=None) -> dict:
    """Discovery aid: per-URL outcome for candidate identity endpoints.

    Returns ``{url: outcome}`` only — never identity values. An
    ``IDENTITY_FOUND`` outcome means that endpoint returned an
    authenticated identity for this session; the operator can then pin
    it via ``H350_SSO_IDENTITY_URL``. No outcome is treated as proof
    that any path is the supported interface until observed live.
    """
    urls = list(urls) if urls is not None else list(_PROBE_CANDIDATE_URLS)
    outcomes = {}
    for url in urls:
        header = select_cookie_header(storage_state, url)
        if not header:
            outcomes[url] = "NO_APPLICABLE_COOKIES"
            continue
        status, _headers, body = _identity_http_get(url, header)
        if status == 200:
            try:
                payload = json.loads(body)
            except (TypeError, ValueError):
                outcomes[url] = "HTTP_200_NO_IDENTITY"
                continue
            outcomes[url] = "IDENTITY_FOUND" if extract_identity(payload) else "HTTP_200_NO_IDENTITY"
        elif status in {401, 403}:
            outcomes[url] = f"HTTP_{status}"
        elif status == 0:
            outcomes[url] = "TRANSPORT_ERROR"
        else:
            outcomes[url] = f"HTTP_{status}"
    return outcomes


def run_probe_cli(program_handle: str) -> int:
    """`--probe-sso-identity HANDLE`: discover the identity endpoint per slot."""
    from .account_vault import AccountVault

    try:
        vault = AccountVault()
    except Exception as exc:  # noqa: BLE001 - CLI boundary; value-free output
        print({"program": program_handle, "status": "VAULT_UNAVAILABLE",
               "error_type": type(exc).__name__, "vault_path": vault_path_display()})
        return 1
    report = {}
    for label in ("A", "B"):
        session = vault.get_session(program_handle, label)
        state = session.get("storage_state") or {}
        if not state.get("cookies"):
            report[label] = "NO_SESSION_ENROLLED"
        else:
            report[label] = probe_identity_endpoints(state)
    print({"program": program_handle, "vault_path": vault_path_display(), "probe": report})
    found = any(
        isinstance(v, dict) and "IDENTITY_FOUND" in v.values() for v in report.values()
    )
    return 0 if found else 1


def run_clear_cli(program_handle: str, account_label: str) -> int:
    """`--clear-sso-session HANDLE A|B`: remove one slot's session material."""
    from .account_vault import AccountVault

    label = str(account_label or "").strip().upper()
    if label not in ("A", "B"):
        print("Account slot must be A or B.")
        return 2
    try:
        vault = AccountVault()
        had_session = bool(vault.get_session(program_handle, label))
        vault.clear_session(program_handle, label)
    except Exception as exc:  # noqa: BLE001 - CLI boundary; value-free output
        print({"program": program_handle, "account": label, "status": "CLEAR_FAILED",
               "error_type": type(exc).__name__, "vault_path": vault_path_display()})
        return 1
    print({"program": program_handle, "account": label,
           "status": "CLEARED" if had_session else "ALREADY_ABSENT",
           "vault_path": vault_path_display()})
    return 0


def _enrollment_hint(status: str, reason: str = "") -> str:
    if reason == "endpoint_not_configured":
        return ("No identity endpoint configured: use --probe-sso-identity to discover one, "
                "then set H350_SSO_IDENTITY_URL, or enroll via the headed browser.")
    return {
        "NO_SESSION_COOKIES": "Export storage state from the signed-in dashboard origin, or sign in fully before confirming.",
        "SESSION_INVALID_NOT_STORED": "The server rejected this session (401/403/login redirect); sign in again and retry.",
        "IDENTITY_MISMATCH_NOT_STORED": "Server identity does not match H350_SSO_EXPECTED_IDENTITY for this slot; check the slot or expected value.",
        "ENROLLMENT_REJECTED": "Slot already holds this session/identity; use --clear-sso-session first if replacing it intentionally.",
    }.get(status, "")


def print_sso_status(program_handle: str) -> int:
    """Interactive `--sso-status HANDLE`: value-free readiness printout."""
    from .account_access import account_credentials_status

    status = account_credentials_status(program_handle)
    validity = {}
    ages = {}
    try:
        from .account_vault import AccountVault

        vault_status = AccountVault().session_status(program_handle)
        validity = {label: vault_status[label]["validity"] for label in ("A", "B")}
        ages = {label: vault_status[label].get("age_seconds") for label in ("A", "B")}
    except Exception:  # noqa: BLE001 - status remains value-free without vault access
        validity = {}
        ages = {}
    print({
        "program": program_handle,
        "vault_path": vault_path_display(),
        "sso_sessions_ready": status["sso_sessions_ready"],
        "sso_sessions_present": status.get("sso_sessions_present", False),
        "validity": validity,
        "verification_age_seconds": ages,
        "two_account_credentials_ready": status["program_scoped_two_account_credentials_ready"],
        "distinct_accounts": status["distinct_accounts"],
    })
    return 0
