"""Autonomous completion of supported account verification workflows.

After a permitted registration returns VERIFICATION_REQUIRED, this module
finishes the verification the application itself offers: it retrieves the
verification message from the operator's configured mailbox, follows the
confirmation link or submits the one-time code to the application's own
configured verification endpoint, and then logs in with the just-created
credentials to obtain the bearer token for the encrypted vault.

Boundaries are absolute: codes are never guessed or fabricated, expired
links are terminal (never re-registered), already-processed messages are
never acted on twice, and no secret (password, code, token, link) is ever
logged or persisted outside the encrypted vault. When an automated step is
impossible (no mailbox, no verification endpoint for a code, no login
endpoint), the account is left in a pending-operator state and other
research continues.
"""
from __future__ import annotations

import json
import os
import re
import time
from datetime import UTC, datetime
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request

from . import mailbox
from .safe_http import safe_https_opener, user_agent_for_url

RESUMABLE_VERIFICATION_STATUSES = {
    "VERIFICATION_REQUIRED", "VERIFICATION_PENDING_OPERATOR", "VERIFIED",
}
_EXPIRED_MARKERS = (
    "link has expired", "link expired", "token has expired", "token expired",
    "verification link is invalid", "this link is no longer valid",
)
_FAILURE_MARKERS = (
    "verification failed", "something went wrong", "page not found",
    "invalid token", "token is invalid",
)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _BoundedSameHostRedirect(HTTPRedirectHandler):
    """Follow at most 3 redirects, and only within the expected host."""

    def __init__(self, expected_host: str):
        super().__init__()
        self._expected_host = str(expected_host or "").lower()
        self._count = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self._count += 1
        if self._count > 3 or not self._expected_host:
            return None
        target = urlsplit(str(newurl or ""))
        if target.scheme != "https" or (target.hostname or "").lower() != self._expected_host:
            return None
        if target.username or target.password:
            return None
        return Request(str(newurl), method="GET", headers={
            "User-Agent": user_agent_for_url(str(newurl), "Hunter350/4.0 (verification)"),
            "Accept": "text/html,application/xhtml+xml",
        })


def fetch_verification_messages(address: str, since_epoch: float):
    """Recent mailbox messages for one registration address (patchable seam)."""
    return mailbox.fetch_messages_for(address, since_epoch=since_epoch)


def fetch_verification_link(url: str, *, expected_host: str) -> tuple[int, str]:
    """Bounded GET of a confirmation link; returns (status, bounded body)."""
    parsed = urlsplit(str(url or ""))
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        return 0, ""
    request = Request(str(url), method="GET", headers={
        "User-Agent": user_agent_for_url(str(url), "Hunter350/4.0 (verification)"),
        "Accept": "text/html,application/xhtml+xml",
    })
    try:
        with safe_https_opener(str(url), _BoundedSameHostRedirect(expected_host)).open(
                request, timeout=15) as response:
            status = response.status
            raw = response.read(65537)
    except HTTPError as exc:
        try:
            raw = exc.read(65537)
        except Exception:  # noqa: BLE001 - error body is best-effort diagnostics
            raw = b""
        return exc.code, raw[:8000].decode("utf-8", "replace")
    except (URLError, TimeoutError, OSError):
        return 0, ""
    return status, raw[:8000].decode("utf-8", "replace")


def post_json(endpoint: str, payload: dict, *, timeout: int = 15) -> tuple[int, dict | None]:
    """Bounded JSON POST via the safe opener; (status, parsed-or-None)."""
    body = json.dumps(payload).encode("utf-8")
    request = Request(str(endpoint), data=body, method="POST", headers={
        "User-Agent": user_agent_for_url(str(endpoint), "Hunter350/4.0 (account verification)"),
        "Accept": "application/json",
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
    })
    try:
        with safe_https_opener(str(endpoint), _NoRedirect()).open(
                request, timeout=max(3, min(int(timeout), 30))) as response:
            status, raw = response.status, response.read(65537)
    except HTTPError as exc:
        status = exc.code
        try:
            raw = exc.read(65537)
        except Exception:  # noqa: BLE001 - error body is best-effort
            raw = b""
    except (URLError, TimeoutError, OSError):
        return 0, None
    if len(raw) > 65536:
        return status, None
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return status, None
    return status, value if isinstance(value, dict) else None


def _env_bounded_int(name: str, default: int, low: int, high: int) -> int:
    try:
        value = int(os.getenv(name, "").strip() or default)
    except ValueError:
        value = default
    return max(low, min(value, high))


def _expansion_payload(env_handle: str, label: str, replacements: dict,
                       *, fields_suffix: str = "FIELDS_JSON",
                       defaults: dict | None = None) -> dict | None:
    """Build a request payload from an optional configured field map.

    Values may be literal placeholders from ``replacements`` (``$OTP``,
    ``$EMAIL_VALUE`` ...) or ``$ENV:NAME`` references restricted to this
    program/label secret namespace, mirroring the registration adapter.
    Returns None when the configured map is invalid (fail closed).
    """
    raw = os.getenv(f"H350_REG_{env_handle}_{label}_{fields_suffix}", "").strip()
    if not raw:
        raw = json.dumps(defaults or {})
    return _expand_field_map(raw, env_handle, label, replacements)


def _expand_field_map(raw, env_handle, label, replacements):
    try:
        field_map = json.loads(raw)
    except (TypeError, ValueError):
        return None
    if not isinstance(field_map, dict) or not field_map or len(field_map) > 20:
        return None
    payload = {}
    expected_prefix = f"H350_REG_{env_handle}_{label}_"
    for field_name, source in field_map.items():
        if not isinstance(field_name, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,63}", field_name):
            return None
        if isinstance(source, str) and source in replacements:
            payload[field_name] = replacements[source]
        elif isinstance(source, str) and source.startswith("$ENV:"):
            env_name = source[5:]
            if (not re.fullmatch(r"H350_REG_[A-Z0-9_]{3,100}", env_name)
                    or not env_name.startswith(expected_prefix)):
                return None
            value = os.getenv(env_name, "")
            if not value:
                return None
            payload[field_name] = value
        else:
            return None
    return payload


def _attempt_login(*, env_handle: str, label: str, row: dict, scope_check) -> tuple[str, str]:
    """Log in with vault-stored credentials; returns (token, detail)."""
    endpoint = os.getenv(f"H350_REG_{env_handle}_LOGIN_ENDPOINT", "").strip()
    if not endpoint:
        return "", "LOGIN_ENDPOINT_NOT_CONFIGURED"
    username = str(row.get("username") or "")
    password = str(row.get("password") or "")
    if not username or not password:
        return "", "LOGIN_CREDENTIALS_UNAVAILABLE"
    if scope_check is not None and not scope_check(endpoint):
        return "", "LOGIN_ENDPOINT_OUT_OF_SCOPE"
    payload = _expansion_payload(env_handle, label, {
        "$USERNAME_VALUE": username, "$PASSWORD_VALUE": password,
        "$EMAIL_VALUE": str(row.get("registration_email") or ""),
    }, fields_suffix="LOGIN_FIELDS_JSON",
        defaults={"username": "$USERNAME_VALUE", "password": "$PASSWORD_VALUE"})
    if payload is None:
        return "", "LOGIN_FIELD_MAP_INVALID"
    status, document = post_json(endpoint, payload)
    payload.clear()
    if status == 0:
        return "", "LOGIN_TRANSPORT_FAILED"
    if not (200 <= status < 300) or not isinstance(document, dict):
        return "", "LOGIN_REJECTED"
    token = document.get("access_token") or document.get("token") or ""
    if not isinstance(token, str) or not token:
        return "", "LOGIN_NO_TOKEN_IN_RESPONSE"
    return token, ""


def try_login_for_row(*, vault, handle: str, env_handle: str, label: str,
                      scope_check=None) -> dict:
    """After verification/registration without a token, try the login step."""
    row = vault.get(handle, label)
    token, detail = _attempt_login(
        env_handle=env_handle, label=label, row=row, scope_check=scope_check)
    if not token:
        return {"status": row.get("status") or "VERIFIED", "created": False, "detail": detail}
    vault.mutate(handle, label, {
        "status": "CREATED", "access_token": token, "detail": "",
        "logged_in_at": datetime.now(UTC).isoformat(),
    })
    return {"status": "CREATED", "created": True, "detail": ""}


def _attempt_epoch(row: dict) -> float:
    try:
        parsed = datetime.fromisoformat(str(row.get("created_at") or ""))
    except ValueError:
        return max(0.0, time.time() - 86400)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.timestamp()


def _link_host_allowed(link: str, expected_host: str) -> bool:
    parsed = urlsplit(str(link or ""))
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        return False
    host = parsed.hostname.lower()
    expected = str(expected_host or "").lower()
    return not expected or host == expected or host.endswith("." + expected)


def _sender_host(message) -> str:
    match = re.search(r"@([A-Za-z0-9.-]+)", str(getattr(message, "sender", "") or ""))
    return match.group(1).lower() if match else ""


def complete_account_verification(*, vault, handle: str, env_handle: str, label: str,
                                  scope_check=None) -> dict:
    """Resume/finish email verification for one vault row. Never re-registers.

    Returns a dict with a vault status string and a secret-free detail code.
    """
    row = vault.get(handle, label)
    email = str(row.get("registration_email") or "").strip()
    processed = [str(x) for x in (row.get("verification_message_ids") or [])][:20]

    def _persist(status_name: str, detail: str, **extra) -> dict:
        changes = {"status": status_name, "detail": detail,
                   "verification_message_ids": processed[-20:]}
        changes.update(extra)
        vault.mutate(handle, label, changes)
        return {"status": status_name, "created": status_name == "CREATED", "detail": detail}

    if str(row.get("status") or "") == "VERIFIED":
        # Verification already completed in an earlier cycle; resume at the
        # login step instead of re-polling the mailbox, which would
        # downgrade the row to pending-operator and never retry login.
        login = try_login_for_row(vault=vault, handle=handle, env_handle=env_handle,
                                  label=label, scope_check=scope_check)
        if login["status"] == "CREATED":
            return {"status": "CREATED", "created": True, "detail": ""}
        return {"status": "VERIFIED", "created": False,
                "detail": login.get("detail", "")}

    if not email:
        return _persist("VERIFICATION_PENDING_OPERATOR", "NO_REGISTRATION_EMAIL_RECORDED")
    if not mailbox.mailbox_configured(email):
        return _persist("VERIFICATION_PENDING_OPERATOR", "MAILBOX_NOT_CONFIGURED")

    not_before = _attempt_epoch(row)
    attempts = _env_bounded_int("HUNTER350_MAILBOX_POLL_ATTEMPTS", 3, 1, 6)
    interval = _env_bounded_int("HUNTER350_MAILBOX_POLL_INTERVAL_SECONDS", 10, 0, 120)
    verify_endpoint = os.getenv(
        f"H350_REG_{env_handle}_{label}_VERIFY_ENDPOINT", "").strip()
    verified = False

    for attempt in range(attempts):
        try:
            messages = fetch_verification_messages(email, not_before)
        except mailbox.MailboxUnavailable:
            return _persist("VERIFICATION_PENDING_OPERATOR", "MAILBOX_UNAVAILABLE")
        action = mailbox.extract_verification_action(
            messages, address=email, not_before_epoch=not_before,
            processed_ids=processed)
        if not action:
            if attempt + 1 < attempts and interval:
                time.sleep(interval)
            continue
        message_id = str(action.get("message_id") or "")
        message = next((m for m in messages if m.message_id == message_id), None)
        otp = action.get("otp")
        links = action.get("links") or []

        if otp and verify_endpoint:
            if scope_check is not None and not scope_check(verify_endpoint):
                return _persist("VERIFICATION_PENDING_OPERATOR",
                                "VERIFY_ENDPOINT_OUT_OF_SCOPE")
            payload = _expansion_payload(env_handle, label, {
                "$OTP": otp,
                "$EMAIL_VALUE": email,
                "$USERNAME_VALUE": str(row.get("username") or ""),
            }, fields_suffix="VERIFY_FIELDS_JSON",
                defaults={"code": "$OTP"})
            if payload is None:
                return _persist("VERIFICATION_PENDING_OPERATOR", "VERIFY_FIELD_MAP_INVALID")
            status, _document = post_json(verify_endpoint, payload)
            payload.clear()
            if status == 0:
                return _persist("VERIFICATION_PENDING_OPERATOR", "VERIFY_TRANSPORT_FAILED")
            if message_id:
                processed.append(message_id)
            if 200 <= status < 300:
                verified = True
                break
            return _persist("VERIFICATION_PENDING_OPERATOR", "OTP_REJECTED")

        if links:
            expected_host = str(row.get("registration_host") or "")
            if not expected_host and message is not None:
                expected_host = _sender_host(message)
            expired_seen = False
            for link in links[:3]:
                if not _link_host_allowed(link, expected_host):
                    continue
                status, body = fetch_verification_link(
                    link, expected_host=expected_host)
                lowered = body.lower()
                if status == 410:
                    if message_id:
                        processed.append(message_id)
                    return _persist("VERIFICATION_EXPIRED", "LINK_EXPIRED")
                if 200 <= status < 400 and any(m in lowered for m in _EXPIRED_MARKERS):
                    expired_seen = True
                    continue
                if 200 <= status < 400 and not any(m in lowered for m in _FAILURE_MARKERS):
                    if message_id:
                        processed.append(message_id)
                    verified = True
                    break
            if verified:
                break
            if expired_seen:
                if message_id:
                    processed.append(message_id)
                return _persist("VERIFICATION_EXPIRED", "LINK_EXPIRED")
            return _persist("VERIFICATION_PENDING_OPERATOR", "LINK_NOT_COMPLETED")

        if otp and not verify_endpoint:
            return _persist("VERIFICATION_PENDING_OPERATOR",
                            "OTP_RECEIVED_NO_VERIFY_ENDPOINT")
        if attempt + 1 < attempts and interval:
            time.sleep(interval)

    if not verified:
        return _persist("VERIFICATION_PENDING_OPERATOR", "VERIFICATION_NOT_RECEIVED")

    vault.mutate(handle, label, {
        "status": "VERIFIED", "detail": "",
        "verification_message_ids": processed[-20:],
        "verified_at": datetime.now(UTC).isoformat(),
    })
    login = try_login_for_row(vault=vault, handle=handle, env_handle=env_handle,
                              label=label, scope_check=scope_check)
    if login["status"] == "CREATED":
        return {"status": "CREATED", "created": True, "detail": ""}
    return {"status": "VERIFIED", "created": False, "detail": login.get("detail", "")}
