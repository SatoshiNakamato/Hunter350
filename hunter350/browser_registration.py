"""Browser-form account registration for explicitly permitted programs.

Used only when the target program's published policy explicitly permits
automated registration (see account_access.account_creation_limit) and a
form URL has been configured or discovered in current scope. The driver
fills the program's own signup form once with the operator-configured
identity, submits it once, and classifies the outcome from the resulting
page. CAPTCHA / verification widgets abort before any submission: they are
never filled, solved, or bypassed. Credentials travel in memory only and
are persisted solely into the encrypted account vault by the caller.
"""
from __future__ import annotations

import contextlib
import logging
import os
import re
import socket
from urllib.parse import urlsplit

from .registration import RegistrationResult, discover_html_registration_forms

_LOG = logging.getLogger(__name__)

_CAPTCHA_MARKERS = (
    "g-recaptcha", "h-captcha", "cf-turnstile", "grecaptcha", "hcaptcha",
    "turnstile", "data-sitekey",
)
_SKIP_FIELD_RE = re.compile(r"csrf|token|authenticity|hidden", re.IGNORECASE)
_VERIFICATION_MARKERS = (
    "verify your email", "confirm your email", "check your inbox",
    "verification email", "please verify", "email verification",
    "confirm your account", "verify your account",
)
_REJECTION_MARKERS = (
    "already exists", "account already exists", "invalid email",
    "password is too", "please try again", "unable to create",
)
_SUCCESS_MARKERS = ("welcome", "dashboard", "sign out", "log out", "my account")
_USERNAME_FIELDS = {"username", "user_name", "user", "login"}


def _clean_https_url(value: str) -> bool:
    parsed = urlsplit(str(value or ""))
    return bool(parsed.scheme == "https" and parsed.hostname
                and not parsed.username and not parsed.password)


def _fill_value(field_name: str, *, email: str, username: str, password: str) -> str | None:
    """Map a form field name onto a configured value; None means unsupported."""
    lowered = field_name.lower()
    if "email" in lowered:
        return email
    if lowered in _USERNAME_FIELDS:
        return username
    if "password" in lowered or lowered in {"pass", "pwd"}:
        return password
    if _SKIP_FIELD_RE.search(lowered):
        return ""  # leave preset hidden/CSRF values untouched
    return None


def provision_with_page(page, *, form_url: str, email: str, username: str,
                        password: str, scope_check) -> RegistrationResult:
    """Fill and submit one in-scope signup form on an injected page object."""
    if not _clean_https_url(form_url):
        return RegistrationResult("REGISTRATION_BLOCKED", "browser_form",
                                  detail="FORM_URL_NOT_CLEAN_HTTPS")
    if not callable(scope_check) or not scope_check(str(form_url)):
        return RegistrationResult("REGISTRATION_BLOCKED", "browser_form",
                                  detail="FORM_URL_OUT_OF_SCOPE")
    try:
        page.goto(str(form_url), timeout=30000)
        html = str(page.content() or "")[:1_000_000]
    except Exception as exc:  # noqa: BLE001 - browser boundary; fail closed
        return RegistrationResult("REGISTRATION_BLOCKED", "browser_form",
                                  detail=f"FORM_LOAD_FAILED:{type(exc).__name__}")
    workflows = discover_html_registration_forms(str(form_url), html)
    same_origin = [w for w in workflows if w.action_url]
    if not same_origin:
        detail = ("CROSS_ORIGIN_FORM_ACTION_BLOCKED" if workflows
                  else "NO_SAME_ORIGIN_SIGNUP_FORM")
        return RegistrationResult("REGISTRATION_BLOCKED", "browser_form", detail=detail)
    workflow = same_origin[0]
    lowered_html = html.lower()
    if workflow.requires_verification or any(m in lowered_html for m in _CAPTCHA_MARKERS):
        return RegistrationResult("OPERATOR_REQUIRED", "browser_form",
                                  detail="CAPTCHA_PRESENT_NO_SUBMISSION")
    fills: dict[str, str] = {}
    for field_name in workflow.fields:
        value = _fill_value(field_name, email=email, username=username, password=password)
        if value is None:
            return RegistrationResult(
                "REGISTRATION_BLOCKED", "browser_form",
                detail=f"UNSUPPORTED_REQUIRED_FIELD:{field_name[:40]}")
        if value:
            fills[field_name] = value
    if not any("email" in name.lower() for name in fills) or not any(
            "password" in name.lower() for name in fills):
        return RegistrationResult("REGISTRATION_BLOCKED", "browser_form",
                                  detail="NO_USABLE_IDENTITY_FIELDS")
    try:
        for field_name, value in fills.items():
            page.fill(f'[name="{field_name}"]', value)
        page.click('button[type="submit"], input[type="submit"]', timeout=10000)
    except Exception as exc:  # noqa: BLE001 - outcome unknown after interaction began
        return RegistrationResult(
            "SUBMIT_UNKNOWN", "browser_form", username=username, password=password,
            detail=f"SUBMIT_INTERACTION_FAILED:{type(exc).__name__}")
    with contextlib.suppress(Exception):
        page.wait_for_timeout(1500)
    try:
        outcome_text = str(page.content() or "")[:200_000].lower()
    except Exception:  # noqa: BLE001 - credentials were submitted; reconcile manually
        outcome_text = ""
    if any(marker in outcome_text for marker in _VERIFICATION_MARKERS):
        return RegistrationResult(
            "VERIFICATION_REQUIRED", "browser_form", username=username,
            password=password, verification_required=True,
            detail="Application asks for e-mail verification; completing via operator mailbox.")
    if any(marker in outcome_text for marker in _REJECTION_MARKERS):
        return RegistrationResult(
            "REGISTRATION_REJECTED", "browser_form", username=username,
            password=password, detail="FORM_REJECTED")
    if any(marker in outcome_text for marker in _SUCCESS_MARKERS):
        return RegistrationResult(
            "CREATED_NO_TOKEN", "browser_form", username=username,
            password=password,
            detail="Form accepted; no session token exposed, login step required.")
    return RegistrationResult(
        "SUBMIT_UNKNOWN", "browser_form", username=username, password=password,
        detail="OUTCOME_UNCLEAR_AFTER_SUBMIT")


def _resolver_rules_for(form_url: str) -> str:
    host = (urlsplit(str(form_url)).hostname or "").lower()
    if not host:
        return ""
    try:
        pinned_ip = socket.gethostbyname(host)
    except OSError:
        return ""
    return f"MAP {host} {pinned_ip}"


def provision_browser_registration(*, form_url: str, email: str, username: str,
                                   password: str, scope_check) -> RegistrationResult:
    """Production entry point: isolated Chromium under the exclusive stage."""
    from playwright.sync_api import sync_playwright

    from .browser import (
        _browser_service_slot,
        _chromium_identities,
        _direct_child_identities,
        _discover_driver_identities,
        _launch_chromium,
        _reap_browser_tree,
    )
    from .resource_guard import exclusive_memory_stage

    @exclusive_memory_stage("browser_registration")
    def _run(page):
        return provision_with_page(page, form_url=form_url, email=email,
                                   username=username, password=password,
                                   scope_check=scope_check)

    if not _clean_https_url(form_url):
        return RegistrationResult("REGISTRATION_BLOCKED", "browser_form",
                                  detail="FORM_URL_NOT_CLEAN_HTTPS")
    resolver_rules = _resolver_rules_for(form_url)
    if not resolver_rules:
        # Never launch unpinned: recon pins scope hosts to resolved IPs,
        # and the registration driver must fail closed the same way rather
        # than opening a DNS-rebinding window on a scope-approved host.
        return RegistrationResult("REGISTRATION_BLOCKED", "browser_form",
                                  detail="DNS_PINNING_UNAVAILABLE")
    baseline_children = _direct_child_identities(os.getpid())
    baseline_chromium = _chromium_identities()
    driver_identities: list = []
    try:
        with _browser_service_slot(), sync_playwright() as playwright:
            browser = _launch_chromium(
                playwright, resolver_rules=resolver_rules)
            driver_identities = _discover_driver_identities(baseline_children)
            try:
                page = browser.new_page()
                return _run(page)
            finally:
                with contextlib.suppress(Exception):
                    browser.close()
    except Exception as exc:  # noqa: BLE001 - browser unavailable fails closed
        return RegistrationResult(
            "REGISTRATION_BLOCKED", "browser_form",
            detail=f"BROWSER_UNAVAILABLE:{type(exc).__name__}")
    finally:
        # Graceful close can fail under the same memory pressure that makes
        # cleanup necessary; terminate and verify only this launch's owned
        # tree (driver ancestry + pid/starttime identity), never every
        # system-wide node/chrome process.
        try:
            cleanup = _reap_browser_tree(
                driver_identities, baseline_children, baseline_chromium)
        except Exception as exc:  # noqa: BLE001 - cleanup failure is logged, never raised
            _LOG.warning("Browser registration tree cleanup failed: error_type=%s",
                         type(exc).__name__)
        else:
            if cleanup.get("orphans_after") not in (0, None):
                _LOG.warning(
                    "Browser registration tree cleanup incomplete: orphans_after=%s "
                    "remaining_pids=%s",
                    cleanup.get("orphans_after"), cleanup.get("remaining_pids"))
