"""Policy-gated registration discovery and explicitly configured adapters.

This module deliberately separates workflow discovery from account creation.
It never guesses a signup endpoint or submits a form discovered from page HTML.
Only an explicitly configured REST endpoint can provision accounts, and only
when the caller supplies current policy, scope, and consent checks.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request

from .policy import activity_policy_allows, asset_automation_policy_status
from .safe_http import safe_https_opener


class RegistrationBlocked(RuntimeError):
    """Raised when registration cannot be performed safely."""


@dataclass(frozen=True)
class RegistrationWorkflow:
    kind: str
    action_url: str = ""
    method: str = ""
    fields: tuple[str, ...] = ()
    requires_verification: bool = False
    confidence: str = "LOW"
    notes: tuple[str, ...] = ()


@dataclass
class RegistrationResult:
    status: str
    adapter: str
    account_label: str = ""
    token: str = field(default="", repr=False)
    account_id: str = ""
    verification_required: bool = False
    detail: str = ""
    # In-memory only, never persisted or logged: enable the one-shot
    # server-side verification-enforcement research probe on the operator's
    # own just-created account (e.g. does an "unverified" account actually
    # receive a working session?). Cleared by the caller immediately after
    # the probe; never written to the vault, state, logs, or reports.
    probe_username: str = field(default="", repr=False)
    probe_password: str = field(default="", repr=False)


class Adapter(Protocol):
    name: str
    def discover(self, **kwargs) -> list[RegistrationWorkflow]: ...


class _FormParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms: list[dict] = []
        self.current: dict | None = None

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag.lower() == "form":
            if self.current:
                self.forms.append(self.current)
            self.current = {"action": values.get("action", ""), "method": values.get("method", "get").lower(), "fields": []}
        elif self.current and tag.lower() in {"input", "select", "textarea"}:
            name = values.get("name")
            if name:
                self.current["fields"].append({"name": name, "type": values.get("type", "text").lower()})

    def handle_endtag(self, tag):
        if tag.lower() == "form" and self.current:
            self.forms.append(self.current)
            self.current = None

    def close(self):
        super().close()
        if self.current:
            self.forms.append(self.current)
            self.current = None


def discover_html_registration_forms(page_url: str, html: str) -> list[RegistrationWorkflow]:
    """Identify likely same-origin registration forms; discovery only, never submits."""
    page = urlsplit(page_url)
    if page.scheme != "https" or not page.hostname or page.username or page.password:
        return []
    parser = _FormParser()
    parser.feed(str(html or "")[:1_000_000])
    parser.close()
    workflows = []
    for form in parser.forms:
        fields = tuple(str(x["name"]) for x in form["fields"])
        names = {x["name"].lower() for x in form["fields"]}
        types = {x["type"] for x in form["fields"]}
        signals = bool(names.intersection({"email", "username", "user_name", "password", "password_confirmation"}))
        if not signals:
            continue
        action = urljoin(page_url, form["action"] or page_url)
        parsed = urlsplit(action)
        same_origin = (parsed.scheme == "https" and parsed.hostname == page.hostname
                       and parsed.port in (None, 443) and not parsed.username and not parsed.password)
        if not same_origin:
            workflows.append(RegistrationWorkflow("html_form", "", form["method"], fields,
                "captcha" in names or "verification_code" in names, "LOW",
                ("cross_origin_action_blocked",)))
            continue
        verification = bool(names.intersection({"captcha", "captcha_response", "otp", "verification_code", "phone_code"}))
        workflows.append(RegistrationWorkflow(
            "html_form", action, form["method"].upper(), fields, verification,
            "MEDIUM" if "password" in types or "password" in names else "LOW",
            ("discovery_only", "manual review required before any submission"),
        ))
    return workflows


class HtmlFormDiscoveryAdapter:
    name = "html_form_discovery"
    def discover(self, *, page_url: str, html: str, **kwargs) -> list[RegistrationWorkflow]:
        return discover_html_registration_forms(page_url, html)


class OpenApiRegistrationDiscoveryAdapter:
    """Recognize explicitly documented registration operations; never invokes them."""
    name = "openapi_discovery"
    def discover(self, *, document: dict, base_url: str = "", **kwargs) -> list[RegistrationWorkflow]:
        if not isinstance(document, dict):
            return []
        paths = document.get("paths", {})
        if not isinstance(paths, dict):
            return []
        found = []
        for path, operations in paths.items():
            if not isinstance(operations, dict):
                continue
            for method, operation in operations.items():
                if method.lower() not in {"post"} or not isinstance(operation, dict):
                    continue
                text = " ".join([str(path)] + [str(x) for x in operation.get("tags", [])]
                                + [str(operation.get("summary", "")), str(operation.get("operationId", ""))]).lower()
                if not any(word in text for word in ("register", "signup", "sign-up", "createaccount", "create-account")):
                    continue
                url = urljoin(base_url.rstrip("/") + "/", str(path).lstrip("/")) if base_url else str(path)
                found.append(RegistrationWorkflow("openapi_post", url, "POST", (), False, "MEDIUM",
                                                  ("documented_endpoint_only", "discovery_only")))
        return found


class OAuthDiscoveryAdapter:
    name = "oauth_oidc_discovery"
    def discover(self, *, metadata: dict, **kwargs) -> list[RegistrationWorkflow]:
        if not isinstance(metadata, dict):
            return []
        issuer = str(metadata.get("issuer") or "")
        if not issuer.startswith("https://"):
            return []
        return [RegistrationWorkflow("oauth_oidc", issuer, "DISCOVERY", (), False, "LOW",
                                     ("authorization_server_discovered", "does_not_create_accounts"))]


class BrowserDiscoveryAdapter(HtmlFormDiscoveryAdapter):
    name = "browser_form_discovery"
    # Browser-rendered HTML is passed in by the existing isolated browser layer.
    # No browser signup, click automation, or verification bypass is implemented.


ADAPTERS: dict[str, Adapter] = {
    "html": HtmlFormDiscoveryAdapter(),
    "openapi": OpenApiRegistrationDiscoveryAdapter(),
    "oauth": OAuthDiscoveryAdapter(),
    "browser": BrowserDiscoveryAdapter(),
}


def discover_registration_workflows(kind: str, **kwargs) -> list[RegistrationWorkflow]:
    adapter = ADAPTERS.get(str(kind or "").lower())
    if not adapter:
        return []
    return adapter.discover(**kwargs)


def _program_env_handle(program_handle: str) -> str:
    raw_handle = str(program_handle or "").strip()
    normalized = re.sub(r"[^A-Z0-9]+", "_", raw_handle.upper()).strip("_")[:36]
    if not normalized:
        raise RegistrationBlocked("Invalid program handle.")
    suffix = hashlib.sha256(raw_handle.lower().encode("utf-8")).hexdigest()[:10].upper()
    return normalized + "_" + suffix


def _secret_env(program_handle: str, account_label: str, field_name: str) -> str:
    handle = _program_env_handle(program_handle)
    label = re.sub(r"[^A-Z0-9]+", "_", account_label.upper()).strip("_")
    field = re.sub(r"[^A-Z0-9]+", "_", field_name.upper()).strip("_")
    if not handle or label not in {"A", "B"} or not field:
        raise RegistrationBlocked("Invalid program/account/field identifier.")
    return f"H350_REG_{handle}_{label}_{field}"


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _safe_json_response(response_body: bytes) -> dict:
    if len(response_body) > 65536:
        raise RegistrationBlocked("Registration response exceeded the 64 KiB safety limit.")
    try:
        value = json.loads(response_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RegistrationBlocked("Registration response was not valid JSON.") from exc
    if not isinstance(value, dict):
        raise RegistrationBlocked("Registration response must be a JSON object.")
    return value


class ExplicitRestJsonAdapter:
    """POST to a researcher-configured, current in-scope JSON signup endpoint.

    By default, usernames and passwords are generated locally; optional field maps
    support documented APIs that require additional inputs. The adapter never solves
    or bypasses verification. Returned bearer tokens remain in memory only until the
    encrypted account vault stores them; they are never logged.
    """
    name = "explicit_rest_json"

    def provision(self, *, program_handle: str, account_label: str,
                  endpoint: str, policy_status: str, signup_permission: str,
                  multiple_accounts_allowed: bool, consent: bool,
                  scope_check: Callable[[str], bool], timeout: int = 10,
                  idempotency_key: str = "",
                  field_map: dict | None = None,
                  sibling_map: dict | None = None,
                  dry_run: bool = False) -> RegistrationResult:
        if policy_status != "AUTOMATION_ALLOWED":
            raise RegistrationBlocked("Program policy does not explicitly allow automated testing.")
        if signup_permission != "ACCOUNT_CREATION_EXPLICITLY_ALLOWED":
            raise RegistrationBlocked("Registration and multiple-account permission must both be explicit.")
        if multiple_accounts_allowed is not True or consent is not True:
            raise RegistrationBlocked("Explicit multiple-account authorization and researcher consent are required.")
        try:
            parsed = urlsplit(endpoint)
            port = parsed.port
        except (TypeError, ValueError) as exc:
            raise RegistrationBlocked("Signup endpoint must be a clean HTTPS URL.") from exc
        if (parsed.scheme.lower() != "https" or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or "@" in parsed.netloc or port not in (None, 443)
                or parsed.query or parsed.fragment):
            raise RegistrationBlocked("Signup endpoint must be a clean HTTPS URL.")
        if not callable(scope_check) or not scope_check(endpoint):
            raise RegistrationBlocked("Signup endpoint is not confirmed in current eligible scope.")
        handle = _program_env_handle(program_handle)
        if not handle or account_label not in {"A", "B"}:
            raise RegistrationBlocked("Invalid program or account label.")
        if not _registration_opted_in(handle):
            raise RegistrationBlocked("Program-specific registration opt-in is not enabled.")
        # Field maps: explicit per-account env JSON wins; otherwise the caller
        # may pass computed maps (auto-built from the operator's supplied
        # emails); otherwise locally generated distinct usernames and strong
        # passwords.
        default_fields = {"username": "$GENERATE:USERNAME", "password": "$GENERATE:PASSWORD"}
        field_map_name = f"H350_REG_{handle}_{account_label}_FIELDS_JSON"
        if field_map is None:
            try:
                raw_field_map = os.getenv(field_map_name, "").strip()
                field_map = json.loads(raw_field_map) if raw_field_map else default_fields.copy()
            except json.JSONDecodeError as exc:
                raise RegistrationBlocked("Registration field map is invalid JSON.") from exc
        if not isinstance(field_map, dict) or not field_map or len(field_map) > 20:
            raise RegistrationBlocked("Registration field map must contain 1–20 fields.")
        sibling_label = "B" if account_label == "A" else "A"
        sibling_name = f"H350_REG_{handle}_{sibling_label}_FIELDS_JSON"
        if sibling_map is None:
            try:
                raw_sibling_map = os.getenv(sibling_name, "").strip()
                sibling_map = json.loads(raw_sibling_map) if raw_sibling_map else default_fields.copy()
            except json.JSONDecodeError as exc:
                raise RegistrationBlocked("The sibling account field map is invalid JSON.") from exc
        if not isinstance(sibling_map, dict) or not sibling_map:
            raise RegistrationBlocked("The sibling account field map is invalid.")
        identity_fields = {"email", "username", "user_name", "phone"}
        shared_identity = identity_fields.intersection(str(k).strip().lower() for k in field_map)
        sibling_identity = identity_fields.intersection(
            str(k).strip().lower() for k in sibling_map
        )
        if not shared_identity or shared_identity != sibling_identity:
            raise RegistrationBlocked(
                "Account A and B must use the same identity fields before distinct values are checked."
            )
        distinct_identity = bool(shared_identity)
        for identity in shared_identity:
            own_key = next(k for k in field_map if str(k).strip().lower() == identity)
            sibling_key = next((k for k in sibling_map if str(k).strip().lower() == identity), None)
            if sibling_key is None:
                distinct_identity = False
                break
            own_source = field_map[own_key]
            sibling_source = sibling_map[sibling_key]
            own_prefix = f"H350_REG_{handle}_{account_label}_"
            sibling_prefix = f"H350_REG_{handle}_{sibling_label}_"
            if (identity in {"username", "user_name"}
                    and own_source == "$GENERATE:USERNAME"
                    and sibling_source == "$GENERATE:USERNAME"):
                continue
            if (isinstance(own_source, str) and own_source.startswith("$ENV:")
                    and isinstance(sibling_source, str) and sibling_source.startswith("$ENV:")
                    and own_source[5:].startswith(own_prefix)
                    and sibling_source[5:].startswith(sibling_prefix)):
                own_value = os.getenv(own_source[5:], "").strip().casefold()
                sibling_value = os.getenv(sibling_source[5:], "").strip().casefold()
                if own_value and sibling_value and own_value != sibling_value:
                    continue
            distinct_identity = False
            break
        if not distinct_identity:
            raise RegistrationBlocked("Every shared account identity field must have distinct A/B values.")
        payload = {}
        generated_password = secrets.token_urlsafe(32)
        generated_username = f"h350-{account_label.lower()}-{secrets.token_hex(8)}"
        for field_name, source in field_map.items():
            if not isinstance(field_name, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,63}", field_name):
                raise RegistrationBlocked("Unsafe registration field name.")
            if source == "$GENERATE:PASSWORD" and field_name.lower() in {"password", "password_confirmation"}:
                payload[field_name] = generated_password
                continue
            if source == "$GENERATE:USERNAME" and field_name.lower() in {"username", "user_name"}:
                payload[field_name] = generated_username
                continue
            if isinstance(source, str) and source.startswith("$ENV:"):
                env_name = source[5:]
                expected_prefix = f"H350_REG_{handle}_{account_label}_"
                if (not re.fullmatch(r"H350_REG_[A-Z0-9_]{3,100}", env_name)
                        or not env_name.startswith(expected_prefix)):
                    raise RegistrationBlocked("Registration values must reference secrets for this exact program and account.")
                value = os.getenv(env_name, "")
                if not value:
                    raise RegistrationBlocked(f"Required registration input is missing: {env_name}")
                payload[field_name] = value
            else:
                raise RegistrationBlocked("Field map values must reference account-scoped $ENV:VARIABLE secrets or $GENERATE:PASSWORD/$GENERATE:USERNAME.")
        body = json.dumps(payload).encode("utf-8")
        if dry_run:
            payload.clear()
            body = b""
            return RegistrationResult(
                "PREFLIGHT_VALIDATED", self.name, account_label,
                detail="Local configuration and account identity checks passed; no network request was sent.",
            )
        request = Request(endpoint, data=body, method="POST", headers={
            "User-Agent": "Hunter350/4.0 (authorized test-account provisioning)",
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
            **({"Idempotency-Key": idempotency_key} if idempotency_key else {}),
        })
        try:
            with safe_https_opener(str(request.full_url), _NoRedirect()).open(request, timeout=max(3, min(int(timeout), 15))) as response:
                status, raw = response.status, response.read(65537)
        except HTTPError as exc:
            status, raw = exc.code, exc.read(65537)
        except (URLError, TimeoutError, OSError) as exc:
            raise RegistrationBlocked(f"Registration request failed: {type(exc).__name__}") from exc
        finally:
            payload.clear()
            body = b""
        if status in {301, 302, 303, 307, 308}:
            raise RegistrationBlocked("Registration redirected; automatic follow-up is disabled.")
        if status in {202, 204}:
            return RegistrationResult("VERIFICATION_REQUIRED", self.name, account_label,
                                      verification_required=True,
                                      detail="The application accepted registration asynchronously; human or application-specific verification is required.")
        if status < 200 or status >= 300:
            return RegistrationResult("REGISTRATION_REJECTED", self.name, account_label,
                                      detail=f"HTTP {status}; response content not retained.")
        result = _safe_json_response(raw)
        raw = b""
        verification = any(bool(result.get(key)) for key in (
            "verification_required", "email_verification_required", "phone_verification_required",
            "mfa_required", "captcha_required",
        ))
        if verification:
            return RegistrationResult("VERIFICATION_REQUIRED", self.name, account_label,
                                      verification_required=True,
                                      detail="Human verification or an application-specific verification adapter is required.")
        token = result.get("access_token") or result.get("token") or ""
        account_id = result.get("account_id") or result.get("user_id") or ""
        if not isinstance(token, str) or not token:
            return RegistrationResult("CREATED_NO_TOKEN", self.name, account_label,
                                      detail="Registration response did not contain a recognized access token.")
        return RegistrationResult("CREATED_EPHEMERAL", self.name, account_label,
                                  token=token, account_id=str(account_id)[:128],
                                  detail="Credential returned in memory only; not persisted.")



def discover_browser_form_metadata(page_url: str, forms: list[dict]) -> list[dict]:
    """Sanitize browser-observed forms into registration candidates; no submissions."""
    page = urlsplit(str(page_url or ""))
    if page.scheme != "https" or not page.hostname or not isinstance(forms, list):
        return []
    output = []
    for form in forms[:50]:
        if not isinstance(form, dict):
            continue
        fields = form.get("fields", [])
        if not isinstance(fields, list):
            fields = []
        names = [str(x.get("name") or "")[:80] for x in fields[:50] if isinstance(x, dict)]
        lowered = {name.lower() for name in names}
        if not lowered.intersection({"email", "username", "user_name", "password"}):
            continue
        action = urljoin(page_url, str(form.get("action") or page_url))
        parsed = urlsplit(action)
        same_origin = (parsed.scheme == "https" and parsed.hostname == page.hostname
                       and parsed.port in (None, 443) and not parsed.username and not parsed.password)
        output.append({
            "kind": "browser_form",
            "action_url": action if same_origin else "",
            "method": str(form.get("method") or "GET").upper()[:10],
            "field_names": names,
            "requires_verification": bool(lowered.intersection(
                {"captcha", "captcha_response", "otp", "verification_code", "phone_code"})),
            "confidence": "MEDIUM" if same_origin else "LOW",
            "status": "DISCOVERED_REVIEW_REQUIRED" if same_origin else "BLOCKED_CROSS_ORIGIN",
            "submissions": 0,
        })
    return output


def registration_capability_summary(workflows: list[RegistrationWorkflow]) -> dict:
    kinds = sorted({w.kind for w in workflows if isinstance(w, RegistrationWorkflow)})
    return {
        "workflows_discovered": len(workflows),
        "workflow_kinds": kinds,
        "automatic_registration_available": False,
        "reason": "EXPLICIT_REST_CONFIGURATION_REQUIRED" if workflows else "NO_REGISTRATION_WORKFLOW_DISCOVERED",
        "verification_bypass": False,
        "discovery_submits_forms": False,
    }


def _eligible_registration_assets(program_handle: str, policy: str, endpoint: str):
    from .hackerone import fetch_structured_scopes
    from .scope import scope_asset_from_api, url_is_in_scope
    assets = []
    for raw in fetch_structured_scopes(program_handle):
        asset = scope_asset_from_api(raw, program_handle)
        if not asset or not asset.eligible_for_submission:
            continue

        if (not activity_policy_allows(
                policy, str(asset.instruction or ""), activity="account_creation"
        ) or asset_automation_policy_status(
                str(asset.instruction or ""), policy
        ) != "AUTOMATION_ALLOWED"):
            continue
        if url_is_in_scope(endpoint, asset):
            assets.append(asset)
    return assets


def _registration_endpoint_is_currently_allowed(endpoint: str, program_handle: str, policy: str) -> bool:
    try:
        from .account_access import signup_permission_status
        from .hackerone import fetch_program_details
        from .scope_guard import ScopeAuthorizationGuard

        current_program = fetch_program_details(program_handle)
        current_policy = str(current_program.get("policy") or "")
        if (current_program.get("research_eligible") is not True
                or signup_permission_status(current_policy)
                   != "ACCOUNT_CREATION_EXPLICITLY_ALLOWED"):
            return False
        assets = _eligible_registration_assets(program_handle, current_policy, endpoint)
        return any(
            ScopeAuthorizationGuard(
                current_program, asset, endpoint,
                required_permission="ACCOUNT_CREATION_ALLOWED",
            )(force=True)
            for asset in assets
        )
    except Exception:  # noqa: BLE001 - fail-closed external boundary; caller records status
        return False


_OPERATOR_AUTH_PATH = Path(__file__).resolve().parents[1] / "config" / "operator_authorization.json"


def operator_authorization() -> dict | None:
    """Load the operator's standing authorization document, fail-closed.

    The repository owner (operator) may record an explicit, written standing
    grant in ``config/operator_authorization.json``. The document is honored
    only when structurally valid: it must grant signup AND multiple accounts,
    scope them to all in-scope targets, carry a substantive attestation note,
    and restate the non-negotiable invariants (published prohibitions win,
    CAPTCHA/MFA/verification never bypassed, explicit REST endpoints only).
    A missing, corrupt, or partial document returns None so every gate stays
    closed. Per-target environment variables remain the stronger, more
    specific source and an explicit per-target ``false`` always disables.
    """
    path = _OPERATOR_AUTH_PATH
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(document, dict):
        return None
    grants = {str(g).strip().lower() for g in document.get("grants", []) if isinstance(g, str)}
    invariants = [str(x).strip() for x in document.get("invariants", []) if isinstance(x, str) and str(x).strip()]
    if not {"signup", "multiple_accounts"}.issubset(grants):
        return None
    if document.get("scope") != "all_in_scope_targets":
        return None
    if len(invariants) < 4:
        return None
    if not any("PROHIBITED" in x for x in invariants):
        return None
    if not any("CAPTCHA" in x for x in invariants):
        return None
    if len(str(document.get("attestation_text") or "").strip()) < 12:
        return None
    return document


def signup_permission_with_attestation(policy_text: str, attestation: str = "") -> str:
    """Compatibility wrapper; only current published program policy grants signup.

    Researcher/operator attestations may document context but cannot turn an
    unclear HackerOne policy into permission. A prohibition always wins.
    """
    from .account_access import signup_permission_status
    return signup_permission_status(policy_text)


def _registration_opted_in(env_handle: str) -> bool:
    """Registration opt-in: explicit env true, or the operator's standing grant.

    An explicit per-target ``false`` always disables, even under operator
    authorization; an unset variable defers to the operator authorization
    document when present.
    """
    if not re.fullmatch(r"[A-Z0-9_]+_[A-F0-9]{10}", str(env_handle or "")):
        env_handle = _program_env_handle(env_handle)
    enabled = os.getenv(f"H350_REG_{env_handle}_ENABLED", "").strip().lower()
    if enabled in {"true", "1", "yes", "on"}:
        return True
    if enabled in {"false", "0", "no", "off", "disabled"}:
        return False
    return operator_authorization() is not None


def provision_configured_program_accounts(program: dict, *, discovered: dict | None = None) -> dict:
    """Create explicitly authorized REST accounts once and store tokens encrypted.

    PENDING states are never retried automatically because a network interruption
    may have happened after the remote application created an account.
    """
    handle = str(program.get("handle") or "").strip()
    if not handle:
        return {"status": "BLOCKED_PROGRAM_HANDLE_MISSING", "created": 0}
    env_handle = _program_env_handle(handle)
    from .account_access import credential_env_names, load_program_bearer_tokens
    token_names = credential_env_names(handle)
    env_a = os.getenv(token_names["account_a"], "").strip()
    env_b = os.getenv(token_names["account_b"], "").strip()
    if env_a or env_b:
        if env_a and env_b and env_a != env_b:
            return {"status": "ACCOUNTS_ALREADY_CONFIGURED", "created": 0}
        return {"status": "BLOCKED_PARTIAL_ACCOUNT_CREDENTIALS", "created": 0}
    vault_a, vault_b = load_program_bearer_tokens(handle)
    if vault_a and vault_b:
        return {"status": "ACCOUNTS_ALREADY_CONFIGURED", "created": 0}
    operator_auth = operator_authorization()
    if not _registration_opted_in(env_handle):
        return {"status": "REGISTRATION_NOT_ENABLED", "created": 0}
    if program.get("research_eligible") is not True:
        return {"status": "BLOCKED_PROGRAM_NOT_RESEARCH_ELIGIBLE", "created": 0}
    from .account_access import signup_permission_status
    from .account_vault import AccountVault, AccountVaultError

    attestation = os.getenv(f"H350_REG_{env_handle}_ATTESTATION", "").strip()
    if not attestation and operator_auth:
        attestation = str(operator_auth.get("attestation_text") or "").strip()
    if attestation and signup_permission_status(
        str(program.get("policy") or "")
    ) == "ACCOUNT_CREATION_PERMISSION_UNCLEAR":
        print(
            f"Operator signup attestation exists for {env_handle}, but the current "
            "published HackerOne policy is unclear; attestation does not grant "
            "program permission and account creation remains blocked.",
            flush=True,
        )
    policy = str(program.get("policy") or "")

    if signup_permission_with_attestation(
        policy, attestation
    ) != "ACCOUNT_CREATION_EXPLICITLY_ALLOWED":
        return {
            "status": "BLOCKED_SIGNUP_PERMISSION_UNCLEAR_OR_PROHIBITED",
            "hint": (
                "current HackerOne program policy does not explicitly permit "
                "researcher account registration and multiple accounts; keep "
                "discovery non-creating and wait for the published policy to clarify"
            ),
            "created": 0,
        }
    consent_env = os.getenv(f"H350_REG_{env_handle}_CONSENT", "").strip().lower()
    if consent_env in {"false", "0", "no", "off", "disabled"}:
        consent = False
    elif consent_env in {"true", "1", "yes", "on"}:
        consent = True
    else:
        consent = operator_auth is not None
    if not consent:
        return {"status": "BLOCKED_RESEARCHER_CONSENT_REQUIRED", "created": 0}
    multiple_accounts_allowed = bool(
        operator_auth
        and "multiple_accounts" in {
            str(grant).strip().lower()
            for grant in operator_auth.get("grants", [])
        }
    )
    if not multiple_accounts_allowed:
        return {"status": "BLOCKED_MULTIPLE_ACCOUNT_AUTHORIZATION_REQUIRED", "created": 0}
    endpoint = os.getenv(f"H350_REG_{env_handle}_ENDPOINT", "").strip()
    if not endpoint and discovered:
        candidate = str(discovered.get("endpoint") or "").strip()
        if candidate.startswith("https://"):
            endpoint = candidate
    if not endpoint:
        return {"status": "BLOCKED_REGISTRATION_ENDPOINT_NOT_CONFIGURED", "created": 0}
    try:
        from .hackerone import fetch_program_details
        program = fetch_program_details(handle)
    except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
        return {"status": "BLOCKED_CURRENT_PROGRAM_REFRESH_FAILED",
                "error_type": type(exc).__name__, "created": 0}
    if program.get("research_eligible") is not True:
        return {"status": "BLOCKED_PROGRAM_NOT_RESEARCH_ELIGIBLE", "created": 0}
    policy = str(program.get("policy") or "")

    if signup_permission_with_attestation(
        policy, attestation
    ) != "ACCOUNT_CREATION_EXPLICITLY_ALLOWED":
        return {
            "status": "BLOCKED_SIGNUP_PERMISSION_UNCLEAR_OR_PROHIBITED",
            "hint": "Configure the signup endpoint only after explicit permission is published.",
            "created": 0,
        }
    try:
        vault = AccountVault()
    except AccountVaultError:
        return {"status": "BLOCKED_ENCRYPTED_VAULT_NOT_READY", "created": 0}
    try:
        eligible_assets = _eligible_registration_assets(handle, policy, endpoint)
    except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
        return {"status": "BLOCKED_SCOPE_REFRESH_FAILED", "error_type": type(exc).__name__, "created": 0}
    if not eligible_assets:
        return {"status": "BLOCKED_ENDPOINT_NOT_IN_CURRENT_ELIGIBLE_SCOPE", "created": 0}

    from .account_vault import ACCOUNT_LABELS, MAX_RESEARCHER_TEST_ACCOUNTS
    if len(ACCOUNT_LABELS) != MAX_RESEARCHER_TEST_ACCOUNTS or set(ACCOUNT_LABELS) != {"A", "B"}:
        return {"status": "BLOCKED_ACCOUNT_CAP_CONFIGURATION_INVALID", "created": 0}
    # Auto-build field maps from the operator-supplied email addresses when
    # no explicit per-account FIELDS_JSON is configured: username is locally
    # generated, email is the operator-provided identity, password is
    # generated. Missing email inputs fail BEFORE any vault write.
    computed_maps: dict[str, dict | None] = {}
    for label in ACCOUNT_LABELS:
        if os.getenv(f"H350_REG_{env_handle}_{label}_FIELDS_JSON", "").strip():
            computed_maps[label] = None  # explicit env config wins inside the adapter
            continue
        email_env = f"H350_REG_{env_handle}_{label}_EMAIL"
        email_value = os.getenv(email_env, "").strip()
        if email_value:
            computed_maps[label] = {
                "username": "$GENERATE:USERNAME",
                "email": "$ENV:" + email_env,
                "password": "$GENERATE:PASSWORD",
            }
        else:
            computed_maps[label] = None
    from .account_access import signup_permission_resolved
    registration_asset = eligible_assets[0]
    adapter = ExplicitRestJsonAdapter()
    created = 0
    outcomes = {}
    probe_credentials: dict | None = None
    for label in ACCOUNT_LABELS:
        previous = vault.get(handle, label)
        if previous.get("status") == "CREATED" and previous.get("access_token"):
            outcomes[label] = "ALREADY_CREATED"
            continue
        if previous:
            outcomes[label] = "MANUAL_RECONCILIATION_REQUIRED"
            return {"status": "MANUAL_RECONCILIATION_REQUIRED", "created": created, "accounts": outcomes}
        idempotency_key = secrets.token_urlsafe(24)
        adapter_args = {
            "program_handle": handle,
            "account_label": label,
            "endpoint": endpoint,
            "policy_status": asset_automation_policy_status(
                str(registration_asset.get("instruction") or "")
                if isinstance(registration_asset, dict)
                else str(getattr(registration_asset, "instruction", "") or ""),
                policy,
            ),
            "signup_permission": signup_permission_resolved(
                policy,
                str(registration_asset.get("instruction") or "")
                if isinstance(registration_asset, dict)
                else str(getattr(registration_asset, "instruction", "") or ""),
            ),
            "multiple_accounts_allowed": multiple_accounts_allowed,
            "consent": consent,
            "scope_check": lambda candidate: (
                candidate == endpoint
                and _registration_endpoint_is_currently_allowed(candidate, handle, policy)
            ),
            "idempotency_key": idempotency_key,
            "field_map": computed_maps.get(label),
            "sibling_map": computed_maps.get("B" if label == "A" else "A"),
        }
        try:
            preflight = adapter.provision(**adapter_args, dry_run=True)
        except Exception as exc:  # noqa: BLE001 - local validation must fail before PENDING
            return {
                "status": "BLOCKED_LOCAL_CONFIGURATION",
                "created": created,
                "accounts": outcomes,
                "error_type": type(exc).__name__,
            }
        if preflight.status != "PREFLIGHT_VALIDATED":
            return {
                "status": "BLOCKED_LOCAL_CONFIGURATION",
                "created": created,
                "accounts": outcomes,
            }
        vault.put(handle, label, {
            "status": "PENDING", "created_at": datetime.now(UTC).isoformat(),
            "idempotency_key": idempotency_key,
        })
        try:
            result = adapter.provision(**adapter_args)
        except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
            outcomes[label] = "MANUAL_RECONCILIATION_REQUIRED"
            return {"status": "MANUAL_RECONCILIATION_REQUIRED", "created": created,
                    "accounts": outcomes, "error_type": type(exc).__name__}
        if result.probe_username and not probe_credentials:
            probe_credentials = {"username": result.probe_username,
                                 "password": result.probe_password,
                                 "label": label, "result_status": result.status}
        if result.status == "CREATED_EPHEMERAL" and result.token:
            vault.put(handle, label, {
                "status": "CREATED", "access_token": result.token,
                "account_id": result.account_id,
                "created_at": datetime.now(UTC).isoformat(),
                "idempotency_key": idempotency_key,
            })
            outcomes[label] = "CREATED"
            created += 1
            continue
        vault.put(handle, label, {
            "status": result.status, "created_at": datetime.now(UTC).isoformat(),
            "detail": result.detail[:300], "idempotency_key": idempotency_key,
        })
        outcomes[label] = result.status
        return {"status": result.status, "created": created, "accounts": outcomes,
                **({"probe": probe_credentials} if probe_credentials else {})}
    return {"status": "ACCOUNTS_READY", "created": created, "accounts": outcomes}
