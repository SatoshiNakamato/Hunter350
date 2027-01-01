"""Policy-gated registration discovery and provisioning.

Discovery stays non-creating. Account creation itself is policy-driven:
the number of accounts created is the limit the target program's current
published policy actually permits (account_access.account_creation_limit,
hard-capped at two), using an explicitly configured or autonomously
discovered REST signup endpoint, or a configured browser form when policy
explicitly permits automated registration. Verification offered by the
application is completed through the operator mailbox / configured
verification endpoint (account_lifecycle); CAPTCHA and other controls are
never bypassed, and ambiguous submissions are held for reconciliation
instead of being blindly retried.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request

from .safe_http import safe_https_opener, user_agent_for_url


class RegistrationBlocked(RuntimeError):
    """Raised when registration cannot be performed safely."""


class RegistrationTransportError(RegistrationBlocked):
    """Registration POST may or may not have arrived (ambiguous outcome).

    Distinct from validation blocks raised before any request is sent:
    callers must reconcile manually instead of blindly re-submitting.
    """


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
    # Just-created account credentials (generated locally or resolved from
    # operator env) for vault persistence and post-verification login.
    # In-memory only, never logged.
    username: str = field(default="", repr=False)
    password: str = field(default="", repr=False)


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
    # Submission lives in browser_registration and runs only under explicit
    # program permission plus current scope checks; never as a bypass.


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
                  program_policy: str, multiple_accounts_allowed: bool, consent: bool,
                  scope_check: Callable[[str], bool], asset_instruction: str = "",
                  timeout: int = 10,
                  idempotency_key: str = "",
                  field_map: dict | None = None,
                  sibling_map: dict | None = None,
                  permitted_limit: int = 2) -> RegistrationResult:
        from .policy import activity_policy_allows
        single_account = int(permitted_limit) < 2
        required_status = ("ACCOUNT_CREATION_PERMITTED_SINGLE" if single_account
                           else "ACCOUNT_CREATION_EXPLICITLY_ALLOWED")
        required_activity = ("account_creation_single" if single_account
                             else "account_creation")
        if (policy_status != required_status
                or not activity_policy_allows(
                    program_policy, asset_instruction, activity=required_activity,
                )):
            raise RegistrationBlocked("Current program policy does not explicitly allow this account-creation action.")
        if single_account:
            if account_label != "A":
                raise RegistrationBlocked("Single-account permission does not allow a second account.")
            if consent is not True:
                raise RegistrationBlocked("Researcher consent is required.")
        else:
            if signup_permission != "ACCOUNT_CREATION_EXPLICITLY_ALLOWED":
                raise RegistrationBlocked("Registration and multiple-account permission must both be explicit.")
            if multiple_accounts_allowed is not True or consent is not True:
                raise RegistrationBlocked("Explicit multiple-account authorization and researcher consent are required.")
        parsed = urlsplit(endpoint)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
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
        shared_identity = identity_fields.intersection(str(k).lower() for k in field_map)
        if not shared_identity:
            raise RegistrationBlocked("A unique email, username, or phone identity field is required.")
        distinct_identity = False
        if single_account:
            # One permitted account: a unique identity field (generated
            # username or operator-configured e-mail) is distinct by construction.
            distinct_identity = True
        for identity in (shared_identity if not single_account else ()):
            own_key = next(k for k in field_map if str(k).lower() == identity)
            sibling_key = next((k for k in sibling_map if str(k).lower() == identity), None)
            own_source, sibling_source = field_map[own_key], sibling_map.get(sibling_key) if sibling_key else None
            own_prefix = f"H350_REG_{handle}_{account_label}_"
            sibling_prefix = f"H350_REG_{handle}_{sibling_label}_"
            if (identity in {"username", "user_name"}
                    and own_source == "$GENERATE:USERNAME"
                    and sibling_source == "$GENERATE:USERNAME"):
                distinct_identity = True
            if (isinstance(own_source, str) and own_source.startswith("$ENV:")
                    and isinstance(sibling_source, str) and sibling_source.startswith("$ENV:")
                    and own_source[5:].startswith(own_prefix)
                    and sibling_source[5:].startswith(sibling_prefix)):
                own_value = os.getenv(own_source[5:], "")
                sibling_value = os.getenv(sibling_source[5:], "")
                if own_value and sibling_value and own_value != sibling_value:
                    distinct_identity = True
        if not distinct_identity:
            raise RegistrationBlocked("Account A and B must have distinct configured identity values.")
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
        captured_username = next(
            (str(v) for k, v in payload.items()
             if k.lower() in {"username", "user_name"} and isinstance(v, str)), "")
        captured_password = next(
            (str(v) for k, v in payload.items()
             if k.lower() in {"password", "password_confirmation"} and isinstance(v, str)), "")
        body = json.dumps(payload).encode("utf-8")
        request = Request(endpoint, data=body, method="POST", headers={
            "User-Agent": user_agent_for_url(endpoint, "Hunter350/4.0 (authorized test-account provisioning)"),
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
            raise RegistrationTransportError(
                f"Registration request failed: {type(exc).__name__}") from exc
        finally:
            payload.clear()
            body = b""
        if status in {301, 302, 303, 307, 308}:
            raise RegistrationBlocked("Registration redirected; automatic follow-up is disabled.")
        if status in {202, 204}:
            return RegistrationResult("VERIFICATION_REQUIRED", self.name, account_label,
                                      verification_required=True,
                                      username=captured_username, password=captured_password,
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
                                      username=captured_username, password=captured_password,
                                      detail="Human verification or an application-specific verification adapter is required.")
        token = result.get("access_token") or result.get("token") or ""
        account_id = result.get("account_id") or result.get("user_id") or ""
        if not isinstance(token, str) or not token:
            return RegistrationResult("CREATED_NO_TOKEN", self.name, account_label,
                                      username=captured_username, password=captured_password,
                                      detail="Registration response did not contain a recognized access token.")
        return RegistrationResult("CREATED_EPHEMERAL", self.name, account_label,
                                  token=token, account_id=str(account_id)[:128],
                                  username=captured_username, password=captured_password,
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
        "browser_form_submission_available": "browser_form" in kinds,
        "reason": "EXPLICIT_CONFIGURATION_REQUIRED" if workflows else "NO_REGISTRATION_WORKFLOW_DISCOVERED",
        "verification_bypass": False,
        "discovery_submits_forms": False,
    }


def _eligible_registration_assets(program_handle: str, policy: str, endpoint: str,
                                  permitted_limit: int = 2):
    from .policy import activity_policy_allows
    from .program_library import fetch_structured_scopes
    from .scope import scope_asset_from_api, url_is_in_scope
    assets = []
    for raw in fetch_structured_scopes(program_handle):
        asset = scope_asset_from_api(raw, program_handle)
        if not asset or not asset.eligible_for_submission:
            continue

        activity = ("account_creation_single" if int(permitted_limit) < 2
                    else "account_creation")
        if not activity_policy_allows(policy, str(asset.instruction or ""), activity=activity):
            continue
        if url_is_in_scope(endpoint, asset):
            assets.append(asset)
    return assets


def _registration_endpoint_is_currently_allowed(endpoint: str, program_handle: str, policy: str,
                                                permitted_limit: int = 2) -> bool:
    try:
        from .policy import activity_policy_allows
        from .program_library import fetch_program_details
        from .scope_guard import ScopeAuthorizationGuard

        current_program = fetch_program_details(program_handle)
        current_policy = str(current_program.get("policy") or "")
        if current_program.get("research_eligible") is not True:
            return False
        single = int(permitted_limit) < 2
        if not activity_policy_allows(
                current_policy,
                activity="account_creation_single" if single else "account_creation"):
            return False
        assets = _eligible_registration_assets(program_handle, current_policy, endpoint)
        return any(
            ScopeAuthorizationGuard(
                current_program, asset, endpoint,
                required_permission=("ACCOUNT_CREATION_SINGLE_ALLOWED" if single
                                     else "ACCOUNT_CREATION_ALLOWED"),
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


def signup_permission_with_attestation(policy_text: str, attestation: str = "", *, requires_multiple_accounts: bool = True) -> str:
    """Compatibility wrapper; only current published program policy grants signup.

    Researcher/operator attestations may document context but cannot turn an
    unclear manually supplied program policy into permission. A prohibition always wins.
    """
    from .account_access import signup_permission_status
    return signup_permission_status(policy_text, requires_multiple_accounts=requires_multiple_accounts)


def _registration_opted_in(env_handle: str) -> bool:
    """Registration opt-in: explicit env true, or the operator's standing grant.

    An explicit per-target ``false`` always disables, even under operator
    authorization; an unset variable defers to the operator authorization
    document when present.
    """
    enabled = os.getenv(f"H350_REG_{env_handle}_ENABLED", "").strip().lower()
    if enabled == "true":
        return True
    if enabled == "false":
        return False
    return operator_authorization() is not None


def _policy_status_label(permitted_limit: int) -> str:
    """Adapter-facing permission label for a computed account limit."""
    return ("ACCOUNT_CREATION_EXPLICITLY_ALLOWED" if int(permitted_limit) >= 2
            else "ACCOUNT_CREATION_PERMITTED_SINGLE")


def _registration_email_inputs(env_handle: str, account_label: str) -> tuple[str, str]:
    """Resolve the configured registration e-mail for one account label.

    Per-program env (``H350_REG_{handle}_{label}_EMAIL``) wins; otherwise the
    operator's global registration identities
    (``HUNTER350_REGISTRATION_EMAIL_{A,B}``) apply. Values live only in
    deployment secrets, never in the repository.
    """
    per_program = f"H350_REG_{env_handle}_{account_label}_EMAIL"
    value = os.getenv(per_program, "").strip()
    if value:
        return value, per_program
    global_name = f"HUNTER350_REGISTRATION_EMAIL_{account_label}"
    value = os.getenv(global_name, "").strip()
    if value:
        return value, global_name
    return "", per_program


def _hostname_of(url: str) -> str:
    return (urlsplit(str(url or "")).hostname or "").lower()


def provision_configured_program_accounts(program: dict, *, discovered: dict | None = None) -> dict:
    """Create the policy-permitted number of accounts once, tokens encrypted.

    The count created follows the program's current published permission
    (``account_creation_limit``): two when multiple accounts are explicitly
    allowed, one (label A only) when signup is explicitly permitted but
    multiple accounts are capped or conditioned, none when prohibited or
    unclear. PENDING rows are never retried automatically because a network
    interruption may have happened after the remote application created an
    account; VERIFICATION_* rows resume verification without re-registering.
    """
    handle = str(program.get("handle") or "").strip()
    if not handle:
        return {"status": "BLOCKED_PROGRAM_HANDLE_MISSING", "created": 0}
    env_handle = _program_env_handle(handle)
    from .account_access import (
        account_creation_limit,
        credential_env_names,
        load_program_bearer_tokens,
        signup_permission_status,
        written_authorization_required,
    )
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
    # OAuth-only accounts: operator-enrolled SSO sessions satisfy account
    # readiness with no username/password registration anywhere in the flow.
    # Never fall through to creating password accounts for enrolled slots:
    # unverified SSO sessions block provisioning instead of being replaced.
    try:
        from .account_access import ensure_sso_sessions_verified
        from .account_vault import AccountVault as _SsoStatusVault

        _sso_status = _SsoStatusVault().session_status(handle)
        _sso_present = isinstance(_sso_status, dict) and any(
            isinstance(_sso_status.get(label), dict)
            and _sso_status[label].get("present")
            for label in ("A", "B")
        )
    except Exception:  # noqa: BLE001 - vault unavailable; existing gates below decide fail-closed
        _sso_present = False
    if _sso_present:
        if ensure_sso_sessions_verified(handle):
            return {"status": "ACCOUNTS_ALREADY_CONFIGURED", "created": 0, "auth_mode": "SSO"}
        return {
            "status": "BLOCKED_SSO_SESSION_NOT_VERIFIED", "created": 0, "auth_mode": "SSO",
            "hint": (
                "OAuth SSO session(s) enrolled but not server-verified (expired, invalid, "
                "or identity unverified); sign in again via the provider, replace the "
                "secret file, and restart. Password account creation is not attempted "
                "for SSO-enrolled accounts."),
        }
    operator_auth = operator_authorization()
    if not _registration_opted_in(env_handle):
        return {"status": "REGISTRATION_NOT_ENABLED", "created": 0}
    if program.get("research_eligible") is not True:
        return {"status": "BLOCKED_PROGRAM_NOT_RESEARCH_ELIGIBLE", "created": 0}
    from .account_vault import ACCOUNT_LABELS, MAX_RESEARCHER_TEST_ACCOUNTS
    if len(ACCOUNT_LABELS) != MAX_RESEARCHER_TEST_ACCOUNTS:
        return {"status": "BLOCKED_ACCOUNT_CAP_CONFIGURATION_INVALID", "created": 0}

    attestation = os.getenv(f"H350_REG_{env_handle}_ATTESTATION", "").strip()
    if not attestation and operator_auth:
        attestation = str(operator_auth.get("attestation_text") or "").strip()
    policy = str(program.get("policy") or "")
    if attestation and signup_permission_status(
        policy
    ) == "ACCOUNT_CREATION_PERMISSION_UNCLEAR":
        print(
            f"Operator signup attestation exists for {env_handle}, but the current "
            "published manually supplied program policy does not unconditionally "
            "permit account creation; attestation does not grant program "
            "permission and account creation remains bounded by published policy.",
            flush=True,
        )

    def _blocked_permission(current_policy: str) -> dict:
        approval = written_authorization_required(current_policy)
        return {
            "status": "BLOCKED_SIGNUP_PERMISSION_UNCLEAR_OR_PROHIBITED",
            "hint": (
                "current manually supplied program policy does not explicitly permit "
                "researcher account registration; keep discovery non-creating and "
                "wait for the published policy to clarify"
                + (" (written authorization appears to be required)" if approval else "")
            ),
            "policy_status": signup_permission_status(current_policy),
            "permitted_max_accounts": 0,
            "approval_required": approval,
            "created": 0,
        }

    permitted_limit = account_creation_limit(policy)
    if permitted_limit < 1:
        return _blocked_permission(policy)

    consent_env = os.getenv(f"H350_REG_{env_handle}_CONSENT", "").strip().lower()
    if consent_env != "true" and not (operator_auth and consent_env != "false"):
        return {"status": "BLOCKED_RESEARCHER_CONSENT_REQUIRED", "created": 0}

    endpoint = os.getenv(f"H350_REG_{env_handle}_ENDPOINT", "").strip()
    if not endpoint and discovered:
        candidate = str(discovered.get("endpoint") or "").strip()
        if candidate.startswith("https://"):
            endpoint = candidate
    form_url = os.getenv(f"H350_REG_{env_handle}_FORM_URL", "").strip()

    try:
        from .account_vault import AccountVault, AccountVaultError
        vault = AccountVault()
    except AccountVaultError:
        return {"status": "BLOCKED_ENCRYPTED_VAULT_NOT_READY", "created": 0}

    from .account_lifecycle import RESUMABLE_VERIFICATION_STATUSES
    has_resumable = any(
        str(vault.get(handle, label).get("status") or "") in RESUMABLE_VERIFICATION_STATUSES
        for label in ACCOUNT_LABELS
    )
    if not endpoint and not form_url and not has_resumable:
        return {"status": "BLOCKED_REGISTRATION_ENDPOINT_NOT_CONFIGURED", "created": 0}

    # Re-fetch current program/policy before any submission, then re-derive
    # the permitted count from the freshest published policy.
    try:
        from .program_library import fetch_program_details
        program = fetch_program_details(handle)
    except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
        return {"status": "BLOCKED_CURRENT_PROGRAM_REFRESH_FAILED",
                "error_type": type(exc).__name__, "created": 0}
    if program.get("research_eligible") is not True:
        return {"status": "BLOCKED_PROGRAM_NOT_RESEARCH_ELIGIBLE", "created": 0}
    policy = str(program.get("policy") or "")
    permitted_limit = account_creation_limit(policy)
    if permitted_limit < 1:
        return _blocked_permission(policy)
    policy_status_label = _policy_status_label(permitted_limit)
    labels = ACCOUNT_LABELS[:permitted_limit]

    def _scope_allowed(candidate: str, *, limit: int) -> bool:
        return _registration_endpoint_is_currently_allowed(
            candidate, handle, policy, permitted_limit=limit)

    target_asset = None
    provision_delay = 0.0
    submission_url = endpoint or form_url
    if submission_url:
        try:
            eligible_assets = _eligible_registration_assets(
                handle, policy, submission_url, permitted_limit=permitted_limit)
        except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
            return {"status": "BLOCKED_SCOPE_REFRESH_FAILED", "error_type": type(exc).__name__, "created": 0}
        if not eligible_assets:
            return {"status": "BLOCKED_ENDPOINT_NOT_IN_CURRENT_ELIGIBLE_SCOPE", "created": 0}
        target_asset = max(eligible_assets, key=lambda item: len(item.identifier))
        from .rate_policy import request_delay_seconds
        try:
            configured_rate = max(1, int(os.getenv(
                "HUNTER350_REQUEST_RATE_LIMIT", os.getenv("HUNTER350_NUCLEI_RATE_LIMIT", "10")
            )))
        except (TypeError, ValueError):
            configured_rate = 10
        provision_delay = request_delay_seconds(policy, target_asset.instruction, configured_rate)

    # Auto-build field maps from the operator-supplied email addresses when
    # no explicit per-account FIELDS_JSON is configured: username is locally
    # generated, email is the operator-provided identity, password is
    # generated. Missing email inputs fall through to the adapter defaults.
    computed_maps: dict[str, dict | None] = {}
    resolved_emails: dict[str, str] = {}
    for label in ACCOUNT_LABELS:
        email_value, email_env_name = _registration_email_inputs(env_handle, label)
        resolved_emails[label] = email_value
        if os.getenv(f"H350_REG_{env_handle}_{label}_FIELDS_JSON", "").strip():
            computed_maps[label] = None  # explicit env config wins inside the adapter
            continue
        if email_value:
            computed_maps[label] = {
                "username": "$GENERATE:USERNAME",
                "email": "$ENV:" + email_env_name,
                "password": "$GENERATE:PASSWORD",
            }
        else:
            computed_maps[label] = None
    for label in labels:
        email_value = resolved_emails.get(label, "")
        if email_value and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email_value):
            return {"status": "BLOCKED_REGISTRATION_EMAIL_INVALID", "created": 0,
                    "permitted_max_accounts": permitted_limit,
                    "policy_status": policy_status_label}

    adapter = ExplicitRestJsonAdapter()
    created = 0
    outcomes: dict[str, str] = {}
    probe_credentials: dict | None = None
    last_provision_request_at = 0.0
    checked_at = datetime.now(UTC).isoformat()

    for label in labels:
        previous = vault.get(handle, label)
        previous_status = str(previous.get("status") or "")
        if previous_status == "CREATED" and previous.get("access_token"):
            outcomes[label] = "ALREADY_CREATED"
            created_at = str(previous.get("created_at") or "")
            try:
                created_time = datetime.fromisoformat(created_at)
                age = max(0.0, (datetime.now(UTC) - created_time).total_seconds())
            except (TypeError, ValueError):
                age = 0.0
            last_provision_request_at = time.monotonic() - age
            continue
        if previous_status in RESUMABLE_VERIFICATION_STATUSES:
            from .account_lifecycle import complete_account_verification
            completion = complete_account_verification(
                vault=vault, handle=handle, env_handle=env_handle, label=label,
                scope_check=lambda candidate: _scope_allowed(
                    candidate, limit=permitted_limit))
            outcomes[label] = completion["status"]
            if completion["status"] == "CREATED":
                created += 1
                continue
            return {"status": completion["status"], "created": created,
                    "accounts": outcomes,
                    "permitted_max_accounts": permitted_limit,
                    "policy_status": policy_status_label,
                    "hint": f"verification state {completion['status']}"
                            + (f" ({completion['detail']})" if completion.get("detail") else "")}
        if previous_status == "VERIFICATION_EXPIRED":
            outcomes[label] = "VERIFICATION_EXPIRED"
            return {"status": "VERIFICATION_EXPIRED", "created": created,
                    "accounts": outcomes,
                    "permitted_max_accounts": permitted_limit,
                    "policy_status": policy_status_label,
                    "hint": "verification link expired; fresh registration is not "
                            "attempted automatically to avoid duplicate accounts"}
        if previous_status == "OPERATOR_REQUIRED":
            outcomes[label] = "OPERATOR_REQUIRED"
            return {"status": "OPERATOR_REQUIRED", "created": created,
                    "accounts": outcomes,
                    "permitted_max_accounts": permitted_limit,
                    "policy_status": policy_status_label,
                    "hint": "a control requiring the operator (for example CAPTCHA) "
                            "blocked automated submission before anything was sent"}
        if previous:
            outcomes[label] = "MANUAL_RECONCILIATION_REQUIRED"
            return {"status": "MANUAL_RECONCILIATION_REQUIRED", "created": created, "accounts": outcomes}

        email_value = resolved_emails.get(label, "")
        method = "rest_json" if endpoint else "browser_form"
        request_url = endpoint or form_url
        pending_row = {
            "status": "PENDING", "created_at": checked_at,
            "idempotency_key": secrets.token_urlsafe(24),
            "policy_status": policy_status_label,
            "policy_checked_at": checked_at,
            "permitted_max_accounts": permitted_limit,
            "registration_email": email_value,
            "registration_method": method,
            "registration_host": _hostname_of(request_url),
        }
        generated_username = ""
        generated_password = ""
        if method == "browser_form":
            generated_username = f"h350-{label.lower()}-{secrets.token_hex(8)}"
            generated_password = secrets.token_urlsafe(32)
            pending_row.update({"username": generated_username,
                                "password": generated_password})
        if not vault.put_if_absent(handle, label, pending_row):
            raced = vault.get(handle, label)
            if str(raced.get("status") or "") == "CREATED" and raced.get("access_token"):
                outcomes[label] = "ALREADY_CREATED"
                continue
            outcomes[label] = "MANUAL_RECONCILIATION_REQUIRED"
            return {"status": "MANUAL_RECONCILIATION_REQUIRED", "created": created,
                    "accounts": outcomes,
                    "hint": "a concurrent worker claimed this account slot first"}

        common_fields = {
            "registration_email": email_value,
            "registration_host": _hostname_of(request_url),
            "policy_status": policy_status_label,
            "policy_checked_at": checked_at,
            "permitted_max_accounts": permitted_limit,
            "registration_method": method,
        }
        try:
            if last_provision_request_at and target_asset is not None:
                wait_for = provision_delay - (time.monotonic() - last_provision_request_at)
                if wait_for > 0:
                    time.sleep(wait_for)
            if method == "rest_json":
                result = adapter.provision(
                    program_handle=handle, account_label=label, endpoint=endpoint,
                    policy_status=policy_status_label,
                    signup_permission=policy_status_label,
                    program_policy=policy, asset_instruction=target_asset.instruction,
                    multiple_accounts_allowed=permitted_limit >= 2, consent=True,
                    scope_check=lambda candidate: (
                        candidate == endpoint
                        and _scope_allowed(candidate, limit=permitted_limit)
                    ),
                    idempotency_key=pending_row["idempotency_key"],
                    field_map=computed_maps.get(label),
                    sibling_map=computed_maps.get("B" if label == "A" else "A"),
                    permitted_limit=permitted_limit,
                )
            else:
                from .browser_registration import provision_browser_registration
                result = provision_browser_registration(
                    form_url=form_url,
                    email=email_value,
                    username=generated_username,
                    password=generated_password,
                    scope_check=lambda candidate: _scope_allowed(
                        candidate, limit=permitted_limit),
                )
            last_provision_request_at = time.monotonic()
        except RegistrationTransportError as exc:
            outcomes[label] = "MANUAL_RECONCILIATION_REQUIRED"
            return {"status": "MANUAL_RECONCILIATION_REQUIRED", "created": created,
                    "accounts": outcomes, "error_type": type(exc).__name__,
                    "detail": "TRANSPORT_UNCERTAIN",
                    "hint": "registration transport failed after sending; the account "
                            "may exist remotely, so it is not resubmitted automatically"}
        except RegistrationBlocked as exc:
            # Blocked before any submission (validation/scope/policy): the
            # configuration can be corrected and retried in a later cycle.
            vault.mutate(handle, label, {"status": "BLOCKED_VALIDATION",
                                         "detail": str(exc)[:300]})
            outcomes[label] = "BLOCKED_VALIDATION"
            return {"status": "BLOCKED_VALIDATION", "created": created,
                    "accounts": outcomes, "error_type": type(exc).__name__}
        except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
            outcomes[label] = "MANUAL_RECONCILIATION_REQUIRED"
            return {"status": "MANUAL_RECONCILIATION_REQUIRED", "created": created,
                    "accounts": outcomes, "error_type": type(exc).__name__}

        if result.probe_username and not probe_credentials:
            probe_credentials = {"username": result.probe_username,
                                 "password": result.probe_password,
                                 "label": label, "result_status": result.status}
        credential_fields = {**common_fields}
        if result.username:
            credential_fields["username"] = result.username
        if result.password:
            credential_fields["password"] = result.password

        if result.status == "CREATED_EPHEMERAL" and result.token:
            vault.mutate(handle, label, {
                "status": "CREATED", "access_token": result.token,
                "account_id": result.account_id, "created_at": checked_at,
                **credential_fields,
            })
            outcomes[label] = "CREATED"
            created += 1
            continue
        if result.status == "VERIFICATION_REQUIRED":
            vault.mutate(handle, label, {
                "status": "VERIFICATION_REQUIRED", "created_at": checked_at,
                "detail": result.detail[:300], **credential_fields,
            })
            from .account_lifecycle import complete_account_verification
            completion = complete_account_verification(
                vault=vault, handle=handle, env_handle=env_handle, label=label,
                scope_check=lambda candidate: _scope_allowed(
                    candidate, limit=permitted_limit))
            outcomes[label] = completion["status"]
            if completion["status"] == "CREATED":
                created += 1
                continue
            return {"status": completion["status"], "created": created,
                    "accounts": outcomes,
                    "permitted_max_accounts": permitted_limit,
                    "policy_status": policy_status_label,
                    "hint": "registration accepted; verification "
                            + (f"pending ({completion['detail']})"
                               if completion["status"] not in {"VERIFICATION_EXPIRED"}
                               else "link expired; not re-registering automatically")}
        if result.status == "CREATED_NO_TOKEN":
            vault.mutate(handle, label, {
                "status": "VERIFIED", "created_at": checked_at,
                "detail": result.detail[:300], **credential_fields,
            })
            from .account_lifecycle import try_login_for_row
            login = try_login_for_row(
                vault=vault, handle=handle, env_handle=env_handle, label=label,
                scope_check=lambda candidate: _scope_allowed(
                    candidate, limit=permitted_limit))
            if login["status"] == "CREATED":
                outcomes[label] = "CREATED"
                created += 1
                continue
            outcomes[label] = "VERIFIED"
            return {"status": "VERIFIED", "created": created, "accounts": outcomes,
                    "permitted_max_accounts": permitted_limit,
                    "policy_status": policy_status_label,
                    "hint": "registered without a session token"
                            + (f" ({login['detail']})" if login.get("detail") else "")}
        vault.mutate(handle, label, {
            "status": result.status, "created_at": checked_at,
            "detail": result.detail[:300], **credential_fields,
        })
        outcomes[label] = result.status
        return {"status": result.status, "created": created, "accounts": outcomes,
                "permitted_max_accounts": permitted_limit,
                "policy_status": policy_status_label,
                **({"probe": probe_credentials} if probe_credentials else {})}
    return {"status": "ACCOUNTS_READY", "created": created, "accounts": outcomes,
            "permitted_max_accounts": permitted_limit,
            "policy_status": policy_status_label}
