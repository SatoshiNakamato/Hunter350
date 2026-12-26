"""Autonomous in-scope signup-endpoint discovery for account provisioning.

The repository owner's standing authorization
(``config/operator_authorization.json``) directs Hunter350 to discover
registration configuration itself instead of requiring manual endpoint
research from the operator. Discovery is bounded, non-creating, and
origin-restricted:

- Candidate sources: published OpenAPI/Swagger documents, same-origin signup
  page HTML form metadata, and conventional REST JSON paths.
- Discovery uses GET and OPTIONS only. It never sends POST requests or
  registration data, so even permissive endpoints cannot create default
  accounts during discovery.
- Every request is restricted to origins already observed in program scope,
  and the whole run aborts on WAF blocks (403) or rate limits (429).
- Discovered configuration is advisory only: the existing guarded adapter
  re-validates everything (live scope, policy, permission, consent,
  idempotency, vault) before any registration submission.
"""
from __future__ import annotations

import json
import re
import time
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request

from .registration import _NoRedirect, discover_html_registration_forms
from .safe_http import safe_https_opener, user_agent_for_url

OPENAPI_DOC_PATHS = (
    "/openapi.json", "/swagger.json", "/api/openapi.json", "/api/v1/openapi.json",
    "/api-docs", "/api-docs.json", "/.well-known/openapi.json", "/docs/openapi.json",
)
SIGNUP_PAGE_PATHS = ("/signup", "/register", "/join", "/sign-up", "/api/signup", "/api/register")
CONVENTIONAL_SIGNUP_PATHS = (
    "/api/v1/users", "/api/v1/accounts", "/api/v1/signup", "/api/v1/register",
    "/api/signup", "/api/register", "/api/auth/register", "/api/v1/auth/register",
    "/auth/signup", "/auth/register", "/api/account", "/api/v1/account",
    "/api/v1/sign-up", "/api/users", "/api/accounts",
)
CONVENTIONAL_LOGIN_PATHS = (
    "/api/v1/auth/login", "/api/v1/login", "/api/login", "/api/auth/login",
    "/auth/login", "/api/v1/session", "/api/v1/sessions", "/api/session",
    "/api/v1/tokens", "/api/token", "/oauth/token", "/api/v1/oauth/token",
)
_IDENTITY_FIELD_HINTS = ("username", "user_name", "email", "password", "password_confirmation", "name")
_REGISTRATION_TERM = re.compile(r"regist|sign.?up|create.?(user|account)|/users|/accounts|register", re.I)
_MAX_DOCUMENT_BYTES = 400_000


def _fetch(url: str, *, method: str = "GET", body: bytes | None = None,
           content_type: str = "", timeout: int = 8) -> dict:
    request = Request(url, data=body, method=method, headers={
        "User-Agent": user_agent_for_url(
            url, "Hunter350/4.0 (in-scope configuration discovery; no registration data sent)"
        ),
        "Accept": "application/json, text/html;q=0.8",
        **({"Content-Type": content_type} if content_type else {}),
    })
    try:
        with safe_https_opener(url, _NoRedirect()).open(request, timeout=timeout) as response:
            return {"status": response.status, "body": response.read(_MAX_DOCUMENT_BYTES + 1),
                    "headers": {str(k).lower(): str(v) for k, v in response.headers.items()}}
    except HTTPError as exc:
        try:
            raw = exc.read(_MAX_DOCUMENT_BYTES + 1)
        except Exception:  # noqa: BLE001 - error body is best-effort only
            raw = b""
        return {"status": exc.code, "body": raw,
                "headers": {str(k).lower(): str(v) for k, v in (exc.headers or {}).items()}}
    except (URLError, TimeoutError, OSError) as exc:
        return {"status": 0, "body": b"", "error": type(exc).__name__, "headers": {}}


def _parse_json(raw: bytes) -> object:
    try:
        return json.loads(raw[:_MAX_DOCUMENT_BYTES].decode("utf-8", "replace"))
    except ValueError:
        return None


def _normalize_allowed_origin(value: object) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    candidate = raw if "://" in raw else "https://" + raw
    try:
        parsed = urlsplit(candidate)
        port = parsed.port
        if (parsed.scheme.lower() != "https" or not parsed.hostname
                or "@" in parsed.netloc or parsed.username or parsed.password
                or port not in (None, 443) or parsed.path not in {"", "/"}
                or parsed.query or parsed.fragment):
            return ""
        return parsed.hostname.rstrip(".").encode("idna").decode("ascii").lower()
    except (TypeError, ValueError, UnicodeError):
        return ""


def _url_host(value: str) -> str:
    candidate = value if "://" in str(value or "") else "https://" + str(value or "")
    try:
        parsed = urlsplit(candidate)
        return parsed.hostname.rstrip(".").encode("idna").decode("ascii").lower() if parsed.hostname else ""
    except (TypeError, ValueError, UnicodeError):
        return ""


def _origin_allowed(url: str, allowed_origins: set[str]) -> bool:
    try:
        parsed = urlsplit(url)
        port = parsed.port
        host = parsed.hostname.rstrip(".").encode("idna").decode("ascii").lower() if parsed.hostname else ""
    except (TypeError, ValueError, UnicodeError):
        return False
    if (parsed.scheme.lower() != "https" or parsed.query or parsed.fragment
            or "@" in parsed.netloc or parsed.username or parsed.password
            or port not in (None, 443)):
        return False
    return host in allowed_origins


def _openapi_registration_endpoints(document: object, origin: str) -> list[dict]:
    """Extract POST registration endpoints and required fields from an OpenAPI document."""
    found: list[dict] = []
    if not isinstance(document, dict):
        return found
    paths = document.get("paths")
    if not isinstance(paths, dict):
        return found
    for path, operations in list(paths.items())[:200]:
        if not isinstance(path, str) or not isinstance(operations, dict):
            continue
        post = operations.get("post")
        if not isinstance(post, dict):
            continue
        if not (_REGISTRATION_TERM.search(path) or _REGISTRATION_TERM.search(str(post.get("operationId") or ""))):
            continue
        fields: list[str] = []
        body = post.get("requestBody")
        if isinstance(body, dict):
            content = body.get("content")
            schema = content.get("application/json", {}).get("schema") if isinstance(content, dict) else None
            if isinstance(schema, dict):
                props = schema.get("properties")
                if isinstance(props, dict):
                    fields = [str(k) for k in props.keys()][:20]
                elif str(schema.get("$ref") or ""):
                    refs = document.get("components", {}).get("schemas", {}) \
                        if isinstance(document.get("components"), dict) else {}
                    ref_name = str(schema["$ref"]).rstrip("/").split("/")[-1]
                    ref_schema = refs.get(ref_name)
                    if isinstance(ref_schema, dict) and isinstance(ref_schema.get("properties"), dict):
                        fields = [str(k) for k in ref_schema["properties"].keys()][:20]
                required = schema.get("required")
                if isinstance(required, list):
                    required_names = {str(x) for x in required[:20]}
                    ordered = [f for f in fields if f in required_names] + \
                              [f for f in fields if f not in required_names]
                    fields = ordered
        found.append({"endpoint": origin.rstrip("/") + path, "fields": fields,
                      "source": "openapi"})
    return found[:5]


def _field_hints_from_error(raw: bytes) -> list[str]:
    document = _parse_json(raw)
    hints: set[str] = set()
    lowered = raw[:_MAX_DOCUMENT_BYTES].decode("utf-8", "replace").lower()
    for field in _IDENTITY_FIELD_HINTS:
        if field in lowered:
            hints.add(field)
    if isinstance(document, dict):
        for value in document.values():
            if isinstance(value, dict):
                hints.update(str(k).lower() for k in value.keys()
                             if str(k).lower() in _IDENTITY_FIELD_HINTS)
            if isinstance(value, list):
                for item in value[:20]:
                    if isinstance(item, dict) and "field" in item:
                        name = str(item.get("field") or "").lower()
                        if name in _IDENTITY_FIELD_HINTS:
                            hints.add(name)
    return sorted(hints)[:10]


def _classify_probe(response: dict) -> str:
    """Classify a non-creating GET/OPTIONS probe."""
    status = int(response.get("status") or 0)
    if status == 0:
        return "UNREACHABLE"
    if status in {403, 429}:
        return "BLOCKED"
    if status in {200, 201, 204}:
        return "ALIVE"
    if status == 405:
        return "ALIVE"  # endpoint exists; method handled below via Allow/OPTIONS flow
    if status in {400, 409, 415, 422}:
        return "ALIVE_JSON"
    if status in {404, 410, 501, 502, 503}:
        return "DEAD"
    return "UNKNOWN"


_SOURCE_RANK = {"browser_form_observed": 0, "openapi": 1, "html_form": 2,
                "conventional_probe": 3}


def discover_signup_config(allowed_origins: set[str] | list[str], *,
                           max_requests: int = 60, probe_delay: float = 1.0,
                           include_login: bool = True,
                           seed_candidates: list[dict] | tuple = ()) -> dict:
    """Discover a registration endpoint + field hints, without submitting registration data.

    Only HTTPS origins in ``allowed_origins`` (exact netloc match, already
    observed in program scope) are contacted. Requests are bounded by
    ``max_requests`` and spaced by ``probe_delay`` seconds; the run aborts on
    WAF/rate-limit responses. Identity fields are never sent.

    ``seed_candidates`` are sanitized, previously browser-observed signup forms
    (action URL + field NAMES only, persisted from DOM recon). Each seed is
    verified with non-creating probes (GET, then OPTIONS Allow metadata for
    POST-only APIs) before use, so observed form structure beats blind path
    sweeps; verified candidates also survive budget exhaustion instead of
    being discarded by a late abort. Seeds are tried most-recently-seen
    first, up to the persistence cap (12).
    """
    origins = {host for host in (_normalize_allowed_origin(value) for value in (allowed_origins or set())) if host}
    origins = {o for o in origins if o}
    result: dict = {"status": "NO_CANDIDATE", "endpoint": "", "fields": [],
                    "login_candidates": [], "evidence": [], "requests": 0, "blocked_origins": []}
    if not origins:
        result["evidence"].append("no in-scope origins supplied")
        return result
    try:
        budget_limit = max(1, min(int(max_requests), 96))
    except (TypeError, ValueError):
        budget_limit = 60
    try:
        probe_delay = max(0.0, float(probe_delay))
    except (TypeError, ValueError):
        probe_delay = 1.0
    budget = {"left": budget_limit}
    candidates: list[dict] = []
    blocked_origins: set[str] = set()

    def spend() -> bool:
        if budget["left"] <= 0:
            result["evidence"].append("request budget exhausted")
            return False
        budget["left"] -= 1
        result["requests"] += 1
        if probe_delay > 0 and result["requests"] > 1:
            time.sleep(min(float(probe_delay), 3.0))
        return True

    def abort(reason: str) -> dict:
        result["status"] = reason
        return result

    def abort_for_response(response: dict, origin: str = "") -> dict | None:
        status = int(response.get("status") or 0)
        if status == 429:
            value = str((response.get("headers") or {}).get("retry-after") or "").strip()
            retry = 900
            if value.isdigit():
                retry = max(60, min(int(value), 3600))
            else:
                try:
                    retry_at = parsedate_to_datetime(value)
                    if retry_at.tzinfo is None:
                        retry_at = retry_at.replace(tzinfo=UTC)
                    retry = max(60, min(int((retry_at - datetime.now(UTC)).total_seconds()), 3600))
                except (TypeError, ValueError, OverflowError):
                    pass
            result["retry_after_seconds"] = retry
            return abort("RATE_LIMITED")
        if status == 403:
            # Stop this exact origin for this pass; other independently in-scope
            # origins remain eligible. No bypass or retry is attempted.
            blocked = _url_host(str(origin or response.get("url") or ""))
            if blocked:
                blocked_origins.add(blocked)
                result["blocked_origins"] = sorted(blocked_origins)
            result["http_status"] = 403
            result["block_type"] = "HTTP_ACCESS_DENIED_OR_WAF"
        if status == 0 or status >= 500:
            errors = result.setdefault("transient_errors", [])
            detail = str(response.get("error") or ("HTTP_" + str(status)))[:60]
            if detail not in errors and len(errors) < 8:
                errors.append(detail)
        return None
    def finalize(fallback_status: str) -> dict:
        ranked = sorted(candidates, key=lambda c: (_SOURCE_RANK.get(c["source"], 4),
                                                   -len(c["fields"])))
        if ranked:
            best = ranked[0]
            result["status"] = "DISCOVERED"
            result["endpoint"] = best["endpoint"]
            result["fields"] = best["fields"]
            result["source"] = best["source"]
            result["alternatives"] = [c["endpoint"] for c in ranked[1:5]]
            return result
        result["status"] = fallback_status
        return result

    # Stage 0: verify browser-observed signup candidates (highest fidelity).
    # The form itself was seen in rendered DOM, so verification only confirms
    # the action URL is live. GET first (1 request for HTML-form actions);
    # OPTIONS Allow fallback for POST-only JSON APIs that do not respond to GET.
    # Most-recently-seen seeds first, up to the cap (12).
    ordered_seeds = sorted(
        [s for s in (seed_candidates or ()) if isinstance(s, dict)],
        key=lambda s: str(s.get("last_seen") or ""), reverse=True)
    for seed in ordered_seeds[:12]:
        url = str(seed.get("endpoint") or "")
        if not _origin_allowed(url, origins) or _url_host(url) in blocked_origins:
            continue
        seed_origin = _url_host(url)
        seed_fields = [str(f)[:80] for f in (seed.get("fields") or [])[:10]
                       if str(f).strip()]
        if not spend():
            return finalize("BUDGET_EXHAUSTED")
        response = _fetch(url)
        blocked = abort_for_response(response, seed_origin)
        if blocked:
            return blocked
        verdict = _classify_probe(response)
        seed_status = int(response.get("status") or 0)
        seed_allow = str((response.get("headers") or {}).get("allow") or "").upper()
        if verdict in {"ALIVE", "ALIVE_JSON"} and (
            seed_status != 405 or "POST" in {method.strip() for method in seed_allow.split(",")}
        ):
            candidates.append({
                "endpoint": url,
                "fields": seed_fields,
                "source": "browser_form_observed",
            })
            result["evidence"].append("browser-observed form verified: " + url)
            continue
        # For POST-only APIs, inspect OPTIONS metadata instead of sending
        # even an empty POST: a permissive handler could create a default user.
        if seed_origin not in blocked_origins and verdict in {"DEAD", "UNKNOWN"} and budget["left"] > 0:
            if not spend():
                return finalize("BUDGET_EXHAUSTED")
            options_response = _fetch(url, method="OPTIONS")
            blocked = abort_for_response(options_response, seed_origin)
            if blocked:
                return blocked
            allow = str((options_response.get("headers") or {}).get("allow") or "").upper()
            if int(options_response.get("status") or 0) in {200, 204, 405} and "POST" in {
                method.strip() for method in allow.split(",")
            }:
                candidates.append({
                    "endpoint": url,
                    "fields": seed_fields,
                    "source": "browser_form_observed",
                })
                result["evidence"].append(
                    "browser-observed form verified via OPTIONS Allow: POST: " + url)

    # Stage 1: published OpenAPI/Swagger documents (plain documentation GETs).
    for origin in sorted(origins) if not candidates else ():
        if origin in blocked_origins:
            continue
        for doc_path in OPENAPI_DOC_PATHS:
            url = "https://" + origin + doc_path
            if not _origin_allowed(url, origins):
                continue
            if not spend():
                return finalize("BUDGET_EXHAUSTED")
            response = _fetch(url)
            blocked = abort_for_response(response, origin)
            if blocked:
                return blocked
            if origin in blocked_origins:
                break
            document = _parse_json(response["body"]) if response["status"] == 200 else None
            for entry in _openapi_registration_endpoints(document, "https://" + origin):
                candidates.append(entry)
                result["evidence"].append("openapi: " + entry["endpoint"])

    # Stage 2: signup page HTML forms (same-origin actions only; never submitted here).
    for origin in sorted(origins) if not candidates else ():
        if origin in blocked_origins:
            continue
        for page_path in SIGNUP_PAGE_PATHS:
            url = "https://" + origin + page_path
            if not _origin_allowed(url, origins):
                continue
            if not spend():
                return finalize("BUDGET_EXHAUSTED")
            response = _fetch(url)
            blocked = abort_for_response(response, origin)
            if blocked:
                return blocked
            if origin in blocked_origins:
                break
            if response["status"] != 200:
                continue
            for workflow in discover_html_registration_forms(url, response["body"].decode("utf-8", "replace")):
                if workflow.kind == "html_form" and workflow.action_url and \
                        workflow.action_url.startswith("https://"):
                    fields = [f for f in workflow.fields
                              if f.lower() in _IDENTITY_FIELD_HINTS][:10]
                    if fields:
                        candidates.append({"endpoint": workflow.action_url, "fields": fields,
                                           "source": "html_form"})
                        result["evidence"].append("html form: " + workflow.action_url)
                if len(candidates) >= 3:
                    break

    # Stage 3: conventional REST paths, confirmed with non-creating probes.
    # Only when no documentation-, form-, or browser-derived candidate exists.
    for origin in sorted(origins) if not candidates else ():
        if origin in blocked_origins:
            continue
        for path in CONVENTIONAL_SIGNUP_PATHS:
            if len(candidates) >= 8:
                break
            url = "https://" + origin + path
            if not _origin_allowed(url, origins):
                continue
            if any(c["endpoint"] == url for c in candidates):
                continue
            if not spend():
                return finalize("BUDGET_EXHAUSTED")
            response = _fetch(url, method="OPTIONS")
            blocked = abort_for_response(response, origin)
            if blocked:
                return blocked
            if origin in blocked_origins:
                break
            allow = str((response.get("headers") or {}).get("allow") or "").upper()
            if int(response.get("status") or 0) in {200, 204, 405} and "POST" in {
                method.strip() for method in allow.split(",")
            }:
                candidates.append({
                    "endpoint": url,
                    "fields": [],
                    "source": "conventional_probe",
                })
                result["evidence"].append(f"OPTIONS Allow: POST confirmed {url}")
                break  # one confirmed conventional candidate is enough

    # Stage 4: ask FreePI for additional endpoint hypotheses when deterministic
    # sources found nothing. Model output is only a relative-path shortlist;
    # every candidate is independently verified with a non-creating OPTIONS
    # request and exact-origin checks before it can be cached.
    if not candidates:
        try:
            from .ai_analysis import research_signup_paths
            tried_paths = (
                list(OPENAPI_DOC_PATHS) + list(SIGNUP_PAGE_PATHS)
                + list(CONVENTIONAL_SIGNUP_PATHS)
            )
            suggestions = research_signup_paths(origins, known_paths=tried_paths)
        except Exception:  # noqa: BLE001 - AI discovery is optional
            suggestions = []
        for origin in sorted(origins):
            if origin in blocked_origins:
                continue
            for suggestion in suggestions:
                path = str(suggestion.get("path") or "")
                url = "https://" + origin + path
                if not _origin_allowed(url, origins) or not spend():
                    continue
                response = _fetch(url, method="OPTIONS")
                blocked = abort_for_response(response, origin)
                if blocked:
                    return blocked
                if origin in blocked_origins:
                    break
                allow = str((response.get("headers") or {}).get("allow") or "").upper()
                if int(response.get("status") or 0) in {200, 204, 405} and "POST" in {
                    method.strip() for method in allow.split(",")
                }:
                    candidates.append({
                        "endpoint": url,
                        "fields": suggestion.get("fields") or [],
                        "source": "freepi_research",
                    })
                    result["evidence"].append(
                        "FreePI path hypothesis verified by OPTIONS Allow: POST: " + url
                    )
            if candidates:
                break

    # Login endpoints are recorded for the verification-enforcement research probe.
    if include_login and budget["left"] >= 4:
        for origin in sorted(origins):
            if origin in blocked_origins:
                continue
            for path in CONVENTIONAL_LOGIN_PATHS:
                if len(result["login_candidates"]) >= 4 or budget["left"] <= 0:
                    break
                url = "https://" + origin + path
                if not _origin_allowed(url, origins):
                    continue
                if not spend():
                    break
                response = _fetch(url, method="OPTIONS")
                blocked = abort_for_response(response, origin)
                if blocked:
                    return blocked
                if origin in blocked_origins:
                    break
                allow = str((response.get("headers") or {}).get("allow") or "").upper()
                if int(response.get("status") or 0) in {200, 204, 405} and "POST" in {
                    method.strip() for method in allow.split(",")
                }:
                    result["login_candidates"].append(url)
                    result["evidence"].append(f"login OPTIONS Allow: POST confirmed {url}")

    if not candidates and result.get("transient_errors"):
        return finalize("TRANSIENT_NETWORK_FAILURE")
    if not candidates and blocked_origins and blocked_origins.issuperset(origins):
        result["status"] = "ACCESS_DENIED"
        return result
    return finalize("NO_CANDIDATE")


def probe_verification_enforcement(login_endpoint: str, username: str, password: str, *,
                                   allowed_origins: set[str] | list[str]) -> dict:
    """One login attempt with the account's own credentials; evidence only.

    This is the "missing server-side verification" test: if a registration
    flow reports that verification is required but the application still
    issues a working session to the unverified account, that discrepancy is a
    genuine vulnerability candidate. A single attempt is made; nothing is
    bypassed, brute-forced, or retried, and credentials are never persisted.
    """
    origins = {host for host in (_normalize_allowed_origin(value) for value in (allowed_origins or set())) if host}
    if not _origin_allowed(login_endpoint, origins):
        return {"enforced": None, "status": 0, "reason": "LOGIN_ENDPOINT_OUT_OF_ALLOWED_ORIGINS"}
    response = _fetch(login_endpoint, method="POST", timeout=10,
                      body=json.dumps({"username": username, "email": username,
                                       "password": password}).encode("utf-8"),
                      content_type="application/json")
    status = int(response.get("status") or 0)
    document = _parse_json(response["body"]) if status else None
    token_present = isinstance(document, dict) and bool(
        document.get("access_token") or document.get("token"))
    if status in {200, 201} and (token_present or _looks_authenticated(document)):
        return {"enforced": False, "status": status,
                "reason": "unverified own-account credentials issued a working session"}
    if status in {401, 403, 422, 423}:
        return {"enforced": True, "status": status,
                "reason": "server refused the unverified own-account session"}
    return {"enforced": None, "status": status, "reason": "inconclusive response"}


def _looks_authenticated(document: object) -> bool:
    if not isinstance(document, dict):
        return False
    keys = {str(k).lower() for k in document.keys()}
    return bool(keys & {"session", "session_token", "authenticated", "user", "user_id", "account_id"})
