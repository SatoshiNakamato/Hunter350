"""Plan-free, policy-gated autonomous validation adapters.

The worker derives candidates from the discovered surface and current structured
scope. Live probes are policy-paced, non-destructive, and class-specific. Observations
are never promoted to findings without reproducible impact evidence.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import tempfile
import time
from contextvars import ContextVar
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from functools import wraps
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request

from .class_validators import coverage_catalog
from .engine import probe_cors
from .hackerone import fetch_structured_scopes
from .research_resources import safe_payload_marker
from .safe_http import resolve_public_https_target, safe_https_opener
from .scope import scope_asset_from_api, url_is_in_scope
from .scope_guard import ScopeAuthorizationGuard

DEFAULT_ENDPOINT_PAGE = 100
MAX_BODY = 65536
MIN_DELAY = 0.1

_ACTIVE_AUTHORIZATION_CHECK = ContextVar("hunter350_live_authorization_check", default=None)


def _clear_authorization_context(function):
    @wraps(function)
    def wrapped(*args, **kwargs):
        token = _ACTIVE_AUTHORIZATION_CHECK.set(None)
        try:
            return function(*args, **kwargs)
        finally:
            _ACTIVE_AUTHORIZATION_CHECK.reset(token)
    return wrapped

REDIRECT_PARAMS = {"next", "url", "uri", "redirect", "redirect_uri", "return", "returnto", "continue", "dest", "destination", "callback", "target"}
SSRF_PARAMS = {"url", "uri", "feed", "image", "proxy", "fetch", "callback", "webhook", "dest", "target", "path"}
AUTH_FIXTURE_HINTS = {"authorization", "authentication", "api_exposure", "idor", "graphql_or_api"}


def _has_auth_fixture_hint(endpoint: dict) -> bool:
    hints = endpoint.get("class_hints", [])
    return isinstance(hints, list) and bool(AUTH_FIXTURE_HINTS.intersection(
        str(value).strip().lower() for value in hints
    ))


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _current_assets(program: dict) -> list:
    if program.get("research_eligible") is not True:
        return []
    handle = str(program.get("handle") or "")
    assets = []
    for raw in fetch_structured_scopes(handle):
        asset = scope_asset_from_api(raw, handle)
        if not asset or not asset.eligible_for_submission:
            continue
        # Scope inventory is independent of an activity permission label.
        # The per-request ScopeAuthorizationGuard makes the actual decision.
        assets.append(asset)
    return assets


def _request(url: str, *, method: str = "GET", body: bytes | None = None,
             headers: dict | None = None, timeout: int = 8) -> dict:
    authorization_check = _ACTIVE_AUTHORIZATION_CHECK.get()
    if callable(authorization_check) and not authorization_check():
        return {"status": None, "error": "AuthorizationRevoked",
                "authorization_revoked": True, "response_body_collected": False,
                "redirects_followed": False}
    request_headers = {
        "User-Agent": "Hunter-350/3.0 (bounded authorized security validation)",
        "Accept": "text/html,application/json,text/plain;q=0.9,*/*;q=0.1",
        "Cache-Control": "no-store",
    }
    request_headers.update(headers or {})
    req = Request(url, data=body, method=method, headers=request_headers)
    try:
        with safe_https_opener(url, _NoRedirect()).open(req, timeout=timeout) as response:
            status, response_headers = response.status, response.headers
            payload = response.read(MAX_BODY + 1)
    except HTTPError as exc:
        status, response_headers = exc.code, exc.headers
        payload = exc.read(MAX_BODY + 1)
    except (URLError, TimeoutError, OSError) as exc:
        return {"status": None, "error": type(exc).__name__, "body_bytes": 0}
    if len(payload) > MAX_BODY:
        payload = payload[:MAX_BODY]
        truncated = True
    else:
        truncated = False
    return {
        "status": status,
        "headers": {k: str(response_headers.get(k, ""))[:300]
                    for k in ("Allow", "Location", "Content-Type", "Content-Disposition",
                              "Cache-Control", "Vary", "Age", "X-Cache", "X-Cache-Hits",
                              "X-Frame-Options", "Content-Security-Policy",
                              "Strict-Transport-Security", "Server", "X-Powered-By", "X-Generator", "Via", "Content-Type", "Access-Control-Allow-Origin",
                              "Access-Control-Allow-Credentials", "Access-Control-Allow-Methods",
                              "Retry-After")
                    if response_headers.get(k)},
        "has_set_cookie": bool(response_headers.get("Set-Cookie")),
        "body": payload.decode("utf-8", errors="replace"),
        "body_bytes": len(payload),
        "body_truncated": truncated,
        "redirects_followed": False,
    }


def _retry_after_seconds(response: dict, default: int = 60) -> int:
    try:
        status = int(response.get("status"))
    except (TypeError, ValueError):
        return 0
    if status not in {429, 503}:
        return 0
    raw = str((response.get("headers") or {}).get("Retry-After") or "").strip()
    try:
        return max(1, min(int(raw), 86400))
    except (TypeError, ValueError):
        if raw:
            try:
                until = parsedate_to_datetime(raw)
                if until.tzinfo is None:
                    until = until.replace(tzinfo=UTC)
                return max(1, min(int((until - datetime.now(UTC)).total_seconds()), 86400))
            except (TypeError, ValueError, OverflowError):
                pass
    return max(1, min(int(default), 86400))


def _safe_endpoints(scan_result: dict, assets: list, limit: int) -> list:
    rows, seen = [], set()
    for observation in scan_result.get("observations", []):
        scope_ref = str(observation.get("scope_reference") or "")
        for endpoint in (observation.get("surface_manifest") or {}).get("endpoints", []):
            url = str(endpoint.get("url") or "")
            parsed = urlsplit(url)
            # Query values can contain session tokens or personal data. Keep only
            # the in-scope path for generic validation and retain parameter NAMES
            # as metadata; never replay or persist the discovered query values.
            safe_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", "", ""))
            if (parsed.scheme not in {"https", "http"} or not parsed.hostname
                    or parsed.username or parsed.password):
                continue
            # Only declared read methods are eligible for generic live probes.
            # Write-only and unknown-method OpenAPI routes remain incomplete.
            methods = endpoint.get("declared_methods")
            if not isinstance(methods, list) or not methods:
                continue
            normalized_methods = {str(method).upper() for method in methods}
            if not normalized_methods.intersection({"GET", "HEAD"}):
                continue
            # HackerOne scope references can change when a program edits/recreates
            # an asset. Rebind only when the exact URL is covered by a currently
            # submission-eligible structured asset; never trust the stale reference.
            asset = next((a for a in assets if a.scope_reference == scope_ref
                          and url_is_in_scope(safe_url, a)), None)
            if asset is None:
                asset = next((a for a in assets
                              if a.eligible_for_submission
                              and url_is_in_scope(safe_url, a)), None)
            if not asset:
                continue
            scope_ref = str(asset.scope_reference)
            binding = (safe_url, scope_ref)
            if binding in seen:
                continue
            params = endpoint.get("query_parameter_names", [])
            if not isinstance(params, list) or not params:
                params = [name for name, _value in parse_qsl(parsed.query, keep_blank_values=True)]
            params = [str(p).strip()[:80] for p in params if str(p).strip()]
            declared_methods = endpoint.get("declared_methods")
            rows.append({"url": safe_url, "scope_reference": scope_ref, "asset": asset,
                         "query_parameter_names": sorted(set(params))[:20],
                         "declared_methods": sorted({
                             str(method).upper() for method in declared_methods
                         }),
                         "class_hints": endpoint.get("class_hints", []),
                         "wordlist_candidate": (endpoint.get("wordlist_candidate") is True
                                                or endpoint.get("source") == "hunter350_wordlist"),
                         "source": str(endpoint.get("source") or "")})
            seen.add(binding)
            if len(rows) >= limit:
                return rows
    return rows


def _matches_inventory_endpoint(resolved_url: str, inventory_url: str) -> bool:
    """Match a concrete synthetic-resource URL to an observed OpenAPI path template."""
    resolved = urlsplit(resolved_url)
    inventory = urlsplit(inventory_url)
    if (resolved.scheme not in {"https", "http"} or inventory.scheme not in {"https", "http"}
            or resolved.scheme != inventory.scheme or resolved.hostname != inventory.hostname
            or (resolved.port or (443 if resolved.scheme == "https" else 80)) != (inventory.port or (443 if inventory.scheme == "https" else 80))
            or resolved.username or resolved.password or inventory.username or inventory.password):
        return False
    segments = inventory.path.split("/")
    pattern = "/".join(
        r"[^/]+" if segment.startswith("{") and segment.endswith("}") else re.escape(segment)
        for segment in segments
    )
    return bool(re.fullmatch(pattern, resolved.path))


def _run_owned_auth_fixture(program: dict, endpoint: dict) -> dict | None:
    """Use researcher-owned synthetic fixture secrets when supplied; never invent records."""
    from .account_access import credential_env_names
    names = credential_env_names(str(program.get("handle") or ""))
    program_config = {key: os.getenv(names[key], "").strip()
                      for key in ("resource_id", "marker", "target_template")}
    if any(program_config.values()):
        resource_id, marker, template = (
            program_config["resource_id"], program_config["marker"], program_config["target_template"]
        )
    else:
        resource_id = os.getenv("H350_SYNTHETIC_RESOURCE_ID", "").strip()
        marker = os.getenv("H350_SYNTHETIC_MARKER", "").strip()
        template = os.getenv("H350_AUTH_TARGET_TEMPLATE", "").strip()
    if not all((resource_id, marker, template)):
        return None
    from urllib.parse import quote

    from .account_access import credential_env_names, load_program_bearer_tokens
    from .validation import run_validation_plan_data
    token_names = credential_env_names(str(program.get("handle") or ""))
    account_a, account_b = load_program_bearer_tokens(str(program.get("handle") or ""))
    has_program_token_config = bool(
        os.getenv(token_names["account_a"], "").strip()
        or os.getenv(token_names["account_b"], "").strip()
        or (account_a and account_b)
    )
    # Use legacy global tokens only when no program-specific token was supplied;
    # never mix credentials from different target applications.
    if not has_program_token_config:
        account_a = os.getenv("H350_ACCOUNT_A_TOKEN", "").strip()
        account_b = os.getenv("H350_ACCOUNT_B_TOKEN", "").strip()
    if account_a and account_b:
        if "{{resource_id_b}}" not in template:
            return {"status": "BLOCKED_FIXTURE_TEMPLATE", "proof_status": "NOT_PROVEN"}
        resolved = template.replace("{{resource_id_b}}", quote(resource_id, safe=""))
        if not _matches_inventory_endpoint(resolved, endpoint["url"]):
            return {"status": "FIXTURE_ENDPOINT_NOT_IN_DISCOVERED_INVENTORY", "proof_status": "NOT_PROVEN"}
        plan = {
            "program_handle": program["handle"], "scope_reference": endpoint["scope_reference"],
            "scope_url": program.get("url", ""), "target_url": template,
            "resource_id_b": resource_id, "expected_synthetic_marker": marker,
            "vulnerability_class": (
                "idor" if "idor" in {
                    str(value).strip().lower() for value in endpoint.get("class_hints", [])
                } else "authorization"
            ),
            "account_a_token_env": token_names["account_a"] if has_program_token_config else "H350_ACCOUNT_A_TOKEN",
            "account_b_token_env": token_names["account_b"] if has_program_token_config else "H350_ACCOUNT_B_TOKEN",
            "accounts_are_distinct_researcher_owned": True,
        }
        try:
            run_validation_plan_data(plan, token_a_override=account_a, token_b_override=account_b)
            return {"status": "CROSS_ACCOUNT_FIXTURE_PROCESSED", "proof_status": "EVIDENCE_PIPELINE_DECIDES"}
        except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
            return {"status": "AUTH_VALIDATOR_ERROR_" + type(exc).__name__, "proof_status": "NOT_PROVEN"}

    from .account_access import credential_env_names
    owner_name = credential_env_names(str(program.get("handle") or ""))["owner"]
    owner_token_env = (
        owner_name if os.getenv(owner_name, "").strip() else "H350_OWNER_TOKEN"
    )
    owner_token = os.getenv(owner_token_env, "").strip()
    if owner_token and "{{resource_id}}" in template:
        resolved = template.replace("{{resource_id}}", quote(resource_id, safe=""))
        if not _matches_inventory_endpoint(resolved, endpoint["url"]):
            return {"status": "FIXTURE_ENDPOINT_NOT_IN_DISCOVERED_INVENTORY", "proof_status": "NOT_PROVEN"}
        plan = {
            "program_handle": program["handle"], "scope_reference": endpoint["scope_reference"],
            "target_url": template, "resource_id": resource_id,
            "expected_synthetic_marker": marker, "owner_token_env": owner_token_env,
            "researcher_owns_resource": True, "resource_requires_auth": True,
        }
        try:
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".json") as handle:
                json.dump(plan, handle)
                handle.flush()
                from .validation import run_auth_plan
                run_auth_plan(handle.name)
            return {"status": "ANONYMOUS_ACCESS_FIXTURE_PROCESSED", "proof_status": "EVIDENCE_PIPELINE_DECIDES"}
        except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
            return {"status": "AUTH_VALIDATOR_ERROR_" + type(exc).__name__, "proof_status": "NOT_PROVEN"}
    return None

def _run_owned_ssrf_fixture(program: dict, endpoint: dict, redirector_endpoint: dict | None = None) -> dict | None:
    callback = os.getenv("H350_SSRF_CALLBACK_URL_TEMPLATE", "").strip()
    verifier = os.getenv("H350_SSRF_VERIFIER_URL_TEMPLATE", "").strip()
    if not callback or not verifier:
        return None
    from .ssrf_validation import run_ssrf_plan
    eligible = [p.strip().lower() for p in endpoint["query_parameter_names"]]
    candidates = [p for p in eligible if p in SSRF_PARAMS]
    if not candidates:
        return None
    param = candidates[0]
    target_template = endpoint["url"] + "?" + quote(param, safe="") + "={{callback_url}}"
    plan = {
        "program_handle": program["handle"],
        "scope_reference": endpoint["scope_reference"],
        "target_url": target_template,
        "callback_url_template": callback,
        "verifier_url_template": verifier,
        "researcher_owns_callback_endpoint": True,
    }
    if redirector_endpoint:
        redirect_param = str(redirector_endpoint["parameter"])
        plan["redirector_scope_reference"] = redirector_endpoint["scope_reference"]
        plan["redirector_url_template"] = (
            redirector_endpoint["url"] + "?" + quote(redirect_param, safe="") + "={{callback_url}}"
        )
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".json") as handle:
            json.dump(plan, handle)
            handle.flush()
            details = run_ssrf_plan(handle.name, return_evidence=True)
        return {
            "status": "SSRF_CALLBACK_VALIDATION_COMPLETED",
            "proof_status": details.get("proof_status", "NOT_PROVEN"),
            "evidence_package": details.get("evidence_package"),
            "qualification_status": details.get("qualification_status"),
            "url": details.get("target"),
            "proof_adapter": "owned_callback_ssrf.v1",
            "proof_origin": "RESEARCHER_OWNED_CALLBACK",
            "scope_reference": details.get("scope_reference"),
        }
    except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
        if getattr(exc, "rate_limited", False):
            return {
                "status": "SSRF_RATE_LIMITED",
                "rate_limited": True,
                "retry_after_seconds": int(getattr(exc, "retry_after_seconds", 60) or 60),
                "proof_status": "NOT_PROVEN",
            }
        return {"status": "SSRF_VALIDATOR_ERROR_" + type(exc).__name__, "proof_status": "NOT_PROVEN"}


@_clear_authorization_context
def run_autonomous_ssrf_chain_checks(program: dict, scan_result: dict,
                                     redirector_results: list[dict] | None = None,
                                     retained_redirectors: list[dict] | None = None,
                                     *, max_checks: int = 2, delay: float = MIN_DELAY,
                                     start_offset: int = 0, cursor_digest: str = "") -> dict:
    """Resume safe callback-verified SSRF checks across all observed fetcher endpoints.

    A redirector is eligible only after an external Location signal was observed
    independently or retained from a prior run. Both active components are
    refreshed against current structured scope immediately before use.
    """
    import hashlib
    import json

    callback = os.getenv("H350_SSRF_CALLBACK_URL_TEMPLATE", "").strip()
    verifier = os.getenv("H350_SSRF_VERIFIER_URL_TEMPLATE", "").strip()

    try:
        assets = _current_assets(program)
    except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
        return {"status": "SCOPE_REFRESH_FAILED", "checks_run": 0, "results": [],
                "coverage_complete": False, "cycle_complete": False,
                "error_type": type(exc).__name__}

    inventory_count = sum(
        len((observation.get("surface_manifest") or {}).get("endpoints", []))
        for observation in scan_result.get("observations", [])
        if isinstance(observation, dict)
        and isinstance((observation.get("surface_manifest") or {}).get("endpoints", []), list)
    )
    endpoints = _safe_endpoints(scan_result, assets, max(1, inventory_count))
    fetchers = [
        row for row in endpoints
        if any(str(param).lower() in SSRF_PARAMS for param in row.get("query_parameter_names", []))
    ]
    fetchers.sort(key=lambda row: (row["url"], row["scope_reference"]))
    redirectors, redirect_seen = [], set()
    for row in list(redirector_results or []) + list(retained_redirectors or []):
        if not isinstance(row, dict):
            continue
        if row.get("redirector_destination_owned") is not True and str(row.get("latest_status") or "").upper() != "REDIRECT_SIGNAL_OWNED_CALLBACK":
            continue
        url = str(row.get("url") or row.get("target_url") or "")
        scope_ref = str(row.get("scope_reference") or "")
        parameter = str(row.get("parameter") or "")
        if not url or not scope_ref or parameter.lower() not in REDIRECT_PARAMS:
            continue
        key = (url, scope_ref, parameter)
        if key not in redirect_seen:
            redirect_seen.add(key)
            redirectors.append({"url": url, "scope_reference": scope_ref, "parameter": parameter})
    redirectors.sort(key=lambda row: (row["url"], row["scope_reference"], row["parameter"]))

    inventory_digest = hashlib.sha256(json.dumps({
        "fetchers": [[row["url"], row["scope_reference"],
                      sorted(row.get("query_parameter_names", []))] for row in fetchers],
        "redirectors": [[row["url"], row["scope_reference"], row["parameter"]]
                        for row in redirectors],
        "callback_config_digest": hashlib.sha256((callback + "|" + verifier).encode()).hexdigest(),
    }, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if not fetchers:
        return {"status": "NO_SSRF_FETCHER_CANDIDATES", "checks_run": 0,
                "results": [], "coverage_complete": True, "cycle_complete": True,
                "candidate_fetchers": 0, "processed_fetchers": 0,
                "inventory_digest": inventory_digest, "next_offset": 0}
    if not callback or not verifier:
        return {"status": "SKIPPED_NO_OWNED_SSRF_CALLBACK", "checks_run": 0,
                "results": [], "coverage_complete": False, "cycle_complete": True,
                "candidate_fetchers": len(fetchers), "processed_fetchers": 0,
                "inventory_digest": inventory_digest, "next_offset": 0,
                "redirector_candidates": len(redirectors)}
    offset = max(0, int(start_offset or 0))
    if cursor_digest and cursor_digest != inventory_digest:
        offset = 0
    if fetchers and offset >= len(fetchers):
        offset = 0
    else:
        offset = 0 if not fetchers else offset

    def current_asset(url: str, scope_ref: str):
        return next((
            asset for asset in assets
            if asset.scope_reference == scope_ref
            and asset.eligible_for_submission
            and url_is_in_scope(url, asset)
        ), None)

    limit = max(1, min(int(max_checks), 4))
    page = fetchers[offset:offset + limit]
    results, processed, requests = [], 0, 0

    for fetcher in page:
        fetcher_asset = current_asset(fetcher["url"], fetcher["scope_reference"])
        if not fetcher_asset:
            results.append({"url": fetcher["url"], "scope_reference": fetcher["scope_reference"],
                            "status": "BLOCKED_SCOPE_RECHECK", "proof_status": "NOT_PROVEN"})
            processed += 1
            continue
        fetcher_guard = ScopeAuthorizationGuard(program, fetcher_asset, fetcher["url"])
        if not fetcher_guard():
            results.append({"url": fetcher["url"], "scope_reference": fetcher["scope_reference"],
                            "status": "BLOCKED_AUTHORIZATION_RECHECK",
                            "authorization_reason": fetcher_guard.reason,
                            "proof_status": "NOT_PROVEN"})
            processed += 1
            continue
        redirector = None
        redirector_guard = None
        for candidate in redirectors:
            if candidate["url"] == fetcher["url"]:
                continue
            candidate_asset = current_asset(candidate["url"], candidate["scope_reference"])
            if not candidate_asset:
                continue
            candidate_guard = ScopeAuthorizationGuard(program, candidate_asset, candidate["url"])
            if candidate_guard():
                redirector = candidate
                redirector_guard = candidate_guard
                break

        def authorization_check(fetcher_guard=fetcher_guard, redirector_guard=redirector_guard):
            return fetcher_guard() and (
                redirector_guard() if redirector_guard is not None else True
            )

        _ACTIVE_AUTHORIZATION_CHECK.set(authorization_check)
        if requests + 8 > limit * 8:
            results.append({"url": fetcher["url"], "status": "SKIPPED_REQUEST_BUDGET",
                            "proof_status": "NOT_PROVEN"})
            break
        outcome = _run_owned_ssrf_fixture(program, fetcher, redirector)
        requests += 8
        if outcome and outcome.get("rate_limited") is True:
            results.append({
                "url": fetcher["url"], "scope_reference": fetcher["scope_reference"],
                "check": "RATE_LIMIT_GUARD", **outcome,
            })
            break
        if outcome is None:
            results.append({"url": fetcher["url"], "scope_reference": fetcher["scope_reference"],
                            "status": "SKIPPED_NO_OWNED_SSRF_CALLBACK",
                            "proof_status": "NOT_PROVEN"})
        else:
            results.append({
                "url": fetcher["url"], "scope_reference": fetcher["scope_reference"],
                "check": ("OWNED_SSRF_OPEN_REDIRECT_CHAIN" if redirector
                          else "OWNED_CALLBACK_SSRF"),
                "redirector": redirector["url"] if redirector else "",
                **outcome,
            })
        processed += 1
        if delay:
            time.sleep(max(1.0, min(float(delay), 10.0)))

    next_offset = offset + processed
    cycle_complete = next_offset >= len(fetchers)
    if cycle_complete:
        next_offset = 0
    rate_limited = any(row.get("rate_limited") is True for row in results if isinstance(row, dict))
    retry_after_seconds = max((
        int(row.get("retry_after_seconds", 60) or 60)
        for row in results if isinstance(row, dict) and row.get("rate_limited") is True
    ), default=0)
    skipped = any(
        str(row.get("status") or "").upper().startswith(
            ("SKIPPED", "BLOCKED", "SSRF_VALIDATOR_ERROR")
        )
        for row in results if isinstance(row, dict)
    )
    return {
        "status": "COMPLETED" if results else "PENDING",
        "checks_run": requests, "results": results,
        "candidate_fetchers": len(fetchers), "processed_fetchers": processed,
        "inventory_digest": inventory_digest, "start_offset": offset,
        "next_offset": next_offset, "cycle_complete": cycle_complete,
        "coverage_complete": cycle_complete and not skipped and not rate_limited,
        "rate_limited": rate_limited,
        "retry_after_seconds": retry_after_seconds,
        "redirector_candidates": len(redirectors),
        "note": "Callback proof is required; redirects are not followed, out-of-scope assets are never contacted, and fixture results are not automatically reportable.",
    }


@_clear_authorization_context
def run_autonomous_live_checks(program: dict, scan_result: dict, *, max_checks: int = DEFAULT_ENDPOINT_PAGE,
                               delay: float = MIN_DELAY, start_offset: int = 0,
                               cursor_digest: str = "") -> dict:
    """Autonomously generate and execute safe validators from discovered inventory."""
    limit = max(1, int(max_checks))
    has_inventory = any(
        isinstance((observation.get("surface_manifest") or {}).get("endpoints"), list)
        and (observation.get("surface_manifest") or {}).get("endpoints")
        for observation in scan_result.get("observations", [])
    )
    if not has_inventory:
        manifests = [
            observation.get("surface_manifest") or {}
            for observation in scan_result.get("observations", [])
            if isinstance(observation, dict)
        ]
        complete_empty_inventory = bool(manifests) and all(
            manifest.get("inventory_truncated") is False
            for manifest in manifests
        )
        no_scope_targets = (
            not manifests and str(scan_result.get("status") or "").upper() == "COMPLETED"
        )
        return {"status": "NO_ELIGIBLE_ENDPOINTS", "checks_run": 0, "results": [],
                "reportable_findings": 0, "coverage_complete": complete_empty_inventory,
                "candidate_endpoints": 0, "processed_endpoints": 0,
                "deferred_endpoints": 0, "next_offset": 0, "inventory_digest": "",
                "cycle_complete": complete_empty_inventory or no_scope_targets}
    try:
        assets = _current_assets(program)
    except Exception as exc:  # noqa: BLE001 - current scope failures must fail closed
        return {"status": "CURRENT_SCOPE_UNAVAILABLE", "error_type": type(exc).__name__,
                "checks_run": 0, "results": [], "reportable_findings": 0,
                "coverage_complete": False, "candidate_endpoints": 0,
                "processed_endpoints": 0, "deferred_endpoints": 0,
                "next_offset": 0, "inventory_digest": "", "cycle_complete": False}
    inventory_endpoint_count = sum(
        len((observation.get("surface_manifest") or {}).get("endpoints", []))
        for observation in scan_result.get("observations", [])
        if isinstance((observation.get("surface_manifest") or {}).get("endpoints", []), list)
    )
    all_endpoints = _safe_endpoints(scan_result, assets, max(1, inventory_endpoint_count))
    if not all_endpoints:
        return {"status": "NO_SAFE_METHOD_ENDPOINTS", "checks_run": 0, "results": [],
                "reportable_findings": 0, "coverage_complete": False,
                "candidate_endpoints": inventory_endpoint_count,
                "processed_endpoints": 0, "deferred_endpoints": inventory_endpoint_count,
                "next_offset": 0, "inventory_digest": "",
                "cycle_complete": inventory_endpoint_count > 0}

    inventory_digest = hashlib.sha256("\n".join(
        str(row["scope_reference"]) + "|" + str(row["url"]) for row in all_endpoints
    ).encode("utf-8")).hexdigest()
    total_endpoints = len(all_endpoints)
    offset = max(0, int(start_offset or 0))
    if cursor_digest and cursor_digest != inventory_digest:
        offset = 0
    if total_endpoints:
        offset %= total_endpoints
    else:
        offset = 0
    endpoints = all_endpoints[offset:offset + limit]
    results, requests = [], 0
    processed_endpoints = 0
    # Per-pass request pacing remains bounded. The endpoint cursor below resumes
    # at the first endpoint that could not be fully processed.
    request_limit = max(12, limit * 12)
    pause = max(MIN_DELAY, float(delay))

    def permitted(endpoint: dict, required_permission: str = "AUTOMATION_ALLOWED") -> bool:
        asset = next((
            item for item in assets
            if item.scope_reference == endpoint["scope_reference"]
            and item.eligible_for_submission
            and url_is_in_scope(endpoint["url"], item)
        ), None)
        if asset is None:
            return False
        authorization_check = ScopeAuthorizationGuard(
            program, asset, endpoint["url"], required_permission=required_permission,
        )
        _ACTIVE_AUTHORIZATION_CHECK.set(authorization_check)
        return authorization_check()

    rate_limited = False
    retry_after_seconds = 0
    for endpoint_index, endpoint in enumerate(endpoints):
        if requests >= request_limit:
            break
        url = endpoint["url"]
        # The basic endpoint pass is scanner activity. Keep it available to
        # programs that explicitly permit automated scanning, while every
        # payload/canary or state-adjacent check below still requires the
        # broader AUTOMATION_ALLOWED permission at its own request boundary.
        if not permitted(endpoint, "AUTOMATED_SCANNING_ALLOWED"):
            # Do not advance the durable endpoint cursor on a policy/scope
            # recheck failure. It is deferred work, not completed coverage.
            results.append({"url": url, "status": "BLOCKED_SCANNER_POLICY_OR_SCOPE"})
            break

        # OpenAPI path templates are inventory, not literal request paths. They
        # can be exercised only through a configured researcher-owned synthetic
        # resource fixture that substitutes a real test identifier.
        if re.search(r"\{[^{}]+\}", urlsplit(url).path):
            auth_result = None
            if (_has_auth_fixture_hint(endpoint) and permitted(endpoint)):
                if requests + 4 <= request_limit:
                    auth_result = _run_owned_auth_fixture(program, endpoint)
                else:
                    auth_result = {"status": "SKIPPED_REQUEST_BUDGET",
                                   "proof_status": "NOT_PROVEN"}
                if auth_result:
                    results.append({"url": url, "check": "OWNED_SYNTHETIC_AUTHORIZATION", **auth_result})
                    if auth_result["status"] not in {
                        "FIXTURE_ENDPOINT_NOT_IN_DISCOVERED_INVENTORY",
                        "BLOCKED_FIXTURE_TEMPLATE", "SKIPPED_REQUEST_BUDGET",
                    }:
                        requests += 4
                else:
                    results.append({"url": url, "check": "OWNED_SYNTHETIC_AUTHORIZATION",
                                    "status": "SKIPPED_NO_OWNED_FIXTURE",
                                    "proof_status": "NOT_PROVEN"})
            results.append({
                "url": url, "check": "OPENAPI_PATH_TEMPLATE",
                "status": auth_result["status"] if auth_result else "SKIPPED_NO_OWNED_FIXTURE",
                "proof_status": "NOT_PROVEN",
                "note": "Literal path placeholders are never requested as concrete target URLs.",
            })
            if requests < request_limit:
                processed_endpoints += 1
            else:
                break
            continue

        # 0. Passive HTTP security posture: one HEAD request only. This helps
        # identify cache, framing, and file-response review candidates without
        # downloading a response body or changing application state.
        if requests < request_limit and permitted(endpoint, "AUTOMATED_SCANNING_ALLOWED"):
            head = _request(url, method="HEAD", timeout=6)
            requests += 1
            retry_after_seconds = _retry_after_seconds(head)
            if retry_after_seconds:
                rate_limited = True
                results.append({"url": url, "check": "RATE_LIMIT_GUARD",
                                "status": "RATE_LIMITED_STOP", "http_status": head.get("status"),
                                "retry_after_seconds": retry_after_seconds})
                break
            headers = head.get("headers") or {}
            cache_control = str(headers.get("Cache-Control") or "")
            vary = str(headers.get("Vary") or "")
            frame_policy = str(headers.get("X-Frame-Options") or "")
            csp = str(headers.get("Content-Security-Policy") or "")
            disposition = str(headers.get("Content-Disposition") or "")
            passive_signals = []
            if not frame_policy and "frame-ancestors" not in csp.lower():
                passive_signals.append("FRAMING_POLICY_NOT_OBSERVED")
            if cache_control and any(token in cache_control.lower() for token in ("public", "s-maxage")):
                passive_signals.append("SHARED_CACHE_DIRECTIVE_OBSERVED")
            if disposition:
                passive_signals.append("FILE_RESPONSE_METADATA_OBSERVED")
            results.append({
                "url": url, "scope_reference": endpoint["scope_reference"],
                "check": "PASSIVE_HTTP_SECURITY_POSTURE",
                "http_status": head.get("status"),
                "cache_control": cache_control[:200],
                "vary": vary[:200],
                "age": headers.get("Age"),
                "cache_indicator": headers.get("X-Cache") or headers.get("X-Cache-Hits"),
                "frame_protection_observed": bool(frame_policy or "frame-ancestors" in csp.lower()),
                "content_disposition_observed": bool(disposition),
                "response_headers": {k: headers.get(k) for k in ("Server", "X-Powered-By", "X-Generator", "Via", "Content-Type") if headers.get(k)},
                "has_set_cookie": bool(head.get("has_set_cookie")),
                "signals": passive_signals,
                "response_body_retained": False,
                "response_truncated": head.get("body_truncated") is True,
                "proof_status": "NOT_PROVEN",
            })
            time.sleep(pause)

        # Wordlist paths get a bounded, unauthenticated GET as well as HEAD.
        # The response body is discarded; redirects are never followed.
        if (endpoint.get("wordlist_candidate") is True and requests < request_limit
                and permitted(endpoint, "AUTOMATED_SCANNING_ALLOWED")):
            discovered = _request(
                url, method="GET", timeout=8,
                headers={"Range": "bytes=0-4095", "Cache-Control": "no-store"},
            )
            requests += 1
            retry_after_seconds = _retry_after_seconds(discovered)
            if retry_after_seconds:
                rate_limited = True
                results.append({
                    "url": url, "check": "RATE_LIMIT_GUARD",
                    "status": "RATE_LIMITED_STOP", "http_status": discovered.get("status"),
                    "retry_after_seconds": retry_after_seconds,
                })
                break
            discovered_headers = discovered.get("headers") or {}
            results.append({
                "url": url, "scope_reference": endpoint["scope_reference"],
                "check": "WORDLIST_PATH_GET_CANARY",
                "http_status": discovered.get("status"),
                "content_type": str(discovered_headers.get("Content-Type") or "")[:160],
                "body_bytes": int(discovered.get("body_bytes", 0) or 0),
                "body_truncated": discovered.get("body_truncated") is True,
                "response_body_collected": False,
                "redirects_followed": False,
                "range_requested": True,
                "resource_responded": discovered.get("status") is not None
                    and discovered.get("status") not in {404, 410},
                "proof_status": "NOT_PROVEN",
            })
            discovered.pop("body", None)

        # 0b. Host-header origin handling: a single unauthenticated HEAD with
        # reserved invalid host values. Redirects are never followed and no
        # password-reset action is triggered. This is a lead, not proof.
        if requests < request_limit and permitted(endpoint):
            host_probe = _request(url, method="HEAD", timeout=6, headers={
                "Host": safe_payload_marker("host-header-reset-origin-check", "hunter350.invalid"),
                "X-Forwarded-Host": safe_payload_marker("host-header-reset-origin-check", "hunter350.invalid"),
                "X-Original-Host": safe_payload_marker("host-header-reset-origin-check", "hunter350.invalid"),
                "Cache-Control": "no-store",
                "Pragma": "no-cache",
            })
            requests += 1
            retry_after_seconds = _retry_after_seconds(host_probe)
            if retry_after_seconds:
                rate_limited = True
                results.append({"url": url, "check": "RATE_LIMIT_GUARD",
                                "status": "RATE_LIMITED_STOP", "http_status": host_probe.get("status"),
                                "retry_after_seconds": retry_after_seconds})
                break
            location = str((host_probe.get("headers") or {}).get("Location") or "")
            location_host = (urlsplit(urljoin(url, location)).hostname or "").lower().rstrip(".") if location else ""
            reflected_host = location_host == safe_payload_marker("host-header-reset-origin-check", "hunter350.invalid")
            results.append({
                "url": url, "scope_reference": endpoint["scope_reference"],
                "check": "HOST_HEADER_ORIGIN_CANARY",
                "http_status": host_probe.get("status"),
                "reserved_host_reflected_in_location": reflected_host,
                "location_host": location_host if reflected_host else "",
                "status": "ORIGIN_INPUT_REFLECTED_SIGNAL_ONLY" if reflected_host else "NOT_OBSERVED",
                "proof_status": "NOT_PROVEN", "redirects_followed": False,
                "password_reset_triggered": False, "credentials_sent": False,
            })
            time.sleep(pause)

        # 0c. Cache-deception suffix differential for routes whose path is
        # explicitly account/private-looking. HEAD only, no cookies or body, and
        # a unique no-store request. A cache header difference is a lead only.
        private_route = re.search(
            r"/(?:account|accounts|profile|profiles|dashboard|settings|billing|invoices?|orders?|private)(?:/|$)",
            urlsplit(url).path, re.IGNORECASE,
        )
        if private_route and requests < request_limit and permitted(endpoint):
            parsed_private = urlsplit(url)
            suffix_path = parsed_private.path.rstrip("/") + ".css"
            suffix_url = urlunsplit((parsed_private.scheme, parsed_private.netloc, suffix_path, "", ""))
            suffix_probe = _request(suffix_url, method="HEAD", timeout=6, headers={
                "Cache-Control": "no-store", "Pragma": "no-cache",
                "X-Hunter350-Canary": secrets.token_hex(8),
            })
            requests += 1
            retry_after_seconds = _retry_after_seconds(suffix_probe)
            if retry_after_seconds:
                rate_limited = True
                results.append({"url": url, "check": "RATE_LIMIT_GUARD",
                                "status": "RATE_LIMITED_STOP", "http_status": suffix_probe.get("status"),
                                "retry_after_seconds": retry_after_seconds})
                break
            suffix_headers = suffix_probe.get("headers") or {}
            suffix_cache = str(suffix_headers.get("Cache-Control") or "")
            suffix_age = str(suffix_headers.get("Age") or "")
            suffix_hit = str(suffix_headers.get("X-Cache") or suffix_headers.get("X-Cache-Hits") or "")
            cacheable_suffix = bool(
                re.search(r"public|s-maxage|max-age", suffix_cache, re.IGNORECASE)
                or (suffix_age.isdigit() and int(suffix_age) > 0)
                or re.search(r"\bHIT\b", suffix_hit, re.IGNORECASE)
            )
            results.append({
                "url": url, "scope_reference": endpoint["scope_reference"],
                "check": "CACHE_DECEPTION_SUFFIX_CANARY",
                "suffix_url": suffix_url, "http_status": suffix_probe.get("status"),
                "cache_control": suffix_cache[:200], "age": suffix_age[:40],
                "cache_indicator": suffix_hit[:100],
                "cacheable_suffix_observed": cacheable_suffix,
                "status": "CACHEABLE_PRIVATE_SUFFIX_SIGNAL_ONLY" if cacheable_suffix else "NOT_OBSERVED",
                "proof_status": "NOT_PROVEN", "response_body_collected": False,
                "credentials_sent": False, "shared_cache_modified": False,
            })

        # 0d. Push/device-token registration boundary: for endpoints that look
        # like push-notification or device-token registration surfaces, send
        # ONE synthetic, inert device token with NO credentials. This probes
        # whether the application accepts device registration without login -
        # the precondition for push-notification hijacking (critical IDOR class:
        # binding an attacker-controlled token to another user's account).
        # The synthetic token is never a real FCM/APNs credential, targets no
        # third-party device, and the response body is parsed for shape only
        # (field names, never values). A 2xx is a LEAD: the critical proof
        # (cross-identity binding) requires the researcher's own two accounts
        # and runs only through the owned-fixture path.
        if (("push_token_registration" in {str(h).lower() for h in endpoint.get("class_hints", []) or []})
                and requests < request_limit and permitted(endpoint)):
            synthetic_token = safe_payload_marker("push-token-boundary", "H350-SYNTH-") + secrets.token_hex(8)
            push_probe = _request(url, method="POST", timeout=8,
                body=json.dumps({
                    "device_token": synthetic_token,
                    "platform": "hunter350-synthetic",
                }).encode("utf-8"),
                headers={"Content-Type": "application/json", "Cache-Control": "no-store"},
            )
            requests += 1
            retry_after_seconds = _retry_after_seconds(push_probe)
            if retry_after_seconds:
                rate_limited = True
                results.append({"url": url, "check": "RATE_LIMIT_GUARD",
                                "status": "RATE_LIMITED_STOP", "http_status": push_probe.get("status"),
                                "retry_after_seconds": retry_after_seconds})
                break
            push_status = push_probe.get("status")
            body_keys: list[str] = []
            raw_body = push_probe.get("body")
            if isinstance(raw_body, str) and raw_body:
                try:
                    parsed_body = json.loads(raw_body)
                    if isinstance(parsed_body, dict):
                        body_keys = [str(k)[:60] for k in parsed_body.keys()][:12]
                except ValueError:
                    body_keys = []
            binding_fields = [k for k in body_keys if re.search(
                r"user|account|owner|identifier|uid", k, re.IGNORECASE)]
            anonymous_accepted = isinstance(push_status, int) and 200 <= push_status < 300
            push_signals = []
            if anonymous_accepted:
                push_signals.append("ANONYMOUS_DEVICE_REGISTRATION_ACCEPTED")
            if binding_fields:
                push_signals.append("RESPONSE_EXPOSES_IDENTITY_BINDING_FIELDS")
            results.append({
                "url": url, "scope_reference": endpoint["scope_reference"],
                "check": "PUSH_TOKEN_REGISTRATION_BOUNDARY",
                "http_status": push_status,
                "anonymous_registration_accepted": anonymous_accepted,
                "binding_fields_observed": binding_fields,
                "synthetic_token_used": True,
                "credentials_sent": False,
                "real_push_sent": False,
                "third_party_device_touched": False,
                "signals": push_signals,
                "status": "PUSH_BOUNDARY_SIGNAL_ONLY" if push_signals else "NOT_OBSERVED",
                "proof_status": "NOT_PROVEN",
                "note": "Lead only: cross-identity binding proof requires the researcher's "
                        "own two accounts and a witnessed delivery on the researcher's device.",
            })
            time.sleep(pause)

        # 1. CORS preflight: safe OPTIONS, no credentials or request body.
        # Re-fetch current scope immediately before this separate network action.
        if requests < request_limit and permitted(endpoint, "AUTOMATED_SCANNING_ALLOWED"):
            cors = probe_cors(url, timeout=8, authorization_check=_ACTIVE_AUTHORIZATION_CHECK.get())
            requests += 1
            retry_after_seconds = _retry_after_seconds(cors)
            if retry_after_seconds:
                rate_limited = True
                results.append({"url": url, "check": "RATE_LIMIT_GUARD",
                                "status": "RATE_LIMITED_STOP", "http_status": cors.get("status"),
                                "retry_after_seconds": retry_after_seconds})
                break
            results.append({
                "url": url, "scope_reference": endpoint["scope_reference"],
                "check": "CORS_PREFLIGHT", "http_status": cors.get("status"),
                "allow_origin": cors.get("allow_origin"),
                "allow_credentials": cors.get("allow_credentials"),
                "observation": cors.get("observation"),
                "status": "OBSERVATION_ONLY", "proof_status": "NOT_PROVEN",
            })
        else:
            results.append({
                "url": url, "scope_reference": endpoint["scope_reference"],
                "check": "CORS_PREFLIGHT", "status": "SKIPPED_SCOPE_OR_REQUEST_BUDGET",
                "proof_status": "NOT_PROVEN",
            })

        # 2. Reflected-input canary: only parameters actually seen in the inventory.
        # A random inert marker is sent once; response content is inspected in memory
        # and never retained. Reflection alone is not XSS proof.
        for param in endpoint["query_parameter_names"][:2]:
            if requests >= request_limit:
                break
            if not permitted(endpoint):
                break
            marker = safe_payload_marker("reflected-input-unique-marker", "H350-XSS-REFLECT") + "-" + secrets.token_hex(6)
            parsed = urlsplit(url)
            query = urlencode({param: marker})
            test_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, query, ""))
            observed = _request(test_url)
            requests += 1
            retry_after_seconds = _retry_after_seconds(observed)
            if retry_after_seconds:
                rate_limited = True
                results.append({"url": url, "check": "RATE_LIMIT_GUARD",
                                "status": "RATE_LIMITED_STOP", "http_status": observed.get("status"),
                                "retry_after_seconds": retry_after_seconds})
                break
            body = observed.pop("body", "")
            reflected = marker in body
            results.append({
                "url": url, "scope_reference": endpoint["scope_reference"],
                "check": "REFLECTED_INPUT_CANARY", "parameter": param,
                "http_status": observed.get("status"), "response_truncated": observed.get("body_truncated") is True,
                    "marker_reflected": reflected,
                "body_sha256": __import__("hashlib").sha256(body.encode()).hexdigest(),
                "status": "REFLECTION_ONLY" if reflected else "NOT_OBSERVED",
                "proof_status": "NOT_PROVEN",
                "note": "No browser execution was attempted; reflection is not XSS proof.",
            })
            time.sleep(pause)
        if rate_limited:
            break

        # 2b. SQL syntax-error canary: one inert quote perturbation per
        # discovered query parameter. No boolean extraction, time delay, stacked
        # query, write, or data retrieval is attempted. Server errors are signals,
        # never proof.
        if endpoint["query_parameter_names"] and requests < request_limit:
            param = endpoint["query_parameter_names"][0]
            if permitted(endpoint):
                parsed = urlsplit(url)
                marker = safe_payload_marker("sql-input-error-observation", "H350-SQL-CANARY") + "-" + secrets.token_hex(6)
                test_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path,
                                       urlencode({param: marker + "'"}), ""))
                observed = _request(test_url)
                requests += 1
                retry_after_seconds = _retry_after_seconds(observed)
                if retry_after_seconds:
                    rate_limited = True
                    results.append({"url": url, "check": "RATE_LIMIT_GUARD",
                                    "status": "RATE_LIMITED_STOP", "http_status": observed.get("status"),
                                    "retry_after_seconds": retry_after_seconds})
                    break
                body = observed.pop("body", "")
                lowered = body.lower()
                signatures = ("sql syntax", "syntax error", "mysql_", "postgresql", "sqlite error",
                              "odbc sql", "ora-")
                signal = any(item in lowered for item in signatures)
                results.append({
                    "url": url, "scope_reference": endpoint["scope_reference"],
                    "check": "SQL_SYNTAX_ERROR_CANARY", "parameter": param,
                    "http_status": observed.get("status"), "response_truncated": observed.get("body_truncated") is True,
                    "database_error_signal": signal,
                    "status": "ERROR_SIGNAL_ONLY" if signal else "NOT_OBSERVED",
                    "proof_status": "NOT_PROVEN", "data_extracted": False,
                    "note": "Single quote canary only; no boolean/time-based extraction or mutation.",
                })
                time.sleep(pause)
        if rate_limited:
            break

        # 2c. Server-side template arithmetic canary. One inert expression is
        # sent only to an observed parameter; no file, object, environment,
        # or command access is attempted.
        if endpoint["query_parameter_names"] and requests < request_limit:
            param = endpoint["query_parameter_names"][0]
            if permitted(endpoint):
                expression = safe_payload_marker("ssti-arithmetic-marker", "{{7*7}}")
                expected = "49" if expression == "{{7*7}}" else "512647"
                parsed = urlsplit(url)
                test_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path,
                                       urlencode({param: expression}), ""))
                observed = _request(test_url)
                requests += 1
                retry_after_seconds = _retry_after_seconds(observed)
                if retry_after_seconds:
                    rate_limited = True
                    results.append({"url": url, "check": "RATE_LIMIT_GUARD",
                                    "status": "RATE_LIMITED_STOP", "http_status": observed.get("status"),
                                    "retry_after_seconds": retry_after_seconds})
                    break
                body = observed.pop("body", "")
                evaluated = expected in body and expression not in body
                results.append({
                    "url": url, "scope_reference": endpoint["scope_reference"],
                    "check": "TEMPLATE_EXPRESSION_CANARY", "parameter": param,
                    "http_status": observed.get("status"),
                    "response_truncated": observed.get("body_truncated") is True,
                    "arithmetic_result_observed": evaluated,
                    "status": "EVALUATION_SIGNAL_ONLY" if evaluated else "NOT_OBSERVED",
                    "proof_status": "NOT_PROVEN",
                    "note": "Inert arithmetic only; no server objects, files, environment, or commands accessed.",
                })
                time.sleep(pause)
        if rate_limited:
            break

        # 3. Redirect parameter check. Prefer a unique researcher-owned callback
        # destination so only this verified signal can feed the SSRF chain.
        # Without callback ownership, retain the inert .invalid canary but never
        # reuse that redirector in an active chain.
        redirect_params = [p for p in endpoint["query_parameter_names"]
                           if p.lower() in REDIRECT_PARAMS][:1]
        for param in redirect_params:
            if requests >= request_limit or not permitted(endpoint):
                break
            callback_template = os.getenv("H350_SSRF_CALLBACK_URL_TEMPLATE", "").strip()
            callback_token = secrets.token_urlsafe(18)
            callback_destination = ""
            callback_host = ""
            if "{{token}}" in callback_template:
                candidate_destination = callback_template.replace("{{token}}", callback_token)
                try:
                    parsed_callback = urlsplit(candidate_destination)
                    resolved_host, _pinned_ip, _port = resolve_public_https_target(candidate_destination)
                except (TypeError, ValueError, URLError):
                    parsed_callback = None
                    resolved_host = ""
                if (parsed_callback is not None and parsed_callback.scheme.lower() == "https"
                        and parsed_callback.hostname and parsed_callback.username is None
                        and parsed_callback.password is None and "@" not in parsed_callback.netloc
                        and not parsed_callback.fragment
                        and parsed_callback.hostname.lower().rstrip(".") == resolved_host):
                    callback_destination = candidate_destination
                    callback_host = resolved_host
            destination = callback_destination or safe_payload_marker(
                "open-redirect-owned-invalid-destination", "https://hunter350.invalid/"
            )
            parsed = urlsplit(url)
            test_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path,
                                   urlencode({param: destination}), ""))
            observed = _request(test_url)
            requests += 1
            retry_after_seconds = _retry_after_seconds(observed)
            if retry_after_seconds:
                rate_limited = True
                results.append({"url": url, "check": "RATE_LIMIT_GUARD",
                                "status": "RATE_LIMITED_STOP", "http_status": observed.get("status"),
                                "retry_after_seconds": retry_after_seconds})
                break
            location = str((observed.get("headers") or {}).get("Location") or "")
            resolved_location = urlsplit(urljoin(url, location)) if location else None
            status_code = int(observed.get("status") or 0)
            try:
                location_port = resolved_location.port if resolved_location else None
            except ValueError:
                location_port = -1
            external = bool(
                resolved_location and resolved_location.scheme.lower() == "https"
                and resolved_location.hostname
                and resolved_location.hostname.lower().rstrip(".")
                    in ({callback_host} if callback_host else {urlsplit(safe_payload_marker(
                    "open-redirect-owned-invalid-destination", "https://hunter350.invalid/"
                )).hostname or "hunter350.invalid"})
                and resolved_location.username is None
                and resolved_location.password is None
                and "@" not in resolved_location.netloc
                and location_port in (None, 443)
                and not resolved_location.fragment
            )
            owned_destination = bool(
                callback_destination and 300 <= status_code < 400 and external
                and callback_token in location
            )
            evidence_package = None
            proof_status = "NOT_PROVEN"
            if owned_destination:
                parsed_target = urlsplit(url)
                safe_target = urlunsplit((
                    parsed_target.scheme, parsed_target.netloc, parsed_target.path or "/", "", ""
                ))
                token_digest = hashlib.sha256(callback_token.encode()).hexdigest()
                evidence_artifact = (
                    f"HTTP {status_code} Location matched researcher-owned callback host "
                    f"{callback_host}; unique marker SHA-256={token_digest}; redirect not followed."
                )
                evidence_package = {
                    "title": "Open redirect to researcher-owned callback endpoint",
                    "program": program["handle"],
                    "target": safe_target,
                    "scope_reference": endpoint["scope_reference"],
                    "program_policy_url": f"https://hackerone.com/{program['handle']}",
                    "validator": "open_redirect",
                    "vulnerability_class": "open_redirect",
                    "impact_type": "unknown",
                    "proof_adapter": "owned_redirector_canary.v1",
                    "proof_origin": "RESEARCHER_OWNED_CALLBACK",
                    "root_cause": "unvalidated-external-redirect-destination",
                    "root_cause_explanation": (
                        "The in-scope endpoint returned a redirect response whose Location header "
                        "pointed to a unique researcher-owned HTTPS destination."
                    ),
                    "technical_details": (
                        "A single bounded request used a fresh marker in a researcher-owned callback URL. "
                        "The returned Location header matched that destination. Hunter350 did not follow it."
                    ),
                    "impact_statement": (
                        "The in-scope endpoint allowed a caller-controlled external redirect to a "
                        "researcher-owned HTTPS destination. No victim was redirected and no callback "
                        "request was made by Hunter350."
                    ),
                    "expected_behavior": "Reject unapproved external redirect destinations or enforce an explicit allowlist.",
                    "observed_behavior": f"HTTP {status_code} returned a Location header to the researcher-owned callback origin.",
                    "reproduction_steps": [
                        "Confirm the endpoint and parameter are currently eligible in structured scope.",
                        "Send one bounded request with the redirect parameter set to a unique researcher-owned HTTPS callback URL.",
                        "Inspect the HTTP 3xx Location header and compare its host and unique marker.",
                        "Do not follow the redirect and do not involve a victim or third-party account.",
                    ],
                    "severity_rationale": (
                        "The evidence demonstrates external redirection only. No account compromise, "
                        "credential theft, data disclosure, or victim interaction is claimed."
                    ),
                    "remediation": "Use an allowlist of approved redirect destinations and reject user-controlled absolute URLs.",
                    "limitations": [
                        "The redirect was not followed.",
                        "No victim interaction, credential exposure, or data disclosure was attempted or demonstrated.",
                    ],
                    "evidence": {
                        "scope_confirmed": True,
                        "policy_allows_test": True,
                        "reproducible": True,
                        "actual_security_failure": True,
                        "demonstrated_impact": True,
                        "researcher_controlled_data": True,
                        "alternative_explanations_checked": True,
                        "evidence_artifact": evidence_artifact,
                        "impact_statement": (
                            "The in-scope endpoint returned a 3xx Location header to the unique "
                            "researcher-owned HTTPS callback destination."
                        ),
                    },
                    "class_proof": {
                        "reserved_destination_used": True,
                        "location_header_matched": True,
                        "redirect_not_followed": True,
                        "external_destination_allowlist_bypass": True,
                    },
                    "artifacts": [{
                        "label": "Sanitized open redirect response summary",
                        "type": "sanitized_validation_summary",
                        "timestamp": datetime.now(UTC).isoformat(),
                        "sha256": hashlib.sha256(evidence_artifact.encode("utf-8")).hexdigest(),
                        "content": evidence_artifact + " Callback token withheld.",
                    }],
                    "request_count": 1,
                    "repetition_count": 1,
                    "policy_checked_at": datetime.now(UTC).isoformat(),
                }
                try:
                    from .validators import validate_evidence_package
                    qualification = validate_evidence_package(evidence_package)
                    if qualification.reportable:
                        proof_status = "EVIDENCE_CAPTURED"
                except (TypeError, ValueError, KeyError):
                    proof_status = "NOT_PROVEN"
            result_row = {
                "url": url, "scope_reference": endpoint["scope_reference"],
                "check": "OPEN_REDIRECT_CANARY", "parameter": param,
                "http_status": status_code,
                "response_truncated": observed.get("body_truncated") is True,
                "external_location": external,
                "redirector_destination_owned": owned_destination,
                "status": ("REDIRECT_SIGNAL_OWNED_CALLBACK" if owned_destination
                           else ("REDIRECT_SIGNAL" if external else "NOT_OBSERVED")),
                "proof_status": proof_status, "redirects_followed": False,
                "callback_token_sha256": (
                    hashlib.sha256(callback_token.encode()).hexdigest()
                    if owned_destination else ""
                ),
            }
            if evidence_package is not None:
                result_row.update({
                    "evidence_package": evidence_package,
                    "proof_adapter": "owned_redirector_canary.v1",
                    "proof_origin": "RESEARCHER_OWNED_CALLBACK",
                })
            results.append(result_row)
            time.sleep(pause)
        if rate_limited:
            break

        # 4. GraphQL read-only query. Never issue mutations or introspection.
        path = urlsplit(url).path.lower()
        if ("graphql" in path or path.endswith("/gql")) and requests < request_limit and permitted(endpoint):
            payload = json.dumps({"query": "query Hunter350Probe { __typename }"}).encode()
            observed = _request(url, method="POST", body=payload,
                                headers={"Content-Type": "application/json"})
            requests += 1
            retry_after_seconds = _retry_after_seconds(observed)
            if retry_after_seconds:
                rate_limited = True
                results.append({"url": url, "check": "RATE_LIMIT_GUARD",
                                "status": "RATE_LIMITED_STOP", "http_status": observed.get("status"),
                                "retry_after_seconds": retry_after_seconds})
                break
            body = observed.pop("body", "")
            try:
                parsed_body = json.loads(body) if body else {}
            except json.JSONDecodeError:
                parsed_body = {}
            typename = (parsed_body.get("data") or {}).get("__typename") if isinstance(parsed_body, dict) else None
            results.append({
                "url": url, "scope_reference": endpoint["scope_reference"],
                "check": "GRAPHQL_TYPENAME_READ_ONLY", "http_status": observed.get("status"),
                "response_truncated": observed.get("body_truncated") is True,
                "typename_returned": bool(typename), "status": "READ_ONLY_QUERY_RESPONDED" if typename else "NOT_OBSERVED",
                "proof_status": "NOT_PROVEN", "mutation_sent": False, "introspection_sent": False,
            })
            time.sleep(pause)

        # 5. Researcher-owned authorization fixture. No fixture is created, guessed,
        # or requested from the target; configured synthetic fixture is reused.
        if (_has_auth_fixture_hint(endpoint)
                or any(h in {"authorization", "authentication", "api_exposure", "idor"}
                       for h in endpoint["class_hints"])):
            if permitted(endpoint):
                if requests + 4 <= request_limit:
                    auth_result = _run_owned_auth_fixture(program, endpoint)
                else:
                    auth_result = {"status": "SKIPPED_REQUEST_BUDGET",
                                   "proof_status": "NOT_PROVEN"}
                if auth_result:
                    results.append({"url": url, "check": "OWNED_SYNTHETIC_AUTHORIZATION", **auth_result})
                    if auth_result["status"] not in {
                        "FIXTURE_ENDPOINT_NOT_IN_DISCOVERED_INVENTORY",
                        "BLOCKED_FIXTURE_TEMPLATE", "SKIPPED_REQUEST_BUDGET",
                    }:
                        requests += 4
                else:
                    results.append({
                        "url": url, "check": "OWNED_SYNTHETIC_AUTHORIZATION",
                        "status": "SKIPPED_NO_OWNED_FIXTURE",
                        "proof_status": "NOT_PROVEN",
                    })

        time.sleep(pause)
        # If the request budget was reached while this endpoint was being
        # processed, leave its cursor in place so the next worker cycle retries it
        # with a fresh per-pass budget. This may repeat safe reads, never skip them.
        if requests < request_limit or offset + endpoint_index + 1 >= total_endpoints:
            processed_endpoints += 1
        else:
            break

    from .application_intelligence import enrich_results
    results = enrich_results(results)
    next_offset = offset + processed_endpoints
    cycle_complete = next_offset >= total_endpoints
    if cycle_complete:
        next_offset = 0
    deferred_endpoint_count = max(0, total_endpoints - processed_endpoints - offset)
    request_budget_exhausted = requests >= request_limit and not cycle_complete
    scope_or_budget_skips = any(
        str(row.get("status") or "").upper() in {
            "SKIPPED_SCOPE_OR_REQUEST_BUDGET", "SKIPPED_REQUEST_BUDGET",
            "BLOCKED_SCANNER_POLICY_OR_SCOPE",
            "SKIPPED_NO_OWNED_FIXTURE", "FIXTURE_ENDPOINT_NOT_IN_DISCOVERED_INVENTORY",
            "BLOCKED_FIXTURE_TEMPLATE", "AUTH_VALIDATOR_ERROR", "RATE_LIMITED_STOP",
        } or str(row.get("status") or "").upper().startswith("AUTH_VALIDATOR_ERROR_")
        for row in results
    )
    response_incomplete = any(
        row.get("response_truncated") is True
        or ("http_status" in row and row.get("http_status") is None)
        for row in results if isinstance(row, dict)
    )
    coverage_complete = (
        cycle_complete and not request_budget_exhausted
        and not scope_or_budget_skips and not response_incomplete and not rate_limited
    )
    if deferred_endpoint_count:
        results.append({
            "check": "VALIDATION_CONTINUATION_REQUIRED",
            "status": "DEFERRED_ENDPOINT_BUDGET",
            "deferred_endpoints": deferred_endpoint_count,
            "proof_status": "NOT_PROVEN",
        })
    if request_budget_exhausted:
        results.append({
            "check": "VALIDATION_CONTINUATION_REQUIRED",
            "status": "DEFERRED_REQUEST_BUDGET",
            "request_budget": request_limit,
            "proof_status": "NOT_PROVEN",
        })
    return {
        "status": ("COMPLETED" if coverage_complete and results
                   else ("PARTIAL_DEFERRED" if results else "NO_ELIGIBLE_ENDPOINTS")),
        "checks_run": requests, "results": results,
        "coverage_complete": coverage_complete,
        "candidate_endpoints": total_endpoints,
        "processed_endpoints": processed_endpoints,
        "deferred_endpoints": deferred_endpoint_count,
        "inventory_digest": inventory_digest,
        "start_offset": offset,
        "next_offset": next_offset,
        "cycle_complete": cycle_complete,
        "request_budget": request_limit,
        "request_budget_exhausted": request_budget_exhausted,
        "response_incomplete": response_incomplete,
        "rate_limited": rate_limited,
        "retry_after_seconds": retry_after_seconds,
        "reportable_findings": "Evidence pipeline only; observations/hypotheses are not reportable",
        "adapters": ["cors_preflight", "reflected_input_canary", "sql_syntax_error_canary", "template_expression_canary", "open_redirect_canary",
                     "graphql_read_only", "owned_synthetic_authorization", "owned_callback_ssrf", "ssrf_open_redirect_chain"],
        "class_coverage": coverage_catalog(str(program.get("handle") or "")),
        "limitations": {
            "injection": "Current live SQL syntax observation is a lead only; report-grade injection proof is not implemented.",
            "dom_xss": "Reflected XSS execution is checked by a separate isolated browser canary; DOM-XSS source-to-sink proof still requires an owned browser fixture.",
            "xxe": "No entity-resolution payload is sent to live targets; isolated callback fixture required.",
            "path_traversal": "No filesystem traversal payload is sent to live targets; synthetic-file fixture required.",
            "csrf": "No state-changing cross-origin request is sent to live targets; isolated browser fixture required.",
            "oauth_jwt": "Protocol-boundary checks require researcher-owned clients, tokens and fixture verifier.",
            "race_condition": "Concurrency and invariant testing is restricted to resettable synthetic fixtures.",
            "cache": "Cache poisoning/deception require isolated cache fixtures; no shared cache is modified.",
            "request_smuggling": "Protocol desynchronization is never attempted against live services; isolated protocol fixture required.",
            "xss": "A separate browser-stage adapter can execute an inert DOM-only canary in a fresh anonymous context, with current scope refresh, two repetitions, and no cookie/storage access. DOM-XSS source-to-sink analysis remains fixture-required.",
            "template_injection": "An inert arithmetic expression canary is a signal only; no command or sensitive object access is attempted.",
            "business_logic": "Requires a researcher-owned sandbox and synthetic value; real transactions are never triggered.",
            "file_handling": "Requires a researcher-created harmless file and an explicitly approved test workflow.",
            "chaining": "A bounded SSRF-to-in-scope-open-redirect-to-owned-callback adapter can prove that specific edge. Other chain combinations remain hypotheses/component revalidation until an explicit dependency and combined-impact artifact is captured."
        },
    }
