"""Low-impact, scope-bound HTTP posture reconnaissance (not exploit testing)."""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import ssl
import time
from dataclasses import replace
from datetime import UTC, datetime
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request

from .alerts import send_scan_digest
from .correlation import format_correlation_summary, record_observations
from .policy import (
    activity_policy_allows,
    asset_automation_policy_status,
    automation_policy_status,
)
from .program_library import fetch_structured_scopes
from .research_resources import safe_payload_marker
from .resource_guard import heavy_stage_deferred
from .safe_http import failure_diagnostic_fields, safe_https_opener, user_agent_for_url
from .scope import (
    observation_targets,
    safe_scope_identifier,
    scope_asset_from_api,
    url_is_in_scope,
)
from .scope_guard import ScopeAuthorizationGuard
from .surface import discover_surface
from .upstream_tools import (
    UpstreamToolError,
    enrich_scoped_asset,
    run_passive_amass,
    run_passive_subfinder,
)
from .wildcard_discovery import discover_wildcard_hosts


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _positive_int_env(name: str, default: int) -> int:
    try:
        return max(1, int(os.getenv(name, str(default))))
    except (TypeError, ValueError):
        return max(1, int(default))


def _automation_prohibited(policy: str, program_policy: str = "") -> bool:
    """Block explicit asset restrictions; otherwise inherit program permission."""
    return not activity_policy_allows(
        program_policy, policy, activity="passive_recon",
    )


def _cookie_observations(headers) -> list[str]:
    results = []
    for raw in headers.get_all("Set-Cookie", []) or []:
        parts = [p.strip() for p in raw.split(";")]
        name = parts[0].split("=", 1)[0][:80] if parts else "unknown"
        flags = {p.split("=", 1)[0].strip().lower() for p in parts[1:]}
        missing = [flag for flag in ("secure", "httponly", "samesite") if flag not in flags]
        if missing:
            results.append(f"Cookie '{name}' missing attributes: {', '.join(missing)}")
    return results


def probe_cors(url: str, timeout: int = 8, authorization_check=None) -> dict:
    """Send a single non-mutating OPTIONS preflight with a researcher-controlled origin."""
    origin = safe_payload_marker("cors-origin-canary", "https://hunter350.invalid")
    if callable(authorization_check) and not authorization_check():
        return {"status": None, "error": "AuthorizationRevoked",
                "authorization_revoked": True, "observation": None}
    request = Request(url, method="OPTIONS", headers={
        "User-Agent": user_agent_for_url(url, "Hunter-350/1.1 (authorized-scope CORS posture check)"),
        "Origin": origin,
        "Access-Control-Request-Method": "GET",
        "Access-Control-Request-Headers": "content-type",
    })
    try:
        opener = safe_https_opener(url, _NoRedirect(), operation="discovery_cors")
        with opener.open(request, timeout=timeout) as response:
            headers, status = response.headers, response.status
    except HTTPError as exc:
        headers, status = exc.headers, exc.code
    except (URLError, TimeoutError, ssl.SSLError) as exc:
        return {"status": None, "error": type(exc).__name__, "observation": None,
                **failure_diagnostic_fields(exc)}
    retry_after_seconds = 60
    if status in {429, 503}:
        raw_retry = str(headers.get("Retry-After", "60"))
        try:
            retry_after_seconds = max(1, min(int(raw_retry), 86400))
        except (TypeError, ValueError):
            retry_after_seconds = 60
    allowed_origin = str(headers.get("Access-Control-Allow-Origin", "")).strip()
    allow_credentials = str(headers.get("Access-Control-Allow-Credentials", "")).strip().lower() == "true"
    detail = None
    if allowed_origin == origin and allow_credentials:
        detail = "Server reflected an arbitrary Origin and allowed credentials; browser-based impact still requires controlled validation."
    elif allowed_origin == "*":
        detail = "Server returned wildcard Access-Control-Allow-Origin; impact depends on response sensitivity and browser credential rules."
    return {"status": status, "allow_origin": allowed_origin[:200],
            "allow_credentials": allow_credentials, "observation": detail,
            "retry_after_seconds": retry_after_seconds}


def _safe_response_headers(headers) -> dict:
    """Keep response metadata useful without persisting secrets or redirect tokens."""
    safe = {}
    sensitive = re.compile(
        r"(?:authorization|authenticate|cookie|token|secret|password|"
        r"api[-_]?key|session|credential|location|refresh|csrf)",
        re.IGNORECASE,
    )
    for key, value in (headers.items() if headers else []):
        name = str(key)
        safe[name] = "[REDACTED]" if sensitive.search(name) else str(value)[:500]
    return safe


def observe_url(url: str, timeout: int = 10, authorization_check=None) -> dict:
    """One unauthenticated HTTPS GET, no redirect following, no response body collection."""
    if callable(authorization_check) and not authorization_check():
        return {"url": url, "status": "BLOCKED_AUTHORIZATION",
                "authorization_revoked": True, "observations": [],
                "response_body_collected": False, "redirects_followed": False}
    request = Request(url, method="GET", headers={
        "User-Agent": user_agent_for_url(url, "Hunter-350/1.1 (low-impact authorized-scope posture check; contact: researcher)"),
        "Accept": "text/html,application/json;q=0.8,*/*;q=0.1",
        "Range": "bytes=0-0",
    })
    started = time.monotonic()
    try:
        opener = safe_https_opener(url, _NoRedirect(), operation="discovery_observe")
        with opener.open(request, timeout=timeout) as response:
            status, headers = response.status, response.headers
    except HTTPError as exc:
        status, headers = exc.code, exc.headers
    except (URLError, TimeoutError, ssl.SSLError) as exc:
        return {"url": url, "error": type(exc).__name__,
                "observed_at": datetime.now(UTC).isoformat(), "observations": [],
                **failure_diagnostic_fields(exc)}

    observations = []
    if status in {429, 503}:
        raw_retry = str((headers or {}).get("Retry-After", "60"))
        try:
            retry_after = max(1, min(int(raw_retry), 86400))
        except (TypeError, ValueError):
            retry_after = 60
        safe_headers = _safe_response_headers(headers)
        return {"url": url, "status": status, "headers": safe_headers,
                "observations": [], "response_body_collected": False,
                "redirects_followed": False, "rate_limited": True,
                "retry_after_seconds": retry_after,
                "elapsed_seconds": round(time.monotonic() - started, 3),
                "observed_at": datetime.now(UTC).isoformat()}
    cors = (probe_cors(url, authorization_check=authorization_check)
            if callable(authorization_check) else probe_cors(url))
    if cors.get("authorization_revoked"):
        return {"url": url, "status": "BLOCKED_AUTHORIZATION",
                "authorization_revoked": True, "observations": [],
                "response_body_collected": False, "redirects_followed": False}
    if cors.get("status") in {429, 503}:
        retry_after = max(1, min(int(cors.get("retry_after_seconds", 60) or 60), 86400))
        return {"url": url, "status": status, "headers": {},
                "observations": [], "response_body_collected": False,
                "redirects_followed": False, "rate_limited": True,
                "retry_after_seconds": retry_after,
                "elapsed_seconds": round(time.monotonic() - started, 3),
                "observed_at": datetime.now(UTC).isoformat()}
    if cors.get("observation"):
        observations.append({"type": "cors_posture", "detail": cors["observation"],
            "evidence": {"allow_origin": cors.get("allow_origin"),
                         "allow_credentials": cors.get("allow_credentials"),
                         "preflight_status": cors.get("status")}, "confidence": "low"})
    for header, description in (
        ("strict-transport-security", "HSTS header not observed"),
        ("content-security-policy", "Content-Security-Policy header not observed"),
        ("x-content-type-options", "X-Content-Type-Options not observed"),
        ("referrer-policy", "Referrer-Policy not observed"),
    ):
        if not headers.get(header):
            observations.append({"type": "header_posture", "detail": description, "confidence": "low"})
    server = headers.get("Server")
    if server and re.search(r"/\d|\b(?:apache|nginx|iis)[ /][0-9]", server, re.IGNORECASE):
        observations.append({"type": "banner_disclosure", "detail": "Server response exposes a product/version banner.", "evidence": str(server)[:160], "confidence": "low"})
    powered = headers.get("X-Powered-By")
    if powered:
        observations.append({"type": "banner_disclosure", "detail": "X-Powered-By response header is present.", "evidence": str(powered)[:160], "confidence": "low"})
    observations.extend({"type": "cookie_posture", "detail": item, "confidence": "low"}
                         for item in _cookie_observations(headers))
    safe_headers = _safe_response_headers(headers)
    return {"url": url, "status": status, "headers": safe_headers,
            "observations": observations, "response_body_collected": False,
            "redirects_followed": False,
            "elapsed_seconds": round(time.monotonic() - started, 3),
            "observed_at": datetime.now(UTC).isoformat()}


def _surface_batch_limits() -> tuple[int, int]:
    """Keep each 512-MiB discovery cycle to a small resumable surface page."""
    scripts = min(_positive_int_env("HUNTER350_MAX_JS_SCRIPTS_PER_CYCLE", 3), 4)
    endpoints = min(_positive_int_env("HUNTER350_MAX_SURFACE_ENDPOINTS_PER_CYCLE", 25), 50)
    return scripts, endpoints


def _ordered_unique_hosts(values) -> list[str]:
    """Normalize and deduplicate passive hosts without moving saved queue slots."""
    ordered = []
    seen = set()
    for raw_host in values or []:
        if not isinstance(raw_host, str):
            continue
        host = raw_host.strip().lower().rstrip(".")
        if host and host not in seen:
            seen.add(host)
            ordered.append(host)
    return ordered


def scan_program(program: dict, max_assets: int = 100, delay: float = 0.1,
                 asset_offset: int = 0, asset_cursor_digest: str = "",
                 surface_cursors: dict | None = None,
                 wildcard_cursors: dict | None = None,
                 wildcard_inventory: dict | None = None,
                 rate_limit_checker=None) -> dict:
    """Run bounded passive reconnaissance unless the policy explicitly prohibits this activity."""
    handle = str(program.get("handle") or "")
    policy = str(program.get("policy") or "")
    if program.get("research_eligible") is not True:
        return {"program": program, "status": "BLOCKED_PROGRAM_NOT_RESEARCH_ELIGIBLE",
                "scanned": [], "skipped": [], "observations": []}
    if not activity_policy_allows(policy, activity="passive_recon"):
        return {"program": program, "status": "BLOCKED_EXPLICIT_POLICY_RESTRICTION",
                "scanned": [], "skipped": [], "observations": []}
    raw_assets = fetch_structured_scopes(handle)
    assets, wildcard_target_assets, skipped, context_assets, unresolved_wildcards = [], [], [], [], []
    scope_inventory_gaps = []
    wildcard_scope_count = 0
    wildcard_cursors = wildcard_cursors if isinstance(wildcard_cursors, dict) else {}
    wildcard_inventory = wildcard_inventory if isinstance(wildcard_inventory, dict) else {}
    wildcard_cursor_updates, wildcard_hosts_added = {}, {}
    for raw in raw_assets:
        asset = scope_asset_from_api(raw, handle)
        if asset is None:
            attrs = raw.get("attributes") if isinstance(raw, dict) else {}
            attrs = attrs if isinstance(attrs, dict) else {}
            scope_inventory_gaps.append({
                "asset_type": str(attrs.get("asset_type") or "unknown")[:40],
                "asset_identifier": safe_scope_identifier(attrs.get("asset_identifier")),
                "reason": "UNSUPPORTED_OR_MALFORMED_SCOPE_ASSET",
                "active_requests_made": 0,
            })
            skipped.append("Unsupported or malformed scope asset")
            continue
        if not asset.eligible_for_submission:
            skipped.append(f"{asset.identifier}: not eligible for both submission and bounty")
            continue
        context_assets.append(asset)
        if asset.asset_type == "GITHUB_ORG_PUBLIC_CODE":
            skipped.append(
                f"{asset.identifier}: public source-code scope recorded; "
                "repository cloning and code analysis are not implemented in the network-recon engine"
            )
            continue
        if asset.asset_type == "WILDCARD":
            wildcard_scope_count += 1
        if _automation_prohibited(asset.instruction, policy):
            skipped.append(f"{asset.identifier}: asset-specific instruction prohibits automated testing")
            blocked = {
                "scope_reference": asset.scope_reference,
                "asset_type": asset.asset_type,
                "asset_identifier": asset.identifier,
                "reason": "ASSET_POLICY_BLOCKS_AUTOMATION",
                "active_requests_made": 0,
            }
            scope_inventory_gaps.append(blocked)
            if asset.asset_type == "WILDCARD":
                unresolved_wildcards.append(dict(blocked))
            continue
        if asset.asset_type == "WILDCARD":
            wildcard_key = asset.scope_reference or asset.identifier
            saved_cursor = wildcard_cursors.get(wildcard_key, {})
            if not isinstance(saved_cursor, dict):
                saved_cursor = {}
            try:
                discovery = discover_wildcard_hosts(
                    asset.identifier,
                    saved_cursor,
                    api_key=os.getenv("HUNTER350_CERTSPOTTER_API_KEY") or os.getenv("CERTSPOTTER_API_KEY") or "",
                )
            except (TypeError, ValueError) as exc:
                discovery = {
                    "status": "INVALID_WILDCARD_SCOPE",
                    "hosts": [],
                    "after": saved_cursor.get("after", ""),
                    "page_complete": False,
                    "rate_limited": False,
                    "error_type": type(exc).__name__,
                    "source": "SSLMATE_CERTSPOTTER_CT",
                }
            updated_cursor = {
                "after": discovery.get("after", (saved_cursor or {}).get("after", "")),
                "page_complete": discovery.get("page_complete") is True,
                "status": discovery.get("status", "UNKNOWN"),
                "retry_after_seconds": discovery.get("retry_after_seconds", 0),
                "retry_after_until": discovery.get(
                    "retry_after_until", saved_cursor.get("retry_after_until", "")
                ),
            }
            wildcard_cursor_updates[wildcard_key] = updated_cursor
            # Keep append-only order: a new CT page must not shift existing queue slots.
            candidate_hosts = []
            seen_candidate_hosts = set()
            for raw_host in list(wildcard_inventory.get(wildcard_key, [])) + list(discovery.get("hosts", [])):
                if not isinstance(raw_host, str):
                    continue
                hostname = raw_host.strip().lower().rstrip(".")
                if (hostname and hostname not in seen_candidate_hosts
                        and url_is_in_scope("https://" + hostname + "/", asset)):
                    seen_candidate_hosts.add(hostname)
                    candidate_hosts.append(hostname)
            known_hosts = candidate_hosts
            # Passive upstream sources enrich the CT feed; every returned hostname
            # is still checked against this exact wildcard asset before queuing.
            if os.getenv("HUNTER350_UPSTREAM_TOOLS_ENABLED", "true").strip().lower() == "true":
                if shutil.which("subfinder"):
                    deferred, reason = heavy_stage_deferred("subfinder")
                    if deferred:
                        unresolved_wildcards.append({
                            "scope_reference": asset.scope_reference,
                            "asset_identifier": asset.identifier,
                            "reason": "RESOURCE_GUARD_DEFERRED_SUBFINDER:" + reason[:120],
                            "source": "SUBFINDER", "active_requests_made": 0,
                        })
                    else:
                        try:
                            passive = run_passive_subfinder(asset)
                            known_hosts = _ordered_unique_hosts(
                                list(known_hosts) + list(passive.get("hosts", []))
                            )
                        except UpstreamToolError as exc:
                            unresolved_wildcards.append({
                                "scope_reference": asset.scope_reference,
                                "asset_identifier": asset.identifier,
                                "reason": "SUBFINDER_" + str(exc)[:120],
                                "error_kind": getattr(exc, "kind", "other"),
                                "source": "SUBFINDER", "active_requests_made": 0,
                            })
                if (os.getenv("HUNTER350_AMASS_ENABLED", "false").strip().lower() == "true"
                        and shutil.which("amass")):
                    deferred, reason = heavy_stage_deferred("amass")
                    if deferred:
                        unresolved_wildcards.append({
                            "scope_reference": asset.scope_reference,
                            "asset_identifier": asset.identifier,
                            "reason": "RESOURCE_GUARD_DEFERRED_AMASS:" + reason[:120],
                            "source": "AMASS", "active_requests_made": 0,
                        })
                    else:
                        try:
                            passive = run_passive_amass(asset)
                            known_hosts = _ordered_unique_hosts(
                                list(known_hosts) + list(passive.get("hosts", []))
                            )
                        except UpstreamToolError as exc:
                            unresolved_wildcards.append({
                                "scope_reference": asset.scope_reference,
                                "asset_identifier": asset.identifier,
                                "reason": "AMASS_" + str(exc)[:120],
                                "error_kind": getattr(exc, "kind", "other"),
                                "source": "AMASS", "active_requests_made": 0,
                            })
            # Keep existing wildcard hosts at their saved positions. Sorting
            # this growing set changes the meaning of asset_offset whenever a
            # new CT/subfinder name sorts before an existing host, causing the
            # persistent pagination cursor to skip or revisit targets.
            known_hosts = [
                host for host in _ordered_unique_hosts(known_hosts)
                if url_is_in_scope("https://" + host + "/", asset)
            ]
            wildcard_hosts_added[wildcard_key] = list(known_hosts)
            if discovery.get("page_complete") is not True:
                unresolved_wildcards.append({
                    "scope_reference": asset.scope_reference,
                    "asset_identifier": asset.identifier,
                    "reason": discovery.get("status", "WILDCARD_DISCOVERY_INCOMPLETE"),
                    "source": discovery.get("source", "SSLMATE_CERTSPOTTER_CT"),
                    "after": updated_cursor["after"],
                    "retry_after_seconds": discovery.get("retry_after_seconds", 0),
                    "active_requests_made": 0,
                })
            for hostname in known_hosts:
                candidate_url = "https://" + hostname + "/"
                if not url_is_in_scope(candidate_url, asset):
                    continue
                concrete_asset = replace(asset, identifier=hostname, asset_type="DOMAIN")
                wildcard_target_assets.extend(
                    (concrete_asset, target) for target in observation_targets(concrete_asset)
                )
            continue
        try:
            urls = observation_targets(asset)
        except ValueError as exc:
            skipped.append(f"{asset.identifier}: {exc}")
            scope_inventory_gaps.append({
                "scope_reference": asset.scope_reference,
                "asset_type": asset.asset_type,
                "asset_identifier": asset.identifier,
                "reason": "UNSCANNABLE_SCOPE_ASSET",
                "active_requests_made": 0,
            })
            continue
        assets.extend((asset, url) for url in urls)
    # Append passive wildcard targets after declared assets. New CT names then
    # cannot shift the offsets of later declared in-scope targets.
    assets.extend(wildcard_target_assets)
    # Stable deduplication is essential for a resumable cursor: duplicate scope
    # records must not consume page slots or starve later eligible assets.
    unique_assets, seen_assets = [], set()
    for asset, url in assets:
        key = (str(asset.scope_reference), str(url))
        if key not in seen_assets:
            seen_assets.add(key)
            unique_assets.append((asset, url))
    assets = unique_assets
    # Hash declared scope only. Passive CT cursor and host growth are a separate
    # queue frontier and must not reset the target pagination cursor.
    scope_digest = hashlib.sha256("\\n".join(
        sorted(
            f"{asset.scope_reference}|{asset.asset_type}|{asset.identifier}|"
            f"{asset.eligible_for_submission}|{asset.eligible_for_bounty}|{asset.instruction}"
            for asset in context_assets
        )
        + sorted(
            f"GAP|{row.get('asset_type', '')}|{row.get('asset_identifier', '')}|{row.get('reason', '')}"
            for row in scope_inventory_gaps
        )
    ).encode("utf-8")).hexdigest()
    total_assets = len(assets)
    try:
        requested_offset = max(0, int(asset_offset))
    except (TypeError, ValueError):
        requested_offset = 0
    # A changed scope inventory invalidates the old cursor and restarts from the
    # beginning, avoiding skipped assets after program scope edits.
    if str(asset_cursor_digest or "") != scope_digest:
        requested_offset = 0
    if total_assets:
        requested_offset %= total_assets
    else:
        requested_offset = 0
    page_size = max(1, int(max_assets))
    page = assets[requested_offset:requested_offset + page_size]
    next_offset = requested_offset + len(page)
    cycle_complete = next_offset >= total_assets
    if cycle_complete:
        next_offset = 0
    results = []
    program_assets = list({item.scope_reference: item for item in context_assets}.values())
    surface_cursors = surface_cursors if isinstance(surface_cursors, dict) else {}
    for index, (asset, url) in enumerate(page):
        if callable(rate_limit_checker) and rate_limit_checker(url, asset.scope_reference):
            results.append({
                "url": url, "status": "DEFERRED_ASSET_RATE_LIMIT",
                "rate_limited": False, "deferred_rate_limited": True, "scope_reference": asset.scope_reference,
                "program": handle, "asset_type": asset.asset_type,
                "asset_identifier": asset.identifier,
                "surface_manifest": {"inventory_truncated": True,
                                     "surface_complete": False,
                                     "rate_limited": False, "deferred_rate_limited": True, "endpoints": [],
                                     "external_references": []},
                "terminal_recon": {"status": "DEFERRED_SERVER_RATE_LIMIT", "commands": []},
                "active_requests_made": 0,
            })
            # Skip only this cooling-down asset; later independent scope assets
            # remain eligible and the next full inventory cycle revisits it.
            continue
        authorization_guard = ScopeAuthorizationGuard(
            program, asset, url, required_permission="AUTOMATED_SCANNING_ALLOWED"
        )
        if not authorization_guard():
            asset_blocked = authorization_guard.reason == "CURRENT_SCOPE_ASSET_BLOCKED"
            result = {
                "url": url,
                "status": "BLOCKED_ASSET_POLICY" if asset_blocked else "BLOCKED_AUTHORIZATION",
                "authorization_revoked": not asset_blocked,
                "asset_authorization_blocked": asset_blocked,
                "authorization_reason": authorization_guard.reason,
                "observations": [], "response_body_collected": False, "redirects_followed": False,
            }
            result.update({"program": handle, "program_url": program.get("url"),
                "scope_url": program.get("url"), "scope_reference": asset.scope_reference,
                "asset_type": asset.asset_type, "asset_identifier": asset.identifier,
                "max_severity": asset.max_severity, "scope_instruction": asset.instruction[:1000]})
            results.append(result)
            if asset_blocked:
                scope_inventory_gaps.append({
                    "scope_reference": asset.scope_reference,
                    "asset_type": asset.asset_type,
                    "asset_identifier": asset.identifier,
                    "reason": "CURRENT_SCOPE_ASSET_BLOCKED",
                    "active_requests_made": 0,
                })
                continue
            break
        result = observe_url(url, authorization_check=authorization_guard)
        if result.get("authorization_revoked"):
            asset_blocked = authorization_guard.reason == "CURRENT_SCOPE_ASSET_BLOCKED"
            result["asset_authorization_blocked"] = asset_blocked
            result["authorization_revoked"] = not asset_blocked
            result["status"] = "BLOCKED_ASSET_POLICY" if asset_blocked else "BLOCKED_AUTHORIZATION"
            result.update({"program": handle, "program_url": program.get("url"),
                "scope_url": program.get("url"), "scope_reference": asset.scope_reference,
                "asset_type": asset.asset_type, "asset_identifier": asset.identifier,
                "max_severity": asset.max_severity, "scope_instruction": asset.instruction[:1000]})
            results.append(result)
            if asset_blocked:
                scope_inventory_gaps.append({
                    "scope_reference": asset.scope_reference,
                    "asset_type": asset.asset_type,
                    "asset_identifier": asset.identifier,
                    "reason": "CURRENT_SCOPE_ASSET_BLOCKED",
                    "active_requests_made": 0,
                })
                continue
            break
        if result.get("rate_limited") is True:
            result["surface_manifest"] = {
                "inventory_truncated": True, "surface_complete": False,
                "rate_limited": True, "retry_after_seconds": result.get("retry_after_seconds", 60),
                "endpoints": [], "external_references": [],
            }
            result["terminal_recon"] = {"status": "DEFERRED_SERVER_RATE_LIMIT", "commands": []}
            result.update({"program": handle, "program_url": program.get("url"),
                "scope_url": program.get("url"), "scope_reference": asset.scope_reference,
                "asset_type": asset.asset_type, "asset_identifier": asset.identifier,
                "max_severity": asset.max_severity,
                "scope_instruction": asset.instruction[:1000]})
            results.append(result)
            break
        asset_key = hashlib.sha256(
            f"{asset.scope_reference}|{url}".encode()
        ).hexdigest()[:24]
        surface_cursor_row = surface_cursors.get(asset_key, {})
        deferred, defer_reason = heavy_stage_deferred("surface_discovery")
        if deferred:
            results.append({
                "url": url, "status": "RESOURCE_GUARD_DEFERRED",
                "resource_guard_deferred": True, "resource_guard_reason": defer_reason,
                "scope_reference": asset.scope_reference, "program": handle,
                "asset_type": asset.asset_type, "asset_identifier": asset.identifier,
                "surface_manifest": {
                    "inventory_truncated": True, "surface_complete": False,
                    "wordlist_complete": False, "rate_limited": False,
                    "resource_guard_deferred": True, "endpoints": [],
                    "external_references": [],
                },
                "upstream_inventory": {"status": "NOT_RUN_RESOURCE_GUARD", "signal_only": True},
                "terminal_recon": {"status": "NOT_RUN_RESOURCE_GUARD", "commands": []},
                "active_requests_made": 0,
            })
            break
        from .secret_impact import prove_key_impact

        secret_probe_policy = str(program.get("policy") or "")

        def scoped_secret_probe(
            secret_value, candidate_urls, _guard=authorization_guard,
            _current_asset=asset, _current_program_assets=program_assets,
            _current_policy=secret_probe_policy,
        ):
            if not _guard():
                return {"status": "AUTHORIZATION_REVOKED", "key_persisted": False}
            authorized_urls = []
            for candidate_url in candidate_urls or []:
                for candidate_asset in _current_program_assets:
                    if (candidate_asset.scope_reference == _current_asset.scope_reference
                            and candidate_asset.eligible_for_submission
                            and asset_automation_policy_status(
                                candidate_asset.instruction, _current_policy
                            ) == "AUTOMATION_ALLOWED"
                            and url_is_in_scope(str(candidate_url), candidate_asset)):
                        authorized_urls.append(str(candidate_url))
                        break
            return prove_key_impact(
                secret_value, authorized_urls, authorization_check=_guard
            )

        script_batch_limit, endpoint_batch_limit = _surface_batch_limits()
        result["surface_manifest"] = discover_surface(
            url, asset,
            max_scripts=script_batch_limit,
            max_endpoints=endpoint_batch_limit,
            delay=delay,
            surface_cursor=surface_cursor_row, program_assets=program_assets,
            authorization_check=authorization_guard,
            secret_probe=scoped_secret_probe,
        )
        result["surface_cursor_key"] = asset_key
        result["surface_cursor_start"] = (
            dict(surface_cursor_row.get("cursor") or {})
            if isinstance(surface_cursor_row, dict) else {}
        )
        result["surface_cursor_digest"] = result["surface_manifest"].get("inventory_digest", "")
        result["surface_cursor_next"] = result["surface_manifest"].get("next_surface_cursor", {})
        result["surface_complete"] = (
            result["surface_manifest"].get("surface_complete") is True
            and result["surface_manifest"].get("wordlist_complete") is True
        )
        if (result["surface_manifest"].get("authorization_revoked") is True
                or not authorization_guard()):
            asset_blocked = authorization_guard.reason == "CURRENT_SCOPE_ASSET_BLOCKED"
            result["asset_authorization_blocked"] = asset_blocked
            result["authorization_revoked"] = not asset_blocked
            result["upstream_inventory"] = {
                "status": "BLOCKED_ASSET_POLICY" if asset_blocked else "BLOCKED_AUTHORIZATION",
                "signal_only": True,
            }
        elif (os.getenv("HUNTER350_UPSTREAM_TOOLS_ENABLED", "true").strip().lower() == "true"
                and any(shutil.which(name) for name in ("katana", "httpx", "tlsx"))):
            deferred, defer_reason = heavy_stage_deferred("upstream_enrichment")
            if deferred:
                result["upstream_inventory"] = {
                    "status": "RESOURCE_GUARD_DEFERRED", "reason": defer_reason,
                    "signal_only": True,
                }
            else:
                try:
                    upstream = enrich_scoped_asset(asset, result["surface_manifest"],
                                                   delay_seconds=delay,
                                                   authorization_check=authorization_guard)
                    result["upstream_inventory"] = upstream
                    katana_rows = (upstream.get("tools", {}).get("katana", {}) or {}).get("endpoints", [])
                    existing = {str(row.get("url") or "") for row in result["surface_manifest"].get("endpoints", [])
                                if isinstance(row, dict)}
                    for discovered in katana_rows:
                        if discovered not in existing and url_is_in_scope(discovered, asset):
                            parsed_discovered = urlsplit(discovered)
                            result["surface_manifest"].setdefault("endpoints", []).append({
                                "url": discovered, "source": "katana",
                                "query_parameter_names": [pair.split("=", 1)[0][:80]
                                    for pair in parsed_discovered.query.split("&") if pair][:30],
                                "class_hints": [], "declared_methods": ["GET"],
                                "scope_reference": asset.scope_reference,
                            })
                except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
                    result["upstream_inventory"] = {
                        "status": "ERROR", "error_type": type(exc).__name__,
                        "signal_only": True,
                        **failure_diagnostic_fields(exc),
                    }
        if result["surface_manifest"].get("rate_limited") is True:
            result["terminal_recon"] = {
                "status": "DEFERRED_SERVER_RATE_LIMIT", "commands": [],
            }
        elif not authorization_guard():
            asset_blocked = authorization_guard.reason == "CURRENT_SCOPE_ASSET_BLOCKED"
            result["asset_authorization_blocked"] = asset_blocked
            result["authorization_revoked"] = not asset_blocked
            result["terminal_recon"] = {
                "status": "BLOCKED_ASSET_POLICY" if asset_blocked else "BLOCKED_AUTHORIZATION",
                "commands": [],
            }
        else:
            deferred, defer_reason = heavy_stage_deferred("terminal_recon")
            if deferred:
                result["terminal_recon"] = {
                    "status": "RESOURCE_GUARD_DEFERRED", "reason": defer_reason,
                    "commands": [],
                }
            else:
                from .terminal import run_terminal_recon
                try:
                    result["terminal_recon"] = run_terminal_recon(
                        url, asset, authorization_check=authorization_guard
                    )
                except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
                    result["terminal_recon"] = {"status": "TERMINAL_ERROR", "error_type": type(exc).__name__,
                                                "commands": [],
                                                **failure_diagnostic_fields(exc)}
        result.update({"program": handle, "program_url": program.get("url"),
            "scope_url": program.get("url"), "scope_reference": asset.scope_reference,
            "asset_type": asset.asset_type, "asset_identifier": asset.identifier, 
            "max_severity": asset.max_severity,
            "scope_instruction": asset.instruction[:1000]})
        results.append(result)
        if result.get("asset_authorization_blocked") is True:
            scope_inventory_gaps.append({
                "scope_reference": asset.scope_reference,
                "asset_type": asset.asset_type,
                "asset_identifier": asset.identifier,
                "reason": "CURRENT_SCOPE_ASSET_BLOCKED",
                "active_requests_made": 0,
            })
            continue
        if (
            result.get("authorization_revoked") is True
            or result["surface_manifest"].get("rate_limited") is True
        ):
            break
        if index + 1 < len(page):
            time.sleep(max(0.1, float(delay)))
    rate_limited = any(
        bool((item.get("surface_manifest") or {}).get("rate_limited"))
        for item in results
    )
    resource_guard_deferred = any(
        item.get("resource_guard_deferred") is True for item in results
    )
    deferred_rate_limited = any(
        item.get("deferred_rate_limited") is True for item in results
    )
    authorization_revoked = any(
        item.get("authorization_revoked") is True for item in results
    )
    asset_authorization_blocked = any(
        item.get("asset_authorization_blocked") is True for item in results
    )
    # A deferred asset remains at the front of the next page. Never advance its
    # durable cursor past work that was skipped because of memory pressure.
    last_result = results[-1] if results else {}
    last_surface = last_result.get("surface_manifest") or {}
    deferred_at_page_end = bool(results and (
        last_result.get("resource_guard_deferred") is True
        or last_result.get("authorization_revoked") is True
        or last_surface.get("rate_limited") is True
    ))
    processed_assets = len(results) - (1 if deferred_at_page_end else 0)
    next_offset = requested_offset + processed_assets
    cycle_complete = next_offset >= total_assets
    if cycle_complete:
        next_offset = 0
    retry_after_seconds = max((
        int((item.get("surface_manifest") or {}).get("retry_after_seconds", 60) or 60)
        for item in results if (item.get("surface_manifest") or {}).get("rate_limited")
    ), default=0)
    return {"program": program, "status": (
                "BLOCKED_AUTHORIZATION" if authorization_revoked else
                "RATE_LIMITED" if rate_limited else
                "DEFERRED_ASSET_RATE_LIMIT" if deferred_rate_limited else
                "BLOCKED_ASSET_POLICY" if asset_authorization_blocked else
                "RESOURCE_GUARD_DEFERRED" if resource_guard_deferred else "COMPLETED"
            ),
            "rate_limited": rate_limited,
            "deferred_rate_limited": deferred_rate_limited,
            "authorization_revoked": authorization_revoked,
            "asset_authorization_blocked": asset_authorization_blocked,
            "resource_guard_deferred": resource_guard_deferred,
            "retry_after_seconds": retry_after_seconds,
            "scanned": [
                item.get("url") for item in results
                if item.get("resource_guard_deferred") is not True
                and item.get("deferred_rate_limited") is not True
                and item.get("authorization_revoked") is not True
                and item.get("asset_authorization_blocked") is not True
                and (item.get("surface_manifest") or {}).get("rate_limited") is not True
            ],
            "skipped": skipped,
            "observations": results,
            "scope_coverage": {
                "scope_digest": scope_digest,
                "total_eligible_targets": total_assets,
                "page_size": page_size,
                "page_start": requested_offset,
                "page_end_exclusive": requested_offset + processed_assets,
                "page_complete": processed_assets == len(page),
                "deferred_rate_limited": deferred_rate_limited,
                "authorization_revoked": authorization_revoked,
                "asset_authorization_blocked": asset_authorization_blocked,
                "next_offset": next_offset,
                "cycle_complete": cycle_complete,
                "coverage_complete": (
                    cycle_complete and not rate_limited and not deferred_rate_limited
                    and not authorization_revoked and not asset_authorization_blocked
                    and not resource_guard_deferred and not unresolved_wildcards and wildcard_scope_count == 0
                    and not scope_inventory_gaps
                ),
                "unresolved_wildcard_assets": unresolved_wildcards,
                "scope_inventory_gaps": scope_inventory_gaps,
                "wildcard_scope_count": wildcard_scope_count,
                "wildcard_discovery_complete": not unresolved_wildcards,
                "wildcard_coverage_complete": wildcard_scope_count == 0,
                "wildcard_coverage_status": (
                    "NOT_APPLICABLE" if wildcard_scope_count == 0 else
                    ("DISCOVERY_PENDING" if unresolved_wildcards else
                     "PASSIVE_INDEX_CAUGHT_UP_NOT_EXHAUSTIVE")
                ),
                "wildcard_discovery_source": "SSLMATE_CERTSPOTTER_CT",
                "wildcard_hosts_known": sum(len(hosts) for hosts in wildcard_hosts_added.values()),
                "wildcard_cursor_updates": wildcard_cursor_updates,
                "wildcard_inventory_updates": wildcard_hosts_added,
                "coverage_mode": "FAIR_PERSISTENT_PAGINATION_WITH_PASSIVE_CT_DISCOVERY",
            }}


def format_scan_digest(result: dict) -> str:
    program = result.get("program") or {}
    lines = [
        "HUNTER-350 — AUTHORIZED SCOPE RECONNAISSANCE", "",
        f"Program: {program.get('name', 'Unknown')} ({program.get('url', '')})",
        f"Status: {result.get('status')}",
        f"Scoped URLs observed: {len(result.get('scanned', []))}", "",
        "IMPORTANT: These are low-confidence configuration observations, NOT confirmed vulnerabilities.",
        "No broad crawling, exploit payloads, authentication attempts, brute force, redirect following, or state-changing requests were performed.",
        "Bounded same-origin HTML/JavaScript/OpenAPI documents are parsed in memory only; response bodies are not retained or emailed.",
        "No external report was submitted.", "",
    ]
    for item in result.get("observations", []):
        lines += [f"## {item.get('url')} — HTTP {item.get('status', item.get('error', 'unknown'))}",
                  f"Observed at: {item.get('observed_at')}",
                  f"Response time: {item.get('elapsed_seconds', 'n/a')} seconds"]
        if item.get("observations"):
            lines += [f"- {obs['type']}: {obs['detail']} (confidence: {obs['confidence']})"
                      for obs in item["observations"]]
        else:
            lines.append("- No posture observations generated.")
        surface = item.get("surface_manifest") or {}
        endpoints = surface.get("endpoints", [])
        lines += [
            f"- Same-origin surface requests: {surface.get('requests', 0)}",
            f"- Candidate API/form routes discovered: {len(endpoints)}",
            "- Candidate routes were inventoried only; no discovered route was requested.",
        ]
        for endpoint in endpoints[:20]:
            hints = ", ".join(endpoint.get("class_hints", [])) or "unclassified"
            params = ", ".join(endpoint.get("query_parameter_names", [])) or "none"
            lines.append(f"  - {endpoint['url']} | source={endpoint['source']} | hints={hints} | parameter names={params}")
        lines += [f"Scope reference: {item.get('scope_reference', 'n/a')}", ""]
    if result.get("skipped"):
        lines += ["## Skipped scope entries"] + [f"- {item}" for item in result["skipped"][:30]] + [""]
    if result.get("status") == "BLOCKED_POLICY_AUTOMATION_PROHIBITED":
        lines.append("The program policy appears to prohibit automated scanning. No targets were contacted.")
    if result.get("status") == "BLOCKED_POLICY_MISSING":
        lines.append("The manually supplied program policy was unavailable. No targets were contacted.")
    lines += ["## What this means",
        "Missing headers or version banners are usually hardening observations, not automatically bounty-eligible bugs. They do not establish high severity or a vulnerability chain.",
        "A reportable chain requires separately verified weaknesses and a safe, demonstrated end-to-end impact using researcher-controlled accounts/resources.",
        "Review the current policy and scope before any deeper manual validation."]
    return "\n".join(lines)


def run_scan(max_programs: int = 1, max_assets: int = 12) -> int:
    """Choose a program without bounty ranking, correlate leads, and email the digest."""
    import random

    from .program_library import load_programs
    programs = load_programs()
    eligible = [program for program in programs if program.get("research_eligible") is True]
    if not eligible:
        raise RuntimeError("No enabled manual program folders with valid policy and scope are configured.")
    selected = random.SystemRandom().choice(eligible)
    result = scan_program(selected, max_assets=max_assets)
    digest = format_scan_digest(result)
    try:
        correlation = record_observations(result)
        digest += "\n\n" + format_correlation_summary(correlation)
    except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
        digest += ("\n\nCROSS-RUN CORRELATION UNAVAILABLE: "
                   f"{type(exc).__name__}. Existing state was not intentionally reset.")
    send_scan_digest(digest)
    print(f"Recon complete for {selected['handle']}: {len(result.get('scanned', []))} URLs; posture-only digest intentionally suppressed; no vulnerability report emailed.")
    return 0


__all__ = [
    "asset_automation_policy_status",
    "automation_policy_status",
    "observe_url",
    "probe_cors",
    "scan_program",
]
