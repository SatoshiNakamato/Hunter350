"""Headless browser reconnaissance with per-request scope enforcement."""
from __future__ import annotations

import hashlib
import ipaddress
import re
import secrets
import socket
import time
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from .hackerone import fetch_structured_scopes
from .policy import automation_policy_status, asset_automation_policy_status
from .scope import scope_asset_from_api, url_is_in_scope
from .surface import _hints

MAX_PAGES = 2
MAX_ENDPOINTS = 60
NAVIGATION_TIMEOUT_MS = 15000
_HOST_CACHE: dict[str, bool] = {}


def _public_host(host: str) -> bool:
    host = (host or "").lower().rstrip(".")
    if not host:
        return False
    if host in _HOST_CACHE:
        return _HOST_CACHE[host]
    try:
        rows = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        addresses = {row[4][0].split("%", 1)[0] for row in rows}
        result = bool(addresses) and all(ipaddress.ip_address(value).is_global for value in addresses)
    except (OSError, ValueError):
        result = False
    _HOST_CACHE[host] = result
    return result


def _clean_url(raw: str, base: str, assets: list) -> str | None:
    candidate = urljoin(base, raw)
    parsed = urlsplit(candidate)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.port not in (None, 443)):
        return None
    clean = urlunsplit(("https", parsed.netloc, parsed.path or "/", "", ""))
    if not any(url_is_in_scope(clean, asset) for asset in assets):
        return None
    return clean if _public_host(parsed.hostname) else None


def _parameter_names(url: str) -> list[str]:
    return sorted({key[:80] for key, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)})[:20]


def _candidate(url: str, source: str, method: str, assets: list) -> dict | None:
    safe = _clean_url(url, url, assets)
    if not safe:
        return None
    path = urlsplit(safe).path
    if not (re.search(r"/(?:api|rest|graphql|gql|auth|oauth|users?|accounts?|admin|"
                      r"upload|download|files?|orders?|payments?|checkout|search|v\d+)(?:/|$)", path, re.I)
            or _parameter_names(url) or source in {"browser_form", "browser_xhr", "browser_fetch"}):
        return None
    return {
        "url": safe, "source": source, "query_parameter_names": _parameter_names(url),
        "class_hints": _hints(urlsplit(safe).path), "declared_methods": [method.upper()],
        "browser_discovered": True,
    }


def _merge_endpoints(observation: dict, endpoints: list[dict]) -> int:
    manifest = observation.setdefault("surface_manifest", {})
    existing = manifest.setdefault("endpoints", [])
    known = {row.get("url") for row in existing if isinstance(row, dict)}
    added = 0
    for row in endpoints:
        if row and row["url"] not in known and len(existing) < MAX_ENDPOINTS:
            existing.append(row)
            known.add(row["url"])
            added += 1
    manifest["browser_endpoint_count"] = added
    return added


def run_browser_recon(program: dict, scan_result: dict, max_pages: int = MAX_PAGES) -> dict:
    """Render a few already-discovered scoped pages; never submit forms or send writes."""
    policy = automation_policy_status(str(program.get("policy") or ""))
    if policy not in {"AUTOMATION_ALLOWED", "AUTOMATED_SCANNING_ALLOWED"}:
        return {"status": "BLOCKED_POLICY", "pages_rendered": 0, "endpoints_discovered": 0}

    observations = scan_result.get("observations", [])
    try:
        raw_assets = fetch_structured_scopes(str(program.get("handle") or ""))
        assets = [scope_asset_from_api(raw, str(program.get("handle") or "")) for raw in raw_assets]
        assets = [asset for asset in assets if asset and asset.eligible_for_bounty
                  and asset.eligible_for_submission
                  and asset_automation_policy_status(asset.instruction, str(program.get("policy") or ""))
                  in {"AUTOMATION_ALLOWED", "AUTOMATED_SCANNING_ALLOWED"}]
    except Exception:
        return {"status": "SCOPE_REFRESH_FAILED", "pages_rendered": 0, "endpoints_discovered": 0}

    pages = []
    for observation in observations:
        if len(pages) >= max(1, min(int(max_pages), MAX_PAGES)):
            break
        seed = str(observation.get("url") or "")
        asset = next((item for item in assets if item.scope_reference == observation.get("scope_reference")
                      and url_is_in_scope(seed, item)), None)
        if asset:
            pages.append((observation, seed, asset))
    if not pages:
        return {"status": "NO_ELIGIBLE_PAGES", "pages_rendered": 0, "endpoints_discovered": 0}

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return {"status": "BROWSER_UNAVAILABLE", "pages_rendered": 0, "endpoints_discovered": 0}

    rendered = 0
    discovered = 0
    blocked_requests = 0
    allowed_requests = 0
    page_results = []
    _HOST_CACHE.clear()
    pinned_hosts = {}
    for observation, seed, _asset in pages:
        host = urlsplit(seed).hostname or ""
        if host not in pinned_hosts:
            try:
                rows = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
                ips = sorted({row[4][0].split("%", 1)[0] for row in rows})
                if ips and all(ipaddress.ip_address(value).is_global for value in ips):
                    pinned_hosts[host] = ips[0]
            except (OSError, ValueError):
                continue
    pages = [(obs, seed, asset) for obs, seed, asset in pages
             if (urlsplit(seed).hostname or "") in pinned_hosts]
    if not pages:
        return {"status": "BLOCKED_NON_PUBLIC_OR_UNRESOLVED_DNS",
                "pages_rendered": 0, "endpoints_discovered": 0}
    resolver_rules = ",".join("MAP " + host + " " + (f"[{ip}]" if ":" in ip else ip)
                              for host, ip in sorted(pinned_hosts.items()))
    resolver_rules += ",EXCLUDE localhost"
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True, args=[
                "--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu",
                "--no-zygote", "--disable-background-networking",
                "--disable-extensions", "--disable-sync", "--disable-default-apps",
                "--no-first-run", "--no-default-browser-check",
                f"--host-resolver-rules={resolver_rules}",
            ])
            context = browser.new_context(
                accept_downloads=False, service_workers="block",
                ignore_https_errors=False, java_script_enabled=True,
            )
            context.add_init_script("""
                (() => {
                  const deny = () => { throw new Error('Hunter350 browser network API disabled'); };
                  window.open = () => null;
                  window.WebSocket = class { constructor() { deny(); } };
                  window.EventSource = class { constructor() { deny(); } };
                  if (navigator.sendBeacon) navigator.sendBeacon = () => false;
                })();
            """)
            for observation, seed, asset in pages:
                page = context.new_page()
                page.set_default_timeout(NAVIGATION_TIMEOUT_MS)
                requests = []
                endpoints = []
                console_errors = []

                def route_request(route):
                    nonlocal blocked_requests, allowed_requests
                    request = route.request
                    method = request.method.upper()
                    parsed = urlsplit(request.url)
                    safe = (method in {"GET", "HEAD", "OPTIONS"} and parsed.scheme == "https"
                            and parsed.hostname and parsed.port in (None, 443)
                            and not parsed.username and not parsed.password
                            and parsed.hostname.lower().rstrip(".") in pinned_hosts
                            and any(url_is_in_scope(request.url.split("#", 1)[0], allowed)
                                    for allowed in assets))
                    if not safe:
                        blocked_requests += 1
                        route.abort()
                        return
                    allowed_requests += 1
                    if request.resource_type in {"xhr", "fetch"}:
                        item = _candidate(request.url, "browser_" + request.resource_type, method, assets)
                        if item:
                            requests.append(item)
                    route.continue_()

                page.route("**/*", route_request)
                page.on("console", lambda msg: console_errors.append(
                    hashlib.sha256(msg.text.encode("utf-8", "replace")).hexdigest()
                ) if msg.type == "error" and len(console_errors) < 20 else None)
                page.on("pageerror", lambda exc: console_errors.append(
                    hashlib.sha256(str(exc).encode("utf-8", "replace")).hexdigest()
                ) if len(console_errors) < 20 else None)
                try:
                    response = page.goto(seed, wait_until="domcontentloaded",
                                         timeout=NAVIGATION_TIMEOUT_MS)
                    status_code = response.status if response else None
                    dom = page.evaluate("""() => ({
                      links: Array.from(document.querySelectorAll('a[href]')).slice(0, 150).map(x => x.href),
                      forms: Array.from(document.forms).slice(0, 50).map(f => ({
                        action: f.action, method: (f.method || 'GET').toUpperCase(),
                        fields: Array.from(f.querySelectorAll('input[name],textarea[name],select[name]'))
                          .slice(0, 30).map(x => ({name:x.name, type:(x.type || x.tagName).toLowerCase()}))
                      })),
                      scripts: Array.from(document.scripts).filter(x => x.src).slice(0, 50).map(x => x.src),
                      title_length: (document.title || '').length
                    })""")
                    for link in dom.get("links", []):
                        item = _candidate(link, "browser_link", "GET", assets)
                        if item:
                            endpoints.append(item)
                    for form in dom.get("forms", []):
                        item = _candidate(form.get("action", ""), "browser_form",
                                          form.get("method", "GET"), assets)
                        if item:
                            item["form_fields"] = [
                                {"name": str(field.get("name", ""))[:80],
                                 "type": str(field.get("type", ""))[:30]}
                                for field in form.get("fields", [])[:30]
                            ]
                            item["form_field_names"] = [x["name"] for x in item["form_fields"] if x["name"]]
                            item["form_field_types"] = [x["type"] for x in item["form_fields"] if x["type"]]
                            item["file_upload"] = any(x["type"] == "file" for x in item["form_fields"])
                            endpoints.append(item)
                    endpoints.extend(requests)
                    count = _merge_endpoints(observation, endpoints)
                    discovered += count
                    rendered += 1
                    page_results.append({
                        "url": seed, "status": status_code, "endpoints_added": count,
                        "network_requests_allowed": allowed_requests,
                        "xhr_fetch_requests": len(requests),
                        "console_error_count": len(console_errors),
                        "console_error_hashes": console_errors[:20],
                        "response_body_persisted": False,
                        "form_submissions": 0,
                        "write_requests_allowed": 0,
                    })
                except Exception as exc:
                    page_results.append({"url": seed, "status": "BROWSER_NAVIGATION_FAILED",
                                         "error_type": type(exc).__name__})
                finally:
                    page.close()
                if page_results:
                    observation["browser_manifest"] = page_results[-1]
            context.close()
            browser.close()
    except Exception as exc:
        return {"status": "BROWSER_LAUNCH_OR_RUNTIME_FAILED", "error_type": type(exc).__name__,
                "pages_rendered": rendered, "endpoints_discovered": discovered,
                "blocked_requests": blocked_requests, "allowed_requests": allowed_requests,
                "pages": page_results}
    return {
        "status": "COMPLETED" if rendered else "NO_PAGES_RENDERED",
        "pages_rendered": rendered, "endpoints_discovered": discovered,
        "blocked_requests": blocked_requests, "allowed_requests": allowed_requests,
        "pages": page_results, "forms_submitted": 0, "write_requests_allowed": 0,
    }


def run_isolated_reflected_xss_canary(program: dict, endpoint: dict, parameter: str) -> dict:
    """Execute a DOM-only canary in a fresh, credential-free browser context.

    This is a narrowly bounded proof check: one observed parameter, GET navigation
    only, no cookies/storage, no external subresources, no form submission, and
    no network API access from page JavaScript. It records only whether the unique
    DOM marker executed; response bodies and query values are never persisted.
    """
    handle = str(program.get("handle") or "")
    policy = automation_policy_status(str(program.get("policy") or ""))
    if policy != "AUTOMATION_ALLOWED":
        return {"status": "BLOCKED_POLICY", "proof_status": "NOT_PROVEN"}
    base_url = str(endpoint.get("url") or "")
    parsed = urlsplit(base_url)
    parameter = str(parameter or "").strip()
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.port not in (None, 443) or not parameter
            or parameter not in endpoint.get("query_parameter_names", [])):
        return {"status": "BLOCKED_INVALID_INVENTORY_BINDING", "proof_status": "NOT_PROVEN"}
    try:
        raw_assets = fetch_structured_scopes(handle)
        assets = [scope_asset_from_api(raw, handle) for raw in raw_assets]
        assets = [asset for asset in assets if asset and asset.eligible_for_bounty
                  and asset.eligible_for_submission
                  and asset_automation_policy_status(asset.instruction, str(program.get("policy") or ""))
                  == "AUTOMATION_ALLOWED"]
    except Exception:
        return {"status": "BLOCKED_SCOPE_REFRESH_FAILED", "proof_status": "NOT_PROVEN"}
    asset = next((item for item in assets
                  if item.scope_reference == endpoint.get("scope_reference")
                  and url_is_in_scope(base_url, item)), None)
    if not asset:
        return {"status": "BLOCKED_SCOPE_RECHECK", "proof_status": "NOT_PROVEN"}
    if not _public_host(parsed.hostname):
        return {"status": "BLOCKED_NON_PUBLIC_HOST", "proof_status": "NOT_PROVEN"}
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return {"status": "BROWSER_UNAVAILABLE", "proof_status": "NOT_PROVEN"}

    token = "h350dom" + secrets.token_hex(12)
    # The payload only writes a random attribute on the current document element.
    payload = (
        '"><img src=x onerror="document.documentElement.setAttribute(\'data-h350-proof\',\''
        + token + '\')">'
    )
    test_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path,
                           urlencode({parameter: payload}), ""))
    if not url_is_in_scope(test_url.split("?", 1)[0], asset):
        return {"status": "BLOCKED_SCOPE_RECHECK", "proof_status": "NOT_PROVEN"}
    allowed_origin = (parsed.scheme, parsed.hostname.lower().rstrip("."), parsed.port or 443)
    request_counts = {"allowed_document": 0, "blocked": 0}
    execution = False
    status_code = None
    _HOST_CACHE.clear()
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True, args=[
                "--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu",
                "--no-zygote", "--disable-background-networking", "--disable-extensions",
                "--disable-sync", "--disable-default-apps",
            ])
            context = browser.new_context(
                accept_downloads=False, service_workers="block",
                ignore_https_errors=False, java_script_enabled=True,
            )
            context.add_init_script("""
                (() => {
                  try {
                    Object.defineProperty(Document.prototype, 'cookie', {
                      configurable: false, get: () => '', set: () => {}
                    });
                  } catch (_) {}
                  for (const name of ['localStorage', 'sessionStorage']) {
                    try { Object.defineProperty(window, name, {
                      configurable: false, get: () => { throw new Error('storage disabled'); }
                    }); } catch (_) {}
                  }
                  window.fetch = () => Promise.reject(new Error('network disabled'));
                  window.XMLHttpRequest = class { open() { throw new Error('network disabled'); } send() { throw new Error('network disabled'); } };
                  window.WebSocket = class { constructor() { throw new Error('network disabled'); } };
                  window.EventSource = class { constructor() { throw new Error('network disabled'); } };
                  window.open = () => null;
                  window.alert = () => {};
                  window.confirm = () => false;
                  window.prompt = () => null;
                  document.addEventListener('submit', event => event.preventDefault(), true);
                })();
            """)
            page = context.new_page()
            page.set_default_timeout(10000)

            def route_request(route):
                request = route.request
                req_url = urlsplit(request.url)
                origin = (req_url.scheme, (req_url.hostname or "").lower().rstrip("."),
                          req_url.port or (443 if req_url.scheme == "https" else 80))
                # Only the single top-level GET document is permitted. All
                # scripts, images, fonts, XHR/fetch, frames and other requests
                # are aborted; an aborted image still fires its inert onerror.
                safe = (request.is_navigation_request() and request.method.upper() == "GET"
                        and origin == allowed_origin and req_url.username is None
                        and req_url.password is None and url_is_in_scope(request.url.split("#", 1)[0], asset))
                if safe and request_counts["allowed_document"] == 0:
                    request_counts["allowed_document"] += 1
                    route.continue_()
                else:
                    request_counts["blocked"] += 1
                    route.abort()

            page.route("**/*", route_request)
            response = page.goto(test_url, wait_until="domcontentloaded", timeout=15000)
            status_code = response.status if response else None
            try:
                page.wait_for_function(
                    "(token) => document.documentElement.getAttribute('data-h350-proof') === token",
                    arg=token, timeout=2500,
                )
            except Exception:
                pass
            execution = page.evaluate(
                "(token) => document.documentElement.getAttribute('data-h350-proof') === token",
                token,
            )
            page.close()
            context.close()
            browser.close()
    except Exception as exc:
        return {"status": "BROWSER_PROOF_FAILED_" + type(exc).__name__,
                "proof_status": "NOT_PROVEN", "scope_rechecked": True,
                "external_requests_allowed": 0, "state_changing_requests": 0}

    return {
        "status": "DOM_CANARY_EXECUTED" if execution else "DOM_CANARY_NOT_EXECUTED",
        "proof_status": "EXECUTION_OBSERVED" if execution else "NOT_PROVEN",
        "browser_execution_in_isolated_context": bool(execution),
        "unique_dom_canary_executed": bool(execution),
        "expected_origin_verified": bool(execution),
        "expected_origin": parsed.scheme + "://" + parsed.netloc,
        "parameter_name": parameter[:80],
        "canary_token": token if execution else "",
        "http_status": status_code,
        "scope_rechecked": True,
        "cookies_available_to_page": False,
        "storage_available_to_page": False,
        "external_requests_allowed": 0,
        "state_changing_requests": 0,
        "blocked_subresource_requests": request_counts["blocked"],
        "response_body_persisted": False,
        "query_value_persisted": False,
    }
