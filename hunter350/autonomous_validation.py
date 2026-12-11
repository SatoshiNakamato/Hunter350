"""Plan-free, policy-gated autonomous validation adapters.

The worker derives candidates from the discovered surface and current structured
scope. Live probes are bounded, non-destructive, and class-specific. Observations
are never promoted to findings without reproducible impact evidence.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .engine import probe_cors
from .hackerone import fetch_structured_scopes
from .policy import automation_policy_status, asset_automation_policy_status
from .scope import scope_asset_from_api, url_is_in_scope
from .class_validators import coverage_catalog

MAX_ENDPOINTS = 100
MAX_REQUESTS = 120
MAX_BODY = 65536
MIN_DELAY = 2.0
REDIRECT_PARAMS = {"next", "url", "uri", "redirect", "redirect_uri", "return", "returnto", "continue", "dest", "destination", "callback", "target"}
SSRF_PARAMS = {"url", "uri", "feed", "image", "proxy", "fetch", "callback", "webhook", "dest", "target", "path"}


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _current_assets(program: dict) -> list:
    handle = str(program.get("handle") or "")
    assets = []
    for raw in fetch_structured_scopes(handle):
        asset = scope_asset_from_api(raw, handle)
        if not asset or not asset.eligible_for_submission or not asset.eligible_for_bounty:
            continue
        instruction = str(asset.instruction or "").strip()
        status = asset_automation_policy_status(instruction, str(program.get("policy") or ""))
        # The program must explicitly allow automated testing. Asset instructions
        # may narrow that permission, never broaden it.
        if status in {"AUTOMATION_PROHIBITED", "PRIOR_APPROVAL_REQUIRED",
                      "AUTOMATED_SCANNING_ALLOWED", "POLICY_PERMISSION_UNCLEAR"}:
            if instruction:
                continue
        assets.append(asset)
    return assets


def _request(url: str, *, method: str = "GET", body: bytes | None = None,
             headers: dict | None = None, timeout: int = 8) -> dict:
    request_headers = {
        "User-Agent": "Hunter-350/3.0 (bounded authorized security validation)",
        "Accept": "text/html,application/json,text/plain;q=0.9,*/*;q=0.1",
        "Cache-Control": "no-store",
    }
    request_headers.update(headers or {})
    req = Request(url, data=body, method=method, headers=request_headers)
    try:
        with build_opener(_NoRedirect).open(req, timeout=timeout) as response:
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
                              "Strict-Transport-Security", "Access-Control-Allow-Origin",
                              "Access-Control-Allow-Credentials", "Access-Control-Allow-Methods")
                    if response_headers.get(k)},
        "body": payload.decode("utf-8", errors="replace"),
        "body_bytes": len(payload),
        "body_truncated": truncated,
        "redirects_followed": False,
    }


def _safe_endpoints(scan_result: dict, assets: list, limit: int) -> list:
    rows, seen = [], set()
    for observation in scan_result.get("observations", []):
        scope_ref = str(observation.get("scope_reference") or "")
        for endpoint in (observation.get("surface_manifest") or {}).get("endpoints", []):
            url = str(endpoint.get("url") or "")
            parsed = urlsplit(url)
            if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
                    or parsed.query or parsed.fragment or url in seen):
                continue
            # OpenAPI can identify write-only routes. Never send generic GET
            # canaries to endpoints whose declared methods exclude read methods.
            methods = endpoint.get("declared_methods")
            if isinstance(methods, list) and methods:
                normalized_methods = {str(method).upper() for method in methods}
                graphql_read_only = "graphql" in parsed.path.lower() or parsed.path.lower().endswith("/gql")
                if not normalized_methods.intersection({"GET", "HEAD"}) and not graphql_read_only:
                    continue
            asset = next((a for a in assets if a.scope_reference == scope_ref
                          and url_is_in_scope(url, a)), None)
            if not asset:
                continue
            params = endpoint.get("query_parameter_names", [])
            params = [str(p).strip()[:80] for p in params if str(p).strip()] if isinstance(params, list) else []
            rows.append({"url": url, "scope_reference": scope_ref, "asset": asset,
                         "query_parameter_names": sorted(set(params))[:20],
                         "class_hints": endpoint.get("class_hints", [])})
            seen.add(url)
            if len(rows) >= limit:
                return rows
    return rows


def _matches_inventory_endpoint(resolved_url: str, inventory_url: str) -> bool:
    """Match a concrete synthetic-resource URL to an observed OpenAPI path template."""
    resolved = urlsplit(resolved_url)
    inventory = urlsplit(inventory_url)
    if (resolved.scheme != "https" or inventory.scheme != "https"
            or resolved.hostname != inventory.hostname
            or resolved.port not in (None, 443) or inventory.port not in (None, 443)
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
    resource_id = os.getenv("H350_SYNTHETIC_RESOURCE_ID", "").strip()
    marker = os.getenv("H350_SYNTHETIC_MARKER", "").strip()
    template = os.getenv("H350_AUTH_TARGET_TEMPLATE", "").strip()
    if not all((resource_id, marker, template)):
        return None
    from urllib.parse import quote
    from urllib.parse import urlsplit
    from .validation import run_validation_plan_data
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
            "account_a_token_env": "H350_ACCOUNT_A_TOKEN",
            "account_b_token_env": "H350_ACCOUNT_B_TOKEN",
            "accounts_are_distinct_researcher_owned": True,
        }
        try:
            run_validation_plan_data(plan)
            return {"status": "CROSS_ACCOUNT_FIXTURE_PROCESSED", "proof_status": "EVIDENCE_PIPELINE_DECIDES"}
        except Exception as exc:
            return {"status": "AUTH_VALIDATOR_ERROR_" + type(exc).__name__, "proof_status": "NOT_PROVEN"}

    owner_token = os.getenv("H350_OWNER_TOKEN", "").strip()
    if owner_token and "{{resource_id}}" in template:
        resolved = template.replace("{{resource_id}}", quote(resource_id, safe=""))
        if urlsplit(resolved)._replace(query="", fragment="").geturl() != endpoint["url"]:
            return {"status": "FIXTURE_ENDPOINT_NOT_IN_DISCOVERED_INVENTORY", "proof_status": "NOT_PROVEN"}
        plan = {
            "program_handle": program["handle"], "scope_reference": endpoint["scope_reference"],
            "target_url": template, "resource_id": resource_id,
            "expected_synthetic_marker": marker, "owner_token_env": "H350_OWNER_TOKEN",
            "researcher_owns_resource": True, "resource_requires_auth": True,
        }
        try:
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".json") as handle:
                json.dump(plan, handle)
                handle.flush()
                from .validation import run_auth_plan
                run_auth_plan(handle.name)
            return {"status": "ANONYMOUS_ACCESS_FIXTURE_PROCESSED", "proof_status": "EVIDENCE_PIPELINE_DECIDES"}
        except Exception as exc:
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
            run_ssrf_plan(handle.name)
        return {"status": "SSRF_FIXTURE_PROCESSED", "proof_status": "EVIDENCE_PIPELINE_DECIDES"}
    except Exception as exc:
        return {"status": "SSRF_VALIDATOR_ERROR_" + type(exc).__name__, "proof_status": "NOT_PROVEN"}


def run_autonomous_live_checks(program: dict, scan_result: dict, *, max_checks: int = MAX_ENDPOINTS,
                               delay: float = MIN_DELAY) -> dict:
    """Autonomously generate and execute safe validators from discovered inventory."""
    if automation_policy_status(str(program.get("policy") or "")) != "AUTOMATION_ALLOWED":
        return {"status": "BLOCKED_POLICY", "checks_run": 0, "results": [], "reportable_findings": 0}

    limit = max(1, min(int(max_checks), MAX_ENDPOINTS))
    has_inventory = any(
        isinstance((observation.get("surface_manifest") or {}).get("endpoints"), list)
        and (observation.get("surface_manifest") or {}).get("endpoints")
        for observation in scan_result.get("observations", [])
    )
    if not has_inventory:
        return {"status": "NO_ELIGIBLE_ENDPOINTS", "checks_run": 0, "results": [], "reportable_findings": 0}
    assets = _current_assets(program)
    endpoints = _safe_endpoints(scan_result, assets, limit)
    if not endpoints:
        return {"status": "NO_ELIGIBLE_ENDPOINTS", "checks_run": 0, "results": [], "reportable_findings": 0}

    results, requests = [], 0
    # Scale the total request budget to the selected endpoint count. This keeps
    # one-endpoint chain revalidation from inheriting the full-cycle request cap.
    request_limit = max(4, min(MAX_REQUESTS, limit * 8))
    redirector_candidates = []
    ssrf_candidates = []
    auth_fixture_attempted = False
    ssrf_fixture_attempted = False
    pause = max(MIN_DELAY, min(float(delay), 10.0))

    def permitted(endpoint: dict) -> bool:
        current = _current_assets(program)
        return any(a.scope_reference == endpoint["scope_reference"]
                   and url_is_in_scope(endpoint["url"], a) for a in current)

    for endpoint in endpoints:
        if requests >= request_limit:
            break
        url = endpoint["url"]
        if not permitted(endpoint):
            results.append({"url": url, "status": "BLOCKED_SCOPE_RECHECK"})
            continue

        # OpenAPI path templates are inventory, not literal request paths. They
        # can be exercised only through a configured researcher-owned synthetic
        # resource fixture that substitutes a real test identifier.
        if re.search(r"\{[^{}]+\}", urlsplit(url).path):
            auth_result = None
            if (not auth_fixture_attempted and requests + 4 <= request_limit
                    and any(h in {"authorization", "authentication", "api_exposure"}
                            for h in endpoint["class_hints"]) and permitted(endpoint)):
                auth_result = _run_owned_auth_fixture(program, endpoint)
                if auth_result:
                    results.append({"url": url, "check": "OWNED_SYNTHETIC_AUTHORIZATION", **auth_result})
                    if auth_result["status"] not in {"FIXTURE_ENDPOINT_NOT_IN_DISCOVERED_INVENTORY",
                                                     "BLOCKED_FIXTURE_TEMPLATE"}:
                        auth_fixture_attempted = True
                        requests += 4
            results.append({
                "url": url, "check": "OPENAPI_PATH_TEMPLATE",
                "status": auth_result["status"] if auth_result else "SKIPPED_NO_OWNED_FIXTURE",
                "proof_status": "NOT_PROVEN",
                "note": "Literal path placeholders are never requested as concrete target URLs.",
            })
            continue

        # 0. Passive HTTP security posture: one HEAD request only. This helps
        # identify cache, framing, and file-response review candidates without
        # downloading a response body or changing application state.
        if requests < request_limit and permitted(endpoint):
            head = _request(url, method="HEAD", timeout=6)
            requests += 1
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
                "signals": passive_signals,
                "response_body_collected": False,
                "proof_status": "NOT_PROVEN",
            })
            time.sleep(pause)

        # 1. CORS preflight: safe OPTIONS, no credentials or request body.
        # Re-fetch current scope immediately before this separate network action.
        if requests < request_limit and permitted(endpoint):
            cors = probe_cors(url, timeout=8)
            requests += 1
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
            marker = "h350" + secrets.token_hex(10)
            parsed = urlsplit(url)
            query = urlencode({param: marker})
            test_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, query, ""))
            observed = _request(test_url)
            requests += 1
            body = observed.pop("body", "")
            reflected = marker in body
            results.append({
                "url": url, "scope_reference": endpoint["scope_reference"],
                "check": "REFLECTED_INPUT_CANARY", "parameter": param,
                "http_status": observed.get("status"), "marker_reflected": reflected,
                "body_sha256": __import__("hashlib").sha256(body.encode()).hexdigest(),
                "status": "REFLECTION_ONLY" if reflected else "NOT_OBSERVED",
                "proof_status": "NOT_PROVEN",
                "note": "Reflection alone is not XSS proof.",
            })
            # Only a reflected marker earns the isolated browser execution check.
            # Each attempt uses a fresh context, a new DOM-only token, and a new
            # structured-scope refresh. Two independent executions are required
            # before a reproducibility claim or report package can be created.
            if reflected and requests + 2 <= request_limit and permitted(endpoint):
                from .browser import run_isolated_reflected_xss_canary
                proof_runs = []
                for _attempt in range(2):
                    if not permitted(endpoint):
                        break
                    proof = run_isolated_reflected_xss_canary(program, endpoint, param)
                    proof_runs.append(proof)
                    requests += 1
                    if proof.get("proof_status") != "EXECUTION_OBSERVED":
                        break
                executed = len(proof_runs) == 2 and all(
                    item.get("proof_status") == "EXECUTION_OBSERVED" for item in proof_runs
                )
                proof_row = {
                    "url": url, "scope_reference": endpoint["scope_reference"],
                    "check": "ISOLATED_BROWSER_XSS_EXECUTION",
                    "parameter": param,
                    "status": "REPRODUCED_DOM_EXECUTION" if executed else "NOT_REPRODUCED",
                    "proof_status": "EXECUTION_OBSERVED" if executed else "NOT_PROVEN",
                    "execution_count": sum(item.get("proof_status") == "EXECUTION_OBSERVED" for item in proof_runs),
                    "proof_runs": proof_runs,
                    "cookies_available_to_page": False,
                    "storage_available_to_page": False,
                    "external_requests_allowed": 0,
                    "state_changing_requests": 0,
                    "response_body_persisted": False,
                }
                if executed:
                    tokens = [str(item.get("canary_token") or "") for item in proof_runs]
                    proof_row["evidence_package"] = {
                        "title": "Reflected cross-site scripting (isolated DOM execution)",
                        "program": str(program.get("handle") or ""),
                        "target": url,
                        "parameter_name": param,
                        "validator": "xss",
                        "impact_type": "reflected_xss",
                        "root_cause": "Untrusted query parameter is reflected into an executable HTML context without context-appropriate output encoding.",
                        "root_cause_explanation": "The supplied parameter value was interpreted as markup and its inert event handler executed in the target origin. This is distinct from plain text reflection.",
                        "preconditions": "One observed HTTPS query parameter; current structured scope and program policy allow automated testing; fresh browser contexts with no credentials.",
                        "security_boundary": "Same-origin script execution in the target application's browser origin.",
                        "expected_result": "The supplied value is HTML-encoded or rendered as text; no event handler executes and no DOM proof attribute appears.",
                        "actual_result": "A unique DOM-only marker was written by the injected event handler in two independent fresh browser contexts on the expected origin.",
                        "poc_payload": '"><img src=x onerror="document.documentElement.setAttribute(\'data-h350-proof\',\'<UNIQUE_TOKEN>\')">',
                        "remediation": "Apply context-aware output encoding at the final HTML sink; avoid constructing HTML from untrusted input; use safe DOM APIs such as textContent; deploy a restrictive Content Security Policy as defense in depth.",
                        "regression_tests": [
                            "Verify the parameter is rendered as text in HTML text, attribute, URL and script contexts.",
                            "Verify event-handler attributes and executable markup are not created from untrusted input.",
                            "Run browser regression checks with a unique inert DOM marker and confirm it never executes.",
                        ],
                        "evidence": {
                            "scope_confirmed": True, "policy_allows_test": True,
                            "reproducible": True, "actual_security_failure": True,
                            "demonstrated_impact": True, "researcher_controlled_data": True,
                            "alternative_explanations_checked": True,
                            "evidence_artifact": "Two independent fresh-browser executions on the same in-scope origin; unique DOM-only markers: " + ", ".join(tokens),
                            "impact_statement": "Attacker-controlled input executes JavaScript in the target origin. The PoC only writes a unique attribute on document.documentElement; it does not read cookies, storage, page data, or send network requests.",
                            "reproduction_steps": "1. Reconfirm the current program policy and exact in-scope asset. 2. Open the observed HTTPS endpoint with the recorded query parameter set to an inert HTML event-handler canary. 3. In a fresh browser context, observe the unique data-h350-proof attribute appear on document.documentElement. 4. Repeat with a new unique token in a second fresh context. 5. Confirm both tokens execute on the expected origin. No credentials, cookies, storage, external subresources, form submissions or state changes are used.",
                        },
                        "class_proof": {
                            "browser_execution_verified": True,
                            "researcher_canary": True,
                            "expected_origin_verified": True,
                        },
                    }
                results.append(proof_row)
            time.sleep(pause)

        # 2b. SQL syntax-error canary: one inert quote perturbation per
        # discovered query parameter. No boolean extraction, time delay, stacked
        # query, write, or data retrieval is attempted. Server errors are signals,
        # never proof.
        if endpoint["query_parameter_names"] and requests < request_limit:
            param = endpoint["query_parameter_names"][0]
            if permitted(endpoint):
                parsed = urlsplit(url)
                marker = "h350" + secrets.token_hex(8)
                test_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path,
                                       urlencode({param: marker + "'"}), ""))
                observed = _request(test_url)
                requests += 1
                body = observed.pop("body", "")
                lowered = body.lower()
                signatures = ("sql syntax", "syntax error", "mysql_", "postgresql", "sqlite error",
                              "odbc sql", "ora-")
                signal = any(item in lowered for item in signatures)
                results.append({
                    "url": url, "scope_reference": endpoint["scope_reference"],
                    "check": "SQL_SYNTAX_ERROR_CANARY", "parameter": param,
                    "http_status": observed.get("status"), "database_error_signal": signal,
                    "status": "ERROR_SIGNAL_ONLY" if signal else "NOT_OBSERVED",
                    "proof_status": "NOT_PROVEN", "data_extracted": False,
                    "note": "Single quote canary only; no boolean/time-based extraction or mutation.",
                })
                time.sleep(pause)

        # 2c. Server-side template arithmetic canary. One inert expression is
        # sent only to an observed parameter; no file, object, environment,
        # or command access is attempted.
        if endpoint["query_parameter_names"] and requests < request_limit:
            param = endpoint["query_parameter_names"][0]
            if permitted(endpoint):
                expression, expected = "{{713*719}}", "512647"
                parsed = urlsplit(url)
                test_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path,
                                       urlencode({param: expression}), ""))
                observed = _request(test_url)
                requests += 1
                body = observed.pop("body", "")
                evaluated = expected in body and expression not in body
                results.append({
                    "url": url, "scope_reference": endpoint["scope_reference"],
                    "check": "TEMPLATE_EXPRESSION_CANARY", "parameter": param,
                    "http_status": observed.get("status"),
                    "arithmetic_result_observed": evaluated,
                    "status": "EVALUATION_SIGNAL_ONLY" if evaluated else "NOT_OBSERVED",
                    "proof_status": "NOT_PROVEN",
                    "note": "Inert arithmetic only; no server objects, files, environment, or commands accessed.",
                })
                time.sleep(pause)

        # 3. Redirect parameter check: only discovered parameter names and one
        # reserved .invalid destination. Redirects are never followed.
        redirect_params = [p for p in endpoint["query_parameter_names"]
                           if p.lower() in REDIRECT_PARAMS][:1]
        for param in redirect_params:
            if requests >= request_limit or not permitted(endpoint):
                break
            parsed = urlsplit(url)
            test_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path,
                                   urlencode({param: "https://hunter350.invalid/"}), ""))
            observed = _request(test_url)
            requests += 1
            location = str((observed.get("headers") or {}).get("Location") or "")
            external = bool(location and urlsplit(location).hostname == "hunter350.invalid")
            if external:
                redirector_candidates.append({"url": url, "scope_reference": endpoint["scope_reference"], "parameter": param})
            results.append({
                "url": url, "scope_reference": endpoint["scope_reference"],
                "check": "OPEN_REDIRECT_CANARY", "parameter": param,
                "http_status": observed.get("status"), "external_location": external,
                "status": "REDIRECT_SIGNAL" if external else "NOT_OBSERVED",
                "proof_status": "NOT_PROVEN", "redirects_followed": False,
            })
            time.sleep(pause)

        # 4. GraphQL read-only query. Never issue mutations or introspection.
        path = urlsplit(url).path.lower()
        if ("graphql" in path or path.endswith("/gql")) and requests < request_limit and permitted(endpoint):
            payload = json.dumps({"query": "query Hunter350Probe { __typename }"}).encode()
            observed = _request(url, method="POST", body=payload,
                                headers={"Content-Type": "application/json"})
            requests += 1
            body = observed.pop("body", "")
            try:
                parsed_body = json.loads(body) if body else {}
            except json.JSONDecodeError:
                parsed_body = {}
            typename = (parsed_body.get("data") or {}).get("__typename") if isinstance(parsed_body, dict) else None
            results.append({
                "url": url, "scope_reference": endpoint["scope_reference"],
                "check": "GRAPHQL_TYPENAME_READ_ONLY", "http_status": observed.get("status"),
                "typename_returned": bool(typename), "status": "READ_ONLY_QUERY_RESPONDED" if typename else "NOT_OBSERVED",
                "proof_status": "NOT_PROVEN", "mutation_sent": False, "introspection_sent": False,
            })
            time.sleep(pause)

        # 5. Researcher-owned authorization fixture. No fixture is created, guessed,
        # or requested from the target; configured synthetic fixture is reused.
        if (not auth_fixture_attempted and requests + 4 <= request_limit
                and any(h in {"authorization", "authentication", "api_exposure"} for h in endpoint["class_hints"])):
            if permitted(endpoint):
                auth_result = _run_owned_auth_fixture(program, endpoint)
                if auth_result:
                    results.append({"url": url, "check": "OWNED_SYNTHETIC_AUTHORIZATION", **auth_result})
                    if auth_result["status"] not in {"FIXTURE_ENDPOINT_NOT_IN_DISCOVERED_INVENTORY",
                                                     "BLOCKED_FIXTURE_TEMPLATE"}:
                        auth_fixture_attempted = True
                        requests += 4
        if any(p.lower() in SSRF_PARAMS for p in endpoint["query_parameter_names"]):
            ssrf_candidates.append(endpoint)

        time.sleep(pause)

    # Execute one bounded SSRF chain attempt after both components have been
    # independently observed: in-scope fetcher -> in-scope open redirect -> owned callback.
    if (not ssrf_fixture_attempted and requests + 4 <= request_limit and ssrf_candidates):
        fetcher = ssrf_candidates[0]
        if permitted(fetcher):
            redirector = next((item for item in redirector_candidates
                               if item["url"] != fetcher["url"]), None)
            if redirector:
                redirector_row = next(row for row in endpoints if row["url"] == redirector["url"])
                redirector = {**redirector, "parameter": redirector["parameter"]}
                if permitted(redirector_row):
                    ssrf_result = _run_owned_ssrf_fixture(program, fetcher, redirector)
                    if ssrf_result:
                        ssrf_fixture_attempted = True
                        requests += 4
                        results.append({"url": fetcher["url"], "check": "OWNED_SSRF_OPEN_REDIRECT_CHAIN",
                                        "redirector": redirector["url"], **ssrf_result})
            else:
                ssrf_result = _run_owned_ssrf_fixture(program, fetcher)
                if ssrf_result:
                    ssrf_fixture_attempted = True
                    requests += 4
                    results.append({"url": fetcher["url"], "check": "OWNED_CALLBACK_SSRF", **ssrf_result})

    return {
        "status": "COMPLETED" if results else "NO_ELIGIBLE_ENDPOINTS",
        "checks_run": requests, "results": results[:request_limit],
        "reportable_findings": "Evidence pipeline only; observations/hypotheses are not reportable",
        "adapters": ["cors_preflight", "reflected_input_canary", "isolated_browser_xss_canary", "sql_syntax_error_canary", "template_expression_canary", "open_redirect_canary",
                     "graphql_read_only", "owned_synthetic_authorization", "owned_callback_ssrf", "ssrf_open_redirect_chain"],
        "class_coverage": coverage_catalog(),
        "limitations": {
            "injection": "Current live SQL syntax observation is a lead only; report-grade injection proof is not implemented.",
            "dom_xss": "No DOM execution proof adapter is enabled; isolated browser fixture required.",
            "xxe": "No entity-resolution payload is sent to live targets; isolated callback fixture required.",
            "path_traversal": "No filesystem traversal payload is sent to live targets; synthetic-file fixture required.",
            "csrf": "No state-changing cross-origin request is sent to live targets; isolated browser fixture required.",
            "oauth_jwt": "Protocol-boundary checks require researcher-owned clients, tokens and fixture verifier.",
            "race_condition": "Concurrency and invariant testing is restricted to resettable synthetic fixtures.",
            "cache": "Cache poisoning/deception require isolated cache fixtures; no shared cache is modified.",
            "request_smuggling": "Protocol desynchronization is never attempted against live services; isolated protocol fixture required.",
            "xss": "Reflected XSS is tested only after reflection, using two fresh credential-free browser contexts, a DOM-only canary, same-origin document navigation, and no external subresources or state changes. DOM XSS source-to-sink analysis remains fixture-required.",
            "template_injection": "An inert arithmetic expression canary is a signal only; no command or sensitive object access is attempted.",
            "business_logic": "Requires a researcher-owned sandbox and synthetic value; real transactions are never triggered.",
            "file_handling": "Requires a researcher-created harmless file and an explicitly approved test workflow.",
            "chaining": "Only independently proven findings can enter the evidence pipeline; AI chain plans are not executed as proof.",
        },
    }
