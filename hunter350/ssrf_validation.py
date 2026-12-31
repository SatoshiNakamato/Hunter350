"""One-shot SSRF validation through a researcher-owned public callback service."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import secrets
import socket
import ssl
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlparse, urlunsplit
from urllib.request import HTTPRedirectHandler, Request

from .policy import activity_policy_allows
from .program_library import fetch_program_details, fetch_structured_scopes
from .rate_policy import request_delay_seconds
from .safe_http import safe_https_opener, user_agent_for_url
from .scope import scope_asset_from_api, url_is_in_scope
from .scope_guard import ScopeAuthorizationGuard
from .validation import ValidationError, _asset_allows_automation

MAX_RESPONSE = 16 * 1024
MAX_POLLS = 3

class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def _public_origin(url: str) -> tuple[str, str, int]:
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.port not in (None, 443):
        raise ValidationError("Callback and verifier must be HTTPS URLs without credentials on port 443.")
    host = parsed.hostname.lower().rstrip(".")
    try:
        addresses = {item[4][0] for item in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
    except OSError as exc:
        raise ValidationError("Researcher callback hostname did not resolve.") from exc
    if not addresses or any(not ipaddress.ip_address(ip).is_global for ip in addresses):
        raise ValidationError("Callback service must resolve only to public IP addresses.")
    return ("https", host, 443)

class RateLimitedError(ValidationError):
    def __init__(self, retry_after_seconds: int):
        self.rate_limited = True
        self.retry_after_seconds = max(1, min(int(retry_after_seconds), 86400))
        super().__init__("Server requested a rate-limit wait; no further SSRF requests were sent.")


def _get(url: str, json_expected: bool = False, authorization_check=None) -> tuple[int, bytes]:
    if callable(authorization_check) and not authorization_check():
        raise ValidationError("Current authorization was revoked; request stopped.")
    req = Request(url, method="GET", headers={"User-Agent": user_agent_for_url(url, "Hunter-350/2.2 (owned SSRF callback)"), "Accept":"application/json" if json_expected else "*/*", "Cache-Control":"no-store"})
    try:
        with safe_https_opener(url, _NoRedirect()).open(req, timeout=8) as response:
            status, body = response.status, response.read(MAX_RESPONSE + 1)
    except HTTPError as exc:
        if exc.code in {429, 503}:
            raw_retry = str((exc.headers or {}).get("Retry-After", "60"))
            try:
                retry_after = max(1, min(int(raw_retry), 86400))
            except (TypeError, ValueError):
                retry_after = 60
            raise RateLimitedError(retry_after) from exc
        status, body = exc.code, exc.read(MAX_RESPONSE + 1)
    except (URLError, TimeoutError, ssl.SSLError) as exc:
        raise ValidationError(f"Bounded request failed: {type(exc).__name__}") from exc
    if len(body) > MAX_RESPONSE:
        raise ValidationError("Callback response exceeded 16 KiB; stopped.")
    return status, body

def load_ssrf_plan(path: str) -> dict:
    try:
        plan = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValidationError("Cannot read SSRF validation plan.") from exc
    if not isinstance(plan, dict):
        raise ValidationError("SSRF plan must be an object.")
    for key in ("program_handle","scope_reference","target_url","callback_url_template","verifier_url_template"):
        if not isinstance(plan.get(key),str) or not plan[key].strip():
            raise ValidationError(f"Missing SSRF plan field: {key}")
    if plan.get("researcher_owns_callback_endpoint") is not True:
        raise ValidationError("Plan must attest researcher ownership of callback service.")
    if "{{callback_url}}" not in plan["target_url"] or "{{token}}" not in plan["callback_url_template"] or "{{token}}" not in plan["verifier_url_template"]:
        raise ValidationError("Target/callback/verifier placeholders are invalid.")
    if (
        plan.get("redirector_url_template")
        and ("{{callback_url}}" not in plan["redirector_url_template"]
             or not str(plan.get("redirector_scope_reference") or "").strip())
    ):
        raise ValidationError("Redirector chain requires an in-scope redirector template and scope reference.")
    return plan

def run_ssrf_plan(path: str, *, return_evidence: bool = False) -> int | dict:
    plan = load_ssrf_plan(path)
    try:
        program = fetch_program_details(plan["program_handle"])
    except Exception as exc:
        raise ValidationError("Current program policy could not be refreshed; no target contacted.") from exc
    if program.get("research_eligible") is not True:
        raise ValidationError("Program is not currently research eligible; no target contacted.")
    if not activity_policy_allows(
        str(program.get("policy") or ""), activity="active_validation",
    ):
        raise ValidationError("This active validation activity is not explicitly permitted by the current program policy; no target contacted.")

    callback_origin = _public_origin(plan["callback_url_template"].replace("{{token}}", "placeholder"))
    verifier_origin = _public_origin(plan["verifier_url_template"].replace("{{token}}", "placeholder"))
    if callback_origin != verifier_origin:
        raise ValidationError("Callback and verifier must share one researcher-owned HTTPS origin.")

    scopes = [scope_asset_from_api(raw, plan["program_handle"])
              for raw in fetch_structured_scopes(plan["program_handle"])]
    program_policy = str(program.get("policy") or "")
    assets = [a for a in scopes if a and a.eligible_for_submission
              and a.scope_reference == plan["scope_reference"]
              and _asset_allows_automation(a.instruction, program_policy)]
    candidate = plan["target_url"].replace("{{callback_url}}", "https://callback.invalid/unique")
    target_asset = next((asset for asset in assets if url_is_in_scope(candidate, asset)), None)
    if target_asset is None:
        raise ValidationError("Target is not in current eligible structured scope; no target contacted.")
    try:
        configured_rate = max(1, int(os.getenv(
            "HUNTER350_REQUEST_RATE_LIMIT", os.getenv("HUNTER350_NUCLEI_RATE_LIMIT", "10")
        )))
    except (TypeError, ValueError):
        configured_rate = 10
    target_request_delay = request_delay_seconds(
        str(program.get("policy") or ""), target_asset.instruction, configured_rate
    )
    last_target_request_at = 0.0

    target_guard = ScopeAuthorizationGuard(program, target_asset, candidate)
    if not target_guard(force=True):
        raise ValidationError("Current program policy or scope refresh failed; no target contacted.")

    redirector_asset = None
    redirector_guard = None
    redirector_template = str(plan.get("redirector_url_template") or "")
    if redirector_template:
        redirector_asset = next((a for a in scopes if a and a.eligible_for_submission
                                 and a.scope_reference == plan["redirector_scope_reference"]
                                 and _asset_allows_automation(a.instruction, program_policy)), None)
        redirector_candidate = redirector_template.replace(
            "{{callback_url}}", "https://callback.invalid/unique"
        )
        if not redirector_asset or not url_is_in_scope(redirector_candidate, redirector_asset):
            raise ValidationError("Redirector hop is not in current eligible structured scope; no target contacted.")
        redirector_guard = ScopeAuthorizationGuard(program, redirector_asset, redirector_candidate)
        if not redirector_guard(force=True):
            raise ValidationError("Current redirector policy or scope refresh failed; no target contacted.")

    def authorization_check():
        return target_guard() and (
            redirector_guard() if redirector_guard is not None else True
        )

    # Require two independent, single-use callback tokens before marking the
    # observation reproducible. Both requests remain bounded to the same freshly
    # scope-checked fetcher/redirector and researcher-owned callback service.
    tokens = []
    target_statuses = []
    verified_tokens = []
    events_by_token = {}
    target_url = ""
    delivery_url = ""
    for _repetition in range(2):
        token = secrets.token_urlsafe(24)
        tokens.append(token)
        callback_url = plan["callback_url_template"].replace("{{token}}", token)
        verifier_url = plan["verifier_url_template"].replace("{{token}}", token)
        if _public_origin(callback_url) != callback_origin:
            raise ValidationError("Callback URL origin changed after token substitution.")

        delivery_url = callback_url
        if redirector_template:
            delivery_url = redirector_template.replace("{{callback_url}}", quote(callback_url, safe=""))
            if not url_is_in_scope(delivery_url, redirector_asset):
                raise ValidationError("Final redirector hop failed its current scope check; no target contacted.")

        target_url = plan["target_url"].replace("{{callback_url}}", quote(delivery_url, safe=""))
        if not any(url_is_in_scope(target_url, asset) for asset in assets):
            raise ValidationError("Final target URL failed structured scope check; no target contacted.")

        if last_target_request_at:
            wait_for = target_request_delay - (time.monotonic() - last_target_request_at)
            if wait_for > 0:
                time.sleep(wait_for)
        target_status, _ = _get(target_url, authorization_check=authorization_check)
        last_target_request_at = time.monotonic()
        target_statuses.append(target_status)
        token_verified = False
        matching_events = 0
        for attempt in range(MAX_POLLS):
            status, body = _get(verifier_url, True, authorization_check=authorization_check)
            if 200 <= status < 300:
                try:
                    payload = json.loads(body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    payload = {}
                events = payload.get("events", []) if isinstance(payload, dict) else []
                if isinstance(events, list):
                    matching_events = sum(
                        1 for event in events if isinstance(event, dict)
                        and secrets.compare_digest(str(event.get("token", "")), token)
                    )
                    if matching_events:
                        token_verified = True
                        break
            if attempt + 1 < MAX_POLLS:
                time.sleep(1)
        events_by_token[token] = matching_events
        if token_verified:
            verified_tokens.append(token)

    verified = len(verified_tokens) == 2
    events_seen = sum(events_by_token.values())
    target_status = target_statuses[-1] if target_statuses else 0

    parsed_target = urlparse(target_url)
    safe_target = urlunsplit((parsed_target.scheme, parsed_target.netloc, parsed_target.path, "", ""))
    chain_label = " via in-scope open redirect" if redirector_template else ""
    redirector_host = urlparse(delivery_url).hostname if redirector_template else None
    redirector_parsed = urlparse(delivery_url) if redirector_template else None
    redirector_safe_target = (
        urlunsplit((redirector_parsed.scheme, redirector_parsed.netloc,
                    redirector_parsed.path or "/", "", ""))
        if redirector_parsed else ""
    )
    title = "SSRF" + chain_label + " to researcher-owned callback endpoint"
    impact = (
        "The in-scope server followed an in-scope open-redirect hop and made an outbound request "
        "to the researcher's public callback endpoint, verified by two independent exact unique tokens."
        if verified and redirector_template else
        "The in-scope server made an outbound request to the researcher's public callback endpoint, "
        "verified by an exact unique token."
        if verified else "No matching callback was observed; SSRF is not confirmed."
    )
    package = {"packages": [{
        "title": title, "program": program["handle"], "target": safe_target,
        "scope_reference": plan["scope_reference"],
        "program_policy_url": f"{program.get('url') or 'programs/' + program['handle']}",
        "scope_snapshot_at": datetime.now(UTC).isoformat(),
        "root_cause": "server-side-request-forgery", "validator": ("ssrf_open_redirect_chain" if redirector_template else "ssrf"), "impact_type": "ssrf",
        "root_cause_explanation": (
            "A server-side URL fetch accepted a researcher-controlled destination. "
            "Two distinct callback tokens are generated and independently verified against the researcher's callback event log."
        ),
        "technical_details": (
            "The validator used two independent in-scope target requests and a researcher-owned public HTTPS callback. "
            "Redirects were not followed by Hunter350; where configured, the in-scope redirector was supplied "
            "as the server-side fetch destination and the callback verifier matched both exact per-run tokens."
        ),
        "request_examples": [
            "GET $IN_SCOPE_FETCHER?url=[URL-ENCODED RESEARCHER-OWNED PUBLIC HTTPS CALLBACK WITH SINGLE-USE TOKEN].",
            "For the chain variant, the fetcher receives an independently in-scope redirector URL that redirects only to the same researcher-owned callback.",
        ],
        "severity_rationale": (
            "The evidence proves an outbound request to a researcher-owned public callback only. "
            "No private-network, metadata, local-file or third-party access was attempted; severity must reflect "
            "the demonstrated capability and the program rubric, not a presumed internal-network impact."
        ),
        "preconditions": [
            "A currently eligible in-scope URL-fetch endpoint and explicitly permitted automated testing.",
            "A researcher-owned public HTTPS callback/verifier service on one origin.",
            "For the chained case, a separately in-scope redirector with a current scope reference.",
        ],
        "impact_boundaries": [
            "Only outbound interaction with the researcher's callback is demonstrated.",
            "No private-network, loopback, cloud metadata, or third-party destination was requested.",
            "No internal response data or server-side file contents were retrieved.",
        ],
        "remediation": "Apply strict destination allowlisting after canonical URL parsing; reject redirects or revalidate every redirect hop against the allowlist; block private, loopback, link-local and reserved address ranges after DNS resolution; pin and re-check DNS results to mitigate rebinding; enforce egress controls.",
        "regression_tests": [
            "Reject unapproved schemes, hosts, ports, credentials, and IP ranges.",
            "Revalidate every redirect destination and every DNS resolution before connecting.",
            "Verify DNS rebinding and mixed public/private A/AAAA answers are blocked.",
            "Verify allowed integrations still work through an explicit destination allowlist.",
        ],
        "evidence": {
            "scope_confirmed": True, "policy_allows_test": True,
            "reproducible": verified, "actual_security_failure": verified,
            "demonstrated_impact": verified, "researcher_controlled_data": True,
            "alternative_explanations_checked": verified,
            "evidence_artifact": (
                f"two target GETs; target-statuses={target_statuses}; verifier-polls<=6; "
                f"exact-token-events={events_seen}; independent-token-matches={len(verified_tokens)}/2; callback-host={callback_origin[1]}; "
                f"redirect-chain={'yes' if redirector_template else 'no'}; "
                f"redirector-host={redirector_host or 'none'}"
            ),
            "impact_statement": impact,
            "reproduction_steps": [
                "Confirm the exact target and (if used) redirector are currently eligible in structured scope.",
                "Generate a fresh, single-use callback token and substitute it into the researcher-owned HTTPS callback and verifier URLs.",
                "Issue one bounded request to the in-scope fetcher with the first single-use token; Hunter350 does not follow the target response redirect.",
                "Query the researcher-owned verifier and compare the first callback token using constant-time equality.",
                "Repeat once with a second fresh token and require a second exact callback match; do not probe internal or third-party destinations.",
            ],
            "expected_behavior": "The application rejects destinations outside its explicitly approved integration allowlist and does not follow an untrusted redirect.",
            "observed_behavior": impact,
            "request_count": 2,
            "repetition_count": 2,
            "policy_checked_at": datetime.now(UTC).isoformat(),
        },
        "class_proof": ({
            "redirect_dependency_proven": bool(verified and redirector_template),
            "unique_callback_observed": verified,
            "combined_impact_reproduced": bool(verified and redirector_template),
            "callback_event_count": int(events_seen),
            "independent_token_matches": len(verified_tokens),
            "callback_token_sha256": hashlib.sha256("|".join(tokens).encode()).hexdigest(),
            "redirector_scope_reference": str(plan.get("redirector_scope_reference") or ""),
            "redirector_dependency_verified": bool(verified and redirector_template),
            "researcher_callback_owned": True,
            "local_file_read": False, "internal_network_access": False,
            "third_party_data_accessed": False,
        } if redirector_template else {
            "callback_verified": verified, "researcher_callback_endpoint": True,
            "unique_correlation_token": verified, "unique_callback_observed": verified,
            "callback_token_match": verified, "scope_rechecked": True,
            "callback_event_count": int(events_seen),
            "independent_token_matches": len(verified_tokens),
            "callback_token_sha256": hashlib.sha256("|".join(tokens).encode()).hexdigest(),
            "callback_host": callback_origin[1],
            "target_request_count": 2,
            "researcher_callback_owned": True,
            "local_file_read": False, "internal_network_access": False,
            "third_party_data_accessed": False,
        }),
        "artifacts": [{
            "label": "SSRF callback verification",
            "type": "sanitized_validation_summary",
            "timestamp": datetime.now(UTC).isoformat(),
            "sha256": hashlib.sha256(
                f"{target_statuses}:{events_seen}:{len(verified_tokens)}:{callback_origin[1]}:{bool(redirector_template)}".encode()
            ).hexdigest(),
            "content": (
                f"Target HTTP statuses: {target_statuses}; matching callback events: {events_seen}; "
                f"independent token matches: {len(verified_tokens)}/2; "
                f"callback host: {callback_origin[1]}; redirector used: {bool(redirector_template)}; "
                f"redirector host: {redirector_host or 'not used'}; callback token: [WITHHELD]; "
                "request body and callback secrets were not retained."
            ),
        }],
    }], "dependencies": []}
    if redirector_template:
        package["packages"][0]["chain_evidence"] = {
            "proof_status": (
                "DEPENDENCY_AND_COMBINED_IMPACT_REPRODUCED"
                if verified else "NOT_PROVEN"
            ),
            "dependency_proven": bool(verified),
            "dependency": (
                "The in-scope server-side fetcher requested the separately in-scope "
                "redirector, which directed that server-side request to the researcher's "
                "public callback. Hunter350 did not follow redirects itself."
            ),
            "components": [
                {"class": "server_side_request_forgery", "target": safe_target,
                 "scope_reference": plan["scope_reference"]},
                {"class": "open_redirect", "target": redirector_safe_target,
                 "scope_reference": plan["redirector_scope_reference"]},
            ],
            "combined_impact_reproduced": bool(verified),
            "proof_adapter": "owned_callback_ssrf_redirect_chain.v1",
            "proof_origin": "RESEARCHER_OWNED_CALLBACK",
            "combined_impact": impact,
            "evidence_artifact": (
                f"two independent target requests; exact unique callback tokens matched "
                f"{len(verified_tokens)}/2; matching events={events_seen}; "
                f"redirector host={redirector_host or 'unknown'}"
            ),
        }
    package["packages"][0]["proof_adapter"] = (
        "owned_callback_ssrf_redirect_chain.v1" if redirector_template
        else "owned_callback_ssrf.v1"
    )
    package["packages"][0]["proof_origin"] = "RESEARCHER_OWNED_CALLBACK"
    if redirector_template:
        edge_artifact = str(package["packages"][0]["chain_evidence"].get("evidence_artifact") or "")
        package["packages"][0]["chain_evidence"]["evidence_sha256"] = hashlib.sha256(edge_artifact.encode("utf-8")).hexdigest()
    from .validators import validate_evidence_package
    qualification = validate_evidence_package(package["packages"][0])
    if not return_evidence:
        from .evidence_pipeline import process_evidence_package
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".json") as handle:
            json.dump(package, handle)
            handle.flush()
            process_evidence_package(handle.name)
    label = "SSRF redirect chain" if redirector_template else "SSRF"
    print(f"{label} validation: " + ("CALLBACK_CONFIRMED" if verified else "NOT_CONFIRMED")
          + "; two bounded target GETs; no external submission.")
    if return_evidence:
        return {"proof_status": "EVIDENCE_CAPTURED" if qualification.reportable else "NOT_PROVEN",
                "evidence_package": package["packages"][0],
                "scope_reference": plan["scope_reference"],
                "target": safe_target,
                "qualification_status": qualification.status}
    return 0
