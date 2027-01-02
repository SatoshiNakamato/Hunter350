"""Plan-free, policy-gated autonomous validation adapters.

The worker derives candidates from the discovered surface and current structured
scope. Live probes are policy-paced, non-destructive, and class-specific. Observations
are never promoted to findings without reproducible impact evidence.
"""
from __future__ import annotations

import ast
import hashlib
import json
import math
import operator
import os
import re
import secrets
import tempfile
import time
from contextvars import ContextVar
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from functools import wraps
from http.client import HTTPException
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request

from .class_validators import coverage_catalog
from .engine import probe_cors
from .program_library import fetch_structured_scopes
from .research_resources import safe_payload_marker
from .safe_http import (
    resolve_public_https_target,
    safe_https_opener,
    user_agent_for_url,
)
from .scope import scope_asset_from_api, url_is_in_scope
from .scope_guard import ScopeAuthorizationGuard

DEFAULT_ENDPOINT_PAGE = 100
MAX_BODY = 65536
MIN_DELAY = 0.1
REQUESTS_PER_ENDPOINT_BUDGET = 20
MAX_REQUESTS_PER_CYCLE = 2000
HOST_TRANSPORT_FAILURE_THRESHOLD = 3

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
# Adapters executed by run_autonomous_live_checks itself, in reporting order.
# The owned-callback SSRF checks are deliberately absent: they run in
# run_autonomous_ssrf_chain_checks and must not be claimed by this pass.
LIVE_CHECK_ADAPTERS = (
    "cors_preflight", "reflected_input_canary", "sql_syntax_error_canary",
    "template_expression_canary", "open_redirect_canary", "graphql_read_only",
    "sensitive_path_exposure", "owned_synthetic_authorization",
)


def _expected_inert_expression_result(expression: str) -> str:
    """Evaluate only the reviewed integer arithmetic grammar used by inert SSTI canaries."""
    value = str(expression or "")
    if not value.startswith("{{") or not value.endswith("}}"):
        return ""
    try:
        tree = ast.parse(value[2:-2].strip(), mode="eval").body
    except (SyntaxError, ValueError):
        return ""
    operations = {
        ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
        ast.Div: operator.truediv, ast.Mod: operator.mod,
    }
    def evaluate(node):
        if isinstance(node, ast.Constant) and type(node.value) is int and abs(node.value) <= 1000:
            return node.value
        if isinstance(node, ast.BinOp) and type(node.op) in operations:
            left, right = evaluate(node.left), evaluate(node.right)
            if left is None or right is None or right == 0:
                return None
            try:
                result = operations[type(node.op)](left, right)
            except (ArithmeticError, OverflowError):
                return None
            if not isinstance(result, (int, float)) or not math.isfinite(result) or abs(result) > 1_000_000:
                return None
            return result
        return None
    result = evaluate(tree)
    if result is None:
        return ""
    if isinstance(result, float) and result.is_integer():
        return str(int(result))
    return format(result, ".8g")

def _has_auth_fixture_hint(endpoint: dict) -> bool:
    hints = endpoint.get("class_hints", [])
    return isinstance(hints, list) and bool(AUTH_FIXTURE_HINTS.intersection(
        str(value).strip().lower() for value in hints
    ))


_HTML_TAG_RE = re.compile(r"<(?:[^>\"']|\"[^\"]*\"|'[^']*')*>")
_HTML_ATTRIBUTE_RE = re.compile(
    r"([A-Za-z_:][-A-Za-z0-9_:.]*)\s*(?:=\s*(\"[^\"]*\"|'[^']*'|[^\s\"'=<>`]+))?"
)
_HTML_SPECIAL_RES = (
    ("html_comment", re.compile(r"<!--.*?-->", re.DOTALL)),
    ("script_block", re.compile(r"<script\b[^>]*>(.*?)</script\b[^>]*>", re.IGNORECASE | re.DOTALL)),
    ("style_block", re.compile(r"<style\b[^>]*>(.*?)</style\b[^>]*>", re.IGNORECASE | re.DOTALL)),
    ("rcdata_text", re.compile(r"<(?:textarea|title)\b[^>]*>(.*?)</(?:textarea|title)\b[^>]*>", re.IGNORECASE | re.DOTALL)),
)
_HTML_UNCLOSED_OPENERS = (
    ("script_block", re.compile(r"<script\b[^>]*>", re.IGNORECASE), ("</script",)),
    ("style_block", re.compile(r"<style\b[^>]*>", re.IGNORECASE), ("</style",)),
    ("rcdata_text", re.compile(r"<(?:textarea|title)\b[^>]*>", re.IGNORECASE), ("</textarea", "</title")),
)


def _tag_context(tag_text: str, offset: int) -> str:
    """Classify a marker offset inside one tag as an attribute context."""
    for attr in _HTML_ATTRIBUTE_RE.finditer(tag_text):
        value = attr.group(2)
        if value is None:
            continue
        if attr.start(2) <= offset < attr.end(2):
            if attr.group(1).lower().startswith("on"):
                return "event_handler_attribute"
            if value.startswith('"'):
                return "attribute_double_quoted"
            if value.startswith("'"):
                return "attribute_single_quoted"
            return "attribute_unquoted"
    return "tag_markup"


def _special_html_ranges(body: str) -> list[tuple[int, int, str]]:
    """Return (start, end, context) ranges for comment/script/style/RCDATA spans.

    Closed elements use their content span; unclosed openers extend to EOF,
    matching browser parsing (script/style data and RCDATA run to EOF when
    the closing tag is missing). Earliest-starting ranges win overlaps.
    """
    ranges: list[tuple[int, int, str]] = []
    for context, pattern in _HTML_SPECIAL_RES:
        for match in pattern.finditer(body):
            if match.lastindex:
                ranges.append((match.start(1), match.end(1), context))
            else:
                ranges.append((match.start(), match.end(), context))
    for context, opener, closers in _HTML_UNCLOSED_OPENERS:
        for match in opener.finditer(body):
            tail = body[match.end():].lower()
            if all(closer not in tail for closer in closers):
                ranges.append((match.end(), len(body), context))
    comment_start = body.rfind("<!--")
    if comment_start != -1 and "-->" not in body[comment_start:]:
        ranges.append((comment_start, len(body), "html_comment"))
    ranges.sort()
    return ranges


def _reflection_contexts(body: str, marker: str) -> list[str]:
    """Classify where an inert reflection marker landed in returned HTML.

    Best-effort triage metadata computed from the already-fetched in-memory
    body. Contexts never change the proof bar: reflection remains a signal,
    and only isolated-browser execution can prove XSS.
    """
    if not marker or marker not in body:
        return []
    occurrences = []
    pos = body.find(marker)
    while pos != -1:
        occurrences.append(pos)
        pos = body.find(marker, pos + 1)
    ranges = _special_html_ranges(body)
    tags = [(m.start(), m.end(), m.group(0)) for m in _HTML_TAG_RE.finditer(body)]
    contexts: set[str] = set()
    for offset in occurrences:
        special = next((ctx for start, end, ctx in ranges if start <= offset < end), None)
        if special:
            contexts.add(special)
            continue
        tag_hit = next(((start, text) for start, end, text in tags if start <= offset < end), None)
        if tag_hit:
            contexts.add(_tag_context(tag_hit[1], offset - tag_hit[0]))
        else:
            contexts.add("html_text")
    return sorted(contexts)


SQL_ERROR_SIGNATURES = (
    "sql syntax", "syntax error", "mysql_", "postgresql",
    "sqlite error", "odbc sql", "ora-",
)


def _sql_error_signature(body: str) -> bool:
    """Return True when a response body carries a database error signature."""
    lowered = body.lower()
    return any(item in lowered for item in SQL_ERROR_SIGNATURES)


def _conclusive_response(response: dict, had_body: bool) -> bool:
    """True only when a response can support attribution.

    A truncated body may hide an error signature beyond the captured limit
    (e.g. in a negative control), and a missing HTTP status means transport
    failure or an incomplete response. Neither can support a positive
    differential signal.
    """
    return bool(had_body and response.get("status") is not None
                and response.get("body_truncated") is not True)


def _canary_query_url(url: str, param: str, value: str, param_names: list) -> str:
    """Build a canary URL preserving sibling parameter NAMES (empty values).

    Inventory retains parameter names only (values are stripped for privacy
    and never replayed), so siblings are preserved as empty-valued
    parameters: presence semantics stay closer to the observed request than
    dropping them outright. Names already present in the URL's query string
    are unioned in (names only, never values), duplicates are collapsed
    case-sensitively preserving first-seen order, and the tested parameter
    is guaranteed present exactly once with ``value``. Scheme, host, and
    path of the endpoint URL are preserved; fragments are dropped.
    """
    parsed = urlsplit(url)
    names: list[str] = []

    def add(raw_name: object) -> None:
        text = str(raw_name or "")
        if text and text not in names:
            names.append(text)

    for name in param_names or []:
        add(name)
    for existing_name, _existing_value in parse_qsl(parsed.query, keep_blank_values=True):
        add(existing_name)
    target = str(param or "")
    if target and target not in names:
        names.append(target)
    query = urlencode([(name, value if name == target else "") for name in names])
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, query, ""))


def _validated_callback_destination(template: str, token: str) -> tuple[str, str, str]:
    """Validate a researcher-owned callback template before it is sent anywhere.

    Returns ``(destination, host, status)`` where ``destination``/``host`` are
    empty unless ``status`` is ``VALIDATED_PUBLIC_HTTPS``. Validation reuses
    :func:`resolve_public_https_target`, so the hostname must resolve only to
    public addresses on the default HTTPS port with no userinfo, backslashes,
    or control characters; loopback/private/link-local/reserved and mixed
    answer sets are rejected. HTTPS-only, no fragment, and no credentials are
    additionally required here. Rejected destinations are never sent: callers
    fall back to the inert ``.invalid`` canary. The token itself is never
    returned to evidence/log sinks by this helper beyond the in-memory
    destination string the caller embeds in the single bounded request.
    """
    if "{{token}}" not in template:
        return "", "", "NOT_CONFIGURED"
    candidate = template.replace("{{token}}", token)
    try:
        parsed = urlsplit(candidate)
        resolved_host, _pinned_ip, resolved_port = resolve_public_https_target(candidate)
        port = parsed.port
    except (TypeError, ValueError, URLError):
        return "", "", "REJECTED_UNSAFE_DESTINATION"
    if (parsed.scheme.lower() != "https" or not parsed.hostname
            or parsed.username is not None or parsed.password is not None
            or "@" in parsed.netloc or port not in (None, 443)
            or resolved_port != 443 or parsed.fragment or "#" in candidate
            or parsed.hostname.lower().rstrip(".") != resolved_host):
        return "", "", "REJECTED_UNSAFE_DESTINATION"
    return candidate, resolved_host, "VALIDATED_PUBLIC_HTTPS"


def _strict_redirect_location(location: str, base_url: str,
                              permitted_host: str) -> tuple[bool, object]:
    """Strictly validate a redirect ``Location`` against one permitted origin.

    Returns ``(valid, resolved)``. ``valid`` requires HTTPS, the exact
    permitted host, no userinfo, only the default HTTPS port, no fragment,
    and no backslash/control characters in the raw value. Malformed values
    (including unparseable ports) are invalid rather than raising. The
    caller additionally requires a 3xx status and, for the owned-callback
    signal, the unique token in the validated location.
    """
    if (not location or "\\" in location or "#" in location
            or any(ord(char) <= 32 or ord(char) == 127 for char in location)):
        return False, None
    try:
        resolved = urlsplit(urljoin(base_url, location))
        port = resolved.port
    except (TypeError, ValueError):
        return False, None
    valid = bool(
        resolved.scheme.lower() == "https" and resolved.hostname
        and resolved.hostname.lower().rstrip(".") == permitted_host
        and resolved.username is None and resolved.password is None
        and "@" not in resolved.netloc and port in (None, 443)
        and not resolved.fragment
    )
    return valid, resolved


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
        "Accept": "text/html,application/json,text/plain;q=0.9,*/*;q=0.1",
        "Cache-Control": "no-store",
    }
    request_headers.update(headers or {})
    # Validator-supplied headers cannot override the program User-Agent.
    request_headers["User-Agent"] = user_agent_for_url(
        url, "Hunter-350/3.0 (bounded authorized security validation)"
    )
    req = Request(url, data=body, method=method, headers=request_headers)
    try:
        with safe_https_opener(url, _NoRedirect(), operation="validation_fetch").open(req, timeout=timeout) as response:
            status, response_headers = response.status, response.headers
            payload = response.read(MAX_BODY + 1)
    except HTTPError as exc:
        with exc:
            status, response_headers = exc.code, exc.headers
            try:
                payload = exc.read(MAX_BODY + 1)
            except (HTTPException, OSError):
                # A malformed/truncated error body must not lose the
                # already-received status and headers (e.g. Location).
                payload = b""
    except HTTPException as exc:
        # Malformed HTTP responses (bad status line, incomplete reads)
        # are transport failures, not fatal to the whole validation pass.
        return {"status": None, "error": type(exc).__name__, "body_bytes": 0}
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
        # Digest of the exact retained payload bytes, computed before the
        # lossy decode above: re-encoding the decoded text would not
        # reproduce the received bytes for non-UTF-8 payloads.
        "body_sha256": hashlib.sha256(payload).hexdigest(),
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


_SENSITIVE_PATHS = ("/.git/config", "/.git/HEAD", "/.env")
_ENV_SECRET_KEY_RE = None


def _sensitive_path_urls(url: str) -> list[str]:
    """Root-relative probe URLs for the endpoint's host (bounded, GET-only)."""
    parsed = urlsplit(str(url or ""))
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        return []
    try:
        explicit_port = parsed.port
    except ValueError:
        return []
    port = f":{explicit_port}" if explicit_port not in (None, 443) else ""
    host = parsed.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return [f"https://{host}{port}{path}" for path in _SENSITIVE_PATHS]


def _sensitive_path_signal(path: str, status, content_type: str, body: str) -> tuple[bool, str]:
    """Decide exposure from status/content-type/body markers (body transient).

    Requires a 200, a non-HTML content type (SPA fallbacks must never
    count), and a path-specific structural marker. The body itself is
    never retained by callers — only status/size/hash/marker booleans.
    """
    try:
        status_code = int(status)
    except (TypeError, ValueError):
        return False, ""
    if status_code != 200:
        return False, ""
    if "text/html" in str(content_type or "").lower():
        return False, ""
    text = str(body or "")
    if path == "/.git/config":
        if "[core]" in text and "repositoryformatversion" in text:
            return True, "git_config_structure"
        return False, ""
    if path == "/.git/HEAD":
        stripped = text.strip()
        if stripped.startswith("ref: refs/") or (len(stripped) == 40 and all(
                ch in "0123456789abcdef" for ch in stripped.lower())):
            return True, "git_head_ref"
        return False, ""
    if path == "/.env":
        global _ENV_SECRET_KEY_RE
        if _ENV_SECRET_KEY_RE is None:
            _ENV_SECRET_KEY_RE = re.compile(
                r"(?im)^[A-Za-z0-9_.\-]*?(KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE)[A-Za-z0-9_.\-]*\s*=\s*\S+"
            )
        if _ENV_SECRET_KEY_RE.search(text[:65536]):
            return True, "env_secret_assignment"
        return False, ""
    return False, ""


def _endpoint_inventory_entry_valid(endpoint: object) -> bool:
    if not isinstance(endpoint, dict):
        return False
    url = str(endpoint.get("url") or "").strip()
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except (TypeError, ValueError):
        return False
    scheme = parsed.scheme.lower()
    if (scheme not in {"https", "http"} or not parsed.hostname
            or "@" in parsed.netloc or parsed.username or parsed.password
            or port not in (None, 443 if scheme == "https" else 80)):
        return False
    methods = endpoint.get("declared_methods")
    # An empty list is a legitimate "method not yet established" inventory
    # state (common for JS-discovered routes), not malformed inventory. Such
    # endpoints are dispositioned explicitly as SKIPPED_METHOD_UNKNOWN after
    # bounded OPTIONS discovery instead of tainting the whole inventory.
    return isinstance(methods, list)

def _safe_endpoints(scan_result: dict, assets: list, limit: int) -> list:
    rows, seen = [], set()
    observations = scan_result.get("observations") if isinstance(scan_result, dict) else None
    observations_field_valid = isinstance(observations, list)
    if not observations_field_valid:
        return rows
    bounded_limit = max(1, min(int(limit), 1000))
    for observation in observations:
        if not isinstance(observation, dict):
            continue
        manifest = observation.get("surface_manifest")
        if not isinstance(manifest, dict) or not isinstance(manifest.get("endpoints"), list):
            continue
        for endpoint in manifest["endpoints"]:
            if not isinstance(endpoint, dict):
                continue
            url = str(endpoint.get("url") or "").strip()
            try:
                parsed = urlsplit(url)
                port = parsed.port
            except ValueError:
                continue
            scheme = parsed.scheme.lower()
            if (scheme not in {"https", "http"} or not parsed.hostname
                    or "@" in parsed.netloc or parsed.username or parsed.password
                    or port not in (None, 443 if scheme == "https" else 80)):
                continue
            safe_url = urlunsplit((scheme, parsed.netloc, parsed.path or "/", "", ""))
            methods = endpoint.get("declared_methods")
            if not isinstance(methods, list) or not methods:
                continue
            normalized_methods = {str(method).strip().upper() for method in methods if str(method).strip()}
            # Mirror the read-only carve-out in the validator loop: a POST-only
            # GraphQL route is admitted for the __typename-only check. Without
            # this, such endpoints vanish from both the safe set and the skip
            # diagnostics while coverage still claims completion.
            graphql_path = parsed.path.lower()
            read_only_graphql_post = (
                "POST" in normalized_methods
                and ("graphql" in graphql_path or graphql_path.endswith("/gql"))
            )
            if (not normalized_methods.intersection({"GET", "HEAD", "OPTIONS"})
                    and not read_only_graphql_post):
                continue
            matches = [asset for asset in (assets or [])
                       if asset.eligible_for_submission and url_is_in_scope(safe_url, asset)]
            # Domain scope includes both default web ports, but the generic
            # validator intentionally sends HTTPS only. Upgrade an observed
            # HTTP route only when its exact host/path is covered by a DOMAIN
            # asset; never upgrade an HTTP-only URL asset or a non-default port.
            if scheme == "http":
                domain_matches = [asset for asset in matches if asset.asset_type == "DOMAIN"]
                if not domain_matches:
                    continue
                host = parsed.hostname.lower().rstrip(".")
                https_netloc = f"[{host}]" if ":" in host else host
                https_url = urlunsplit(("https", https_netloc, parsed.path or "/", "", ""))
                matches = [asset for asset in domain_matches
                           if url_is_in_scope(https_url, asset)]
                if not matches:
                    continue
                safe_url = https_url
            observed_scope_ref = str(observation.get("scope_reference") or "").strip()
            exact = (
                [asset for asset in matches if str(asset.scope_reference) == observed_scope_ref]
                if observed_scope_ref else []
            )
            # Prefer the observation's exact scope binding. If that reference
            # is stale, rebind only against currently eligible assets that still
            # match the exact endpoint URL.
            candidates = exact or matches
            if not candidates:
                continue
            asset = max(candidates, key=lambda item: len(str(item.identifier)))
            asset_scope_ref = str(asset.scope_reference)
            binding = (safe_url, asset_scope_ref)
            if binding in seen:
                continue
            params = endpoint.get("query_parameter_names")
            if not isinstance(params, list) or not params:
                params = [name for name, _value in parse_qsl(parsed.query, keep_blank_values=True)]
            params = [str(value).strip()[:80] for value in params if str(value).strip()]
            class_hints = endpoint.get("class_hints")
            if not isinstance(class_hints, list):
                class_hints = []
            rows.append({
                "url": safe_url, "scope_reference": asset_scope_ref, "asset": asset,
                "query_parameter_names": sorted(set(params))[:20],
                "declared_methods": sorted(normalized_methods),
                "class_hints": [str(value).strip()[:80] for value in class_hints if str(value).strip()][:20],
                "wordlist_candidate": (endpoint.get("wordlist_candidate") is True
                                       or endpoint.get("source") == "hunter350_wordlist"),
                "source": str(endpoint.get("source") or "")[:80],
            })
            seen.add(binding)
    rows.sort(key=lambda row: (str(row["scope_reference"]), str(row["url"])))
    return rows[:bounded_limit]


def _matches_inventory_endpoint(resolved_url: str, inventory_url: str) -> bool:
    """Match a concrete synthetic-resource URL to an observed OpenAPI path template."""
    try:
        resolved = urlsplit(resolved_url)
        inventory = urlsplit(inventory_url)
        resolved_port = resolved.port or (443 if resolved.scheme.lower() == "https" else 80)
        inventory_port = inventory.port or (443 if inventory.scheme.lower() == "https" else 80)
    except ValueError:
        return False
    if (resolved.scheme.lower() not in {"https", "http"}
            or inventory.scheme.lower() not in {"https", "http"}
            or resolved.scheme.lower() != inventory.scheme.lower()
            or (resolved.hostname or "").lower().rstrip(".") != (inventory.hostname or "").lower().rstrip(".")
            or resolved_port != inventory_port
            or "@" in resolved.netloc or "@" in inventory.netloc
            or resolved.username or resolved.password or inventory.username or inventory.password):
        return False
    segments = inventory.path.split("/")
    pattern = "/".join(
        r"[^/]+" if (segment.startswith("{") or segment.startswith("${")) and segment.endswith("}") else re.escape(segment)
        for segment in segments
    )
    return bool(re.fullmatch(pattern, resolved.path))


def _run_owned_auth_fixture(program: dict, endpoint: dict) -> dict | None:
    """Use researcher-owned synthetic fixture secrets when supplied; never invent records."""
    from .account_access import credential_env_names, load_program_bearer_tokens
    names = credential_env_names(str(program.get("handle") or ""))
    program_config = {key: os.getenv(names[key], "").strip()
                      for key in ("resource_id", "marker", "target_template")}
    use_program_scope = any(program_config.values())
    if use_program_scope:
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

    from .validation import run_validation_plan_data
    handle = str(program.get("handle") or "")
    token_names = credential_env_names(handle)
    account_a, account_b = load_program_bearer_tokens(handle)
    # Operator-enrolled SSO sessions are a first-class alternative to bearer
    # tokens, but only when server-verified (fresh identity verification for
    # both slots). Unverifiable sessions block the fixture instead of being
    # silently reused; they are never mixed across accounts.
    cookie_a, cookie_b = ("", "")
    sso_verified = False
    if not (account_a and account_b):
        from .account_access import ensure_sso_sessions_verified, sso_sessions_present
        if sso_sessions_present(handle):
            if ensure_sso_sessions_verified(handle):
                sso_verified = True
            else:
                return {"status": "BLOCKED_SSO_SESSION_NOT_VERIFIED", "proof_status": "NOT_PROVEN"}
    has_program_token_config = bool(
        os.getenv(token_names["account_a"], "").strip()
        or os.getenv(token_names["account_b"], "").strip()
        or os.getenv(token_names["owner"], "").strip()
        or account_a or account_b or sso_verified
    )
    # Never mix program-scoped configuration/credentials with legacy global tokens.
    if not use_program_scope and has_program_token_config:
        return {"status": "BLOCKED_MIXED_CREDENTIAL_SCOPE", "proof_status": "NOT_PROVEN"}
    if not use_program_scope and not has_program_token_config:
        account_a = os.getenv("H350_ACCOUNT_A_TOKEN", "").strip()
        account_b = os.getenv("H350_ACCOUNT_B_TOKEN", "").strip()
    if (account_a and account_b) or sso_verified:
        if "{{resource_id_b}}" not in template:
            return {"status": "BLOCKED_FIXTURE_TEMPLATE", "proof_status": "NOT_PROVEN"}
        resolved = template.replace("{{resource_id_b}}", quote(resource_id, safe=""))
        if not _matches_inventory_endpoint(resolved, endpoint["url"]):
            return {"status": "FIXTURE_ENDPOINT_NOT_IN_DISCOVERED_INVENTORY", "proof_status": "NOT_PROVEN"}
        if sso_verified and not (account_a and account_b):
            from .account_access import load_program_session_cookies
            cookie_a, cookie_b = load_program_session_cookies(handle, resolved)
            if not (cookie_a and cookie_b):
                return {"status": "BLOCKED_SSO_COOKIE_SCOPE", "proof_status": "NOT_PROVEN"}
        plan = {
            "program_handle": program["handle"], "scope_reference": endpoint["scope_reference"],
            "scope_url": program.get("url", ""), "target_url": template,
            "resource_id_b": resource_id, "expected_synthetic_marker": marker,
            "vulnerability_class": (
                "idor" if "idor" in {
                    str(value).strip().lower() for value in endpoint.get("class_hints", [])
                } else "authorization"
            ),
            "account_a_token_env": token_names["account_a"] if use_program_scope else "H350_ACCOUNT_A_TOKEN",
            "account_b_token_env": token_names["account_b"] if use_program_scope else "H350_ACCOUNT_B_TOKEN",
            "accounts_are_distinct_researcher_owned": True,
        }
        try:
            run_validation_plan_data(
                plan, token_a_override=account_a, token_b_override=account_b,
                cookie_a_override=cookie_a or None, cookie_b_override=cookie_b or None,
            )
            return {"status": "CROSS_ACCOUNT_FIXTURE_PROCESSED", "proof_status": "EVIDENCE_PIPELINE_DECIDES"}
        except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
            return {"status": "AUTH_VALIDATOR_ERROR_" + type(exc).__name__, "proof_status": "NOT_PROVEN"}

    # Configuration was complete above (resource/marker/template all present),
    # so reaching here with an owner token but no {{resource_id}} placeholder
    # is a template defect, not a missing-identity condition.
    owner_name = credential_env_names(str(program.get("handle") or ""))["owner"]
    owner_token_env = (
        owner_name if use_program_scope else "H350_OWNER_TOKEN"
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
    if owner_token:
        return {"status": "BLOCKED_FIXTURE_TEMPLATE", "proof_status": "NOT_PROVEN"}
    # Complete fixture configuration, but no usable identity path: no bearer
    # pair, no verified SSO sessions (present-but-unverified sessions already
    # returned BLOCKED_SSO_SESSION_NOT_VERIFIED above), and no owner token.
    # This is deliberately distinct from incomplete configuration (the None /
    # SKIPPED_NO_OWNED_FIXTURE path above) so production logs can tell an
    # operator-configuration gap from a missing-identity gap. Value-free:
    # never include resource IDs, markers, tokens, or cookies here.
    return {"status": "BLOCKED_IDENTITIES_NOT_CONFIGURED", "proof_status": "NOT_PROVEN"}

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

    from .rate_policy import request_delay_seconds
    try:
        configured_rate = max(1, int(os.getenv(
            "HUNTER350_REQUEST_RATE_LIMIT", os.getenv("HUNTER350_NUCLEI_RATE_LIMIT", "10")
        )))
    except (TypeError, ValueError):
        configured_rate = 10
    observations = scan_result.get("observations") if isinstance(scan_result, dict) else None
    observations_field_valid = isinstance(observations, list)
    if not observations_field_valid:
        observations = []
    manifests = [item.get("surface_manifest") for item in observations
                 if isinstance(item, dict) and isinstance(item.get("surface_manifest"), dict)]
    inventory_count = sum(
        len(manifest.get("endpoints", []))
        for manifest in manifests if isinstance(manifest.get("endpoints"), list)
    )
    inventory_truncated = (
        not observations_field_valid
        or len([item for item in observations if isinstance(item, dict)]) != len(observations)
        or any(not isinstance(item.get("surface_manifest"), dict) for item in observations if isinstance(item, dict))
        or any(not isinstance(manifest.get("endpoints"), list) for manifest in manifests)
        or inventory_count > 1000
        or any(manifest.get("inventory_truncated") is True for manifest in manifests)
    )
    endpoints = _safe_endpoints(scan_result, assets, 1000)
    safe_get_endpoints = [row for row in endpoints if "GET" in row.get("declared_methods", [])
                          and not re.search(r"\{[^{}]+\}", urlsplit(row["url"]).path)]
    safe_endpoint_keys = {(row["url"], row["scope_reference"]) for row in safe_get_endpoints}
    fetchers = [
        row for row in safe_get_endpoints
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
        if not url or not scope_ref or (url, scope_ref) not in safe_endpoint_keys or parameter.lower() not in REDIRECT_PARAMS:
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
                "results": [], "coverage_complete": not inventory_truncated, "cycle_complete": True,
                "candidate_fetchers": 0, "processed_fetchers": 0,
                "inventory_digest": inventory_digest, "next_offset": 0}
    if not callback or not verifier:
        return {"status": "SKIPPED_NO_OWNED_SSRF_CALLBACK", "checks_run": 0,
                "results": [], "coverage_complete": False, "cycle_complete": True,
                "candidate_fetchers": len(fetchers), "processed_fetchers": 0,
                "inventory_digest": inventory_digest, "next_offset": 0,
                "redirector_candidates": len(redirectors)}
    try:
        offset = max(0, int(start_offset or 0))
    except (TypeError, ValueError):
        offset = 0
    if cursor_digest and cursor_digest != inventory_digest:
        offset = 0
    if fetchers and offset >= len(fetchers):
        offset = 0
    else:
        offset = 0 if not fetchers else offset

    def current_asset(url: str, scope_ref: str):
        matches = [
            asset for asset in assets
            if asset.scope_reference == scope_ref
            and asset.eligible_for_submission
            and url_is_in_scope(url, asset)
        ]
        return max(matches, key=lambda asset: len(str(asset.identifier))) if matches else None

    try:
        limit = max(1, min(int(max_checks), 4))
    except (TypeError, ValueError):
        limit = 2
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
        policy_pause = request_delay_seconds(
            str(program.get("policy") or ""), fetcher_asset.instruction,
            configured_rate,
        )
        time.sleep(max(MIN_DELAY, float(delay), policy_pause))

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
        "inventory_digest": inventory_digest, "inventory_truncated": inventory_truncated, "start_offset": offset,
        "next_offset": next_offset, "cycle_complete": cycle_complete,
        "coverage_complete": cycle_complete and not inventory_truncated and not skipped and not rate_limited,
        "rate_limited": rate_limited,
        "retry_after_seconds": retry_after_seconds,
        "redirector_candidates": len(redirectors),
        "note": "Callback proof is required; redirects are not followed, out-of-scope assets are never contacted, and fixture results are not automatically reportable.",
    }


def _inventory_skip_diagnostics(skips: list[dict], manifests: list[dict],
                                malformed: bool, endpoint_count: int,
                                safe_https_count: int) -> dict:
    """Explain why inventory rows were not tested without weakening scheme policy."""
    scheme_skips = sum(
        1 for row in skips if row.get("status") == "SKIPPED_UNSUPPORTED_SCHEME"
    )
    unsafe_method_skips = sum(
        1 for row in skips if row.get("status") == "SKIPPED_UNSAFE_METHODS"
    )
    method_unknown_skips = sum(
        1 for row in skips if row.get("status") == "SKIPPED_METHOD_UNKNOWN"
    )
    reasons = []
    if malformed:
        reasons.append("MALFORMED_OR_INCOMPLETE_ENDPOINT_INVENTORY")
    if endpoint_count > 1000:
        reasons.append("ENDPOINT_INVENTORY_LIMIT_EXCEEDED")
    if any(manifest.get("inventory_truncated") is True for manifest in manifests):
        reasons.append("MANIFEST_MARKED_INVENTORY_TRUNCATED")
    if any(manifest.get("pagination_complete") is False
           or manifest.get("cycle_complete") is False
           or manifest.get("has_more") is True
           or bool(manifest.get("next_cursor")) for manifest in manifests):
        reasons.append("SCOPE_PAGINATION_NOT_COMPLETE")
    return {
        "inventory_truncation_reasons": reasons,
        "unsupported_scheme_endpoint_count": scheme_skips,
        "http_endpoints_skipped_https_required": scheme_skips,
        "unsafe_method_endpoint_count": unsafe_method_skips,
        "method_unknown_endpoint_count": method_unknown_skips,
        "safe_https_endpoint_count": max(0, int(safe_https_count or 0)),
    }


@_clear_authorization_context
def run_autonomous_live_checks(program: dict, scan_result: dict, *, max_checks: int = DEFAULT_ENDPOINT_PAGE,
                               delay: float = MIN_DELAY, start_offset: int = 0,
                               cursor_digest: str = "") -> dict:
    """Autonomously generate and execute safe validators from discovered inventory."""
    try:
        limit = max(1, min(int(max_checks), 100))
    except (TypeError, ValueError):
        limit = DEFAULT_ENDPOINT_PAGE
    observations = scan_result.get("observations") if isinstance(scan_result, dict) else None
    observations_field_valid = isinstance(observations, list)
    if not observations_field_valid:
        observations = []
    valid_observations = [item for item in observations if isinstance(item, dict)]
    manifests = [
        item.get("surface_manifest") for item in valid_observations
        if isinstance(item.get("surface_manifest"), dict)
    ]
    pagination_incomplete = (
        isinstance(scan_result, dict) and (scan_result.get("inventory_truncated") is True
        or scan_result.get("pagination_complete") is False
        or scan_result.get("cycle_complete") is False
        or scan_result.get("has_more") is True or bool(scan_result.get("next_cursor")))
    )
    malformed_inventory = (
        not observations_field_valid or len(valid_observations) != len(observations)
        or any(not isinstance(item.get("surface_manifest"), dict) for item in valid_observations)
        or any(not isinstance(manifest.get("endpoints"), list) for manifest in manifests)
        or any(not _endpoint_inventory_entry_valid(endpoint)
               for manifest in manifests if isinstance(manifest.get("endpoints"), list)
               for endpoint in manifest.get("endpoints", []))
        or pagination_incomplete
    )
    has_inventory = any(
        isinstance(manifest.get("endpoints"), list) and bool(manifest.get("endpoints"))
        for manifest in manifests
    )
    complete_empty_inventory = (
        bool(manifests) and not malformed_inventory and all(
            manifest.get("inventory_truncated") is False
            and manifest.get("pagination_complete", True) is True
            and manifest.get("cycle_complete", True) is True
            and isinstance(manifest.get("endpoints"), list)
            and not manifest.get("endpoints") for manifest in manifests
        )
    )
    no_scope_targets = (
        observations_field_valid and not observations and not pagination_incomplete
        and str((scan_result or {}).get("status") or "").upper() == "COMPLETED"
    )
    if not has_inventory:
        return {"status": "NO_ELIGIBLE_ENDPOINTS", "checks_run": 0, "results": [],
                "reportable_findings": 0, "coverage_complete": complete_empty_inventory,
                "candidate_endpoints": 0, "processed_endpoints": 0,
                "deferred_endpoints": 0, "next_offset": 0, "inventory_digest": "",
                "inventory_truncated": (malformed_inventory or any(manifest.get("inventory_truncated") is True for manifest in manifests)),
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
        len(manifest.get("endpoints", []))
        for manifest in manifests if isinstance(manifest.get("endpoints"), list)
    )
    inventory_truncated = (
        malformed_inventory or inventory_endpoint_count > 1000
        or any(
            manifest.get("inventory_truncated") is True
            or manifest.get("pagination_complete") is False
            or manifest.get("cycle_complete") is False
            or manifest.get("has_more") is True or bool(manifest.get("next_cursor"))
            for manifest in manifests
        )
    )
    # Some JavaScript-discovered routes have no statically provable HTTP
    # method. Before abandoning them, perform a bounded OPTIONS-only metadata
    # check under the same fresh scope/policy gate. Never guess GET/POST and
    # never send a request body. Only methods explicitly returned by Allow
    # can enter the ordinary validator inventory.
    method_discovery = []
    method_discovery_budget = min(12, max(0, limit))
    method_discovery_requests = 0
    method_discovery_blocked_hosts = set()
    for observation in valid_observations:
        manifest = observation.get("surface_manifest")
        if not isinstance(manifest, dict) or not isinstance(manifest.get("endpoints"), list):
            continue
        for endpoint in manifest["endpoints"]:
            if method_discovery_requests >= method_discovery_budget:
                break
            if not isinstance(endpoint, dict):
                continue
            raw_methods = endpoint.get("declared_methods")
            if isinstance(raw_methods, list) and any(str(value).strip() for value in raw_methods):
                continue
            if str(endpoint.get("source") or "").lower() != "javascript":
                continue
            raw_url = str(endpoint.get("url") or "").strip()
            try:
                parsed = urlsplit(raw_url)
                if (parsed.scheme.lower() != "https" or not parsed.hostname
                        or parsed.username or parsed.password
                        or parsed.port not in (None, 443)):
                    continue
            except ValueError:
                continue
            if parsed.hostname.lower().rstrip(".") in method_discovery_blocked_hosts:
                continue
            safe_url = urlunsplit(("https", parsed.netloc, parsed.path or "/", "", ""))
            matches = [
                asset for asset in assets
                if asset.eligible_for_submission and url_is_in_scope(safe_url, asset)
            ]
            if not matches:
                continue
            asset = max(matches, key=lambda item: len(str(item.identifier)))
            guard = ScopeAuthorizationGuard(
                program, asset, safe_url,
                required_permission="AUTOMATED_SCANNING_ALLOWED",
            )
            if not guard():
                method_discovery.append({
                    "url": safe_url, "status": "BLOCKED_SCANNER_POLICY_OR_SCOPE",
                    "proof_status": "NOT_PROVEN",
                })
                continue
            token = _ACTIVE_AUTHORIZATION_CHECK.set(guard)
            try:
                if method_discovery_requests:
                    time.sleep(max(MIN_DELAY, min(float(delay), 10.0)))
                response = _request(safe_url, method="OPTIONS")
            finally:
                _ACTIVE_AUTHORIZATION_CHECK.reset(token)
            method_discovery_requests += 1
            status = response.get("status")
            if status is None and response.get("authorization_revoked") is not True:
                # No HTTP response at all (DNS/TLS/connection failure):
                # this host cannot answer OPTIONS either. Block further
                # discovery to it this pass, mirroring the 403 breaker
                # below, instead of spending the discovery budget on it.
                method_discovery_blocked_hosts.add(parsed.hostname.lower().rstrip("."))
                method_discovery.append({
                    "url": safe_url, "status": "HOST_TRANSPORT_UNREACHABLE",
                    "http_status": None, "proof_status": "NOT_PROVEN",
                })
                continue
            if status == 403:
                method_discovery_blocked_hosts.add(parsed.hostname.lower().rstrip("."))
                method_discovery.append({
                    "url": safe_url, "status": "ACCESS_DENIED",
                    "http_status": 403, "proof_status": "NOT_PROVEN",
                })
                continue
            if status in {429, 503}:
                method_discovery.append({
                    "url": safe_url, "status": "RATE_LIMITED",
                    "http_status": status, "proof_status": "NOT_PROVEN",
                })
                break
            allow_header = str((response.get("headers") or {}).get("Allow") or "")
            advertised = {
                method.strip().upper() for method in allow_header.split(",")
                if method.strip()
            }
            safe_methods = sorted(advertised.intersection({"GET", "HEAD", "OPTIONS"}))
            if safe_methods:
                endpoint["declared_methods"] = safe_methods
                endpoint["method_discovery"] = "OPTIONS_ALLOW_HEADER"
                method_discovery.append({
                    "url": safe_url, "status": "SAFE_METHODS_CONFIRMED",
                    "methods": safe_methods, "http_status": status,
                    "proof_status": "NOT_PROVEN",
                })
            else:
                method_discovery.append({
                    "url": safe_url, "status": "NO_SAFE_METHOD_ADVERTISED",
                    "http_status": status, "proof_status": "NOT_PROVEN",
                })
        if method_discovery_requests >= method_discovery_budget:
            break

    inventory_skips = []
    for observation in valid_observations:
        manifest = observation.get("surface_manifest")
        if not isinstance(manifest, dict) or not isinstance(manifest.get("endpoints"), list):
            continue
        for endpoint in manifest.get("endpoints", []):
            if not isinstance(endpoint, dict):
                continue
            url = str(endpoint.get("url") or "").strip()
            try:
                parsed = urlsplit(url)
                port = parsed.port
            except (TypeError, ValueError):
                continue
            scheme = parsed.scheme.lower()
            if (scheme not in {"https", "http"} or not parsed.hostname
                    or "@" in parsed.netloc or parsed.username or parsed.password
                    or port not in (None, 443 if scheme == "https" else 80)):
                continue
            safe_url = urlunsplit((scheme, parsed.netloc, parsed.path or "/", "", ""))
            matches = [asset for asset in assets if asset.eligible_for_submission and url_is_in_scope(safe_url, asset)]
            if not matches:
                continue
            asset = max(matches, key=lambda item: len(str(item.identifier)))
            raw_methods = endpoint.get("declared_methods")
            # Missing/non-list methods are also "method unknown": disposition
            # them explicitly below instead of dropping the endpoint silently.
            # (Entry validity still flags such rows as malformed inventory,
            # so coverage stays blocked on both paths.)
            methods = (
                {str(method).strip().upper() for method in raw_methods if str(method).strip()}
                if isinstance(raw_methods, list) else set()
            )
            read_only_graphql_post = "POST" in methods and ("graphql" in parsed.path.lower() or parsed.path.lower().endswith("/gql"))
            unsupported_methods = sorted(
                method for method in methods
                if method not in {"GET", "HEAD", "OPTIONS"}
                and not (method == "POST" and read_only_graphql_post)
            )
            if scheme == "http" and methods and any(
                asset.asset_type == "DOMAIN" and asset.eligible_for_submission
                and url_is_in_scope(safe_url, asset)
                for asset in assets
            ):
                # _safe_endpoints maps this domain-scoped route to the HTTPS
                # origin above; do not report the HTTP observation as a dead end.
                # Method-less routes are not mapped (no safe method exists to
                # send), so they fall through to an explicit skip row below.
                continue
            if scheme != "https":
                skip_status = "SKIPPED_UNSUPPORTED_SCHEME"
                skip_reason = "The generic validator requires HTTPS; no HTTP request was sent."
            elif not methods:
                skip_status = "SKIPPED_METHOD_UNKNOWN"
                skip_reason = ("No HTTP method could be established for this route "
                               "(bounded OPTIONS discovery, when attempted, advertised no "
                               "safe method); no method was guessed and no request was "
                               "sent to this endpoint.")
            elif unsupported_methods:
                skip_status = "SKIPPED_UNSAFE_METHODS"
                skip_reason = "Non-read-only methods require a separately authorized researcher-owned fixture workflow; they were not sent."
            else:
                continue
            inventory_skips.append({
                "url": safe_url, "scope_reference": str(asset.scope_reference),
                "check": "UNTESTED_METHOD_BOUNDARY", "status": skip_status,
                "methods_not_run": unsupported_methods, "reason": skip_reason,
                "proof_status": "NOT_PROVEN",
            })
    all_endpoints = _safe_endpoints(scan_result, assets, 1000)
    inventory_diagnostics = _inventory_skip_diagnostics(
        inventory_skips, manifests, malformed_inventory, inventory_endpoint_count,
        len(all_endpoints),
    )
    if not all_endpoints:
        return {"status": "NO_SAFE_METHOD_ENDPOINTS", "checks_run": 0,
                "results": inventory_skips + method_discovery,
                "reportable_findings": 0, "coverage_complete": False,
                "candidate_endpoints": inventory_endpoint_count, "safe_candidate_endpoints": 0,
                "skipped_method_endpoints": len(inventory_skips),
                **inventory_diagnostics,
                "processed_endpoints": 0, "deferred_endpoints": 0,
                "next_offset": 0, "inventory_digest": "",
                "inventory_truncated": inventory_truncated,
                "cycle_complete": inventory_endpoint_count > 0 and not inventory_truncated}
    inventory_digest = hashlib.sha256("\n".join(
        str(row["scope_reference"]) + "|" + str(row["url"]) for row in all_endpoints
    ).encode("utf-8")).hexdigest()
    total_endpoints = len(all_endpoints)
    try:
        offset = max(0, int(start_offset or 0))
    except (TypeError, ValueError):
        offset = 0
    if cursor_digest and cursor_digest != inventory_digest:
        offset = 0
    if total_endpoints:
        offset %= total_endpoints
    else:
        offset = 0
    endpoints = all_endpoints[offset:offset + limit]
    results, requests = list(inventory_skips) + list(method_discovery), method_discovery_requests
    adapters_run: set[str] = set()
    processed_endpoints = 0
    # Per-pass request pacing remains bounded. The endpoint cursor below resumes
    # at the first endpoint that could not be fully processed.
    request_limit = max(REQUESTS_PER_ENDPOINT_BUDGET, min(limit * REQUESTS_PER_ENDPOINT_BUDGET, MAX_REQUESTS_PER_CYCLE))
    pause = max(MIN_DELAY, float(delay))

    def permitted(endpoint: dict, required_permission: str = "AUTOMATION_ALLOWED") -> bool:
        matches = [
            item for item in assets
            if item.scope_reference == endpoint["scope_reference"]
            and item.eligible_for_submission
            and url_is_in_scope(endpoint["url"], item)
        ]
        asset = max(matches, key=lambda item: len(str(item.identifier))) if matches else None
        if asset is None:
            return False
        authorization_check = ScopeAuthorizationGuard(
            program, asset, endpoint["url"], required_permission=required_permission,
        )
        _ACTIVE_AUTHORIZATION_CHECK.set(authorization_check)
        return authorization_check()

    last_request_at = 0.0
    def wait_for_request_slot() -> None:
        nonlocal last_request_at
        if last_request_at:
            remaining = pause - (time.monotonic() - last_request_at)
            if remaining > 0:
                time.sleep(remaining)

    # Per-host transport circuit breaker. A host that repeatedly fails
    # transport (no HTTP response: DNS/TLS/connection) cannot answer the
    # remaining checks either; after a bounded number of consecutive
    # failures its checks are deferred this pass without network requests
    # instead of burning the request budget and pass time retrying it.
    # Any HTTP response (even 403/404) resets the counter: the host is
    # reachable. Deferred checks keep their http_status=None rows, so the
    # pass stays honestly incomplete -- never claimed as tested.
    transport_failure_counts: dict[str, int] = {}
    transport_circuit_open_hosts: set[str] = set()

    def _transport_host(url: object) -> str:
        try:
            return (urlsplit(str(url or "")).hostname or "").lower().rstrip(".")
        except ValueError:
            return ""

    def _note_transport_outcome(host: str, response: dict) -> None:
        if not host or not isinstance(response, dict):
            return
        if response.get("status") is not None:
            transport_failure_counts[host] = 0
            return
        if response.get("authorization_revoked") is True:
            return
        count = transport_failure_counts.get(host, 0) + 1
        transport_failure_counts[host] = count
        if count >= HOST_TRANSPORT_FAILURE_THRESHOLD and host not in transport_circuit_open_hosts:
            transport_circuit_open_hosts.add(host)
            results.append({
                "host": host, "check": "HOST_TRANSPORT_DEFERRED",
                "status": "DEFERRED_HOST_TRANSPORT",
                "consecutive_transport_failures": count,
                "proof_status": "NOT_PROVEN",
                "note": "Host repeatedly failed transport (no HTTP response received); remaining checks to this host are deferred this pass without further network requests. Deferred, not tested.",
            })

    def paced_request(*args, **kwargs) -> dict:
        nonlocal last_request_at
        host = _transport_host(args[0] if args else kwargs.get("url"))
        if host in transport_circuit_open_hosts:
            return {"status": None, "error": "HostTransportCircuitOpen",
                    "body_bytes": 0, "host_circuit_open": True}
        wait_for_request_slot()
        response = _request(*args, **kwargs)
        last_request_at = time.monotonic()
        _note_transport_outcome(host, response)
        return response

    def paced_probe_cors(*args, **kwargs) -> dict:
        nonlocal last_request_at
        host = _transport_host(args[0] if args else kwargs.get("url"))
        if host in transport_circuit_open_hosts:
            return {"status": None, "error": "HostTransportCircuitOpen",
                    "observation": None, "host_circuit_open": True}
        wait_for_request_slot()
        response = probe_cors(*args, **kwargs)
        last_request_at = time.monotonic()
        _note_transport_outcome(host, response)
        return response

    rate_limited = False
    retry_after_seconds = 0
    request_budget_hit = False
    sensitive_path_hosts: set[str] = set()
    def budget_available() -> bool:
        nonlocal request_budget_hit
        if requests >= request_limit:
            request_budget_hit = True
            return False
        return True
    for endpoint in endpoints:
        if not budget_available():
            break
        url = endpoint["url"]
        hints = {str(value).strip().lower() for value in endpoint.get("class_hints", [])}
        methods = {str(value).strip().upper() for value in endpoint.get("declared_methods", [])}
        can_get = "GET" in methods
        can_head = bool(methods.intersection({"GET", "HEAD"}))
        can_post = "POST" in methods
        # The basic endpoint pass is scanner activity. Keep it available to
        # programs that explicitly permit automated scanning, while every
        # payload/canary or state-adjacent check below still requires the
        # broader AUTOMATION_ALLOWED permission at its own request boundary.
        if not permitted(endpoint, "AUTOMATED_SCANNING_ALLOWED"):
            # Do not advance the durable endpoint cursor on a policy/scope
            # recheck failure. It is deferred work, not completed coverage.
            results.append({"url": url, "status": "BLOCKED_SCANNER_POLICY_OR_SCOPE"})
            break

        active_allowed = permitted(endpoint)
        if not active_allowed:
            results.append({
                "url": url, "check": "ACTIVE_VALIDATION_POLICY_GATE",
                "status": "BLOCKED_SCANNER_POLICY_OR_SCOPE",
                "required_permission": "AUTOMATION_ALLOWED",
                "proof_status": "NOT_PROVEN",
            })

        # OpenAPI path templates are inventory, not literal request paths. They
        # can be exercised only through a configured researcher-owned synthetic
        # resource fixture that substitutes a real test identifier.
        if re.search(r"\{[^{}]+\}", urlsplit(url).path):
            auth_result = None
            if _has_auth_fixture_hint(endpoint) and can_get:
                if not active_allowed:
                    auth_result = {"status": "BLOCKED_SCANNER_POLICY_OR_SCOPE", "proof_status": "NOT_PROVEN"}
                elif requests + 4 <= request_limit:
                    wait_for_request_slot()
                    auth_result = _run_owned_auth_fixture(program, endpoint)
                    if auth_result is not None:
                        adapters_run.add("owned_synthetic_authorization")
                    last_request_at = time.monotonic()
                else:
                    request_budget_hit = True
                    auth_result = {"status": "SKIPPED_REQUEST_BUDGET", "proof_status": "NOT_PROVEN"}
                if auth_result:
                    results.append({"url": url, "check": "OWNED_SYNTHETIC_AUTHORIZATION", **auth_result})
                    if auth_result["status"] not in {
                        "FIXTURE_ENDPOINT_NOT_IN_DISCOVERED_INVENTORY",
                        "BLOCKED_FIXTURE_TEMPLATE", "SKIPPED_REQUEST_BUDGET",
                        "BLOCKED_MIXED_CREDENTIAL_SCOPE", "BLOCKED_SCANNER_POLICY_OR_SCOPE",
                        "BLOCKED_IDENTITIES_NOT_CONFIGURED",
                    }:
                        requests += 4
            else:
                auth_result = {"status": "SKIPPED_NO_OWNED_FIXTURE", "proof_status": "NOT_PROVEN"}
                results.append({"url": url, "check": "OWNED_SYNTHETIC_AUTHORIZATION", **auth_result})
            results.append({
                "url": url, "check": "OPENAPI_PATH_TEMPLATE",
                "status": auth_result["status"] if auth_result else "SKIPPED_NO_OWNED_FIXTURE",
                "proof_status": "NOT_PROVEN",
                "note": "Literal path placeholders are never requested as concrete target URLs.",
            })
            if request_budget_hit:
                break
            processed_endpoints += 1
            continue
        # 0. Passive HTTP security posture: one HEAD request only. This helps
        # identify cache, framing, and file-response review candidates without
        # downloading a response body or changing application state.
        if can_head and budget_available() and permitted(endpoint, "AUTOMATED_SCANNING_ALLOWED"):
            head = paced_request(url, method="HEAD", timeout=6)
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

        # Wordlist paths get a bounded, unauthenticated GET as well as HEAD.
        # The response body is discarded; redirects are never followed.
        if (can_get and endpoint.get("wordlist_candidate") is True and budget_available()
                and permitted(endpoint, "AUTOMATED_SCANNING_ALLOWED")):
            discovered = paced_request(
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
        if active_allowed and can_head and budget_available() and permitted(endpoint):
            host_probe = paced_request(url, method="HEAD", timeout=6, headers={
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

        # 0c. Cache-deception suffix differential for routes whose path is
        # explicitly account/private-looking. HEAD only, no cookies or body, and
        # a unique no-store request. A cache header difference is a lead only.
        private_route = re.search(
            r"/(?:account|accounts|profile|profiles|dashboard|settings|billing|invoices?|orders?|private)(?:/|$)",
            urlsplit(url).path, re.IGNORECASE,
        )
        if active_allowed and private_route and can_head and budget_available() and permitted(endpoint):
            parsed_private = urlsplit(url)
            suffix_path = parsed_private.path.rstrip("/") + ".css"
            suffix_url = urlunsplit((parsed_private.scheme, parsed_private.netloc, suffix_path, "", ""))
            suffix_probe = paced_request(suffix_url, method="HEAD", timeout=6, headers={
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

        # Push-token registration is a state-changing POST and has no verified
        # rollback in this worker. Record the gap; never create a token record.
        if "push_token_registration" in hints:
            results.append({
                "check": "PUSH_TOKEN_REGISTRATION_BOUNDARY",
                "status": "SKIPPED_UNSAFE_STATE_CHANGE",
                "proof_status": "NOT_PROVEN",
                "reason": "Requires a reversible researcher-owned fixture and verified cleanup; no POST sent.",
            })
        # 1. CORS preflight: safe OPTIONS, no credentials or request body.
        # Re-fetch current scope immediately before this separate network action.
        if budget_available() and permitted(endpoint, "AUTOMATED_SCANNING_ALLOWED"):
            cors = paced_probe_cors(url, timeout=8, authorization_check=_ACTIVE_AUTHORIZATION_CHECK.get())
            adapters_run.add("cors_preflight")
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
        for param in (endpoint["query_parameter_names"][:2] if can_get else []):
            if not budget_available():
                break
            if not active_allowed or not permitted(endpoint):
                break
            marker = safe_payload_marker("reflected-input-unique-marker", "H350-XSS-REFLECT") + "-" + secrets.token_hex(6)
            parsed = urlsplit(url)
            query = urlencode({param: marker})
            test_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, query, ""))
            observed = paced_request(test_url)
            adapters_run.add("reflected_input_canary")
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
                    "reflection_contexts": _reflection_contexts(body, marker),
                "body_sha256": observed.get("body_sha256")
                or __import__("hashlib").sha256(body.encode()).hexdigest(),
                "status": "REFLECTION_ONLY" if reflected else "NOT_OBSERVED",
                "proof_status": "NOT_PROVEN",
                "note": "No browser execution was attempted; reflection is not XSS proof. reflection_contexts is triage metadata describing where the inert marker landed in the returned HTML.",
            })
        if rate_limited:
            break

        # 2b. SQL syntax-error differential with negative controls. For each
        # of the first two observed query parameters, the same inert marker
        # is sent without the quote (control) and with one appended quote.
        # A database-error signature counts as a signal only when it appears
        # in the quote response but NOT in the control response, so errors
        # that any malformed input triggers (parameter validation, generic
        # framework pages) are not misattributed to the quote. A detected
        # signal is repeated once with a fresh marker pair and must reproduce.
        # Sibling parameters are preserved by name (empty values; observed
        # values are never retained or replayed). No boolean extraction,
        # time delay, stacked query, write, or data retrieval is attempted.
        # Server errors are signals, never proof.
        if active_allowed and can_get and endpoint["query_parameter_names"] and budget_available():
            all_param_names = list(endpoint["query_parameter_names"])
            for param in all_param_names[:2]:
                if rate_limited or request_budget_hit:
                    break
                if not budget_available() or not permitted(endpoint):
                    break
                marker = safe_payload_marker("sql-input-error-observation", "H350-SQL-CANARY") + "-" + secrets.token_hex(6)
                control = paced_request(_canary_query_url(url, param, marker, all_param_names))
                adapters_run.add("sql_syntax_error_canary")
                requests += 1
                retry_after_seconds = _retry_after_seconds(control)
                if retry_after_seconds:
                    rate_limited = True
                    results.append({"url": url, "check": "RATE_LIMIT_GUARD",
                                    "status": "RATE_LIMITED_STOP", "http_status": control.get("status"),
                                    "retry_after_seconds": retry_after_seconds})
                    break
                control_had_body = "body" in control
                control_body = control.pop("body", "")
                control_signal = _sql_error_signature(control_body)
                control_conclusive = _conclusive_response(control, control_had_body)
                control_truncated = control.get("body_truncated") is True
                truncated_any = control_truncated
                if requests >= request_limit:
                    request_budget_hit = True
                    results.append({
                        "url": url, "scope_reference": endpoint["scope_reference"],
                        "check": "SQL_SYNTAX_ERROR_CANARY", "parameter": param,
                        "status": "SKIPPED_REQUEST_BUDGET",
                        "control_http_status": control.get("status"),
                        "control_database_error_signal": control_signal,
                        "control_body_bytes": len(control_body),
                        "response_truncated": truncated_any,
                        "proof_status": "NOT_PROVEN", "data_extracted": False,
                        "note": "Negative control sent; request budget exhausted before the quote perturbation.",
                    })
                    break
                observed = paced_request(_canary_query_url(url, param, marker + "'", all_param_names))
                requests += 1
                retry_after_seconds = _retry_after_seconds(observed)
                if retry_after_seconds:
                    rate_limited = True
                    results.append({"url": url, "check": "RATE_LIMIT_GUARD",
                                    "status": "RATE_LIMITED_STOP", "http_status": observed.get("status"),
                                    "retry_after_seconds": retry_after_seconds})
                    break
                quote_had_body = "body" in observed
                body = observed.pop("body", "")
                quote_truncated = observed.get("body_truncated") is True
                truncated_any = truncated_any or quote_truncated
                quote_conclusive = _conclusive_response(observed, quote_had_body)
                # A truncated or status-less response cannot support
                # attribution: a truncated control may hide a signature past
                # the captured limit, fabricating a differential.
                raw_differential = bool(_sql_error_signature(body) and not control_signal)
                signature_pattern = raw_differential
                attribution_conclusive = control_conclusive and quote_conclusive
                differential = bool(raw_differential and attribution_conclusive)
                repetitions = 1
                confirmed = differential
                repeat_control_truncated = None
                repeat_quote_truncated = None
                repeat_control_status = None
                repeat_quote_status = None
                if differential:
                    if requests + 2 > request_limit:
                        request_budget_hit = True
                        results.append({
                            "url": url, "scope_reference": endpoint["scope_reference"],
                            "check": "SQL_SYNTAX_ERROR_CANARY", "parameter": param,
                            "status": "SKIPPED_REQUEST_BUDGET",
                            "control_http_status": control.get("status"),
                            "control_database_error_signal": control_signal,
                            "control_body_bytes": len(control_body),
                            "quote_body_bytes": len(body),
                            "response_truncated": truncated_any,
                            "proof_status": "NOT_PROVEN", "data_extracted": False,
                            "note": "Differential detected but request budget exhausted before the confirmation repetition.",
                        })
                        break
                    repeat_marker = safe_payload_marker("sql-input-error-observation", "H350-SQL-CANARY") + "-" + secrets.token_hex(6)
                    repeat_control = paced_request(_canary_query_url(url, param, repeat_marker, all_param_names))
                    requests += 1
                    retry_after_seconds = _retry_after_seconds(repeat_control)
                    if retry_after_seconds:
                        rate_limited = True
                        results.append({"url": url, "check": "RATE_LIMIT_GUARD",
                                        "status": "RATE_LIMITED_STOP", "http_status": repeat_control.get("status"),
                                        "retry_after_seconds": retry_after_seconds})
                        break
                    repeat_control_had_body = "body" in repeat_control
                    repeat_control_body = repeat_control.pop("body", "")
                    repeat_control_truncated = repeat_control.get("body_truncated") is True
                    truncated_any = truncated_any or repeat_control_truncated
                    repeat_control_conclusive = _conclusive_response(
                        repeat_control, repeat_control_had_body)
                    repeat_control_status = repeat_control.get("status")
                    if requests >= request_limit:
                        request_budget_hit = True
                        results.append({
                            "url": url, "scope_reference": endpoint["scope_reference"],
                            "check": "SQL_SYNTAX_ERROR_CANARY", "parameter": param,
                            "status": "SKIPPED_REQUEST_BUDGET",
                            "control_http_status": control.get("status"),
                            "control_database_error_signal": control_signal,
                            "control_body_bytes": len(control_body),
                            "quote_body_bytes": len(body),
                            "response_truncated": truncated_any,
                            "proof_status": "NOT_PROVEN", "data_extracted": False,
                            "note": "Confirmation repetition control sent; request budget exhausted before its quote perturbation.",
                        })
                        break
                    repeat_observed = paced_request(_canary_query_url(url, param, repeat_marker + "'", all_param_names))
                    requests += 1
                    retry_after_seconds = _retry_after_seconds(repeat_observed)
                    if retry_after_seconds:
                        rate_limited = True
                        results.append({"url": url, "check": "RATE_LIMIT_GUARD",
                                        "status": "RATE_LIMITED_STOP", "http_status": repeat_observed.get("status"),
                                        "retry_after_seconds": retry_after_seconds})
                        break
                    repeat_quote_had_body = "body" in repeat_observed
                    repeat_body = repeat_observed.pop("body", "")
                    repeat_quote_truncated = repeat_observed.get("body_truncated") is True
                    truncated_any = truncated_any or repeat_quote_truncated
                    repeat_quote_conclusive = _conclusive_response(
                        repeat_observed, repeat_quote_had_body)
                    repeat_quote_status = repeat_observed.get("status")
                    repetitions = 2
                    signature_pattern = bool(
                        differential and _sql_error_signature(repeat_body)
                        and not _sql_error_signature(repeat_control_body))
                    attribution_conclusive = bool(
                        attribution_conclusive and repeat_control_conclusive
                        and repeat_quote_conclusive)
                    confirmed = bool(signature_pattern and attribution_conclusive)
                if confirmed:
                    row_status = "ERROR_SIGNAL_ONLY"
                elif truncated_any or not attribution_conclusive:
                    # Any incomplete response needed for attribution makes the
                    # differential inconclusive, whether or not a signature
                    # appeared in the captured portion. A truncated/status-less
                    # pair is never a completed negative test.
                    row_status = "INCONCLUSIVE_TRUNCATED" if truncated_any else "INCONCLUSIVE_RESPONSE"
                else:
                    row_status = "NOT_OBSERVED"
                results.append({
                    "url": url, "scope_reference": endpoint["scope_reference"],
                    "check": "SQL_SYNTAX_ERROR_CANARY", "parameter": param,
                    "http_status": observed.get("status"), "response_truncated": truncated_any,
                    "control_http_status": control.get("status"),
                    "control_database_error_signal": control_signal,
                    "control_response_truncated": control_truncated,
                    "quote_response_truncated": quote_truncated,
                    "confirmation_control_response_truncated": repeat_control_truncated,
                    "confirmation_quote_response_truncated": repeat_quote_truncated,
                    "confirmation_control_http_status": repeat_control_status,
                    "confirmation_quote_http_status": repeat_quote_status,
                    "control_body_bytes": len(control_body),
                    "quote_body_bytes": len(body),
                    "database_error_signal": confirmed,
                    "repetitions": repetitions,
                    "status": row_status,
                    "proof_status": "NOT_PROVEN", "data_extracted": False,
                    "note": "Quote perturbation compared against an identical no-quote negative control (siblings preserved by name); a detected signature must reproduce with a fresh marker pair. Truncated or status-less responses make attribution inconclusive and never produce a signal. No boolean/time-based extraction or mutation.",
                })
            if rate_limited:
                break

        # 2c. Server-side template arithmetic canary. One inert expression is
        # sent only to an observed parameter; no file, object, environment,
        # or command access is attempted.
        if active_allowed and can_get and endpoint["query_parameter_names"] and budget_available():
            param = endpoint["query_parameter_names"][0]
            if permitted(endpoint):
                expression = safe_payload_marker("ssti-arithmetic-marker", "{{7*7}}")
                expected = _expected_inert_expression_result(expression)
                test_url = _canary_query_url(
                    url, param, expression, list(endpoint["query_parameter_names"]))
                observed = paced_request(test_url)
                adapters_run.add("template_expression_canary")
                requests += 1
                retry_after_seconds = _retry_after_seconds(observed)
                if retry_after_seconds:
                    rate_limited = True
                    results.append({"url": url, "check": "RATE_LIMIT_GUARD",
                                    "status": "RATE_LIMITED_STOP", "http_status": observed.get("status"),
                                    "retry_after_seconds": retry_after_seconds})
                    break
                body = observed.pop("body", "")
                evaluated = bool(expected) and expected in body and expression not in body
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
            if rate_limited:
                break

        # 3. Redirect parameter check. Prefer a unique researcher-owned callback
        # destination so only this verified signal can feed the SSRF chain.
        # Without callback ownership, retain the inert .invalid canary but never
        # reuse that redirector in an active chain.
        redirect_params = ([p for p in endpoint["query_parameter_names"]
                            if p.lower() in REDIRECT_PARAMS][:1] if can_get else [])
        for param in redirect_params:
            if not active_allowed or not budget_available() or not permitted(endpoint):
                break
            callback_template = os.getenv("H350_SSRF_CALLBACK_URL_TEMPLATE", "").strip()
            callback_token = secrets.token_urlsafe(18)
            # The callback destination is resolved and validated (public
            # HTTPS only, via safe_http) before it is embedded in the single
            # bounded request. Unsafe templates are never sent: the inert
            # .invalid canary is used instead. Hunter350 itself never
            # connects to the callback destination and never follows the
            # redirect, so no second, unpinned resolution of the callback
            # occurs on this path; the outbound target request goes through
            # paced_request/_request/safe_https_opener, which pins the
            # target connection to its validated IP.
            (callback_destination, callback_host,
             callback_validation_status) = _validated_callback_destination(
                callback_template, callback_token)
            fallback_destination = safe_payload_marker(
                "open-redirect-owned-invalid-destination", "https://hunter350.invalid/"
            )
            permitted_host = callback_host or (
                urlsplit(fallback_destination).hostname or "hunter350.invalid"
            ).lower().rstrip(".")
            destination = callback_destination or fallback_destination
            parsed = urlsplit(url)
            test_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path,
                                   urlencode({param: destination}), ""))
            observed = paced_request(test_url)
            adapters_run.add("open_redirect_canary")
            requests += 1
            retry_after_seconds = _retry_after_seconds(observed)
            if retry_after_seconds:
                rate_limited = True
                results.append({"url": url, "check": "RATE_LIMIT_GUARD",
                                "status": "RATE_LIMITED_STOP", "http_status": observed.get("status"),
                                "retry_after_seconds": retry_after_seconds})
                break
            location = str((observed.get("headers") or {}).get("Location") or "")
            try:
                status_code = int(observed.get("status"))
            except (TypeError, ValueError):
                status_code = None
            # A redirect observation counts only for a 3xx response whose
            # Location strictly matches the one permitted origin (the
            # validated callback host, or the inert .invalid fallback).
            # Userinfo, non-default ports, fragments, malformed values, and
            # unrelated hosts are rejected. The redirect is never followed,
            # so loops/excessive redirects cannot amplify requests.
            location_valid, _resolved_location = (
                _strict_redirect_location(location, url, permitted_host)
                if location else (False, None)
            )
            external = bool(location_valid and status_code is not None
                            and 300 <= status_code < 400)
            owned_destination = bool(
                callback_destination and external and callback_token in location
            )
            if status_code is None:
                location_validation_status = "INCONCLUSIVE_NETWORK_FAILURE"
            elif not location:
                location_validation_status = "NOT_OBSERVED"
            elif owned_destination:
                location_validation_status = "VALIDATED_OWNED_CALLBACK"
            elif external:
                location_validation_status = "VALIDATED_EXTERNAL_DESTINATION"
            else:
                location_validation_status = "REJECTED_UNSAFE_DESTINATION"
            results.append({
                "url": url, "scope_reference": endpoint["scope_reference"],
                "check": "OPEN_REDIRECT_CANARY", "parameter": param,
                "http_status": observed.get("status"),
                "response_truncated": observed.get("body_truncated") is True,
                "external_location": external,
                "redirector_destination_owned": owned_destination,
                "status": ("REDIRECT_SIGNAL_OWNED_CALLBACK" if owned_destination
                           else ("REDIRECT_SIGNAL" if external else "NOT_OBSERVED")),
                "proof_status": "NOT_PROVEN", "redirects_followed": False,
                "callback_validation_status": callback_validation_status,
                "callback_host": permitted_host,
                "location_validation_status": location_validation_status,
                "callback_token_sha256": (
                    hashlib.sha256(callback_token.encode()).hexdigest()
                    if owned_destination else ""
                ),
            })
        if rate_limited:
            break

        # 4. GraphQL read-only query. Never issue mutations or introspection.
        path = urlsplit(url).path.lower()
        if active_allowed and ("graphql" in path or path.endswith("/gql")) and can_post and budget_available() and permitted(endpoint):
            payload = json.dumps({"query": "query Hunter350Probe { __typename }"}).encode()
            observed = paced_request(url, method="POST", body=payload,
                                headers={"Content-Type": "application/json"})
            adapters_run.add("graphql_read_only")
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

        # 5. Researcher-owned authorization fixture. No fixture is created, guessed,
        # or requested from the target; configured synthetic fixture is reused.
        if (
            (_has_auth_fixture_hint(endpoint)
             or any(h in {"authorization", "authentication", "api_exposure", "idor"}
                    for h in endpoint["class_hints"]))
            and active_allowed and permitted(endpoint)
        ):
            if requests + 4 <= request_limit:
                wait_for_request_slot()
                auth_result = _run_owned_auth_fixture(program, endpoint)
                if auth_result is not None:
                    adapters_run.add("owned_synthetic_authorization")
                last_request_at = time.monotonic()
            else:
                request_budget_hit = True
                auth_result = {"status": "SKIPPED_REQUEST_BUDGET",
                               "proof_status": "NOT_PROVEN"}
            if auth_result:
                results.append({"url": url, "check": "OWNED_SYNTHETIC_AUTHORIZATION", **auth_result})
                if auth_result["status"] not in {
                    "FIXTURE_ENDPOINT_NOT_IN_DISCOVERED_INVENTORY",
                    "BLOCKED_FIXTURE_TEMPLATE", "SKIPPED_REQUEST_BUDGET",
                    "BLOCKED_MIXED_CREDENTIAL_SCOPE", "BLOCKED_SCANNER_POLICY_OR_SCOPE",
                    "BLOCKED_IDENTITIES_NOT_CONFIGURED",
                }:
                    requests += 4
            else:
                results.append({
                    "url": url, "check": "OWNED_SYNTHETIC_AUTHORIZATION",
                    "status": "SKIPPED_NO_OWNED_FIXTURE",
                    "proof_status": "NOT_PROVEN",
                })

        # 6. Sensitive-path exposure probe (once per host per pass). GET-only,
        # bounded path list; bodies are inspected transiently for structural
        # markers and never retained (status/size/hash/booleans only). A
        # signal is a lead for the evidence gate, never a proven finding.
        endpoint_host = (urlsplit(url).hostname or "").lower()
        if (
            can_get and endpoint_host and endpoint_host not in sensitive_path_hosts
            and active_allowed and permitted(endpoint)
        ):
            sensitive_path_hosts.add(endpoint_host)
            adapters_run.add("sensitive_path_exposure")
            for probe_url in _sensitive_path_urls(url):
                if not budget_available():
                    break
                observed = paced_request(probe_url)
                requests += 1
                retry_after_seconds = _retry_after_seconds(observed)
                if retry_after_seconds:
                    rate_limited = True
                    results.append({"url": probe_url, "check": "RATE_LIMIT_GUARD",
                                    "status": "RATE_LIMITED_STOP",
                                    "http_status": observed.get("status"),
                                    "retry_after_seconds": retry_after_seconds})
                    break
                body = observed.pop("body", "") if isinstance(observed, dict) else ""
                probe_headers = observed.get("headers") or {}
                content_type = str(probe_headers.get("Content-Type") or "")
                probe_path = urlsplit(probe_url).path
                signal, marker = _sensitive_path_signal(
                    probe_path, observed.get("status"), content_type, body)
                results.append({
                    "url": probe_url, "scope_reference": endpoint["scope_reference"],
                    "check": "SENSITIVE_PATH_EXPOSURE", "path": probe_path,
                    "http_status": observed.get("status"),
                    "content_type": content_type[:120],
                    "body_bytes": len(body.encode("utf-8", errors="ignore")),
                    "body_sha256": (observed.get("body_sha256")
                                    or hashlib.sha256(body.encode()).hexdigest()) if body else "",
                    "signal_marker": marker,
                    "status": "EXPOSURE_SIGNAL" if signal else "NOT_OBSERVED",
                    "proof_status": "NOT_PROVEN", "redirects_followed": False,
                })
            if rate_limited:
                break

        # If the request budget was reached while this endpoint was being
        # processed, leave its cursor in place so the next worker cycle retries it
        # with a fresh per-pass budget. This may repeat safe reads, never skip them.
        if request_budget_hit:
            break
        processed_endpoints += 1

    from .application_intelligence import enrich_results
    results = enrich_results(results)
    next_offset = offset + processed_endpoints
    cycle_complete = next_offset >= total_endpoints
    if cycle_complete:
        next_offset = 0
    deferred_endpoint_count = max(0, total_endpoints - processed_endpoints - offset)
    request_budget_exhausted = request_budget_hit
    scope_or_budget_skips = any(
        str(row.get("status") or "").upper() in {
            "SKIPPED_SCOPE_OR_REQUEST_BUDGET", "SKIPPED_REQUEST_BUDGET",
            "BLOCKED_SCANNER_POLICY_OR_SCOPE",
            "SKIPPED_NO_OWNED_FIXTURE", "BLOCKED_IDENTITIES_NOT_CONFIGURED",
            "FIXTURE_ENDPOINT_NOT_IN_DISCOVERED_INVENTORY",
            "BLOCKED_FIXTURE_TEMPLATE", "AUTH_VALIDATOR_ERROR", "RATE_LIMITED_STOP",
            "BLOCKED_MIXED_CREDENTIAL_SCOPE", "SKIPPED_UNSAFE_STATE_CHANGE",
            "SKIPPED_UNSAFE_METHODS", "SKIPPED_UNSUPPORTED_SCHEME",
            "SKIPPED_METHOD_UNKNOWN",
        } or str(row.get("status") or "").upper().startswith("AUTH_VALIDATOR_ERROR_")
        for row in results
    )
    response_incomplete = any(
        row.get("response_truncated") is True or row.get("body_truncated") is True
        or ("http_status" in row and row.get("http_status") is None)
        or ("control_http_status" in row and row.get("control_http_status") is None)
        or ("confirmation_control_http_status" in row
            and row.get("confirmation_control_http_status") is None
            and row.get("confirmation_control_response_truncated") is not None)
        or ("confirmation_quote_http_status" in row
            and row.get("confirmation_quote_http_status") is None
            and row.get("confirmation_quote_response_truncated") is not None)
        or str(row.get("status") or "").upper().startswith("INCONCLUSIVE")
        for row in results if isinstance(row, dict)
    )
    coverage_complete = (
        cycle_complete and not inventory_truncated and not request_budget_exhausted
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
        "candidate_endpoints": inventory_endpoint_count,
        "safe_candidate_endpoints": total_endpoints,
        "skipped_method_endpoints": len(inventory_skips),
        **inventory_diagnostics,
        "processed_endpoints": processed_endpoints,
        "deferred_endpoints": deferred_endpoint_count,
        "inventory_digest": inventory_digest,
        "start_offset": offset,
        "next_offset": next_offset,
        "cycle_complete": cycle_complete,
        "inventory_truncated": inventory_truncated,
        "request_budget": request_limit,
        "request_budget_exhausted": request_budget_exhausted,
        "response_incomplete": response_incomplete,
        "rate_limited": rate_limited,
        "retry_after_seconds": retry_after_seconds,
        "reportable_findings": "Evidence pipeline only; observations/hypotheses are not reportable",
        "adapters": [name for name in LIVE_CHECK_ADAPTERS if name in adapters_run],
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
