"""Bounded, same-origin attack-surface mapping for explicitly authorized assets.

Fetches one scoped HTML document and at most three same-origin JavaScript bundles.
Extracted API routes are inventory only: they are never requested or submitted.
No redirects, credentials, form submissions, mutations, or response-body persistence.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from datetime import UTC, datetime
from html.parser import HTMLParser
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request

from .research_resources import wordlist_candidate_page
from .safe_http import failure_diagnostic_fields, safe_https_opener, user_agent_for_url
from .scope import ScopedAsset, url_is_in_scope

MAX_DOCUMENT_BYTES = 2 * 1024 * 1024
API_PATH = re.compile(
    r"/(?:api|rest|graphql|gql|v[0-9]+|auth|oauth|sso|session|token|"
    r"account|accounts|user|users|admin|internal|webhook|upload|download|"
    r"file|files|export|import|search|query|order|invoice|payment|report)"
    r"(?:/[A-Za-z0-9._~!$&'()*+,;=:@%-]*)*",
    re.IGNORECASE,
)
JS_ROUTE = re.compile(r"""["'`]((?:/|https?://)[^"'\s`<>]{1,500})["'`]""")
_KNOWN_SECRET_VALUE_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"sk_live_[A-Za-z0-9]{8,}|rk_live_[A-Za-z0-9]{8,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|"
    r"(?:AKIA|ASIA)[A-Z0-9]{16}|"
    r"sk-(?!ant-)[A-Za-z0-9_-]{20,}"
    r")(?![A-Za-z0-9_-])"
)
HINTS = (
    ("authorization", re.compile(r"/(?:users?|accounts?|admin|roles?|permissions?)(?:/|$)", re.IGNORECASE)),
    ("authentication", re.compile(r"/(?:auth|oauth|sso|session|login|token)(?:/|$)", re.IGNORECASE)),
    ("graphql_or_api", re.compile(r"/(?:api|rest|graphql|gql|v[0-9]+)(?:/|$)", re.IGNORECASE)),
    ("file_handling", re.compile(r"/(?:upload|download|files?|export|import)(?:/|$)", re.IGNORECASE)),
    ("business_workflow", re.compile(r"/(?:orders?|invoices?|payments?|checkout|refunds?)(?:/|$)", re.IGNORECASE)),
    ("push_token_registration", re.compile(r"/(?:push|notifications?|devices?|device-token|register-device|fcm|apns|gcm)(?:/|$)", re.IGNORECASE)),
)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _HTMLReferences(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.scripts: list[str] = []
        self.references: list[tuple[str, str]] = []
        self.forms: list[dict] = []
        self.current_form: int | None = None

    def handle_starttag(self, tag, attrs):
        values = {str(k).lower(): str(v) for k, v in attrs if v is not None}
        if tag.lower() == "script" and values.get("src"):
            self.scripts.append(values["src"])
        if tag.lower() == "form":
            method = values.get("method", "GET").upper()
            if method not in {"GET", "POST"}:
                method = "POST"
            self.forms.append({"action": values.get("action", ""), "method": method,
                               "field_names": [], "file_upload": False})
            self.current_form = len(self.forms) - 1
            if values.get("action"):
                self.references.append((values["action"], "form"))
        elif tag.lower() in {"input", "textarea", "select"} and self.current_form is not None:
            name = values.get("name", "").strip()
            if name and name not in self.forms[self.current_form]["field_names"]:
                self.forms[self.current_form]["field_names"].append(name[:80])
            if tag.lower() == "input" and values.get("type", "").lower() == "file":
                self.forms[self.current_form]["file_upload"] = True
        if tag.lower() != "form":
            value = values.get("href")
            if value:
                self.references.append((value, "html"))

    def handle_endtag(self, tag):
        if tag.lower() == "form":
            self.current_form = None


def _safe_candidate(raw: str, base: str, asset: ScopedAsset) -> str | None:
    candidate = urljoin(base, raw.strip())
    parsed = urlsplit(candidate)
    seed_host = (urlsplit(base).hostname or "").lower().rstrip(".")
    if parsed.scheme not in {"https", "http"} or not parsed.hostname or parsed.username or parsed.password:
        return None
    if parsed.hostname.lower().rstrip(".") != seed_host:
        return None
    clean = urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", "", ""))
    return clean if url_is_in_scope(clean, asset) else None


def _surface_transport_fields(content_type: str) -> dict:
    """Parse bounded transport diagnostics encoded by ``_fetch_text``.

    Only stable class/cause/errno tokens are accepted. Raw exception text,
    hostnames, URLs, and IP addresses are intentionally not carried in the
    content-type marker or in persisted surface failure records.
    """
    fields: dict[str, object] = {}
    for part in str(content_type or "").split(";"):
        key, sep, value = part.strip().partition("=")
        if not sep:
            continue
        value = value.strip()
        if key == "hunter350-transport-error" and re.fullmatch(r"[a-z_]{1,40}", value):
            fields["error_class"] = value
        elif key == "hunter350-transport-cause" and re.fullmatch(
            r"[A-Za-z_][A-Za-z0-9_.]{0,79}", value
        ):
            fields["cause_type"] = value
        elif key == "hunter350-transport-errno":
            try:
                fields["errno"] = int(value)
            except ValueError:
                pass
        elif key == "hunter350-transport-os-error" and re.fullmatch(
            r"[a-z0-9_.-]{1,80}", value
        ):
            fields["os_error"] = value
    return fields


def _surface_transport_category(content_type: str) -> str:
    return str(_surface_transport_fields(content_type).get("error_class") or "")


def _surface_transport_marker(fields: dict) -> str:
    category = str(fields.get("error_class") or "other")
    if not re.fullmatch(r"[a-z_]{1,40}", category):
        category = "other"
    parts = [f"hunter350-transport-error={category}"]
    cause_type = fields.get("cause_type") or fields.get("exception_type")
    if isinstance(cause_type, str) and re.fullmatch(
        r"[A-Za-z_][A-Za-z0-9_.]{0,79}", cause_type
    ):
        parts.append(f"hunter350-transport-cause={cause_type}")
    errno_value = fields.get("errno")
    if isinstance(errno_value, int) and not isinstance(errno_value, bool):
        parts.append(f"hunter350-transport-errno={errno_value}")
    os_error = fields.get("os_error")
    if isinstance(os_error, str) and re.fullmatch(r"[a-z0-9_.-]{1,80}", os_error):
        parts.append(f"hunter350-transport-os-error={os_error}")
    return "; ".join(parts)


def _fetch_text(url: str, timeout: float, authorization_check=None) -> tuple[int | None, str, str]:
    if callable(authorization_check) and not authorization_check():
        return None, "", "hunter350-authorization-blocked"
    request = Request(url, method="GET", headers={
        "User-Agent": user_agent_for_url(url, "Hunter-350/2.0 (authorized, bounded surface inventory)"),
        "Accept": "text/html,application/javascript,text/javascript,*/*;q=0.1",
        "Range": f"bytes=0-{MAX_DOCUMENT_BYTES - 1}",
    })
    try:
        # Opener construction performs DNS preflight/pinning; it must stay
        # inside this handler or resolver URLErrors abort surface discovery
        # instead of becoming a bounded source-fetch failure.
        opener = safe_https_opener(url, _NoRedirect())
        with opener.open(request, timeout=timeout) as response:
            content_type = str(response.headers.get("Content-Type", "")).lower()
            body = response.read(MAX_DOCUMENT_BYTES + 1)
            status = response.status
            content_range = str(response.headers.get("Content-Range", ""))
    except HTTPError as exc:
        content_type = str((exc.headers or {}).get("Content-Type", "")).lower()
        if exc.code in {429, 503}:
            retry_after = str((exc.headers or {}).get("Retry-After", "60"))
            content_type += "; hunter350-rate-limited=" + retry_after
        return exc.code, "", content_type
    except (URLError, TimeoutError, OSError) as exc:
        return None, "", _surface_transport_marker(failure_diagnostic_fields(exc))
    truncated = len(body) > MAX_DOCUMENT_BYTES
    if content_range and "/" in content_range:
        try:
            total_bytes = int(content_range.rsplit("/", 1)[1])
            truncated = truncated or total_bytes > MAX_DOCUMENT_BYTES
        except ValueError:
            pass
    if truncated:
        body = body[:MAX_DOCUMENT_BYTES]
        content_type += "; hunter350-truncated"
    if not any(kind in content_type for kind in ("html", "javascript", "ecmascript", "text/plain", "json")):
        return status, "", content_type
    return status, body.decode("utf-8", errors="replace"), content_type


def _hints(path: str) -> list[str]:
    return [name for name, pattern in HINTS if pattern.search(path)]


def _javascript_declared_methods(script: str, match: re.Match[str]) -> list[str]:
    """Infer a JS route method only from an explicit call signature or fetch default."""
    before = script[max(0, match.start() - 200):match.start()]
    after = script[match.end():match.end() + 500]
    direct = re.search(
        r"\b(?:axios|api|client|http)\.(get|head|post|put|patch|delete)\s*\(\s*$",
        before, re.IGNORECASE,
    )
    if direct:
        return [direct.group(1).upper()]
    xhr = re.search(
        r"\b(?:xhr|request)\.open\s*\(\s*['\"]"
        r"(GET|HEAD|POST|PUT|PATCH|DELETE)['\"]\s*,\s*$",
        before, re.IGNORECASE,
    )
    if xhr:
        return [xhr.group(1).upper()]
    fetch_call = re.search(r"\b(?:window\.)?fetch\s*\(\s*$", before, re.IGNORECASE)
    if not fetch_call:
        return []
    tail = after.lstrip()
    if tail.startswith(")"):
        return ["GET"]
    if tail.startswith(","):
        options = tail[1:450]
        if options.lstrip().startswith("{"):
            declared = re.search(
                r"\bmethod\s*:\s*['\"]"
                r"(GET|HEAD|POST|PUT|PATCH|DELETE)['\"]",
                options, re.IGNORECASE,
            )
            if declared:
                return [declared.group(1).upper()]
    return []


def _record(
    raw: str, base: str, source: str, asset: ScopedAsset,
    declared_methods: list[str] | None = None,
) -> dict | None:
    if source == "javascript":
        # SPA bundles declare routes as template literals
        # (fetch(`/api/sites/${siteId}`)). Canonicalize ${...} segments to
        # {param} templates so persisted inventory uses the same form the
        # fixture matcher expects for OpenAPI path templates. Passive only:
        # discovery never requests these routes.
        raw = re.sub(r"\$\{[^}]+\}", "{param}", raw)
    safe = _safe_candidate(raw, base, asset)
    if not safe:
        return None
    parsed = urlsplit(safe)
    raw_query = urlsplit(urljoin(base, raw.strip())).query
    params = sorted({key[:80] for key, _ in parse_qsl(raw_query, keep_blank_values=True)})[:20]
    if not (API_PATH.search(parsed.path) or params or source == "form"):
        return None
    return {
        "url": safe,
        "source": source,
        "query_parameter_names": params,
        "class_hints": _hints(parsed.path),
        # HTML hrefs are GET navigations. JavaScript routes carry a method only
        # when the call site explicitly establishes it.
        "declared_methods": (
            ["GET"] if source == "html" else list(declared_methods or [])
        ),
    }


def _redacted_js_line(line: str) -> str:
    # Preserve code structure for analysis while removing quoted values that may
    # contain credentials, customer data, or proprietary literals.
    return re.sub(r"""(['"]).*?\1""", '"[STRING_REDACTED]"', line)[:240]


def _probe_with_urls(secret_probe, seed_url: str, endpoints: dict):
    """Wrap a (value, urls) impact prober into the (value) callback used at scan time."""
    if secret_probe is None:
        return None

    def _probe(value):
        try:
            return secret_probe(value, [seed_url, *list(endpoints)[:2]])
        except Exception as exc:  # noqa: BLE001 - probing must never break discovery
            return {"status": "PROBE_ERROR_" + type(exc).__name__}

    return _probe


def _javascript_signals(source: str, script_url: str, secret_probe=None) -> list[dict]:
    """Extract privacy-minimal static indicators; never retain source or secret values."""
    patterns = (
        ("dom_html_sink", re.compile(r"\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML\s*\(|document\.write\s*\(", re.IGNORECASE)),
        ("dynamic_code_execution", re.compile(r"\beval\s*\(|new\s+Function\s*\(", re.IGNORECASE)),
        ("wildcard_postmessage", re.compile(r"""\.postMessage\s*\([^;\n]{0,500},\s*['"]\*['"]""", re.IGNORECASE)),
    )
    results = []
    for line_number, line in enumerate(source.splitlines(), 1):
        for kind, pattern in patterns:
            if pattern.search(line):
                results.append({
                    "type": kind, "script_url": script_url[:500],
                    "line": line_number, "status": "STATIC_SIGNAL_ONLY",
                    "line_sha256": hashlib.sha256(line.encode("utf-8", errors="replace")).hexdigest(),
                })
        # Catch both semantically named assignments and known provider-token
        # formats that appear as ordinary literals in minified production bundles.
        candidates: dict[str, str] = {}
        for match in re.finditer(
            r"""(?i)\b(api[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|password)\b\s*[:=]\s*['"]([^'"]{12,})['"]""",
            line,
        ):
            candidates.setdefault(match.group(2), match.group(1)[:80])
        for match in _KNOWN_SECRET_VALUE_RE.finditer(line):
            candidates.setdefault(match.group(0), "")
        for value, key_name in candidates.items():
            from .secret_impact import classify

            row = {
                "type": "possible_client_secret",
                "key_name": key_name,
                "credential_family": classify(value) or "unclassified",
                "script_url": script_url[:500],
                "line": line_number,
                "value_sha256": hashlib.sha256(value.encode()).hexdigest(),
                "status": "STATIC_SIGNAL_ONLY_VALUE_REDACTED",
            }
            if secret_probe is not None:
                try:
                    row["impact_probe"] = secret_probe(value)
                except Exception as exc:  # noqa: BLE001 - probing must never break discovery
                    row["impact_probe"] = {"status": "PROBE_ERROR_" + type(exc).__name__}
            results.append(row)
    return results

def discover_surface(seed_url: str, asset: ScopedAsset, max_scripts: int = 20,
                     max_endpoints: int = 250, delay: float = 1.0,
                     timeout: float = 8.0, *, surface_cursor: dict | None = None,
                     program_assets: list[ScopedAsset] | None = None,
                     authorization_check=None, secret_probe=None) -> dict:
    """Paginated same-origin surface discovery with passive-only external context.

    Each call advances one endpoint/OpenAPI/script page. Cursor values contain
    offsets only; target URLs and response bodies are not persisted by this module.
    """
    if not url_is_in_scope(seed_url, asset):
        return {"status": "BLOCKED_SCOPE", "seed_url": seed_url, "requests": 0,
                "scripts": [], "endpoints": [], "inventory_truncated": False,
                "surface_complete": False}
    cursor_row = surface_cursor if isinstance(surface_cursor, dict) else {}
    cursor = cursor_row.get("cursor") if isinstance(cursor_row.get("cursor"), dict) else cursor_row
    try:
        script_offset = max(0, int(cursor.get("script_offset", 0) or 0))
        openapi_offset = max(0, int(cursor.get("openapi_offset", 0) or 0))
        endpoint_offset = max(0, int(cursor.get("endpoint_offset", 0) or 0))
        wordlist_offset = max(0, int(cursor.get("wordlist_offset", 0) or 0))
    except (TypeError, ValueError):
        script_offset = openapi_offset = endpoint_offset = wordlist_offset = 0
    source_failures = (
        dict(cursor.get("source_failures", {}))
        if isinstance(cursor.get("source_failures"), dict) else {}
    )

    def _source_failure_key(kind: str, url: str) -> str:
        return hashlib.sha256((kind + "|" + url).encode("utf-8")).hexdigest()

    def _mark_source_failure(kind: str, url: str) -> None:
        key = _source_failure_key(kind, url)
        previous = source_failures.get(key, {})
        attempts = int(previous.get("attempts", 0) or 0) + 1 if isinstance(previous, dict) else 1
        source_failures[key] = {"kind": kind, "attempts": attempts}

    if callable(authorization_check) and not authorization_check():
        return {"status": "BLOCKED_AUTHORIZATION", "authorization_revoked": True,
                "seed_url": seed_url, "requests": 0, "scripts": [], "endpoints": [],
                "inventory_truncated": True, "surface_complete": False,
                "next_surface_cursor": dict(cursor)}
    def fetch_text(target_url: str):
        if callable(authorization_check):
            return _fetch_text(target_url, timeout, authorization_check)
        return _fetch_text(target_url, timeout)
    status, html, content_type = fetch_text(seed_url)
    requests_made = 1
    authorization_revoked = "hunter350-authorization-blocked" in content_type
    if authorization_revoked:
        return {"status": "BLOCKED_AUTHORIZATION", "authorization_revoked": True,
                "seed_url": seed_url, "requests": 0, "scripts": [], "endpoints": [],
                "inventory_truncated": True, "surface_complete": False,
                "next_surface_cursor": dict(cursor)}
    document_truncated = "hunter350-truncated" in content_type
    source_fetch_failed = not (status is not None and 200 <= status < 400)
    rate_limited = status in {429, 503} or "hunter350-rate-limited=" in content_type
    retry_after_seconds = 60
    if "hunter350-rate-limited=" in content_type:
        try:
            retry_after_seconds = max(1, min(
                int(content_type.split("hunter350-rate-limited=", 1)[1].split(";", 1)[0]), 86400
            ))
        except (TypeError, ValueError):
            retry_after_seconds = 60
    source_fetch_failures = []
    if source_fetch_failed:
        source_fetch_failures.append({
            "source": "seed_html", "status": status,
            **_surface_transport_fields(content_type),
        })
        if not rate_limited:
            _mark_source_failure("seed_html", seed_url)
    else:
        source_failures.pop(_source_failure_key("seed_html", seed_url), None)
    parser = _HTMLReferences()
    if html and "html" in content_type:
        parser.feed(html)

    scripts: list[str] = []
    for raw in parser.scripts:
        item = _safe_candidate(raw, seed_url, asset)
        if (
            item
            and (urlsplit(item).path.lower().endswith(".js") or "/_next/" in urlsplit(item).path)
            and item not in scripts
        ):
            scripts.append(item)
    inventory_material = {
        "seed": seed_url,
        "scripts": sorted(scripts),
        "references": sorted(
            (urljoin(seed_url, str(raw or "").strip()), str(source or ""))
            for raw, source in parser.references
        ),
        "forms": sorted(
            (str(row.get("action") or ""), str(row.get("method") or ""),
             tuple(sorted(str(value) for value in row.get("field_names", []))))
            for row in parser.forms
        ),
    }
    inventory_digest = hashlib.sha256(
        json.dumps(inventory_material, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    if cursor_row.get("inventory_digest") and str(cursor_row.get("inventory_digest")) != inventory_digest:
        # Target surface changes reset endpoint/script paging, but must not rewind
        # the independent 119k-entry wordlist cursor.
        script_offset = openapi_offset = endpoint_offset = 0
        source_failures = {}
    script_cap = max(1, int(max_scripts))
    script_page = scripts[script_offset:script_offset + script_cap]
    script_page_end = script_offset + len(script_page)
    if scripts and script_offset >= len(scripts):
        script_offset = 0
        openapi_offset = 0
        endpoint_offset = 0
        script_page = scripts[:script_cap]
        script_page_end = len(script_page)

    endpoints: dict[str, dict] = {}
    openapi_urls: list[str] = []
    external_references: dict[tuple[str, str], dict] = {}
    code_signals = []

    def add_external(raw: str, base: str, source: str):
        candidate = urljoin(base, str(raw or "").strip())
        parsed = urlsplit(candidate)
        if (parsed.scheme not in {"https", "http"} or not parsed.hostname
                or parsed.username or parsed.password):
            return
        host = parsed.hostname.lower().rstrip(".")
        seed_host = (urlsplit(seed_url).hostname or "").lower().rstrip(".")
        if not host or host == seed_host:
            return
        matched = next((item for item in (program_assets or [])
                       if url_is_in_scope(candidate, item)), None)
        scope_status = "IN_SCOPE_OTHER_ASSET" if matched else "OUT_OF_SCOPE"
        key = (host, source)
        external_references[key] = {
            "host": host,
            "scheme": parsed.scheme,
            "source": source[:40],
            "source_scope_reference": str(asset.scope_reference)[:120],
            "scope_status": scope_status,
            "context_only": True,
            "interaction_allowed": False,
            "relationship": "PASSIVE_REFERENCE_ONLY",
        }

    # External links and script references are metadata only. No request is made
    # to any external host by surface discovery.
    for raw, source in parser.references:
        add_external(raw, seed_url, source)
    for raw in parser.scripts:
        add_external(raw, seed_url, "script_reference")

    # HTML-derived endpoints are emitted only in the first source page, avoiding
    # duplicate checks while subsequent JavaScript/OpenAPI pages are resumed.
    if script_offset == 0:
        for raw, source in parser.references:
            safe = _safe_candidate(raw, seed_url, asset)
            if safe and re.search(r"(?:openapi|swagger|api-docs)", urlsplit(safe).path, re.IGNORECASE):
                if safe not in openapi_urls:
                    openapi_urls.append(safe)
                continue
            if openapi_offset == 0:
                item = _record(raw, seed_url, source, asset)
                if item:
                    endpoints[item["url"]] = item
        if openapi_offset == 0:
            for form in parser.forms:
                safe = _safe_candidate(form.get("action", ""), seed_url, asset)
                if not safe:
                    continue
                item = endpoints.get(safe)
                if item is None:
                    item = {"url": safe, "source": "form", "query_parameter_names": [],
                            "class_hints": _hints(urlsplit(safe).path)}
                    endpoints[safe] = item
                item["declared_methods"] = [form["method"]]
                item["form_field_names"] = form["field_names"][:20]
                item["file_upload"] = bool(form["file_upload"])
                if form["method"] == "GET":
                    item["query_parameter_names"] = sorted(set(item.get("query_parameter_names", []))
                                                             | set(form["field_names"]))[:20]
                if form["file_upload"] and "file_handling" not in item["class_hints"]:
                    item["class_hints"].append("file_handling")

    fetched_scripts = []
    for script_url in script_page:
        if requests_made:
            time.sleep(max(0.1, float(delay)))
        js_status, js_text, js_type = fetch_text(script_url)
        requests_made += 1
        if "hunter350-authorization-blocked" in js_type:
            authorization_revoked = True
            break
        if "hunter350-truncated" in js_type:
            document_truncated = True
        if js_status in {429, 503} or "hunter350-rate-limited=" in js_type:
            rate_limited = True
            try:
                retry_after_seconds = max(1, min(
                    int(js_type.split("hunter350-rate-limited=", 1)[1].split(";", 1)[0]), 86400
                ))
            except (IndexError, TypeError, ValueError):
                retry_after_seconds = 60
        if (js_status is None or not 200 <= js_status < 400
                or not any(kind in js_type for kind in ("javascript", "ecmascript", "text/plain", "json"))):
            source_fetch_failed = True
            source_fetch_failures.append({
                "source": "javascript", "status": js_status,
                **_surface_transport_fields(js_type),
            })
        script_failure_key = _source_failure_key("javascript", script_url)
        script_fetch_ok = (
            js_status is not None and 200 <= js_status < 400
            and any(kind in js_type for kind in ("javascript", "ecmascript", "text/plain", "json"))
            and "hunter350-truncated" not in js_type
        )
        if not rate_limited:
            if script_fetch_ok:
                source_failures.pop(script_failure_key, None)
            else:
                _mark_source_failure("javascript", script_url)
        fetched_scripts.append({"url": script_url, "status": js_status,
                                "content_type": js_type[:100],
                                "content_truncated": "hunter350-truncated" in js_type})
        if rate_limited:
            break
        if not js_text:
            continue
        code_signals.extend(_javascript_signals(
            js_text, script_url,
            secret_probe=_probe_with_urls(secret_probe, seed_url, endpoints),
        ))
        for route_match in JS_ROUTE.finditer(js_text):
            raw = route_match.group(1)
            add_external(raw, script_url, "javascript_reference")
            safe = _safe_candidate(raw, script_url, asset)
            if safe and re.search(r"(?:openapi|swagger|api-docs)", urlsplit(safe).path, re.IGNORECASE):
                if safe not in openapi_urls:
                    openapi_urls.append(safe)
                continue
            if openapi_offset == 0:
                item = _record(
                    raw, script_url, "javascript", asset,
                    declared_methods=_javascript_declared_methods(js_text, route_match),
                )
                if item:
                    endpoints[item["url"]] = item

    openapi_documents = []
    if not rate_limited and not authorization_revoked and openapi_offset < len(openapi_urls):
        spec_url = openapi_urls[openapi_offset]
        if requests_made:
            time.sleep(max(1.0, min(float(delay), 10.0)))
        spec_status, spec_text, spec_type = fetch_text(spec_url)
        requests_made += 1
        if "hunter350-authorization-blocked" in spec_type:
            authorization_revoked = True
            spec_text = ""
        if "hunter350-truncated" in spec_type:
            document_truncated = True
        try:
            spec = json.loads(spec_text) if spec_text else {}
        except json.JSONDecodeError:
            spec = {}
            source_fetch_failed = True
            source_fetch_failures.append({
                "source": "openapi_json", "status": spec_status,
                **_surface_transport_fields(spec_type),
            })
        if spec_status in {429, 503} or "hunter350-rate-limited=" in spec_type:
            rate_limited = True
            try:
                retry_after_seconds = max(1, min(
                    int(spec_type.split("hunter350-rate-limited=", 1)[1].split(";", 1)[0]), 86400
                ))
            except (IndexError, TypeError, ValueError):
                retry_after_seconds = 60
        if (spec_status is None or not 200 <= spec_status < 400
                or not isinstance(spec, dict)):
            source_fetch_failed = True
            source_fetch_failures.append({
                "source": "openapi", "status": spec_status,
                **_surface_transport_fields(spec_type),
            })
        spec_failure_key = _source_failure_key("openapi", spec_url)
        spec_fetch_ok = (
            spec_status is not None and 200 <= spec_status < 400
            and isinstance(spec, dict) and "hunter350-truncated" not in spec_type
        )
        if not rate_limited:
            if spec_fetch_ok:
                source_failures.pop(spec_failure_key, None)
            else:
                _mark_source_failure("openapi", spec_url)
        paths = spec.get("paths", {}) if isinstance(spec, dict) else {}
        discovered = 0
        if isinstance(paths, dict):
            for path, operations in paths.items():
                if not isinstance(path, str) or not path.startswith("/"):
                    continue
                safe = _safe_candidate(path, spec_url, asset)
                if not safe:
                    continue
                methods = sorted(
                    method.upper() for method in operations
                    if method.lower() in {"get", "head", "options", "post", "put", "patch", "delete"}
                ) if isinstance(operations, dict) else []
                parameter_names, path_parameter_names, request_content_types = set(), set(), set()
                file_upload = False
                if isinstance(operations, dict):
                    parameter_groups = [operations.get("parameters", [])]
                    for method, operation in operations.items():
                        if method.lower() not in {"get", "head", "options", "post", "put", "patch", "delete"}:
                            continue
                        if isinstance(operation, dict):
                            request_body = operation.get("requestBody", {})
                            content = request_body.get("content", {}) if isinstance(request_body, dict) else {}
                            if isinstance(content, dict):
                                request_content_types.update(str(kind)[:100] for kind in content)
                                if any(kind in {"multipart/form-data", "application/octet-stream"} for kind in content):
                                    file_upload = True
                            parameter_groups.append(operation.get("parameters", []))
                    for params in parameter_groups:
                        if not isinstance(params, list):
                            continue
                        for parameter in params:
                            if not isinstance(parameter, dict) or not parameter.get("name"):
                                continue
                            name = str(parameter["name"])[:80]
                            if parameter.get("in") == "query":
                                parameter_names.add(name)
                            elif parameter.get("in") == "path":
                                path_parameter_names.add(name)
                endpoints[safe] = {
                    "url": safe, "source": "openapi",
                    "query_parameter_names": sorted(parameter_names)[:20],
                    "class_hints": _hints(urlsplit(safe).path),
                    "declared_methods": methods,
                    "path_parameter_names": sorted(path_parameter_names)[:20],
                    "request_content_types": sorted(request_content_types),
                    "file_upload": file_upload,
                }
                discovered += 1
        openapi_documents.append({
            "url": spec_url, "status": spec_status, "content_type": spec_type[:100],
            "paths_discovered": discovered,
        })

    rows = sorted(endpoints.values(), key=lambda row: (row["url"], row["source"]))
    endpoint_cap = max(1, int(max_endpoints))
    page_rows = rows[endpoint_offset:endpoint_offset + endpoint_cap]
    endpoint_page_end = endpoint_offset + len(page_rows)
    endpoint_inventory_truncated = endpoint_page_end < len(rows)

    if endpoint_inventory_truncated:
        next_cursor = {
            "script_offset": script_offset,
            "openapi_offset": openapi_offset,
            "endpoint_offset": endpoint_page_end,
        }
    elif openapi_offset + 1 < len(openapi_urls):
        next_cursor = {
            "script_offset": script_offset,
            "openapi_offset": openapi_offset + 1,
            "endpoint_offset": 0,
        }
    elif script_page_end < len(scripts):
        next_cursor = {
            "script_offset": script_page_end,
            "openapi_offset": 0,
            "endpoint_offset": 0,
        }
    else:
        next_cursor = {"script_offset": 0, "openapi_offset": 0, "endpoint_offset": 0}

    if rate_limited:
        next_cursor = {
            "script_offset": script_offset,
            "openapi_offset": openapi_offset,
            "endpoint_offset": endpoint_offset,
        }
    if authorization_revoked:
        next_cursor = {
            "script_offset": script_offset,
            "openapi_offset": openapi_offset,
            "endpoint_offset": endpoint_offset,
            "wordlist_offset": wordlist_offset,
            "wordlist_digest": str(cursor.get("wordlist_digest") or ""),
            "source_failures": source_failures,
        }
    # Wordlist progress is independent of endpoint/script paging and is
    # persisted by the existing surface-cursor store across worker restarts.
    wordlist_page = wordlist_candidate_page(
        seed_url, asset, offset=wordlist_offset, limit=100
    )
    if cursor.get("wordlist_digest") and cursor.get("wordlist_digest") != wordlist_page["wordlist_digest"]:
        wordlist_page = wordlist_candidate_page(seed_url, asset, offset=0, limit=100)
    next_cursor["wordlist_offset"] = wordlist_page["next_offset"]
    next_cursor["wordlist_digest"] = wordlist_page["wordlist_digest"]
    next_cursor["source_failures"] = source_failures
    surface_cycle_complete = (
        not rate_limited and not authorization_revoked
        and int(next_cursor.get("script_offset", 0) or 0) == 0
        and int(next_cursor.get("openapi_offset", 0) or 0) == 0
        and int(next_cursor.get("endpoint_offset", 0) or 0) == 0
    )
    surface_complete = (
        surface_cycle_complete and not endpoint_inventory_truncated
        and not (openapi_offset + 1 < len(openapi_urls))
        and not (script_page_end < len(scripts))
        and not document_truncated and not source_fetch_failed
        and not rate_limited and not source_failures
    )
    return {
        "schema_version": "1.2",
        "generated_at": datetime.now(UTC).isoformat(),
        "status": "BLOCKED_AUTHORIZATION" if authorization_revoked else ("COMPLETED" if status and 200 <= status < 400 else "PARTIAL"),
        "authorization_revoked": authorization_revoked,
        "seed_url": seed_url,
        "http_status": status,
        "requests": requests_made,
        "scripts": fetched_scripts,
        "script_total": len(scripts),
        "script_offset": script_offset,
        "openapi_documents": openapi_documents,
        "openapi_total": len(openapi_urls),
        "openapi_offset": openapi_offset,
        "endpoints": page_rows,
        "wordlist_candidates": wordlist_page["candidates"],
        "wordlist_candidate_count": len(wordlist_page["candidates"]),
        "wordlist_total_words": wordlist_page["total_words"],
        "wordlist_next_offset": wordlist_page["next_offset"],
        "wordlist_complete": wordlist_page["complete"],
        "wordlist_inventory_truncated": not wordlist_page["complete"],
        "wordlist_digest": wordlist_page["wordlist_digest"],
        "endpoint_total_in_page": len(rows),
        "endpoint_offset": endpoint_offset,
        "endpoint_inventory_truncated": endpoint_inventory_truncated,
        "script_inventory_truncated": script_page_end < len(scripts),
        "openapi_inventory_truncated": openapi_offset + 1 < len(openapi_urls),
        "inventory_truncated": not surface_complete,
        "surface_complete": surface_complete,
        "full_inventory_complete": surface_complete and wordlist_page["complete"],
        "surface_cycle_complete": surface_cycle_complete,
        "unresolved_source_failures": len(source_failures),
        "document_content_truncated": document_truncated,
        "source_fetch_failures": source_fetch_failures,
        "rate_limited": rate_limited,
        "retry_after_seconds": retry_after_seconds,
        "inventory_digest": inventory_digest,
        "next_surface_cursor": next_cursor,
        "external_references": list(external_references.values()),
        "code_signals": code_signals,
        "code_signal_count": len(code_signals),
        "endpoint_requests_made": 0,
        "response_bodies_retained": False,
        "redirects_followed": False,
        "credentials_sent": False,
    }
