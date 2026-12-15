"""Passive application-context extraction for evidence-aware research.

Uses only metadata already collected by bounded HEAD checks and endpoint inventory.
It sends no requests, stores no raw headers/cookies/bodies/query values, and never
treats a technology fingerprint as a vulnerability.
"""
from __future__ import annotations

import hashlib
import re
from urllib.parse import urlsplit

_TECH = (
    (r"nginx", "nginx"), (r"apache", "apache"), (r"cloudflare", "cloudflare"),
    (r"microsoft-iis", "iis"), (r"express", "express"), (r"next\.js", "nextjs"),
    (r"wordpress", "wordpress"), (r"php", "php"), (r"asp\.net", "aspnet"),
    (r"django", "django"), (r"gunicorn", "gunicorn"), (r"werkzeug", "werkzeug"),
    (r"spring", "spring"), (r"rails", "rails"), (r"envoy", "envoy"),
)

def endpoint_key(url: str) -> str:
    parsed = urlsplit(str(url or ""))
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.port not in (None, 443):
        return ""
    canonical = parsed.scheme.lower() + "://" + parsed.netloc.lower() + (parsed.path or "/")
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]

def fingerprint_response(url: str, status: int | None, headers: dict | None) -> dict:
    headers = headers if isinstance(headers, dict) else {}
    parsed = urlsplit(str(url or ""))
    path = (parsed.path or "/").lower()
    content_type = str(headers.get("Content-Type") or "").lower()
    signals = " ".join(str(headers.get(k) or "").lower() for k in ("Server", "X-Powered-By", "X-Generator", "Via"))
    technologies = sorted({label for pattern, label in _TECH if re.search(pattern, signals)})
    if "application/json" in content_type: surface = "json_api"
    elif "graphql" in path or path.endswith("/gql"): surface = "graphql"
    elif any(part in path for part in ("/oauth", "/authorize", "/token", "/login", "/session")): surface = "authentication"
    elif any(part in path for part in ("/upload", "/files", "/attachments")): surface = "file_handling"
    elif any(part in path for part in ("/api/", "/v1/", "/v2/")): surface = "api"
    elif any(part in path for part in (".js", ".css", ".png", ".jpg", ".svg", ".woff")): surface = "static_asset"
    elif "text/html" in content_type: surface = "web_application"
    else: surface = "unknown"
    if status == 401: auth_state = "authentication_challenge"
    elif status == 403: auth_state = "access_denied"
    elif any(part in path for part in ("/login", "/signin", "/authorize")): auth_state = "login_surface"
    elif headers.get("has_set_cookie"): auth_state = "session_cookie_present"
    else: auth_state = "anonymous_or_unknown"
    return {"technology": ",".join(technologies) if technologies else "unknown",
            "auth_state": auth_state, "surface_kind": surface,
            "fingerprint_confidence": "metadata_only"}

def enrich_results(results: list[dict]) -> list[dict]:
    contexts = {}
    for row in results or []:
        if not isinstance(row, dict) or str(row.get("check") or "").upper() != "PASSIVE_HTTP_SECURITY_POSTURE": continue
        key = endpoint_key(str(row.get("url") or ""))
        if key:
            headers = dict(row.get("response_headers") or {})
            headers["has_set_cookie"] = row.get("has_set_cookie") is True
            contexts[key] = fingerprint_response(str(row.get("url") or ""), row.get("http_status"), headers)
    enriched = []
    for original in results or []:
        if not isinstance(original, dict): continue
        row = dict(original)
        key = endpoint_key(str(row.get("url") or row.get("target_url") or ""))
        if key and key in contexts:
            for field, value in contexts[key].items(): row.setdefault(field, value)
        row.pop("response_headers", None)
        enriched.append(row)
    return enriched

def enrich_tasks(tasks: list[dict], contexts: dict[str, dict]) -> list[dict]:
    output = []
    for original in tasks or []:
        if not isinstance(original, dict): continue
        row = dict(original)
        context = contexts.get(endpoint_key(str(row.get("endpoint") or "")), {})
        for field in ("technology", "auth_state", "surface_kind"):
            if context.get(field): row.setdefault(field, context[field])
        output.append(row)
    return output
