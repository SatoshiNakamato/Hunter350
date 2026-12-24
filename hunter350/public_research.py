"""Retrieve public vulnerability research metadata for Hunter350.

Only public-source metadata is fetched. Returned descriptions and references are
untrusted research leads; this module never downloads or executes PoC code.
"""
from __future__ import annotations

import json
import re
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request

from .redaction import redact
from .safe_http import safe_https_opener


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


MAX_RESPONSE_BYTES = 1_000_000
MAX_RESULTS = 8
_ALLOWED_HOSTS = {"api.github.com", "services.nvd.nist.gov"}


def _request_json(url: str, *, token: str = "", timeout: int = 15) -> dict:
    parsed = urlsplit(url)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Research source URL port is invalid.") from exc
    if (
        parsed.scheme != "https"
        or parsed.hostname not in _ALLOWED_HOSTS
        or "@" in parsed.netloc
        or parsed.username
        or parsed.password
        or port not in (None, 443)
    ):
        raise ValueError("Research source is not allowlisted.")
    headers = {"Accept": "application/vnd.github+json, application/vnd.github.text-match+json" if parsed.hostname == "api.github.com" else "application/json", "User-Agent": "Hunter350-public-research/1.0"}
    if token and parsed.hostname == "api.github.com":
        headers["Authorization"] = "Bearer " + token
    request = Request(url, headers=headers, method="GET")
    opener = safe_https_opener(url, _NoRedirect())
    with opener.open(request, timeout=timeout) as response:
        if response.status != 200:
            raise RuntimeError(f"Research source returned HTTP {response.status}.")
        raw = response.read(MAX_RESPONSE_BYTES + 1)
    if len(raw) > MAX_RESPONSE_BYTES:
        raise RuntimeError("Research source response exceeded size limit.")
    value = json.loads(raw.decode("utf-8"))
    return value if isinstance(value, dict) else {}


def _clean_query(value: str) -> str:
    value = re.sub(r"[^A-Za-z0-9 ._:+/-]", " ", str(value or ""))
    return re.sub(r"\s+", " ", value).strip()[:120]


def search_public_research(terms: list[str], *, github_token: str = "") -> dict:
    """Search GitHub PoC repositories and NVD CVEs; fail independently per source."""
    queries = []
    for term in terms:
        query = _clean_query(term)
        if query and query.lower() not in {x.lower() for x in queries}:
            queries.append(query)
        if len(queries) >= 3:
            break
    output = {"status": "COMPLETE", "queried_terms": queries,
              "github_repositories": [], "github_code_references": [], "nvd_cves": [], "source_errors": []}
    for query in queries:
        gh_query = urlencode({"q": f"{query} PoC OR exploit", "sort": "updated",
                              "order": "desc", "per_page": MAX_RESULTS})
        try:
            data = _request_json("https://api.github.com/search/repositories?" + gh_query,
                                 token=github_token)
            for item in data.get("items", [])[:MAX_RESULTS]:
                if not isinstance(item, dict):
                    continue
                output["github_repositories"].append({
                    "name": str(item.get("full_name") or "")[:160],
                    "url": str(item.get("html_url") or "")[:500],
                    "description": redact(str(item.get("description") or ""))[:500],
                    "updated_at": str(item.get("updated_at") or "")[:40],
                    "stars": int(item.get("stargazers_count") or 0),
                    "source": "GitHub repository search",
                    "trust": "UNVERIFIED_REFERENCE_NOT_PROOF",
                })
        except (HTTPError, URLError, TimeoutError, OSError, ValueError, RuntimeError) as exc:
            output["source_errors"].append({"source": "github", "query": query,
                                            "error": type(exc).__name__})
        code_query = urlencode({"q": f"{query} PoC", "per_page": 5})
        try:
            code_data = _request_json("https://api.github.com/search/code?" + code_query,
                                      token=github_token)
            for item in code_data.get("items", [])[:5]:
                if not isinstance(item, dict):
                    continue
                matches = item.get("text_matches") or []
                output["github_code_references"].append({
                    "repository": str((item.get("repository") or {}).get("full_name") or "")[:160],
                    "path": str(item.get("path") or "")[:300],
                    "url": str(item.get("html_url") or "")[:500],
                    "matching_excerpt": redact(" ".join(str(x.get("fragment") or "")[:400]
                                                        for x in matches[:2] if isinstance(x, dict)))[:800],
                    "source": "GitHub code search",
                    "trust": "UNVERIFIED_REFERENCE_NOT_PROOF",
                })
        except (HTTPError, URLError, TimeoutError, OSError, ValueError, RuntimeError) as exc:
            output["source_errors"].append({"source": "github_code", "query": query,
                                            "error": type(exc).__name__})
        time.sleep(6.0)  # Respect the unauthenticated NVD API's published rate limits.
        nvd_query = urlencode({"keywordSearch": query, "resultsPerPage": MAX_RESULTS})
        try:
            data = _request_json("https://services.nvd.nist.gov/rest/json/cves/2.0?" + nvd_query)
            for item in data.get("vulnerabilities", [])[:MAX_RESULTS]:
                cve = item.get("cve") if isinstance(item, dict) else {}
                if not isinstance(cve, dict):
                    continue
                descriptions = cve.get("descriptions") or []
                description = next((x.get("value", "") for x in descriptions
                                     if isinstance(x, dict) and x.get("lang") == "en"), "")
                refs = [x.get("url", "") for x in cve.get("references", [])[:5]
                        if isinstance(x, dict) and str(x.get("url", "")).startswith("https://")]
                output["nvd_cves"].append({
                    "id": str(cve.get("id") or "")[:40],
                    "description": redact(str(description))[:1000],
                    "references": refs,
                    "published": str(cve.get("published") or "")[:40],
                    "source": "NIST NVD",
                    "trust": "REPORTED_ADVISORY_NOT_PROOF",
                })
        except (HTTPError, URLError, TimeoutError, OSError, ValueError, RuntimeError) as exc:
            output["source_errors"].append({"source": "nvd", "query": query,
                                            "error": type(exc).__name__})
        time.sleep(0.25)
    output["github_repositories"] = output["github_repositories"][:20]
    output["nvd_cves"] = output["nvd_cves"][:20]
    output["github_code_references"] = output["github_code_references"][:15]
    if not output["github_repositories"] and not output["github_code_references"] and not output["nvd_cves"]:
        output["status"] = "NO_RESULTS"
    # Persist deduplicated, provenance-labelled research in Hunter350's local knowledge DB.
    try:
        from .research_knowledge import KnowledgeStore
        store = KnowledgeStore()
        for item in output["github_repositories"] + output["github_code_references"]:
            store.add_document(
                str(item.get("name") or item.get("repository") or item.get("path") or "Public PoC reference"),
                json.dumps(item, ensure_ascii=False),
                vulnerability_class=", ".join(queries),
                source_url=str(item.get("url") or ""),
                source_revision=str(item.get("updated_at") or ""),
                trust_tier="unverified",
            )
        for item in output["nvd_cves"]:
            store.add_document(
                str(item.get("id") or "NVD advisory"),
                json.dumps(item, ensure_ascii=False),
                vulnerability_class=", ".join(queries),
                source_url=str((item.get("references") or [""])[0]),
                source_revision=str(item.get("published") or ""),
                trust_tier="reported",
            )
    except Exception as exc:  # noqa: BLE001 - research retrieval must not block primary work
        output["persistence_error"] = type(exc).__name__
    return output
