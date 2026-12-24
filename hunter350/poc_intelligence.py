"""Public vulnerability-disclosure intelligence for research prioritization.

Only public disclosures are ingested. The system stores sanitized patterns and
citations, not credentials, target-specific exploit payloads, or replayable requests.
Public PoCs are learning material, never authorization to test their original target.
"""
from __future__ import annotations

import hashlib
import html
import json
import os
import re
import tempfile
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request

from .safe_http import safe_https_opener

ALLOWED_HOSTS = {
    "hackerone.com", "www.hackerone.com", "bugcrowd.com", "www.bugcrowd.com",
    "intigriti.com", "www.intigriti.com", "portswigger.net", "owasp.org",
    "www.owasp.org", "nvd.nist.gov", "cisa.gov", "www.cisa.gov",
    "github.com", "raw.githubusercontent.com",
}
SEED_REPORTS = (
    "https://hackerone.com/reports/806055",
    "https://portswigger.net/web-security/access-control/idor",
    "https://portswigger.net/web-security/ssrf",
    "https://portswigger.net/web-security/cross-site-scripting",
    "https://portswigger.net/web-security/sql-injection",
    "https://portswigger.net/web-security/xxe",
    "https://owasp.org/www-community/attacks/Server_Side_Request_Forgery",
    "https://owasp.org/www-community/attacks/SQL_Injection",
)
STORE_PATH = Path(os.getenv("HUNTER350_POC_INTELLIGENCE_PATH", "/data/poc-intelligence.json"))
REFRESH_INTERVAL_SECONDS = 86400
MAX_SOURCE_BYTES = 1_500_000
MAX_RECORDS = 5000
SEED_FILE = Path(__file__).resolve().parents[1] / "resources" / "poc_intelligence" / "seeds.json"


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _TextExtractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.meta = {}
        self.title_parts = []
        self.in_title = False
        self.skip_depth = 0

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in {"script", "style", "noscript", "svg"}:
            self.skip_depth += 1
        if tag == "title":
            self.in_title = True
        if tag == "meta":
            key = str(attrs.get("property") or attrs.get("name") or "").lower()
            value = str(attrs.get("content") or "").strip()
            if key in {"og:title", "og:description", "description", "twitter:title", "twitter:description"} and value:
                self.meta[key] = value[:2000]

    def handle_endtag(self, tag):
        if tag in {"script", "style", "noscript", "svg"} and self.skip_depth:
            self.skip_depth -= 1
        if tag == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.skip_depth:
            return
        value = " ".join(str(data or "").split())
        if not value:
            return
        self.parts.append(value)
        if self.in_title:
            self.title_parts.append(value)


def _safe_public_url(url: str) -> bool:
    try:
        parsed = urlsplit(str(url or ""))
        host = (parsed.hostname or "").lower().rstrip(".")
        if (parsed.scheme != "https" or host not in ALLOWED_HOSTS
                or "@" in parsed.netloc
                or parsed.username or parsed.password or parsed.port not in (None, 443)
                or parsed.query or parsed.fragment):
            return False
        if host in {"hackerone.com", "www.hackerone.com"}:
            return bool(re.fullmatch(r"/reports/[0-9]+/?", parsed.path))
        return True
    except (TypeError, ValueError):
        return False


def _redact(text: str) -> str:
    from .redaction import redact

    value = redact(html.unescape(str(text or "")))
    value = re.sub(r"https?://[^\s\"'<>]+", "[URL REDACTED]", value)
    value = re.sub(r"\b[A-Za-z0-9_-]{32,}\b", "[OPAQUE VALUE REDACTED]", value)
    return value[:12000]


def _classify(text: str) -> dict:
    value = str(text or "").lower()
    patterns = {
        "ssrf": (r"server[- ]side request forgery|\bssrf\b|internal service request",),
        "idor_bola": (r"idor|insecure direct object|broken object level authorization|bola",),
        "xss": (r"cross[- ]site scripting|\bxss\b|dom[- ]based script",),
        "sql_injection": (r"sql injection|\bsqli\b|database query injection",),
        "ssti": (r"server[- ]side template injection|\bssti\b|template injection",),
        "xxe": (r"xml external entity|\bxxe\b",),
        "auth_bypass": (r"authentication bypass|authorization bypass|privilege escalation",),
        "csrf": (r"cross[- ]site request forgery|\bcsrf\b",),
        "open_redirect": (r"open redirect|unvalidated redirect",),
        "information_disclosure": (r"information disclosure|sensitive data exposure|data leak",),
    }
    classes = [name for name, regexes in patterns.items()
               if any(re.search(pattern, value) for pattern in regexes)]
    signals = {
        "two_account_comparison": bool(re.search(r"two accounts|different accounts|attacker account|victim account|user a.{0,40}user b", value)),
        "owned_callback": bool(re.search(r"callback|interactsh|burp collaborator|dnslog|webhook", value)),
        "differential_validation": bool(re.search(r"response difference|different response|boolean[- ]based|time[- ]based|control request", value)),
        "role_boundary": bool(re.search(r"role|permission|privilege|administrator|admin account", value)),
        "root_cause_detail": bool(re.search(r"root cause|because the application|missing validation|fails to validate|trusts user", value)),
        "impact_demonstrated": bool(re.search(r"account takeover|read private|modify another|execute javascript|internal service|sensitive information", value)),
        "remediation_detail": bool(re.search(r"remediat|fix|patch|validate server[- ]side|authorization check", value)),
    }
    return {"vulnerability_classes": classes, "methodology_signals": signals}



def _safe_reference_summary(value: str) -> str:
    """Summarize public methodology while dropping executable/code examples."""
    tick = chr(96)
    fence = tick * 3
    text = re.sub(r"(?s)" + re.escape(fence) + r".*?" + re.escape(fence), " ", str(value or ""))
    text = re.sub(re.escape(tick) + r"[^" + re.escape(tick) + r"]*" + re.escape(tick), " ", text)
    text = re.sub(
        r"(?im)^.*(?:javascript:|file://|gopher://|<\s*script|onerror\s*=|"
        r"drop\s+table|union\s+select|/etc/passwd|169\.254\.169\.254).*$",
        " ", text,
    )
    text = re.sub(r"https?://[^\s]+", "[public link omitted]", text)
    return " ".join(text.split())[:1200]

def ingest_public_report(url: str, *, timeout: int = 20) -> dict:
    if not _safe_public_url(url):
        return {"status": "REJECTED_SOURCE_URL", "source_url": ""}
    request = Request(url, headers={"User-Agent": "Hunter350-Public-Research-Intelligence/1.0",
                                    "Accept": "text/html,application/xhtml+xml"},
                      method="GET")
    try:
        opener = safe_https_opener(url, _NoRedirect())
        with opener.open(request, timeout=max(5, min(int(timeout), 45))) as response:
            content_type = str(response.headers.get("Content-Type") or "").lower()
            if "html" not in content_type and "text/" not in content_type:
                return {"status": "UNSUPPORTED_CONTENT_TYPE", "source_url": url}
            raw = response.read(MAX_SOURCE_BYTES + 1)
    except HTTPError as exc:
        with exc:
            return {"status": "SOURCE_HTTP_" + str(exc.code), "source_url": url}
    except (URLError, TimeoutError, OSError) as exc:
        return {"status": "SOURCE_UNAVAILABLE_" + type(exc).__name__, "source_url": url}
    if len(raw) > MAX_SOURCE_BYTES:
        return {"status": "SOURCE_TOO_LARGE", "source_url": url}
    decoded = raw.decode("utf-8", "replace")
    parser = _TextExtractor()
    try:
        parser.feed(decoded)
    except Exception:  # noqa: BLE001 - fail-closed external boundary; caller records status
        return {"status": "SOURCE_PARSE_FAILED", "source_url": url}
    title = parser.meta.get("og:title") or parser.meta.get("twitter:title") or " ".join(parser.title_parts)
    description = parser.meta.get("og:description") or parser.meta.get("description") or parser.meta.get("twitter:description") or ""
    text_content = " ".join(parser.parts)
    if "javascript is disabled" in text_content.lower() and not description:
        return {"status": "PUBLIC_CONTENT_NOT_EXPOSED", "source_url": url}
    if not title and not description and len(text_content) < 120:
        return {"status": "PUBLIC_CONTENT_NOT_EXPOSED", "source_url": url}
    clean = _redact(" ".join([title, description, text_content]))
    taxonomy = _classify(clean)
    digest = hashlib.sha256(clean.encode("utf-8")).hexdigest()
    summary_source = description or title or _safe_reference_summary(text_content)
    return {
        "status": "INGESTED" if taxonomy["vulnerability_classes"] else "INGESTED_UNCLASSIFIED",
        "source_url": url, "source_domain": urlsplit(url).hostname,
        "title": _redact(title)[:240], "summary": _redact(summary_source)[:1200],
        "vulnerability_classes": taxonomy["vulnerability_classes"],
        "methodology_signals": taxonomy["methodology_signals"],
        "content_sha256": digest, "retrieved_at": datetime.now(UTC).isoformat(),
        "public_source": True, "replayable_payloads_stored": False,
    }


def _load_records() -> list[dict]:
    try:
        value = json.loads(STORE_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return value if isinstance(value, list) else []


def _state_path() -> Path:
    return STORE_PATH.with_suffix(".state.json")


def _seed_urls() -> tuple[str, ...]:
    try:
        data = json.loads(SEED_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return SEED_REPORTS
    rows = data.get("public_sources", []) if isinstance(data, dict) else []
    urls = tuple(str(row.get("url") or "") for row in rows
                 if isinstance(row, dict) and _safe_public_url(str(row.get("url") or "")))
    return urls or SEED_REPORTS


def _atomic_write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix="." + path.stem + "-", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, separators=(",", ":"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    finally:
        try:
            if os.path.exists(temp_name):
                os.unlink(temp_name)
        except OSError:
            pass


def refresh_public_poc_intelligence(urls: tuple[str, ...] | None = None,
                                    *, force: bool = False) -> dict:
    """Refresh configured public seed disclosures at most daily; unavailable pages remain pending."""
    urls = tuple(urls) if urls is not None else _seed_urls()
    now = datetime.now(UTC)
    state_path = _state_path()
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        state = {}
    # A syntactically valid JSON value can still have the wrong shape.
    # Recover as empty state rather than aborting the research cycle.
    if not isinstance(state, dict):
        state = {}
    if not force:
        try:
            previous = datetime.fromisoformat(str(state.get("last_attempt_at") or ""))
            if previous.tzinfo is None:
                previous = previous.replace(tzinfo=UTC)
            if (now - previous).total_seconds() < REFRESH_INTERVAL_SECONDS:
                retry_in_seconds = max(
                    0, int(REFRESH_INTERVAL_SECONDS - (now - previous).total_seconds())
                )
                return {
                    "status": "DAILY_REFRESH_NOT_DUE", "sources_checked": 0,
                    "records": len(_load_records()),
                    "retry_in_seconds": retry_in_seconds,
                }
        except (TypeError, ValueError):
            pass
    records = _load_records()
    known = {str(row.get("source_url")): row for row in records if isinstance(row, dict)}
    statuses = {}
    for url in urls:
        prior = known.get(url, {})
        if not force and prior.get("status") in {"INGESTED", "INGESTED_UNCLASSIFIED"}:
            statuses[url] = "ALREADY_INGESTED"
            continue
        result = ingest_public_report(url)
        statuses[url] = result.get("status")
        if result.get("status", "").startswith("INGESTED"):
            known[url] = result
    merged = sorted(known.values(), key=lambda row: str(row.get("source_url")))[:MAX_RECORDS]
    if not STORE_PATH.is_symlink():
        _atomic_write_json(STORE_PATH, merged)
    if not state_path.is_symlink():
        _atomic_write_json(state_path, {
            "last_attempt_at": now.isoformat(), "source_statuses": statuses,
        })
    return {"status": "COMPLETED", "sources_checked": len(urls),
            "ingested": sum(v.startswith("INGESTED") for v in statuses.values() if isinstance(v, str)),
            "source_statuses": statuses, "records": len(merged)}


def public_poc_patterns(classes: list[str] | None = None, limit: int = 12) -> list[dict]:
    wanted = {str(x).lower() for x in (classes or [])}
    rows = []
    for row in _load_records():
        if not isinstance(row, dict):
            continue
        row_classes = {str(x).lower() for x in row.get("vulnerability_classes", [])}
        if wanted and not (wanted & row_classes):
            continue
        rows.append({
            "source_url": row.get("source_url"), "title": row.get("title"),
            "vulnerability_classes": row.get("vulnerability_classes", []),
            "methodology_signals": row.get("methodology_signals", {}),
            "summary": row.get("summary", ""),
            "public_source": True, "proof_status": "LEARNING_REFERENCE_NOT_TARGET_PROOF",
        })
    return rows[:max(1, min(int(limit), 50))]
