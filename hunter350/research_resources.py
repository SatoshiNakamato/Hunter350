"""Load curated Hunter350 wordlists and payload metadata without network access."""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from urllib.parse import quote, urlsplit, urlunsplit

from .scope import ScopedAsset, url_is_in_scope

_REPO_ROOT = Path(__file__).resolve().parent.parent
_RESOURCE_ROOT = _REPO_ROOT / "resources"


def _read_lines(path: Path) -> list[str]:
    try:
        return [
            line.strip() for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
    except OSError:
        return []


def load_wordlists() -> dict[str, list[str]]:
    """Return local candidate dictionaries; never downloads or executes content."""
    return {
        "paths": _read_lines(_RESOURCE_ROOT / "wordlists" / "common_paths.txt"),
        "raft_large_words": _read_lines(_RESOURCE_ROOT / "wordlists" / "raft-large-words.txt"),
        "parameters": _read_lines(_RESOURCE_ROOT / "wordlists" / "api_parameters.txt"),
    }


def wordlist_candidate_page(
    seed_url: str, asset: ScopedAsset, *, offset: int = 0, limit: int = 100
) -> dict:
    """Return a deterministic, resumable page of same-scope wordlist candidates."""
    if not url_is_in_scope(seed_url, asset):
        return {"candidates": [], "next_offset": 0, "total_words": 0,
                "complete": True, "wordlist_digest": ""}
    lists = load_wordlists()
    # Deduplicate across source dictionaries while preserving stable source order.
    # Repeated words do not cause the same URL to be requested on different pages.
    words = list(dict.fromkeys(lists["raft_large_words"] + lists["paths"]))
    digest = hashlib.sha256("\n".join(words).encode("utf-8")).hexdigest()
    start = max(0, min(int(offset), len(words)))
    page_size = max(1, min(int(limit), 500))
    parsed = urlsplit(seed_url)
    asset_base = urlsplit(
        asset.identifier if "://" in asset.identifier
        else parsed.scheme + "://" + asset.identifier
    )
    base_path = (asset_base.path or "/").rstrip("/") or "/"
    rows = []
    seen = set()
    index = start
    while index < len(words) and len(rows) < page_size:
        word = words[index]
        index += 1
        clean_word = word.strip("/")
        if (not clean_word or any(part in {".", ".."} for part in clean_word.split("/"))
                or any(ord(char) < 32 for char in clean_word)):
            continue
        relative_path = quote(clean_word, safe="/-._~")
        path = (
            base_path.rstrip("/") + "/" + relative_path
            if base_path != "/" else "/" + relative_path
        )
        url = urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))
        if url in seen or not url_is_in_scope(url, asset):
            continue
        seen.add(url)
        rows.append({
            "url": url, "source": "hunter350_wordlist", "word": word,
            "wordlist_index": index - 1, "status": "CANDIDATE_NOT_REQUESTED",
            "scope_reference": asset.scope_reference,
        })
    return {
        "candidates": rows, "next_offset": index, "total_words": len(words),
        "complete": index >= len(words), "wordlist_digest": digest,
    }


def wordlist_candidate_urls(seed_url: str, asset: ScopedAsset, limit: int = 50) -> list[dict]:
    """Backward-compatible first-page helper; use wordlist_candidate_page to resume."""
    return wordlist_candidate_page(seed_url, asset, limit=limit)["candidates"]


def load_payload_catalog(*, custom_path: str | Path | None = None) -> dict:
    """Load built-in and user-custom metadata, keeping custom entries separate."""
    def load(path: Path) -> dict:
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {"schema_version": 1, "entries": []}
        return value if isinstance(value, dict) and isinstance(value.get("entries"), list) else {
            "schema_version": 1, "entries": []
        }

    built_in = load(_RESOURCE_ROOT / "payloads" / "payload_catalog.json")
    configured_custom_path = str(custom_path or os.getenv("HUNTER350_CUSTOM_PAYLOADS_PATH", "")).strip()
    resolved_custom_path = Path(configured_custom_path) if configured_custom_path else (
        _RESOURCE_ROOT / "payloads" / "custom_payloads.json"
    )
    custom = load(resolved_custom_path)
    entries = []
    seen = set()
    for origin, source in (("builtin", built_in), ("custom", custom)):
        for row in source["entries"]:
            if not isinstance(row, dict):
                continue
            identifier = str(row.get("id") or "").strip()
            vulnerability_class = str(row.get("class") or "").strip()
            if not identifier or not vulnerability_class or identifier in seen:
                continue
            seen.add(identifier)
            entries.append({**row, "catalog_origin": origin})
    return {"schema_version": 1, "entries": entries, "entry_count": len(entries)}


def load_reference_payloads() -> list[dict]:
    """Load explicitly manual-only XSS references; never make them live-test eligible."""
    path = _RESOURCE_ROOT / "payloads" / "reference_xss_payloads.json"
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 131072:
            return []
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    if (not isinstance(document, dict) or document.get("schema_version") != 1
            or not isinstance(document.get("entries"), list)):
        return []
    accepted = []
    seen = set()
    for row in document["entries"]:
        if not isinstance(row, dict):
            continue
        identifier = str(row.get("id") or "").strip()
        payload = row.get("payload")
        source = row.get("source")
        if (not re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,119}", identifier)
                or identifier in seen
                or row.get("vulnerability_class") != "cross_site_scripting"
                or row.get("status") != "UNVERIFIED_MANUAL_ONLY"
                or row.get("automatic_replay") is not False
                or row.get("live_payload_eligible") is not False
                or row.get("execution_status") != "NOT_EXECUTED"
                or not isinstance(payload, str) or not payload or len(payload) > 8192
                or "\x00" in payload
                or any(ord(char) < 32 and char not in "\r\n\t" for char in payload)
                or not isinstance(source, dict)
                or source.get("type") not in {"user_supplied", "public_reference"}):
            continue
        seen.add(identifier)
        accepted.append({**row, "reference_only": True})
    return accepted


SAFE_LIVE_PAYLOAD_TYPES = {
    "inert_expression", "controlled_origin_validation",
    "controlled_cache_behavior_check", "inert_reflection_marker",
    "owned_destination_canary", "origin_header_comparison",
    "passive_error_observation",
}
SAFE_LIVE_PAYLOAD_STATUSES = {"signal_only", "controlled_signal_only"}
SAFE_LIVE_PAYLOAD_CLASSES = {
    "server_side_template_injection", "host_header_injection",
    "web_cache_deception", "cross_site_scripting", "open_redirect",
    "cors_misconfiguration", "sql_injection",
}
SAFE_ARITHMETIC_MARKER = re.compile(r"^\{\{\s*\d+(?:\s*[+\-*/%]\s*\d+)+\s*\}\}$")
SAFE_TEXT_MARKER = re.compile(r"^[A-Za-z0-9._:-]{8,160}$")
SAFE_INVALID_HOST_MARKER = re.compile(r"^(?:[A-Za-z0-9-]+\.)+invalid$")
SAFE_CACHE_PATH_MARKER = re.compile(r"^/[A-Za-z0-9/_-]+\.css$")
UNSAFE_PAYLOAD_MARKER = re.compile(
    r"(?i)(?:<\s*script|javascript:|data:text/html|file://|gopher://|"
    r"127\.0\.0\.1|localhost|169\.254\.169\.254|/etc/passwd|"
    r";|&&|\|\||\$\(|`|sleep\s*\(|drop\s+table|union\s+select|"
    r"onerror\s*=|document\.cookie)"
)


def load_safe_live_payloads(*, custom_path: str | Path | None = None) -> list[dict]:
    """Return only inert, explicitly reviewed markers safe for live signal checks.

    Third-party repositories are reference sources, not executable trust roots.
    Custom entries must pass the same narrow type/status/marker checks as built-ins.
    """
    catalog = load_payload_catalog(custom_path=custom_path)
    safe = []
    for row in catalog["entries"]:
        marker = row.get("marker")
        if (row.get("type") not in SAFE_LIVE_PAYLOAD_TYPES
                or row.get("status") not in SAFE_LIVE_PAYLOAD_STATUSES
                or str(row.get("class") or "").lower() not in SAFE_LIVE_PAYLOAD_CLASSES
                or not isinstance(marker, str) or not marker.strip()
                or len(marker) > 512 or any(ord(char) < 32 or ord(char) == 127 for char in marker)
                or UNSAFE_PAYLOAD_MARKER.search(marker)):
            continue
        payload_type = row.get("type")
        if payload_type == "inert_expression" and not SAFE_ARITHMETIC_MARKER.fullmatch(marker):
            continue
        if (payload_type in {"inert_reflection_marker", "passive_error_observation"}
                and not SAFE_TEXT_MARKER.fullmatch(marker)):
            continue
        if payload_type == "controlled_origin_validation" and not SAFE_INVALID_HOST_MARKER.fullmatch(marker):
            continue
        if payload_type == "controlled_cache_behavior_check" and not SAFE_CACHE_PATH_MARKER.fullmatch(marker):
            continue
        if (("{{" in marker or "}}" in marker) and payload_type != "inert_expression"):
            continue
        if "://" in marker:
            parsed = urlsplit(marker)
            host = (parsed.hostname or "").lower().rstrip(".")
            if (parsed.scheme != "https" or not host.endswith(".invalid")
                    or parsed.username or parsed.password or parsed.port not in (None, 443)):
                continue
        safe.append(row)
    return safe


def safe_payload_marker(identifier: str, fallback: str) -> str:
    """Resolve a reviewed marker by stable ID; never execute arbitrary custom text."""
    for row in load_safe_live_payloads():
        if row.get("id") == identifier:
            return str(row["marker"])
    return fallback
