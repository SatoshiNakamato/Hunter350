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
_WORDLIST_META_CACHE: dict[tuple[str, tuple[tuple[str, int, int], ...]], tuple[int, str]] = {}
_CATALOG_CACHE: dict[tuple[str, int, int], dict] = {}


def clear_wordlist_cache() -> None:
    """Release cached wordlist metadata and JSON catalogs during memory trim."""
    _WORDLIST_META_CACHE.clear()
    _CATALOG_CACHE.clear()


def _read_lines(path: Path) -> list[str]:
    try:
        return [
            line.strip() for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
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


def count_wordlist_entries() -> dict[str, int]:
    """Count curated wordlist rows with bounded memory; do not materialize dictionaries."""
    paths = {
        "paths": _RESOURCE_ROOT / "wordlists" / "common_paths.txt",
        "raft_large_words": _RESOURCE_ROOT / "wordlists" / "raft-large-words.txt",
        "parameters": _RESOURCE_ROOT / "wordlists" / "api_parameters.txt",
    }
    counts = {}
    for name, path in paths.items():
        try:
            with path.open(encoding="utf-8", errors="replace") as stream:
                counts[name] = sum(
                    1 for line in stream
                    if line.strip() and not line.lstrip().startswith("#")
                )
        except OSError:
            counts[name] = 0
    return counts


def _wordlist_files(resource_root: Path) -> list[Path]:
    root = resource_root / "wordlists"
    return [root / "raft-large-words.txt", root / "common_paths.txt"]


def _wordlist_signature(resource_root: Path) -> tuple[tuple[str, int, int], ...]:
    sig = []
    for path in _wordlist_files(resource_root):
        try:
            st = path.stat()
            sig.append((path.name, st.st_mtime_ns, st.st_size))
        except OSError:
            sig.append((path.name, 0, 0))
    return tuple(sig)


def _iter_unique_words(resource_root: Path):
    seen_hashes: set[bytes] = set()
    for path in _wordlist_files(resource_root):
        try:
            with path.open(encoding="utf-8", errors="replace") as stream:
                for line in stream:
                    word = line.strip()
                    if not word or word.startswith("#"):
                        continue
                    key = hashlib.blake2b(word.encode("utf-8"), digest_size=12).digest()
                    if key in seen_hashes:
                        continue
                    seen_hashes.add(key)
                    yield word
        except OSError:
            continue


def _wordlist_meta(resource_root: Path) -> tuple[int, str]:
    sig = _wordlist_signature(resource_root)
    cache_key = (str(resource_root), sig)
    cached = _WORDLIST_META_CACHE.get(cache_key)
    if cached is not None:
        return cached
    total = 0
    digest_builder = hashlib.sha256()
    for word in _iter_unique_words(resource_root):
        if total:
            digest_builder.update(b"\n")
        digest_builder.update(word.encode("utf-8"))
        total += 1
    meta = (total, digest_builder.hexdigest())
    if len(_WORDLIST_META_CACHE) >= 4:
        _WORDLIST_META_CACHE.clear()
    _WORDLIST_META_CACHE[cache_key] = meta
    return meta


def wordlist_candidate_page(
    seed_url: str, asset: ScopedAsset, *, offset: int = 0, limit: int = 100
) -> dict:
    """Return a deterministic, resumable page by streaming without pinning 120k strings in RAM."""
    if not url_is_in_scope(seed_url, asset):
        return {"candidates": [], "next_offset": 0, "total_words": 0,
                "complete": True, "wordlist_digest": ""}
    try:
        parsed = urlsplit(seed_url)
        asset_base = urlsplit(
            asset.identifier if "://" in asset.identifier
            else parsed.scheme + "://" + asset.identifier
        )
        _ = parsed.port
        _ = asset_base.port
    except ValueError:
        return {"candidates": [], "next_offset": 0, "total_words": 0,
                "complete": True, "wordlist_digest": ""}
    total_words, digest = _wordlist_meta(_RESOURCE_ROOT)
    start = max(0, min(int(offset), total_words))
    page_size = max(1, min(int(limit), 500))
    base_path = (asset_base.path or "/").rstrip("/") or "/"
    rows = []
    seen_urls = set()
    index = start
    for word_index, word in enumerate(_iter_unique_words(_RESOURCE_ROOT)):
        if word_index < start:
            continue
        index = word_index + 1
        clean_word = word.strip("/")
        if (not clean_word or any(part in {".", ".."} for part in clean_word.split("/"))
                or any(ord(char) < 32 or ord(char) == 127 for char in clean_word)):
            continue
        relative_path = quote(clean_word, safe="/-._~")
        path = (
            base_path.rstrip("/") + "/" + relative_path
            if base_path != "/" else "/" + relative_path
        )
        url = urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))
        if url in seen_urls or not url_is_in_scope(url, asset):
            continue
        seen_urls.add(url)
        rows.append({
            "url": url, "source": "hunter350_wordlist", "word": word,
            "wordlist_index": word_index, "status": "CANDIDATE_NOT_REQUESTED",
            "scope_reference": asset.scope_reference,
        })
        if len(rows) >= page_size:
            break
    else:
        index = total_words
    return {
        "candidates": rows, "next_offset": index, "total_words": total_words,
        "complete": index >= total_words, "wordlist_digest": digest,
    }


def wordlist_candidate_urls(seed_url: str, asset: ScopedAsset, limit: int = 50) -> list[dict]:
    """Backward-compatible first-page helper; use wordlist_candidate_page to resume."""
    return wordlist_candidate_page(seed_url, asset, limit=limit)["candidates"]


def load_payload_catalog(*, custom_path: str | Path | None = None) -> dict:
    """Load built-in and user-custom metadata with stat-keyed caching."""
    def load(path: Path) -> dict:
        try:
            st = path.stat()
            cache_key = (str(path), st.st_mtime_ns, st.st_size)
            cached = _CATALOG_CACHE.get(cache_key)
            if cached is not None:
                return cached
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return {"schema_version": 1, "entries": []}
        result = value if isinstance(value, dict) and isinstance(value.get("entries"), list) else {
            "schema_version": 1, "entries": []
        }
        if len(_CATALOG_CACHE) >= 16:
            _CATALOG_CACHE.clear()
        _CATALOG_CACHE[cache_key] = result
        return result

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


def _is_safe_invalid_https_url(marker: str) -> bool:
    if marker.startswith("//") or "\\" in marker:
        return False
    try:
        parsed = urlsplit(marker)
        port = parsed.port
    except ValueError:
        return False
    host = (parsed.hostname or "").lower().rstrip(".")
    return (
        parsed.scheme.lower() == "https"
        and bool(SAFE_INVALID_HOST_MARKER.fullmatch(host))
        and "@" not in parsed.netloc
        and port in (None, 443)
    )


def load_safe_live_payloads(*, custom_path: str | Path | None = None) -> list[dict]:
    """Return only inert, explicitly reviewed markers safe for live signal checks."""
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
        if payload_type in {"owned_destination_canary", "origin_header_comparison"}:
            if not _is_safe_invalid_https_url(marker):
                continue
        if (("{{" in marker or "}}" in marker) and payload_type != "inert_expression"):
            continue
        if marker.startswith("//"):
            continue
        if "://" in marker and not _is_safe_invalid_https_url(marker):
            continue
        safe.append(row)
    return safe


def safe_payload_marker(identifier: str, fallback: str) -> str:
    """Resolve a reviewed marker by stable ID; never execute arbitrary custom text."""
    for row in load_safe_live_payloads():
        if row.get("id") == identifier:
            return str(row["marker"])
    return fallback
