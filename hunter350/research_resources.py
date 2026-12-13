"""Load curated Hunter350 wordlists and payload metadata without network access."""
from __future__ import annotations

import hashlib
import json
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


def load_payload_catalog() -> dict:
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
    custom = load(_RESOURCE_ROOT / "payloads" / "custom_payloads.json")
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
