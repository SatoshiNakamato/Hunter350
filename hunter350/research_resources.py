"""Load curated Hunter350 wordlists and payload metadata without network access."""
from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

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


def wordlist_candidate_urls(seed_url: str, asset: ScopedAsset, limit: int = 50) -> list[dict]:
    """Build same-scope URL candidates for inventory/research; sends no requests."""
    if not url_is_in_scope(seed_url, asset):
        return []
    parsed = urlsplit(seed_url)
    base_path = parsed.path.rstrip("/")
    candidates = []
    seen = set()
    lists = load_wordlists()\n    candidates_words = lists["raft_large_words"] + lists["paths"]\n    for word in candidates_words:
        path = "/" + word.lstrip("/")
        url = urlunsplit(("https", parsed.netloc, path, "", ""))
        if url in seen or not url_is_in_scope(url, asset):
            continue
        seen.add(url)
        candidates.append({
            "url": url,
            "source": "hunter350_wordlist",
            "word": word,
            "status": "CANDIDATE_NOT_REQUESTED",
            "scope_reference": asset.scope_reference,
        })
        if len(candidates) >= max(1, min(int(limit), 100)):
            break
    return candidates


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
