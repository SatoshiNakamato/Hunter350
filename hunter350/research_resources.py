"""Load curated Hunter350 wordlists and payload metadata without network access."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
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
            with path.open(encoding="utf-8") as stream:
                counts[name] = sum(
                    1 for line in stream
                    if line.strip() and not line.lstrip().startswith("#")
                )
        except OSError:
            counts[name] = 0
    return counts


def _wordlist_index() -> tuple[Path, str, int]:
    """Build/reuse a disk-backed deduplicated index; never pin 120k words in RAM."""
    from .research_knowledge import default_database_path

    database = default_database_path()
    root = _RESOURCE_ROOT / "wordlists"
    filenames = ("raft-large-words.txt", "common_paths.txt")
    signature_parts = [str(root.resolve())]
    for filename in filenames:
        path = root / filename
        try:
            stat = path.stat()
            signature_parts.append(f"{filename}:{stat.st_size}:{stat.st_mtime_ns}")
        except OSError:
            signature_parts.append(f"{filename}:missing")
    signature = "|".join(signature_parts)

    connection = None
    try:
        database.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if database.is_symlink():
            raise RuntimeError("Wordlist index database must not be a symbolic link.")
        connection = sqlite3.connect(str(database), timeout=30)
        try:
            os.chmod(database, 0o600)
        except OSError:
            pass
        connection.execute("PRAGMA busy_timeout=30000")
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute(
            "CREATE TABLE IF NOT EXISTS wordlist_entries "
            "(position INTEGER PRIMARY KEY, word TEXT NOT NULL UNIQUE)"
        )
        connection.execute(
            "CREATE TABLE IF NOT EXISTS wordlist_index_meta "
            "(key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
        metadata = dict(connection.execute(
            "SELECT key, value FROM wordlist_index_meta"
        ).fetchall())
        if (metadata.get("signature") == signature
                and metadata.get("digest")
                and metadata.get("total_words", "").isdigit()):
            return database, metadata["digest"], int(metadata["total_words"])

        connection.execute("BEGIN IMMEDIATE")
        connection.execute("DELETE FROM wordlist_entries")
        digest_builder = hashlib.sha256()
        position = 0
        for filename in filenames:
            try:
                stream = (root / filename).open(encoding="utf-8")
            except OSError:
                continue
            with stream:
                for line in stream:
                    word = line.strip()
                    if not word or word.startswith("#"):
                        continue
                    cursor = connection.execute(
                        "INSERT OR IGNORE INTO wordlist_entries(position, word) VALUES (?, ?)",
                        (position, word),
                    )
                    if cursor.rowcount:
                        if position:
                            digest_builder.update(b"\n")
                        digest_builder.update(word.encode("utf-8"))
                        position += 1
        digest = digest_builder.hexdigest()
        connection.execute(
            "INSERT INTO wordlist_index_meta(key, value) VALUES('signature', ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (signature,),
        )
        connection.execute(
            "INSERT INTO wordlist_index_meta(key, value) VALUES('digest', ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (digest,),
        )
        connection.execute(
            "INSERT INTO wordlist_index_meta(key, value) VALUES('total_words', ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (str(position),),
        )
        connection.commit()
        return database, digest, position
    except (OSError, sqlite3.Error) as exc:
        if connection is not None:
            connection.rollback()
        raise RuntimeError("Disk-backed wordlist index is unavailable.") from exc
    finally:
        if connection is not None:
            connection.close()


def wordlist_candidate_page(
    seed_url: str, asset: ScopedAsset, *, offset: int = 0, limit: int = 100
) -> dict:
    """Return a resumable page from a WAL-backed index without a resident wordlist."""
    if not url_is_in_scope(seed_url, asset):
        return {"candidates": [], "next_offset": 0, "total_words": 0,
                "complete": True, "wordlist_digest": ""}
    database, digest, total_words = _wordlist_index()
    try:
        start = max(0, min(int(offset), total_words))
        page_size = max(1, min(int(limit), 500))
    except (TypeError, ValueError):
        start, page_size = 0, 100
    parsed = urlsplit(seed_url)
    asset_base = urlsplit(
        asset.identifier if "://" in asset.identifier
        else parsed.scheme + "://" + asset.identifier
    )
    base_path = (asset_base.path or "/").rstrip("/") or "/"
    rows = []
    seen_urls = set()
    next_offset = start
    connection = sqlite3.connect(str(database), timeout=30)
    try:
        connection.execute("PRAGMA busy_timeout=30000")
        cursor = connection.execute(
            "SELECT position, word FROM wordlist_entries "
            "WHERE position >= ? ORDER BY position",
            (start,),
        )
        for position, word in cursor:
            next_offset = int(position) + 1
            clean_word = str(word).strip("/")
            if (not clean_word or any(part in {".", ".."} for part in clean_word.split("/"))
                    or any(ord(char) < 32 for char in clean_word)):
                if len(rows) >= page_size:
                    break
                continue
            relative_path = quote(clean_word, safe="/-._~")
            path = (
                base_path.rstrip("/") + "/" + relative_path
                if base_path != "/" else "/" + relative_path
            )
            url = urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))
            if url not in seen_urls and url_is_in_scope(url, asset):
                seen_urls.add(url)
                rows.append({
                    "url": url, "source": "hunter350_wordlist", "word": str(word),
                    "wordlist_index": int(position), "status": "CANDIDATE_NOT_REQUESTED",
                    "scope_reference": asset.scope_reference,
                })
            if len(rows) >= page_size:
                break
    finally:
        connection.close()
    return {
        "candidates": rows, "next_offset": next_offset, "total_words": total_words,
        "complete": next_offset >= total_words, "wordlist_digest": digest,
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
        if payload_type == "owned_destination_canary":
            try:
                parsed = urlsplit(marker)
                port = parsed.port
            except ValueError:
                continue
            host = (parsed.hostname or "").lower().rstrip(".")
            if (parsed.scheme.lower() != "https" or not host.endswith(".invalid")
                    or parsed.username is not None or parsed.password is not None
                    or "@" in parsed.netloc or port not in (None, 443)
                    or parsed.query or parsed.fragment):
                continue
        elif "://" in marker:
            try:
                parsed = urlsplit(marker)
                port = parsed.port
            except ValueError:
                continue
            host = (parsed.hostname or "").lower().rstrip(".")
            if (parsed.scheme.lower() != "https" or not host.endswith(".invalid")
                    or parsed.username is not None or parsed.password is not None
                    or "@" in parsed.netloc or port not in (None, 443)
                    or parsed.query or parsed.fragment):
                continue
        safe.append(row)
    return safe


def safe_payload_marker(identifier: str, fallback: str) -> str:
    """Resolve a reviewed marker by stable ID; never execute arbitrary custom text."""
    for row in load_safe_live_payloads():
        if row.get("id") == identifier:
            return str(row["marker"])
    return fallback
