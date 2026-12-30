"""Persistent, privacy-minimal map of browser-observed endpoint relationships."""
from __future__ import annotations

import hashlib
import re
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

from .research_knowledge import default_database_path

_SAFE_SEGMENTS = {
    "api", "v1", "v2", "v3", "graphql", "gql", "rest", "auth", "oauth",
    "users", "user", "accounts", "account", "admin", "orders", "order",
    "products", "product", "files", "file", "upload", "download", "search",
    "payments", "payment", "webhooks", "webhook", "settings", "profile",
    "teams", "team", "projects", "project",
}


def _route_identity(value: object) -> tuple[str, str, str]:
    """Build a stable route fingerprint without retaining query or ID values."""
    try:
        parsed = urlsplit(str(value or ""))
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                or parsed.username or parsed.password):
            return "", "", ""
        host = parsed.hostname.lower().rstrip(".")
        port = parsed.port
        if port not in (None, 80, 443):
            host += ":" + str(port)
        segments = []
        for segment in (parsed.path or "/").split("/"):
            if not segment:
                continue
            normalized = segment.lower()
            if normalized in _SAFE_SEGMENTS or re.fullmatch(r"v[0-9]{1,3}", normalized):
                segments.append(normalized)
            elif re.fullmatch(r"[0-9]{1,18}", normalized):
                segments.append("{id}")
            elif re.fullmatch(r"[a-f0-9]{8}-[a-f0-9-]{20,}", normalized):
                segments.append("{uuid}")
            else:
                segments.append("{segment}")
        path = "/" + "/".join(segments) if segments else "/"
        identity = "|".join((parsed.scheme.lower(), host, path))
        fingerprint = hashlib.sha256(identity.encode("utf-8")).hexdigest()
        return fingerprint, host, path
    except (TypeError, ValueError):
        return "", "", ""


def _db_path() -> Path:
    return default_database_path()


def _initialize(connection: sqlite3.Connection) -> None:
    connection.executescript("""
        CREATE TABLE IF NOT EXISTS recon_nodes (
            program TEXT NOT NULL, fingerprint TEXT NOT NULL, host TEXT NOT NULL,
            path_template TEXT NOT NULL, provenance TEXT NOT NULL,
            first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
            observations INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY(program, fingerprint)
        );
        CREATE TABLE IF NOT EXISTS recon_edges (
            program TEXT NOT NULL, source_fingerprint TEXT NOT NULL,
            target_fingerprint TEXT NOT NULL, relation TEXT NOT NULL,
            provenance TEXT NOT NULL, first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL, observations INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY(program, source_fingerprint, target_fingerprint, relation)
        );
        CREATE INDEX IF NOT EXISTS idx_recon_nodes_program_host
            ON recon_nodes(program, host);
        CREATE INDEX IF NOT EXISTS idx_recon_edges_program
            ON recon_edges(program, last_seen);
    """)


def record_browser_observations(program: str, page_url: str, endpoints: list[dict]) -> int:
    """Record page-to-endpoint edges after browser.py enforces current scope."""
    program = re.sub(r"[^A-Za-z0-9_.-]", "", str(program or ""))[:100]
    page_fp, page_host, page_path = _route_identity(page_url)
    if not program or not page_fp:
        return 0
    database = _db_path()
    try:
        database.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        connection = sqlite3.connect(str(database), timeout=10)
        try:
            connection.execute("PRAGMA busy_timeout=10000")
            _initialize(connection)
            now = datetime.now(UTC).isoformat()

            def record_node(fingerprint: str, host: str, path: str, source: str) -> None:
                connection.execute("""
                    INSERT INTO recon_nodes
                    (program, fingerprint, host, path_template, provenance,
                     first_seen, last_seen, observations)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 1)
                    ON CONFLICT(program, fingerprint) DO UPDATE SET
                        last_seen=excluded.last_seen,
                        observations=recon_nodes.observations + 1,
                        provenance=CASE
                            WHEN instr(recon_nodes.provenance, excluded.provenance)=0
                            THEN substr(recon_nodes.provenance || "," || excluded.provenance, 1, 160)
                            ELSE recon_nodes.provenance END
                """, (program, fingerprint, host, path, source[:80], now, now))

            record_node(page_fp, page_host, page_path, "browser_page")
            recorded = 0
            for row in (endpoints or [])[:120]:
                if not isinstance(row, dict):
                    continue
                fingerprint, host, path = _route_identity(row.get("url"))
                if not fingerprint:
                    continue
                source = str(row.get("source") or "browser_observed")[:80]
                record_node(fingerprint, host, path, source)
                relation = "same_host_request" if host == page_host else "cross_host_request"
                connection.execute("""
                    INSERT INTO recon_edges
                    (program, source_fingerprint, target_fingerprint, relation, provenance,
                     first_seen, last_seen, observations)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 1)
                    ON CONFLICT(program, source_fingerprint, target_fingerprint, relation)
                    DO UPDATE SET last_seen=excluded.last_seen,
                                  observations=recon_edges.observations + 1
                """, (program, page_fp, fingerprint, relation, source, now, now))
                recorded += 1
            # Bound persistent growth for the small Northflank worker.
            connection.execute("""
                DELETE FROM recon_edges WHERE rowid IN (
                    SELECT rowid FROM recon_edges WHERE program=?
                    ORDER BY last_seen DESC LIMIT -1 OFFSET 20000
                )
            """, (program,))
            connection.execute("""
                DELETE FROM recon_nodes WHERE rowid IN (
                    SELECT rowid FROM recon_nodes WHERE program=?
                    ORDER BY last_seen DESC LIMIT -1 OFFSET 10000
                )
            """, (program,))
            connection.commit()
            return recorded
        finally:
            connection.close()
    except (OSError, sqlite3.Error):
        return 0


def recon_map_snapshot(program: str, limit: int = 200) -> dict:
    """Return bounded route templates, fingerprints, and discovery provenance."""
    program = re.sub(r"[^A-Za-z0-9_.-]", "", str(program or ""))[:100]
    if not program:
        return {"status": "INVALID_PROGRAM", "nodes": [], "edges": []}
    limit = max(1, min(int(limit), 500))
    database = _db_path()
    if not database.exists():
        return {"status": "EMPTY", "nodes": [], "edges": []}
    try:
        connection = sqlite3.connect(str(database), timeout=10)
        connection.row_factory = sqlite3.Row
        try:
            nodes = [dict(row) for row in connection.execute("""
                SELECT fingerprint, host, path_template, provenance, first_seen, last_seen, observations
                FROM recon_nodes WHERE program=? ORDER BY last_seen DESC LIMIT ?
            """, (program, limit))]
            edges = [dict(row) for row in connection.execute("""
                SELECT source_fingerprint, target_fingerprint, relation, provenance,
                       first_seen, last_seen, observations
                FROM recon_edges WHERE program=? ORDER BY last_seen DESC LIMIT ?
            """, (program, limit * 2))]
            return {"status": "OK", "nodes": nodes, "edges": edges}
        finally:
            connection.close()
    except sqlite3.Error:
        return {"status": "UNAVAILABLE", "nodes": [], "edges": []}
