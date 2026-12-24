"""Bounded SQLite WAL sidecar store for high-cardinality Hunter350 runtime state.

Keeps ``research.json`` tiny (cursors, completion flags, compact metadata) so
atomic JSON snapshots cannot OOM a 512 MB cgroup worker.
"""
from __future__ import annotations

import json
import os
import sqlite3
import stat
import time
from pathlib import Path
from typing import Any

_MAX_RUN_ROWS = 200
_MAX_ENDPOINT_HASHES_PER_PROGRAM = 20_000
_INITIALIZED: set[tuple[str, int, int]] = set()


def default_state_db_path(state_file: str | os.PathLike[str]) -> Path:
    configured = os.getenv("HUNTER350_STATE_DB_PATH", "").strip()
    if configured:
        return Path(configured)
    return Path(state_file).parent / "research-state.sqlite3"


def _connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(db_path), flags, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError("State database must be a regular file.")
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)
    conn = sqlite3.connect(str(db_path), timeout=20)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        db_id = (str(db_path.resolve()), info.st_dev, info.st_ino)
        if db_id not in _INITIALIZED:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS run_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    program TEXT NOT NULL,
                    recorded_at REAL NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_run_history_program_ts
                    ON run_history(program, recorded_at DESC);
                CREATE TABLE IF NOT EXISTS kv_collections (
                    namespace TEXT NOT NULL,
                    program TEXT NOT NULL,
                    item_key TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    updated_at REAL NOT NULL,
                    PRIMARY KEY (namespace, program, item_key)
                );
                CREATE INDEX IF NOT EXISTS idx_kv_ns_prog_ts
                    ON kv_collections(namespace, program, updated_at DESC);
                CREATE TABLE IF NOT EXISTS endpoint_fingerprints (
                    program TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    seen_at REAL NOT NULL,
                    PRIMARY KEY (program, fingerprint)
                );
            """)
            conn.commit()
            _INITIALIZED.add(db_id)
        return conn
    except Exception:
        conn.close()
        raise


class ResearchStateStore:
    """Compact SQLite-backed store for runs, inventories, hypotheses, leads, and hashes."""

    def __init__(self, state_file: str | os.PathLike[str]):
        self.db_path = default_state_db_path(state_file)

    def append_run(self, program: str, compact_run: dict[str, Any]) -> None:
        now = time.time()
        conn = _connect(self.db_path)
        try:
            with conn:
                conn.execute(
                    "INSERT INTO run_history(program, recorded_at, payload_json) VALUES (?, ?, ?)",
                    (str(program or "").lower(), now, json.dumps(compact_run, separators=(",", ":"))),
                )
                total = conn.execute("SELECT COUNT(*) FROM run_history").fetchone()[0]
                if total > _MAX_RUN_ROWS:
                    conn.execute(
                        "DELETE FROM run_history WHERE id IN "
                        "(SELECT id FROM run_history ORDER BY id ASC LIMIT ?)",
                        (total - _MAX_RUN_ROWS,),
                    )
        finally:
            conn.close()

    def recent_runs(self, limit: int = 50, program: str = "") -> list[dict[str, Any]]:
        conn = _connect(self.db_path)
        try:
            lim = max(1, min(int(limit), _MAX_RUN_ROWS))
            if program:
                rows = conn.execute(
                    "SELECT payload_json FROM run_history WHERE program=? ORDER BY id DESC LIMIT ?",
                    (program.lower(), lim),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT payload_json FROM run_history ORDER BY id DESC LIMIT ?",
                    (lim,),
                ).fetchall()
            out = []
            for row in reversed(rows):
                try:
                    value = json.loads(row["payload_json"])
                    if isinstance(value, dict):
                        out.append(value)
                except json.JSONDecodeError:
                    continue
            return out
        finally:
            conn.close()

    def put_item(
        self, namespace: str, program: str, item_key: str, value: Any,
        *, max_per_program: int = 2000,
    ) -> None:
        now = time.time()
        conn = _connect(self.db_path)
        try:
            with conn:
                conn.execute(
                    """INSERT INTO kv_collections(namespace, program, item_key, payload_json, updated_at)
                       VALUES (?, ?, ?, ?, ?)
                       ON CONFLICT(namespace, program, item_key)
                       DO UPDATE SET payload_json=excluded.payload_json, updated_at=excluded.updated_at""",
                    (namespace, program.lower(), str(item_key)[:300],
                     json.dumps(value, separators=(",", ":")), now),
                )
                count = conn.execute(
                    "SELECT COUNT(*) FROM kv_collections WHERE namespace=? AND program=?",
                    (namespace, program.lower()),
                ).fetchone()[0]
                if count > max_per_program:
                    conn.execute(
                        """DELETE FROM kv_collections WHERE rowid IN (
                               SELECT rowid FROM kv_collections
                               WHERE namespace=? AND program=?
                               ORDER BY updated_at ASC LIMIT ?
                           )""",
                        (namespace, program.lower(), count - max_per_program),
                    )
        finally:
            conn.close()

    def get_collection(self, namespace: str, program: str, *, limit: int = 2000) -> dict[str, Any]:
        conn = _connect(self.db_path)
        try:
            rows = conn.execute(
                """SELECT item_key, payload_json FROM kv_collections
                   WHERE namespace=? AND program=?
                   ORDER BY updated_at ASC LIMIT ?""",
                (namespace, program.lower(), max(1, int(limit))),
            ).fetchall()
            out: dict[str, Any] = {}
            for row in rows:
                try:
                    out[str(row["item_key"])] = json.loads(row["payload_json"])
                except json.JSONDecodeError:
                    continue
            return out
        finally:
            conn.close()

    def record_endpoint_fingerprints(self, program: str, fingerprints: list[str]) -> int:
        if not fingerprints:
            return 0
        now = time.time()
        prog = str(program or "").lower()
        conn = _connect(self.db_path)
        added = 0
        try:
            with conn:
                for fp in fingerprints:
                    token = str(fp or "")[:64]
                    if not token:
                        continue
                    cur = conn.execute(
                        "INSERT OR IGNORE INTO endpoint_fingerprints(program, fingerprint, seen_at) VALUES (?, ?, ?)",
                        (prog, token, now),
                    )
                    added += max(0, cur.rowcount)
                count = conn.execute(
                    "SELECT COUNT(*) FROM endpoint_fingerprints WHERE program=?",
                    (prog,),
                ).fetchone()[0]
                if count > _MAX_ENDPOINT_HASHES_PER_PROGRAM:
                    conn.execute(
                        """DELETE FROM endpoint_fingerprints WHERE rowid IN (
                               SELECT rowid FROM endpoint_fingerprints
                               WHERE program=? ORDER BY seen_at ASC LIMIT ?
                           )""",
                        (prog, count - _MAX_ENDPOINT_HASHES_PER_PROGRAM),
                    )
            return added
        finally:
            conn.close()

    def get_endpoint_fingerprints(self, program: str) -> set[str]:
        conn = _connect(self.db_path)
        try:
            rows = conn.execute(
                "SELECT fingerprint FROM endpoint_fingerprints WHERE program=?",
                (str(program or "").lower(),),
            ).fetchall()
            return {str(row["fingerprint"]) for row in rows}
        finally:
            conn.close()

    def prune_rate_limits(self, max_age_seconds: float = 86400) -> int:
        cutoff = time.time() - max(60.0, float(max_age_seconds))
        conn = _connect(self.db_path)
        try:
            with conn:
                cur = conn.execute(
                    "DELETE FROM kv_collections WHERE namespace='work_rate_limits' AND updated_at < ?",
                    (cutoff,),
                )
                return max(0, cur.rowcount)
        finally:
            conn.close()
