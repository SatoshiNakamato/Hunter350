"""Persistent, searchable research knowledge and append-only test history.

This module is an original Hunter350 implementation of a local research
knowledge store. It records test metadata, false-positive traps, anomalies,
and provenance-labelled reference notes. It never sends network requests,
executes imported content, or treats a reference as authorization or proof.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import uuid
from datetime import UTC
from pathlib import Path
from urllib.parse import urlsplit

TRUST_TIERS = {"observed", "reported", "hypothesis", "unverified"}
OUTCOMES = {"evidence_captured", "signal", "no_signal", "blocked", "not_tested", "hypothesis"}
CHANNELS = {"live", "fixture", "reference"}
_MAX_TEXT = 12000


class KnowledgeStoreError(RuntimeError):
    """Raised when the local knowledge store cannot safely be read or written."""


def _now() -> str:
    from datetime import datetime
    return datetime.now(UTC).isoformat()


def _clean(value: object, limit: int = _MAX_TEXT, *, redact_opaque: bool = True) -> str:
    """Remove credentials, JSON-quoted secrets, URLs, and high-entropy opaque tokens."""
    from .redaction import redact

    text = redact(value, strip_url_values=True, redact_opaque=redact_opaque)
    text = re.sub(r"(?i)https?://[^\s\"'<>]+", "[URL REDACTED]", text)
    return text[:limit]


def _endpoint_fingerprint(value: object) -> str:
    """Hash endpoint identity; return empty string for blank/malformed URLs."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    try:
        parsed = urlsplit(raw)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port
    except (TypeError, ValueError):
        return ""
    if not scheme or not host:
        return ""
    identity = "|".join((scheme, host, str(port or ""), parsed.path or "/"))
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def default_database_path() -> Path:
    configured = os.getenv("HUNTER350_KNOWLEDGE_DB", "").strip()
    if configured:
        return Path(configured)
    configured_state = os.getenv("HUNTER350_RESEARCH_STATE", "").strip()
    state_path = Path(configured_state or ".hunter350-state/research.json")
    return state_path.parent / "research-knowledge.sqlite3"


def prepare_validation_events(program: str, results: list[dict] | None) -> list[dict]:
    """Convert validator rows to privacy-minimal, retryable append-only events."""
    events = []
    for row in results or []:
        if not isinstance(row, dict):
            continue
        status = str(row.get("status") or "UNKNOWN").upper()[:100]
        proof = str(row.get("proof_status") or "NOT_PROVEN").upper()[:80]
        adapter = str(row.get("proof_adapter") or row.get("adapter") or row.get("check") or "unknown")
        is_fixture = "fixture" in adapter.lower() or status.startswith("FIXTURE_")
        signal = bool(row.get("signals")) or any(row.get(key) is True for key in (
            "marker_reflected", "database_error_signal", "arithmetic_result_observed",
            "external_location", "typename_returned", "callback_observed",
        ))
        if status.startswith("SKIPPED"):
            outcome = "not_tested"
        elif status.startswith("BLOCKED") or "ERROR" in status or status.endswith("_FAILED"):
            outcome = "blocked"
        elif proof == "EVIDENCE_CAPTURED":
            outcome = "evidence_captured"
        elif signal:
            outcome = "signal"
        elif status.startswith(("PENDING", "HYPOTHESIS", "LEAD")):
            outcome = "hypothesis"
        else:
            outcome = "no_signal"
        events.append({
            "event_id": uuid.uuid4().hex,
            "program": _clean(program, 160, redact_opaque=False),
            "vulnerability_class": _clean(row.get("class") or row.get("check") or "unknown", 100, redact_opaque=False).lower(),
            "technique": _clean(adapter, 160, redact_opaque=False),
            "outcome": outcome,
            "status": status,
            "proof_status": proof,
            "evidence_tier": "observed" if signal or proof == "EVIDENCE_CAPTURED" else "hypothesis",
            "channel": "fixture" if is_fixture else "live",
            "endpoint_fingerprint": _endpoint_fingerprint(row.get("endpoint") or row.get("target_url") or row.get("url")),
            "occurred_at": _now(),
        })
    return events


_INITIALIZED_DBS: set[tuple[str, int, int]] = set()
_MAX_LEDGER_ROWS = 100_000


def _fts_quote_query(query: str) -> str:
    tokens = [tok for tok in re.findall(r"[A-Za-z0-9_]+", query) if tok][:16]
    return " ".join(f'"{tok}"' for tok in tokens)


class KnowledgeStore:
    """SQLite/FTS5 local store for reusable knowledge and append-only test events."""

    def __init__(self, path: str | os.PathLike[str] | None = None):
        self.path = Path(path) if path is not None else default_database_path()

    def _connect(self):
        import stat

        connection = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(self.path), flags, 0o600)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode):
                    raise KnowledgeStoreError("Research knowledge database must be a regular file.")
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
            connection = sqlite3.connect(str(self.path), timeout=30)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA busy_timeout=30000")
            connection.execute("PRAGMA foreign_keys=ON")
            return connection
        except (OSError, sqlite3.Error) as exc:
            if connection is not None:
                try:
                    connection.close()
                except sqlite3.Error:
                    pass
            if isinstance(exc, KnowledgeStoreError):
                raise
            raise KnowledgeStoreError("Research knowledge database is unavailable.") from exc

    def _db_identity(self) -> tuple[str, int, int] | None:
        try:
            st = self.path.lstat()
            return (str(self.path.resolve()), st.st_dev, st.st_ino)
        except OSError:
            return None

    def initialize(self) -> None:
        db_id = self._db_identity()
        if db_id is not None and db_id in _INITIALIZED_DBS:
            return
        connection = self._connect()
        try:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS knowledge_documents (
                    id INTEGER PRIMARY KEY,
                    kind TEXT NOT NULL CHECK(kind IN ('reference','lesson')),
                    title TEXT NOT NULL,
                    body TEXT NOT NULL,
                    vulnerability_class TEXT NOT NULL DEFAULT '',
                    program TEXT NOT NULL DEFAULT '',
                    source_url TEXT NOT NULL DEFAULT '',
                    source_revision TEXT NOT NULL DEFAULT '',
                    content_sha256 TEXT NOT NULL,
                    trust_tier TEXT NOT NULL CHECK(trust_tier IN ('observed','reported','hypothesis','unverified')),
                    created_at TEXT NOT NULL,
                    UNIQUE(kind, program, source_url, source_revision, content_sha256)
                );
                CREATE TABLE IF NOT EXISTS test_ledger (
                    event_id TEXT PRIMARY KEY,
                    program TEXT NOT NULL,
                    vulnerability_class TEXT NOT NULL,
                    technique TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    status TEXT NOT NULL,
                    proof_status TEXT NOT NULL,
                    evidence_tier TEXT NOT NULL,
                    channel TEXT NOT NULL CHECK(channel IN ('live','fixture','reference')),
                    endpoint_fingerprint TEXT NOT NULL DEFAULT '',
                    occurred_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_test_program_class
                    ON test_ledger(program, vulnerability_class, occurred_at);
                CREATE TABLE IF NOT EXISTS false_positives (
                    id INTEGER PRIMARY KEY,
                    program TEXT NOT NULL DEFAULT '',
                    vulnerability_class TEXT NOT NULL,
                    pattern TEXT NOT NULL,
                    explanation TEXT NOT NULL,
                    provenance TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS anomalies (
                    id INTEGER PRIMARY KEY,
                    program TEXT NOT NULL DEFAULT '',
                    vulnerability_class TEXT NOT NULL DEFAULT '',
                    summary TEXT NOT NULL,
                    benign_alternatives TEXT NOT NULL DEFAULT '',
                    falsifier TEXT NOT NULL DEFAULT '',
                    disposition TEXT NOT NULL DEFAULT 'OPEN',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at TEXT NOT NULL
                );
            """)
            migration = connection.execute(
                "SELECT 1 FROM schema_migrations WHERE version=1"
            ).fetchone()
            if migration is None:
                with connection:
                    connection.execute("""
                        DELETE FROM test_ledger
                        WHERE rowid NOT IN (
                            SELECT MAX(rowid) FROM test_ledger
                            GROUP BY program, vulnerability_class, technique, outcome,
                                     status, proof_status, evidence_tier, channel,
                                     endpoint_fingerprint, substr(occurred_at, 1, 10)
                        )
                    """)
                    connection.execute("""
                        CREATE UNIQUE INDEX IF NOT EXISTS uq_test_ledger_daily_observation
                        ON test_ledger(
                            program, vulnerability_class, technique, outcome, status,
                            proof_status, evidence_tier, channel, endpoint_fingerprint,
                            substr(occurred_at, 1, 10)
                        )
                    """)
                    connection.execute(
                        "INSERT INTO schema_migrations(version, applied_at) VALUES(1, ?)",
                        (_now(),),
                    )
            try:
                fts_existed = bool(connection.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='knowledge_fts'"
                ).fetchone())
                connection.execute("""
                    CREATE VIRTUAL TABLE IF NOT EXISTS knowledge_fts
                    USING fts5(title, body, vulnerability_class, content='knowledge_documents', content_rowid='id')
                """)
                connection.executescript("""
                    CREATE TRIGGER IF NOT EXISTS knowledge_ai AFTER INSERT ON knowledge_documents BEGIN
                      INSERT INTO knowledge_fts(rowid,title,body,vulnerability_class)
                      VALUES(new.id,new.title,new.body,new.vulnerability_class);
                    END;
                    CREATE TRIGGER IF NOT EXISTS knowledge_ad AFTER DELETE ON knowledge_documents BEGIN
                      INSERT INTO knowledge_fts(knowledge_fts,rowid,title,body,vulnerability_class)
                      VALUES('delete',old.id,old.title,old.body,old.vulnerability_class);
                    END;
                    CREATE TRIGGER IF NOT EXISTS knowledge_au AFTER UPDATE ON knowledge_documents BEGIN
                      INSERT INTO knowledge_fts(knowledge_fts,rowid,title,body,vulnerability_class)
                      VALUES('delete',old.id,old.title,old.body,old.vulnerability_class);
                      INSERT INTO knowledge_fts(rowid,title,body,vulnerability_class)
                      VALUES(new.id,new.title,new.body,new.vulnerability_class);
                    END;
                """)
                if not fts_existed:
                    doc_count = connection.execute("SELECT COUNT(*) FROM knowledge_documents").fetchone()[0]
                    if doc_count:
                        connection.execute("INSERT INTO knowledge_fts(knowledge_fts) VALUES('rebuild')")
            except sqlite3.OperationalError:
                pass
            connection.commit()
            fresh_id = self._db_identity()
            if fresh_id is not None:
                _INITIALIZED_DBS.add(fresh_id)
        except sqlite3.Error as exc:
            raise KnowledgeStoreError("Research knowledge schema could not be initialized.") from exc
        finally:
            connection.close()

    def record_events(self, events: list[dict]) -> int:
        if not events:
            return 0
        self.initialize()
        connection = self._connect()
        inserted = 0
        try:
            with connection:
                for event in events:
                    if not isinstance(event, dict) or not event.get("event_id"):
                        continue
                    cursor = connection.execute("""
                        INSERT OR IGNORE INTO test_ledger
                        (event_id,program,vulnerability_class,technique,outcome,status,
                         proof_status,evidence_tier,channel,endpoint_fingerprint,occurred_at)
                        VALUES(?,?,?,?,?,?,?,?,?,?,?)
                    """, (
                        str(event["event_id"]), _clean(event.get("program"), 160, redact_opaque=False),
                        _clean(event.get("vulnerability_class"), 100, redact_opaque=False).lower(),
                        _clean(event.get("technique"), 160, redact_opaque=False),
                        event.get("outcome") if event.get("outcome") in OUTCOMES else "hypothesis",
                        _clean(event.get("status"), 100, redact_opaque=False),
                        _clean(event.get("proof_status"), 80, redact_opaque=False),
                        event.get("evidence_tier") if event.get("evidence_tier") in TRUST_TIERS else "unverified",
                        event.get("channel") if event.get("channel") in CHANNELS else "live",
                        str(event.get("endpoint_fingerprint") or "")[:64],
                        _clean(event.get("occurred_at") or _now(), 50, redact_opaque=False),
                    ))
                    inserted += cursor.rowcount
                if inserted:
                    total = connection.execute("SELECT COUNT(*) FROM test_ledger").fetchone()[0]
                    if total > _MAX_LEDGER_ROWS:
                        excess = total - _MAX_LEDGER_ROWS
                        connection.execute(
                            "DELETE FROM test_ledger WHERE rowid IN (SELECT rowid FROM test_ledger ORDER BY occurred_at ASC LIMIT ?)",
                            (excess,),
                        )
            return inserted
        except sqlite3.Error as exc:
            raise KnowledgeStoreError("Research test history could not be persisted.") from exc
        finally:
            connection.close()

    def add_document(self, title: str, body: str, *, kind: str = "reference",
                     vulnerability_class: str = "", program: str = "",
                     source_url: str = "", source_revision: str = "",
                     trust_tier: str = "unverified") -> dict:
        if kind not in {"reference", "lesson"} or trust_tier not in TRUST_TIERS:
            raise ValueError("Invalid knowledge document kind or trust tier.")
        if kind == "lesson" and not str(program or "").strip():
            raise ValueError("Engagement-specific lessons require an explicit program.")
        clean_title, clean_body = _clean(title, 300), _clean(body)
        if not clean_title or not clean_body:
            raise ValueError("Knowledge title and body are required.")
        try:
            parsed_source = urlsplit(str(source_url or ""))
            if (parsed_source.scheme != "https" or not parsed_source.hostname
                    or "@" in parsed_source.netloc
                    or parsed_source.port not in (None, 443)
                    or parsed_source.query or parsed_source.fragment):
                source_url = ""
            else:
                source_url = "https://" + parsed_source.netloc.lower() + parsed_source.path
        except (TypeError, ValueError):
            source_url = ""
        source_revision = _clean(source_revision, 120, redact_opaque=False)
        digest = hashlib.sha256((clean_title + "\n" + clean_body).encode()).hexdigest()
        clean_program = _clean(program, 160, redact_opaque=False)
        self.initialize()
        connection = self._connect()
        try:
            with connection:
                cursor = connection.execute("""
                    INSERT OR IGNORE INTO knowledge_documents
                    (kind,title,body,vulnerability_class,program,source_url,source_revision,
                     content_sha256,trust_tier,created_at)
                    VALUES(?,?,?,?,?,?,?,?,?,?)
                """, (kind, clean_title, clean_body,
                      _clean(vulnerability_class, 100, redact_opaque=False).lower(), clean_program,
                      source_url, source_revision, digest, trust_tier, _now()))
                row = connection.execute("""
                    SELECT id,trust_tier,content_sha256 FROM knowledge_documents
                    WHERE kind=? AND program=? AND source_url=? AND source_revision=? AND content_sha256=?
                """, (kind, clean_program, source_url, source_revision, digest)).fetchone()
            return {"id": row["id"], "inserted": cursor.rowcount == 1,
                    "trust_tier": row["trust_tier"], "sha256": row["content_sha256"]}
        except sqlite3.Error as exc:
            raise KnowledgeStoreError("Knowledge document could not be stored.") from exc
        finally:
            connection.close()

    def search(self, query: str, *, vulnerability_class: str = "",
               program: str = "", limit: int = 8) -> list[dict]:
        query = _clean(query, 300, redact_opaque=False).strip()
        if not query:
            return []
        self.initialize()
        connection = self._connect()
        limit = max(1, min(int(limit), 50))
        safe_program = _clean(program, 160, redact_opaque=False)
        fts_query = _fts_quote_query(query)
        try:
            rows = []
            if fts_query:
                try:
                    rows = connection.execute("""
                        SELECT d.id,d.kind,d.title,d.body,d.vulnerability_class,
                               d.program,d.source_url,d.source_revision,d.trust_tier,d.created_at
                        FROM knowledge_fts JOIN knowledge_documents d ON d.id=knowledge_fts.rowid
                        WHERE knowledge_fts MATCH ? AND (?='' OR d.vulnerability_class=?)
                          AND (d.kind='reference' OR (?<>'' AND d.program=?))
                        ORDER BY rank LIMIT ?
                    """, (fts_query, vulnerability_class.lower(), vulnerability_class.lower(),
                          safe_program, safe_program, limit)).fetchall()
                except sqlite3.OperationalError:
                    rows = []
            if not rows:
                escaped = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                pattern = "%" + escaped + "%"
                rows = connection.execute("""
                    SELECT id,kind,title,body,vulnerability_class,program,source_url,
                           source_revision,trust_tier,created_at
                    FROM knowledge_documents
                    WHERE (title LIKE ? ESCAPE '\\' OR body LIKE ? ESCAPE '\\')
                      AND (?='' OR vulnerability_class=?)
                      AND (kind='reference' OR (?<>'' AND program=?))
                    ORDER BY id DESC LIMIT ?
                """, (pattern, pattern, vulnerability_class.lower(),
                      vulnerability_class.lower(), safe_program, safe_program, limit)).fetchall()
            return [dict(row) for row in rows]
        except sqlite3.Error as exc:
            raise KnowledgeStoreError("Knowledge search could not be completed.") from exc
        finally:
            connection.close()

    def prior_tests(self, program: str, *, vulnerability_class: str = "",
                    limit: int = 100) -> list[dict]:
        """Read test history only for an explicitly selected program."""
        if not str(program or "").strip():
            return []
        self.initialize()
        connection = self._connect()
        try:
            rows = connection.execute("""
                SELECT vulnerability_class,technique,outcome,status,proof_status,
                       evidence_tier,channel,endpoint_fingerprint,occurred_at
                FROM test_ledger WHERE program=? AND (?='' OR vulnerability_class=?)
                ORDER BY occurred_at DESC LIMIT ?
            """, (_clean(program, 160), vulnerability_class.lower(),
                  vulnerability_class.lower(), max(1, min(int(limit), 500)))).fetchall()
            return [dict(row) for row in rows]
        except sqlite3.Error as exc:
            raise KnowledgeStoreError("Prior test history could not be read.") from exc
        finally:
            connection.close()

    def tested_endpoint_fingerprints(self, program: str, *, channel: str = "live") -> set[str]:
        """Return all distinct tested endpoint fingerprints for one program/channel."""
        if not str(program or "").strip():
            return set()
        if channel not in CHANNELS:
            raise ValueError("Unsupported research channel.")
        self.initialize()
        connection = self._connect()
        try:
            rows = connection.execute("""
                SELECT DISTINCT endpoint_fingerprint FROM test_ledger
                WHERE program=? AND channel=? AND outcome IN ('evidence_captured','signal','no_signal')
                  AND endpoint_fingerprint<>''
            """, (_clean(program, 160), channel)).fetchall()
            return {str(row["endpoint_fingerprint"]) for row in rows if row["endpoint_fingerprint"]}
        except sqlite3.Error as exc:
            raise KnowledgeStoreError("Tested endpoint fingerprints could not be read.") from exc
        finally:
            connection.close()

    def record_false_positive(self, vulnerability_class: str, pattern: str,
                              explanation: str, *, program: str = "",
                              provenance: str = "") -> int:
        if not program or not vulnerability_class or not pattern or not explanation:
            raise ValueError("Program, class, pattern, and explanation are required.")
        self.initialize()
        connection = self._connect()
        try:
            with connection:
                cursor = connection.execute("""
                    INSERT INTO false_positives
                    (program,vulnerability_class,pattern,explanation,provenance,created_at)
                    VALUES(?,?,?,?,?,?)
                """, (_clean(program, 160), _clean(vulnerability_class, 100).lower(),
                      _clean(pattern, 1000), _clean(explanation, 3000),
                      _clean(provenance, 500), _now()))
            return int(cursor.lastrowid)
        except sqlite3.Error as exc:
            raise KnowledgeStoreError("False-positive record could not be stored.") from exc
        finally:
            connection.close()

    def false_positives(self, *, program: str = "", vulnerability_class: str = "",
                        limit: int = 100) -> list[dict]:
        if not str(program or "").strip():
            return []
        self.initialize()
        connection = self._connect()
        try:
            rows = connection.execute("""
                SELECT program,vulnerability_class,pattern,explanation,provenance,created_at
                FROM false_positives
                WHERE (?='' OR program=?) AND (?='' OR vulnerability_class=?)
                ORDER BY id DESC LIMIT ?
            """, (_clean(program, 160), _clean(program, 160),
                  vulnerability_class.lower(), vulnerability_class.lower(),
                  max(1, min(int(limit), 500)))).fetchall()
            return [dict(row) for row in rows]
        except sqlite3.Error as exc:
            raise KnowledgeStoreError("False-positive history could not be read.") from exc
        finally:
            connection.close()

    def record_anomaly(self, summary: str, *, program: str = "",
                       vulnerability_class: str = "", benign_alternatives: str = "",
                       falsifier: str = "", disposition: str = "OPEN") -> int:
        if not str(program or "").strip() or not str(summary or "").strip():
            raise ValueError("Program and anomaly summary are required.")
        self.initialize()
        connection = self._connect()
        try:
            with connection:
                cursor = connection.execute("""
                    INSERT INTO anomalies
                    (program,vulnerability_class,summary,benign_alternatives,falsifier,disposition,created_at)
                    VALUES(?,?,?,?,?,?,?)
                """, (_clean(program, 160), _clean(vulnerability_class, 100).lower(),
                      _clean(summary, 2000), _clean(benign_alternatives, 2000),
                      _clean(falsifier, 1000), _clean(disposition, 40).upper(), _now()))
            return int(cursor.lastrowid)
        except sqlite3.Error as exc:
            raise KnowledgeStoreError("Anomaly could not be stored.") from exc
        finally:
            connection.close()

    def anomalies(self, *, program: str = "", disposition: str = "",
                  limit: int = 100) -> list[dict]:
        if not str(program or "").strip():
            return []
        self.initialize()
        connection = self._connect()
        try:
            rows = connection.execute("""
                SELECT program,vulnerability_class,summary,benign_alternatives,
                       falsifier,disposition,created_at
                FROM anomalies
                WHERE (?='' OR program=?) AND (?='' OR disposition=?)
                ORDER BY id DESC LIMIT ?
            """, (_clean(program, 160), _clean(program, 160),
                  _clean(disposition, 40).upper(), _clean(disposition, 40).upper(),
                  max(1, min(int(limit), 500)))).fetchall()
            return [dict(row) for row in rows]
        except sqlite3.Error as exc:
            raise KnowledgeStoreError("Anomaly history could not be read.") from exc
        finally:
            connection.close()

    def seed_builtin_knowledge(self) -> dict:
        """Index Hunter350's original scenario catalog as hypothesis-level guidance."""
        catalog_path = Path(__file__).resolve().parents[1] / "resources" / "knowledge" / "scenario_catalog.json"
        try:
            catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
            classes = catalog["classes"]
            catalog_id = str(catalog["catalog_id"])
            if not isinstance(classes, dict) or not classes:
                raise ValueError("empty scenario catalog")
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
            raise KnowledgeStoreError("Built-in scenario catalog is unavailable or invalid.") from exc
        inserted = 0
        for vulnerability_class, entry in classes.items():
            if not isinstance(entry, dict):
                continue
            body = json.dumps(entry, ensure_ascii=False, sort_keys=True, indent=2)
            result = self.add_document(
                "Scenario battery: " + str(vulnerability_class),
                body, kind="reference", vulnerability_class=str(vulnerability_class),
                source_url="",
                source_revision=catalog_id, trust_tier="hypothesis",
            )
            inserted += int(result["inserted"])
        return {"catalog_id": catalog_id, "classes": len(classes), "inserted": inserted}

    def prompt_context(self, program: str, vulnerability_classes: list[str],
                       *, prior_limit: int = 25, trap_limit: int = 15) -> list[dict]:
        """Build bounded, program-specific, non-authoritative context for AI triage."""
        if not str(program or "").strip():
            return []
        context = []
        for row in self.prior_tests(program, limit=prior_limit):
            context.append({
                "class": row["vulnerability_class"],
                "status": "PRIOR_TEST_" + str(row["outcome"]).upper(),
                "technique": row["technique"],
                "proof_status": row["proof_status"],
                "evidence_tier": row["evidence_tier"],
                "channel": row["channel"],
                "source": "persistent_test_ledger",
                "note": "Historical test metadata only; recheck current behavior and scope.",
            })
        for row in self.false_positives(program=program, limit=trap_limit):
            context.append({
                "class": row["vulnerability_class"],
                "status": "KNOWN_FALSE_POSITIVE_TRAP",
                "technique": row["pattern"],
                "proof_status": "NOT_PROOF",
                "source": "program_specific_false_positive_ledger",
                "note": row["explanation"],
                "provenance": row["provenance"],
            })
        seen = set()
        for raw_class in vulnerability_classes or []:
            kind = _clean(raw_class, 100).lower()
            if not kind or kind in seen:
                continue
            seen.add(kind)
            for row in self.search("Scenario battery", vulnerability_class=kind, limit=1):
                try:
                    scenario = json.loads(row["body"])
                except (TypeError, ValueError, json.JSONDecodeError):
                    continue
                context.append({
                    "class": kind,
                    "status": "SCENARIO_BATTERY_REFERENCE",
                    "proof_status": "NOT_PROOF",
                    "evidence_tier": row["trust_tier"],
                    "source": "hunter350_original_scenario_catalog",
                    "scenarios": scenario.get("scenarios", [])[:8],
                    "safe_control": scenario.get("control", ""),
                    "falsifier": scenario.get("falsifier", ""),
                    "evidence_needed": scenario.get("evidence", [])[:8],
                })
        return context[:60]

    def stats(self) -> dict:
        self.initialize()
        connection = self._connect()
        try:
            counts = {}
            count_queries = (
                ("knowledge_documents", "SELECT COUNT(*) FROM knowledge_documents"),
                ("test_ledger", "SELECT COUNT(*) FROM test_ledger"),
                ("false_positives", "SELECT COUNT(*) FROM false_positives"),
                ("anomalies", "SELECT COUNT(*) FROM anomalies"),
            )
            for table, query in count_queries:
                counts[table] = int(connection.execute(query).fetchone()[0])
            return {"status": "READY", "path": str(self.path), "counts": counts}
        except sqlite3.Error as exc:
            raise KnowledgeStoreError("Research knowledge health could not be read.") from exc
        finally:
            connection.close()
