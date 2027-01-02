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


def _clean(value: object, limit: int = _MAX_TEXT) -> str:
    """Remove common secrets and volatile URL data before persistence."""
    text = str(value or "")
    text = re.sub(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*", "Bearer [REDACTED]", text)
    text = re.sub(
        r"(?i)(authorization|cookie|set-cookie|password|token|secret|api[_-]?key)"
        r"(\s*[:=]\s*)[^\s,;]+",
        r"\1\2[REDACTED]", text,
    )
    text = re.sub(r"(?i)https?://[^\s\"'<>]+", "[URL REDACTED]", text)
    text = re.sub(r"\b[A-Za-z0-9_-]{40,}\b", "[OPAQUE VALUE REDACTED]", text)
    return text[:limit]


def _endpoint_fingerprint(value: object) -> str:
    """Hash endpoint identity; never retain host, path, query, or fragment."""
    try:
        parsed = urlsplit(str(value or ""))
        identity = "|".join((
            parsed.scheme.lower(), (parsed.hostname or "").lower(),
            str(parsed.port or ""), parsed.path or "/",
        ))
    except (TypeError, ValueError):
        identity = ""
    return hashlib.sha256(identity.encode("utf-8")).hexdigest() if identity else ""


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
        is_fixture = (
            "fixture" in adapter.lower() or status.startswith("FIXTURE_")
            or proof.startswith("FIXTURE_") or proof == "APPROVED_FIXTURE_ONLY"
            or row.get("fixture_only") is True or str(row.get("channel") or "").lower() == "fixture"
        )
        signal = bool(row.get("signals")) or any(row.get(key) is True for key in (
            "marker_reflected", "database_error_signal", "arithmetic_result_observed",
            "external_location", "typename_returned", "callback_observed",
        ))
        if status.startswith("INCONCLUSIVE"):
            # Attribution unsafe (e.g. truncated/status-less response): the
            # test did not complete and must not count as tested, in either
            # channel. Checked before the fixture branch so a fixture
            # inconclusive row cannot ledger as a mere hypothesis.
            outcome = "blocked"
        elif is_fixture:
            outcome = "hypothesis"
        elif status.startswith("SKIPPED"):
            outcome = "not_tested"
        elif proof == "EVIDENCE_CAPTURED":
            outcome = "evidence_captured"
        elif signal:
            # Before the generic ERROR branch: ERROR_SIGNAL_ONLY is a
            # defined signal status, not a validator failure.
            outcome = "signal"
        elif status.startswith("BLOCKED") or "ERROR" in status or status.endswith("_FAILED"):
            outcome = "blocked"
        elif status.startswith(("PENDING", "HYPOTHESIS", "LEAD")):
            outcome = "hypothesis"
        else:
            # A quiet response is not automatically a refutation.
            outcome = "no_signal"
        events.append({
            "event_id": uuid.uuid4().hex,
            "program": _clean(program, 160),
            "vulnerability_class": _clean(row.get("class") or row.get("check") or "unknown", 100).lower(),
            "technique": _clean(adapter, 160),
            "outcome": outcome,
            "status": status,
            "proof_status": proof,
            "evidence_tier": "hypothesis" if is_fixture else ("observed" if signal or proof == "EVIDENCE_CAPTURED" else "hypothesis"),
            "channel": "fixture" if is_fixture else "live",
            "endpoint_fingerprint": _endpoint_fingerprint(row.get("endpoint") or row.get("target_url") or row.get("url")),
            "occurred_at": _now(),
        })
    return events


class KnowledgeStore:
    """SQLite/FTS5 local store for reusable knowledge and append-only test events."""

    def __init__(self, path: str | os.PathLike[str] | None = None):
        self.path = Path(path) if path is not None else default_database_path()

    def _connect(self):
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            connection = sqlite3.connect(str(self.path), timeout=30)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA busy_timeout=30000")
            connection.execute("PRAGMA foreign_keys=ON")
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
            return connection
        except (OSError, sqlite3.Error) as exc:
            raise KnowledgeStoreError("Research knowledge database is unavailable.") from exc

    def initialize(self) -> None:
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
            # Deduplicate historical retry rows exactly once. Running this
            # database-wide GROUP BY during every record_events() call caused
            # repeated full-ledger scans on the small worker allocation.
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
            except sqlite3.OperationalError:
                # LIKE search remains available on SQLite builds without FTS5.
                pass
            lifecycle_title = "Authorized researcher-owned account deletion lifecycle validation"
            lifecycle_body = (
                "Use only disposable accounts created and controlled by the researcher or explicitly granted by the program. "
                "Before any deletion, re-check current program policy and exact in-scope account/API assets; deletion and re-registration are state-changing and must not run unless the program explicitly permits them. "
                "Record only synthetic markers and minimal metadata for resources, memberships, invitations, shared links, and files created by the researcher. "
                "Delete only the disposable researcher-owned test account through the supported product flow; never use administrative bypasses or target another person's account. "
                "After deletion, verify old session cookies and API tokens are rejected using read-only requests, and verify the deleted account no longer accesses its own synthetic resources or memberships. "
                "If policy permits re-registration, reuse only the researcher's own email and verify that old data, roles, team memberships, invitations, shared links, and files are not improperly restored or inherited. "
                "If the researcher controls the OAuth/SSO identity provider, verify sign-in does not unexpectedly resurrect deleted application state. "
                "Capture status codes, marker-presence booleans, timestamps, and hashes; do not retain credentials or raw response bodies. "
                "Stop on unexpected access to third-party data, service impact, account lockout, or any behavior outside the approved test boundary. "
                "Deletion is not reversible by default: do not automate it or proceed without explicit operator opt-in, a cleanup plan, and current policy authorization. "
                "This is a test methodology, not evidence or proof of a vulnerability."
            )
            lifecycle_digest = hashlib.sha256(
                (lifecycle_title + "\n" + lifecycle_body).encode("utf-8")
            ).hexdigest()
            connection.execute("""
                INSERT OR IGNORE INTO knowledge_documents
                (kind,title,body,vulnerability_class,program,source_url,source_revision,
                 content_sha256,trust_tier,created_at)
                VALUES('reference',?,?, 'account_lifecycle', '', '', 'hunter350-methodology-v1', ?, 'unverified', ?)
            """, (lifecycle_title, lifecycle_body, lifecycle_digest, _now()))
            connection.commit()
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
                        str(event["event_id"]), _clean(event.get("program"), 160),
                        _clean(event.get("vulnerability_class"), 100).lower(),
                        _clean(event.get("technique"), 160),
                        event.get("outcome") if event.get("outcome") in OUTCOMES else "hypothesis",
                        _clean(event.get("status"), 100), _clean(event.get("proof_status"), 80),
                        event.get("evidence_tier") if event.get("evidence_tier") in TRUST_TIERS else "unverified",
                        event.get("channel") if event.get("channel") in CHANNELS else "live",
                        str(event.get("endpoint_fingerprint") or "")[:64],
                        _clean(event.get("occurred_at") or _now(), 50),
                    ))
                    inserted += cursor.rowcount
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
                    or parsed_source.username or parsed_source.password
                    or parsed_source.port not in (None, 443)
                    or parsed_source.query or parsed_source.fragment):
                source_url = ""
            else:
                source_url = "https://" + parsed_source.netloc.lower() + parsed_source.path
        except (TypeError, ValueError):
            source_url = ""
        source_revision = _clean(source_revision, 120)
        digest = hashlib.sha256((clean_title + "\n" + clean_body).encode()).hexdigest()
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
                      _clean(vulnerability_class, 100).lower(), _clean(program, 160),
                      source_url, source_revision, digest, trust_tier, _now()))
                row = connection.execute("""
                    SELECT id,trust_tier,content_sha256 FROM knowledge_documents
                    WHERE kind=? AND program=? AND source_url=? AND source_revision=? AND content_sha256=?
                """, (kind, _clean(program, 160), source_url, source_revision, digest)).fetchone()
            return {"id": row["id"], "inserted": cursor.rowcount == 1,
                    "trust_tier": row["trust_tier"], "sha256": row["content_sha256"]}
        except sqlite3.Error as exc:
            raise KnowledgeStoreError("Knowledge document could not be stored.") from exc
        finally:
            connection.close()

    def search(self, query: str, *, vulnerability_class: str = "",
               program: str = "", limit: int = 8) -> list[dict]:
        query = _clean(query, 300).strip()
        if not query:
            return []
        self.initialize()
        connection = self._connect()
        limit = max(1, min(int(limit), 50))
        try:
            rows = []
            try:
                rows = connection.execute("""
                    SELECT d.id,d.kind,d.title,d.body,d.vulnerability_class,
                           d.program,d.source_url,d.source_revision,d.trust_tier,d.created_at
                    FROM knowledge_fts JOIN knowledge_documents d ON d.id=knowledge_fts.rowid
                    WHERE knowledge_fts MATCH ? AND (?='' OR d.vulnerability_class=?)
                      AND (d.kind='reference' OR (?<>'' AND d.program=?))
                    ORDER BY rank LIMIT ?
                """, (query, vulnerability_class.lower(), vulnerability_class.lower(),
                      _clean(program, 160), _clean(program, 160), limit)).fetchall()
            except sqlite3.OperationalError:
                pattern = "%" + query.replace("%", "\\%").replace("_", "\\_") + "%"
                rows = connection.execute("""
                    SELECT id,kind,title,body,vulnerability_class,program,source_url,
                           source_revision,trust_tier,created_at
                    FROM knowledge_documents
                    WHERE (title LIKE ? ESCAPE '\\' OR body LIKE ? ESCAPE '\\')
                      AND (?='' OR vulnerability_class=?)
                      AND (kind='reference' OR (?<>'' AND program=?))
                    ORDER BY id DESC LIMIT ?
                """, (pattern, pattern, vulnerability_class.lower(),
                      vulnerability_class.lower(), _clean(program, 160),
                      _clean(program, 160), limit)).fetchall()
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
                WHERE program=? AND channel=?
                  AND (
                    outcome IN ('evidence_captured','signal','no_signal')
                    OR (channel='fixture' AND outcome='hypothesis')
                  )
                  AND endpoint_fingerprint<>''
            """, (_clean(program, 160), channel)).fetchall()
            return {str(row["endpoint_fingerprint"]) for row in rows if row["endpoint_fingerprint"]}
        except sqlite3.Error as exc:
            raise KnowledgeStoreError("Tested endpoint fingerprints could not be read.") from exc
        finally:
            connection.close()

    # Consolidated per-(endpoint, class) test status derived from the ledger.
    # Fixture-channel rows never imply live execution; skipped/blocked rows
    # never count as completed tests.
    @staticmethod
    def _endpoint_status(outcome: str, row_status: str, proof_status: str,
                         channel: str) -> str:
        """Refine a ledger outcome into the phase-5 status vocabulary.

        Fixture rows keep their recorded execution result: a captured
        fixture proof is EXECUTED (in the fixture channel), never QUEUED
        and never CONFIRMED-as-live. Live inconclusive attributions need
        validation; budget/policy deferrals stay distinct from skips and
        failures.

        Fixture validators genuinely emit non-completion statuses
        (FIXTURE_RATE_LIMITED, FIXTURE_HTTP_STATUS_NOT_SUCCESS,
        FIXTURE_RESPONSE_INVALID_JSON, FIXTURE_MAPPING_MISSING,
        NO_APPROVED_FIXTURES_CONFIGURED, BLOCKED_AUTHORIZATION, ...), and
        prepare_validation_events can ledger INCONCLUSIVE_*/DEFERRED in
        the fixture channel, so every non-completion shape is classified
        explicitly below. The fail-safe default for an unrecognized
        fixture status is VALIDATION_REQUIRED, never EXECUTED.
        """
        status = str(row_status or "").upper()
        proof = str(proof_status or "").upper()
        if channel == "fixture":
            if status.startswith("INCONCLUSIVE"):
                return "VALIDATION_REQUIRED"
            if proof == "EVIDENCE_CAPTURED" or "PROOF_CAPTURED" in status \
                    or "EVIDENCE_CAPTURED" in status or "_PROVEN" in status \
                    or status.startswith("COMPLETED"):
                return "EXECUTED"
            if "DEFERRED" in status or "RATE_LIMITED" in status \
                    or status.startswith("SKIPPED_REQUEST_BUDGET") \
                    or status == "SKIPPED_SCOPE_OR_REQUEST_BUDGET" \
                    or (status.startswith("BLOCKED")
                        and ("SCOPE" in status or "POLICY" in status)):
                return "DEFERRED"
            # SKIPPED only when the row itself says it was skipped (or was
            # never runnable for lack of fixture configuration). An executed
            # fixture test whose proof contract is APPROVED_FIXTURE_ONLY
            # still executed (handled by the COMPLETED check above); the
            # proof-origin label must not relabel it SKIPPED.
            if status.startswith("SKIPPED") or "MAPPING_MISSING" in status \
                    or "MAPPING_INVALID" in status \
                    or status in {"NO_APPROVED_FIXTURES_CONFIGURED",
                                  "NO_RELEVANT_FIXTURE_CLASSES"}:
                return "SKIPPED"
            if "FAILED" in status or "ERROR" in status \
                    or status.startswith("BLOCKED") \
                    or any(token in status for token in (
                        "NOT_SUCCESS", "INVALID_JSON", "TOO_LARGE",
                        "EVIDENCE_MISSING", "PROOF_MISSING", "MISMATCH",
                        "NOT_PUBLIC", "INCOMPLETE", "REJECTED")):
                return "FAILED"
            if status.startswith(("PENDING", "HYPOTHESIS", "QUEUED", "LEAD")):
                return "QUEUED"
            return "VALIDATION_REQUIRED"
        if outcome == "evidence_captured":
            return "CONFIRMED"
        if status.startswith("INCONCLUSIVE"):
            return "VALIDATION_REQUIRED"
        if outcome == "signal":
            return "SIGNAL_DETECTED"
        if "DEFERRED" in status or status.startswith("SKIPPED_REQUEST_BUDGET") \
                or status == "SKIPPED_SCOPE_OR_REQUEST_BUDGET" \
                or status == "RATE_LIMITED_STOP" \
                or (status.startswith("BLOCKED") and ("SCOPE" in status or "POLICY" in status)):
            return "DEFERRED"
        if outcome == "not_tested":
            return "SKIPPED"
        if outcome == "blocked":
            return "FAILED"
        if outcome == "no_signal":
            return "EXECUTED"
        if outcome == "hypothesis":
            return "QUEUED"
        return "NOT_ATTEMPTED"

    def endpoint_class_test_status(
        self, program: str, *, channel: str = "live", limit: int = 500,
        offset: int = 0,
    ) -> dict[tuple[str, str], dict]:
        """Latest status per (endpoint_fingerprint, class) for one program.

        Returns ``{(fingerprint, vulnerability_class): {"status", ...}}``
        using the phase-5 status vocabulary. Only live-channel rows count
        toward live completion; fixture rows are reported under their own
        channel and never merged into live status.

        Latest-row selection is deterministic (``occurred_at`` then
        insertion ``rowid``) and performed per group in SQL, so ``limit``
        bounds the number of distinct (endpoint, class) pairs returned —
        ordered by most recent activity — never raw ledger rows. A raw-row
        limit could silently hide quieter pairs behind noisy ones.
        ``offset`` pages through the same deterministic ordering, so
        callers can iterate the complete pair set in bounded pages
        instead of silently truncating at the page size.
        """
        if not str(program or "").strip():
            return {}
        if channel not in CHANNELS:
            raise ValueError("Unsupported research channel.")
        self.initialize()
        connection = self._connect()
        try:
            rows = connection.execute("""
                SELECT endpoint_fingerprint,vulnerability_class,outcome,status,
                       proof_status,technique,occurred_at
                FROM (
                    SELECT endpoint_fingerprint,vulnerability_class,outcome,status,
                           proof_status,technique,occurred_at,
                           ROW_NUMBER() OVER (
                               PARTITION BY endpoint_fingerprint, vulnerability_class
                               ORDER BY occurred_at DESC, rowid DESC
                           ) AS rn
                    FROM test_ledger
                    WHERE program=? AND channel=? AND endpoint_fingerprint<>''
                )
                WHERE rn=1
                ORDER BY occurred_at DESC, rowid DESC
                LIMIT ? OFFSET ?
            """, (_clean(program, 160), channel,
                  max(1, min(int(limit), 5000)),
                  max(0, int(offset)))).fetchall()
        except sqlite3.Error as exc:
            raise KnowledgeStoreError("Endpoint test status could not be read.") from exc
        finally:
            connection.close()
        latest: dict[tuple[str, str], dict] = {}
        for row in rows:
            key = (str(row["endpoint_fingerprint"]),
                   str(row["vulnerability_class"]).lower())
            latest[key] = {
                "status": self._endpoint_status(
                    str(row["outcome"]), str(row["status"] or ""),
                    str(row["proof_status"] or ""), channel),
                "outcome": str(row["outcome"]),
                "row_status": str(row["status"] or "")[:100],
                "proof_status": str(row["proof_status"] or "")[:80],
                "technique": str(row["technique"] or "")[:160],
                "occurred_at": str(row["occurred_at"] or ""),
                "channel": channel,
            }
        return latest

    def coverage_gaps(
        self, program: str, expected_classes, *, channel: str = "live",
        stale_after_days: int | None = None, now=None,
    ) -> dict:
        """List uncovered (endpoint, class) pairs so gaps stay visible.

        Expected classes are owed a verdict on every endpoint fingerprint
        already present in this program/channel ledger. A pair is covered
        only by a latest status of CONFIRMED, EXECUTED, or SIGNAL_DETECTED.
        SKIPPED, DEFERRED, FAILED, QUEUED, and VALIDATION_REQUIRED pairs
        remain gaps and carry their recorded row status as the reason, so a
        skipped area never silently disappears; pairs with no row at all are
        reported as never_tested. Endpoint identity is the ledger's
        fingerprint only - hosts, paths, and queries are never retained.

        Staleness is opt-in: with ``stale_after_days`` set, a covered pair
        whose latest test is older than the cutoff becomes a
        stale_revalidation_required gap instead of counting as covered.
        """
        if channel not in CHANNELS:
            raise ValueError("Unsupported research channel.")
        classes = sorted({
            str(value or "").strip().lower()
            for value in (expected_classes or []) if str(value or "").strip()
        })
        if not classes:
            raise ValueError(
                "expected_classes must name at least one vulnerability class."
            )
        cutoff = None
        current_ts = None
        if stale_after_days is not None:
            if int(stale_after_days) < 0:
                raise ValueError("stale_after_days must not be negative.")
            from datetime import datetime, timedelta
            current = now
            if current is None:
                current = datetime.now(UTC)
            elif getattr(current, "tzinfo", None) is None:
                current = current.replace(tzinfo=UTC)
            current_ts = current.timestamp()
            cutoff = (current - timedelta(days=int(stale_after_days))).timestamp()
        # Paginate the complete (endpoint, class) pair set in bounded
        # pages; never silently truncate at a default page size. Only
        # rows for the expected classes are retained, but endpoint
        # fingerprints are collected from every page so expected
        # classes are owed on every discovered endpoint.
        classes_set = set(classes)
        statuses: dict[tuple[str, str], dict] = {}
        fingerprints: set[str] = set()
        page_size = 500
        offset = 0
        data_complete = False
        while True:
            page = self.endpoint_class_test_status(
                program, channel=channel, limit=page_size, offset=offset,
            )
            if not page:
                data_complete = True
                break
            for (fingerprint, cls), row in page.items():
                fingerprints.add(fingerprint)
                if cls in classes_set:
                    statuses[(fingerprint, cls)] = row
            if len(page) < page_size:
                data_complete = True
                break
            offset += page_size
        fingerprints = sorted(fingerprints)
        covered_statuses = {"CONFIRMED", "EXECUTED", "SIGNAL_DETECTED"}
        gap_states = {"SKIPPED": "skipped", "DEFERRED": "deferred", "FAILED": "failed"}
        gaps: list[dict] = []
        covered = 0
        for fingerprint in fingerprints:
            for vulnerability_class in classes:
                row = statuses.get((fingerprint, vulnerability_class))
                if row is None:
                    gaps.append({
                        "endpoint_fingerprint": fingerprint,
                        "vulnerability_class": vulnerability_class,
                        "state": "never_tested", "status": "NOT_ATTEMPTED",
                        "reason": "no test recorded for this endpoint and class",
                        "row_status": "", "technique": "", "occurred_at": "",
                    })
                    continue
                if row["status"] in covered_statuses:
                    # Fail closed on timestamps: when staleness is being
                    # judged, a missing, unparseable, or future timestamp
                    # is unknown age - never silently fresh.
                    stale_reason = None
                    if cutoff is not None:
                        raw_ts = str(row["occurred_at"] or "").strip()
                        if not raw_ts:
                            stale_reason = (
                                "recorded timestamp is missing; age unknown"
                            )
                        else:
                            try:
                                from datetime import datetime
                                parsed = datetime.fromisoformat(
                                    raw_ts.replace("Z", "+00:00")
                                )
                            except ValueError:
                                stale_reason = (
                                    "recorded timestamp is unparseable; "
                                    "age unknown"
                                )
                            else:
                                if parsed.tzinfo is None:
                                    parsed = parsed.replace(tzinfo=UTC)
                                parsed_ts = parsed.timestamp()
                                if current_ts is not None and parsed_ts > current_ts:
                                    stale_reason = (
                                        "recorded timestamp is in the future"
                                    )
                                elif parsed_ts < cutoff:
                                    stale_reason = (
                                        f"last covered test is older than "
                                        f"{int(stale_after_days)} days"
                                    )
                    if stale_reason is None:
                        covered += 1
                        continue
                    gaps.append({
                        "endpoint_fingerprint": fingerprint,
                        "vulnerability_class": vulnerability_class,
                        "state": "stale_revalidation_required",
                        "status": row["status"],
                        "reason": stale_reason,
                        "row_status": row["row_status"],
                        "technique": row["technique"],
                        "occurred_at": row["occurred_at"],
                    })
                    continue
                gaps.append({
                    "endpoint_fingerprint": fingerprint,
                    "vulnerability_class": vulnerability_class,
                    "state": gap_states.get(row["status"], "never_tested"),
                    "status": row["status"],
                    "reason": row["row_status"] or row["status"],
                    "row_status": row["row_status"],
                    "technique": row["technique"],
                    "occurred_at": row["occurred_at"],
                })
        gaps.sort(key=lambda g: (g["endpoint_fingerprint"], g["vulnerability_class"]))
        return {
            "program": _clean(program, 160),
            "channel": channel,
            "expected_classes": classes,
            "endpoints": len(fingerprints),
            "covered_pairs": covered,
            "gap_count": len(gaps),
            "data_complete": data_complete,
            "complete": bool(data_complete and not gaps),
            "gaps": gaps,
        }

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
