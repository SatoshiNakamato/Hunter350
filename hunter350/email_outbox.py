"""Durable, idempotent outbox for evidence-backed researcher report emails."""
from __future__ import annotations

import hashlib
import os
import re
import smtplib
import sqlite3
import time
from collections.abc import Callable
from contextlib import contextmanager
from pathlib import Path

MAX_ATTEMPTS = 10
MAX_BATCH = 10
LEASE_SECONDS = 300


class EmailOutboxError(RuntimeError):
    """Raised when a report cannot be persisted safely before delivery."""


class FindingConflictError(EmailOutboxError):
    """A finding in this report is already indexed under another report row.

    Raised inside the enqueue transaction when the database proves a
    concurrent worker queued the same finding first (possibly in a
    different batch composition). Carries the conflicting finding keys and
    their durable states so the caller can recompose with only the
    genuinely new findings and retry; nothing was inserted.
    """

    def __init__(self, conflicting_keys, states=None):
        super().__init__("Finding already queued under another report.")
        self.conflicting_keys = set(conflicting_keys)
        self.states = dict(states or {})


def _database_path(path: str | os.PathLike[str] | None = None) -> Path:
    if path is not None:
        return Path(path)
    configured = os.getenv("HUNTER350_EMAIL_OUTBOX_PATH", "").strip()
    if configured:
        return Path(configured)
    research_state = os.getenv("HUNTER350_RESEARCH_STATE", "").strip()
    if research_state:
        return Path(research_state).parent / "email-outbox.sqlite3"
    return Path(".hunter350-state/email-outbox.sqlite3")


def _connect(path: str | os.PathLike[str] | None = None) -> sqlite3.Connection:
    target = _database_path(path)
    try:
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if target.is_symlink():
            raise EmailOutboxError("Email outbox database must not be a symbolic link.")
        connection = sqlite3.connect(str(target), timeout=20)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=20000")
        # Schema creation and any dedupe backfill run inside one explicit
        # transaction owned here: the migration is atomic, concurrent
        # migrators serialize on the write lock, and the returned
        # connection has no open transaction, so callers can own their
        # BEGIN IMMEDIATE (enqueue_report, deliver_pending) -- pysqlite's
        # implicit transaction from the backfill INSERTs would otherwise
        # make their BEGIN fail and could leave the migration uncommitted
        # on connections that never pass through _connection's commit.
        connection.execute("BEGIN IMMEDIATE")
        try:
            connection.execute("""
                    CREATE TABLE IF NOT EXISTS report_emails (
                        idempotency_key TEXT PRIMARY KEY,
                        subject TEXT NOT NULL,
                        body TEXT NOT NULL,
                        state TEXT NOT NULL,
                        attempts INTEGER NOT NULL DEFAULT 0,
                        created_at REAL NOT NULL,
                        updated_at REAL NOT NULL,
                        next_attempt_at REAL NOT NULL DEFAULT 0,
                        lease_until REAL NOT NULL DEFAULT 0,
                        last_error_type TEXT NOT NULL DEFAULT ''
                    )
                """)
            dedupe_existed = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table'"
                " AND name='report_finding_dedupe'"
            ).fetchone() is not None
            connection.execute("""
                CREATE TABLE IF NOT EXISTS report_finding_dedupe (
                    finding_key TEXT PRIMARY KEY,
                    report_key TEXT NOT NULL
                )
            """)
            if not dedupe_existed:
                _backfill_finding_dedupe(connection)
            elif connection.execute(
                "SELECT 1 FROM report_finding_dedupe LIMIT 1"
            ).fetchone() is None:
                # Intermediate deploys may have created the (still empty)
                # table before any finding was indexed; rows queued
                # earlier must still gain their index entries here.
                _backfill_finding_dedupe(connection)
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
        return connection
    except (OSError, sqlite3.Error) as exc:
        if isinstance(exc, EmailOutboxError):
            raise
        raise EmailOutboxError("Persistent email outbox is unavailable.") from exc


_PROVENANCE_EVENT_RE = re.compile(r"Provenance event SHA-256: ([0-9a-f]{64})")


def _backfill_finding_dedupe(connection) -> None:
    """Index finding event hashes from reports queued before the dedupe table.

    Pipeline report bodies cite each finding's provenance event hash, so a
    pre-existing row can be indexed after the fact and the documented
    one-time replay window closed. Idempotent (INSERT OR IGNORE); run when
    the dedupe table is first created, and again while it is still empty
    (an intermediate deploy may have created it before indexing).
    """
    rows = connection.execute(
        "SELECT idempotency_key, body FROM report_emails").fetchall()
    for row in rows:
        for event_hash in _PROVENANCE_EVENT_RE.findall(str(row["body"] or "")):
            connection.execute(
                "INSERT OR IGNORE INTO report_finding_dedupe"
                " (finding_key, report_key) VALUES (?, ?)",
                (event_hash, str(row["idempotency_key"])),
            )


@contextmanager
def _connection(path: str | os.PathLike[str] | None = None):
    connection = _connect(path)
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def enqueue_report(
    subject: str,
    body: str,
    *,
    path: str | os.PathLike[str] | None = None,
    idempotency_key: str | None = None,
    finding_keys=(),
) -> str:
    """Persist one sanitized report; identical content is inserted only once.

    Callers that re-render a report on replay may pass a stable explicit
    idempotency key (derived from provenance identity, not volatile body
    text such as timestamps): the same key always resolves to the first
    persisted row, so a SENT or UNCERTAIN report is never queued or sent
    twice merely because the envelope was re-rendered.
    """
    subject_text = str(subject or "").strip()[:180]
    body_text = str(body or "")
    if not subject_text or not body_text:
        raise EmailOutboxError("A non-empty report subject and body are required.")
    if len(body_text) > 300_000:
        raise EmailOutboxError("Report email exceeds the 300 KB outbox limit.")
    raw_key = str(idempotency_key or "").strip()
    if raw_key:
        key = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    else:
        key = hashlib.sha256((subject_text + "\0" + body_text).encode("utf-8")).hexdigest()
    now = time.time()
    cleaned_keys = []
    for finding_key in finding_keys or ():
        cleaned = str(finding_key or "").strip()[:256]
        if cleaned and cleaned not in cleaned_keys:
            cleaned_keys.append(cleaned)
    try:
        with _connection(path) as connection:
            # Serialize writers so the conflict check and the inserts are
            # atomic: the database, not the application's pre-check,
            # enforces one queued report per finding.
            connection.execute("BEGIN IMMEDIATE")
            if cleaned_keys:
                conflicting = set()
                for finding_key in cleaned_keys:
                    row = connection.execute(
                        "SELECT report_key FROM report_finding_dedupe"
                        " WHERE finding_key = ?",
                        (finding_key,),
                    ).fetchone()
                    if row is not None and str(row["report_key"]) != key:
                        conflicting.add(finding_key)
                if conflicting:
                    states = {}
                    for finding_key in conflicting:
                        state_row = connection.execute(
                            """SELECT r.state, r.last_error_type, d.report_key
                               FROM report_finding_dedupe d
                               JOIN report_emails r
                                 ON r.idempotency_key = d.report_key
                               WHERE d.finding_key = ?""",
                            (finding_key,),
                        ).fetchone()
                        if state_row is not None:
                            states[finding_key] = {
                                "state": str(state_row["state"]),
                                "last_error_type": str(state_row["last_error_type"] or ""),
                                "idempotency_key": str(state_row["report_key"]),
                            }
                    connection.execute("ROLLBACK")
                    raise FindingConflictError(conflicting, states)
            connection.execute(
                """INSERT OR IGNORE INTO report_emails
                   (idempotency_key, subject, body, state, attempts, created_at, updated_at)
                   VALUES (?, ?, ?, 'PENDING', 0, ?, ?)""",
                (key, subject_text, body_text, now, now),
            )
            # Index each finding in this report so a later batch containing
            # an already-queued finding plus a new one cannot re-email the
            # already-queued finding merely because the batch key changed.
            for cleaned in cleaned_keys:
                connection.execute(
                    "INSERT OR IGNORE INTO report_finding_dedupe"
                    " (finding_key, report_key) VALUES (?, ?)",
                    (cleaned, key),
                )
    except FindingConflictError:
        raise
    except sqlite3.Error as exc:
        raise EmailOutboxError("Report email could not be queued safely.") from exc
    return key


def report_finding_status(
    finding_key: str,
    *,
    path: str | os.PathLike[str] | None = None,
) -> dict | None:
    """Return the durable state of the report containing one finding, if any."""
    try:
        with _connection(path) as connection:
            row = connection.execute(
                """SELECT r.state, r.last_error_type, d.report_key
                   FROM report_finding_dedupe d
                   JOIN report_emails r ON r.idempotency_key = d.report_key
                   WHERE d.finding_key = ?""",
                (str(finding_key or "")[:256],),
            ).fetchone()
    except sqlite3.Error as exc:
        raise EmailOutboxError("Email outbox finding status could not be read.") from exc
    if row is None:
        return None
    return {
        "state": str(row["state"]),
        "last_error_type": str(row["last_error_type"] or ""),
        "idempotency_key": str(row["report_key"]),
    }


def report_status(
    idempotency_key: str,
    *,
    path: str | os.PathLike[str] | None = None,
) -> dict:
    try:
        with _connection(path) as connection:
            row = connection.execute(
                """SELECT state, attempts, next_attempt_at, last_error_type
                   FROM report_emails WHERE idempotency_key = ?""",
                (str(idempotency_key),),
            ).fetchone()
    except sqlite3.Error as exc:
        raise EmailOutboxError("Email outbox status could not be read.") from exc
    if row is None:
        raise EmailOutboxError("Queued report email was not found.")
    return {
        "idempotency_key": str(idempotency_key),
        "state": str(row["state"]),
        "attempts": int(row["attempts"]),
        "next_attempt_at": float(row["next_attempt_at"]),
        "last_error_type": str(row["last_error_type"] or ""),
    }


def outbox_summary(
    *,
    path: str | os.PathLike[str] | None = None,
) -> dict:
    """Return counts by durable delivery state without exposing report contents."""
    try:
        with _connection(path) as connection:
            rows = connection.execute(
                "SELECT state, COUNT(*) AS count FROM report_emails GROUP BY state"
            ).fetchall()
    except sqlite3.Error as exc:
        raise EmailOutboxError("Email outbox summary could not be read.") from exc
    counts = {
        "pending": 0, "sending": 0, "sent": 0, "uncertain": 0, "failed": 0,
    }
    for row in rows:
        state = str(row["state"]).lower()
        if state in counts:
            counts[state] = int(row["count"])
    return {"total": sum(counts.values()), **counts}


def _set_state(
    key: str,
    state: str,
    *,
    path: str | os.PathLike[str] | None,
    now: float,
    error_type: str = "",
    next_attempt_at: float = 0,
) -> None:
    try:
        with _connection(path) as connection:
            connection.execute(
                """UPDATE report_emails
                   SET state = ?, updated_at = ?, lease_until = 0,
                       next_attempt_at = ?, last_error_type = ?
                   WHERE idempotency_key = ?""",
                (state, now, next_attempt_at, error_type[:100], key),
            )
    except sqlite3.Error as exc:
        raise EmailOutboxError("Email outbox delivery state could not be saved.") from exc


def deliver_pending(
    *,
    path: str | os.PathLike[str] | None = None,
    limit: int = 3,
    sender: Callable[[str, str], None] | None = None,
    now: float | None = None,
) -> dict:
    """Deliver due reports once; uncertain SMTP outcomes are never resent."""
    from .alerts import (
        SMTPDeliveryUncertain,
        _send_detailed_report_now,
    )

    send = sender or _send_detailed_report_now
    timestamp = time.time() if now is None else float(now)
    batch_limit = max(1, min(int(limit), MAX_BATCH))
    counts = {"attempted": 0, "sent": 0, "pending": 0, "uncertain": 0, "failed": 0}

    try:
        with _connection(path) as connection:
            # A worker interrupted while sending cannot safely assume the message
            # was rejected. Expired leases become manual-review-only UNCERTAIN.
            expired = connection.execute(
                """UPDATE report_emails
                   SET state = 'UNCERTAIN', updated_at = ?, lease_until = 0,
                       last_error_type = 'DeliveryWorkerInterrupted'
                   WHERE state = 'SENDING' AND lease_until <= ?""",
                (timestamp, timestamp),
            )
            counts["uncertain"] += max(0, int(expired.rowcount))
            rows = connection.execute(
                """SELECT idempotency_key, subject, body
                   FROM report_emails
                   WHERE state = 'PENDING' AND next_attempt_at <= ? AND attempts < ?
                   ORDER BY created_at ASC LIMIT ?""",
                (timestamp, MAX_ATTEMPTS, batch_limit),
            ).fetchall()
    except sqlite3.Error as exc:
        raise EmailOutboxError("Pending email reports could not be loaded.") from exc

    for row in rows:
        key = str(row["idempotency_key"])
        # Claim under a write lock so multiple worker processes cannot send the
        # same pending report concurrently.
        try:
            with _connection(path) as connection:
                connection.execute("BEGIN IMMEDIATE")
                current = connection.execute(
                    "SELECT state, attempts, next_attempt_at FROM report_emails WHERE idempotency_key = ?",
                    (key,),
                ).fetchone()
                if (current is None or current["state"] != "PENDING"
                        or float(current["next_attempt_at"]) > timestamp):
                    connection.rollback()
                    continue
                attempts = int(current["attempts"]) + 1
                connection.execute(
                    """UPDATE report_emails
                       SET state = 'SENDING', attempts = ?, updated_at = ?, lease_until = ?
                       WHERE idempotency_key = ?""",
                    (attempts, timestamp, timestamp + LEASE_SECONDS, key),
                )
                connection.commit()
        except sqlite3.Error as exc:
            raise EmailOutboxError("Pending report could not be claimed safely.") from exc

        counts["attempted"] += 1
        try:
            send(str(row["body"]), str(row["subject"]))
        except SMTPDeliveryUncertain:
            _set_state(
                key, "UNCERTAIN", path=path, now=timestamp,
                error_type="SMTPDeliveryUncertain",
            )
            counts["uncertain"] += 1
        except (
            smtplib.SMTPAuthenticationError,
            smtplib.SMTPRecipientsRefused,
            smtplib.SMTPSenderRefused,
            smtplib.SMTPHeloError,
            smtplib.SMTPNotSupportedError,
        ) as exc:
            _set_state(
                key, "FAILED", path=path, now=timestamp,
                error_type=type(exc).__name__,
            )
            counts["failed"] += 1
        except smtplib.SMTPDataError as exc:
            if 400 <= int(exc.smtp_code) < 500 and attempts < MAX_ATTEMPTS:
                state = "PENDING"
                counts["pending"] += 1
                next_attempt = timestamp + min(21600, 60 * (2 ** min(attempts - 1, 8)))
            else:
                state = "FAILED"
                counts["failed"] += 1
                next_attempt = 0
            _set_state(
                key, state, path=path, now=timestamp,
                error_type=type(exc).__name__, next_attempt_at=next_attempt,
            )
        except smtplib.SMTPConnectError as exc:
            if int(exc.smtp_code) >= 500 or attempts >= MAX_ATTEMPTS:
                state = "FAILED"
                counts["failed"] += 1
                next_attempt = 0
            else:
                state = "PENDING"
                counts["pending"] += 1
                next_attempt = timestamp + min(21600, 60 * (2 ** min(attempts - 1, 8)))
            _set_state(
                key, state, path=path, now=timestamp,
                error_type=type(exc).__name__, next_attempt_at=next_attempt,
            )
        except (OSError, TimeoutError, smtplib.SMTPServerDisconnected) as exc:
            if attempts >= MAX_ATTEMPTS:
                state = "FAILED"
                counts["failed"] += 1
                next_attempt = 0
            else:
                state = "PENDING"
                counts["pending"] += 1
                next_attempt = timestamp + min(21600, 60 * (2 ** min(attempts - 1, 8)))
            _set_state(
                key, state, path=path, now=timestamp,
                error_type=type(exc).__name__, next_attempt_at=next_attempt,
            )
        except Exception as exc:  # noqa: BLE001 - unexpected sender failures are quarantined, never retried
            _set_state(
                key, "FAILED", path=path, now=timestamp,
                error_type=type(exc).__name__,
            )
            counts["failed"] += 1
        else:
            _set_state(key, "SENT", path=path, now=timestamp)
            counts["sent"] += 1

    return counts


def queue_and_deliver(
    subject: str,
    body: str,
    *,
    path: str | os.PathLike[str] | None = None,
    idempotency_key: str | None = None,
    finding_keys=(),
) -> dict:
    """Persist before sending, then return the durable state for this exact report."""
    key = enqueue_report(subject, body, path=path, idempotency_key=idempotency_key,
                         finding_keys=finding_keys)
    deliver_pending(path=path)
    return report_status(key, path=path)
