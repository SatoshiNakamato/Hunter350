"""Durable, idempotent outbox for evidence-backed researcher report emails."""
from __future__ import annotations

import hashlib
import os
import smtplib
import sqlite3
import stat
import time
from collections.abc import Callable
from contextlib import contextmanager
from pathlib import Path

from .redaction import sanitize_header_value

MAX_ATTEMPTS = 10
MAX_BATCH = 10
LEASE_SECONDS = 300
MAX_BODY_BYTES = 300_000
RETENTION_SECONDS = 30 * 86400


class EmailOutboxError(RuntimeError):
    """Raised when a report cannot be persisted safely before delivery."""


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
    connection: sqlite3.Connection | None = None
    try:
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(target), flags, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise EmailOutboxError("Email outbox database must be a regular file.")
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
        connection = sqlite3.connect(str(target), timeout=20)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA busy_timeout=20000")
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
        return connection
    except (OSError, sqlite3.Error) as exc:
        if connection is not None:
            try:
                connection.close()
            except sqlite3.Error:
                pass
        if isinstance(exc, EmailOutboxError):
            raise
        raise EmailOutboxError("Persistent email outbox is unavailable.") from exc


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
) -> str:
    """Persist one sanitized report; identical content is inserted only once."""
    subject_text = sanitize_header_value(subject, 180)
    body_text = str(body or "")
    if not subject_text or not body_text:
        raise EmailOutboxError("A non-empty report subject and body are required.")
    if len(body_text.encode("utf-8")) > MAX_BODY_BYTES:
        raise EmailOutboxError("Report email exceeds the 300 KB outbox limit.")
    key = hashlib.sha256((subject_text + "\0" + body_text).encode("utf-8")).hexdigest()
    now = time.time()
    try:
        with _connection(path) as connection:
            connection.execute(
                """INSERT OR IGNORE INTO report_emails
                   (idempotency_key, subject, body, state, attempts, created_at, updated_at)
                   VALUES (?, ?, ?, 'PENDING', 0, ?, ?)""",
                (key, subject_text, body_text, now, now),
            )
            connection.execute(
                "DELETE FROM report_emails WHERE state = 'SENT' AND updated_at < ?",
                (now - RETENTION_SECONDS,),
            )
    except sqlite3.Error as exc:
        raise EmailOutboxError("Report email could not be queued safely.") from exc
    return key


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
    expected_attempts: int | None = None,
    error_type: str = "",
    next_attempt_at: float = 0,
) -> None:
    try:
        with _connection(path) as connection:
            if expected_attempts is not None:
                connection.execute(
                    """UPDATE report_emails
                       SET state = ?, updated_at = ?, lease_until = 0,
                           next_attempt_at = ?, last_error_type = ?
                       WHERE idempotency_key = ? AND state = 'SENDING' AND attempts = ?""",
                    (state, now, next_attempt_at, error_type[:100], key, expected_attempts),
                )
            else:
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
    target_key: str | None = None,
) -> dict:
    """Deliver due reports once; uncertain SMTP outcomes are never resent."""
    from .alerts import (
        SMTPDeliveryUncertain,
        _send_detailed_report_now,
    )

    send = sender or _send_detailed_report_now
    initial_now = time.time() if now is None else float(now)
    batch_limit = max(1, min(int(limit), MAX_BATCH))
    counts = {"attempted": 0, "sent": 0, "pending": 0, "uncertain": 0, "failed": 0}

    try:
        with _connection(path) as connection:
            expired = connection.execute(
                """UPDATE report_emails
                   SET state = 'UNCERTAIN', updated_at = ?, lease_until = 0,
                       last_error_type = 'DeliveryWorkerInterrupted'
                   WHERE state = 'SENDING' AND lease_until <= ?""",
                (initial_now, initial_now),
            )
            counts["uncertain"] += max(0, int(expired.rowcount))
            if target_key is not None:
                rows = connection.execute(
                    """SELECT idempotency_key, subject, body
                       FROM report_emails
                       WHERE idempotency_key = ? AND state = 'PENDING'
                         AND next_attempt_at <= ? AND attempts < ?""",
                    (str(target_key), initial_now, MAX_ATTEMPTS),
                ).fetchall()
            else:
                rows = connection.execute(
                    """SELECT idempotency_key, subject, body
                       FROM report_emails
                       WHERE state = 'PENDING' AND next_attempt_at <= ? AND attempts < ?
                       ORDER BY created_at ASC LIMIT ?""",
                    (initial_now, MAX_ATTEMPTS, batch_limit),
                ).fetchall()
    except sqlite3.Error as exc:
        raise EmailOutboxError("Pending email reports could not be loaded.") from exc

    for row in rows:
        key = str(row["idempotency_key"])
        timestamp = time.time() if now is None else float(now)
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
            send(str(row["body"]), sanitize_header_value(row["subject"], 180))
        except SMTPDeliveryUncertain:
            _set_state(
                key, "UNCERTAIN", path=path, now=timestamp,
                expected_attempts=attempts, error_type="SMTPDeliveryUncertain",
            )
            counts["uncertain"] += 1
        except (
            smtplib.SMTPAuthenticationError,
            smtplib.SMTPRecipientsRefused,
            smtplib.SMTPNotSupportedError,
        ) as exc:
            _set_state(
                key, "FAILED", path=path, now=timestamp,
                expected_attempts=attempts, error_type=type(exc).__name__,
            )
            counts["failed"] += 1
        except (
            smtplib.SMTPSenderRefused,
            smtplib.SMTPHeloError,
            smtplib.SMTPDataError,
            smtplib.SMTPConnectError,
            smtplib.SMTPResponseException,
        ) as exc:
            code = int(getattr(exc, "smtp_code", 500) or 500)
            if 400 <= code < 500 and attempts < MAX_ATTEMPTS:
                state = "PENDING"
                counts["pending"] += 1
                next_attempt = timestamp + min(21600, 60 * (2 ** min(attempts - 1, 8)))
            else:
                state = "FAILED"
                counts["failed"] += 1
                next_attempt = 0
            _set_state(
                key, state, path=path, now=timestamp,
                expected_attempts=attempts, error_type=type(exc).__name__,
                next_attempt_at=next_attempt,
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
                expected_attempts=attempts, error_type=type(exc).__name__,
                next_attempt_at=next_attempt,
            )
        except RuntimeError as exc:
            if "SMTP is not configured" in str(exc) and attempts < MAX_ATTEMPTS:
                state = "PENDING"
                counts["pending"] += 1
                next_attempt = timestamp + min(21600, 60 * (2 ** min(attempts - 1, 8)))
            else:
                state = "FAILED"
                counts["failed"] += 1
                next_attempt = 0
            _set_state(
                key, state, path=path, now=timestamp,
                expected_attempts=attempts, error_type=type(exc).__name__,
                next_attempt_at=next_attempt,
            )
        except Exception as exc:  # noqa: BLE001 - unexpected sender failures are quarantined, never retried
            _set_state(
                key, "FAILED", path=path, now=timestamp,
                expected_attempts=attempts, error_type=type(exc).__name__,
            )
            counts["failed"] += 1
        else:
            _set_state(
                key, "SENT", path=path, now=timestamp, expected_attempts=attempts,
            )
            counts["sent"] += 1

    return counts


def queue_and_deliver(
    subject: str,
    body: str,
    *,
    path: str | os.PathLike[str] | None = None,
) -> dict:
    """Persist before sending, then deliver this exact report without head-of-line starvation."""
    key = enqueue_report(subject, body, path=path)
    deliver_pending(path=path, target_key=key)
    return report_status(key, path=path)
