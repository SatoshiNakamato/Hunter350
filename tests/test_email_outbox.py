"""Offline tests for durable, deduplicated report email delivery."""
from __future__ import annotations

import smtplib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350.alerts import SMTPDeliveryUncertain
from hunter350.email_outbox import (
    FindingConflictError,
    _connection,
    deliver_pending,
    enqueue_report,
    outbox_summary,
    queue_and_deliver,
    report_finding_status,
    report_status,
)


class EmailOutboxTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.database = Path(self.temp.name) / "outbox.sqlite3"

    def tearDown(self):
        self.temp.cleanup()

    def test_identical_report_is_queued_and_sent_only_once(self):
        first = enqueue_report("Finding", "redacted evidence body", path=self.database)
        second = enqueue_report("Finding", "redacted evidence body", path=self.database)
        self.assertEqual(first, second)
        sent = []

        def sender(body, subject):
            sent.append((subject, body))

        result = deliver_pending(path=self.database, sender=sender, now=1000)
        self.assertEqual(result["sent"], 1)
        self.assertEqual(len(sent), 1)
        self.assertEqual(report_status(first, path=self.database)["state"], "SENT")
        second_pass = deliver_pending(path=self.database, sender=sender, now=2000)
        self.assertEqual(second_pass["attempted"], 0)
        self.assertEqual(len(sent), 1)

    def test_concurrent_enqueue_same_finding_one_row_wins(self):
        # Two workers racing with different batch compositions containing
        # finding A: the database transaction enforces exactly one queued
        # report per finding; the loser gets FindingConflictError and
        # inserts nothing.
        import threading

        finding_a = "a" * 64
        finding_b = "b" * 64
        barrier = threading.Barrier(2)
        outcomes = {}

        def attempt(name, key, findings):
            barrier.wait(timeout=10)
            try:
                outcomes[name] = ("ok", enqueue_report(
                    "Subject", f"body-{name}", path=self.database,
                    idempotency_key=key, finding_keys=findings))
            except FindingConflictError as exc:
                outcomes[name] = ("conflict", set(exc.conflicting_keys))

        threads = [
            threading.Thread(target=attempt, args=("w1", "key-a-only", [finding_a])),
            threading.Thread(target=attempt, args=("w2", "key-a-b", [finding_a, finding_b])),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(15)
            self.assertFalse(thread.is_alive())
        kinds = sorted(value[0] for value in outcomes.values())
        self.assertEqual(kinds, ["conflict", "ok"])
        conflict = next(v for v in outcomes.values() if v[0] == "conflict")
        self.assertEqual(conflict[1], {finding_a})
        # Exactly one dedupe mapping for A; whoever won, A is indexed once.
        status = report_finding_status(finding_a, path=self.database)
        self.assertIsNotNone(status)
        self.assertEqual(status["state"], "PENDING")
        with _connection(self.database) as connection:
            total = connection.execute(
                "SELECT COUNT(*) AS n FROM report_emails").fetchone()["n"]
            indexed = connection.execute(
                "SELECT COUNT(*) AS n FROM report_finding_dedupe"
                " WHERE finding_key = ?", (finding_a,)).fetchone()["n"]
        self.assertEqual(indexed, 1)
        self.assertEqual(total, 1)

    def test_migration_backfills_finding_index_for_preexisting_rows(self):
        # An outbox created before the dedupe table existed: first connect
        # with new code creates the table and backfills finding keys from
        # the provenance event hashes cited in existing bodies.
        import sqlite3

        db_path = Path(self.temp.name) / "old-outbox.sqlite3"
        connection = sqlite3.connect(str(db_path))
        connection.execute(
            """CREATE TABLE report_emails (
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
               )""")
        event_hash = "c" * 64
        connection.execute(
            "INSERT INTO report_emails VALUES (?, ?, ?, 'SENT', 1, 0, 0, 0, 0, '')",
            ("legacy-key", "Legacy subject",
             f"Evidence record: x/y.json\nProvenance event SHA-256: {event_hash}\n"),
        )
        connection.commit()
        connection.close()
        status = report_finding_status(event_hash, path=db_path)
        self.assertIsNotNone(status)
        self.assertEqual(status["state"], "SENT")
        self.assertEqual(status["idempotency_key"], "legacy-key")
        # Backfilled protection: a new batch containing the same finding
        # conflicts transactionally instead of duplicating delivery.
        with self.assertRaises(FindingConflictError):
            enqueue_report("New subject", "new body", path=db_path,
                           idempotency_key="new-key", finding_keys=[event_hash])
        self.assertEqual(outbox_summary(path=db_path)["sent"], 1)

    def test_migration_backfills_when_dedupe_table_exists_but_empty(self):
        # Intermediate case: an earlier deploy created the dedupe table
        # (still empty) while report rows from before the index existed.
        # The next connect must backfill those rows too.
        import sqlite3

        db_path = Path(self.temp.name) / "intermediate-outbox.sqlite3"
        connection = sqlite3.connect(str(db_path))
        connection.execute(
            """CREATE TABLE report_emails (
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
               )""")
        connection.execute(
            """CREATE TABLE report_finding_dedupe (
                   finding_key TEXT PRIMARY KEY,
                   report_key TEXT NOT NULL
               )""")
        event_hash = "d" * 64
        connection.execute(
            "INSERT INTO report_emails VALUES (?, ?, ?, 'SENT', 1, 0, 0, 0, 0, '')",
            ("legacy-key-2", "Legacy subject",
             f"Evidence record: x/y.json\nProvenance event SHA-256: {event_hash}\n"),
        )
        connection.commit()
        connection.close()
        status = report_finding_status(event_hash, path=db_path)
        self.assertIsNotNone(status)
        self.assertEqual(status["state"], "SENT")
        self.assertEqual(status["idempotency_key"], "legacy-key-2")
        with self.assertRaises(FindingConflictError):
            enqueue_report("New subject", "new body", path=db_path,
                           idempotency_key="new-key-2", finding_keys=[event_hash])
        self.assertEqual(outbox_summary(path=db_path)["sent"], 1)

    def _legacy_database(self, name, *, create_dedupe_table, state="SENT"):
        """Build a pre-index outbox database with one row citing a finding."""
        import sqlite3

        db_path = Path(self.temp.name) / name
        connection = sqlite3.connect(str(db_path))
        connection.execute(
            """CREATE TABLE report_emails (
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
               )""")
        if create_dedupe_table:
            connection.execute(
                """CREATE TABLE report_finding_dedupe (
                       finding_key TEXT PRIMARY KEY,
                       report_key TEXT NOT NULL
                   )""")
        event_hash = "e" * 64
        connection.execute(
            "INSERT INTO report_emails VALUES (?, ?, ?, ?, 1, 0, 0, 0, 0, '')",
            ("legacy-key", "Legacy subject",
             f"Evidence record: x/y.json\nProvenance event SHA-256: {event_hash}\n",
             state),
        )
        connection.commit()
        connection.close()
        return db_path, event_hash

    def test_migration_first_enqueue_on_pre_dedupe_database(self):
        # Regression: the very first operation on a legacy database is
        # enqueue_report. The connect-time backfill must not leave an
        # implicit transaction open (BEGIN IMMEDIATE inside a transaction
        # fails), the legacy finding must conflict transactionally, and
        # a genuinely new finding must still enqueue afterwards.
        db_path, event_hash = self._legacy_database(
            "legacy-first-enqueue.sqlite3", create_dedupe_table=False)
        with self.assertRaises(FindingConflictError) as caught:
            enqueue_report("New subject", "new body", path=db_path,
                           idempotency_key="new-key",
                           finding_keys=[event_hash])
        self.assertEqual(caught.exception.states[event_hash]["state"], "SENT")
        new_key = enqueue_report("Other subject", "other body", path=db_path,
                                 idempotency_key="other-key",
                                 finding_keys=["f" * 64])
        self.assertEqual(report_status(new_key, path=db_path)["state"], "PENDING")
        summary = outbox_summary(path=db_path)
        self.assertEqual(summary["sent"], 1)
        self.assertEqual(summary["pending"], 1)
        self.assertEqual(summary["total"], 2)

    def test_migration_first_enqueue_with_empty_existing_dedupe_table(self):
        # Same first-operation regression when an intermediate deploy
        # already created the (empty) dedupe table; the legacy row is
        # UNCERTAIN and must stay quarantined through the migration.
        db_path, event_hash = self._legacy_database(
            "legacy-first-enqueue-empty.sqlite3",
            create_dedupe_table=True, state="UNCERTAIN")
        with self.assertRaises(FindingConflictError) as caught:
            enqueue_report("New subject", "new body", path=db_path,
                           idempotency_key="new-key",
                           finding_keys=[event_hash])
        self.assertEqual(
            caught.exception.states[event_hash]["state"], "UNCERTAIN")
        new_key = enqueue_report("Other subject", "other body", path=db_path,
                                 idempotency_key="other-key",
                                 finding_keys=["f" * 64])
        self.assertEqual(report_status(new_key, path=db_path)["state"], "PENDING")
        summary = outbox_summary(path=db_path)
        self.assertEqual(summary["uncertain"], 1)
        self.assertEqual(summary["pending"], 1)
        self.assertEqual(summary["total"], 2)

    def test_concurrent_first_connect_migration_is_safe(self):
        # Two workers first-touch a legacy database simultaneously: the
        # migrations must serialize atomically (no transaction errors),
        # the legacy finding conflicts, and the new finding queues once.
        import threading

        db_path, event_hash = self._legacy_database(
            "legacy-concurrent.sqlite3", create_dedupe_table=False)
        barrier = threading.Barrier(2)
        outcomes = {}

        def attempt(name, key, finding):
            barrier.wait(timeout=10)
            try:
                outcomes[name] = ("ok", enqueue_report(
                    "Subject " + name, "body " + name, path=db_path,
                    idempotency_key=key, finding_keys=[finding]))
            except FindingConflictError as exc:
                outcomes[name] = ("conflict", exc)

        threads = [
            threading.Thread(
                target=attempt, args=("legacy", "k-legacy", event_hash)),
            threading.Thread(
                target=attempt, args=("new", "k-new", "f" * 64)),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
            self.assertFalse(thread.is_alive())
        self.assertEqual(outcomes["legacy"][0], "conflict")
        self.assertEqual(
            outcomes["legacy"][1].states[event_hash]["state"], "SENT")
        self.assertEqual(outcomes["new"][0], "ok")
        self.assertEqual(
            report_status(outcomes["new"][1], path=db_path)["state"], "PENDING")
        summary = outbox_summary(path=db_path)
        self.assertEqual(summary["sent"], 1)
        self.assertEqual(summary["pending"], 1)
        self.assertEqual(summary["total"], 2)
        self.assertEqual(
            report_finding_status(event_hash, path=db_path)["state"], "SENT")

    def test_transient_pre_send_failure_is_retried_after_backoff(self):
        key = enqueue_report("Finding", "body", path=self.database)

        def fail(_body, _subject):
            raise OSError("temporary connection failure")

        first = deliver_pending(path=self.database, sender=fail, now=1000)
        status = report_status(key, path=self.database)
        self.assertEqual(first["pending"], 1)
        self.assertEqual(status["state"], "PENDING")
        self.assertEqual(status["attempts"], 1)
        self.assertEqual(status["next_attempt_at"], 1060)

        not_due = deliver_pending(path=self.database, sender=lambda *_: None, now=1059)
        self.assertEqual(not_due["attempted"], 0)
        delivered = deliver_pending(path=self.database, sender=lambda *_: None, now=1060)
        self.assertEqual(delivered["sent"], 1)
        self.assertEqual(report_status(key, path=self.database)["state"], "SENT")

    def test_ambiguous_delivery_is_never_automatically_retried(self):
        key = enqueue_report("Finding", "body", path=self.database)
        sent = []

        def ambiguous(_body, _subject):
            sent.append(True)
            raise SMTPDeliveryUncertain("outcome unknown")

        first = deliver_pending(path=self.database, sender=ambiguous, now=1000)
        self.assertEqual(first["uncertain"], 1)
        self.assertEqual(report_status(key, path=self.database)["state"], "UNCERTAIN")
        second = deliver_pending(path=self.database, sender=lambda *_: None, now=100000)
        self.assertEqual(second["attempted"], 0)
        self.assertEqual(len(sent), 1)

    def test_transient_smtp_data_rejection_is_retried_but_permanent_is_not(self):
        transient_key = enqueue_report("Transient", "body-a", path=self.database)
        transient = deliver_pending(
            path=self.database,
            sender=lambda *_: (_ for _ in ()).throw(smtplib.SMTPDataError(451, b"try later")),
            now=1000,
        )
        self.assertEqual(transient["pending"], 1)
        self.assertEqual(report_status(transient_key, path=self.database)["state"], "PENDING")

        permanent_key = enqueue_report("Permanent", "body-b", path=self.database)
        permanent = deliver_pending(
            path=self.database,
            sender=lambda *_: (_ for _ in ()).throw(smtplib.SMTPDataError(550, b"rejected")),
            now=1000,
        )
        self.assertEqual(permanent["failed"], 1)
        self.assertEqual(report_status(permanent_key, path=self.database)["state"], "FAILED")

    def test_permanent_authentication_failure_is_not_retried(self):
        key = enqueue_report("Finding", "body", path=self.database)
        failure = smtplib.SMTPAuthenticationError(535, b"denied")
        first = deliver_pending(
            path=self.database,
            sender=lambda *_: (_ for _ in ()).throw(failure),
            now=1000,
        )
        self.assertEqual(first["failed"], 1)
        self.assertEqual(report_status(key, path=self.database)["state"], "FAILED")
        second = deliver_pending(path=self.database, sender=lambda *_: None, now=100000)
        self.assertEqual(second["attempted"], 0)

    def test_interrupted_sending_lease_becomes_uncertain(self):
        key = enqueue_report("Finding", "body", path=self.database)
        with _connection(self.database) as connection:
            connection.execute(
                """UPDATE report_emails
                   SET state = 'SENDING', attempts = 1, lease_until = 900
                   WHERE idempotency_key = ?""",
                (key,),
            )
        result = deliver_pending(path=self.database, sender=lambda *_: None, now=1000)
        self.assertEqual(result["attempted"], 0)
        self.assertEqual(report_status(key, path=self.database)["state"], "UNCERTAIN")

    def test_summary_exposes_counts_without_report_content(self):
        keys = [
            enqueue_report("Pending", "private body", path=self.database),
            enqueue_report("Sent", "private body 2", path=self.database),
            enqueue_report("Uncertain", "private body 3", path=self.database),
        ]
        with _connection(self.database) as connection:
            connection.execute(
                "UPDATE report_emails SET state = 'SENT' WHERE idempotency_key = ?",
                (keys[1],),
            )
            connection.execute(
                "UPDATE report_emails SET state = 'UNCERTAIN' WHERE idempotency_key = ?",
                (keys[2],),
            )
        summary = outbox_summary(path=self.database)
        self.assertEqual(summary["total"], 3)
        self.assertEqual(summary["pending"], 1)
        self.assertEqual(summary["sent"], 1)
        self.assertEqual(summary["uncertain"], 1)
        self.assertNotIn("private body", str(summary))

    def test_temporary_smtp_data_rejection_is_retried_after_backoff(self):
        key = enqueue_report("Finding", "body", path=self.database)
        failure = smtplib.SMTPDataError(451, b"temporary server rejection")
        first = deliver_pending(
            path=self.database,
            sender=lambda *_: (_ for _ in ()).throw(failure),
            now=1000,
        )
        self.assertEqual(first["pending"], 1)
        status = report_status(key, path=self.database)
        self.assertEqual(status["state"], "PENDING")
        self.assertEqual(status["next_attempt_at"], 1060)
        second = deliver_pending(path=self.database, sender=lambda *_: None, now=1060)
        self.assertEqual(second["sent"], 1)
        self.assertEqual(report_status(key, path=self.database)["state"], "SENT")

    def test_permanent_smtp_data_rejection_is_not_retried(self):
        key = enqueue_report("Finding", "body", path=self.database)
        failure = smtplib.SMTPDataError(554, b"permanent server rejection")
        first = deliver_pending(
            path=self.database,
            sender=lambda *_: (_ for _ in ()).throw(failure),
            now=1000,
        )
        self.assertEqual(first["failed"], 1)
        self.assertEqual(report_status(key, path=self.database)["state"], "FAILED")

    def test_queue_and_deliver_persists_before_sending(self):
        with patch("hunter350.alerts._send_detailed_report_now") as sender:
            result = queue_and_deliver("Finding", "body", path=self.database)
        self.assertEqual(result["state"], "SENT")
        sender.assert_called_once_with("body", "Finding")


if __name__ == "__main__":
    unittest.main()
