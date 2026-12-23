"""Offline tests for durable, deduplicated report email delivery."""
from __future__ import annotations

import smtplib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350.alerts import SMTPDeliveryUncertain
from hunter350.email_outbox import (
    _connection,
    deliver_pending,
    enqueue_report,
    outbox_summary,
    queue_and_deliver,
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


    def test_all_transient_smtp_response_subclasses_are_retried(self):
        failures = (
            smtplib.SMTPHeloError(450, b"temporary HELO failure"),
            smtplib.SMTPSenderRefused(451, b"temporary sender rejection", "sender@example.test"),
            smtplib.SMTPRecipientsRefused({"reviewer@example.test": (452, b"temporary recipient rejection")}),
        )
        for index, failure in enumerate(failures):
            with self.subTest(failure=type(failure).__name__):
                path = Path(self.temp.name) / f"response-{index}.sqlite3"
                key = enqueue_report("Finding", f"body-{index}", path=path)
                result = deliver_pending(
                    path=path,
                    sender=lambda *_args, error=failure: (_ for _ in ()).throw(error),
                    now=1000,
                )
                self.assertEqual(result["pending"], 1)
                status = report_status(key, path=path)
                self.assertEqual(status["state"], "PENDING")
                self.assertEqual(status["attempts"], 1)

    def test_missing_smtp_configuration_stays_pending_without_consuming_attempts(self):
        key = enqueue_report("Finding", "body", path=self.database)
        result = deliver_pending(
            path=self.database,
            sender=lambda *_: (_ for _ in ()).throw(
                RuntimeError("SMTP is not configured.")
            ),
            now=1000,
        )
        self.assertEqual(result["pending"], 1)
        status = report_status(key, path=self.database)
        self.assertEqual(status["state"], "PENDING")
        self.assertEqual(status["attempts"], 0)
        self.assertEqual(status["next_attempt_at"], 1300)

    def test_subject_header_newlines_are_removed_before_persistence(self):
        seen = []
        key = enqueue_report(
            "Finding\\r\\nBcc: attacker@example.test",
            "body",
            path=self.database,
        )
        result = deliver_pending(
            path=self.database,
            sender=lambda _body, subject: seen.append(subject),
            now=1000,
        )
        self.assertEqual(result["sent"], 1)
        self.assertEqual(report_status(key, path=self.database)["state"], "SENT")
        self.assertEqual(seen, ["Finding Bcc: attacker@example.test"])
        with _connection(self.database) as connection:
            subject = connection.execute(
                "SELECT subject FROM report_emails"
            ).fetchone()["subject"]
        self.assertEqual(subject, "Finding Bcc: attacker@example.test")


if __name__ == "__main__":
    unittest.main()
