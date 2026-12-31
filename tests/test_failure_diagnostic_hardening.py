"""Hardening regressions: exact-secret redaction of failure diagnostics and
concurrency-safe failure-journal pruning.

Covers the two medium-severity audit findings against the research
reliability change: (1) configured credentials in nonstandard formats
(custom endpoint keys, sk_live_-style values) surviving into persisted
failure diagnostics; (2) journal compaction losing appends made by
another ResearchMemory instance while pruning was in flight.
"""
from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX test environment
    fcntl = None  # type: ignore[assignment]

from hunter350.research_memory import ResearchMemory
from hunter350.safe_http import failure_diagnostic_fields, sanitize_failure_detail

CUSTOM_SECRET = "cust0m-endpoint-secret-7f3a9c"
# Synthetic sk_live_-style fixture, assembled at runtime so the literal
# key shape never appears in the tree (GitHub Push Protection would
# otherwise — correctly, for real keys — block the push).
SK_LIVE_VALUE = "sk_" + "live_" + "51H7xYzAbC9dEf0123456789ab"
FUTURE_RETRY = (datetime.now(UTC) + timedelta(hours=1)).isoformat()


def _journal_line(handle: str, attempts: int) -> str:
    entry = {
        "handle": handle,
        "failure_attempts": attempts,
        "retry_at": FUTURE_RETRY,
        "last_status": "RESEARCH_ERROR_URLError",
        "last_failure": {},
    }
    return json.dumps(entry, separators=(",", ":"), sort_keys=True)


def _write_journal(path: Path, lines: list[str]) -> Path:
    journal = Path(str(path) + ".failure-journal.jsonl")
    journal.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
    return journal


def _snapshot_latest(journal: Path) -> dict:
    latest: dict = {}
    for line in journal.read_text(encoding="utf-8").splitlines():
        entry = json.loads(line)
        latest[entry["handle"]] = entry
    return latest


class FailureSecretRedactionTests(unittest.TestCase):
    def test_custom_env_credential_removed_from_sanitized_detail(self):
        with patch.dict(os.environ, {"CUSTOM_ENDPOINT_KEY": CUSTOM_SECRET}):
            cleaned = sanitize_failure_detail(
                f"upstream rejected credential {CUSTOM_SECRET} for endpoint"
            )
        self.assertNotIn(CUSTOM_SECRET, cleaned)
        self.assertIn("[REDACTED]", cleaned)

    def test_sk_live_shape_removed_without_env_value(self):
        with patch.dict(os.environ, {}, clear=False):
            cleaned = sanitize_failure_detail(f"charge failed token={SK_LIVE_VALUE} retry")
        self.assertNotIn(SK_LIVE_VALUE, cleaned)
        self.assertNotIn("sk_live", cleaned)
        self.assertIn("[REDACTED_TOKEN]", cleaned)

    def test_generic_exception_detail_redacts_custom_and_live_secrets(self):
        with patch.dict(os.environ, {"CUSTOM_ENDPOINT_KEY": CUSTOM_SECRET}):
            fields = failure_diagnostic_fields(
                RuntimeError(f"provider rejected {CUSTOM_SECRET} and {SK_LIVE_VALUE}")
            )
        self.assertNotIn(CUSTOM_SECRET, fields["detail"])
        self.assertNotIn("sk_live", fields["detail"])

    def test_record_failure_never_persists_env_or_live_secrets(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            journal = Path(path + ".failure-journal.jsonl")
            with patch.dict(os.environ, {"CUSTOM_ENDPOINT_KEY": CUSTOM_SECRET}):
                diagnostic = failure_diagnostic_fields(
                    RuntimeError(f"denied for {CUSTOM_SECRET} / {SK_LIVE_VALUE}")
                )
                memory = ResearchMemory(path)
                memory.record_failure(
                    {"handle": "hcaptcha"}, "RuntimeError", diagnostic=diagnostic
                )
                row_text = json.dumps(memory.state["programs"]["hcaptcha"])
                journal_text = journal.read_text(encoding="utf-8")
                reloaded = ResearchMemory(path)
                reloaded_text = json.dumps(reloaded.state["programs"]["hcaptcha"])
            for text in (row_text, journal_text, reloaded_text):
                self.assertNotIn(CUSTOM_SECRET, text)
                self.assertNotIn("sk_live", text)

    def test_benign_detail_and_short_env_values_preserved(self):
        with patch.dict(os.environ, {"CUSTOM_ENDPOINT_KEY": CUSTOM_SECRET,
                                     "SHORT_TOKEN": "abc"}):
            self.assertEqual(
                sanitize_failure_detail("connection timed out after 30s"),
                "connection timed out after 30s",
            )
            self.assertIn("abc", sanitize_failure_detail("abc def"))


class FailureJournalConcurrencyTests(unittest.TestCase):
    def _seeded_instances(self, directory: str, lines: int = 513):
        path = str(Path(directory) / "research.json")
        journal = _write_journal(
            Path(path), [_journal_line("hcaptcha", attempt) for attempt in range(1, lines + 1)]
        )
        with patch.object(ResearchMemory, "_prune_failure_journal", lambda *_a, **_k: None):
            other = ResearchMemory(path)
            memory = ResearchMemory(path)
        return path, journal, memory, other

    def test_append_during_prune_snapshot_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            path, journal, memory, other = self._seeded_instances(directory)
            snapshot = _snapshot_latest(journal)
            self.assertEqual(snapshot["hcaptcha"]["failure_attempts"], 513)
            original_write = ResearchMemory._write_failure_journal_temp
            injected = {"done": False}

            def spy(instance, entries):
                result = original_write(instance, entries)
                if not injected["done"]:
                    injected["done"] = True
                    # Lands after the prune snapshot was taken but before the
                    # locked replace: the old rewrite would have lost this.
                    other.record_failure(
                        {"handle": "injected"}, "URLError",
                        base_delay_minutes=60, max_delay_minutes=60,
                    )
                return result

            with patch.object(ResearchMemory, "_write_failure_journal_temp", spy):
                memory._prune_failure_journal(snapshot)

            self.assertTrue(injected["done"])
            reloaded = ResearchMemory(path)
            self.assertTrue(reloaded.program_retry_info("injected")["retry_pending"])
            self.assertEqual(
                reloaded.state["programs"]["hcaptcha"]["failure_attempts"], 513
            )
            self.assertLessEqual(len(journal.read_text(encoding="utf-8").splitlines()), 3)

    def test_append_during_prune_newer_attempts_win_for_same_handle(self):
        with tempfile.TemporaryDirectory() as directory:
            path, journal, memory, other = self._seeded_instances(directory)
            snapshot = _snapshot_latest(journal)
            original_write = ResearchMemory._write_failure_journal_temp
            injected = {"done": False}

            def spy(instance, entries):
                result = original_write(instance, entries)
                if not injected["done"]:
                    injected["done"] = True
                    other.record_failure(
                        {"handle": "hcaptcha"}, "URLError",
                        base_delay_minutes=60, max_delay_minutes=3600,
                    )
                return result

            with patch.object(ResearchMemory, "_write_failure_journal_temp", spy):
                memory._prune_failure_journal(snapshot)

            reloaded = ResearchMemory(path)
            self.assertEqual(
                reloaded.state["programs"]["hcaptcha"]["failure_attempts"], 514
            )

    @unittest.skipIf(fcntl is None, "flock unavailable on this platform")
    def test_append_waits_for_journal_lock_then_lands(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path)
            lock_path = Path(path + ".failure-journal.jsonl.lock")
            errors: list[BaseException] = []

            def append_failure():
                try:
                    memory.record_failure(
                        {"handle": "blocked-handle"}, "URLError",
                        base_delay_minutes=60, max_delay_minutes=60,
                    )
                except BaseException as exc:  # noqa: BLE001 - asserted below
                    errors.append(exc)

            holder = lock_path.open("a+b")
            try:
                fcntl.flock(holder.fileno(), fcntl.LOCK_EX)
                worker = threading.Thread(target=append_failure)
                worker.start()
                worker.join(timeout=0.5)
                self.assertTrue(worker.is_alive(), "append must wait for the journal lock")
            finally:
                fcntl.flock(holder.fileno(), fcntl.LOCK_UN)
                holder.close()
            worker.join(timeout=5)
            self.assertFalse(worker.is_alive())
            self.assertEqual(errors, [])
            reloaded = ResearchMemory(path)
            self.assertTrue(reloaded.program_retry_info("blocked-handle")["retry_pending"])

    @unittest.skipIf(fcntl is None, "flock unavailable on this platform")
    def test_prune_waits_for_journal_lock_then_completes(self):
        with tempfile.TemporaryDirectory() as directory:
            path, journal, memory, _other = self._seeded_instances(directory)
            snapshot = _snapshot_latest(journal)
            lock_path = Path(path + ".failure-journal.jsonl.lock")
            errors: list[BaseException] = []

            def prune():
                try:
                    memory._prune_failure_journal(snapshot)
                except BaseException as exc:  # noqa: BLE001 - asserted below
                    errors.append(exc)

            holder = lock_path.open("a+b")
            try:
                fcntl.flock(holder.fileno(), fcntl.LOCK_EX)
                worker = threading.Thread(target=prune)
                worker.start()
                worker.join(timeout=0.5)
                self.assertTrue(worker.is_alive(), "prune must wait for the journal lock")
            finally:
                fcntl.flock(holder.fileno(), fcntl.LOCK_UN)
                holder.close()
            worker.join(timeout=5)
            self.assertFalse(worker.is_alive())
            self.assertEqual(errors, [])
            self.assertLessEqual(len(journal.read_text(encoding="utf-8").splitlines()), 2)

    def test_stale_journal_temp_orphans_pruned_fresh_kept(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            _write_journal(Path(path), [_journal_line("hcaptcha", 1)])
            stale = Path(directory) / "failure-journal-stale.tmp"
            fresh = Path(directory) / "failure-journal-fresh.tmp"
            stale.write_text("partial", encoding="utf-8")
            fresh.write_text("partial", encoding="utf-8")
            old = time.time() - 2 * 86400
            os.utime(stale, (old, old))

            memory = ResearchMemory(path)

            self.assertFalse(stale.exists(), "stale interrupted-compaction temp must be pruned")
            self.assertTrue(fresh.exists(), "fresh temp may belong to a live compaction")
            self.assertTrue(memory.program_retry_info("hcaptcha")["retry_pending"])

    def test_interrupted_compaction_garbage_temp_does_not_corrupt_load(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            _write_journal(Path(path), [_journal_line("hcaptcha", 3)])
            garbage = Path(directory) / "failure-journal-interrupted.tmp"
            garbage.write_text('{"handle": "hcaptcha", "failure_attempts":', encoding="utf-8")

            memory = ResearchMemory(path)

            self.assertTrue(memory.program_retry_info("hcaptcha")["retry_pending"])
            self.assertEqual(memory.state["programs"]["hcaptcha"]["failure_attempts"], 3)


if __name__ == "__main__":
    unittest.main()
