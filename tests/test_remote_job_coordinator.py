"""Tests for the lease-safe remote job coordinator on the canonical store."""
import hashlib
import unittest

from cryptography.fernet import Fernet

from hunter350.job_protocol import JobManifest
from hunter350.remote_job_coordinator import (
    JobQueueError,
    LeaseConflict,
    RemoteJobCoordinator,
)
from hunter350.state_repository import (
    GitHubEncryptedStateStore,
    StateConflictError,
)
from tests.test_state_repository import FakeGitHub


def _manifest(job_id: str, idempotency_key: str | None = None) -> JobManifest:
    job_id = job_id.zfill(64) if job_id.isdigit() else hashlib.sha256(
        job_id.encode()).hexdigest()
    return JobManifest(
        job_id=job_id,
        idempotency_key=idempotency_key or job_id,
        adapter="nuclei.scan",
        adapter_version="1",
        program_handle="wickr",
        policy_digest="a" * 64,
        scope_digest="b" * 64,
        targets=({"url": "https://example.com/", "scope_reference": "doc-1"},),
        input_digest="c" * 64,
    )


class RemoteJobCoordinatorTests(unittest.TestCase):
    def setUp(self):
        self.fake = FakeGitHub()
        self.key = Fernet.generate_key().decode()
        self.store = GitHubEncryptedStateStore(
            repository="owner/private-state",
            token="test-token",
            encryption_key=self.key,
            transport=self.fake,
        )
        self.coordinator = RemoteJobCoordinator(self.store)

    def test_enqueue_is_idempotent_by_key(self):
        manifest = _manifest("job-one")
        first = self.coordinator.enqueue(manifest)
        second = self.coordinator.enqueue(manifest)
        self.assertEqual(first["status"], "ENQUEUED")
        self.assertEqual(second["status"], "DUPLICATE")
        self.assertEqual(second["job"]["job_id"], first["job"]["job_id"])
        self.assertEqual(len(self.coordinator._load()[0]["jobs"]), 1)

    def test_enqueue_never_stores_plaintext_manifest(self):
        manifest = _manifest("job-one")
        self.coordinator.enqueue(manifest)
        for path, (content, _sha) in self.fake.files.items():
            if path.startswith("state/objects/"):
                self.assertNotIn(b"example.com", content)
            if path.endswith(".json.enc"):
                self.assertNotIn(b"example.com", content)

    def test_single_active_slot_and_fencing(self):
        first, second = _manifest("job-one"), _manifest("job-two")
        self.coordinator.enqueue(first)
        self.coordinator.enqueue(second)
        claimed = self.coordinator.claim_next("owner-a", now=1000)
        self.assertIsNotNone(claimed)
        self.assertEqual(claimed["job_id"], first.job_id)
        # Single slot: no second claim while the first lease is live.
        self.assertIsNone(self.coordinator.claim_next("owner-b", now=1000))
        with self.assertRaises(LeaseConflict):
            self.coordinator.claim_job(second.job_id, "owner-b", now=1000)
        store = GitHubEncryptedStateStore(
            repository="owner/private-state", token="test-token",
            encryption_key=self.key, transport=self.fake)
        other = RemoteJobCoordinator(store)
        with self.assertRaises(LeaseConflict):
            other.claim_job(first.job_id, "owner-b", now=1000)
        claimed_first = self.coordinator.get_job(first.job_id)
        with self.assertRaises(LeaseConflict):
            other.finish(first.job_id, "owner-b", int(claimed_first["fencing_token"]),
                         result_object_id="a" * 64, now=1000)

    def test_lease_expiry_reclaim_and_fencing(self):
        manifest = _manifest("job-one")
        self.coordinator.enqueue(manifest)
        claimed = self.coordinator.claim_next("owner-a", now=1000,
                                               lease_seconds=60)
        expired_token = claimed["fencing_token"]
        self.assertEqual(
            self.coordinator.expire_stale(now=1000 + 61),
            [self.coordinator.get_job(manifest.job_id)])
        reclaimed = self.coordinator.claim_next("owner-b", now=1000 + 61 + 120)
        self.assertEqual(reclaimed["fencing_token"], expired_token + 1)
        with self.assertRaises(LeaseConflict):
            self.coordinator.finish(
                manifest.job_id, "owner-a", expired_token,
                result_object_id="a" * 64, now=2000)
        committed = self.coordinator.finish(
            manifest.job_id, "owner-b", reclaimed["fencing_token"],
            result_object_id="a" * 64, now=2000)
        self.assertEqual(committed["state"], "COMMITTED")

    def test_dispatch_deadline_reclaims_stuck_job(self):
        manifest = _manifest("job-one")
        self.coordinator.enqueue(manifest)
        claimed = self.coordinator.claim_next("owner-a", now=1000,
                                               lease_seconds=300)
        dispatched = self.coordinator.mark_dispatched(
            manifest.job_id, "owner-a", claimed["fencing_token"],
            run_ref="radio-backbone", now=1000)
        self.assertGreater(dispatched["deadline_epoch"], 1000)
        self.assertEqual(self.coordinator.expire_stale(now=1000 + 60), [])
        self.assertEqual(self.coordinator.expire_stale(now=1000 + 10_000),
                         [self.coordinator.get_job(manifest.job_id)])
        job = self.coordinator.get_job(manifest.job_id)
        self.assertEqual(job["state"], "PENDING")
        self.assertEqual(job["run_ref"], "")

    def test_claim_attempt_budget_terminates_job(self):
        manifest = _manifest("job-one")
        self.coordinator.enqueue(manifest)
        now = 1000.0
        for _ in range(5):
            claimed = self.coordinator.claim_next("owner", now=now,
                                                   lease_seconds=60)
            self.assertIsNotNone(claimed)
            self.coordinator.expire_stale(now=now + 61)
            # Jump past the bounded retry backoff (max 3600s).
            now += 61 + 4000
        job = self.coordinator.get_job(manifest.job_id)
        self.assertEqual(job["state"], "FAILED_FINAL")
        self.assertIsNone(self.coordinator.claim_next("owner", now=now + 10_000))

    def test_retry_backoff_respected(self):
        manifest = _manifest("job-one")
        self.coordinator.enqueue(manifest)
        claimed = self.coordinator.claim_next("owner-a", now=1000,
                                               lease_seconds=60)
        released = self.coordinator.release_for_retry(
            manifest.job_id, "owner-a", claimed["fencing_token"],
            delay_seconds=600, now=1000)
        self.assertEqual(released["state"], "PENDING")
        self.assertIsNone(self.coordinator.claim_next("owner-b", now=1599))
        self.assertIsNotNone(self.coordinator.claim_next("owner-b", now=1601))

    def test_finish_idempotent_and_conflicting_result_rejected(self):
        manifest = _manifest("job-one")
        self.coordinator.enqueue(manifest)
        claimed = self.coordinator.claim_next("owner-a", now=1000)
        first = self.coordinator.finish(
            manifest.job_id, "owner-a", claimed["fencing_token"],
            result_object_id="a" * 64, now=1000)
        replay = self.coordinator.finish(
            manifest.job_id, "owner-a", claimed["fencing_token"],
            result_object_id="a" * 64, now=1000)
        self.assertEqual(first, replay)
        with self.assertRaises(LeaseConflict):
            self.coordinator.finish(
                manifest.job_id, "owner-a", claimed["fencing_token"],
                result_object_id="b" * 64, now=1000)

    def test_renew_lease_fence(self):
        manifest = _manifest("job-one")
        self.coordinator.enqueue(manifest)
        claimed = self.coordinator.claim_next("owner-a", now=1000,
                                               lease_seconds=60)
        with self.assertRaises(LeaseConflict):
            self.coordinator.renew_lease(
                manifest.job_id, "owner-b", claimed["fencing_token"], now=1000)
        renewed = self.coordinator.renew_lease(
            manifest.job_id, "owner-a", claimed["fencing_token"], now=1030,
            lease_seconds=120)
        self.assertEqual(renewed["lease_until"], 1150)

    def test_cas_conflict_retries_and_recovers(self):
        manifest = _manifest("job-one")
        original = self.store.write_document

        def conflicting(*args, **kwargs):
            raise StateConflictError("simulated")

        self.store.write_document = conflicting  # type: ignore[method-assign]
        with self.assertRaisesRegex(Exception, "changed repeatedly"):
            self.coordinator.enqueue(manifest)
        self.store.write_document = original  # type: ignore[method-assign]
        result = self.coordinator.enqueue(manifest)
        self.assertEqual(result["status"], "ENQUEUED")

    def test_corrupt_queue_document_fails_closed(self):
        path = "state/docs/remote-jobs.json.enc"
        self.coordinator.enqueue(_manifest("job-one"))
        content, sha = self.fake.files[path]
        self.fake.files[path] = (b"not-fernet", sha)
        with self.assertRaisesRegex(Exception, "James|Remote job queue"):
            self.coordinator.get_job("x" * 64)
        self.fake.files[path] = (content, sha)
        _ciphertext, ciphertext_sha = self.fake.files[path]
        forged = b"{}"
        self.fake.files[path] = (forged, ciphertext_sha)
        with self.assertRaisesRegex(Exception, "Remote job queue"):
            self.coordinator.get_job("x" * 64)

    def test_concurrent_coordinators_one_slot_winner(self):
        first, second = _manifest("job-one"), _manifest("job-two")
        self.coordinator.enqueue(first)
        self.coordinator.enqueue(second)
        rival_store = GitHubEncryptedStateStore(
            repository="owner/private-state", token="test-token",
            encryption_key=self.key, transport=self.fake)
        rival = RemoteJobCoordinator(rival_store)
        claimed = self.coordinator.claim_next("owner-a", now=1000)
        self.assertEqual(claimed["job_id"], first.job_id)
        # The rival instance observes the same durable slot: no second claim.
        self.assertIsNone(rival.claim_next("owner-b", now=1000))
        with self.assertRaises(LeaseConflict):
            rival.claim_job(second.job_id, "owner-b", now=1000)

    def test_claim_job_blocked_while_another_dispatched(self):
        first, second = _manifest("job-one"), _manifest("job-two")
        self.coordinator.enqueue(first)
        self.coordinator.enqueue(second)
        claimed = self.coordinator.claim_next("owner-a", now=1000)
        self.coordinator.mark_dispatched(
            first.job_id, "owner-a", claimed["fencing_token"],
            run_ref="radio-blocked", now=1000)
        with self.assertRaises(LeaseConflict):
            self.coordinator.claim_job(second.job_id, "owner-b", now=1000)

    def test_malformed_queue_shapes_fail_closed(self):
        bad_documents = [
            {"schema_version": 1, "sequence": 1, "jobs": {"not": "a-list"}},
            {"schema_version": 2, "sequence": 1, "jobs": []},
            {"schema_version": 1, "sequence": 1, "jobs": [{"state": "PENDING"}]},
            {"schema_version": 1, "sequence": 1, "jobs": [{"job_id": "x" * 64, "state": "BOGUS"}]},
        ]
        for document in bad_documents:
            with self.subTest(document=str(document)[:48]):
                _current, revision = self.store.read_document("remote-jobs")
                self.store.write_document("remote-jobs", document, expected_sha=revision)
                with self.assertRaisesRegex(JobQueueError, "malformed"):
                    self.coordinator.get_job("x" * 64)

    @staticmethod
    def _crafted_row(index: int, state: str, finished: float, *, lean: bool = False) -> dict:
        if lean:
            # Capacity tests need 500 rows under the 256 KiB document cap;
            # compaction only reads state/finished/created/job_id.
            return {
                "job_id": hashlib.sha256(f"crafted-{index}".encode()).hexdigest(),
                "state": state,
                "finished_epoch": finished,
                "created_epoch": finished,
            }
        return {
            "job_id": hashlib.sha256(f"crafted-{index}".encode()).hexdigest(),
            "idempotency_key": hashlib.sha256(f"crafted-key-{index}".encode()).hexdigest(),
            "state": state,
            "created_epoch": finished,
            "finished_epoch": finished,
            "lease_owner": "owner-a" if state in {"LEASED", "DISPATCHED"} else "",
            "lease_until": 10**12 if state in {"LEASED", "DISPATCHED"} else 0,
            "fencing_token": 3,
            "manifest_object_id": "a" * 64,
            "result_object_id": "b" * 64 if state == "COMMITTED" else "",
            "attempt": 0,
            "claim_attempts": 1,
            "not_before_epoch": 0,
            "dispatched_epoch": 0,
            "deadline_epoch": 0,
            "run_ref": "radio-crafted" if state == "DISPATCHED" else "",
            "adapter": "nuclei.scan",
            "program_handle": "wickr",
            "timeout_seconds": 600,
        }

    def _craft_queue(self, rows: list[dict]) -> None:
        _current, revision = self.store.read_document("remote-jobs")
        self.store.write_document(
            "remote-jobs",
            {"schema_version": 1, "sequence": 41, "jobs": rows},
            expected_sha=revision)

    def test_compact_keeps_recent_terminal_and_all_active(self):
        rows = [self._crafted_row(i, "COMMITTED", 100.0 * (i + 1)) for i in range(5)]
        rows.append(self._crafted_row(5, "FAILED_FINAL", 250.0))
        rows.append(self._crafted_row(6, "PENDING", 0.0))
        rows.append(self._crafted_row(7, "LEASED", 0.0))
        rows.append(self._crafted_row(8, "DISPATCHED", 0.0))
        self._craft_queue(rows)
        pruned = self.coordinator.compact_queue(max_terminal_jobs=3)
        # Oldest terminal first: finished 100, 200, 250(FAILED_FINAL).
        self.assertEqual({row["job_id"] for row in pruned},
                         {rows[0]["job_id"], rows[1]["job_id"], rows[5]["job_id"]})
        for kept in rows[2:5]:
            self.assertEqual(self.coordinator.get_job(kept["job_id"])["state"], "COMMITTED")
        for active in rows[6:]:
            job = self.coordinator.get_job(active["job_id"])
            self.assertEqual(job["state"], active["state"])
        self.assertIsNone(self.coordinator.get_job(rows[0]["job_id"]))

    def test_compact_frees_enqueue_at_capacity(self):
        rows = [self._crafted_row(i, "COMMITTED", float(i), lean=True) for i in range(500)]
        self._craft_queue(rows)
        manifest = _manifest("after-compaction")
        with self.assertRaisesRegex(JobQueueError, "full"):
            self.coordinator.enqueue(manifest)
        pruned = self.coordinator.compact_queue()
        self.assertEqual(len(pruned), 400)
        result = self.coordinator.enqueue(manifest)
        self.assertEqual(result["status"], "ENQUEUED")
        _document, _rev = self.store.read_document("remote-jobs")
        self.assertEqual(len(_document["jobs"]), 101)

    def test_compact_noop_under_retention_limit(self):
        self.coordinator.enqueue(_manifest("job-one"))
        before, _rev = self.store.read_document("remote-jobs")
        self.assertEqual(self.coordinator.compact_queue(), [])
        after, _rev = self.store.read_document("remote-jobs")
        self.assertEqual(after["sequence"], before["sequence"])

    def test_compact_retention_bounds_validated(self):
        for bad in (True, -1, 501, "100"):
            with self.subTest(bad=bad):
                with self.assertRaises(JobQueueError):
                    self.coordinator.compact_queue(max_terminal_jobs=bad)

    def test_finish_after_prune_conflicts_cleanly(self):
        manifest = _manifest("job-one")
        self.coordinator.enqueue(manifest)
        claimed = self.coordinator.claim_next("owner-a", now=1000)
        self.coordinator.finish(manifest.job_id, "owner-a",
                                claimed["fencing_token"],
                                result_object_id="a" * 64, now=1000)
        pruned = self.coordinator.compact_queue(max_terminal_jobs=0)
        self.assertEqual([row["job_id"] for row in pruned], [manifest.job_id])
        self.assertIsNone(self.coordinator.get_job(manifest.job_id))
        with self.assertRaises(LeaseConflict):
            self.coordinator.finish(manifest.job_id, "owner-a",
                                    claimed["fencing_token"],
                                    result_object_id="a" * 64, now=1000)

    def test_concurrent_compaction_leaves_exactly_retention(self):
        rows = [self._crafted_row(i, "COMMITTED", float(i)) for i in range(10)]
        self._craft_queue(rows)
        rival_store = GitHubEncryptedStateStore(
            repository="owner/private-state", token="test-token",
            encryption_key=self.key, transport=self.fake)
        rival = RemoteJobCoordinator(rival_store)
        pruned_first = self.coordinator.compact_queue(max_terminal_jobs=4)
        pruned_second = rival.compact_queue(max_terminal_jobs=4)
        self.assertEqual(len(pruned_first), 6)
        self.assertEqual(pruned_second, [])
        document, _rev = self.store.read_document("remote-jobs")
        terminal = [r for r in document["jobs"] if r["state"] == "COMMITTED"]
        self.assertEqual(len(terminal), 4)
        self.assertEqual({r["finished_epoch"] for r in terminal},
                         {6.0, 7.0, 8.0, 9.0})

    def test_compaction_cas_conflict_retries(self):
        rows = [self._crafted_row(i, "COMMITTED", float(i)) for i in range(5)]
        self._craft_queue(rows)
        original = self.store.write_document
        calls = {"count": 0}

        def flaky_write(name, document, *, expected_sha=None, **kwargs):
            calls["count"] += 1
            if calls["count"] == 1:
                raise StateConflictError("simulated concurrent compaction")
            return original(name, document, expected_sha=expected_sha, **kwargs)

        self.store.write_document = flaky_write
        try:
            pruned = self.coordinator.compact_queue(max_terminal_jobs=2)
        finally:
            self.store.write_document = original
        self.assertEqual(len(pruned), 3)

    def test_declared_but_unimplemented_adapters_fail_closed(self):
        manifest = JobManifest(
            job_id="d" * 64, idempotency_key="d" * 64,
            adapter="browser.recon_scoped", adapter_version="1",
            program_handle="wickr", policy_digest="a" * 64,
            scope_digest="b" * 64,
            targets=({"url": "https://example.com/", "scope_reference": "doc-1"},),
            input_digest="c" * 64,
        )
        with self.assertRaisesRegex(Exception, "implemented"):
            manifest.validate()
        with self.assertRaisesRegex(Exception, "validation"):
            self.coordinator.enqueue(manifest)


if __name__ == "__main__":
    unittest.main()
