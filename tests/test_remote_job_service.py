"""Coordinator mirror integration: adoption, recording, fail-soft behavior."""
import io
import unittest
from contextlib import redirect_stdout
from unittest import mock

from cryptography.fernet import Fernet

from hunter350 import remote_job_service
from hunter350.autonomous import _remote_nuclei_deadline_expired
from hunter350.remote_job_coordinator import RemoteJobCoordinator
from hunter350.state_repository import GitHubEncryptedStateStore
from tests.test_state_repository import FakeGitHub


def _targets():
    return [{"url": "https://example.com/", "scope_reference": "doc-1"}]


def _manifest(**overrides):
    kwargs = dict(
        handle="wickr", targets=_targets(), scan_digest="s" * 64,
        scope_digest="b" * 64, policy_digest="a" * 64,
        start_offset=0, attempt=0)
    kwargs.update(overrides)
    return remote_job_service.nuclei_manifest(**kwargs)


class RemoteJobServiceTests(unittest.TestCase):
    def setUp(self):
        self.fake = FakeGitHub()
        self.store = GitHubEncryptedStateStore(
            repository="owner/private-state",
            token="test-token",
            encryption_key=Fernet.generate_key().decode(),
            transport=self.fake,
        )
        self.coordinator = RemoteJobCoordinator(self.store)

    def test_manifest_is_deterministic_across_retries(self):
        first, second = _manifest(), _manifest(attempt=1)
        self.assertEqual(first.job_id, second.job_id)
        self.assertEqual(first.idempotency_key, second.idempotency_key)
        self.assertEqual(first.input_digest, second.input_digest)
        follower = _manifest(start_offset=25)
        self.assertNotEqual(follower.job_id, first.job_id)

    def test_dispatch_record_claims_and_marks(self):
        manifest = _manifest()
        remote_job_service.record_nuclei_dispatch(
            self.coordinator, manifest, "request-123")
        row = self.coordinator.find_by_idempotency_key(manifest.idempotency_key)
        self.assertEqual(row["state"], "DISPATCHED")
        self.assertEqual(row["run_ref"], "request-123")
        # Replay of the same record is a no-op (still DISPATCHED).
        remote_job_service.record_nuclei_dispatch(
            self.coordinator, manifest, "request-123")
        self.assertEqual(
            self.coordinator.find_by_idempotency_key(manifest.idempotency_key),
            row)

    def test_adoption_returns_dispatched_run(self):
        manifest = _manifest()
        remote_job_service.record_nuclei_dispatch(
            self.coordinator, manifest, "request-999")
        run_ref, epoch = remote_job_service.adopt_dispatched_nuclei(
            self.coordinator, manifest)
        self.assertEqual(run_ref, "request-999")
        self.assertGreater(epoch, 0)

    def test_result_record_stores_and_commits_once(self):
        manifest = _manifest()
        remote_job_service.record_nuclei_dispatch(
            self.coordinator, manifest, "request-123")
        package = {"status": "COMPLETED", "findings": []}
        remote_job_service.record_nuclei_result(
            self.coordinator, manifest, package)
        row = self.coordinator.find_by_idempotency_key(manifest.idempotency_key)
        self.assertEqual(row["state"], "COMMITTED")
        stored = self.store.get_object(row["result_object_id"])
        self.assertIn(b"COMPLETED", stored)
        remote_job_service.record_nuclei_result(
            self.coordinator, manifest, package)
        row_after = self.coordinator.find_by_idempotency_key(
            manifest.idempotency_key)
        self.assertEqual(row_after["result_object_id"], row["result_object_id"])

    def test_failure_record_releases_with_backoff(self):
        manifest = _manifest()
        remote_job_service.record_nuclei_dispatch(
            self.coordinator, manifest, "request-123")
        remote_job_service.record_nuclei_failure(self.coordinator, manifest)
        row = self.coordinator.find_by_idempotency_key(manifest.idempotency_key)
        self.assertEqual(row["state"], "PENDING")
        self.assertEqual(row["run_ref"], "")

    def test_service_is_fail_soft_when_store_broken(self):
        manifest = _manifest()
        broken = mock.Mock()
        broken.find_by_idempotency_key.side_effect = RuntimeError("boom")
        remote_job_service.record_nuclei_dispatch(broken, manifest, "request-123")
        remote_job_service.record_nuclei_result(broken, manifest, {})
        remote_job_service.record_nuclei_failure(broken, manifest)
        self.assertEqual(
            remote_job_service.adopt_dispatched_nuclei(broken, manifest), ("", 0))

    def test_coordinator_disabled_by_default(self):
        with mock.patch.dict("os.environ", {}, clear=True):
            self.assertIsNone(remote_job_service.coordinator_from_env())

    def test_result_exceeding_object_bound_is_skipped(self):
        manifest = _manifest()
        remote_job_service.record_nuclei_dispatch(
            self.coordinator, manifest, "request-123")
        big = {"blob": "x" * (600 * 1024)}
        remote_job_service.record_nuclei_result(
            self.coordinator, manifest, big)
        row = self.coordinator.find_by_idempotency_key(manifest.idempotency_key)
        self.assertNotEqual(row["state"], "COMMITTED")

    def test_expire_stale_jobs_reclaims_expired_lease(self):
        manifest = _manifest()
        self.coordinator.enqueue(manifest)
        claimed = self.coordinator.claim_next("owner", lease_seconds=30)
        self.assertEqual(claimed["state"], "LEASED")
        document, revision = self.store.read_document("remote-jobs")
        document["jobs"][0]["lease_until"] = 1
        self.store.write_document("remote-jobs", document, expected_sha=revision)
        remote_job_service.expire_stale_jobs(self.coordinator)
        row = self.coordinator.get_job(manifest.job_id)
        self.assertEqual(row["state"], "PENDING")
        self.assertEqual(row["lease_owner"], "")

    def test_expire_stale_jobs_fail_soft_on_broken_coordinator(self):
        broken = mock.Mock()
        broken.expire_stale.side_effect = RuntimeError("boom")
        remote_job_service.expire_stale_jobs(broken)
        remote_job_service.expire_stale_jobs(None)

    def test_record_dispatch_self_heals_preexisting_pending_row(self):
        # Poll-time reconciliation path: dispatch-time record failed after
        # enqueue, leaving a PENDING row; recording from the authoritative
        # cursor pending_id now must claim and mark it DISPATCHED.
        manifest = _manifest()
        self.coordinator.enqueue(manifest)
        remote_job_service.record_nuclei_dispatch(
            self.coordinator, manifest, "request-777")
        row = self.coordinator.find_by_idempotency_key(manifest.idempotency_key)
        self.assertEqual(row["state"], "DISPATCHED")
        self.assertEqual(row["run_ref"], "request-777")

    def test_fail_soft_output_names_type_not_message(self):
        manifest = _manifest()
        broken = mock.Mock()
        broken.find_by_idempotency_key.side_effect = RuntimeError("boom-secret-detail")
        output = io.StringIO()
        with redirect_stdout(output):
            remote_job_service.record_nuclei_dispatch(broken, manifest, "request-123")
        text = output.getvalue()
        self.assertIn("RuntimeError", text)
        self.assertNotIn("boom-secret-detail", text)

    def test_compact_coordinator_queue_bounds_terminal_history(self):
        manifest = _manifest()
        self.coordinator.enqueue(manifest)
        claimed = self.coordinator.claim_next("owner-a", now=1000)
        self.coordinator.finish(manifest.job_id, "owner-a",
                                claimed["fencing_token"],
                                result_object_id="a" * 64, now=1000)
        remote_job_service.compact_coordinator_queue(self.coordinator)
        self.assertIsNotNone(self.coordinator.get_job(manifest.job_id))
        broken = mock.Mock()
        broken.compact_queue.side_effect = RuntimeError("boom")
        remote_job_service.compact_coordinator_queue(broken)
        remote_job_service.compact_coordinator_queue(None)

    def test_legacy_cursor_without_dispatch_epoch_never_deadline_expires(self):
        self.assertFalse(_remote_nuclei_deadline_expired({}, now=10 ** 12))
        self.assertTrue(_remote_nuclei_deadline_expired(
            {"remote_dispatched_epoch": 1000}, now=1000 + 5400 + 601))
        self.assertFalse(_remote_nuclei_deadline_expired(
            {"remote_dispatched_epoch": 1000}, now=1000 + 5400))


if __name__ == "__main__":
    unittest.main()
