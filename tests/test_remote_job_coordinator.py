"""Tests for the encrypted manifest-backed queue and fencing-token behavior."""
import copy
import unittest
from unittest import mock

from hunter350 import remote_job_coordinator as queue
from hunter350.job_protocol import JobManifest
from hunter350.github_state_store import StoredObject


class RemoteJobCoordinatorTests(unittest.TestCase):
    def setUp(self):
        self.state = {"manifest": None, "revision": None, "revision_counter": 0}

        def read_manifest(name):
            return copy.deepcopy(self.state["manifest"]), self.state["revision"]

        def compare_and_swap(manifest, *, expected_blob_sha, name):
            if expected_blob_sha != self.state["revision"]:
                raise queue.github_state_store.ManifestConflict("conflict")
            self.state["manifest"] = copy.deepcopy(manifest)
            self.state["revision_counter"] += 1
            self.state["revision"] = f"rev-{self.state['revision_counter']}"
            return self.state["revision"]

        self.read_patch = mock.patch.object(
            queue.github_state_store, "read_manifest", side_effect=read_manifest
        )
        self.cas_patch = mock.patch.object(
            queue.github_state_store, "compare_and_swap_manifest",
            side_effect=compare_and_swap,
        )
        self.read_patch.start()
        self.cas_patch.start()
        self.addCleanup(self.read_patch.stop)
        self.addCleanup(self.cas_patch.stop)
        self.object_patch = mock.patch.object(
            queue.github_state_store, "put_object",
            return_value=StoredObject("9" * 64, "job-manifests/99/object.enc", 256),
        )
        self.object_patch.start()
        self.addCleanup(self.object_patch.stop)

    def make_job(self, letter="a"):
        return JobManifest(
            job_id=letter * 64,
            idempotency_key=("b" if letter == "a" else "c") * 64,
            adapter="recon.subfinder_passive",
            adapter_version="1",
            program_handle="wickr",
            policy_digest="d" * 64,
            scope_digest="e" * 64,
            targets=({"url": "https://example.com", "scope_reference": "asset-1"},),
            input_digest="f" * 64,
        )

    def test_enqueue_is_idempotent(self):
        first = queue.enqueue(self.make_job())
        second = queue.enqueue(self.make_job())
        self.assertEqual(first["status"], "ENQUEUED")
        self.assertEqual(second["status"], "DUPLICATE")
        self.assertEqual(len(self.state["manifest"]["jobs"]), 1)
        row = self.state["manifest"]["jobs"][0]
        self.assertEqual(row["manifest_object_id"], "9" * 64)
        self.assertNotIn("manifest", row)

    def test_only_one_unexpired_lease_can_be_claimed(self):
        queue.enqueue(self.make_job())
        queue.enqueue(self.make_job("c"))
        first = queue.claim_next("northflank-a", now=1000, lease_seconds=60)
        second = queue.claim_next("northflank-b", now=1010, lease_seconds=60)
        self.assertEqual(first["lease_owner"], "northflank-a")
        self.assertIsNone(second)

    def test_expired_lease_is_reclaimed_with_new_fencing_token(self):
        queue.enqueue(self.make_job())
        first = queue.claim_next("worker-a", now=1000, lease_seconds=60)
        second = queue.claim_next("worker-b", now=1061, lease_seconds=60)
        self.assertEqual(second["fencing_token"], first["fencing_token"] + 1)
        self.assertEqual(second["lease_owner"], "worker-b")

    def test_stale_owner_cannot_commit_result(self):
        queue.enqueue(self.make_job())
        lease = queue.claim_next("worker-a", now=1000, lease_seconds=60)
        with self.assertRaises(queue.LeaseConflict):
            queue.finish(
                lease["job_id"], "worker-b", lease["fencing_token"],
                result_object_id="1" * 64, now=1010,
            )

    def test_result_commit_is_idempotent(self):
        queue.enqueue(self.make_job())
        lease = queue.claim_next("worker-a", now=1000, lease_seconds=60)
        first = queue.finish(
            lease["job_id"], "worker-a", lease["fencing_token"],
            result_object_id="1" * 64, now=1010,
        )
        second = queue.finish(
            lease["job_id"], "worker-a", lease["fencing_token"],
            result_object_id="1" * 64, now=1010,
        )
        self.assertEqual(first["state"], "COMMITTED")
        self.assertEqual(second["result_object_id"], "1" * 64)

    def test_retry_keeps_identity_and_next_claim_increments_fence(self):
        queue.enqueue(self.make_job())
        first = queue.claim_next("worker-a", now=1000, lease_seconds=60)
        released = queue.release_for_retry(
            first["job_id"], "worker-a", first["fencing_token"], now=1010
        )
        second = queue.claim_next("worker-b", now=1020, lease_seconds=60)
        self.assertEqual(released["job_id"], second["job_id"])
        self.assertEqual(second["fencing_token"], first["fencing_token"] + 1)

    def test_stale_lease_cannot_be_renewed(self):
        queue.enqueue(self.make_job())
        lease = queue.claim_next("worker-a", now=1000, lease_seconds=60)
        with self.assertRaises(queue.LeaseConflict):
            queue.renew_lease(
                lease["job_id"], "worker-a", lease["fencing_token"], now=1061
            )


if __name__ == "__main__":
    unittest.main()
