"""Tests for bounded, chunked encrypted research-memory backup and restore."""
import hashlib
import json
import os
import tempfile
import unittest
from unittest import mock

from hunter350 import research_state_sync
from hunter350.research_memory import ResearchMemory


class FakeStateStore:
    def __init__(self, manifest=None):
        self.objects = {}
        self.manifest = manifest

    def put_object(self, payload):
        object_id = hashlib.sha256(payload).hexdigest()
        self.objects.setdefault(object_id, payload)
        return object_id

    def get_object(self, object_id):
        return self.objects[object_id]

    def save(self, payload):
        self.manifest = payload
        return object()

    def load(self):
        return (self.manifest, object()) if self.manifest is not None else None


class RemoteResearchMemorySyncTests(unittest.TestCase):
    def test_chunked_snapshot_round_trip_and_idempotent_objects(self):
        entropy = b"".join(hashlib.sha256(str(index).encode()).digest() for index in range(30000))
        raw = json.dumps({
            "schema_version": 1, "programs": {"wickr": {"history": entropy.hex()}},
            "findings": {}, "runs": []
        }).encode()
        store = FakeStateStore()
        research_state_sync.save_remote_snapshot(store, raw)
        descriptor = json.loads(store.manifest[len(b"H350C1\0"):])
        self.assertGreaterEqual(len(descriptor["chunks"]), 2)
        first_objects = dict(store.objects)
        restored = research_state_sync.decode_remote_snapshot(store, store.manifest)
        self.assertEqual(restored, raw)
        research_state_sync.save_remote_snapshot(store, raw)
        self.assertEqual(store.objects, first_objects)

    def test_backup_publication_requires_successful_remote_readback(self):
        store = FakeStateStore()
        store.load = mock.Mock(return_value=(b"not-a-valid-envelope", object()))
        with self.assertRaises(research_state_sync.RemoteSnapshotError):
            research_state_sync.save_remote_snapshot(store, b'{"state":"synthetic"}')

    def test_required_sync_fails_closed_when_credentials_are_missing(self):
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_SYNC_REQUIRED": "true",
             }, clear=True):
            path = os.path.join(directory, "research.json")
            with self.assertRaisesRegex(RuntimeError, "missing repository credentials"):
                ResearchMemory(path)
            self.assertFalse(os.path.exists(path))

    def test_required_sync_fails_closed_when_remote_readback_is_missing(self):
        raw = json.dumps({
            "schema_version": 1, "programs": {}, "findings": {}, "runs": []
        }).encode()
        store = FakeStateStore()
        store.load = mock.Mock(return_value=None)
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_SYNC_REQUIRED": "true",
                 "HUNTER350_STATE_REPOSITORY": "owner/private-state",
                 "HUNTER350_STATE_GITHUB_TOKEN": "synthetic-token",
                 "HUNTER350_STATE_ENCRYPTION_KEY": "synthetic-key",
             }), \
             mock.patch("hunter350.state_repository.GitHubEncryptedStateStore", return_value=store), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_MONOTONIC", 0.0), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_DIGEST", ""):
            path = os.path.join(directory, "research.json")
            with open(path, "wb") as stream:
                stream.write(raw)
            with self.assertRaisesRegex(RuntimeError, "failed remote read-back"):
                ResearchMemory(path)
            with open(path, "rb") as stream:
                self.assertEqual(stream.read(), raw)

    def test_rejects_bad_magic_truncated_and_trailing_data(self):
        with self.assertRaises(research_state_sync.RemoteSnapshotError):
            research_state_sync.decode_remote_snapshot(FakeStateStore(), b"not-a-snapshot")
        encoded = research_state_sync.encode_remote_snapshot(b'{"state":true}')
        with self.assertRaises(research_state_sync.RemoteSnapshotError):
            research_state_sync.decode_remote_snapshot(FakeStateStore(), encoded[:-2])
        with self.assertRaises(research_state_sync.RemoteSnapshotError):
            research_state_sync.decode_remote_snapshot(FakeStateStore(), encoded + b"trailing")

    def test_rejects_oversized_uncompressed_input(self):
        with mock.patch.object(research_state_sync, "MAX_REMOTE_RESTORE_BYTES", 32), self.assertRaises(research_state_sync.RemoteSnapshotError):
            research_state_sync.encode_remote_snapshot(b"x" * 33)

    def test_rejects_corrupt_or_missing_chunk(self):
        store = FakeStateStore()
        research_state_sync.save_remote_snapshot(store, b'{"schema_version":1}')
        descriptor = json.loads(store.manifest[len(b"H350C1\0"):])
        store.objects[descriptor["chunks"][0]] = b"tampered"
        with self.assertRaises(research_state_sync.RemoteSnapshotError):
            research_state_sync.decode_remote_snapshot(store, store.manifest)

    def test_restores_only_when_local_state_and_backup_are_absent(self):
        raw = json.dumps({
            "schema_version": 1, "programs": {}, "findings": {}, "runs": []
        }).encode()
        store = FakeStateStore()
        research_state_sync.save_remote_snapshot(store, raw)
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_REPOSITORY": "owner/private-state",
                 "HUNTER350_STATE_GITHUB_TOKEN": "synthetic-token",
                 "HUNTER350_STATE_ENCRYPTION_KEY": "synthetic-key",
             }), \
             mock.patch("hunter350.state_repository.GitHubEncryptedStateStore", return_value=store):
            path = os.path.join(directory, "research.json")
            memory = ResearchMemory(path)
            self.assertEqual(memory.state["schema_version"], 1)
            self.assertTrue(os.path.isfile(path))
            with open(path, "rb") as stream:
                self.assertEqual(stream.read(), raw)

    def test_remote_backup_uses_known_good_backup_after_primary_recovery(self):
        raw = json.dumps({
            "schema_version": 1, "programs": {"recovered": {}},
            "findings": {}, "runs": []
        }).encode()
        store = FakeStateStore()
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_REPOSITORY": "owner/private-state",
                 "HUNTER350_STATE_GITHUB_TOKEN": "synthetic-token",
                 "HUNTER350_STATE_ENCRYPTION_KEY": "synthetic-key",
             }), \
             mock.patch("hunter350.state_repository.GitHubEncryptedStateStore", return_value=store), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_MONOTONIC", 0.0), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_DIGEST", ""):
            path = os.path.join(directory, "research.json")
            backup = path + ".bak"
            with open(path, "wb") as stream:
                stream.write(b"{corrupt-primary")
            with open(backup, "wb") as stream:
                stream.write(raw)
            memory = ResearchMemory(path)
            self.assertTrue(memory._recovered_from_backup)
            restored = research_state_sync.decode_remote_snapshot(store, store.manifest)
            self.assertEqual(restored, raw)
            with open(path, "rb") as stream:
                self.assertEqual(stream.read(), b"{corrupt-primary")

    def test_existing_local_state_is_never_replaced_by_remote(self):
        local = json.dumps({
            "schema_version": 1, "programs": {"local": {}}, "findings": {}, "runs": []
        }).encode()
        store = FakeStateStore()
        research_state_sync.save_remote_snapshot(store, b'{"schema_version":1,"programs":{"remote":{}},"findings":{},"runs":[]}')
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_REPOSITORY": "owner/private-state",
                 "HUNTER350_STATE_GITHUB_TOKEN": "synthetic-token",
                 "HUNTER350_STATE_ENCRYPTION_KEY": "synthetic-key",
             }), \
             mock.patch("hunter350.state_repository.GitHubEncryptedStateStore", return_value=store), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_MONOTONIC", 0.0), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_DIGEST", ""):
            path = os.path.join(directory, "research.json")
            with open(path, "wb") as stream:
                stream.write(local)
            memory = ResearchMemory(path)
            self.assertIn("local", memory.state["programs"])
            self.assertNotIn("remote", memory.state["programs"])
            # Startup migrates the existing Northflank snapshot to encrypted storage.
            restored = research_state_sync.decode_remote_snapshot(store, store.manifest)
            self.assertEqual(restored, local)

    def test_remote_restore_failure_fails_closed_without_creating_empty_state(self):
        store = FakeStateStore()
        store.load = mock.Mock(side_effect=OSError("offline"))
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_REPOSITORY": "owner/private-state",
                 "HUNTER350_STATE_GITHUB_TOKEN": "synthetic-token",
                 "HUNTER350_STATE_ENCRYPTION_KEY": "synthetic-key",
             }), \
             mock.patch("hunter350.state_repository.GitHubEncryptedStateStore", return_value=store):
            path = os.path.join(directory, "research.json")
            with self.assertRaisesRegex(RuntimeError, "remote restore failed"):
                ResearchMemory(path)
            self.assertFalse(os.path.exists(path))

    def test_worker_save_is_local_first_and_remote_snapshot_updates_at_interval(self):
        import time

        store = FakeStateStore()
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_REPOSITORY": "owner/private-state",
                 "HUNTER350_STATE_GITHUB_TOKEN": "synthetic-token",
                 "HUNTER350_STATE_ENCRYPTION_KEY": "synthetic-key",
                 "HUNTER350_STATE_SYNC_INTERVAL_SECONDS": "60",
             }), \
             mock.patch("hunter350.state_repository.GitHubEncryptedStateStore", return_value=store), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_MONOTONIC", 0.0), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_DIGEST", ""):
            path = os.path.join(directory, "research.json")
            memory = ResearchMemory(path)
            initial_remote = research_state_sync.decode_remote_snapshot(store, store.manifest)
            memory.state["programs"]["test"] = {"progress": "persisted"}
            memory.save()
            self.assertTrue(os.path.isfile(path))
            with open(path, "rb") as stream:
                self.assertIn(b'"test"', stream.read())

            # Replication is deliberately coalesced: the durable local write
            # succeeds immediately, while the previous encrypted snapshot stays
            # intact until the configured interval elapses.
            self.assertEqual(
                research_state_sync.decode_remote_snapshot(store, store.manifest),
                initial_remote,
            )
            # Simulate the replication interval having elapsed without
            # replacing the process-wide monotonic clock used by other code.
            with mock.patch(
                "hunter350.research_memory._REMOTE_SYNC_LAST_MONOTONIC",
                time.monotonic() - 61,
            ):
                memory._sync_remote_snapshot()
            restored = research_state_sync.decode_remote_snapshot(store, store.manifest)
            self.assertIn(b'"test"', restored)

    def test_backup_interval_skips_unchanged_snapshot_across_repeated_saves(self):
        store = FakeStateStore()
        store.save = mock.Mock(wraps=store.save)
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_REPOSITORY": "owner/private-state",
                 "HUNTER350_STATE_GITHUB_TOKEN": "synthetic-token",
                 "HUNTER350_STATE_ENCRYPTION_KEY": "synthetic-key",
                 "HUNTER350_STATE_SYNC_INTERVAL_SECONDS": "900",
             }), \
             mock.patch("hunter350.state_repository.GitHubEncryptedStateStore", return_value=store), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_MONOTONIC", 0.0), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_DIGEST", ""):
            path = os.path.join(directory, "research.json")
            memory = ResearchMemory(path)
            writes_after_startup = store.save.call_count
            memory.save()
            memory._sync_remote_snapshot()
            self.assertEqual(store.save.call_count, writes_after_startup)

    def test_remote_snapshot_writes_are_rate_limited_even_when_state_changes(self):
        store = FakeStateStore()
        store.save = mock.Mock(wraps=store.save)
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_REPOSITORY": "owner/private-state",
                 "HUNTER350_STATE_GITHUB_TOKEN": "synthetic-token",
                 "HUNTER350_STATE_ENCRYPTION_KEY": "synthetic-key",
                 "HUNTER350_STATE_SYNC_INTERVAL_SECONDS": "900",
             }), \
             mock.patch("hunter350.state_repository.GitHubEncryptedStateStore", return_value=store), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_MONOTONIC", 0.0), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_DIGEST", ""):
            path = os.path.join(directory, "research.json")
            memory = ResearchMemory(path)
            first_count = store.save.call_count
            memory.state["programs"]["changed"] = {"status": "new"}
            memory.save()
            self.assertEqual(store.save.call_count, first_count)

    def test_required_remote_failure_after_startup_does_not_interrupt_local_save(self):
        store = FakeStateStore()
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_SYNC_REQUIRED": "true",
                 "HUNTER350_STATE_REPOSITORY": "owner/private-state",
                 "HUNTER350_STATE_GITHUB_TOKEN": "synthetic-token",
                 "HUNTER350_STATE_ENCRYPTION_KEY": "synthetic-key",
                 "HUNTER350_STATE_SYNC_INTERVAL_SECONDS": "60",
             }), \
             mock.patch("hunter350.state_repository.GitHubEncryptedStateStore", return_value=store), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_MONOTONIC", 0.0), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_DIGEST", ""):
            path = os.path.join(directory, "research.json")
            memory = ResearchMemory(path)
            memory.state["programs"]["local"] = {"status": "durable"}
            store.save = mock.Mock(side_effect=OSError("temporary GitHub outage"))
            with mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_MONOTONIC", 0.0):
                memory.save()
            with open(path, "rb") as stream:
                self.assertIn(b'"durable"', stream.read())

    def test_remote_write_failure_does_not_undo_local_persistence(self):
        store = FakeStateStore()
        store.save = mock.Mock(side_effect=OSError("offline"))
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_REPOSITORY": "owner/private-state",
                 "HUNTER350_STATE_GITHUB_TOKEN": "synthetic-token",
                 "HUNTER350_STATE_ENCRYPTION_KEY": "synthetic-key",
             }), \
             mock.patch("hunter350.state_repository.GitHubEncryptedStateStore", return_value=store), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_MONOTONIC", 0.0), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_DIGEST", ""):
            path = os.path.join(directory, "research.json")
            memory = ResearchMemory(path)
            memory.state["programs"]["local"] = {}
            memory.save()
            self.assertTrue(os.path.isfile(path))
            with open(path, "rb") as stream:
                self.assertIn(b'"local"', stream.read())
            self.assertEqual(store.save.call_count, 1)


if __name__ == "__main__":
    unittest.main()
