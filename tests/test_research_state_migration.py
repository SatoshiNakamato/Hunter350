"""Tests for staged, encrypted state migration without local destructive changes."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hunter350 import research_state_migration as migration
from hunter350.github_state_store import StoredObject


class ResearchStateMigrationTests(unittest.TestCase):
    def test_stages_research_snapshot_and_preserves_original(self):
        payload = b'{"schema_version":1,"programs":{},"findings":{},"runs":[]}'
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "research.json"
            source.write_bytes(payload)
            stored = StoredObject("a" * 64, "snapshots/aa/object.enc", 128)
            with mock.patch.object(migration.github_state_store, "put_object", return_value=stored) as put, \
                 mock.patch.object(migration.github_state_store, "read_manifest", return_value=(None, None)), \
                 mock.patch.object(migration.github_state_store, "compare_and_swap_manifest", return_value="revision-1") as cas:
                result = migration.stage_local_state_snapshot(source)
            self.assertEqual(result["status"], "STAGED")
            self.assertEqual(result["objects"], 1)
            self.assertEqual(source.read_bytes(), payload)
            self.assertEqual(put.call_args.args[0], payload)
            self.assertEqual(cas.call_args.kwargs["expected_blob_sha"], None)

    def test_rejects_oversized_research_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "research.json"
            source.write_bytes(b"x" * 2048)
            with mock.patch.object(migration, "MAX_SNAPSHOT_BYTES", 1024), \
                 mock.patch.object(migration, "CHUNK_BYTES", 256), \
                 mock.patch.object(migration.github_state_store, "put_object") as put:
                with self.assertRaises(migration.StateMigrationError):
                    migration.stage_local_state_snapshot(source)
            put.assert_not_called()

    def test_identical_snapshot_is_idempotent(self):
        payload = b"stable-state"
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "research.json"
            source.write_bytes(payload)
            stored = StoredObject("b" * 64, "snapshots/bb/object.enc", 128)
            with mock.patch.object(migration.github_state_store, "put_object", return_value=stored), \
                 mock.patch.object(migration.github_state_store, "read_manifest", return_value=(
                     {"schema_version": 1, "sequence": 2, "latest": {
                         "snapshot_digest": __import__("hashlib").sha256(
                             f"research-state:{__import__('hashlib').sha256(payload).hexdigest()}:{len(payload)}".encode()
                         ).hexdigest()
                     }}, "revision-2"
                 )), \
                 mock.patch.object(migration.github_state_store, "compare_and_swap_manifest") as cas:
                result = migration.stage_local_state_snapshot(source)
            self.assertEqual(result["status"], "ALREADY_STAGED")
            cas.assert_not_called()


if __name__ == "__main__":
    unittest.main()
